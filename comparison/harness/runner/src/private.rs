//! Modes 2 and 3: private funding and payout accounts with a public
//! escrow, and a private escrow both parties can read. Private
//! transactions go through the LEZ v0.4.1 wallet library, which proves
//! them in this process.

use std::{path::Path, time::Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use common::transaction::LeeTransaction;
use key_protocol::key_management::KeyChain;
use lee::{
    AccountId, PublicTransaction, privacy_preserving_transaction::circuit::ProgramCatalog, program::Program,
};
use lee_core::{PrivateAccountKind, native_token::Message as NativeMessage};
use program_loader_core::MAX_SEGMENT_DATA_LEN;
use sequencer_service_rpc::SequencerClient;
use serde::Serialize;
use wallet::{AccountIdentity, AccountMention, AsyncDelivery, WalletCore, program_facades::program_loader::ProgramLoader};

use crate::{
    Ctx, GENESIS_SECRETS, Known, LEZ_AMOUNT, Path as SwapPath, ROLE_FUNDING, Run, XMR_AMOUNT, account_known,
    chain::{Chain, Settled},
    common_known, gw, revealed_from_state, scalar, secret_from_hex, terms_bytes, windows,
};

type Wallet = WalletCore<SequencerClient>;

pub struct Wallets {
    pub taker: Wallet,
    pub maker: Wallet,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProvingSample {
    pub label: String,
    pub dev_mode: bool,
    /// Building, executing and proving, until the wallet hands the
    /// transaction to the sequencer.
    pub prove_ms: u128,
    /// Peak resident memory of this process while proving (VmHWM after a
    /// reset): the prover runs in process.
    pub peak_rss_mib: f64,
    pub tx_bytes: usize,
    pub proof_bytes: usize,
}

fn reset_peak_rss() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn peak_rss_mib() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|kib| kib.parse::<f64>().ok())
        .map_or(0.0, |kib| kib / 1024.0)
}

fn wallet_config(url: &str) -> serde_json::Value {
    serde_json::json!({
        "sequencer": { "sequencer_addr": url },
        "seq_poll_timeout": "300ms",
        "seq_tx_poll_max_blocks": 60,
        "seq_poll_max_retries": 400,
        "seq_block_poll_max_amount": 100,
        "fee_headroom_blocks": 0
    })
}

fn new_wallet(url: &str, dir: &Path, name: &str, genesis_secret: &str) -> Result<Wallet> {
    let home = dir.join(name);
    std::fs::create_dir_all(&home)?;
    let config_path = home.join("wallet_config.json");
    std::fs::write(&config_path, serde_json::to_string_pretty(&wallet_config(url))?)?;
    let storage_path = home.join("storage.json");
    let _ = std::fs::remove_file(&storage_path);
    let (mut wallet, _mnemonic) = WalletCore::new_init_storage(config_path, storage_path, None, "harness")?;
    wallet.storage_mut().key_chain_mut().add_imported_public_account(secret_from_hex(genesis_secret));
    Ok(wallet)
}

impl Wallets {
    pub async fn create(url: &str, dir: &Path, _chain: &Chain) -> Result<Self> {
        Ok(Self {
            taker: new_wallet(url, dir, "taker", GENESIS_SECRETS[0])?,
            maker: new_wallet(url, dir, "maker", GENESIS_SECRETS[1])?,
        })
    }

    pub fn store(&self) -> Result<()> {
        self.taker.store_persistent_data()?;
        self.maker.store_persistent_data()?;
        Ok(())
    }

    pub async fn sync(&mut self) -> Result<()> {
        self.taker.sync_to_latest_block().await?;
        self.maker.sync_to_latest_block().await?;
        Ok(())
    }
}

/// Deploys `elf` immutably through the program loader; returns the program
/// account and the transactions it took.
pub async fn deploy(wallets: &mut Wallets, chain: &Chain, elf: &[u8], label: &str) -> Result<(AccountId, Vec<Settled>)> {
    let wallet = &mut wallets.taker;
    let segments_needed = Program::new(elf.to_vec().into())?.user_elf()?.len().div_ceil(MAX_SEGMENT_DATA_LEN);
    let header = wallet.create_new_account_public(None).0;
    let segments: Vec<AccountId> = std::iter::repeat_with(|| wallet.create_new_account_public(None).0)
        .take(segments_needed)
        .collect();
    let payer = crate::Key::from_secret(secret_from_hex(GENESIS_SECRETS[0])).id;
    let first = chain.last_block_id().await? + 1;
    let program = ProgramLoader(&*wallet).deploy(header, &segments, elf.to_vec(), true, Some(payer)).await?;
    let last = chain.last_block_id().await?;
    let txs = chain.settled_in(&format!("deploy {label}"), first, last).await?;
    println!("deployed {label} at {program} in {} transactions", txs.len());
    Ok((program, txs))
}

fn catalog(program: AccountId, elf: &[u8]) -> Result<ProgramCatalog> {
    Ok(ProgramCatalog::from([(program, Program::new(elf.to_vec().into())?)]))
}

/// Sends a transaction through the wallet (proving it when it has a
/// private part), then waits for it.
async fn wsend(
    chain: &Chain,
    wallet: &mut Wallet,
    run: &mut Run,
    label: &str,
    accounts: Vec<AccountMention>,
    message: Vec<u8>,
    programs: &ProgramCatalog,
    delivery: AsyncDelivery,
) -> Result<()> {
    reset_peak_rss();
    let started = Instant::now();
    let (hash, _) = wallet
        .send_tx(accounts, 0, message, programs, None, delivery)
        .await
        .map_err(|e| anyhow!("{label}: the wallet refused or the sequencer rejected it: {e}"))?;
    let prove_ms = started.elapsed().as_millis();
    let peak = peak_rss_mib();
    let settled = chain.settle(label, hash, started).await?;
    let (tx, _) = chain.client_tx(hash).await?;
    let proof_bytes = match &tx {
        LeeTransaction::PrivacyPreserving(tx) => borsh::to_vec(tx.witness_set().proof())?.len(),
        LeeTransaction::Public(_) => 0,
    };
    run.proving.push(ProvingSample {
        label: label.to_owned(),
        dev_mode: run.dev_mode,
        prove_ms,
        peak_rss_mib: peak,
        tx_bytes: settled.tx_bytes,
        proof_bytes,
    });
    wallet.sync_to_latest_block().await?;
    run.tx(settled)
}

/// A fresh private account in `wallet`, funded from that wallet's genesis
/// account. With `bind`, the credit is published with a recovery binding
/// and then received, the way a private account becomes a valid target of
/// a public transaction's payout; without it, the credit executes inside
/// the proof and nothing names the account.
async fn private_account(chain: &Chain, wallet: &mut Wallet, genesis: &str, bind: bool, run: &mut Run) -> Result<AccountId> {
    let (id, _) = wallet.create_new_account_private(None);
    let sender = crate::Key::from_secret(secret_from_hex(genesis)).id;
    let transfer = Program::serialize_message(NativeMessage::Transfer { to: id, amount: ROLE_FUNDING })?;
    let mut setup = Run { dev_mode: run.dev_mode, ..Run::default() };
    if bind {
        let (_, delivery) = wallet.async_destination(AccountIdentity::PrivateOwned(id).balance()).map_err(|e| anyhow!("{e}"))?;
        wsend(chain, wallet, &mut setup, "fund private account (published, bound)", vec![AccountIdentity::Public(sender).balance()], transfer, &ProgramCatalog::default(), delivery).await?;
        receive_all(chain, wallet, &mut setup, "receive funding").await?;
    } else {
        wsend(
            chain,
            wallet,
            &mut setup,
            "fund private account (in proof)",
            vec![AccountIdentity::Public(sender).balance(), AccountIdentity::PrivateOwned(id).balance().without_authorization()],
            transfer,
            &ProgramCatalog::default(),
            AsyncDelivery::default(),
        )
        .await?;
    }
    wallet.sync_to_latest_block().await?;
    run.notes.push(format!("setup: private account funded ({} transactions, {})", setup.transactions.len(), if bind { "bound" } else { "in proof" }));
    Ok(id)
}

/// Receives every pending message this wallet can open, one at a time,
/// asking the chain again after each.
async fn receive_all(chain: &Chain, wallet: &mut Wallet, run: &mut Run, label: &str) -> Result<usize> {
    let mut n = 0;
    for _ in 0..6 {
        let Some(message) = wallet.owned_pending_messages().await?.into_iter().next() else { break };
        reset_peak_rss();
        let started = Instant::now();
        let (hash, _) = wallet.receive_pending_message(message).await.map_err(|e| anyhow!("{label}: {e}"))?;
        let prove_ms = started.elapsed().as_millis();
        let peak = peak_rss_mib();
        let settled = chain.settle(label, hash, started).await?;
        run.proving.push(ProvingSample {
            label: label.to_owned(),
            dev_mode: run.dev_mode,
            prove_ms,
            peak_rss_mib: peak,
            tx_bytes: settled.tx_bytes,
            proof_bytes: 0,
        });
        wallet.sync_to_latest_block().await?;
        run.tx(settled)?;
        n += 1;
    }
    Ok(n)
}


/// A private role account and the blinded alias it shows this swap: a
/// public root (the escrow) can hold a private actor's grant only under an
/// address opening, and pays out to that alias.
#[derive(Clone, Copy)]
pub struct Role {
    pub id: AccountId,
    /// `None` when the root is itself private (mode 3): a private root holds
    /// the grants of the private actors beside it under their own ids.
    pub opening: Option<[u8; 32]>,
}

impl Role {
    fn new(id: AccountId) -> Self {
        Self { id, opening: Some(rand::random()) }
    }
    fn unblinded(id: AccountId) -> Self {
        Self { id, opening: None }
    }
    pub fn alias(&self) -> AccountId {
        self.opening.map_or(self.id, |opening| self.id.blinded(&opening))
    }
    fn opened(&self, mention: AccountMention) -> AccountMention {
        match self.opening {
            Some(opening) => AccountMention { address_openings: std::collections::BTreeSet::from([opening]), ..mention },
            None => mention,
        }
    }
    /// This role's actor under `program`, authorizing.
    pub fn signs(&self, program: AccountId) -> AccountMention {
        self.opened(AccountIdentity::PrivateOwned(self.id).select_program_actor_state(program))
    }
    /// This role's balance, authorizing a debit.
    pub fn pays(&self) -> AccountMention {
        self.opened(AccountIdentity::PrivateOwned(self.id).balance())
    }
    /// This role's balance as a recipient.
    pub fn receives(&self) -> AccountMention {
        self.opened(AccountIdentity::PrivateOwned(self.id).balance().without_authorization())
    }
}

fn escrow_public(program: AccountId, seed: lee_core::program::PdaSeed) -> AccountIdentity {
    AccountIdentity::PublicPda { program, seed }
}

// ------------------------------------------------ design A, modes 2 and 3

pub async fn run_a(ctx: &mut Ctx, run: &mut Run, path: SwapPath, mode: u8, refund_after_s: u64, punish_gap_s: u64) -> Result<Known> {
    let mut wallets = ctx.wallets.take().context("wallets")?;
    wallets.sync().await?;
    let result = run_a_inner(ctx, &mut wallets, run, path, mode, refund_after_s, punish_gap_s).await;
    ctx.wallets = Some(wallets);
    result
}

async fn run_a_inner(
    ctx: &mut Ctx,
    w: &mut Wallets,
    run: &mut Run,
    path: SwapPath,
    mode: u8,
    refund_after_s: u64,
    punish_gap_s: u64,
) -> Result<Known> {
    let chain = &ctx.chain;
    let program = ctx.program_a;
    let programs = catalog(program, &ctx.elf_a)?;
    // Both roles' accounts are private, funded the same way as in B; a
    // public transaction's payout to them needs a binding, added below
    // only if the chain asks for it.
    let taker = Role::new(private_account(chain, &mut w.taker, GENESIS_SECRETS[0], false, run).await?);
    let maker = Role::new(private_account(chain, &mut w.maker, GENESIS_SECRETS[1], false, run).await?);
    let windows = windows(ctx, refund_after_s, punish_gap_s).await?;
    run.windows_ms = windows;
    let terms = gw::Terms {
        index: ctx.index,
        swap_id: gw::swap_id(ctx.index, "A"),
        amount_piconero: XMR_AMOUNT,
        lez_amount: LEZ_AMOUNT,
        declare_recipients: false,
        punish_nonce: 0,
    };
    let facts = gw::ChainFacts { channel_id: ctx.channel_id, genesis_hash: ctx.genesis_hash, zone: chain.zone, program };
    let mut swap = gw::agree(&terms, &facts, windows, maker.alias(), taker.alias())?;
    run.setup = Some(serde_json::to_value(&swap.stats)?);
    let address = gw::EscrowAddress::new(program, terms.swap_id);
    let seed = lez_escrow::escrow_seed(&terms.swap_id);
    let init = borsh::to_vec(&swap.initialize_message()?)?;

    let mut known = common_known("A", program, terms.swap_id, address.account(), windows);
    known.extend(swap.known_values()?);
    known.push(account_known("taker account (private)", taker.id));
    known.push(account_known("maker account (private)", maker.id));
    known.push(account_known("taker alias (blinded)", taker.alias()));
    known.push(account_known("maker alias (blinded)", maker.alias()));
    known.push(account_known("claim aggregate account", lez_escrow::witnessed_account_id(&swap.plan.claim_key)));
    known.push(account_known("refund aggregate account", lez_escrow::witnessed_account_id(&swap.plan.refund_key)));

    if mode == 3 {
        // Gateway's escrow, unmodified, with its escrow as a private PDA
        // both parties hold the keys of.
        let shared = shared_pda(w, program, seed)?;
        let escrow = shared.identity();
        let outcome = wsend(
            chain,
            &mut w.taker,
            run,
            "tag 13 InitializeNativeXmr (private escrow)",
            vec![escrow.select_program_actor_state(program), taker.signs(program)],
            init,
            &programs,
            AsyncDelivery::default(),
        )
        .await;
        let error = match outcome {
            Ok(()) => bail!("Gateway's unmodified escrow accepted a private escrow: not expected"),
            Err(e) => format!("{e:#}"),
        };
        run.note(format!("A with a private escrow fails at tag 13: {error}"));
        bail!("tag 13 on a private escrow PDA is refused: {error}");
    }

    let escrow = escrow_public(program, seed);
    wsend(
        chain,
        &mut w.taker,
        run,
        "tag 13 InitializeNativeXmr",
        vec![escrow.clone().select_program_actor_state(program).without_authorization(), taker.signs(program)],
        init,
        &programs,
        AsyncDelivery::default(),
    )
    .await?;
    w.sync().await?;
    let aggregate = |key: &[u8; 32]| AccountIdentity::PublicForeign {
        account_id: lez_escrow::witnessed_account_id(key),
        initial_key: lez_escrow::witnessed_key_state(key),
    };
    wsend(
        chain,
        &mut w.taker,
        run,
        "FundNative",
        vec![
            escrow.clone().select_program_actor_state(program).without_authorization(),
            taker.pays(),
            escrow.clone().balance().without_authorization(),
            aggregate(&swap.plan.claim_key).balance().without_authorization(),
            aggregate(&swap.plan.refund_key).balance().without_authorization(),
        ],
        borsh::to_vec(&lez_escrow::Message::FundNative { swap_id: terms.swap_id })?,
        &programs,
        AsyncDelivery::default(),
    )
    .await?;
    w.sync().await?;

    match path {
        SwapPath::Claim | SwapPath::ClaimUnbound => {
            if path == SwapPath::Claim {
                bind(chain, &mut w.maker, run, maker, GENESIS_SECRETS[1]).await?;
            }
            let partial = swap.withheld_claim_partial()?;
            wsend(
                chain,
                &mut w.taker,
                run,
                "tag 14 AuthorizeNativeXmrClaim",
                vec![escrow.clone().select_program_actor_state(program).without_authorization(), taker.signs(program)],
                borsh::to_vec(&lez_escrow::Message::AuthorizeNativeXmrClaim { swap_id: terms.swap_id, claim_partial: partial })?,
                &programs,
                AsyncDelivery::default(),
            )
            .await?;
            w.sync().await?;
            let published = crate::read_a_partial(ctx, run).await?;
            let signature = swap.maker_claim_signature(published)?;
            let tx = LeeTransaction::Public(PublicTransaction::new(swap.plan.claim.clone(), gw::aggregate_witness(&swap.plan.claim_key, &signature)));
            let (hash, ok) = submit_ending(chain, run, "tag 15 ClaimNativeXmr (aggregate, payout published)", tx.clone()).await?;
            let on_chain = crate::chain_signature(ctx, &hash).await?;
            let key = swap.taker_recovers(on_chain)?;
            ensure!(key.public_key() == swap.shared_spend_key()?, "rebuilt key does not open the address");
            run.note(format!(
                "Taker extracted the Maker's share from the claim signature on chain ({}) and rebuilt the Monero spend key",
                if ok { "succeeded" } else { "a REVERTED transaction" }
            ));
            if ok {
                let received = receive_all(chain, &mut w.maker, run, "Maker receives the published payout").await?;
                run.note(format!("Maker received {received} published credit(s) into its private account"));
            } else {
                // The Maker binds its alias and sends the same claim again.
                bind(chain, &mut w.maker, run, maker, GENESIS_SECRETS[1]).await?;
                match chain.send(tx).await {
                    Ok(hash) => run.note(format!("the pre-signed claim was accepted again: {}", hex::encode(hash.0))),
                    Err(e) => run.note(format!("the pre-signed claim cannot be sent again: {e:#}")),
                }
                // The Taker, holding both shares, refunds the LEZ at R as well.
                bind(chain, &mut w.taker, run, taker, GENESIS_SECRETS[0]).await?;
                chain.wait_until_ms(windows.1).await?;
                let signature = swap.taker_refund_signature()?;
                let tx = LeeTransaction::Public(PublicTransaction::new(swap.plan.refund.clone(), gw::aggregate_witness(&swap.plan.refund_key, &signature)));
                let (_, ok) = submit_ending(chain, run, "tag 16 RefundNativeXmr (aggregate, payout published)", tx).await?;
                run.note(format!(
                    "Taker refund at R {}: the Taker holds the LEZ again and both Monero shares; the Maker has neither",
                    if ok { "succeeded" } else { "failed" }
                ));
                bail!("the claim reverted for want of a recovery binding, which spent the claim aggregate account's only nonce");
            }
        }
        SwapPath::Refund => {
            bind(chain, &mut w.taker, run, taker, GENESIS_SECRETS[0]).await?;
            chain.wait_until_ms(windows.1).await?;
            let signature = swap.taker_refund_signature()?;
            let tx = LeeTransaction::Public(PublicTransaction::new(swap.plan.refund.clone(), gw::aggregate_witness(&swap.plan.refund_key, &signature)));
            let (hash, ok) = submit_ending(chain, run, "tag 16 RefundNativeXmr (aggregate, payout published)", tx).await?;
            ensure!(ok, "the refund reverted");
            let on_chain = crate::chain_signature(ctx, &hash).await?;
            let key = swap.maker_recovers(on_chain)?;
            ensure!(key.public_key() == swap.shared_spend_key()?, "rebuilt key does not open the address");
            run.note("Maker extracted the Taker's share from the refund signature on chain and rebuilt the Monero spend key");
            let received = receive_all(chain, &mut w.taker, run, "Taker receives the published refund").await?;
            run.note(format!("Taker received {received} published credit(s) into its private account"));
        }
        SwapPath::Punish => {
            chain.wait_until_ms(windows.2).await?;
            wsend(
                chain,
                &mut w.maker,
                run,
                "tag 17 PunishNativeXmr",
                vec![
                    escrow.clone().select_program_actor_state(program).without_authorization(),
                    maker.signs(program),
                    escrow.clone().balance().without_authorization(),
                    maker.receives(),
                ],
                borsh::to_vec(&lez_escrow::Message::PunishNativeXmr { swap_id: terms.swap_id })?,
                &programs,
                AsyncDelivery::default(),
            )
            .await?;
        }
    }
    Ok(known)
}

/// Publishes a recovery binding for `role`'s alias: a credit of one unit
/// from a public account, sent to the alias as a published message. A public
/// transaction can pay a private account only at an address with a binding.
async fn bind(chain: &Chain, wallet: &mut Wallet, run: &mut Run, role: Role, genesis: &str) -> Result<()> {
    let sender = crate::Key::from_secret(secret_from_hex(genesis)).id;
    let (_, delivery) = wallet.async_destination(role.receives()).map_err(|e| anyhow!("{e}"))?;
    wsend(
        chain,
        wallet,
        run,
        "recovery binding for the private payout alias (A only)",
        vec![AccountIdentity::Public(sender).balance()],
        Program::serialize_message(NativeMessage::Transfer { to: role.alias(), amount: 1 })?,
        &ProgramCatalog::default(),
        delivery,
    )
    .await
}

/// Submits a pre-signed aggregate ending; returns its hash and whether it
/// succeeded. A reverted ending is still included, and still recorded.
async fn submit_ending(chain: &Chain, run: &mut Run, label: &str, tx: LeeTransaction) -> Result<(String, bool)> {
    let started = Instant::now();
    let hash = chain.send(tx).await.with_context(|| label.to_owned())?;
    let settled = chain.settle(label, hash, started).await?;
    let out = (settled.hash.clone(), settled.success);
    if settled.success {
        run.tx(settled)?;
    } else {
        run.note(format!("{label}: included but REVERTED, charged {} base fee", settled.fee_base));
        run.transactions.push(settled);
    }
    Ok(out)
}

// ------------------------------------------------ the shared private escrow

pub struct SharedPda {
    pub program: AccountId,
    pub seed: lee_core::program::PdaSeed,
    pub keys: KeyChain,
    pub id: AccountId,
}

impl SharedPda {
    pub fn identity(&self) -> AccountIdentity {
        AccountIdentity::PrivatePdaShared {
            authority: self.program,
            seed: self.seed,
            nsk: self.keys.private_key_holder.nullifier_secret_key(),
            vpk: self.keys.viewing_public_key.clone(),
        }
    }
    pub fn keys_message(&self) -> lez_escrow_b::PrivateEscrowKeys {
        lez_escrow_b::PrivateEscrowKeys { npk: self.keys.nullifier_public_key.0, vpk: self.keys.viewing_public_key.clone() }
    }
}

/// A private PDA of `program` whose keys both wallets hold. The Maker
/// generates a key chain and hands it to the Taker; in a deployment the
/// two would derive it from a group secret sealed to each other, which
/// gives both the same keys, as here.
fn shared_pda(w: &mut Wallets, program: AccountId, seed: lee_core::program::PdaSeed) -> Result<SharedPda> {
    let (regular, _) = w.maker.create_new_account_private(None);
    let keys = w.maker.storage().key_chain().private_account(regular).context("new key chain")?.key_chain.clone();
    w.taker.storage_mut().key_chain_mut().add_imported_private_account(keys.clone(), None, lee::Account::default());
    let id = AccountId::for_private_pda(&program, &seed, &keys.nullifier_public_key, &keys.viewing_public_key);
    let kind = PrivateAccountKind::Pda { account_id: program, seed };
    for wallet in [&mut w.maker, &mut w.taker] {
        wallet.storage_mut().key_chain_mut().insert_private_account(id, kind.clone(), lee::Account::default())?;
    }
    Ok(SharedPda { program, seed, keys, id })
}

// ------------------------------------------------ design B, modes 2 and 3

pub async fn run_b(ctx: &mut Ctx, run: &mut Run, path: SwapPath, mode: u8, refund_after_s: u64, punish_gap_s: u64) -> Result<Known> {
    let mut wallets = ctx.wallets.take().context("wallets")?;
    wallets.sync().await?;
    let result = run_b_inner(ctx, &mut wallets, run, path, mode, refund_after_s, punish_gap_s).await;
    ctx.wallets = Some(wallets);
    result
}

#[allow(clippy::too_many_lines)]
async fn run_b_inner(
    ctx: &mut Ctx,
    w: &mut Wallets,
    run: &mut Run,
    path: SwapPath,
    mode: u8,
    refund_after_s: u64,
    punish_gap_s: u64,
) -> Result<Known> {
    let chain = &ctx.chain;
    let program = ctx.program_b;
    let programs = catalog(program, &ctx.elf_b)?;
    let role = if mode == 3 { Role::unblinded } else { Role::new };
    let taker = role(private_account(chain, &mut w.taker, GENESIS_SECRETS[0], false, run).await?);
    let maker = role(private_account(chain, &mut w.maker, GENESIS_SECRETS[1], false, run).await?);
    let windows = windows(ctx, refund_after_s, punish_gap_s).await?;
    run.windows_ms = windows;
    let swap_id = gw::swap_id(ctx.index, "B");
    let seed = lez_escrow_b::escrow_seed(&swap_id);
    let terms = terms_bytes("B", &swap_id, maker.alias(), taker.alias(), program, windows);
    let terms_hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&terms).into();
    let swap = scalar::agree(swap_id, &terms)?;
    run.setup = Some(serde_json::to_value(&swap.stats)?);

    let shared = (mode == 3).then(|| shared_pda(w, program, seed)).transpose()?;
    let escrow = shared.as_ref().map_or_else(|| escrow_public(program, seed), SharedPda::identity);
    let escrow_id = escrow.account_id();
    let init = swap.initialize(terms_hash, taker.alias(), maker.alias(), LEZ_AMOUNT, windows.1, windows.2, shared.as_ref().map(SharedPda::keys_message));

    let mut known = common_known("B", program, swap_id, escrow_id, windows);
    known.extend(swap.known_values());
    known.push(("terms hash".into(), terms_hash.to_vec()));
    known.push(account_known("taker account (private)", taker.id));
    known.push(account_known("maker account (private)", maker.id));
    known.push(account_known("taker alias (blinded)", taker.alias()));
    known.push(account_known("maker alias (blinded)", maker.alias()));
    if let Some(shared) = &shared {
        known.push(("escrow nullifier public key".into(), shared.keys.nullifier_public_key.0.to_vec()));
    }

    let state = || escrow.clone().select_program_actor_state(program).without_authorization();
    let custody = || escrow.clone().balance().without_authorization();
    let auth = |who: Role| who.signs(program);
    let balance = |who: Role| who.receives();

    wsend(chain, &mut w.taker, run, "tag 13 InitializeNativeXmrScalar", vec![state(), auth(taker)], borsh::to_vec(&init)?, &programs, AsyncDelivery::default()).await?;
    w.sync().await?;
    wsend(
        chain,
        &mut w.taker,
        run,
        "FundNative",
        vec![state(), taker.pays(), custody()],
        borsh::to_vec(&lez_escrow_b::Message::FundNative { swap_id })?,
        &programs,
        AsyncDelivery::default(),
    )
    .await?;
    w.sync().await?;

    let read_revealed = |w: &Wallet| -> Result<[u8; 32]> {
        let account = w.get_account_private(escrow_id).context("the escrow is not in this wallet")?;
        revealed_from_state(account.data.actor_state(program))
    };

    match path {
        SwapPath::Claim => {
            wsend(chain, &mut w.taker, run, "tag 14 AuthorizeNativeXmrScalarClaim", vec![state(), auth(taker)], borsh::to_vec(&lez_escrow_b::Message::AuthorizeNativeXmrScalarClaim { swap_id })?, &programs, AsyncDelivery::default()).await?;
            w.sync().await?;
            let claim = lez_escrow_b::Message::ClaimNativeXmrScalar { swap_id, maker_share: swap.maker.scalar.to_bytes() };
            wsend(chain, &mut w.maker, run, "tag 15 ClaimNativeXmrScalar", vec![state(), custody(), balance(maker)], borsh::to_vec(&claim)?, &programs, AsyncDelivery::default()).await?;
            w.sync().await?;
            let revealed = if mode == 3 { read_revealed(&w.taker)? } else { crate::read_b_revealed_pub(chain, escrow_id, program).await? };
            swap.recover(revealed, swap.maker.point, swap.taker.scalar)?;
            run.note(if mode == 3 {
                "Taker decrypted the escrow's new private state with the shared viewing key, read the Maker's share and rebuilt the Monero spend key"
            } else {
                "Taker read the Maker's share from the public escrow state and rebuilt the Monero spend key"
            });
        }
        SwapPath::Refund => {
            chain.wait_until_ms(windows.1).await?;
            let refund = lez_escrow_b::Message::RefundNativeXmrScalar { swap_id, taker_share: swap.taker.scalar.to_bytes() };
            if mode == 3 {
                grief_and_bypass(chain, w, run, shared.as_ref().unwrap(), maker.id).await?;
                // The Taker's wallet still holds the state before the credit.
                let mut stale = Run { dev_mode: run.dev_mode, ..Run::default() };
                match wsend(chain, &mut w.taker, &mut stale, "tag 16 on the spent state", vec![state(), custody(), balance(taker)], borsh::to_vec(&refund)?, &programs, AsyncDelivery::default()).await {
                    Ok(()) => run.note("grief: the Taker's refund on the spent state was still accepted"),
                    Err(e) => run.note(format!("grief: the Taker's refund built before the Maker's credit was refused: {e:#}")),
                }
                run.transactions.extend(stale.transactions.into_iter().map(|mut t| { t.label = format!("{} (stale)", t.label); t }));
                w.sync().await?;
                let retry = wsend(chain, &mut w.taker, run, "tag 16 RefundNativeXmrScalar", vec![state(), custody(), balance(taker)], borsh::to_vec(&refund)?, &programs, AsyncDelivery::default()).await;
                if let Err(e) = retry {
                    run.note(format!("grief: the Taker's second refund failed: {e:#}"));
                    // Past P the Maker punishes: it takes the LEZ, and the
                    // Taker's share was never revealed, so the XMR stays locked.
                    chain.wait_until_ms(windows.2).await?;
                    w.sync().await?;
                    wsend(chain, &mut w.maker, run, "tag 17 PunishNativeXmr (after griefing the refund)", vec![state(), auth(maker), custody(), balance(maker)], borsh::to_vec(&lez_escrow_b::Message::PunishNativeXmr { swap_id })?, &programs, AsyncDelivery::default()).await?;
                    bail!("griefing pushed the Taker's refund past P and the Maker punished");
                }
            } else {
                wsend(chain, &mut w.taker, run, "tag 16 RefundNativeXmrScalar", vec![state(), custody(), balance(taker)], borsh::to_vec(&refund)?, &programs, AsyncDelivery::default()).await?;
            }
            w.sync().await?;
            let revealed = if mode == 3 { read_revealed(&w.maker)? } else { crate::read_b_revealed_pub(chain, escrow_id, program).await? };
            swap.recover(revealed, swap.taker.point, swap.maker.scalar)?;
            run.note(if mode == 3 {
                "Maker decrypted the escrow's new private state with the shared viewing key, read the Taker's share and rebuilt the Monero spend key"
            } else {
                "Maker read the Taker's share from the public escrow state and rebuilt the Monero spend key"
            });
        }
        SwapPath::ClaimUnbound => bail!("A only"),
        SwapPath::Punish => {
            chain.wait_until_ms(windows.2).await?;
            wsend(
                chain,
                &mut w.maker,
                run,
                "tag 17 PunishNativeXmr",
                vec![state(), auth(maker), custody(), balance(maker)],
                borsh::to_vec(&lez_escrow_b::Message::PunishNativeXmr { swap_id })?,
                &programs,
                AsyncDelivery::default(),
            )
            .await?;
        }
    }
    Ok(known)
}

/// With both parties holding the escrow's keys: (1) the Maker tries to
/// move the escrowed funds without the escrow program; (2) the Maker
/// touches the escrow (a credit of one unit) after the Taker has synced,
/// so the Taker's refund is built on a spent state.
async fn grief_and_bypass(chain: &Chain, w: &mut Wallets, run: &mut Run, shared: &SharedPda, maker: AccountId) -> Result<()> {
    let escrow = shared.identity();
    // (1) A native transfer out of the escrow's balance, signed with the
    // shared keys only.
    let steal = Program::serialize_message(NativeMessage::Transfer { to: maker, amount: LEZ_AMOUNT })?;
    let mut side = Run { dev_mode: run.dev_mode, ..Run::default() };
    match wsend(
        chain,
        &mut w.maker,
        &mut side,
        "Maker moves escrow funds without the program",
        vec![escrow.clone().balance(), AccountIdentity::PrivateOwned(maker).balance().without_authorization()],
        steal,
        &ProgramCatalog::default(),
        AsyncDelivery::default(),
    )
    .await
    {
        Ok(()) => run.note("BYPASS: the Maker moved the escrowed funds with the shared keys alone"),
        Err(e) => run.note(format!("bypass refused: {e:#}")),
    }
    // (2) Stale state: the Taker's wallet is synced, then the Maker spends
    // the escrow's current note with a credit.
    w.taker.sync_to_latest_block().await?;
    let poke = Program::serialize_message(NativeMessage::Transfer { to: shared.id, amount: 1 })?;
    let mut grief = Run { dev_mode: run.dev_mode, ..Run::default() };
    wsend(
        chain,
        &mut w.maker,
        &mut grief,
        "Maker credits one unit to the shared escrow",
        vec![AccountIdentity::PrivateOwned(maker).balance(), escrow.clone().balance().without_authorization()],
        poke,
        &ProgramCatalog::default(),
        AsyncDelivery::default(),
    )
    .await
    .context("the Maker's credit to the escrow")?;
    run.note(format!(
        "grief: the Maker spent the escrow's note with a one-unit credit (fee {} base, {} ms to prove)",
        grief.transactions[0].fee_base, grief.proving[0].prove_ms
    ));
    run.transactions.extend(grief.transactions);
    run.proving.extend(grief.proving);
    Ok(())
}

