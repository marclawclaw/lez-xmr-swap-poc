//! Runs design A (Gateway's adaptor-signature escrow) and design B (the
//! same escrow checking the revealed Ed25519 share) on one LEZ v0.4.1 node,
//! in each of three privacy modes and along each path, and records what the
//! chain charged and what it published.

mod chain;
mod gw;
mod private;
mod scalar;
mod scan;

use std::{path::PathBuf, time::Instant};

use anyhow::{Context as _, Result, bail, ensure};
use chain::{Chain, Settled};
use common::transaction::LeeTransaction;
use lee::{
    AccountId, PublicAccountEvidence, PublicTransaction,
    public_transaction::{Message as TxMessage, WitnessSet},
    signature::{PublicAccountSecret, Signer, initial_key, public_account_id},
};
use lee_core::{account::Nonce, signing_key::KeyType};
use serde::Serialize;

/// The LEZ amount each swap locks, the Monero amount it names, and the
/// funds each fresh role account starts with.
pub const LEZ_AMOUNT: u128 = 1_000_000;
pub const XMR_AMOUNT: u64 = 1_000_000_000_000;
pub const ROLE_FUNDING: u128 = 200_000_000;

/// The genesis accounts of LEZ v0.4.1's `local.json` network.
pub const GENESIS_SECRETS: [&str; 2] = [
    "10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d",
    "717940b1cc55e5d6b2066dbf1d9a3f26f212f4db08d02388177fcfedd8a9be1b",
];

pub fn secret_from_hex(hex_text: &str) -> PublicAccountSecret {
    let bytes: [u8; 32] = hex::decode(hex_text).expect("hex").try_into().expect("32 bytes");
    PublicAccountSecret::new(bytes)
}

/// A public account the harness signs for directly.
pub struct Key {
    pub secret: PublicAccountSecret,
    pub id: AccountId,
}

impl Key {
    pub fn random() -> Self {
        let secret = PublicAccountSecret::new(rand::random());
        Self { id: public_account_id(&secret), secret }
    }
    pub fn from_secret(secret: PublicAccountSecret) -> Self {
        Self { id: public_account_id(&secret), secret }
    }
}

pub fn sign(chain: &Chain, message: TxMessage, signers: &[(&Key, u128)]) -> LeeTransaction {
    let signers: Vec<Signer> = signers
        .iter()
        .map(|(key, nonce)| Signer::new(&key.secret, Nonce(*nonce), KeyType::Schnorr, KeyType::Schnorr))
        .collect();
    let witness = WitnessSet::sign(&message, &chain.zone, &signers);
    LeeTransaction::Public(PublicTransaction::new(message, witness))
}

/// Sends `message` signed by `key` at its current nonce, after building it
/// with that nonce.
pub async fn send_signed(
    chain: &Chain,
    label: &str,
    key: &Key,
    build: impl FnOnce(u128) -> TxMessage,
) -> Result<Settled> {
    let nonce = chain.nonce(key.id).await?;
    let started = Instant::now();
    let tx = sign(chain, build(nonce), &[(key, nonce)]);
    let hash = chain.send(tx).await.with_context(|| label.to_owned())?;
    chain.settle(label, hash, started).await
}

pub async fn fund_public(chain: &Chain, funder: &Key, to: &Key, amount: u128) -> Result<Settled> {
    let evidence = PublicAccountEvidence::Key(initial_key(&to.secret));
    send_signed(chain, "fund role account", funder, |nonce| {
        native_transfer(funder.id, to.id, amount, nonce, Some(evidence))
    })
    .await
}

pub fn native_transfer(
    from: AccountId,
    to: AccountId,
    amount: u128,
    nonce: u128,
    recipient_evidence: Option<PublicAccountEvidence>,
) -> TxMessage {
    use lee::{Actor, Authority};
    TxMessage::new(
        Actor::native_balance(from),
        borsh::to_vec(&lee_core::native_token::Message::Transfer { to, amount }).expect("serializes"),
        vec![
            (Actor::native_balance(from), Authority::Signer),
            (Actor::native_balance(to), Authority::None),
        ],
        std::collections::BTreeMap::from([(from, Nonce(nonce))]),
        Some(gw::role_fee(from)),
        recipient_evidence.into_iter().collect(),
    )
}

/// One run of one design, mode and path.
#[derive(Debug, Default, Serialize)]
pub struct Run {
    pub design: String,
    pub mode: u8,
    pub path: String,
    pub dev_mode: bool,
    pub outcome: String,
    pub transactions: Vec<Settled>,
    pub notes: Vec<String>,
    pub windows_ms: (u64, u64, u64),
    pub scan: Option<scan::Report>,
    pub setup: Option<serde_json::Value>,
    pub proving: Vec<private::ProvingSample>,
}

impl Run {
    fn note(&mut self, text: impl Into<String>) {
        let text = text.into();
        println!("    {text}");
        self.notes.push(text);
    }
    fn tx(&mut self, settled: Settled) -> Result<()> {
        println!(
            "    {:<34} {:<19} ok={} bytes={} gas_exec={} gas_stor={} fee={} wall={}ms",
            settled.label, settled.kind, settled.success, settled.tx_bytes, settled.gas_exec,
            settled.gas_stor, settled.fee_base + settled.tip, settled.wall_ms
        );
        let ok = settled.success;
        let label = settled.label.clone();
        self.transactions.push(settled);
        ensure!(ok, "{label} reverted");
        Ok(())
    }
}

pub struct Ctx {
    pub chain: Chain,
    pub funder: Key,
    pub program_a: AccountId,
    pub program_b: AccountId,
    pub elf_a: Vec<u8>,
    pub elf_b: Vec<u8>,
    pub channel_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub out: PathBuf,
    pub dev_mode: bool,
    pub wallets: Option<private::Wallets>,
    pub index: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Claim,
    Refund,
    Punish,
    /// A, mode 2 only: the claim sent before the Maker's private payout
    /// alias has a recovery binding.
    ClaimUnbound,
}

impl Path {
    pub fn name(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Refund => "refund",
            Self::Punish => "punish",
            Self::ClaimUnbound => "claim-unbound",
        }
    }
}

/// Windows from now: R and P in LEZ consensus milliseconds. A claim path
/// runs well before R; a refund waits for R; a punishment waits for P.
pub async fn windows(ctx: &Ctx, refund_after_s: u64, punish_gap_s: u64) -> Result<(u64, u64, u64)> {
    // Whole seconds, as Gateway's agreement requires of all three.
    let now = ctx.chain.now_ms().await?.div_ceil(1000) * 1000;
    let refund_at = now + refund_after_s * 1000;
    let cutoff = refund_at - (refund_after_s / 2) * 1000;
    Ok((cutoff, refund_at, refund_at + punish_gap_s * 1000))
}

#[tokio::main]
async fn main() -> Result<()> {
    // SAFETY: set before any thread reads the environment.
    unsafe { std::env::set_var(wallet::SUPPRESS_VERBOSE_PRINTS, "1") };
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| -> Option<String> {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
    };
    let url = arg("--rpc").unwrap_or_else(|| "http://127.0.0.1:3040".into());
    let out = PathBuf::from(arg("--out").unwrap_or_else(|| "results".into()));
    std::fs::create_dir_all(&out)?;
    let designs = arg("--designs").unwrap_or_else(|| "A,B".into());
    let modes = arg("--modes").unwrap_or_else(|| "1,2,3".into());
    let paths = arg("--paths").unwrap_or_else(|| "claim,refund,punish".into());
    let refund_after_s: u64 = arg("--refund-after-s").map_or(60, |v| v.parse().unwrap());
    let punish_gap_s: u64 = arg("--punish-gap-s").map_or(30, |v| v.parse().unwrap());
    let dev_mode = std::env::var("RISC0_DEV_MODE").is_ok_and(|v| v == "1" || v == "true");

    if args.iter().any(|a| a == "--offchain") {
        let report = scan::offchain_bench()?;
        std::fs::write(out.join("offchain.json"), serde_json::to_string_pretty(&report)?)?;
        return Ok(());
    }

    let chain = Chain::connect(&url).await?;
    let channel_id = chain.channel_id().await?;
    let genesis_hash = chain.genesis_hash(&channel_id).await?;
    println!("zone {} channel {}", hex::encode(chain.zone), hex::encode(channel_id));
    let funder = Key::from_secret(secret_from_hex(GENESIS_SECRETS[0]));
    ensure!(chain.balance(funder.id).await? > 0, "genesis funder is empty");

    let wallet_dir = PathBuf::from(arg("--wallet-dir").context("--wallet-dir (outside the repository: wallets hold keys)")?);
    let mut wallets = private::Wallets::create(&url, &wallet_dir, &chain).await?;
    let (program_a, deploy_a) = private::deploy(&mut wallets, &chain, escrow_methods_a::LEZ_ESCROW_ELF, "A").await?;
    let (program_b, deploy_b) = private::deploy(&mut wallets, &chain, escrow_methods_b::LEZ_ESCROW_B_ELF, "B").await?;
    std::fs::write(
        out.join("deployments.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "A": {"program": program_a.to_string(), "image_id": hex::encode(bytemuck_words(escrow_methods_a::LEZ_ESCROW_ID)), "elf_bytes": escrow_methods_a::LEZ_ESCROW_ELF.len(), "transactions": deploy_a},
            "B": {"program": program_b.to_string(), "image_id": hex::encode(bytemuck_words(escrow_methods_b::LEZ_ESCROW_B_ID)), "elf_bytes": escrow_methods_b::LEZ_ESCROW_B_ELF.len(), "transactions": deploy_b},
        }))?,
    )?;

    let mut ctx = Ctx {
        chain,
        funder,
        program_a,
        program_b,
        elf_a: escrow_methods_a::LEZ_ESCROW_ELF.to_vec(),
        elf_b: escrow_methods_b::LEZ_ESCROW_B_ELF.to_vec(),
        channel_id,
        genesis_hash,
        out: out.clone(),
        dev_mode,
        wallets: Some(wallets),
        index: 0,
    };

    for mode in modes.split(',').map(|m| m.parse::<u8>().unwrap()) {
        for path in paths.split(',') {
            let path = match path {
                "claim" => Path::Claim,
                "refund" => Path::Refund,
                "punish" => Path::Punish,
                "claim-unbound" => Path::ClaimUnbound,
                other => bail!("unknown path {other}"),
            };
            for design in designs.split(',') {
                if path == Path::ClaimUnbound && (design != "A" || mode != 2) {
                    continue;
                }
                ctx.index += 1;
                let mut run = Run {
                    design: design.to_owned(),
                    mode,
                    path: path.name().to_owned(),
                    dev_mode,
                    ..Run::default()
                };
                println!("== design {design}, mode {mode}, {}", path.name());
                let first_block = ctx.chain.last_block_id().await? + 1;
                let result = match (design, mode) {
                    ("A", 1) => run_a_public(&mut ctx, &mut run, path, refund_after_s, punish_gap_s).await,
                    ("B", 1) => run_b_public(&mut ctx, &mut run, path, refund_after_s, punish_gap_s).await,
                    ("A", m) => private::run_a(&mut ctx, &mut run, path, m, refund_after_s, punish_gap_s).await,
                    ("B", m) => private::run_b(&mut ctx, &mut run, path, m, refund_after_s, punish_gap_s).await,
                    _ => bail!("unknown design {design}"),
                };
                match result {
                    Ok(known) => {
                        run.outcome = "completed".into();
                        let last_block = ctx.chain.last_block_id().await?;
                        run.scan = Some(scan::scan(&ctx, first_block, last_block, &known).await?);
                    }
                    Err(error) => {
                        println!("    FAILED: {error:#}");
                        run.outcome = format!("failed: {error:#}");
                    }
                }
                let name = format!("run-{design}-mode{mode}-{}.json", path.name());
                std::fs::write(out.join(name), serde_json::to_string_pretty(&run)?)?;
            }
        }
    }
    if let Some(wallets) = ctx.wallets.take() {
        wallets.store()?;
    }
    Ok(())
}

pub fn bytemuck_words(words: [u32; 8]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Known values of one run, for the scan, with the accounts it used.
pub type Known = Vec<(String, Vec<u8>)>;

pub fn account_known(label: &str, id: AccountId) -> (String, Vec<u8>) {
    (label.to_owned(), id.value().to_vec())
}

pub fn common_known(design: &str, program: AccountId, swap_id: [u8; 32], escrow: AccountId, windows: (u64, u64, u64)) -> Known {
    vec![
        (format!("escrow program ({design})"), program.value().to_vec()),
        ("swap id".into(), swap_id.to_vec()),
        ("escrow account".into(), escrow.value().to_vec()),
        ("LEZ amount (u128 LE)".into(), LEZ_AMOUNT.to_le_bytes().to_vec()),
        ("refund time R (u64 LE)".into(), windows.1.to_le_bytes().to_vec()),
        ("punish time P (u64 LE)".into(), windows.2.to_le_bytes().to_vec()),
    ]
}

// ------------------------------------------------ mode 1: all public

async fn role_accounts(ctx: &Ctx, run: &mut Run) -> Result<(Key, Key)> {
    let taker = Key::random();
    let maker = Key::random();
    run.tx(fund_public(&ctx.chain, &ctx.funder, &taker, ROLE_FUNDING).await?)?;
    run.transactions.pop(); // setup, not part of the swap
    run.tx(fund_public(&ctx.chain, &ctx.funder, &maker, ROLE_FUNDING).await?)?;
    run.transactions.pop();
    Ok((taker, maker))
}

fn facts(ctx: &Ctx, program: AccountId) -> gw::ChainFacts {
    gw::ChainFacts { channel_id: ctx.channel_id, genesis_hash: ctx.genesis_hash, zone: ctx.chain.zone, program }
}

async fn run_a_public(ctx: &mut Ctx, run: &mut Run, path: Path, refund_after_s: u64, punish_gap_s: u64) -> Result<Known> {
    let (taker, maker) = role_accounts(ctx, run).await?;
    let windows = windows(ctx, refund_after_s, punish_gap_s).await?;
    run.windows_ms = windows;
    let terms = gw::Terms {
        index: ctx.index,
        swap_id: gw::swap_id(ctx.index, "A"),
        amount_piconero: XMR_AMOUNT,
        lez_amount: LEZ_AMOUNT,
        declare_recipients: true,
        punish_nonce: 0,
    };
    let setup_started = Instant::now();
    let mut swap = gw::agree(&terms, &facts(ctx, ctx.program_a), windows, maker.id, taker.id)?;
    run.note(format!("off-chain setup (keys, two DLEQ proofs, Stage A, both MuSig2 sessions, Stage B): {} ms", setup_started.elapsed().as_millis()));
    run.setup = Some(serde_json::to_value(&swap.stats)?);
    let address = gw::EscrowAddress::new(ctx.program_a, terms.swap_id);
    let init = swap.initialize_message()?;
    run.tx(send_signed(&ctx.chain, "tag 13 InitializeNativeXmr", &taker, |n| address.initialize(&init, taker.id, n)).await?)?;
    let keys = [swap.plan.claim_key, swap.plan.refund_key];
    run.tx(send_signed(&ctx.chain, "FundNative", &taker, |n| address.fund(taker.id, n, &keys)).await?)?;
    match path {
        Path::Claim => {
            let partial = swap.withheld_claim_partial()?;
            run.tx(send_signed(&ctx.chain, "tag 14 AuthorizeNativeXmrClaim", &taker, |n| address.authorize_xmr_claim(partial, taker.id, n)).await?)?;
            // The Maker reads the published partial from the chain.
            let published = read_a_partial(ctx, run).await?;
            let signature = swap.maker_claim_signature(published)?;
            let tx = LeeTransaction::Public(PublicTransaction::new(swap.plan.claim.clone(), gw::aggregate_witness(&swap.plan.claim_key, &signature)));
            let settled = ctx.chain.submit("tag 15 ClaimNativeXmr (aggregate)", tx).await?;
            let hash = settled.hash.clone();
            run.tx(settled)?;
            let on_chain = chain_signature(ctx, &hash).await?;
            let key = swap.taker_recovers(on_chain)?;
            ensure!(key.public_key() == swap.shared_spend_key()?, "rebuilt key does not open the address");
            run.note("Taker extracted the Maker's share from the claim signature on chain and rebuilt the Monero spend key");
        }
        Path::Refund => {
            ctx.chain.wait_until_ms(windows.1).await?;
            let signature = swap.taker_refund_signature()?;
            let tx = LeeTransaction::Public(PublicTransaction::new(swap.plan.refund.clone(), gw::aggregate_witness(&swap.plan.refund_key, &signature)));
            let settled = ctx.chain.submit("tag 16 RefundNativeXmr (aggregate)", tx).await?;
            let hash = settled.hash.clone();
            run.tx(settled)?;
            let on_chain = chain_signature(ctx, &hash).await?;
            let key = swap.maker_recovers(on_chain)?;
            ensure!(key.public_key() == swap.shared_spend_key()?, "rebuilt key does not open the address");
            run.note("Maker extracted the Taker's share from the refund signature on chain and rebuilt the Monero spend key");
        }
        Path::Punish => {
            ctx.chain.wait_until_ms(windows.2).await?;
            run.tx(send_signed(&ctx.chain, "tag 17 PunishNativeXmr", &maker, |n| address.punish_xmr(maker.id, n)).await?)?;
        }
        Path::ClaimUnbound => bail!("mode 2 only"),
    }
    let mut known = common_known("A", ctx.program_a, terms.swap_id, address.account(), windows);
    known.extend(swap.known_values()?);
    known.push(("taker withheld claim partial".into(), swap.withheld_claim_partial()?.to_vec()));
    known.push(account_known("taker account", taker.id));
    known.push(account_known("maker account", maker.id));
    known.push(account_known("claim aggregate account", lez_escrow::witnessed_account_id(&swap.plan.claim_key)));
    known.push(account_known("refund aggregate account", lez_escrow::witnessed_account_id(&swap.plan.refund_key)));
    Ok(known)
}

/// The partial tag 14 published, as the Maker reads it from that
/// transaction on chain (the escrow keeps only its commitment).
pub async fn read_a_partial(ctx: &Ctx, run: &Run) -> Result<[u8; 32]> {
    let tx = run.transactions.last().context("tag 14 settled")?;
    let hash = common::HashType(hex::decode(&tx.hash)?.try_into().map_err(|_| anyhow::anyhow!("hash"))?);
    let (tx, _) = ctx.chain.client.get_transaction(hash).await?.context("tag 14 on chain")?;
    let message = match &tx {
        LeeTransaction::Public(tx) => tx.message().execution.root.message.clone(),
        LeeTransaction::PrivacyPreserving(tx) => tx.message().execution.public_root.as_ref().context("tag 14 has a public root")?.message.clone(),
    };
    match borsh::from_slice::<lez_escrow::Message>(&message)? {
        lez_escrow::Message::AuthorizeNativeXmrClaim { claim_partial, .. } => Ok(claim_partial),
        _ => bail!("not a tag 14"),
    }
}

pub async fn chain_signature(ctx: &Ctx, hash: &str) -> Result<[u8; 64]> {
    let hash = common::HashType(hex::decode(hash)?.try_into().map_err(|_| anyhow::anyhow!("hash"))?);
    let (tx, _) = ctx.chain.client.get_transaction(hash).await?.context("on chain")?;
    let LeeTransaction::Public(tx) = tx else { bail!("aggregate ending is public") };
    gw::signature_from_witness(tx.witness_set().entries())
}

pub fn terms_bytes(design: &str, swap_id: &[u8; 32], maker: AccountId, taker: AccountId, program: AccountId, windows: (u64, u64, u64)) -> Vec<u8> {
    [
        design.as_bytes(),
        swap_id,
        maker.value(),
        taker.value(),
        program.value(),
        &LEZ_AMOUNT.to_le_bytes(),
        &XMR_AMOUNT.to_le_bytes(),
        &windows.1.to_le_bytes(),
        &windows.2.to_le_bytes(),
    ]
    .concat()
}

async fn run_b_public(ctx: &mut Ctx, run: &mut Run, path: Path, refund_after_s: u64, punish_gap_s: u64) -> Result<Known> {
    let (taker, maker) = role_accounts(ctx, run).await?;
    let windows = windows(ctx, refund_after_s, punish_gap_s).await?;
    run.windows_ms = windows;
    let swap_id = gw::swap_id(ctx.index, "B");
    let terms = terms_bytes("B", &swap_id, maker.id, taker.id, ctx.program_b, windows);
    let terms_hash: [u8; 32] = sha2::Sha256::digest(&terms).into();
    let setup_started = Instant::now();
    let swap = scalar::agree(swap_id, &terms)?;
    run.note(format!("off-chain setup (two shares, two proofs of knowledge, two checks): {} ms", setup_started.elapsed().as_millis()));
    run.setup = Some(serde_json::to_value(&swap.stats)?);
    let address = scalar::EscrowAddress { program: ctx.program_b, swap_id };
    let init = swap.initialize(terms_hash, taker.id, maker.id, LEZ_AMOUNT, windows.1, windows.2, None);
    run.tx(send_signed(&ctx.chain, "tag 13 InitializeNativeXmrScalar", &taker, |n| address.initialize(&init, taker.id, n)).await?)?;
    run.tx(send_signed(&ctx.chain, "FundNative", &taker, |n| address.fund(taker.id, n)).await?)?;
    match path {
        Path::Claim => {
            run.tx(send_signed(&ctx.chain, "tag 14 AuthorizeNativeXmrScalarClaim", &taker, |n| address.authorize(taker.id, n)).await?)?;
            let claim = lez_escrow_b::Message::ClaimNativeXmrScalar { swap_id, maker_share: swap.maker.scalar.to_bytes() };
            run.tx(send_signed(&ctx.chain, "tag 15 ClaimNativeXmrScalar", &maker, |n| address.ending(&claim, maker.id, n)).await?)?;
            let revealed = read_b_revealed(ctx, address.account(), ctx.program_b).await?;
            swap.recover(revealed, swap.maker.point, swap.taker.scalar)?;
            run.note("Taker read the Maker's share from the public escrow state and rebuilt the Monero spend key");
        }
        Path::Refund => {
            ctx.chain.wait_until_ms(windows.1).await?;
            let refund = lez_escrow_b::Message::RefundNativeXmrScalar { swap_id, taker_share: swap.taker.scalar.to_bytes() };
            run.tx(send_signed(&ctx.chain, "tag 16 RefundNativeXmrScalar", &taker, |n| address.ending(&refund, taker.id, n)).await?)?;
            let revealed = read_b_revealed(ctx, address.account(), ctx.program_b).await?;
            swap.recover(revealed, swap.taker.point, swap.maker.scalar)?;
            run.note("Maker read the Taker's share from the public escrow state and rebuilt the Monero spend key");
        }
        Path::Punish => {
            ctx.chain.wait_until_ms(windows.2).await?;
            run.tx(send_signed(&ctx.chain, "tag 17 PunishNativeXmr", &maker, |n| address.punish(maker.id, n)).await?)?;
        }
        Path::ClaimUnbound => bail!("A only"),
    }
    let mut known = common_known("B", ctx.program_b, swap_id, address.account(), windows);
    known.extend(swap.known_values());
    known.push(("terms hash".into(), terms_hash.to_vec()));
    known.push(account_known("taker account", taker.id));
    known.push(account_known("maker account", maker.id));
    Ok(known)
}

pub fn revealed_from_state(bytes: &[u8]) -> Result<[u8; 32]> {
    let state: lez_escrow_b::EscrowState = borsh::from_slice(bytes)?;
    match state.claim_authority {
        lez_escrow_b::ClaimAuthority::XmrScalarReveal { revealed_share, .. } if revealed_share != [0; 32] => Ok(revealed_share),
        _ => bail!("no revealed share in the escrow state"),
    }
}

async fn read_b_revealed(ctx: &Ctx, escrow: AccountId, program: AccountId) -> Result<[u8; 32]> {
    read_b_revealed_pub(&ctx.chain, escrow, program).await
}

pub async fn read_b_revealed_pub(chain: &Chain, escrow: AccountId, program: AccountId) -> Result<[u8; 32]> {
    let account = chain.account(escrow).await?.context("escrow account")?;
    revealed_from_state(account.data.actor_state(program))
}

use sha2::Digest as _;
use sequencer_service_rpc::RpcClient as _;
