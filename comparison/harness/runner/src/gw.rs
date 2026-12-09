//! Design A: Gateway's LEZ side of the LEZ/XMR swap, driven with Gateway's
//! own code.
//!
//! Adapted from gateway-fm/lez-atomic-swaps at commit
//! b1c218b8917f7ebbefe31f99e40824a56eee99cf (branch `lez-0.4`):
//! `lez/sidecar/src/transactions.rs` (the escrow transaction builders) and
//! `crates/xmr-swap-sdk/tests/support/lifecycle.rs` (both roles' keys,
//! Stage A, both MuSig2 adaptor sessions and Stage B).
//! Copyright 2026 Gateway.fm and contributors, licensed MIT OR Apache-2.0.
//!
//! Changes from the originals: Stage A names the real chain (channel, zone,
//! deployed program, escrow account, owner accounts) and the exact claim,
//! refund and punish messages this harness submits, instead of stand-ins;
//! an ending may leave its recipient undeclared, so that a private
//! recipient receives the payout as a published credit; narration removed.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use lee::{
    AccountId, Actor, Authority, FeeDeclaration, PublicAccountEvidence,
    public_transaction::{Message as TransactionMessage, WitnessEntry, WitnessSet},
};
use lee_core::{account::Nonce, signing_key::SigningKeyState};
use lez_adaptor_signature::{
    AdaptorSigner, SigningRole, adapt_presignature, aggregate_adaptor_presignature,
    extract_adaptor_secret, verify_final_signature,
};
use lez_escrow::{
    ESCROW_GAS_LIMIT, Message, WITNESSED_FEE_BUDGET, authorization_actor, escrow_account_id,
    escrow_seed, max_fee_for, witnessed_account_id, witnessed_key_state,
};
use lez_xmr_swap_sdk::{
    CrossCurveDleqProofV1, CrossCurveScalar, MoneroAddressNetworkV1, MoneroPrivateViewKey,
    MoneroSharedAddressV1, ReconstructedMoneroSpendKey, ValidatedXmrActivationBodyV1,
    ValidatedXmrAgreementBodyV1, XmrActivatedAgreementV1, XmrActivationBodyV1, XmrAgreementBodyV1,
    XmrAgreementV1, XmrLezTermsV1, XmrMessagesV1, XmrMoneroTermsV1, XmrNamedProfileV1,
    XmrParticipantIdentityV1, XmrParticipantsV1, XmrRoleV1, XmrSessionTranscriptV1,
    XmrSwapDirectionV1, XmrWindowsV1,
};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore as _, SeedableRng as _},
};
use secp256k1::{Keypair, Message as SecpMessage, PublicKey, Secp256k1, SecretKey};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

// ------------------------------------------------ transaction builders

pub const fn role_fee(payer: AccountId) -> FeeDeclaration {
    FeeDeclaration::new(payer, ESCROW_GAS_LIMIT, 0, max_fee_for(ESCROW_GAS_LIMIT))
}

pub const fn aggregate_fee(aggregate_account: AccountId) -> FeeDeclaration {
    FeeDeclaration::new(aggregate_account, ESCROW_GAS_LIMIT, 0, WITNESSED_FEE_BUDGET)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowAddress {
    pub program: AccountId,
    pub swap_id: [u8; 32],
}

impl EscrowAddress {
    pub const fn new(program: AccountId, swap_id: [u8; 32]) -> Self {
        Self { program, swap_id }
    }
    pub fn account(&self) -> AccountId {
        escrow_account_id(&self.program, &self.swap_id)
    }
    pub fn actor(&self) -> Actor {
        Actor::new(self.account(), self.program)
    }
    pub fn custody_actor(&self) -> Actor {
        Actor::native_balance(self.account())
    }
    pub const fn evidence(&self) -> PublicAccountEvidence {
        PublicAccountEvidence::Pda {
            program: self.program,
            seed: escrow_seed(&self.swap_id),
        }
    }

    fn message(
        &self,
        message: &Message,
        actors: Vec<(Actor, Authority)>,
        signer: AccountId,
        nonce: u128,
        fee: FeeDeclaration,
        mut evidence: Vec<PublicAccountEvidence>,
    ) -> TransactionMessage {
        evidence.insert(0, self.evidence());
        TransactionMessage::new(
            self.actor(),
            borsh::to_vec(message).expect("an escrow message serializes"),
            actors,
            BTreeMap::from([(signer, Nonce(nonce))]),
            Some(fee),
            evidence,
        )
    }

    pub fn initialize(&self, message: &Message, depositor: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            message,
            vec![
                (self.actor(), Authority::None),
                (authorization_actor(depositor, self.program), Authority::Signer),
            ],
            depositor,
            nonce,
            role_fee(depositor),
            Vec::new(),
        )
    }

    pub fn fund(&self, depositor: AccountId, nonce: u128, aggregate_x_only_keys: &[[u8; 32]]) -> TransactionMessage {
        let mut actors = vec![
            (self.actor(), Authority::None),
            (Actor::native_balance(depositor), Authority::Signer),
            (self.custody_actor(), Authority::None),
        ];
        actors.extend(aggregate_x_only_keys.iter().map(|key| {
            (Actor::native_balance(witnessed_account_id(key)), Authority::None)
        }));
        let evidence = aggregate_x_only_keys
            .iter()
            .map(|key| PublicAccountEvidence::Key(witnessed_key_state(key)))
            .collect();
        self.message(
            &Message::FundNative { swap_id: self.swap_id },
            actors,
            depositor,
            nonce,
            role_fee(depositor),
            evidence,
        )
    }

    fn ending_actors(&self, signer: AccountId, recipient: Option<AccountId>) -> Vec<(Actor, Authority)> {
        let mut actors = vec![
            (self.actor(), Authority::None),
            (authorization_actor(signer, self.program), Authority::Signer),
            (self.custody_actor(), Authority::None),
        ];
        actors.extend(recipient.map(|recipient| (Actor::native_balance(recipient), Authority::None)));
        actors
    }

    pub fn authorize_xmr_claim(&self, claim_partial: [u8; 32], depositor: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            &Message::AuthorizeNativeXmrClaim { swap_id: self.swap_id, claim_partial },
            vec![
                (self.actor(), Authority::None),
                (authorization_actor(depositor, self.program), Authority::Signer),
            ],
            depositor,
            nonce,
            role_fee(depositor),
            Vec::new(),
        )
    }

    pub fn punish_xmr(&self, claimant: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            &Message::PunishNativeXmr { swap_id: self.swap_id },
            self.ending_actors(claimant, Some(claimant)),
            claimant,
            nonce,
            role_fee(claimant),
            Vec::new(),
        )
    }

    /// `ClaimNativeXmr` or `RefundNativeXmr`, signed by the aggregate key
    /// alone at nonce 0. `recipient` is `None` for a private recipient: the
    /// payout is then not executed in this transaction but published.
    pub fn aggregate_ending(
        &self,
        message: &Message,
        aggregate_x_only_key: &[u8; 32],
        recipient: Option<AccountId>,
    ) -> TransactionMessage {
        let aggregate = witnessed_account_id(aggregate_x_only_key);
        self.message(
            message,
            self.ending_actors(aggregate, recipient),
            aggregate,
            0,
            aggregate_fee(aggregate),
            vec![PublicAccountEvidence::Key(witnessed_key_state(aggregate_x_only_key))],
        )
    }
}

pub fn aggregate_signed_digest(message: &TransactionMessage, zone: &[u8; 32], key: &[u8; 32]) -> [u8; 32] {
    message.message_with_keys(zone, &[witnessed_key_state(key)])
}

pub fn message_hash(message: &TransactionMessage) -> [u8; 32] {
    use lee::{MessageDomain as _, public_transaction::PublicExecution};
    Sha256::new()
        .chain_update(PublicExecution::PREFIX)
        .chain_update(message.to_bytes())
        .finalize()
        .into()
}

pub fn aggregate_witness(key: &[u8; 32], signature: &[u8; 64]) -> WitnessSet {
    let key_state: SigningKeyState = witnessed_key_state(key);
    let mut auth_data = borsh::to_vec(&key_state).expect("a key state encodes to 33 bytes");
    auth_data.extend_from_slice(signature);
    auth_data.extend_from_slice(key);
    WitnessSet::from_raw_parts(vec![WitnessEntry { auth_data, next: key_state }])
}

/// The BIP-340 signature in an aggregate witness as it appears on chain.
pub fn signature_from_witness(entries: &[WitnessEntry]) -> Result<[u8; 64]> {
    let entry = entries.first().ok_or_else(|| anyhow!("no witness entry"))?;
    ensure!(entry.auth_data.len() == 33 + 64 + 32, "unexpected aggregate witness size");
    Ok(entry.auth_data[33..97].try_into().expect("64 bytes"))
}

// ------------------------------------------------ the roles (SDK)

pub struct Durable {
    pub share: Zeroizing<[u8; 32]>,
    pub view: Zeroizing<[u8; 32]>,
    pub stage_a: Vec<u8>,
    pub stage_b: Vec<u8>,
}

struct SessionKeys {
    agreement: Zeroizing<[u8; 32]>,
    claim: Zeroizing<[u8; 32]>,
    refund: Zeroizing<[u8; 32]>,
}

pub struct Journal {
    pub claim: AdaptorSigner,
    pub refund: AdaptorSigner,
    pub withheld_claim_partial: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Clone)]
struct PublicPacket {
    identity: XmrParticipantIdentityV1,
    proof_wire: Vec<u8>,
    public_view_key: [u8; 32],
}

pub struct Party {
    pub role: XmrRoleV1,
    pub lez_account: [u8; 32],
    pub durable: Durable,
    keys: SessionKeys,
    pub journal: Option<Journal>,
    pub agreement: Option<XmrAgreementV1>,
    pub activated: Option<XmrActivatedAgreementV1>,
    packet: PublicPacket,
    /// Wall time of this role's DLEQ proving and verification.
    pub dleq_prove_us: u128,
}

/// What the off-chain setup measured.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct SetupStats {
    pub dleq_prove_us: Vec<u128>,
    pub dleq_verify_us: Vec<u128>,
    pub dleq_proof_wire_bytes: usize,
    /// Bytes each Chat round carries, both directions, as Gateway's rounds
    /// R1 to R6 carry them (packets, stages, nonces, partials).
    pub round_bytes: Vec<(String, usize)>,
}

impl Party {
    fn generate(swap_id: &[u8; 32], seed: &str, role: XmrRoleV1, view: Option<&[u8; 32]>, lez_account: [u8; 32]) -> Result<Self> {
        let tag = role_tag(role);
        let mut rng = ChaCha20Rng::from_seed(tagged_hash(seed.as_bytes(), &[swap_id.as_slice(), tag].concat()));
        let keys = SessionKeys {
            agreement: secp_secret(&mut rng),
            claim: secp_secret(&mut rng),
            refund: secp_secret(&mut rng),
        };
        let share = cross_curve_scalar(&mut rng);
        let view = view.map_or_else(|| cross_curve_scalar(&mut rng), |key| Zeroizing::new(*key));
        let started = std::time::Instant::now();
        let proof = CrossCurveDleqProofV1::prove(&CrossCurveScalar::from_monero_little_endian(*share)?, &mut rng)?;
        let dleq_prove_us = started.elapsed().as_micros();
        let packet = PublicPacket {
            identity: XmrParticipantIdentityV1::new(
                lez_account,
                public_key(&keys.agreement)?,
                public_key(&keys.claim)?,
                public_key(&keys.refund)?,
            ),
            proof_wire: proof.to_wire_bytes()?,
            public_view_key: MoneroPrivateViewKey::from_monero_little_endian(*view)?.public_key(),
        };
        Ok(Self {
            role,
            lez_account,
            durable: Durable { share, view, stage_a: Vec::new(), stage_b: Vec::new() },
            keys,
            journal: None,
            agreement: None,
            activated: None,
            packet,
            dleq_prove_us,
        })
    }

    pub fn agreement(&self) -> Result<&XmrAgreementV1> {
        self.agreement.as_ref().ok_or_else(|| anyhow!("no Stage A"))
    }
    pub fn activated(&self) -> Result<&XmrActivatedAgreementV1> {
        self.activated.as_ref().ok_or_else(|| anyhow!("no Stage B"))
    }
    fn view_key(&self) -> Result<MoneroPrivateViewKey> {
        Ok(MoneroPrivateViewKey::from_monero_little_endian(*self.durable.view)?)
    }
    pub fn share(&self) -> Result<CrossCurveScalar> {
        Ok(CrossCurveScalar::from_monero_little_endian(*self.durable.share)?)
    }
    pub fn journal_mut(&mut self) -> Result<&mut Journal> {
        self.journal.as_mut().ok_or_else(|| anyhow!("no adaptor journal"))
    }
}

/// The chain facts and planned endings Stage A commits.
#[derive(Clone)]
pub struct ChainFacts {
    pub channel_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub zone: [u8; 32],
    pub program: AccountId,
}

#[derive(Clone)]
pub struct Plan {
    pub claim: TransactionMessage,
    pub refund: TransactionMessage,
    pub claim_key: [u8; 32],
    pub refund_key: [u8; 32],
    pub windows: (u64, u64, u64),
}

pub struct Terms {
    pub index: u8,
    pub swap_id: [u8; 32],
    pub amount_piconero: u64,
    pub lez_amount: u128,
    /// Declare the recipient of the claim and of the refund (public
    /// recipients) or leave them to a published credit (private ones).
    pub declare_recipients: bool,
    pub punish_nonce: u128,
}

pub const SEED: &str = "lez-xmr comparison harness";

fn compose_stage_a(
    terms: &Terms,
    facts: &ChainFacts,
    windows: (u64, u64, u64),
    maker: &PublicPacket,
    taker: &PublicPacket,
) -> Result<(ValidatedXmrAgreementBodyV1, Plan)> {
    let maker_proof = CrossCurveDleqProofV1::from_wire_bytes(&maker.proof_wire)?;
    let taker_proof = CrossCurveDleqProofV1::from_wire_bytes(&taker.proof_wire)?;
    ensure!(maker.public_view_key == taker.public_view_key, "view keys differ");
    let participants = XmrParticipantsV1::new(maker.identity.clone(), taker.identity.clone());
    let claim_key = participants.claim_aggregate_x_only_key()?;
    let refund_key = participants.refund_aggregate_x_only_key()?;
    let shared = MoneroSharedAddressV1::derive_from_public_view_key(
        MoneroAddressNetworkV1::Regtest,
        &maker_proof,
        &taker_proof,
        taker.public_view_key,
    )?;
    let profile = XmrNamedProfileV1::AcceleratedRegtest;
    let address = EscrowAddress::new(facts.program, terms.swap_id);
    let maker_owner = AccountId::new(maker.identity.lez_owner_account());
    let taker_owner = AccountId::new(taker.identity.lez_owner_account());
    let recipient = |id| terms.declare_recipients.then_some(id);
    let claim = address.aggregate_ending(&Message::ClaimNativeXmr { swap_id: terms.swap_id }, &claim_key, recipient(maker_owner));
    let refund = address.aggregate_ending(&Message::RefundNativeXmr { swap_id: terms.swap_id }, &refund_key, recipient(taker_owner));
    let punish = address.punish_xmr(maker_owner, terms.punish_nonce);
    let body = XmrAgreementBodyV1::new(
        XmrSwapDirectionV1::TakerSellsLez,
        profile,
        terms.swap_id,
        participants,
        XmrMoneroTermsV1::new(
            MoneroAddressNetworkV1::Regtest,
            [0x4d; 32],
            terms.amount_piconero,
            profile.required_monero_confirmations(),
            maker.proof_wire.clone(),
            taker.proof_wire.clone(),
            shared.public_view_key(),
            shared.public_spend_key(),
            shared.address_string(),
        ),
        XmrLezTermsV1::new(
            facts.channel_id,
            facts.genesis_hash,
            *facts.program.value(),
            [0; 32],
            profile.required_lez_finality_units(),
            *address.account().value(),
            *address.account().value(),
            taker.identity.lez_owner_account(),
            maker.identity.lez_owner_account(),
            claim_key,
            XmrLezTermsV1::authority_account_for_key(claim_key),
            refund_key,
            XmrLezTermsV1::authority_account_for_key(refund_key),
            maker_proof.transcript_commitment(),
            taker_proof.transcript_commitment(),
            terms.lez_amount,
        ),
        XmrMessagesV1::new(
            aggregate_signed_digest(&claim, &facts.zone, &claim_key),
            aggregate_signed_digest(&refund, &facts.zone, &refund_key),
            message_hash(&punish),
        ),
        XmrWindowsV1::new(windows.0, windows.1, windows.2),
    );
    Ok((
        ValidatedXmrAgreementBodyV1::validate(body)?,
        Plan { claim, refund, claim_key, refund_key, windows },
    ))
}

/// Both roles from key generation to an activated Stage B: R1 to R6.
pub struct ASwap {
    pub maker: Party,
    pub taker: Party,
    pub plan: Plan,
    pub stats: SetupStats,
}

pub fn agree(
    terms: &Terms,
    facts: &ChainFacts,
    windows: (u64, u64, u64),
    maker_owner: AccountId,
    taker_owner: AccountId,
) -> Result<ASwap> {
    let mut stats = SetupStats::default();
    let mut taker = Party::generate(&terms.swap_id, SEED, XmrRoleV1::Taker, None, *taker_owner.value())?;
    let mut maker = Party::generate(&terms.swap_id, SEED, XmrRoleV1::Maker, Some(&taker.durable.view), *maker_owner.value())?;
    stats.dleq_prove_us = vec![maker.dleq_prove_us, taker.dleq_prove_us];
    stats.dleq_proof_wire_bytes = maker.packet.proof_wire.len();
    // Each role verifies the other's proof when it decodes the packet.
    for packet in [&maker.packet, &taker.packet] {
        let started = std::time::Instant::now();
        let proof = CrossCurveDleqProofV1::from_wire_bytes(&packet.proof_wire)?;
        proof.verify()?;
        stats.dleq_verify_us.push(started.elapsed().as_micros());
    }
    let packet_bytes = |p: &PublicPacket| 32 + 33 * 3 + p.proof_wire.len() + 32;

    // R1, R2: Stage A.
    let (validated, plan) = compose_stage_a(terms, facts, windows, &maker.packet, &taker.packet)?;
    let unsigned = validated.encode_unsigned_wire()?;
    let maker_signature = sign_commitment(&maker.keys.agreement, validated.commitment())?;
    let (expected, _) = compose_stage_a(terms, facts, windows, &maker.packet, &taker.packet)?;
    ensure!(expected.encode_unsigned_wire()? == unsigned, "Stage A differs");
    let taker_signature = sign_commitment(&taker.keys.agreement, expected.commitment())?;
    let agreement = expected.attach_signatures(maker_signature, taker_signature)?;
    let wire = agreement.encode_wire()?;
    let accepted = XmrAgreementV1::from_wire(&wire)?;
    // R1: Taker packet + view key; Maker packet + unsigned Stage A + signature
    // and a few small fields. R2: dual-signed Stage A; reservation.
    stats.round_bytes.push(("R1".into(), packet_bytes(&taker.packet) + 32 + packet_bytes(&maker.packet) + unsigned.len() + 64 + 8 + 32 + 8 + 16));
    stats.round_bytes.push(("R2".into(), wire.len() + 32));
    taker.durable.stage_a.clone_from(&wire);
    taker.agreement = Some(agreement);
    maker.durable.stage_a = wire;
    maker.agreement = Some(accepted);

    // R3 to R6: both sessions and Stage B.
    let claim_context = maker.agreement()?.claim_session_descriptor().context()?;
    let refund_context = maker.agreement()?.refund_session_descriptor().context()?;
    let mut mj = Journal {
        claim: AdaptorSigner::new(claim_context.clone(), SigningRole::Maker, *maker.keys.claim)?,
        refund: AdaptorSigner::new(refund_context.clone(), SigningRole::Maker, *maker.keys.refund)?,
        withheld_claim_partial: None,
    };
    let mut tj = Journal {
        claim: AdaptorSigner::new(claim_context, SigningRole::Taker, *taker.keys.claim)?,
        refund: AdaptorSigner::new(refund_context, SigningRole::Taker, *taker.keys.refund)?,
        withheld_claim_partial: None,
    };
    let mc = (mj.claim.nonce_commitment(), mj.refund.nonce_commitment());
    let tc = (tj.claim.nonce_commitment(), tj.refund.nonce_commitment());
    mj.claim.accept_peer_commitment(tc.0)?;
    mj.refund.accept_peer_commitment(tc.1)?;
    tj.claim.accept_peer_commitment(mc.0)?;
    tj.refund.accept_peer_commitment(mc.1)?;
    stats.round_bytes.push(("R3".into(), 4 * 32));
    let mn = (mj.claim.public_nonce()?, mj.refund.public_nonce()?);
    let tn = (tj.claim.public_nonce()?, tj.refund.public_nonce()?);
    mj.claim.accept_peer_nonce(tn.0)?;
    mj.refund.accept_peer_nonce(tn.1)?;
    tj.claim.accept_peer_nonce(mn.0)?;
    tj.refund.accept_peer_nonce(mn.1)?;
    let maker_claim_partial = mj.claim.create_partial_signature()?;
    let maker_refund_partial = mj.refund.create_partial_signature()?;
    let withheld = Zeroizing::new(tj.claim.create_partial_signature()?);
    let taker_refund_partial = tj.refund.create_partial_signature()?;
    tj.claim.accept_peer_partial_signature(maker_claim_partial)?;
    tj.refund.accept_peer_partial_signature(maker_refund_partial)?;
    stats.round_bytes.push(("R4".into(), 4 * 66 + 2 * 32));
    let claim_transcript = XmrSessionTranscriptV1::new(mc.0, tc.0, mn.0, tn.0);
    let refund_transcript = XmrSessionTranscriptV1::new(mc.1, tc.1, mn.1, tn.1);
    let ta = taker.agreement()?;
    let body = XmrActivationBodyV1::new(
        ta.agreement_commitment(),
        ta.claim_context_binding(),
        claim_transcript,
        maker_claim_partial,
        ta.claim_partial_context_binding(&claim_transcript, maker_claim_partial)?,
        ta.commit_taker_claim_partial(&claim_transcript, maker_claim_partial, *withheld)?,
        ta.refund_context_binding(),
        refund_transcript,
        maker_refund_partial,
        taker_refund_partial,
        tj.refund.presignature()?,
    );
    let stage_b = ValidatedXmrActivationBodyV1::validate(ta, body, &taker.view_key()?)?;
    let unsigned_b = stage_b.encode_unsigned_wire()?;
    let taker_b_sig = sign_commitment(&taker.keys.agreement, stage_b.commitment())?;
    mj.refund.accept_peer_partial_signature(taker_refund_partial)?;
    let maker_view = maker.view_key()?;
    let checked = ValidatedXmrActivationBodyV1::from_unsigned_wire(maker.agreement()?, &unsigned_b, &maker_view)?;
    ensure!(checked.body().refund_presignature() == mj.refund.presignature()?, "refund presignatures differ");
    let maker_b_sig = sign_commitment(&maker.keys.agreement, checked.commitment())?;
    let wire_b = stage_b.attach_signatures(maker_b_sig, taker_b_sig)?.encode_wire()?;
    stats.round_bytes.push(("R5".into(), 32 + unsigned_b.len() + 64 + 65 + 64));
    stats.round_bytes.push(("R6".into(), wire_b.len() + 32));
    let maker_activated = XmrActivatedAgreementV1::from_wire(maker.agreement()?, &wire_b, &maker_view)?;
    let taker_activated = XmrActivatedAgreementV1::from_wire(taker.agreement()?, &wire_b, &taker.view_key()?)?;
    taker_activated.verify_published_taker_claim_partial(taker.agreement()?, *withheld)?;
    tj.withheld_claim_partial = Some(withheld);
    maker.durable.stage_b.clone_from(&wire_b);
    taker.durable.stage_b = wire_b;
    maker.activated = Some(maker_activated);
    taker.activated = Some(taker_activated);
    maker.journal = Some(mj);
    taker.journal = Some(tj);
    Ok(ASwap { maker, taker, plan, stats })
}

impl ASwap {
    /// Tag 13 as the activated agreement plans it.
    pub fn initialize_message(&self) -> Result<Message> {
        let p = self.taker.activated()?.lez_initialize_plan(self.taker.agreement()?)?;
        Ok(Message::InitializeNativeXmr {
            swap_id: p.swap_id(),
            terms_hash: p.activation_commitment(),
            claim_aggregate_x_only_public_key: p.claim_aggregate_x_only_key(),
            refund_aggregate_x_only_public_key: p.refund_aggregate_x_only_key(),
            maker_dleq_transcript_commitment: p.maker_dleq_transcript_commitment(),
            taker_dleq_transcript_commitment: p.taker_dleq_transcript_commitment(),
            claim_partial_context_binding: p.claim_partial_context_binding(),
            claim_partial_commitment: p.claim_partial_commitment(),
            depositor: AccountId::new(p.depositor_account()),
            claimant: AccountId::new(p.claimant_account()),
            amount: p.amount(),
            refund_at: p.refund_at_ms(),
            punish_at: p.punish_at_ms(),
            claim_fee_budget: WITNESSED_FEE_BUDGET,
            refund_fee_budget: WITNESSED_FEE_BUDGET,
        })
    }

    pub fn withheld_claim_partial(&mut self) -> Result<[u8; 32]> {
        Ok(*self.taker.journal_mut()?.withheld_claim_partial.clone().ok_or_else(|| anyhow!("no partial"))?)
    }

    /// Tag 15's signature: the Maker aggregates the presignature from Stage B
    /// and the published partial, and completes it with its share.
    pub fn maker_claim_signature(&self, published_partial: [u8; 32]) -> Result<[u8; 64]> {
        let agreement = self.maker.agreement()?;
        let activated = self.maker.activated()?;
        activated.verify_published_taker_claim_partial(agreement, published_partial)?;
        let context = agreement.claim_session_descriptor().context()?;
        let t = activated.body().claim_transcript();
        let presignature = aggregate_adaptor_presignature(
            &context,
            t.maker_public_nonce(),
            t.taker_public_nonce(),
            activated.body().maker_claim_partial(),
            published_partial,
        )?;
        let signature = adapt_presignature(&context, presignature, self.maker.share()?.adaptor_scalar_big_endian())?;
        verify_final_signature(&context, signature)?;
        Ok(signature)
    }

    /// Tag 16's signature from Stage B and the Taker's share.
    pub fn taker_refund_signature(&self) -> Result<[u8; 64]> {
        let agreement = self.taker.agreement()?;
        let context = agreement.refund_session_descriptor().context()?;
        let signature = adapt_presignature(
            &context,
            self.taker.activated()?.body().refund_presignature(),
            self.taker.share()?.adaptor_scalar_big_endian(),
        )?;
        verify_final_signature(&context, signature)?;
        Ok(signature)
    }

    /// The Taker, from the claim signature read off the chain: extracts the
    /// Maker's share and rebuilds the shared Monero spend key.
    pub fn taker_recovers(&mut self, chain_signature: [u8; 64]) -> Result<ReconstructedMoneroSpendKey> {
        let context = self.taker.agreement()?.claim_session_descriptor().context()?;
        let presignature = self.taker.journal_mut()?.claim.presignature()?;
        let extracted = extract_adaptor_secret(&context, presignature, chain_signature)?;
        let agreement = self.taker.agreement()?;
        Ok(ReconstructedMoneroSpendKey::reconstruct(agreement.shared_address(), agreement.maker_proof(), self.taker.share()?, extracted)?)
    }

    pub fn maker_recovers(&mut self, chain_signature: [u8; 64]) -> Result<ReconstructedMoneroSpendKey> {
        let context = self.maker.agreement()?.refund_session_descriptor().context()?;
        let presignature = self.maker.journal_mut()?.refund.presignature()?;
        let extracted = extract_adaptor_secret(&context, presignature, chain_signature)?;
        let agreement = self.maker.agreement()?;
        Ok(ReconstructedMoneroSpendKey::reconstruct(agreement.shared_address(), agreement.taker_proof(), self.maker.share()?, extracted)?)
    }

    pub fn shared_spend_key(&self) -> Result<[u8; 32]> {
        Ok(self.maker.agreement()?.shared_address().public_spend_key())
    }

    /// Everything about this swap an observer could search the chain for.
    pub fn known_values(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let a = self.maker.agreement()?;
        let b = self.maker.activated()?;
        let lez = a.body().lez();
        Ok(vec![
            ("maker DLEQ transcript commitment".into(), lez.maker_dleq_transcript_commitment().to_vec()),
            ("taker DLEQ transcript commitment".into(), lez.taker_dleq_transcript_commitment().to_vec()),
            ("maker share point (Ed25519)".into(), a.maker_proof().ed25519_public_key().to_vec()),
            ("taker share point (Ed25519)".into(), a.taker_proof().ed25519_public_key().to_vec()),
            ("maker share point (secp256k1)".into(), a.maker_proof().secp256k1_public_key().to_vec()),
            ("taker share point (secp256k1)".into(), a.taker_proof().secp256k1_public_key().to_vec()),
            ("maker share scalar (BE)".into(), self.maker.share()?.adaptor_scalar_big_endian().to_vec()),
            ("taker share scalar (BE)".into(), self.taker.share()?.adaptor_scalar_big_endian().to_vec()),
            ("maker share scalar (LE)".into(), self.maker.durable.share.to_vec()),
            ("taker share scalar (LE)".into(), self.taker.durable.share.to_vec()),
            ("Monero shared public spend key".into(), a.shared_address().public_spend_key().to_vec()),
            ("Monero shared public view key".into(), a.shared_address().public_view_key().to_vec()),
            ("Monero private view key".into(), self.taker.durable.view.to_vec()),
            ("claim aggregate key".into(), self.plan.claim_key.to_vec()),
            ("refund aggregate key".into(), self.plan.refund_key.to_vec()),
            ("claim partial commitment".into(), b.body().claim_partial_commitment().to_vec()),
            ("Stage B commitment (terms hash)".into(), b.activation_commitment().to_vec()),
        ])
    }
}

// ------------------------------------------------ helpers

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"lez-xmr-swap-sdk-full-lifecycle-example\0")
        .chain_update(tag)
        .chain_update([0])
        .chain_update(data)
        .finalize()
        .into()
}

const fn role_tag(role: XmrRoleV1) -> &'static [u8] {
    match role {
        XmrRoleV1::Maker => b"maker",
        XmrRoleV1::Taker => b"taker",
    }
}

fn secp_secret(rng: &mut ChaCha20Rng) -> Zeroizing<[u8; 32]> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rng.fill_bytes(&mut *bytes);
        if SecretKey::from_slice(&*bytes).is_ok() {
            return bytes;
        }
    }
}

fn cross_curve_scalar(rng: &mut ChaCha20Rng) -> Zeroizing<[u8; 32]> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rng.fill_bytes(&mut *bytes);
        bytes[31] &= 0x0f;
        if CrossCurveScalar::from_monero_little_endian(*bytes).is_ok() {
            return bytes;
        }
    }
}

fn public_key(secret: &Zeroizing<[u8; 32]>) -> Result<[u8; 33]> {
    Ok(PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&**secret)?).serialize())
}

fn sign_commitment(key: &Zeroizing<[u8; 32]>, commitment: [u8; 32]) -> Result<[u8; 64]> {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &**key)?;
    Ok(secp.sign_schnorr_no_aux_rand(&SecpMessage::from_digest(commitment), &keypair).serialize())
}

/// A fresh swap id per run: every key the roles derive hangs off it, so no
/// key is reused across runs of the harness on one chain.
pub fn swap_id(index: u8, design: &str) -> [u8; 32] {
    let salt: [u8; 32] = rand::random();
    tagged_hash(format!("swap-id {design}").as_bytes(), &[&[index][..], &salt].concat())
}
