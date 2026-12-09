//! Design B: the escrow checks the revealed Ed25519 share itself. No
//! adaptor signatures, no aggregate accounts, no cross-curve proof.
//!
//! Off chain each side gives the other its share point and an Ed25519
//! signature made with the share over the swap's terms; the other side
//! checks the encoding, that the point is torsion-free and not the identity,
//! and the signature. The escrow stores only digests of the two points.

use std::collections::BTreeMap;
use std::time::Instant;

use anyhow::{Result, ensure};
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT, edwards::CompressedEdwardsY, scalar::Scalar, traits::IsIdentity,
};
use ed25519_dalek::{Signature, VerifyingKey, hazmat::ExpandedSecretKey};
use lee::{
    AccountId, Actor, Authority, FeeDeclaration, PublicAccountEvidence,
    public_transaction::Message as TransactionMessage,
};
use lee_core::account::Nonce;
use lez_escrow_b::{
    ESCROW_GAS_LIMIT, Message, PrivateEscrowKeys, authorization_actor, escrow_account_id, escrow_seed,
    max_fee_for, xmr_share_digest,
};
use rand::rngs::OsRng;
use sha2::{Digest as _, Sha512};

/// Gas limit declared for the two endings that do a scalar multiplication
/// in the guest; the fee charged is the cycles used.
pub const SCALAR_ENDING_GAS_LIMIT: u64 = 2_000_000;

pub const fn role_fee(payer: AccountId, gas_limit: u64) -> FeeDeclaration {
    FeeDeclaration::new(payer, gas_limit, 0, max_fee_for(gas_limit))
}

pub struct Share {
    pub scalar: Scalar,
    pub point: [u8; 32],
    /// Ed25519 signature made with the share over the swap's terms: a proof
    /// of knowledge bound to this swap.
    pub pok: [u8; 64],
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct SetupStats {
    pub make_share_us: Vec<u128>,
    /// Canonical encoding, torsion-free, not identity, signature.
    pub check_share_us: Vec<u128>,
    pub round_bytes: Vec<(String, usize)>,
}

/// What the proof of knowledge signs: the swap's terms.
pub fn pok_message(swap_id: &[u8; 32], role: &[u8], terms: &[u8]) -> Vec<u8> {
    [b"lez-xmr.scalar-reveal.share-pok.v1\0".as_slice(), swap_id, role, terms].concat()
}

pub fn make_share(message: &[u8]) -> Share {
    let scalar = Scalar::random(&mut OsRng);
    sign_with(scalar, message)
}

fn sign_with(scalar: Scalar, message: &[u8]) -> Share {
    let point = (scalar * ED25519_BASEPOINT_POINT).compress().to_bytes();
    // Deterministic nonce prefix from the scalar, as an expanded key would carry.
    let prefix: [u8; 32] = Sha512::new()
        .chain_update(b"pok-nonce")
        .chain_update(scalar.as_bytes())
        .finalize()[..32]
        .try_into()
        .expect("32 bytes");
    let esk = ExpandedSecretKey { scalar, hash_prefix: prefix };
    let vk = VerifyingKey::from(&esk);
    let pok = ed25519_dalek::hazmat::raw_sign::<Sha512>(&esk, message, &vk).to_bytes();
    Share { scalar, point, pok }
}

/// The counterparty's check of a share point before it locks.
pub fn check_share(point: &[u8; 32], pok: &[u8; 64], message: &[u8]) -> Result<()> {
    let compressed = CompressedEdwardsY(*point);
    let decoded = compressed.decompress().ok_or_else(|| anyhow::anyhow!("not a point"))?;
    ensure!(decoded.compress() == compressed, "non-canonical encoding");
    ensure!(!decoded.is_identity(), "identity");
    ensure!(decoded.is_torsion_free(), "torsion component");
    let vk = VerifyingKey::from_bytes(point)?;
    vk.verify_strict(message, &Signature::from_bytes(pok))?;
    Ok(())
}

pub struct BSwap {
    pub swap_id: [u8; 32],
    pub maker: Share,
    pub taker: Share,
    pub stats: SetupStats,
}

/// Off-chain setup: two messages, one each way (share point and proof of
/// knowledge), each checked by the receiver. The terms themselves are
/// negotiated as in A and not counted.
pub fn agree(swap_id: [u8; 32], terms: &[u8]) -> Result<BSwap> {
    let mut stats = SetupStats::default();
    let t0 = Instant::now();
    let maker = make_share(&pok_message(&swap_id, b"maker", terms));
    stats.make_share_us.push(t0.elapsed().as_micros());
    let t0 = Instant::now();
    let taker = make_share(&pok_message(&swap_id, b"taker", terms));
    stats.make_share_us.push(t0.elapsed().as_micros());
    let t0 = Instant::now();
    check_share(&maker.point, &maker.pok, &pok_message(&swap_id, b"maker", terms))?;
    stats.check_share_us.push(t0.elapsed().as_micros());
    let t0 = Instant::now();
    check_share(&taker.point, &taker.pok, &pok_message(&swap_id, b"taker", terms))?;
    stats.check_share_us.push(t0.elapsed().as_micros());
    stats.round_bytes.push(("taker to maker: point, proof of knowledge".into(), 32 + 64));
    stats.round_bytes.push(("maker to taker: point, proof of knowledge".into(), 32 + 64));
    Ok(BSwap { swap_id, maker, taker, stats })
}

impl BSwap {
    pub fn maker_digest(&self) -> [u8; 32] {
        xmr_share_digest(&self.maker.point)
    }
    pub fn taker_digest(&self) -> [u8; 32] {
        xmr_share_digest(&self.taker.point)
    }
    /// The shared Monero public spend key.
    pub fn shared_spend_key(&self) -> [u8; 32] {
        let m = CompressedEdwardsY(self.maker.point).decompress().expect("checked");
        let t = CompressedEdwardsY(self.taker.point).decompress().expect("checked");
        (m + t).compress().to_bytes()
    }
    /// A side that learnt the other's scalar from the chain: check it and
    /// rebuild the full spend key.
    pub fn recover(&self, revealed: [u8; 32], other_point: [u8; 32], own: Scalar) -> Result<[u8; 32]> {
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(revealed))
            .ok_or_else(|| anyhow::anyhow!("non-canonical revealed scalar"))?;
        ensure!((s * ED25519_BASEPOINT_POINT).compress().to_bytes() == other_point, "revealed scalar does not open the point");
        let key = s + own;
        ensure!((key * ED25519_BASEPOINT_POINT).compress().to_bytes() == self.shared_spend_key(), "spend key mismatch");
        Ok(key.to_bytes())
    }

    pub fn initialize(
        &self,
        terms_hash: [u8; 32],
        depositor: AccountId,
        claimant: AccountId,
        amount: u128,
        refund_at: u64,
        punish_at: u64,
        private_escrow: Option<PrivateEscrowKeys>,
    ) -> Message {
        Message::InitializeNativeXmrScalar {
            swap_id: self.swap_id,
            terms_hash,
            maker_share_digest: self.maker_digest(),
            taker_share_digest: self.taker_digest(),
            depositor,
            claimant,
            amount,
            refund_at,
            punish_at,
            private_escrow,
        }
    }

    pub fn known_values(&self) -> Vec<(String, Vec<u8>)> {
        vec![
            ("maker share point (Ed25519)".into(), self.maker.point.to_vec()),
            ("taker share point (Ed25519)".into(), self.taker.point.to_vec()),
            ("maker share digest".into(), self.maker_digest().to_vec()),
            ("taker share digest".into(), self.taker_digest().to_vec()),
            ("maker share scalar (LE)".into(), self.maker.scalar.to_bytes().to_vec()),
            ("taker share scalar (LE)".into(), self.taker.scalar.to_bytes().to_vec()),
            ("maker share PoK".into(), self.maker.pok.to_vec()),
            ("taker share PoK".into(), self.taker.pok.to_vec()),
            ("Monero shared public spend key".into(), self.shared_spend_key().to_vec()),
        ]
    }
}

/// B's escrow transactions on a public escrow, in the shapes of A's.
#[derive(Debug, Clone, Copy)]
pub struct EscrowAddress {
    pub program: AccountId,
    pub swap_id: [u8; 32],
}

impl EscrowAddress {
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
        PublicAccountEvidence::Pda { program: self.program, seed: escrow_seed(&self.swap_id) }
    }
    fn message(&self, message: &Message, actors: Vec<(Actor, Authority)>, signer: AccountId, nonce: u128, gas: u64) -> TransactionMessage {
        TransactionMessage::new(
            self.actor(),
            borsh::to_vec(message).expect("serializes"),
            actors,
            BTreeMap::from([(signer, Nonce(nonce))]),
            Some(role_fee(signer, gas)),
            vec![self.evidence()],
        )
    }
    pub fn initialize(&self, message: &Message, depositor: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            message,
            vec![(self.actor(), Authority::None), (authorization_actor(depositor, self.program), Authority::Signer)],
            depositor,
            nonce,
            ESCROW_GAS_LIMIT,
        )
    }
    pub fn fund(&self, depositor: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            &Message::FundNative { swap_id: self.swap_id },
            vec![
                (self.actor(), Authority::None),
                (Actor::native_balance(depositor), Authority::Signer),
                (self.custody_actor(), Authority::None),
            ],
            depositor,
            nonce,
            ESCROW_GAS_LIMIT,
        )
    }
    pub fn authorize(&self, depositor: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            &Message::AuthorizeNativeXmrScalarClaim { swap_id: self.swap_id },
            vec![(self.actor(), Authority::None), (authorization_actor(depositor, self.program), Authority::Signer)],
            depositor,
            nonce,
            ESCROW_GAS_LIMIT,
        )
    }
    /// Claim or refund: the submitter pays the fee and is the recipient; the
    /// program asks for no signature, only the scalar.
    pub fn ending(&self, message: &Message, submitter: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            message,
            vec![
                (self.actor(), Authority::None),
                (self.custody_actor(), Authority::None),
                (Actor::native_balance(submitter), Authority::None),
            ],
            submitter,
            nonce,
            SCALAR_ENDING_GAS_LIMIT,
        )
    }
    pub fn punish(&self, claimant: AccountId, nonce: u128) -> TransactionMessage {
        self.message(
            &Message::PunishNativeXmr { swap_id: self.swap_id },
            vec![
                (self.actor(), Authority::None),
                (authorization_actor(claimant, self.program), Authority::Signer),
                (self.custody_actor(), Authority::None),
                (Actor::native_balance(claimant), Authority::None),
            ],
            claimant,
            nonce,
            ESCROW_GAS_LIMIT,
        )
    }
}
