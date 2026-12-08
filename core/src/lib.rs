//! Types shared by the escrow guest and the host harness.
//!
//! The escrow models the RFP-003 XMR/LEZ pair (AthanorLabs shape): the taker
//! holds LEZ and locks first; the maker holds XMR and locks it to the joint
//! Monero spend key `S_T + S_M` second. The maker claims the LEZ by revealing
//! `s_M` (so the taker can then sweep the XMR); the taker refunds by revealing
//! `s_T` (so the maker can sweep its XMR back). The guest checks each revealed
//! scalar against the stored ed25519 point itself, so no cross-curve proof is
//! involved anywhere.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

pub type Bytes32 = [u8; 32];

/// Which checks the escrow program performs. The host runs every scenario
/// under several policies to show which check does which job.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Reject scalar encodings that are not reduced mod l.
    pub canonical_scalar: bool,
    /// Compare `s*B` with the stored point exactly (compressed bytes). When
    /// false the program compares `8*s*B == 8*S`, a plausible mistake that
    /// ignores the torsion component.
    pub strict_compare: bool,
    /// At lock: each key share must be a canonical encoding of a torsion-free,
    /// non-identity point.
    pub check_points_at_lock: bool,
    /// At lock: each key share must come with an Ed25519 signature (a Schnorr
    /// proof of knowledge of its discrete log) over the swap parameters.
    pub pok_at_lock: bool,
}

impl Policy {
    pub const NAIVE: Policy =
        Policy { canonical_scalar: false, strict_compare: false, check_points_at_lock: false, pok_at_lock: false };
    pub const STRICT_ONLY: Policy =
        Policy { canonical_scalar: true, strict_compare: true, check_points_at_lock: false, pok_at_lock: false };
    pub const HARDENED: Policy =
        Policy { canonical_scalar: true, strict_compare: true, check_points_at_lock: true, pok_at_lock: true };
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Pending,
    Ready,
    Claimed,
    Refunded,
}

/// The escrow account's public state. `revealed` is written on claim and on
/// refund so the scalar is part of the public account state, not only of the
/// instruction.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Escrow {
    pub taker_key: Bytes32,
    pub maker_key: Bytes32,
    pub amount: u64,
    pub t0: u64,
    pub t1: u64,
    pub stage: Stage,
    pub revealed: Option<Bytes32>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sig {
    pub r: Bytes32,
    pub s: Bytes32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Lock { taker_key: Bytes32, maker_key: Bytes32, taker_pok: Option<Sig>, maker_pok: Option<Sig>, amount: u64, t0: u64, t1: u64 },
    SetReady,
    Claim { secret: Bytes32 },
    Refund { secret: Bytes32 },
    Bench(Bench),
}

/// Single operations, for cycle measurements.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Bench {
    Noop,
    /// `Scalar::from_canonical_bytes` + `EdwardsPoint::mul_base` only.
    MulBase { secret: Bytes32 },
    /// The full strict check the HARDENED claim does.
    StrictCheck { secret: Bytes32, point: Bytes32 },
    /// Decompress, canonical encoding and torsion-free check on one point.
    PointCheck { point: Bytes32 },
    /// One Ed25519 `verify_strict`.
    VerifyPok { key: Bytes32, sig: Sig, msg: Vec<u8> },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Taker,
    Maker,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Input {
    pub policy: Policy,
    pub state: Option<Escrow>,
    pub caller: Caller,
    pub now: u64,
    pub action: Action,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    PayMaker(u64),
    PayTaker(u64),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    BadPointEncoding,
    TorsionOrIdentityPoint,
    BadPok,
    NonCanonicalScalar,
    WrongSecret,
    NotAuthorized,
    WrongStage,
    TooEarly,
    TooLate,
    BadTimelocks,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Output {
    pub result: Result<(Option<Escrow>, Effect), Reject>,
}

/// What each key share's proof of knowledge signs: binds it to this swap so
/// it cannot be replayed into another escrow.
pub fn pok_message(taker_key: &Bytes32, maker_key: &Bytes32, amount: u64, t0: u64, t1: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(96);
    m.extend_from_slice(b"xmr-lez-swap/pok/v1");
    m.extend_from_slice(taker_key);
    m.extend_from_slice(maker_key);
    m.extend_from_slice(&amount.to_le_bytes());
    m.extend_from_slice(&t0.to_le_bytes());
    m.extend_from_slice(&t1.to_le_bytes());
    m
}
