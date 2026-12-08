//! XMR/LEZ escrow as a RISC Zero guest, using the same risc0-zkvm and
//! (patched) curve25519-dalek as logos-execution-zone. One execution handles
//! one action, like one LEZ program invocation. It is not wired to the LEZ
//! program ABI (no account loading, no lee_core): see the README.

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ed25519_dalek::{Signature, VerifyingKey};
use risc0_zkvm::guest::env;
use xmr_lez_core::*;

fn parse_scalar(policy: &Policy, secret: &Bytes32) -> Result<Scalar, Reject> {
    if policy.canonical_scalar {
        Option::from(Scalar::from_canonical_bytes(*secret)).ok_or(Reject::NonCanonicalScalar)
    } else {
        Ok(Scalar::from_bytes_mod_order(*secret))
    }
}

/// Does `secret` open `point`?
fn check_secret(policy: &Policy, point: &Bytes32, secret: &Bytes32) -> Result<(), Reject> {
    let s = parse_scalar(policy, secret)?;
    let sb = EdwardsPoint::mul_base(&s);
    let ok = if policy.strict_compare {
        // Exact: the canonical encoding of s*B must be the stored bytes.
        sb.compress().0 == *point
    } else {
        let p = CompressedEdwardsY(*point).decompress().ok_or(Reject::BadPointEncoding)?;
        sb.mul_by_cofactor() == p.mul_by_cofactor()
    };
    if ok { Ok(()) } else { Err(Reject::WrongSecret) }
}

fn check_point(point: &Bytes32) -> Result<(), Reject> {
    let p = CompressedEdwardsY(*point).decompress().ok_or(Reject::BadPointEncoding)?;
    if p.compress().0 != *point {
        return Err(Reject::BadPointEncoding);
    }
    if !p.is_torsion_free() || p.is_small_order() {
        return Err(Reject::TorsionOrIdentityPoint);
    }
    Ok(())
}

fn check_pok(key: &Bytes32, sig: &Option<Sig>, msg: &[u8]) -> Result<(), Reject> {
    let sig = sig.ok_or(Reject::BadPok)?;
    let vk = VerifyingKey::from_bytes(key).map_err(|_| Reject::BadPok)?;
    vk.verify_strict(msg, &Signature::from_components(sig.r, sig.s)).map_err(|_| Reject::BadPok)
}

fn step(input: Input) -> Result<(Option<Escrow>, Effect), Reject> {
    let p = input.policy;
    let now = input.now;
    match (input.action, input.state) {
        (Action::Bench(b), _) => {
            match b {
                Bench::Noop => {}
                Bench::MulBase { secret } => {
                    let s = parse_scalar(&p, &secret)?;
                    let _ = core::hint::black_box(EdwardsPoint::mul_base(&s).compress());
                }
                Bench::StrictCheck { secret, point } => check_secret(&p, &point, &secret)?,
                Bench::PointCheck { point } => check_point(&point)?,
                Bench::VerifyPok { key, sig, msg } => check_pok(&key, &Some(sig), &msg)?,
            }
            Ok((None, Effect::None))
        }
        (Action::Lock { taker_key, maker_key, taker_pok, maker_pok, amount, t0, t1 }, None) => {
            if input.caller != Caller::Taker {
                return Err(Reject::NotAuthorized);
            }
            if !(now < t0 && t0 < t1) {
                return Err(Reject::BadTimelocks);
            }
            if p.check_points_at_lock {
                check_point(&taker_key)?;
                check_point(&maker_key)?;
            }
            if p.pok_at_lock {
                let msg = pok_message(&taker_key, &maker_key, amount, t0, t1);
                check_pok(&taker_key, &taker_pok, &msg)?;
                check_pok(&maker_key, &maker_pok, &msg)?;
            }
            let e = Escrow { taker_key, maker_key, amount, t0, t1, stage: Stage::Pending, revealed: None };
            Ok((Some(e), Effect::None))
        }
        (Action::SetReady, Some(mut e)) => {
            if input.caller != Caller::Taker {
                return Err(Reject::NotAuthorized);
            }
            if e.stage != Stage::Pending || now >= e.t0 {
                return Err(Reject::WrongStage);
            }
            e.stage = Stage::Ready;
            Ok((Some(e), Effect::None))
        }
        (Action::Claim { secret }, Some(mut e)) => {
            // Anyone may submit the claim; the payout always goes to the maker,
            // so a copied secret cannot redirect it.
            if !matches!(e.stage, Stage::Pending | Stage::Ready) {
                return Err(Reject::WrongStage);
            }
            if e.stage != Stage::Ready && now < e.t0 {
                return Err(Reject::TooEarly);
            }
            if now >= e.t1 {
                return Err(Reject::TooLate);
            }
            check_secret(&p, &e.maker_key, &secret)?;
            e.stage = Stage::Claimed;
            e.revealed = Some(secret);
            Ok((Some(e.clone()), Effect::PayMaker(e.amount)))
        }
        (Action::Refund { secret }, Some(mut e)) => {
            if !matches!(e.stage, Stage::Pending | Stage::Ready) {
                return Err(Reject::WrongStage);
            }
            let early = e.stage == Stage::Pending && now < e.t0;
            if !(early || now >= e.t1) {
                return Err(Reject::TooEarly);
            }
            // Every refund path needs s_T, or the maker could never recover its XMR.
            check_secret(&p, &e.taker_key, &secret)?;
            e.stage = Stage::Refunded;
            e.revealed = Some(secret);
            Ok((Some(e.clone()), Effect::PayTaker(e.amount)))
        }
        _ => Err(Reject::WrongStage),
    }
}

fn main() {
    let input: Input = env::read();
    let out = Output { result: step(input) };
    env::commit(&out);
}
