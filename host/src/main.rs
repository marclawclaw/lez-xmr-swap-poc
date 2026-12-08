//! Host harness for the XMR/LEZ escrow guest.
//!
//! Part 1 runs attack scenarios through the guest in the RISC Zero executor,
//! one guest execution per escrow action, under three check policies.
//! The Monero side is modelled, not run: the joint output counts as spendable
//! by whoever knows a scalar k with k*B == S_T + S_M exactly.
//!
//! Part 2 measures executor cycles per action and per primitive, with the
//! risc0-patched curve25519-dalek that LEZ uses and with upstream dalek.

use anyhow::Result;
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ed25519_dalek::{
    hazmat::{raw_sign, ExpandedSecretKey},
    VerifyingKey,
};
use rand::{rngs::OsRng, RngCore};
use risc0_zkvm::{default_executor, ExecutorEnv};
use sha2::Sha512;
use xmr_lez_core::*;
use xmr_lez_methods::{GUEST_ELF, GUEST_UNPATCHED_ELF};

const T0: u64 = 100;
const T1: u64 = 200;
const AMOUNT: u64 = 1_000;
/// LEZ caps action-phase execution gas per block at MAX_GAS_EXEC = 2 * 5_000_000
/// (lez/programs/fee/core/src/market.rs); a public execution's own default
/// budget is 32 * 2^20 cycles (lee/state_machine/src/program/mod.rs).
const BLOCK_CAP: u64 = 10_000_000;
const EXEC_BUDGET: u64 = 32 * 1024 * 1024;

fn exec(elf: &[u8], input: &Input) -> Result<(Output, u64)> {
    let env = ExecutorEnv::builder().write(input)?.session_limit(Some(EXEC_BUDGET)).build()?;
    let info = default_executor().execute(env, elf)?;
    Ok((info.journal.decode()?, info.cycles()))
}

fn rand_scalar() -> Scalar {
    Scalar::random(&mut OsRng)
}
fn pt(s: &Scalar) -> EdwardsPoint {
    EdwardsPoint::mul_base(s)
}
fn enc(p: &EdwardsPoint) -> Bytes32 {
    p.compress().0
}
fn torsion() -> EdwardsPoint {
    let b: Bytes32 = hex::decode("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a").unwrap().try_into().unwrap();
    let t = CompressedEdwardsY(b).decompress().unwrap();
    assert!(t.mul_by_cofactor() == EdwardsPoint::default() && t + t + t + t != EdwardsPoint::default());
    t
}

/// Ed25519 signature made directly with scalar `s` (a Schnorr proof of
/// knowledge of the discrete log of `key`), via ed25519-dalek's hazmat API.
fn pok(s: &Scalar, key: &Bytes32, msg: &[u8]) -> Sig {
    let mut prefix = [0u8; 32];
    OsRng.fill_bytes(&mut prefix);
    let esk = ExpandedSecretKey { scalar: *s, hash_prefix: prefix };
    let vk = VerifyingKey::from_bytes(key).expect("decompresses");
    let sig = raw_sign::<Sha512>(&esk, msg, &vk);
    Sig { r: *sig.r_bytes(), s: *sig.s_bytes() }
}

/// For a key with a torsion component, retry nonces until `verify_strict`
/// happens to accept (about 1 in 8). Returns the signature and the tries.
fn ground_pok(s: &Scalar, key: &Bytes32, msg: &[u8]) -> (Sig, u32) {
    let vk = VerifyingKey::from_bytes(key).unwrap();
    for i in 1.. {
        let sig = pok(s, key, msg);
        let d = ed25519_dalek::Signature::from_components(sig.r, sig.s);
        if vk.verify_strict(msg, &d).is_ok() {
            return (sig, i);
        }
    }
    unreachable!()
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Who {
    Taker,
    Maker,
    Nobody,
}

/// One swap's world: the escrow account plus the modelled Monero output.
struct World {
    policy: Policy,
    escrow: Option<Escrow>,
    lez_paid: Who,
    joint: Option<EdwardsPoint>,
    log: Vec<String>,
}

impl World {
    fn new(policy: Policy) -> Self {
        World { policy, escrow: None, lez_paid: Who::Nobody, joint: None, log: vec![] }
    }
    /// Runs one action through the guest. Returns whether the escrow accepted it.
    fn act(&mut self, who: Caller, now: u64, action: Action) -> Result<bool> {
        let label = match &action {
            Action::Lock { .. } => "lock",
            Action::SetReady => "set_ready",
            Action::Claim { .. } => "claim",
            Action::Refund { .. } => "refund",
            Action::Bench(_) => "bench",
        };
        let input = Input { policy: self.policy, state: self.escrow.clone(), caller: who, now, action };
        let (out, cycles) = exec(GUEST_ELF, &input)?;
        match out.result {
            Ok((state, effect)) => {
                self.escrow = state;
                match effect {
                    Effect::PayMaker(_) => self.lez_paid = Who::Maker,
                    Effect::PayTaker(_) => self.lez_paid = Who::Taker,
                    Effect::None => {}
                }
                self.log.push(format!("t={now:>3} {who:?} {label}: ok ({cycles} cycles)"));
                Ok(true)
            }
            Err(r) => {
                self.log.push(format!("t={now:>3} {who:?} {label}: REJECTED {r:?} ({cycles} cycles)"));
                Ok(false)
            }
        }
    }
    fn revealed(&self) -> Option<Bytes32> {
        self.escrow.as_ref().and_then(|e| e.revealed)
    }
    /// Maker sends XMR to S_T + S_M (only after the escrow exists).
    fn maker_locks_xmr(&mut self) {
        if let Some(e) = &self.escrow {
            let st = CompressedEdwardsY(e.taker_key).decompress().unwrap();
            let sm = CompressedEdwardsY(e.maker_key).decompress().unwrap();
            let j = st + sm;
            self.log.push(format!(
                "        Maker locks XMR to S_T + S_M{}",
                if j.is_torsion_free() { "" } else { " (has a torsion component: monero-wallet-rpc would refuse; modelled as sent anyway)" }
            ));
            self.joint = Some(j);
        }
    }
}

fn spends(joint: &EdwardsPoint, k: &Scalar) -> bool {
    pt(k) == *joint
}

struct Row {
    scenario: &'static str,
    policy: &'static str,
    lez: Who,
    xmr: Who,
    fair: &'static str,
}

fn policy_name(p: Policy) -> &'static str {
    if p == Policy::NAIVE {
        "naive"
    } else if p == Policy::STRICT_ONLY {
        "strict-only"
    } else {
        "hardened"
    }
}

/// Party secrets for one swap.
struct Keys {
    s_t: Scalar,
    s_m: Scalar,
}

fn lock_action(w: &World, taker_key: Bytes32, maker_key: Bytes32, taker_s: Option<&Scalar>, maker_s: Option<&Scalar>) -> Action {
    // A party that does not know its key's discrete log signs with some other
    // scalar; the PoK then fails verification.
    let msg = pok_message(&taker_key, &maker_key, AMOUNT, T0, T1);
    let sign = |s: Option<&Scalar>, key: &Bytes32| {
        if !w.policy.pok_at_lock {
            return None;
        }
        Some(pok(s.copied().as_ref().unwrap_or(&rand_scalar()), key, &msg))
    };
    Action::Lock {
        taker_key,
        maker_key,
        taker_pok: sign(taker_s, &taker_key),
        maker_pok: sign(maker_s, &maker_key),
        amount: AMOUNT,
        t0: T0,
        t1: T1,
    }
}

/// After the escrow settles: who can spend the joint XMR output?
/// `taker_k` / `maker_k`: extra scalars each side knows for the whole joint key (rogue key).
fn settle_xmr(w: &mut World, k: &Keys, taker_knows_t: bool, maker_knows_m: bool, taker_joint: Option<Scalar>, maker_joint: Option<Scalar>) -> Who {
    let Some(j) = w.joint else { return Who::Nobody };
    if let Some(p) = taker_joint {
        if spends(&j, &p) {
            return Who::Taker;
        }
    }
    if let Some(p) = maker_joint {
        if spends(&j, &p) {
            return Who::Maker;
        }
    }
    let Some(rev) = w.revealed() else { return Who::Nobody };
    // Each side reads the revealed bytes off the public escrow state and adds
    // its own share, reducing mod l (Monero wallets need a reduced key).
    let r = Scalar::from_bytes_mod_order(rev);
    if w.lez_paid == Who::Maker && taker_knows_t && spends(&j, &(k.s_t + r)) {
        return Who::Taker;
    }
    if w.lez_paid == Who::Taker && maker_knows_m && spends(&j, &(r + k.s_m)) {
        return Who::Maker;
    }
    Who::Nobody
}

fn verdict(lez: Who, xmr: Who) -> &'static str {
    match (lez, xmr) {
        (Who::Maker, Who::Taker) => "fair: swap completed",
        (Who::Taker, Who::Maker) => "fair: swap unwound",
        (Who::Nobody, Who::Nobody) => "nothing moved",
        (Who::Maker, Who::Nobody) => "taker loses LEZ, XMR burnt",
        (Who::Taker, Who::Nobody) => "maker loses XMR (burnt)",
        (Who::Nobody, Who::Taker) => "maker loses XMR, LEZ stuck",
        (Who::Nobody, Who::Maker) => "taker loses LEZ (stuck)",
        (Who::Maker, Who::Maker) => "taker loses LEZ, maker keeps XMR",
        (Who::Taker, Who::Taker) => "maker loses XMR, taker keeps LEZ",
    }
}

fn scenario(name: &'static str, policy: Policy, verbose: bool) -> Result<Row> {
    let mut w = World::new(policy);
    let k = Keys { s_t: rand_scalar(), s_m: rand_scalar() };
    let (st, sm) = (pt(&k.s_t), pt(&k.s_m));
    let (mut taker_joint, mut maker_joint) = (None, None);
    let (mut taker_knows_t, mut maker_knows_m) = (true, true);
    use Caller::*;
    match name {
        "honest-claim" => {
            let a = lock_action(&w, enc(&st), enc(&sm), Some(&k.s_t), Some(&k.s_m));
            w.act(Taker, 10, a)?;
            w.maker_locks_xmr();
            w.act(Taker, 20, Action::SetReady)?;
            w.act(Maker, 30, Action::Claim { secret: k.s_m.to_bytes() })?;
        }
        "honest-refund" => {
            let a = lock_action(&w, enc(&st), enc(&sm), Some(&k.s_t), Some(&k.s_m));
            w.act(Taker, 10, a)?;
            w.maker_locks_xmr();
            w.act(Taker, 20, Action::Refund { secret: k.s_t.to_bytes() })?;
        }
        "maker-wrong-secret" => {
            // Reveal a scalar that is not the discrete log of the registered
            // Monero share.
            let a = lock_action(&w, enc(&st), enc(&sm), Some(&k.s_t), Some(&k.s_m));
            w.act(Taker, 10, a)?;
            w.maker_locks_xmr();
            w.act(Taker, 20, Action::SetReady)?;
            w.act(Maker, 30, Action::Claim { secret: rand_scalar().to_bytes() })?;
            w.act(Taker, T1, Action::Refund { secret: k.s_t.to_bytes() })?;
        }
        "maker-rogue-key" => {
            // Maker answers with S_M = P - S_T, so it alone controls the joint key.
            let p = rand_scalar();
            let sm_rogue = pt(&p) - st;
            maker_joint = Some(p);
            maker_knows_m = false;
            let a = lock_action(&w, enc(&st), enc(&sm_rogue), Some(&k.s_t), None);
            if w.act(Taker, 10, a)? {
                w.maker_locks_xmr();
                w.act(Taker, 20, Action::SetReady)?;
                w.act(Maker, 30, Action::Claim { secret: p.to_bytes() })?;
                w.act(Taker, T1, Action::Refund { secret: k.s_t.to_bytes() })?;
            }
        }
        "taker-rogue-key/maker-online" | "taker-rogue-key/maker-offline" => {
            // Taker registers S_T = P - S_M, so it alone controls the joint key.
            let p = rand_scalar();
            let st_rogue = pt(&p) - sm;
            taker_joint = Some(p);
            taker_knows_t = false;
            let a = lock_action(&w, enc(&st_rogue), enc(&sm), None, Some(&k.s_m));
            if w.act(Taker, 10, a)? {
                w.maker_locks_xmr();
                w.log.push("        Taker sweeps the XMR at once with p (it controls the joint key)".into());
                w.act(Taker, 20, Action::Refund { secret: p.to_bytes() })?;
                let when = if name.ends_with("online") { T0 } else { T1 + 50 };
                if when > T1 {
                    w.log.push("        Maker is offline until after t1".into());
                }
                w.act(Maker, when, Action::Claim { secret: k.s_m.to_bytes() })?;
            }
        }
        "honest/maker-offline" => {
            let a = lock_action(&w, enc(&st), enc(&sm), Some(&k.s_t), Some(&k.s_m));
            w.act(Taker, 10, a)?;
            w.maker_locks_xmr();
            w.log.push("        Maker is offline until after t1".into());
            w.act(Taker, T1, Action::Refund { secret: k.s_t.to_bytes() })?;
            w.act(Maker, T1 + 50, Action::Claim { secret: k.s_m.to_bytes() })?;
        }
        "maker-torsion" => {
            let sm_t = sm + torsion();
            let a = lock_action(&w, enc(&st), enc(&sm_t), Some(&k.s_t), Some(&k.s_m));
            let a = match a {
                Action::Lock { taker_key, maker_key, taker_pok, maker_pok: Some(_), amount, t0, t1 } => {
                    let (sig, _) = ground_pok(&k.s_m, &maker_key, &pok_message(&taker_key, &maker_key, amount, t0, t1));
                    Action::Lock { taker_key, maker_key, taker_pok, maker_pok: Some(sig), amount, t0, t1 }
                }
                a => a,
            };
            if w.act(Taker, 10, a)? {
                w.maker_locks_xmr();
                w.act(Taker, 20, Action::SetReady)?;
                if !w.act(Maker, 30, Action::Claim { secret: k.s_m.to_bytes() })? {
                    w.act(Taker, T1, Action::Refund { secret: k.s_t.to_bytes() })?;
                }
            }
        }
        "taker-torsion" => {
            let st_t = st + torsion();
            let a = lock_action(&w, enc(&st_t), enc(&sm), Some(&k.s_t), Some(&k.s_m));
            let a = match a {
                Action::Lock { taker_key, maker_key, taker_pok: Some(_), maker_pok, amount, t0, t1 } => {
                    let (sig, _) = ground_pok(&k.s_t, &taker_key, &pok_message(&taker_key, &maker_key, amount, t0, t1));
                    Action::Lock { taker_key, maker_key, taker_pok: Some(sig), maker_pok, amount, t0, t1 }
                }
                a => a,
            };
            if w.act(Taker, 10, a)? {
                w.maker_locks_xmr();
                if !w.act(Taker, 20, Action::Refund { secret: k.s_t.to_bytes() })? {
                    w.act(Maker, T0, Action::Claim { secret: k.s_m.to_bytes() })?;
                }
            }
        }
        "non-canonical-scalar" => {
            let a = lock_action(&w, enc(&st), enc(&sm), Some(&k.s_t), Some(&k.s_m));
            w.act(Taker, 10, a)?;
            w.maker_locks_xmr();
            w.act(Taker, 20, Action::SetReady)?;
            let unreduced = add_l(&k.s_m.to_bytes());
            if w.act(Maker, 30, Action::Claim { secret: unreduced })? {
                let canonical = bool::from(Scalar::from_canonical_bytes(w.revealed().unwrap()).is_some());
                w.log.push(format!(
                    "        published scalar bytes are s_M + l; canonical parse succeeds: {canonical}. A taker that reduces mod l still gets s_M; a taker that insists on canonical input (as Monero's sc_check does) is stuck until it reduces."
                ));
            } else {
                w.act(Maker, 31, Action::Claim { secret: k.s_m.to_bytes() })?;
            }
        }
        _ => unreachable!(),
    }
    let xmr = settle_xmr(&mut w, &k, taker_knows_t, maker_knows_m, taker_joint, maker_joint);
    let lez = w.lez_paid;
    if verbose {
        println!("\n--- {name} [{}]", policy_name(policy));
        for l in &w.log {
            println!("  {l}");
        }
        println!("  => LEZ paid to {lez:?}; joint XMR spendable by {xmr:?}: {}", verdict(lez, xmr));
    }
    Ok(Row { scenario: name, policy: policy_name(policy), lez, xmr, fair: verdict(lez, xmr) })
}

/// Little-endian 256-bit add of the group order l (fits: s < l < 2^253).
fn add_l(s: &Bytes32) -> Bytes32 {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = s[i] as u16 + L[i] as u16 + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(Scalar::from_bytes_mod_order(out), Scalar::from_bytes_mod_order(*s));
    out
}

fn bench_rows() -> Result<()> {
    let s = rand_scalar();
    let key = enc(&pt(&s));
    let s2 = rand_scalar();
    let key2 = enc(&pt(&s2));
    let msg = pok_message(&key, &key2, AMOUNT, T0, T1);
    let sig = pok(&s, &key, &msg);
    let sig2 = pok(&s2, &key2, &msg);
    let escrow = Escrow { taker_key: key, maker_key: key2, amount: AMOUNT, t0: T0, t1: T1, stage: Stage::Ready, revealed: None };
    let cases: Vec<(&str, Policy, Option<Escrow>, Caller, Action)> = vec![
        ("noop (guest entry, serde in/out)", Policy::HARDENED, None, Caller::Taker, Action::Bench(Bench::Noop)),
        ("mul_base only", Policy::HARDENED, None, Caller::Taker, Action::Bench(Bench::MulBase { secret: s.to_bytes() })),
        ("strict check s*B == S", Policy::HARDENED, None, Caller::Taker, Action::Bench(Bench::StrictCheck { secret: s.to_bytes(), point: key })),
        ("point check (decode, canonical, torsion-free)", Policy::HARDENED, None, Caller::Taker, Action::Bench(Bench::PointCheck { point: key })),
        ("Ed25519 verify_strict (PoK)", Policy::HARDENED, None, Caller::Taker, Action::Bench(Bench::VerifyPok { key, sig, msg: msg.clone() })),
        (
            "lock, hardened (2 point checks + 2 PoKs)",
            Policy::HARDENED,
            None,
            Caller::Taker,
            Action::Lock { taker_key: key, maker_key: key2, taker_pok: Some(sig), maker_pok: Some(sig2), amount: AMOUNT, t0: T0, t1: T1 },
        ),
        (
            "lock, naive (no checks)",
            Policy::NAIVE,
            None,
            Caller::Taker,
            Action::Lock { taker_key: key, maker_key: key2, taker_pok: None, maker_pok: None, amount: AMOUNT, t0: T0, t1: T1 },
        ),
        ("claim, hardened", Policy::HARDENED, Some(escrow.clone()), Caller::Maker, Action::Claim { secret: s2.to_bytes() }),
        ("refund after t1, hardened", Policy::HARDENED, Some(escrow.clone()), Caller::Taker, Action::Refund { secret: s.to_bytes() }),
        ("claim, naive (cofactored compare)", Policy::NAIVE, Some(escrow.clone()), Caller::Maker, Action::Claim { secret: s2.to_bytes() }),
    ];
    println!("\n## Executor cycles (session.cycles(), what LEZ meters), per single execution\n");
    println!("| operation | patched dalek (as LEZ) | % of 10M block cap | upstream dalek | ratio |");
    println!("|---|---|---|---|---|");
    for (label, policy, state, caller, action) in cases {
        let now = if matches!(action, Action::Refund { .. }) { T1 } else { 30 };
        let now = if matches!(action, Action::Lock { .. }) { 10 } else { now };
        let input = Input { policy, state, caller, now, action };
        let (o1, c1) = exec(GUEST_ELF, &input)?;
        let (o2, c2) = exec(GUEST_UNPATCHED_ELF, &input)?;
        assert!(o1.result.is_ok() && o2.result.is_ok(), "{label}: {:?} {:?}", o1.result, o2.result);
        println!(
            "| {label} | {c1} | {:.2}% | {c2} | {:.1}x |",
            100.0 * c1 as f64 / BLOCK_CAP as f64,
            c2 as f64 / c1 as f64
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let verbose = !std::env::args().any(|a| a == "--quiet");
    let only_bench = std::env::args().any(|a| a == "--bench");
    if !only_bench {
        println!("# XMR/LEZ escrow scenarios (t0 = {T0}, t1 = {T1}; every escrow action is one guest execution)");
        let names = [
            "honest-claim",
            "honest-refund",
            "maker-wrong-secret",
            "maker-rogue-key",
            "taker-rogue-key/maker-online",
            "taker-rogue-key/maker-offline",
            "honest/maker-offline",
            "maker-torsion",
            "taker-torsion",
            "non-canonical-scalar",
        ];
        let mut rows = vec![];
        for n in names {
            for p in [Policy::NAIVE, Policy::STRICT_ONLY, Policy::HARDENED] {
                rows.push(scenario(n, p, verbose)?);
            }
        }
        println!("\n## Outcomes\n");
        println!("| scenario | policy | LEZ paid to | joint XMR spendable by | outcome |");
        println!("|---|---|---|---|---|");
        for r in rows {
            println!("| {} | {} | {:?} | {:?} | {} |", r.scenario, r.policy, r.lez, r.xmr, r.fair);
        }

        // PoK alone does not exclude torsion.
        let s = rand_scalar();
        let key = enc(&(pt(&s) + torsion()));
        let msg = b"pok over a torsioned key".to_vec();
        let (sig, tries) = ground_pok(&s, &key, &msg);
        let input = Input { policy: Policy::HARDENED, state: None, caller: Caller::Taker, now: 0, action: Action::Bench(Bench::VerifyPok { key, sig, msg }) };
        let (o, _) = exec(GUEST_ELF, &input)?;
        let input2 = Input { policy: Policy::HARDENED, state: None, caller: Caller::Taker, now: 0, action: Action::Bench(Bench::PointCheck { point: key }) };
        let (o2, _) = exec(GUEST_ELF, &input2)?;
        println!(
            "\nPoK versus torsion: an Ed25519 signature for S + T (T of order 8) passed verify_strict in the guest after {tries} signing attempt(s): {:?}. The explicit point check on the same key: {:?}.",
            o.result.map(|_| "accepted"),
            o2.result.map(|_| "accepted")
        );
    }
    bench_rows()?;
    Ok(())
}
