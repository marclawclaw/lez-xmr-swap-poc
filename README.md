# LEZ/XMR atomic swap escrow without a cross-curve proof

A proof of concept for swapping a LEZ (Logos Execution Zone) asset against
Monero. Atomic swaps with Monero usually need a cross-curve DLEQ proof, to show
that a secret revealed on one curve is the same secret that controls the Monero
key on another. A LEZ program is a RISC Zero guest and can do Ed25519 arithmetic
itself, so it can check the revealed secret against the Monero key share
directly.

**Result:** the cross-curve proof can be dropped, provided the conditions under
[What the escrow must do](#what-the-escrow-must-do) hold.

This is a research demo, not audited, and not safe to use with real funds. The
escrow runs in the RISC Zero executor, **not on a LEZ node**, and the **Monero
side is modelled**, not run against `monerod`.

## The swap

The **taker** holds LEZ and the **maker** holds XMR. Each has a Monero key share
(`s_T`, `s_M`) with public point `S = s*B` on Ed25519.

1. The taker locks LEZ in the escrow program, registering `S_T` and `S_M`.
2. The maker locks XMR to the joint spend key `S_T + S_M`. Neither side can
   spend it alone.
3. **Claim:** the maker takes the LEZ by revealing `s_M`. The program checks it
   against `S_M`. The taker now has both shares and sweeps the XMR.
4. **Refund:** the taker takes the LEZ back by revealing `s_T`. The maker now
   has both shares and recovers the XMR.

Timelocks: the taker may refund before `t0` unless it has set `Ready`; the maker
may claim after `Ready` or after `t0`, until `t1`; after `t1` only the taker may
refund. Every refund path requires `s_T`.

## Run it

Requirements: Rust (tested with 1.98.1) and the RISC Zero toolchain from
[`rzup`](https://dev.risczero.com/api/zkvm/install) (tested with r0vm and
cargo-risczero 3.1.0 and the guest Rust toolchain 1.94.1). No Docker is needed.

```sh
cargo run --release --locked -p xmr-lez-host              # scenarios and cycle table
cargo run --release --locked -p xmr-lez-host -- --bench   # cycle table only
```

A log of one full run is in [`results/executor.log`](results/executor.log).

## What the demo shows

Each scenario runs under three versions of the escrow program:

* **naive:** the revealed scalar is reduced mod `l`, points are compared after
  cofactor clearing (`8*s*B == 8*S`), and nothing is checked at lock.
* **strict-only:** the scalar must be canonical and `s*B` must equal the stored
  bytes exactly. Nothing is checked at lock.
* **hardened:** strict-only, plus at lock each key share must be a canonical,
  torsion-free, non-identity point and carry an Ed25519 signature made with the
  share (a proof of knowledge).

| Scenario | naive | strict-only | hardened |
|---|---|---|---|
| honest claim | completed | completed | completed |
| honest refund | unwound | unwound | unwound |
| maker reveals a wrong secret | rejected, unwound | rejected, unwound | rejected, unwound |
| maker uses a rogue key (`S_M = P - S_T`) | unwound | unwound | lock rejected |
| taker uses a rogue key (`S_T = P - S_M`), maker online | completed | completed | lock rejected |
| taker uses a rogue key, maker offline until after `t1` | **maker loses XMR, LEZ stuck** | **maker loses XMR, LEZ stuck** | lock rejected |
| honest, maker offline until after `t1` (control) | unwound | unwound | unwound |
| maker adds a torsion point to `S_M` | **taker loses LEZ** | maker burns its own XMR, taker refunds | lock rejected |
| taker adds a torsion point to `S_T` | **maker loses XMR** | taker loses its own LEZ, XMR burnt | lock rejected |
| maker submits a non-canonical scalar (`s_M + l`) | accepted | rejected, resubmits | rejected, resubmits |

An Ed25519 signature made for a torsioned key can still pass `verify_strict`
(about one attempt in eight), so the signature does not replace the point check.

The stock `monero-wallet-rpc` (0.18.5.4) was seen to refuse to send to an
address whose spend key has a torsion component. The torsion attacks therefore
assume a wallet or transaction builder without that check. That observation is
not reproduced by the code in this repository.

## What the escrow must do

1. Compare `s*B` with the stored share **exactly**. Never compare after cofactor
   clearing.
2. Accept only canonical scalars (`from_canonical_bytes`). Never clamp.
3. Before locking, each side checks the other's share: canonical encoding,
   torsion-free, not the identity, and a signature made with the share and bound
   to the swap parameters. This can be done off chain by the counterparty, or in
   the program at lock. The maker in particular must check `S_T`, or it loses
   the ability to recover its XMR if it goes offline.
4. Keep the escrow a **public** account and write the revealed scalar into
   public state. The maker should confirm this before locking XMR.
5. Require the scalar on every refund path and pay fixed recipients.

Point 4 comes from reading the LEZ source (`dev` at `0c1d29019`), not from
running it. A claim or refund sent from a private account to a public escrow
crosses the private to public boundary, so the message and the scalar are
published. If the escrow itself were private, the scalar could stay hidden and
the counterparty would be unable to recover the XMR.

## Cycles

Executor cycles for one guest execution, using the same pins as
`logos-execution-zone`: `risc0-zkvm` 3.1.0, the risc0 fork of
`curve25519-dalek` and `ed25519-dalek` 2.2.0. LEZ caps execution at 10M cycles
per block.

| Operation | Cycles | Share of block cap | Upstream dalek |
|---|---|---|---|
| claim (hardened) | 960,419 | 9.6% | 3,218,660 |
| refund (hardened) | 960,418 | 9.6% | 3,218,658 |
| lock, all checks in the program | about 3.8M | 38% | about 14.2M (over the cap) |
| lock, checks done off chain | 28,842 | 0.3% | 28,844 |

So about ten claims fill a block. Operations that verify signatures vary by about
1% between runs with the random keys. The figures leave out LEZ's own program
interface (account loading and writing).

## Not done

* Not a deployed LEZ program: it does not use `lee_core` or LEZ accounts, time
  is passed in as an input, and payouts are recorded rather than transferred.
* No real Monero transactions. The joint output is treated as spendable by
  whoever knows `k` with `k*B == S_T + S_M`.
* Private execution was not run.
* No cryptographic review.

## Layout

```
core/                    types shared by guest and host
methods/guest/           escrow guest, risc0-patched dalek as in LEZ
methods/guest-unpatched/ same source, upstream dalek, for comparison
host/                    scenarios, Monero model, cycle measurements
results/                 log of a full run
```
