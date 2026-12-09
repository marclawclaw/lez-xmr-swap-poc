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
side is modelled**, not run against `monerod`. The
[comparison with Gateway's implementation](#comparison-with-gateways-implementation)
does run on a LEZ v0.4.1 node.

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
4. Make sure the counterparty can read the revealed scalar. Either keep the
   escrow a **public** account and write the scalar into public state, or make
   it a private account whose viewing key both parties hold and write the
   scalar into its state. The maker should confirm which before locking XMR.
5. Require the scalar on every refund path and pay fixed recipients.

An earlier version of point 4 said the escrow must be public. That came from
reading the LEZ source, and running on LEZ v0.4.1 contradicts it: a private
escrow shared by both parties works, and the circuit encrypts the escrow's new
state, scalar included, to the shared viewing key, so the counterparty receives
it. A shared private escrow brings a griefing risk that a public one does not
have; see [Comparison with Gateway's implementation](#comparison-with-gateways-implementation).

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

These cycles are for the LEZ `dev` pin the demo was written against, not for
LEZ v0.4.1. On a v0.4.1 node, the claim of the patched Gateway escrow used
1,015,864 cycles including the program interface (see the comparison below).

## Comparison with Gateway's implementation

Gateway's [lez-atomic-swaps](https://github.com/gateway-fm/lez-atomic-swaps)
also swaps LEZ against XMR. It reveals a key share through a secp256k1 MuSig2
adaptor signature and proves off chain, with a cross-curve DLEQ proof, that the
secp256k1 share and the Ed25519 Monero share are the same scalar. We ran both
designs on one LEZ node and compared them.

* **A, Gateway's design:** the escrow under `lez/escrow/` on branch `lez-0.4`
  (open PR #209), pinned at `b1c218b8917f7ebbefe31f99e40824a56eee99cf`,
  unmodified, driven with Gateway's `xmr-swap-sdk` and transaction builders.
* **B, our design:** the same escrow with
  [`comparison/b-escrow.patch`](comparison/b-escrow.patch) applied (+344/−23
  lines). The patch adds a claim authority that stores a digest of each
  Ed25519 share point; the claim (tag 15) reveals the maker's scalar and the
  refund (tag 16) the taker's, and the program checks `s*B` against the digest.
  There are no aggregate keys, no adaptor signatures and no DLEQ: each party
  checks the other's share off chain with a proof of knowledge (an Ed25519
  signature bound to the swap terms) and a torsion check. Initialisation,
  funding, authorisation (tag 14) and punishment (tag 17) are Gateway's.

Both ran on one standalone LEZ v0.4.1 sequencer (tag `v0.4.1`, `3478211`),
1 s blocks, with the same amount (1,000,000 native units against a modelled
1 XMR) and the same windows in each run. Every path ran in three modes:

1. **public:** public funding and payout accounts, public escrow;
2. **private parties:** private funding and payout accounts, public escrow;
3. **private escrow:** the escrow is a private account of the escrow program
   whose keys both parties hold.

Gateway's software runs mode 1 only. Modes 2 and 3 are configurations our
harness builds around their escrow, so results there say what the escrow
allows, not what their product does. B has no nodes or SDK, only the escrow
patch.

Every figure is marked **M** (measured in these runs) or **R** (reasoned from
source or from measured figures). Path runs used `RISC0_DEV_MODE=1`; a subset
was repeated with real proofs (`RISC0_DEV_MODE=0`). Fees and gas do not depend
on the proving mode (**M**: identical in both), so only proving time, memory and
transaction size are labelled dev or real.

### Results in brief

* **Hiding the swap needs B and a shared private escrow (mode 3).** A's
  initialisation refuses a private escrow account. B's works: the amount,
  parties, key shares and secrets are not visible, every transaction has the
  same size and gas, and the counterparty reads the revealed scalar through the
  shared viewing key. The escrow program, `R`, `P` and which ending happened
  still show, the last three through validity windows. **M**
* **But that shared escrow can be griefed, so mode 3 is not safe as built.**
  Either party can spend the escrow's note (a one unit credit is enough), which
  invalidates the other's proof in flight. With 20 s between `R` and `P`, one
  such credit pushed the taker's refund past `P` and the maker punished: the
  taker lost its LEZ and the XMR became unspendable. With 180 s the taker's
  retry succeeded. With real proofs, one credit cost the taker about 25
  minutes. **M**
* **In the public mode B costs much more on chain.** B's claim and refund each
  run about 1.0M cycles for the scalar multiplication and cost about 38 times
  A's (8.13M against 0.21M base fee). Over a whole claim path B costs 6.9 times
  A in fees. **M**
* **A leaves about 12.85M per swap in its two aggregate accounts** (unused fee
  budget, at the node's default price). Counting that, A's public claim path
  ties up 14.1M against B's 8.6M. **M**
* **With private parties (mode 2) both work, at similar cost** (claim path A
  27.2M, B 29.3M). A needs two extra private transactions (a recovery binding
  and a receive) because its pre-signed claim and refund are public
  transactions. **M**
* **A private payout on A needs that binding first.** Without it the pre-signed
  claim is included but reverted. It still publishes the maker's share and
  cannot be sent again, so the taker can refund at `R` and hold both Monero
  shares. **M** (the Monero sweep is **R**) Gateway's software does not offer
  private payouts. The underlying risk, a secret revealed by a rejected
  transaction, is listed as open in Gateway's threat model (TM-0024), and it
  applies to B too (**R**).
* **Proving costs about the same in both designs:** 5 to 9 minutes and about
  9,400 MiB per private transaction on a laptop class CPU, plus about 3.5
  minutes for B's claim and refund when the escrow runs inside the proof. **M**
* **Off chain, B's setup is far lighter:** two 96 byte messages and under
  80 µs of work per check, against six rounds, about 345 KB and two DLEQ proofs
  at about 155 ms each to prove and to verify. **M**

### Which combinations work

| Mode | A (Gateway) | B (scalar reveal) |
|---|---|---|
| 1 public | claim, refund, punish complete **M** | claim, refund, punish complete **M** |
| 2 private parties | init, fund, authorise, punish run as private transactions; claim and refund stay public and complete only if the payout alias has a recovery binding, followed by a receive **M** | claim, refund, punish complete, all as private transactions **M** |
| 3 private escrow | fails at initialisation: `escrow: message does not address this swap's escrow account` **M** | claim, refund, punish complete **M**; refund griefable (below) **M** |

A's failure in mode 3 is a deliberate check: tag 13 binds the swap to the
public escrow address. Relaxing it would not be enough, because A's claim and
refund are signatures by a public aggregate account over a message fixed at
setup, so they are public transactions, and a public transaction cannot spend
a private account's note. **R**

### On chain costs

LEZ charges a base fee of 8 × (execution gas + storage gas). For a public
transaction the execution gas is the guest's cycles and the storage gas its
bytes. For a private transaction the execution gas is a fixed 409,764 plus the
cycles of any public part, and the storage gas an assumed proof size plus the
bytes. Fees are in native units at the node's default price; the swapped
amount was 1,000,000 units, so read them relative to each other.

Mode 1, per transaction (**M**):

| Step | A cycles | A bytes | A fee | B cycles | B bytes | B fee |
|---|---|---|---|---|---|---|
| initialise (tag 13) | 62,102 | 988 | 504,720 | 17,336 | 829 | 145,320 |
| fund | 31,548 | 866 | 259,312 | 22,987 | 668 | 189,240 |
| authorise claim (tag 14) | 33,870 | 635 | 276,040 | 20,731 | 603 | 170,672 |
| claim (tag 15) | 26,013 | 800 | 214,504 | 1,015,864 | 733 | 8,132,776 |
| refund (tag 16) | 26,352 | 800 | 217,216 | 1,016,063 | 700 | 8,134,104 |
| punish (tag 17) | 26,013 | 766 | 214,232 | 22,532 | 766 | 186,384 |

Base fee per path, excluding the funding of the parties' own accounts (**M**):

| Mode | Path | A | B | Transactions A / B |
|---|---|---|---|---|
| 1 | claim | 1,254,576 | 8,638,008 | 4 / 4 |
| 1 | refund | 981,248 | 8,468,664 | 3 / 3 |
| 1 | punish | 978,264 | 520,944 | 3 / 3 |
| 2 | claim | 27,151,160 | 29,336,312 | 6 / 4 |
| 2 | refund | 21,704,288 | 23,993,688 | 5 / 3 |
| 2 | punish | 16,509,640 | 16,045,696 | 3 / 3 |
| 3 | claim | fails | 20,708,448 | / 4 |
| 3 | refund | fails | 15,531,400 | / 3 |
| 3 | punish | fails | 15,531,336 | / 3 |

* A's mode 2 claim and refund include a recovery binding (5,189,752) and one
  receive (5,176,528). The wallet also collected the one unit credit that made
  the binding, in a second receive (in the dev mode refund and the real proof
  claim), which is left out above as not needed. **M**
* A's funding also moves two fee budgets of 6,531,072 each into the aggregate
  accounts that sign the claim and refund. After a claim, 6,316,568 and
  6,531,072 were left in them (**M**, mode 1). Gateway's threat model
  (TM-0039) says that for a reverted ending, what the fee leaves of the budget
  "stays on the aggregate account for good". We did not try to recover the
  leftovers; another MuSig2 session between both parties should be able to move
  them (**R**). This is not a fee, so it is not in the table.
* In mode 3 every private transaction costs the same, about 5.18M, because the
  escrow runs inside the proof and its cycles, B's 1.0M for the scalar
  multiplication included, are not charged on chain. **M**
* Deployment, paid once per program: A 5,113,808 for a 277,272 byte guest, B
  6,107,792 for 318,688 bytes, each in four transactions. **M**

### Proving

Real proofs (`RISC0_DEV_MODE=0`), on CPU only: a 16 thread AMD Ryzen 9 7940HS
with 60 GB of memory and no GPU. Each private transaction was proved once;
public transactions need no proof. Memory is the peak resident size of the
`r0vm` prover process, sampled every 0.5 s. (**M**)

| Transaction | Mode | A prove s | B prove s |
|---|---|---|---|
| initialise (tag 13) | 2 | 332 | 369 |
| fund | 2 | 396 | 376 |
| recovery binding (A only) | 2 | 452 | |
| authorise claim (tag 14) | 2 | 322 | 313 |
| claim (tag 15) | 2 | public, none | 310 |
| receive a published credit (A only; the payout and the binding credit) | 2 | 487 and 426 | |
| punish (tag 17) | 2 | 300 | not run |
| initialise (tag 13) | 3 | fails | 555 |
| fund | 3 | fails | 549 |
| authorise claim (tag 14) | 3 | fails | 524 |
| claim (tag 15) | 3 | fails | 743 |
| refund (tag 16) | 3 | fails | 757 |
| one unit credit (the grief) | 3 | fails | 478 |
| punish (tag 17) | 3 | fails | 546 |

* B's refund and punishment were proved only in mode 3, where the escrow runs
  inside the proof, which is the heavier case. In mode 2 they would be the same
  kind of proof as B's other mode 2 steps (**R**). The parties' own setup
  deposits took 292 to 458 s each.
* Every private transaction, in either design, peaked at about 9,400 MiB in
  the prover and came to 235 to 239 KB on chain with its proof (603 to 988
  bytes for the public ones).
* In mode 2 the escrow runs on chain, outside the proof, so both designs prove
  in about the same time; the runs varied between 5 and 8 minutes for the same
  kind of work.
* In mode 3 the escrow runs inside the proof. B's claim and refund, with the
  scalar multiplication, took about 3.5 minutes longer to prove than its other
  steps, and that cost falls on the prover rather than on the fee.
* With real proofs, one grief credit (landed at `R` + 8 minutes) delayed the
  taker's refund to `R` + 34 minutes, because the refund it had proved against
  the old note was dropped and a new one took about 13 minutes. `P` was an
  hour after `R` in this run, so the refund went through.

### Off chain setup

| | A (Gateway) | B (scalar reveal) |
|---|---|---|
| Messages before locking | 6 rounds (R1 to R6) **M** | one message each way **M** |
| Payload bytes | 345,533, of which two DLEQ proofs of 56,714 each **M** | 2 × 96 (point and proof of knowledge) **M** |
| Prove | DLEQ 155 ms (149 to 164) **M** | proof of knowledge 65 µs **M** |
| Verify | DLEQ 151 ms (146 to 158) **M** | proof of knowledge and torsion check 77 µs **M** |
| Signing sessions | two MuSig2 sessions, one per pre-signed ending **M** | none **M** |

Medians of 10 DLEQ and 1,000 proof of knowledge runs, release build, one
thread, on an otherwise idle 16 core machine
([`results/offchain.json`](comparison/results/offchain.json)). A's payload
bytes add up the SDK encodings of each round's contents and leave out
transport framing.

### What an outside observer sees

The observer reads all LEZ blocks and public state, and the Monero chain, with
no viewing keys. The harness searched every captured transaction and the final
escrow state for the byte encodings of each known value.

| Value | A mode 1 | B mode 1 | A mode 2 | B mode 2 | B mode 3 |
|---|---|---|---|---|---|
| swap id, escrow account, amount | seen | seen | seen | seen | not seen |
| `R` and `P` | seen | seen | seen | seen | from validity windows (below) |
| party accounts | seen | seen | blinded aliases only | blinded aliases only | not seen |
| escrow program | seen | seen | seen | seen | seen (disclosed program claim) |
| revealed share scalar | not seen | seen | not seen | seen | not seen |
| share points | not seen | digests seen | not seen | digests seen | not seen |
| Monero joint spend key | not seen | not seen | not seen | not seen | not seen |
| design specific | DLEQ commitments, aggregate keys and accounts, claim partial | | same as mode 1 | | |

All **M**. In modes 2 and 3 the private account ids appeared only in the
harness's own setup deposits from public accounts, the same in both designs.

Structural tells (**M** unless marked):

* **A** has two aggregate accounts per swap, each funded with exactly
  6,531,072 and spent once at nonce 0, plus DLEQ transcript commitments in its
  initialisation. In mode 2 its claim or refund is a public transaction from
  the aggregate account, preceded by a recovery binding and followed by a
  receive.
* **B** in modes 1 and 2 publishes the scalar it reveals. An outsider learns
  one share and only a digest of the other point, so it cannot form the joint
  key and cannot find the Monero output (**R**). B's claim and refund use about
  1.0M cycles, which marks them out among public transactions.
* **B in mode 3** has four identical transactions (14,362 bytes, 409,764
  execution gas each, dev mode sizes), but each carries a validity window that
  the program's time checks become: up to `R` on initialisation, funding and
  claim, from `R` to `P` on refund, from `P` on punishment. So `R`, `P` and the
  path taken are visible. The program is named by a disclosed program claim;
  LEZ v0.4.1 has an undisclosed variant (`with_undisclosed`), which we did not
  try.
* **Is it recognisably an XMR swap?** In modes 1 and 2, yes for both: the
  public escrow state names the XMR claim type (**R**, from the program). In
  mode 3 the state is hidden, and the program id alone does not say, because
  the same program serves Gateway's Bitcoin and Zcash pairs (**R**). Whether
  the pattern of validity windows gives it away was not analysed.
* **Monero:** both designs lock XMR to `S_T + S_M` and sweep it with an ordinary
  transaction, so the Monero leg looks the same in both. It was not run. **R**

### Questions tested

* **Can A's claim and refund be private transactions?** No. They are signed
  in advance by a public aggregate account over a fixed message, and stayed
  public transactions in mode 2 (**M**). A private payout needs a recovery
  binding first, or the claim reverts (**M**).
* **Does the circuit make sure the counterparty receives the revealed
  scalar?** In modes 1 and 2 it is in public data for anyone (**M**). In mode 3
  the circuit encrypts the escrow's new state to the account's viewing key
  inside the proof (`lee/privacy_preserving_circuit/src/output.rs`), and the
  counterparty decrypted the scalar on both claim and refund (**M**). This
  holds only if both parties checked the shared keys before locking; B's
  program recomputes the escrow address from them at initialisation (**R**).
* **What do timelocks and windows reveal?** In modes 1 and 2, `R` and `P` are
  in the public escrow state in both designs. In mode 3 they leak through
  validity windows, as above (**M**). A's SDK refused windows that were not
  whole seconds (**M**). Its source sets the shortest gaps between cutoff, `R`
  and `P` at 10 s each in its accelerated regtest profile and at 100 minutes
  and 2 hours in its stagenet profile (**R**).
* **Races and griefing with a shared private escrow.** Both parties hold its
  nullifier key, so either can spend its current note. Moving the funds
  without the program was refused (`Program violated execution rules`), but a
  one unit credit from the maker spent the note, and the taker's refund proven
  against the old note was dropped (`Nullifier already seen`). With 20 s
  between `R` and `P` the retry missed `P` and the maker punished; with 180 s
  it succeeded. **M** Each credit costs the griefer one private transaction
  (5.18M) and the victim one new proof. With real proving both take minutes,
  so a griefer at least as fast as the victim could keep the refund out until
  `P`, paying once per attempt; a 2 hour gap only raises the number of
  attempts it pays for (**R**). Griefing the claim only forces a refund, which loses nothing
  (**R**). A's public escrow has no such race (**R**).
* **Must the escrow be public?** No, contrary to what this README said: see
  mode 3. The earlier claim came from reading the source.

### Other comparisons

| | A (Gateway) | B (scalar reveal) |
|---|---|---|
| Setup | six rounds, two MuSig2 sessions, two DLEQ proofs, must finish before locking **M** | one message each way **M** |
| State a party keeps to recover | own share on both curves, the counterparty's points, both pre-signed endings and the adaptor pre-signatures to extract a share, the aggregate key shares to recover the budgets **R** | own share, the counterparty's share point, swap id and escrow address; in mode 3 also the shared escrow keys and a synced copy of its note **R** |
| Failure cases seen | with a private payout and no recovery binding (a mode Gateway's software does not offer), the claim reverts, reveals the share and cannot be resent **M**; leftover fee budgets **M** | griefing of the refund in mode 3 **M**; the 1.0M cycle claim and refund cost **M** |
| Shared hazard (Gateway's TM-0024) | an ending included but reverted publishes its share without paying out **M** | the same applies to B if its claim reverts, for example when it lands after `R` **R** |
| Cryptography relied on | `sigma_fun`'s cross-curve DLEQ and MuSig2 adaptor signatures | Ed25519 signature verification, point checks and scalar multiplication from the `dalek` libraries |
| Review | Gateway's documentation: "the construction has had no third-party review"; self-generated test vectors | none |

### Method

The harness is in [`comparison/`](comparison/):

* [`run.sh`](comparison/run.sh) clones Gateway at the pinned commit and LEZ at
  `v0.4.1`, applies the patch, builds the guests locally (no Docker), starts a
  standalone sequencer and runs every design, mode and path.
* [`harness/`](comparison/harness/) drives both escrows through the LEZ wallet
  library. A's transaction builders in `gw.rs` are adapted from Gateway's code
  and keep its MIT OR Apache-2.0 notice; A's shares, DLEQ proofs, MuSig2
  sessions and extraction use Gateway's SDK as published at the pin. The patch
  and the adapted code are derived from Gateway's work; their licence and
  notice files are in [`gateway-licences/`](comparison/gateway-licences/).
* [`summarise.py`](comparison/summarise.py) turns the raw results into tables;
  its output is in [`results/summary.md`](comparison/results/summary.md).
* Raw results: [`results/dev/`](comparison/results/dev/) for all runs in dev
  mode, [`results/real/`](comparison/results/real/) for the real proving
  runs with the prover memory samples, and
  [`results/offchain.json`](comparison/results/offchain.json).
* The runs were made one combination at a time with the runner's `--designs`,
  `--modes` and `--paths` options rather than in one `run.sh` pass, so some
  were repeated after harness fixes; only the final run of each is kept.
* A full `run.sh dev` pass, from a clean copy of the repository and a fresh
  build of LEZ v0.4.1, was repeated afterwards. It completed and reproduced
  every fee and size in the dev results exactly for A. B's claim and refund
  differed by 52 gas units of storage (about 0.005%), which comes from random
  keys changing the transaction bytes. `run.sh` writes the dev results flat
  into `results/dev/`; the committed copies are grouped by mode.

### Limits

* One run per combination, on one machine, with a mock settlement layer and
  short windows in the dev mode runs (`R` 40 to 60 s after setup, `P` 20 s
  after `R`, except where stated; the real proving runs used 30 to 90
  minutes).
* Guests built locally, so the program ids differ from those of Gateway's
  Docker build. The executed code is the same.
* B's patch is ours; Gateway might write it differently.
* The harness drives Gateway's SDK and escrow, not its maker and taker nodes,
  so it does not cover their chat transport, storage or recovery logic.
* The observer scan looks for exact encodings of known values; it does no
  timing or amount correlation.
* The Monero leg was not run in either design.

## Not done

* Not a deployed LEZ program: it does not use `lee_core` or LEZ accounts, time
  is passed in as an input, and payouts are recorded rather than transferred.
* No real Monero transactions. The joint output is treated as spendable by
  whoever knows `k` with `k*B == S_T + S_M`.
* Private execution was not run by the demo itself. The comparison below ran
  private transactions, with real proofs, against a LEZ v0.4.1 node.
* No cryptographic review.

## Layout

```
core/                    types shared by guest and host
methods/guest/           escrow guest, risc0-patched dalek as in LEZ
methods/guest-unpatched/ same source, upstream dalek, for comparison
host/                    scenarios, Monero model, cycle measurements
results/                 log of a full run
comparison/              comparison with Gateway's escrow on LEZ v0.4.1:
                         patch, harness, raw results
```
