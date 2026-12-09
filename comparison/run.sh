#!/usr/bin/env bash
# Reproduces the comparison: Gateway's lez-0.4 escrow (A) and the same
# escrow with the scalar reveal (B), on one LEZ v0.4.1 standalone sequencer.
# Needs a Rust toolchain with the RISC Zero target (rzup) and no Docker.
#
#   SCRATCH=/some/dir ./run.sh dev    # RISC0_DEV_MODE=1: fake proofs, all paths and modes
#   SCRATCH=/some/dir ./run.sh real --designs B --modes 3 --paths refund \
#       --refund-after-s 1800 --punish-gap-s 1800
#                                     # RISC0_DEV_MODE=0: real proofs, about five
#                                     # minutes each, so pick a subset and long windows
#
# Extra arguments go to the runner. In real mode the prover's memory is sampled
# into results/real/r0vm-rss.log for summarise.py.
set -euo pipefail

GATEWAY_COMMIT=b1c218b8917f7ebbefe31f99e40824a56eee99cf  # branch lez-0.4, PR #209
LEZ_TAG=v0.4.1
MODE=${1:-dev}
HERE=$(cd "$(dirname "$0")" && pwd)
SCRATCH=${SCRATCH:?set SCRATCH to a directory outside the repository}
mkdir -p "$SCRATCH" "$HERE/work"

# Gateway at the pinned commit: A unmodified, B with the patch.
if [ ! -d "$SCRATCH/lez-atomic-swaps" ]; then
  git clone https://github.com/gateway-fm/lez-atomic-swaps "$SCRATCH/lez-atomic-swaps"
fi
git -C "$SCRATCH/lez-atomic-swaps" fetch origin lez-0.4
for side in a b; do
  if [ ! -d "$SCRATCH/gw-$side" ]; then
    git -C "$SCRATCH/lez-atomic-swaps" worktree add --detach "$SCRATCH/gw-$side" "$GATEWAY_COMMIT"
  fi
  ln -sfn "$SCRATCH/gw-$side" "$HERE/work/gw-$side"
done
git -C "$SCRATCH/gw-b" apply --check "$HERE/b-escrow.patch" 2>/dev/null \
  && git -C "$SCRATCH/gw-b" apply "$HERE/b-escrow.patch"

# The LEZ v0.4.1 standalone sequencer.
if [ ! -d "$SCRATCH/lez" ]; then
  git clone --branch "$LEZ_TAG" --depth 1 https://github.com/logos-blockchain/lssa "$SCRATCH/lez"
fi
CARGO_TARGET_DIR="$SCRATCH/target-lez" cargo build --release \
  --manifest-path "$SCRATCH/lez/Cargo.toml" -p sequencer_service --features standalone,prove

DEV=1; [ "$MODE" = real ] && DEV=0
python3 - "$SCRATCH/lez/lez/sequencer/service/networks/local.json" "$SCRATCH/local-fast.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
c["block_create_timeout"] = "1s"
c["retry_pending_blocks_timeout"] = "2s"
json.dump(c, open(sys.argv[2], "w"), indent=2)
EOF
rm -rf "$SCRATCH/node-$MODE"
"$SCRATCH/target-lez/release/sequencer_service" setup "$SCRATCH/node-$MODE" \
  --config "$SCRATCH/local-fast.json" --create-channel \
  --funding-public-key 2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26
RISC0_DEV_MODE=$DEV "$SCRATCH/target-lez/release/sequencer_service" start "$SCRATCH/node-$MODE" \
  > "$SCRATCH/node-$MODE.log" 2>&1 &
NODE=$!
SAMPLER=
trap 'kill $NODE $SAMPLER 2>/dev/null' EXIT
sleep 10

# Both guests build locally (risc0-build, no Docker), then the runner.
CARGO_TARGET_DIR="$SCRATCH/target-harness" cargo build --release --manifest-path "$HERE/harness/Cargo.toml" -p runner
RUNNER="$SCRATCH/target-harness/release/runner"
mkdir -p "$HERE/results/$MODE"
if [ "$MODE" = real ]; then
  # r0vm is the prover process; the runner cannot see its memory.
  (while true; do
     for p in $(pgrep -x r0vm); do
       r=$(awk '/VmRSS/{print $2}' "/proc/$p/status" 2>/dev/null) && [ -n "$r" ] && echo "$(date +%s%3N) $p $r"
     done
     sleep 0.5
   done >> "$HERE/results/real/r0vm-rss.log") &
  SAMPLER=$!
fi
RISC0_DEV_MODE=$DEV "$RUNNER" \
  --out "$HERE/results/$MODE" --wallet-dir "$SCRATCH/wallets-$MODE" "${@:2}"
RAYON_NUM_THREADS=1 "$RUNNER" --offchain --out "$HERE/results"
