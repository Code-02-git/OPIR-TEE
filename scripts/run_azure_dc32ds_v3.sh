#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BUILD_DIR="${BUILD_DIR:-build-linux}"

if [[ ! -x "$BUILD_DIR/opir_bench" ]]; then
  ./scripts/build_linux.sh
fi

# Run 2^20, 2^24, 2^28 in RAM on 256 GB DC32ds_v3 (16 shards on 32 cores).
"$BUILD_DIR/opir_bench" \
  --sizes 20,24,28 \
  --repeats 10 \
  --shards 16 \
  --cache-mb 4096 \
  --shuffle-mb 1024

# For 2^30 (17.18 GB raw -> ~155 GB ORAM / ~378 GB shuffle backend), use NVMe/SSD swap if writable.
if [[ -n "${OPIR_SWAP_DIR:-}" ]]; then
  SWAP_DIR="$OPIR_SWAP_DIR"
elif [[ -w "/mnt" ]]; then
  SWAP_DIR="/mnt/opir_swap"
else
  SWAP_DIR="${TMPDIR:-/tmp}/opir_swap"
fi
mkdir -p "$SWAP_DIR"
echo "Running N_s = 2^30 with OPIR_SWAP_DIR=$SWAP_DIR"
OPIR_SWAP_DIR="$SWAP_DIR" "$BUILD_DIR/opir_bench" \
  --sizes 30 \
  --repeats 10 \
  --shards 16 \
  --cache-mb 8192 \
  --shuffle-mb 2048
