#!/usr/bin/env bash
# Reproduces Table 4 against the SGX server: for each size, starts
# opir_server_sgx, then opir_bench plays owner O (setup, preprocessing,
# update epochs) and client C (queries) over TCP, after verifying the
# enclave's quote.
#
# Usage: scripts/run_table4_sgx.sh SIM|HW [--sizes 20,24,28,30] [--repeats 10]
#            [--queries 100] [--clients 8] [--threads T] [--accept-tcb LIST]
#            [--out DIR]
#
# T_server in the output is the wall time of the enclave call measured by
# the server host (ECALL + Dec(sk1) + FindItemTree + Enc(pk2)); the enclave's
# internal time and the client's end-to-end latency are reported next to it.
# --clients N adds a run with N concurrent clients (aggregate queries/s);
# the enclave serves their lookups in batches (ParOMap::FindBatch).
# --threads T is the enclave's OpenMP worker count (default: cores, at most
# 32); with --max-inflight 32 it needs an enclave built with
# -DOPIR_SGX_TCS >= T + 33 (the default, 72, covers T = 32 on DC32ds_v3).
#
# Here O and C run on the same VM as S. At 2^28..2^30 the owner's copy of
# the database (16 B per record, plus the upload buffers) competes with the
# server for memory; docs/AZURE.md shows how to run O and C on a second VM.
#
# Run `sudo scripts/netem.sh on` first to add the paper's 2.2 ms RTT and
# 10 Gbit/s link to loopback. The enclave heap and TCS count are fixed when
# the enclave is built: see docs/AZURE.md for the values needed at 2^28-2^30.
set -euo pipefail
MODE=${1:?usage: run_table4_sgx.sh SIM|HW [options]}
shift
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$ROOT/build-sgx-$(echo "$MODE" | tr '[:upper:]' '[:lower:]')
SIZES=20,24,28,30
REPEATS=10
QUERIES=100
CLIENTS=8
THREADS=$(( $(nproc) < 32 ? $(nproc) : 32 ))
OUT=$ROOT/results/table4_sgx_$(echo "$MODE" | tr '[:upper:]' '[:lower:]')
CACHE_MB=${OPIR_ENCLAVE_CACHE_MB:-256}
SHUFFLE_MB=${OPIR_SHUFFLE_HEAP_MB:-1024}
TCB=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sizes) SIZES=$2; shift 2 ;;
    --repeats) REPEATS=$2; shift 2 ;;
    --queries) QUERIES=$2; shift 2 ;;
    --clients) CLIENTS=$2; shift 2 ;;
    --threads) THREADS=$2; shift 2 ;;
    --accept-tcb) TCB=(--accept-tcb "$2"); shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

# shellcheck disable=SC1091
source "${SGX_SDK:-/opt/intel/sgxsdk}/environment"  # SGX_SDK: other SDK prefix
ENCLAVE=$BUILD/opir_enclave.signed.so
MRENCLAVE=$BUILD/opir_enclave.mrenclave
[[ -f "$ENCLAVE" ]] || { echo "build first: scripts/build_sgx.sh $MODE" >&2; exit 1; }

# The enclave heap is fixed when the enclave is signed. A size that does not
# fit fails only after the upload, inside the enclave, as "cxxrt::bad_alloc".
# Refuse it up front. Estimate of the enclave's peak (docs/AZURE.md, section
# 3): about 64 B per record plus the shuffle heap and the tree-top cache.
# OPIR_SKIP_HEAP_CHECK=1 skips this check.
HEAP_MB=$(sed -n 's/^OPIR_SGX_HEAP_MB:[A-Z]*=//p' "$BUILD/CMakeCache.txt" 2>/dev/null || true)
if [[ -n "$HEAP_MB" && "${OPIR_SKIP_HEAP_CHECK:-0}" != 1 ]]; then
  IFS=',' read -r -a CHECK <<<"$SIZES"
  for LOGN in "${CHECK[@]}"; do
    NEED_MB=$(( (1 << LOGN) / (1 << 14) + SHUFFLE_MB + CACHE_MB + 64 ))
    if (( NEED_MB > HEAP_MB )); then
      echo "run_table4_sgx.sh: 2^$LOGN records need about $NEED_MB MB of enclave heap," >&2
      echo "  but $BUILD was built with OPIR_SGX_HEAP_MB=$HEAP_MB. Rebuild with a larger heap" >&2
      echo "  (docs/AZURE.md, section 3: 32768 for 2^28, 98304 for 2^30), e.g." >&2
      echo "  bash scripts/build_sgx.sh $MODE -DOPIR_SGX_HEAP_MB=32768, or pass smaller --sizes." >&2
      exit 2
    fi
  done
fi

# Waits for the server's port file. Loading a hardware enclave commits its
# whole heap (HeapMaxSize) in the EPC page by page, and the first DCAP quote
# may wait for the quote provider, so start-up can take minutes with a large
# heap (-DOPIR_SGX_HEAP_MB=98304). Wait as long as the server is alive, up to
# OPIR_SERVER_START_TIMEOUT seconds (default 1800).
wait_for_port() {  # wait_for_port PORT_FILE LOG
  local t0=$SECONDS limit=${OPIR_SERVER_START_TIMEOUT:-1800}
  while [[ ! -s "$1" ]]; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      cat "$2" >&2; echo "FAIL: the server exited during start-up" >&2; exit 1
    fi
    if (( SECONDS - t0 >= limit )); then
      cat "$2" >&2
      echo "FAIL: the server did not start within ${limit} s (OPIR_SERVER_START_TIMEOUT)" >&2; exit 1
    fi
    sleep 0.1
  done
}
mkdir -p "$OUT"
W=$(mktemp -d /tmp/opir-t4.XXXXXX)
SERVER_PID=
cleanup() { [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

if [[ "$MODE" == HW ]]; then
  SERVE=(--dcap)
  TRUST=(--mrenclave "$MRENCLAVE" "${TCB[@]}")
else
  "$BUILD/opir_keygen" attest-root --out-dir "$W" >/dev/null
  SERVE=(--sim-attest-root-key "$W/attest_root.key")
  TRUST=(--attest-root "$W/attest_root.pub" --sim-mrenclave "$MRENCLAVE")
fi

{
  echo "# Table 4, SGX_MODE=$MODE, $(date -u +%Y-%m-%dT%H:%MZ)"
  echo "# host: $(uname -srm); CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2-)"
  echo "# netem on lo: $(tc qdisc show dev lo 2>/dev/null | head -n1)"
  echo "# enclave cache ${CACHE_MB} MB, shuffle heap ${SHUFFLE_MB} MB, threads $THREADS, repeats $REPEATS, queries $QUERIES, clients $CLIENTS"
} | tee "$OUT/table4.txt"

IFS=',' read -r -a LIST <<<"$SIZES"
for LOGN in "${LIST[@]}"; do
  N=$((1 << LOGN))
  # Room for the database plus two epochs of B+max = 256 additions.
  CAP=$((N + 512))
  rm -f "$W/port"
  "$BUILD/opir_server_sgx" serve --enclave "$ENCLAVE" --listen 127.0.0.1:0 \
    --port-file "$W/port" --capacity "$CAP" \
    --enclave-cache-mb "$CACHE_MB" --shuffle-heap-mb "$SHUFFLE_MB" \
    --threads "$THREADS" --max-inflight 32 \
    "${SERVE[@]}" >"$OUT/server_2p$LOGN.log" 2>&1 &
  SERVER_PID=$!
  wait_for_port "$W/port" "$OUT/server_2p$LOGN.log"
  ADDR=127.0.0.1:$(tr -d '\n' <"$W/port")

  "$BUILD/opir_bench" --server "$ADDR" "${TRUST[@]}" --sizes "$LOGN" \
    --repeats "$REPEATS" --queries "$QUERIES" --clients "$CLIENTS" --csv "$OUT/table4.csv" \
    2> >(tee "$OUT/bench_2p$LOGN.log" >&2) | tee -a "$OUT/table4.txt"

  kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=
done
echo "results in $OUT"
