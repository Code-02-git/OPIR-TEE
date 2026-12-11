#!/usr/bin/env bash
# Shows that the SGX enclave runs obliviouslabs/oram's batched, multi-threaded
# map (ODSL::ParOMap in odsl/par_omap.hpp, on Circuit ORAM) the way the
# protocol needs it, with three separate processes (S, O, C) over TCP:
#
#   1. OpenMP inside the enclave: at start-up the enclave runs one parallel
#      region and prints how many threads ran it. It must equal --threads.
#      Inside SGX each of those threads is an sgx_pthread on its own TCS.
#   2. Batching: lookups from concurrent clients are group-committed into
#      ParOMap::FindBatch calls. The enclave prints how many lookups it served
#      in how many FindBatch calls; the largest batch must exceed 1.
#   3. Update epochs: each one is a single InsertBatch of B+max and a single
#      EraseBatch of B-max + 1 (Figure 2).
#   4. With --compare: the same run with --threads 1, to show the speed-up
#      that the threads give to preprocessing and to batched lookups.
#
# Every answer is checked. Exits non-zero if a check fails.
#
# Usage: scripts/check_parallel_sgx.sh SIM|HW [--threads T] [--log2n 18]
#            [--clients 16] [--queries 20] [--compare] [--accept-tcb LIST]
#   --threads T   enclave OpenMP threads (default: cores, at most 32)
#   --log2n L     database of 2^L records (default 18)
#   --clients C   concurrent clients (default 16), each --queries lookups
#   --compare     also run with --threads 1 and print both
#   --accept-tcb  passed to O and C in HW mode (e.g. SW_HARDENING_NEEDED)
set -euo pipefail
MODE=${1:?usage: check_parallel_sgx.sh SIM|HW [options]}
shift
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$ROOT/build-sgx-$(echo "$MODE" | tr '[:upper:]' '[:lower:]')
THREADS=$(( $(nproc) < 32 ? $(nproc) : 32 ))
LOG2N=18
CLIENTS=16
QUERIES=20
COMPARE=0
TCB=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --threads) THREADS=$2; shift 2 ;;
    --log2n) LOG2N=$2; shift 2 ;;
    --clients) CLIENTS=$2; shift 2 ;;
    --queries) QUERIES=$2; shift 2 ;;
    --compare) COMPARE=1; shift ;;
    --accept-tcb) TCB=(--accept-tcb "$2"); shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

# shellcheck disable=SC1091
source "${SGX_SDK:-/opt/intel/sgxsdk}/environment"  # SGX_SDK: other SDK prefix
ENCLAVE=$BUILD/opir_enclave.signed.so
MRENCLAVE=$BUILD/opir_enclave.mrenclave
[[ -f "$ENCLAVE" ]] || { echo "build first: scripts/build_sgx.sh $MODE" >&2; exit 1; }
W=$(mktemp -d /tmp/opir-par.XXXXXX)
SERVER_PID=
cleanup() { [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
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
fail() { echo "FAIL: $*" >&2; [[ -f "$W/server.log" ]] && tail -n 20 "$W/server.log" >&2; exit 1; }

N=$((1 << LOG2N))
BP=64
BM=16
INFLIGHT=$(( CLIENTS < 32 ? CLIENTS : 32 ))
# Database: index 3i, data 7i for i = 1..N.
awk -v n="$N" 'BEGIN { for (i = 1; i <= n; i++) printf "%d,%d\n", 3 * i, 7 * i }' >"$W/db.csv"

if [[ "$MODE" == HW ]]; then
  SERVE=(--dcap)
  TRUST=(--mrenclave "$MRENCLAVE" "${TCB[@]}")
else
  "$BUILD/opir_keygen" attest-root --out-dir "$W" >/dev/null
  SERVE=(--sim-attest-root-key "$W/attest_root.key")
  TRUST=(--attest-root "$W/attest_root.pub" --sim-mrenclave "$MRENCLAVE")
fi

# run_once T: one full run with --threads T. Sets TEAM, LARGEST, BATCHES,
# LOOKUPS, PRE_LINE, LOOKUP_SEC.
run_once() {
  local t=$1
  rm -f "$W/port" "$W/o.state" "$W"/c*.out
  "$BUILD/opir_server_sgx" serve --enclave "$ENCLAVE" --listen 127.0.0.1:0 \
    --port-file "$W/port" --capacity $((N + 1024)) --b-plus "$BP" --b-minus "$BM" \
    --threads "$t" --max-inflight "$INFLIGHT" "${SERVE[@]}" >"$W/server.log" 2>&1 &
  SERVER_PID=$!
  wait_for_port "$W/port" "$W/server.log"
  local addr=127.0.0.1:$(tr -d '\n' <"$W/port")

  "$BUILD/opir_owner" setup --server "$addr" --state "$W/o.state" "${TRUST[@]}" >/dev/null
  "$BUILD/opir_owner" outsource --server "$addr" --state "$W/o.state" --db "$W/db.csv" >/dev/null

  # C concurrent clients, each QUERIES lookups of present and absent indices.
  local start end c pids=()
  for c in $(seq 1 "$CLIENTS"); do
    awk -v n="$N" -v q="$QUERIES" -v s="$c$t" 'BEGIN { srand(s);
      for (k = 1; k <= q; k++) { i = 1 + int(rand() * n); printf "%s%d", (k > 1 ? "," : ""), (k % 5 == 0 ? 3 * i + 1 : 3 * i) } }' >"$W/c$c.idx"
  done
  start=$(date +%s.%N)
  for c in $(seq 1 "$CLIENTS"); do
    ( rc=0; "$BUILD/opir_client" --server "$addr" "${TRUST[@]}" --index "$(cat "$W/c$c.idx")" \
        >"$W/c$c.out" 2>&1 || rc=$?
      echo "$rc" >"$W/c$c.rc" ) &
    pids+=($!)
  done
  wait "${pids[@]}"
  end=$(date +%s.%N)
  LOOKUP_SEC=$(awk -v a="$start" -v b="$end" 'BEGIN { printf "%.2f", b - a }')
  for c in $(seq 1 "$CLIENTS"); do
    [[ "$(cat "$W/c$c.rc")" == 0 ]] || { cat "$W/c$c.out"; fail "client $c failed"; }
    awk '{ i = $1 + 0; if (i % 3 == 0) { if ($2 != "found" || $3 != (i / 3) * 7) bad = 1 }
           else if ($2 != "not-found") bad = 1 } END { exit bad }' "$W/c$c.out" ||
      { cat "$W/c$c.out"; fail "client $c got a wrong answer"; }
  done

  # One update epoch (Figure 2): the enclave then prints the batch totals.
  "$BUILD/opir_owner" add --state "$W/o.state" --index 1 --data 11 >/dev/null
  "$BUILD/opir_owner" delete --state "$W/o.state" --index 3 >/dev/null
  "$BUILD/opir_owner" flush --server "$addr" --state "$W/o.state" >/dev/null
  local out
  out=$("$BUILD/opir_client" --server "$addr" "${TRUST[@]}" --index 1,3,6)
  grep -qx "1 found 11" <<<"$out" && grep -qx "3 not-found" <<<"$out" &&
    grep -qx "6 found 14" <<<"$out" || { echo "$out"; fail "update epoch not applied"; }

  kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=

  TEAM=$(sed -n 's/.*parallel regions run on \([0-9]*\) threads.*/\1/p' "$W/server.log" | head -n1)
  PRE_LINE=$(grep -m1 '\[enclave\] preprocessed' "$W/server.log" | sed 's/^.*\[enclave\] //')
  local ep
  ep=$(grep '\[enclave\] epoch' "$W/server.log" | tail -n1)
  [[ -n "$ep" ]] || fail "the enclave printed no epoch summary"
  LOOKUPS=$(sed -n 's/.*lookups so far: \([0-9]*\) in.*/\1/p' <<<"$ep")
  BATCHES=$(sed -n 's/.* in \([0-9]*\) FindBatch calls.*/\1/p' <<<"$ep")
  LARGEST=$(sed -n 's/.*(largest \([0-9]*\)).*/\1/p' <<<"$ep")
  FIND_SEC=$(sed -n 's/.*, \([0-9.]*\) s in FindBatch.*/\1/p' <<<"$ep")
  EPOCH_LINE=$(sed 's/^.*\[enclave\] //' <<<"$ep")
}

echo "== SGX_MODE=$MODE: 2^$LOG2N records, $CLIENTS concurrent clients x $QUERIES lookups"
run_once "$THREADS"
echo "--threads $THREADS"
echo "  OpenMP team inside the enclave: $TEAM threads"
echo "  $PRE_LINE"
echo "  $EPOCH_LINE"
echo "  $CLIENTS clients x $QUERIES lookups: ${LOOKUP_SEC} s wall time"
[[ "$TEAM" == "$THREADS" ]] || fail "the enclave's parallel regions ran on $TEAM threads, not $THREADS"
[[ "$LOOKUPS" -ge $((CLIENTS * QUERIES)) ]] || fail "lookup count $LOOKUPS < $((CLIENTS * QUERIES))"
[[ "$LARGEST" -ge 2 ]] || fail "no lookup batch held more than one query"
echo "  OK: $LOOKUPS lookups in $BATCHES ParOMap::FindBatch calls (largest batch $LARGEST)"

if [[ $COMPARE -eq 1 && "$THREADS" != 1 ]]; then
  MULTI_PRE=$PRE_LINE
  MULTI_FIND=$FIND_SEC
  run_once 1
  echo "--threads 1"
  echo "  OpenMP team inside the enclave: $TEAM threads"
  echo "  $PRE_LINE"
  echo "  $EPOCH_LINE"
  echo "  $CLIENTS clients x $QUERIES lookups: ${LOOKUP_SEC} s wall time"
  t_multi=$(sed -n 's/.* in \([0-9.]*\) s:.*/\1/p' <<<"$MULTI_PRE")
  t_one=$(sed -n 's/.* in \([0-9.]*\) s:.*/\1/p' <<<"$PRE_LINE")
  awk -v a="$t_one" -v b="$t_multi" -v c="$FIND_SEC" -v d="$MULTI_FIND" -v t="$THREADS" \
    'BEGIN { printf "speed-up with %d threads: preprocessing x%.2f, time inside FindBatch x%.2f\n", t, a / b, c / d }'
  echo "  (lookup batches here are small, so their fixed cost dominates; see"
  echo "   docs/DESIGN.md section 4 for larger ones)"
fi
echo "PARALLEL CHECK OK ($MODE)"
