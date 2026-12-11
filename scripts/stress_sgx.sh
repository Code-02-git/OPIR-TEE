#!/usr/bin/env bash
# Stress test of the SGX server: many clients query at once while the owner
# runs update epochs (Figure 2), with a 1 MB enclave cache and a 1 MB shuffle
# heap so that ParOMap and the oblivious shuffle page through untrusted
# memory. Three kinds of process (S, O, C) over TCP, as in e2e_sgx.sh.
#
# Each round:
#   * C clients (default 24) start at once, Q lookups each (default 20):
#     present and absent indices, and indices that this round's epoch adds
#     or deletes. The host group-commits them into ParOMap::FindBatch calls
#     on the enclave's OpenMP threads (--threads).
#   * Meanwhile O queues updates and sends one epoch. The real number of
#     updates changes from round to round: B+max additions and B-max
#     deletions, then a quarter of that, then none (an all-dummy epoch).
#   * Every answer must be the record's value before or after this round's
#     epoch; an index that an earlier round changed must show its new value.
# Then one client reads every updated index and must get exactly the final
# value; the enclave must report one InsertBatch of B+max and one EraseBatch
# of B-max + 1 for every epoch, whatever the real counts were; and the
# server log must report no error.
#
# Usage: scripts/stress_sgx.sh SIM|HW [--threads T] [--records N]
#            [--rounds R] [--clients C] [--queries Q] [--cache-mb M]
#            [--accept-tcb LIST]
#   --threads T   enclave OpenMP threads (default: cores, at most 32)
#   --records N   database of N records (default 100000)
#   --rounds R    rounds of concurrent lookups + one epoch (default 3)
#   --cache-mb M  --enclave-cache-mb and --shuffle-heap-mb of S (default 1)
#   --accept-tcb  passed to O and C in HW mode (e.g. SW_HARDENING_NEEDED)
set -euo pipefail
MODE=${1:?usage: stress_sgx.sh SIM|HW [options]}
shift
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$ROOT/build-sgx-$(echo "$MODE" | tr '[:upper:]' '[:lower:]')
THREADS=$(( $(nproc) < 32 ? $(nproc) : 32 ))
N=100000
ROUNDS=3
CLIENTS=24
QUERIES=20
CACHE_MB=1
TCB=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --threads) THREADS=$2; shift 2 ;;
    --records) N=$2; shift 2 ;;
    --rounds) ROUNDS=$2; shift 2 ;;
    --clients) CLIENTS=$2; shift 2 ;;
    --queries) QUERIES=$2; shift 2 ;;
    --cache-mb) CACHE_MB=$2; shift 2 ;;
    --accept-tcb) TCB=(--accept-tcb "$2"); shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
BP=64   # B+max
BM=16   # B-max
(( N >= ROUNDS * BM )) || { echo "--records must be at least $((ROUNDS * BM))" >&2; exit 2; }

# shellcheck disable=SC1091
source "${SGX_SDK:-/opt/intel/sgxsdk}/environment"  # SGX_SDK: other SDK prefix
ENCLAVE=$BUILD/opir_enclave.signed.so
MRENCLAVE=$BUILD/opir_enclave.mrenclave
[[ -f "$ENCLAVE" ]] || { echo "build first: scripts/build_sgx.sh $MODE" >&2; exit 1; }
W=$(mktemp -d /tmp/opir-stress.XXXXXX)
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

# Database: index 3i, data 7i for i = 1..N. Additions use indices 3j+1 (never
# in the database), deletions indices 3j (in it).
awk -v n="$N" 'BEGIN { for (i = 1; i <= n; i++) printf "%d,%d\n", 3 * i, 7 * i }' >"$W/db.csv"

if [[ "$MODE" == HW ]]; then
  SERVE=(--dcap)
  TRUST=(--mrenclave "$MRENCLAVE" "${TCB[@]}")
else
  "$BUILD/opir_keygen" attest-root --out-dir "$W" >/dev/null
  SERVE=(--sim-attest-root-key "$W/attest_root.key")
  TRUST=(--attest-root "$W/attest_root.pub" --sim-mrenclave "$MRENCLAVE")
fi

INFLIGHT=$(( CLIENTS < 32 ? CLIENTS : 32 ))
"$BUILD/opir_server_sgx" serve --enclave "$ENCLAVE" --listen 127.0.0.1:0 \
  --port-file "$W/port" --capacity $((N + ROUNDS * BP + 1024)) \
  --b-plus "$BP" --b-minus "$BM" --enclave-cache-mb "$CACHE_MB" \
  --shuffle-heap-mb "$CACHE_MB" --threads "$THREADS" --max-inflight "$INFLIGHT" \
  "${SERVE[@]}" >"$W/server.log" 2>&1 &
SERVER_PID=$!
wait_for_port "$W/port" "$W/server.log"
ADDR=127.0.0.1:$(tr -d '\n' <"$W/port")
echo "== SGX_MODE=$MODE stress: $N records, $ROUNDS rounds of $CLIENTS concurrent clients x $QUERIES lookups"
sed -n '1,3p' "$W/server.log"

"$BUILD/opir_owner" setup --server "$ADDR" --state "$W/o.state" "${TRUST[@]}" >/dev/null ||
  fail "setup"
"$BUILD/opir_owner" outsource --server "$ADDR" --state "$W/o.state" --db "$W/db.csv" >/dev/null ||
  fail "outsource"
grep -m1 '\[enclave\] preprocessed' "$W/server.log" | sed 's/^.*\[enclave\] /  /' || true

# check.awk: every "index found data" / "index not-found" line of a client
# must equal the value before (cur.tsv over the database) or after (next.tsv)
# this round's epoch, and there must be exactly q of them.
cat >"$W/check.awk" <<'EOF'
FILENAME == ARGV[1] { cur[$1] = substr($0, index($0, "\t") + 1); next }
FILENAME == ARGV[2] { nxt[$1] = substr($0, index($0, "\t") + 1); next }
$2 == "found" || $2 == "not-found" {
  i = $1 + 0
  orig = (i % 3 == 0 && i >= 3 && i <= 3 * n) ? sprintf("found %d", i / 3 * 7) : "not-found"
  before = ($1 in cur) ? cur[$1] : orig
  after = ($1 in nxt) ? nxt[$1] : before
  got = $2 (NF >= 3 ? " " $3 : "")
  if (got != before && got != after) {
    printf "index %s: got '%s', expected '%s' or '%s'\n", $1, got, before, after
    bad = 1
  }
  lines++
}
END { if (lines != q) { printf "%d answers, expected %d\n", lines, q; bad = 1 }; exit bad }
EOF
: >"$W/cur.tsv"

for r in $(seq 1 "$ROUNDS"); do
  # Real counts of this round: full, a quarter, none.
  case $(( (r - 1) % 3 )) in
    0) NA=$BP; ND=$BM ;;
    1) NA=$((BP / 4)); ND=$((BM / 4)) ;;
    2) NA=0; ND=0 ;;
  esac
  : >"$W/add.csv"; : >"$W/del.csv"; : >"$W/next.tsv"
  for j in $(seq 1 "$NA"); do
    x=$(( 3 * ((r - 1) * BP + j) + 1 )); d=$(( r * 100000 + j ))
    echo "$x,$d" >>"$W/add.csv"; printf '%d\tfound %d\n' "$x" "$d" >>"$W/next.tsv"
  done
  for j in $(seq 1 "$ND"); do
    x=$(( 3 * ((r - 1) * BM + j) ))
    echo "$x,0" >>"$W/del.csv"; printf '%d\tnot-found\n' "$x" >>"$W/next.tsv"
  done

  # Client index lists: present, absent, this round's additions/deletions.
  for c in $(seq 1 "$CLIENTS"); do
    awk -v n="$N" -v q="$QUERIES" -v s="$((r * 1000 + c))" \
        -v a0=$(( 3 * ((r - 1) * BP) + 1 )) -v na="$NA" \
        -v d0=$(( 3 * ((r - 1) * BM) )) -v nd="$ND" 'BEGIN { srand(s);
      for (k = 1; k <= q; k++) {
        i = 1 + int(rand() * n); m = k % 4
        if (m == 3 && na > 0) x = a0 + 3 * (1 + int(rand() * na))
        else if (m == 0 && nd > 0) x = d0 + 3 * (1 + int(rand() * nd))
        else if (m == 2) x = 3 * i + 2
        else if (m == 0) x = 3 * (n + i)
        else x = 3 * i
        printf "%s%d", (k > 1 ? "," : ""), x } }' >"$W/c$c.idx"
  done

  start=$(date +%s.%N)
  pids=()
  for c in $(seq 1 "$CLIENTS"); do
    ( rc=0; "$BUILD/opir_client" --server "$ADDR" "${TRUST[@]}" --index "$(cat "$W/c$c.idx")" \
        >"$W/c$c.out" 2>&1 || rc=$?
      echo "$rc" >"$W/c$c.rc" ) &
    pids+=($!)
  done
  # Meanwhile: one epoch with this round's updates.
  if (( NA > 0 )); then
    "$BUILD/opir_owner" add --state "$W/o.state" --file "$W/add.csv" >/dev/null || fail "add round $r"
  fi
  if (( ND > 0 )); then
    "$BUILD/opir_owner" delete --state "$W/o.state" --file "$W/del.csv" >/dev/null || fail "delete round $r"
  fi
  "$BUILD/opir_owner" epoch --server "$ADDR" --state "$W/o.state" >"$W/epoch.out" 2>&1 ||
    { cat "$W/epoch.out"; fail "epoch round $r"; }
  grep -q "0 operations still pending" "$W/epoch.out" || { cat "$W/epoch.out"; fail "epoch round $r left updates pending"; }
  wait "${pids[@]}"
  end=$(date +%s.%N)

  for c in $(seq 1 "$CLIENTS"); do
    [[ "$(cat "$W/c$c.rc")" == 0 ]] || { cat "$W/c$c.out"; fail "client $c failed in round $r"; }
    awk -v n="$N" -v q="$QUERIES" -f "$W/check.awk" "$W/cur.tsv" "$W/next.tsv" "$W/c$c.out" ||
      fail "client $c got a wrong answer in round $r"
  done
  cat "$W/next.tsv" >>"$W/cur.tsv"
  printf 'round %d: %d additions + %d deletions in one epoch, %d clients x %d lookups correct (%.1f s)\n' \
    "$r" "$NA" "$ND" "$CLIENTS" "$QUERIES" "$(awk -v a="$start" -v b="$end" 'BEGIN { print b - a }')"
done

# Every index that an epoch changed now has exactly its final value.
awk -F'\t' '{ v[$1] = $2 } END { for (i in v) printf "%s\t%s\n", i, v[i] }' "$W/cur.tsv" | sort -n >"$W/final.tsv"
if [[ -s "$W/final.tsv" ]]; then
  IDX=$(cut -f1 "$W/final.tsv" | paste -sd,)
  "$BUILD/opir_client" --server "$ADDR" "${TRUST[@]}" --index "$IDX" >"$W/final.out" ||
    fail "final query"
  awk 'FILENAME == ARGV[1] { want[$1] = substr($0, index($0, "\t") + 1); next }
       { got = $2 (NF >= 3 ? " " $3 : ""); seen++
         if (got != want[$1]) { printf "index %s: got %s, expected %s\n", $1, got, want[$1]; bad = 1 } }
       END { if (seen != length(want)) bad = 1; exit bad }' "$W/final.tsv" "$W/final.out" ||
    fail "an updated index does not have its final value"
  echo "final: all $(wc -l <"$W/final.tsv") updated indices exact"
fi

# Figure 2: fixed batch sizes in every epoch, whatever the real counts.
EPOCHS=$(grep -c '\[enclave\] epoch' "$W/server.log" || true)
[[ "$EPOCHS" == "$ROUNDS" ]] || fail "the enclave reported $EPOCHS epochs, expected $ROUNDS"
FIXED=$(grep -c "\[enclave\] epoch [0-9]*: one InsertBatch of $BP and one EraseBatch of $((BM + 1)) " "$W/server.log" || true)
[[ "$FIXED" == "$ROUNDS" ]] || fail "an epoch did not run InsertBatch of $BP and EraseBatch of $((BM + 1))"
grep '\[enclave\] epoch' "$W/server.log" | tail -n1 | sed 's/^.*\[enclave\] /  last /'
echo "every epoch: one InsertBatch of $BP and one EraseBatch of $((BM + 1)) (B+max, B-max + 1)"

if grep -iE "overflow|assert|fail|abort|error" "$W/server.log"; then
  fail "the server log reports a problem"
fi
echo "STRESS OK ($MODE, threads=$THREADS)"
