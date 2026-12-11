#!/usr/bin/env bash
# End-to-end check of the SGX build with three separate processes per party:
# server S (opir_server_sgx, enclave in SGX), owner O (opir_owner), client C
# (opir_client), over TCP on 127.0.0.1.
#
#   1. attestation model: O and C verify the enclave's quote (simulated quote
#      carrying the real MRENCLAVE in SIM; genuine DCAP quote in HW), O
#      provisions k and outsources the DB, C queries, O runs an update epoch,
#      C queries again;
#   1b. O recovers an epoch left in flight (lost acknowledgement, and a
#      crash before sending), against the enclave's epoch counter;
#   2. a wrong MRENCLAVE is rejected;
#   3. a restarted server needs a new setup: the old state file is refused,
#      the enclave keeps the first k it receives, and a new setup works;
#   4. the enclave refuses to start with more OpenMP threads and concurrent
#      ECALLs than it has TCS for (threads + max-inflight + 1 > TCSNum).
#
# Usage: scripts/e2e_sgx.sh SIM|HW [--accept-tcb LIST]
set -euo pipefail
MODE=${1:?usage: e2e_sgx.sh SIM|HW}
shift || true
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$ROOT/build-sgx-$(echo "$MODE" | tr '[:upper:]' '[:lower:]')
# shellcheck disable=SC1091
source "${SGX_SDK:-/opt/intel/sgxsdk}/environment"  # SGX_SDK: other SDK prefix
ENCLAVE=$BUILD/opir_enclave.signed.so
MRENCLAVE=$BUILD/opir_enclave.mrenclave
W=$(mktemp -d /tmp/opir-e2e.XXXXXX)
SERVER_PID=
cleanup() { [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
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
start_server() {
  rm -f "$W/port"
  "$BUILD/opir_server_sgx" serve --enclave "$ENCLAVE" --listen 127.0.0.1:0 \
    --port-file "$W/port" --capacity 4096 --b-plus 16 --b-minus 4 "$@" \
    >"$W/server.log" 2>&1 &
  SERVER_PID=$!
  wait_for_port "$W/port" "$W/server.log"
  ADDR=127.0.0.1:$(tr -d '\n' <"$W/port")
  sed -n '1,8p' "$W/server.log"
}
stop_server() { kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=; }
expect() {  # expect "<client output>" "<line>"
  grep -qx "$2" <<<"$1" || { echo "$1"; fail "expected '$2'"; }
}

# Database: index i*3, data i*7 for i = 1..2000.
for i in $(seq 1 2000); do echo "$((i * 3)),$((i * 7))"; done >"$W/db.csv"

if [[ "$MODE" == HW ]]; then
  TRUST=(--mrenclave "$MRENCLAVE" "$@")
  SERVE=(--dcap)
else
  "$BUILD/opir_keygen" attest-root --out-dir "$W" >/dev/null
  TRUST=(--attest-root "$W/attest_root.pub" --sim-mrenclave "$MRENCLAVE")
  SERVE=(--sim-attest-root-key "$W/attest_root.key")
fi

echo "== 1. attestation model ($MODE)"
start_server "${SERVE[@]}"
"$BUILD/opir_owner" setup --server "$ADDR" --state "$W/owner.state" "${TRUST[@]}"
"$BUILD/opir_owner" outsource --server "$ADDR" --state "$W/owner.state" --db "$W/db.csv"
OUT=$("$BUILD/opir_client" --server "$ADDR" "${TRUST[@]}" --index 3,300,6000,7 --timing)
echo "$OUT"
expect "$OUT" "3 found 7"
expect "$OUT" "300 found 700"
expect "$OUT" "6000 found 14000"
expect "$OUT" "7 not-found"

"$BUILD/opir_owner" add --state "$W/owner.state" --index 7 --data 4242
"$BUILD/opir_owner" delete --state "$W/owner.state" --index 300
"$BUILD/opir_owner" flush --server "$ADDR" --state "$W/owner.state"
OUT=$("$BUILD/opir_client" --server "$ADDR" "${TRUST[@]}" --index 7,300,3)
echo "$OUT"
expect "$OUT" "7 found 4242"
expect "$OUT" "300 not-found"
expect "$OUT" "3 found 7"

echo "== 1b. owner recovers an in-flight epoch (flush asks S with GET_INFO)"
# Lost acknowledgement: S applies epoch 2, O's state keeps it in flight.
"$BUILD/opir_owner" add --state "$W/owner.state" --index 11 --data 1111
"$BUILD/opir_owner" epoch --server "$ADDR" --state "$W/owner.state" --test-fault lost-ack
"$BUILD/opir_owner" add --state "$W/owner.state" --index 12 --data 1212  # queued after the crash
# Must commit epoch 2 without resending it, then send epoch 3.
"$BUILD/opir_owner" flush --server "$ADDR" --state "$W/owner.state"
# O dies after marking epoch 4 in flight but before sending it: resent.
"$BUILD/opir_owner" add --state "$W/owner.state" --index 13 --data 1313
"$BUILD/opir_owner" epoch --server "$ADDR" --state "$W/owner.state" --test-fault crash-before-send
"$BUILD/opir_owner" flush --server "$ADDR" --state "$W/owner.state"
ST=$("$BUILD/opir_owner" status --state "$W/owner.state")
grep -q "next_epoch=5 pending=0" <<<"$ST" || { echo "$ST"; fail "owner state after recovery"; }
OUT=$("$BUILD/opir_client" --server "$ADDR" "${TRUST[@]}" --index 11,12,13,7,300)
echo "$OUT"
expect "$OUT" "11 found 1111"
expect "$OUT" "12 found 1212"
expect "$OUT" "13 found 1313"
expect "$OUT" "7 found 4242"
expect "$OUT" "300 not-found"

echo "== 2. wrong enclave identity is rejected"
BAD=0000000000000000000000000000000000000000000000000000000000000000
if [[ "$MODE" == HW ]]; then WRONG=(--mrenclave $BAD "$@"); else
  WRONG=(--attest-root "$W/attest_root.pub" --sim-mrenclave $BAD); fi
if "$BUILD/opir_client" --server "$ADDR" "${WRONG[@]}" --index 3 2>"$W/err"; then
  fail "client accepted a wrong MRENCLAVE"
fi
grep -qi "mismatch" "$W/err" || { cat "$W/err"; fail "unexpected error"; }
echo "rejected: $(cat "$W/err")"
stop_server

echo "== 3. a restarted server needs a new setup"
start_server "${SERVE[@]}"
# The old state file belongs to the previous enclave instance (other pk1).
if "$BUILD/opir_owner" flush --server "$ADDR" --state "$W/owner.state" 2>"$W/err"; then
  fail "owner used a state file of another enclave instance"
fi
echo "rejected: $(cat "$W/err")"
"$BUILD/opir_owner" setup --server "$ADDR" --state "$W/owner2.state" "${TRUST[@]}"
# The enclave keeps the first k: a second setup is refused.
if "$BUILD/opir_owner" setup --server "$ADDR" --state "$W/owner3.state" \
     "${TRUST[@]}" 2>"$W/err"; then
  fail "a second setup replaced k"
fi
echo "rejected: $(cat "$W/err")"
"$BUILD/opir_owner" outsource --server "$ADDR" --state "$W/owner2.state" --db "$W/db.csv"
OUT=$("$BUILD/opir_client" --server "$ADDR" "${TRUST[@]}" --index 9,10)
echo "$OUT"
expect "$OUT" "9 found 21"
expect "$OUT" "10 not-found"
stop_server

echo "== 4. threads + max-inflight + 1 must fit the enclave's TCSNum"
TCS=$(sed -n 's:.*<TCSNum>\([0-9]*\)</TCSNum>.*:\1:p' "$BUILD/sgx/Enclave.config.xml" 2>/dev/null)
TCS=${TCS:-72}
# max(threads, 4) + 32 + 1 = TCSNum + 1: one TCS short.
RC=0
timeout "${OPIR_SERVER_START_TIMEOUT:-1800}" "$BUILD/opir_server_sgx" serve --enclave "$ENCLAVE" --listen 127.0.0.1:0 \
  --capacity 4096 --threads $((TCS - 32)) --max-inflight 32 "${SERVE[@]}" \
  >"$W/tcs.log" 2>&1 || RC=$?
[[ $RC -ne 0 && $RC -ne 124 ]] || fail "the server started with $((TCS - 32)) threads + 32 ECALLs on $TCS TCS"
grep -q "exceeds the $TCS TCS" "$W/tcs.log" || { cat "$W/tcs.log"; fail "unexpected error"; }
echo "rejected: $(grep -m1 "TCS" "$W/tcs.log")"
echo "E2E OK ($MODE)"