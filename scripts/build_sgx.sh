#!/usr/bin/env bash
# Builds the artifact with the SGX enclave and runs the unit tests.
#
# Usage: scripts/build_sgx.sh [SIM|HW] [extra cmake args...]
#   SIM -> build-sgx-sim/   (Intel SGX SDK simulation; any x86-64 CPU).
#                            The default when no mode is given (or the
#                            SGX_MODE environment variable, if set).
#   HW  -> build-sgx-hw/    (SGX hardware with DCAP; also builds the owner
#                            and client with Intel's quote verification)
set -euo pipefail
case "${1:-}" in
  SIM|sim|HW|hw) MODE=$1; shift ;;
  *) MODE=${SGX_MODE:-SIM} ;;
esac
MODE=$(echo "$MODE" | tr '[:lower:]' '[:upper:]')
case "$MODE" in
  SIM|HW) ;;
  *) echo "build_sgx.sh: mode must be SIM or HW (got '$MODE')" >&2; exit 2 ;;
esac
echo "== SGX_MODE=$MODE"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "${SGX_SDK:-/opt/intel/sgxsdk}/environment"  # SGX_SDK: other SDK prefix

LOWER=$(echo "$MODE" | tr '[:upper:]' '[:lower:]')
BUILD=$ROOT/build-sgx-$LOWER
EXTRA=()
[[ "$MODE" == HW ]] && EXTRA+=(-DOPIR_DCAP_VERIFY=ON)

cmake -S "$ROOT" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DOPIR_SGX=ON -DSGX_MODE="$MODE" "${EXTRA[@]}" "$@"
cmake --build "$BUILD" -j"$(nproc)"

echo "== unit tests (enclave code run inside the test process)"
"$BUILD/opir_tests" --gtest_brief=1

echo "== enclave identity"
echo "MRENCLAVE (from sgx_sign): $(cat "$BUILD/opir_enclave.mrenclave")"
if [[ "$MODE" == HW && ! -e /dev/sgx_enclave ]]; then
  # E.g. while building docker/Dockerfile.sgx-hw: the devices are passed in
  # only when the container runs.
  echo "(no /dev/sgx_enclave here: enclave not loaded; run"
  echo " $BUILD/opir_server_sgx identity --enclave $BUILD/opir_enclave.signed.so on the SGX machine)"
else
  "$BUILD/opir_server_sgx" identity --enclave "$BUILD/opir_enclave.signed.so"
fi
