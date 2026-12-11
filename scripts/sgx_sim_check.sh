#!/usr/bin/env bash
# One-shot check of the SGX simulation build on a fresh Ubuntu machine:
# installs the SDK and SGX-SSL, builds with SGX_MODE=SIM, runs the unit
# tests and the three-party end-to-end test against the SGX enclave.
#
# Usage: scripts/sgx_sim_check.sh   (calls sudo for the install step)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
sudo bash "$ROOT/scripts/install_sgx_deps_ubuntu.sh"
bash "$ROOT/scripts/build_sgx.sh" SIM
bash "$ROOT/scripts/e2e_sgx.sh" SIM
echo "SGX simulation check passed."
