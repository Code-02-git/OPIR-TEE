#!/usr/bin/env bash
# Installs everything the OPIR artifact needs on Ubuntu 22.04 / 24.04:
#   * build tools, OpenSSL 3, Boost headers, GoogleTest
#   * Intel SGX SDK            -> /opt/intel/sgxsdk (skipped if $SGX_SDK, or
#                                 /opt/intel/sgxsdk, already holds an SDK)
#   * Intel SGX-SSL (OpenSSL 3) -> /opt/intel/sgxssl
#   * with --hw: the SGX/DCAP runtime (PSW, DCAP quote library, quote
#     verification library) from Intel's apt repository, and with --azure
#     the quote provider set up for Azure (see below).
#   * with --verifier: only what owner O and client C need on a machine
#     without SGX to verify the server's DCAP quotes (SDK headers, Intel's
#     quote verification library, the quote provider for collateral); no
#     SGX device, no SGX-SSL. Then build with -DOPIR_DCAP_VERIFY=ON.
#
# Usage:  sudo scripts/install_sgx_deps_ubuntu.sh [--hw | --verifier] [--azure] [--image]
#
#   --image  building a container image (docker/Dockerfile.sgx-hw): the SGX
#            devices are passed in only when the container runs, so do not
#            require /dev/sgx_enclave now.
#
# Environment overrides:
#   SGX_SDK_URL      full URL of sgx_linux_x64_sdk_*.bin (default: newest
#                    for this Ubuntu release on download.01.org)
#   SGXSSL_REF       branch, tag or full commit SHA of intel/intel-sgx-ssl
#                    (default: HEAD, the default branch). For an exact rebuild, set it to the
#                    commit recorded in /opt/intel/opir-deps.txt by the run
#                    you want to reproduce.
#   OPENSSL_VERSION  OpenSSL release SGX-SSL is built from (3.5.9; current
#                    SGX-SSL main only accepts OpenSSL 3.5.x)
#   PSW_PIN, DCAP_PIN  with --hw/--verifier/--azure: prefer these release
#                    series from Intel's apt repository, e.g. PSW_PIN=2.31
#                    DCAP_PIN=1.28 (the runtime matching SDK 2.31). Empty
#                    (default) = newest. A series the repository no longer
#                    has falls back to the newest.
#   AZURE_QPL        with --azure, which quote provider fetches the PCK
#                    certificates and collateral from Azure's THIM service:
#                      intel (default): Intel's libsgx-dcap-default-qpl with
#                        /etc/sgx_default_qcnl.conf pointed at THIM, as in
#                        Microsoft's THIM documentation; works on 22.04 and
#                        24.04;
#                      az: Microsoft's az-dcap-client (packages exist only up
#                        to Ubuntu 22.04).
#   AZURE_COLLATERAL with AZURE_QPL=intel, where the verification collateral
#                    comes from: intel (default, Intel PCS v4) or thim (the
#                    global THIM cache; it served an expired QE identity
#                    in December 2026).
#
# If download.01.org is unreachable, build the SDK from source first with
# scripts/build_sgx_sdk_from_source.sh; this script then skips the SDK.
set -euo pipefail
trap 'echo "install_sgx_deps_ubuntu.sh: failed at line $LINENO (see the output above)" >&2' ERR

HW=0
AZURE=0
VERIFIER=0
IMAGE=0
for a in "$@"; do
  case "$a" in
    --hw) HW=1 ;;
    --azure) AZURE=1 ;;
    --verifier) VERIFIER=1 ;;
    --image) IMAGE=1 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then echo "run with sudo" >&2; exit 1; fi
if [[ $HW -eq 1 && $VERIFIER -eq 1 ]]; then
  echo "--hw and --verifier exclude each other" >&2; exit 2
fi
# --azure alone means the SGX server VM on Azure (as before).
[[ $AZURE -eq 1 && $VERIFIER -eq 0 ]] && HW=1
. /etc/os-release
if [[ $HW -eq 1 && $IMAGE -eq 0 && ! -e /dev/sgx_enclave ]]; then
  # Fail early with a clear message instead of at the first enclave launch.
  echo "--hw: /dev/sgx_enclave is missing. This machine has no usable SGX" >&2
  echo "(on Azure use a DCsv3/DCdsv3 VM, security type Standard or Trusted" >&2
  echo "launch, not Confidential VM). Use the simulation build instead." >&2
  exit 1
fi
case "$VERSION_ID" in
  22.04) DISTRO=ubuntu22.04-server; CODENAME=jammy ;;
  24.04) DISTRO=ubuntu24.04-server; CODENAME=noble ;;
  *) echo "tested on Ubuntu 22.04/24.04, found $VERSION_ID" >&2; exit 1 ;;
esac

AZURE_QPL=${AZURE_QPL:-intel}
case "$AZURE_QPL" in intel|az) ;; *) echo "AZURE_QPL must be intel or az" >&2; exit 2 ;; esac
SGXSSL_REF=${SGXSSL_REF:-HEAD}  # default branch (renamed master -> main upstream)
OPENSSL_VERSION=${OPENSSL_VERSION:-3.5.9}
WORK=$(mktemp -d /tmp/opir-sgx-deps.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

echo "== apt packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y build-essential cmake ninja-build git wget curl perl \
  python-is-python3 libssl-dev libboost-dev libgtest-dev ocaml ocamlbuild \
  automake autoconf libtool nasm pkg-config

echo "== Intel SGX SDK"
SDK=${SGX_SDK:-/opt/intel/sgxsdk}
if [[ ! -x $SDK/bin/x64/sgx_edger8r ]]; then
  SDK=/opt/intel/sgxsdk
  BASE=https://download.01.org/intel-sgx/latest/linux-latest/distro/$DISTRO
  if [[ -z "${SGX_SDK_URL:-}" ]]; then
    NAME=$(curl -fsSL "$BASE/" | grep -o 'sgx_linux_x64_sdk_[0-9.]*\.bin' | sort -uV | tail -1)
    [[ -n "$NAME" ]] || { echo "cannot find the SDK installer under $BASE" >&2; exit 1; }
    SGX_SDK_URL=$BASE/$NAME
  fi
  wget -nv -O "$WORK/sdk.bin" "$SGX_SDK_URL"
  chmod +x "$WORK/sdk.bin"
  mkdir -p /opt/intel
  "$WORK/sdk.bin" --prefix /opt/intel
fi
# shellcheck disable=SC1091
source "$SDK/environment"

if [[ $HW -eq 1 || $VERIFIER -eq 1 ]]; then
  echo "== Intel SGX runtime + DCAP (apt)"
  install -d /etc/apt/keyrings
  wget -nv -O /etc/apt/keyrings/intel-sgx-keyring.asc \
    https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key
  echo "deb [signed-by=/etc/apt/keyrings/intel-sgx-keyring.asc arch=amd64] https://download.01.org/intel-sgx/sgx_repo/ubuntu $CODENAME main" \
    > /etc/apt/sources.list.d/intel-sgx.list
  # Optional release pins. Preferences never fail: if no version matches, the
  # newest one is installed.
  rm -f /etc/apt/preferences.d/opir-sgx
  for pin in ${PSW_PIN:+$PSW_PIN} ${DCAP_PIN:+$DCAP_PIN}; do
    printf 'Package: *sgx* *dcap*\nPin: version %s.*\nPin-Priority: 1001\n\n' "$pin" \
      >> /etc/apt/preferences.d/opir-sgx
  done
  apt-get update
  if [[ $VERIFIER -eq 1 ]]; then
    # Quote verification without SGX: QVL in untrusted mode.
    apt-get install -y libsgx-dcap-ql-dev libsgx-dcap-quote-verify \
      libsgx-dcap-quote-verify-dev
  else
    apt-get install -y libsgx-urts libsgx-enclave-common libsgx-dcap-ql \
      libsgx-dcap-ql-dev libsgx-dcap-quote-verify libsgx-dcap-quote-verify-dev \
      libsgx-quote-ex libsgx-ae-qe3 libsgx-ae-qve libsgx-pce-logic libsgx-qe3-logic
  fi
  if [[ $AZURE -eq 1 && $AZURE_QPL == az ]]; then
    echo "== Azure DCAP quote provider (az-dcap-client)"
    if [[ $VERSION_ID != 22.04 ]]; then
      echo "AZURE_QPL=az: Microsoft publishes az-dcap-client only up to" >&2
      echo "Ubuntu 22.04. Use the default AZURE_QPL=intel on $VERSION_ID." >&2
      exit 1
    fi
    # Intel's provider would be loaded first (libdcap_quoteprov.so.1) and
    # needs a PCCS: make sure it is not installed next to Microsoft's.
    apt-get remove -y libsgx-dcap-default-qpl 2>/dev/null || true
    wget -nv -O /etc/apt/keyrings/microsoft.asc https://packages.microsoft.com/keys/microsoft.asc
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/microsoft.asc] https://packages.microsoft.com/ubuntu/$VERSION_ID/prod $CODENAME main" \
      > /etc/apt/sources.list.d/msprod.list
    apt-get update
    apt-get install -y az-dcap-client
  elif [[ $AZURE -eq 1 ]]; then
    echo "== Intel quote provider, pointed at Azure THIM"
    apt-get install -y libsgx-dcap-default-qpl
    # From Microsoft's "Trusted Hardware Identity Management" page: PCK
    # certificates from the VM's local THIM endpoint. No PCCS is needed.
    # Verification collateral (TCB info, QE identity, CRLs) comes from Intel's
    # PCS by default: on the first hardware run (December 2026) the global
    # THIM cache still served a QE identity issued 2021-07-01 with nextUpdate
    # 2021-07-31 (v3 and v4 alike), so every quote failed with "collateral
    # has expired". AZURE_COLLATERAL=thim keeps the THIM cache for it.
    COLLATERAL_URL="https://api.trustedservices.intel.com/sgx/certification/v4/"
    [[ "${AZURE_COLLATERAL:-intel}" == thim ]] \
      && COLLATERAL_URL="https://global.acccache.azure.net/sgx/certification/v3/"
    [[ -f /etc/sgx_default_qcnl.conf && ! -f /etc/sgx_default_qcnl.conf.orig ]] \
      && cp /etc/sgx_default_qcnl.conf /etc/sgx_default_qcnl.conf.orig
    cat > /etc/sgx_default_qcnl.conf <<QCNL
{
  "pccs_url": "https://global.acccache.azure.net/sgx/certification/v3/",
  "use_secure_cert": true,
  "collateral_service": "$COLLATERAL_URL",
  "pccs_api_version": "3.1",
  "retry_times": 6,
  "retry_delay": 5,
  "local_pck_url": "http://169.254.169.254/metadata/THIM/sgx/certification/v3/",
  "pck_cache_expire_hours": 24,
  "verify_collateral_cache_expire_hours": 24,
  "custom_request_options": {
    "get_cert": {
      "headers": { "metadata": "true" },
      "params": { "api-version": "2021-07-22-preview" }
    }
  }
}
QCNL
    echo "wrote /etc/sgx_default_qcnl.conf (PCK certificates from Azure THIM, collateral from $COLLATERAL_URL); the old file is in .orig"
  else
    apt-get install -y libsgx-dcap-default-qpl
    echo "NOTE: configure /etc/sgx_default_qcnl.conf to point at your PCCS."
  fi
fi

echo "== Intel SGX-SSL ($SGXSSL_REF, OpenSSL $OPENSSL_VERSION)"
if [[ $VERIFIER -eq 1 ]]; then
  echo "(skipped with --verifier: O and C need no enclave libraries)"
elif [[ ! -f /opt/intel/sgxssl/lib64/libsgx_tsgxssl.a ]]; then
  # fetch by ref so that a commit SHA works as well as a branch or tag
  git init -q "$WORK/sgxssl"
  git -C "$WORK/sgxssl" fetch -q --depth 1 https://github.com/intel/intel-sgx-ssl "$SGXSSL_REF"
  git -C "$WORK/sgxssl" checkout -q FETCH_HEAD
  SGXSSL_COMMIT=$(git -C "$WORK/sgxssl" rev-parse HEAD)
  wget -nv -P "$WORK/sgxssl/openssl_source" \
    "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"
  # The trusted libraries are the same for SIM and HW; SGX_MODE only selects
  # which runtime the SGX-SSL self-test links against.
  MODE=SIM; [[ $HW -eq 1 ]] && MODE=HW
  make -C "$WORK/sgxssl/Linux" sgxssl_no_mitigation SGX_MODE=$MODE
  make -C "$WORK/sgxssl/Linux" install
fi

# Record what was installed, so a run can name (and later pin) its versions.
{
  echo "date=$(date -u +%Y-%m-%dT%H:%MZ)"
  echo "ubuntu=$VERSION_ID"
  echo "sgx_sdk_url=${SGX_SDK_URL:-preinstalled}"
  echo "sgx_sdk=$SDK $(cat "$SDK/version" 2>/dev/null || ls "$SDK"/lib64/libsgx_urts* 2>/dev/null | head -n1)"
  echo "sgxssl_ref=$SGXSSL_REF"
  echo "sgxssl_commit=${SGXSSL_COMMIT:-preinstalled}"
  echo "openssl=$OPENSSL_VERSION"
  if [[ $HW -eq 1 || $VERIFIER -eq 1 ]]; then
    dpkg-query -W -f='${Package}=${Version}\n' 'libsgx-*' 'sgx-*' 'az-dcap-client' 2>/dev/null \
      | grep -v '=$' | sed 's/^/pkg: /' || true
  fi
} > /opt/intel/opir-deps.txt
cat /opt/intel/opir-deps.txt

echo
echo "done. Before building:  source $SDK/environment"
