#!/usr/bin/env bash
# Builds and installs the Intel SGX SDK (-> /opt/intel/sgxsdk) from source,
# using only GitHub. Use it where download.01.org is unreachable (that is how
# the SIM run in this artifact's CI-like check was done); otherwise
# scripts/install_sgx_deps_ubuntu.sh installs Intel's prebuilt SDK.
#
# Needs: the apt packages from install_sgx_deps_ubuntu.sh, sudo.
# Usage: scripts/build_sgx_sdk_from_source.sh [WORKDIR]
#
# What differs from Intel's documented build:
#   * the SDK's host tools (sgx_sign, urts_sim) link a static OpenSSL; Intel's
#     "make preparation" downloads it from download.01.org (DCAP prebuilt), we
#     build OpenSSL 3.5.9 from GitHub instead and place it where the build
#     expects it;
#   * IPP Crypto is built from source (USE_PREBUILT_IPP=no), which needs
#     NASM >= 2.16.02 (Ubuntu 24.04 ships 2.16.01), also built from GitHub.
set -euo pipefail
SGX_TAG=${SGX_TAG:-sgx_2.31}
OPENSSL_TAG=${OPENSSL_TAG:-openssl-3.5.9}
NASM_TAG=${NASM_TAG:-nasm-2.16.03}
W=${1:-$HOME/sgx-sdk-src}
mkdir -p "$W"; cd "$W"
J=$(nproc)

need_nasm() {
  local v; v=$(nasm -v 2>/dev/null | grep -o '[0-9]*\.[0-9]*\.[0-9]*' | head -1 || true)
  [[ -z "$v" ]] || [[ "$(printf '%s\n2.16.02\n' "$v" | sort -V | head -1)" != 2.16.02 ]]
}
if need_nasm; then
  echo "== NASM ($NASM_TAG)"
  [[ -d nasm ]] || git clone -q --depth 1 --branch "$NASM_TAG" https://github.com/netwide-assembler/nasm
  (cd nasm && ./autogen.sh && ./configure --prefix=/usr/local && make -j"$J" nasm ndisasm)
  sudo install -m755 nasm/nasm nasm/ndisasm /usr/local/bin/
  # IPP's default flavour looks up /usr/bin/nasm.
  sudo ln -sf /usr/local/bin/nasm /usr/bin/nasm
fi

echo "== static OpenSSL for the SDK host tools ($OPENSSL_TAG)"
[[ -d openssl ]] || git clone -q --depth 1 --branch "$OPENSSL_TAG" https://github.com/openssl/openssl
if [[ ! -f ossl/lib/libcrypto.a ]]; then
  (cd openssl && ./Configure linux-x86_64 no-shared -fPIC no-tests \
      --prefix="$W/ossl" --libdir=lib && make -j"$J" build_libs && make install_dev)
fi

echo "== Intel SGX SDK ($SGX_TAG)"
[[ -d linux-sgx ]] || git clone -q --depth 1 --branch "$SGX_TAG" https://github.com/intel/linux-sgx
cd linux-sgx
git submodule update --init --depth 1 sdk
cd sdk
git submodule update --init --recursive --depth 1
O=prebuilt/dcap/openssl
rm -rf prebuilt && mkdir -p $O/inc $O/lib/linux64
cp -r "$W/ossl/include/openssl" $O/inc/
cp "$W"/ossl/lib/lib{crypto,ssl}.a $O/lib/linux64/
# Manifest that download_prebuilt_dcap.sh accepts as an intact unpack.
find $O -type f -print0 | sort -z | xargs -0 sha256sum \
  > prebuilt/dcap/.openssl-prebuilt_dcap_1.28.tar.gz.sha256
make preparation OFFLINE_BUILD=1 USE_PREBUILT_IPP=no
make ipp-default OFFLINE_BUILD=1 USE_PREBUILT_IPP=no -j"$J"
make sdk_install_pkg_no_mitigation OFFLINE_BUILD=1 USE_PREBUILT_IPP=no WERROR=0 -j"$J"
BIN=$(ls build_infrastructure/linux/installer/bin/sgx_linux_x64_sdk_*.bin | head -1)
sudo mkdir -p /opt/intel
sudo bash "$BIN" --prefix /opt/intel
echo "installed $(basename "$BIN") -> /opt/intel/sgxsdk"
