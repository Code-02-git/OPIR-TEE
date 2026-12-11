#!/usr/bin/env bash
# Preflight for SGX hardware mode (Azure DCsv3/DCdsv3 or any SGX2 + DCAP
# machine). Checks, without running an enclave, everything the HW build and
# the HW scripts rely on, and says what to do for each failure:
#
#   bash scripts/check_sgx_hw_env.sh                 # before building
#   bash scripts/check_sgx_hw_env.sh build-sgx-hw    # also checks the build
#
# Exit status: 0 if nothing failed (warnings allowed), 1 otherwise.
set -uo pipefail

B=${1:-}
FAIL=0
pass() { printf '  ok    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAIL=1; }
# grep without -q: with pipefail, grep -q exiting at the first match sends
# SIGPIPE to ldconfig and the pipeline fails (seen on Azure: false FAILs).
have_lib() { ldconfig -p 2>/dev/null | grep "$1" >/dev/null; }
lib_path() { ldconfig -p 2>/dev/null | awk -v l="$1" '$1 == l { print $NF; exit }'; }

echo "== machine"
. /etc/os-release
case "$VERSION_ID" in
  22.04|24.04) pass "Ubuntu $VERSION_ID" ;;
  *) warn "Ubuntu $VERSION_ID: only 22.04 and 24.04 were tested" ;;
esac
for f in sgx avx2 bmi2 aes; do
  if grep -qw "$f" /proc/cpuinfo; then pass "CPU flag $f"; else
    if [[ $f == sgx ]]; then fail "CPU flag sgx missing: not an SGX VM (Azure: DCsv3/DCdsv3, security type Standard or Trusted launch)"
    else fail "CPU flag $f missing (the vendored libraries need AES-NI, AVX2 and BMI2)"; fi
  fi
done
if grep -qw sgx_lc /proc/cpuinfo; then pass "flexible launch control (sgx_lc)"; else
  warn "no sgx_lc flag: the in-kernel driver needs flexible launch control"; fi
KV=$(uname -r | cut -d. -f1-2)
KERNEL_EDMM=0
if [[ "$(printf '%s\n6.0\n' "$KV" | sort -V | head -1)" == 6.0 ]]; then
  KERNEL_EDMM=1
  pass "kernel $(uname -r) (>= 6.0: in-kernel driver with EDMM, needed only for -DOPIR_SGX_EDMM=ON)"
else
  pass "kernel $(uname -r) (< 6.0: no EDMM; fine for the default build, which commits the heap at load)"
fi
# EPC size: from sysfs (kernel >= 5.17, readable without root), else from
# the kernel log (Ubuntu restricts dmesg to root: kernel.dmesg_restrict=1).
EPC_BYTES=0
EPC_SRC=""
for f in /sys/devices/system/node/node*/x86/sgx_total_bytes; do
  [[ -r $f ]] || continue
  EPC_BYTES=$(( EPC_BYTES + $(cat "$f") ))
  EPC_SRC=sysfs
done
if (( EPC_BYTES == 0 )); then
  while read -r lo hi; do
    EPC_BYTES=$(( EPC_BYTES + hi - lo + 1 ))
  done < <(dmesg 2>/dev/null | grep -o 'EPC section 0x[0-9a-f]*-0x[0-9a-f]*' | sed 's/EPC section //; s/-/ /')
  EPC_SRC=dmesg
fi
if (( EPC_BYTES > 0 )); then pass "EPC: about $(( EPC_BYTES >> 30 )) GiB ($EPC_SRC)"; else
  warn "EPC size unknown (no sgx_total_bytes in sysfs, and dmesg needs root: run this script with sudo); a DC32ds_v3 has 192 GiB"; fi

echo "== SGX devices and permissions"
for d in /dev/sgx_enclave /dev/sgx_provision; do
  if [[ -e $d ]]; then
    if [[ -r $d && -w $d ]]; then pass "$d (readable and writable by $(id -un))"
    else fail "$d exists but $(id -un) cannot open it: sudo usermod -aG sgx,sgx_prv $(id -un), then log out and in"; fi
  else
    fail "$d missing: no in-kernel SGX driver or not an SGX VM"
  fi
done

echo "== Intel SGX SDK and SGX-SSL (build time)"
SDK=${SGX_SDK:-/opt/intel/sgxsdk}
[[ -x $SDK/bin/x64/sgx_sign ]] && pass "SGX SDK in $SDK" \
  || fail "SGX SDK missing: sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure"
[[ -f /opt/intel/sgxssl/lib64/libsgx_tsgxssl.a ]] && pass "SGX-SSL in /opt/intel/sgxssl" \
  || fail "SGX-SSL missing: sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure"
[[ -f /opt/intel/opir-deps.txt ]] && pass "toolchain record /opt/intel/opir-deps.txt (quote it with your results)" \
  || warn "no /opt/intel/opir-deps.txt: the install script was not run"

echo "== SGX runtime and DCAP (run time)"
U=$(lib_path libsgx_urts.so.2)
if [[ -z "$U" ]]; then fail "libsgx_urts.so.2 not in the system library path: install libsgx-urts (--hw)"
elif [[ "$U" == "$SDK"/* || "$U" == /opt/intel/sgxsdk/* ]]; then fail "libsgx_urts.so.2 resolves to the SDK stub $U: remove $SDK/lib64 from /etc/ld.so.conf.d and LD_LIBRARY_PATH"
else pass "libsgx_urts.so.2 -> $U (PSW)"; fi
# The SDK's environment script adds sdk_libs (simulation libraries only),
# which is harmless; lib64 holds the stub libsgx_urts.so.2.
if [[ ":${LD_LIBRARY_PATH:-}:" == *:"$SDK"/lib64:* ]]; then
  fail "LD_LIBRARY_PATH contains $SDK/lib64: the HW server would load the SDK's stub libsgx_urts.so.2. Remove it"
fi
have_lib libsgx_dcap_ql.so.1 && pass "libsgx_dcap_ql.so.1 (quote generation)" || fail "libsgx_dcap_ql missing: install libsgx-dcap-ql (--hw)"
have_lib libsgx_dcap_quoteverify.so.1 && pass "libsgx_dcap_quoteverify.so.1 (QVL)" || fail "libsgx_dcap_quoteverify missing: install libsgx-dcap-quote-verify (--hw)"
have_lib libsgx_pce_logic.so && pass "PCE logic" || fail "libsgx-pce-logic missing (--hw)"
have_lib libsgx_qe3_logic.so && pass "QE3 logic" || fail "libsgx-qe3-logic missing (--hw)"
[[ -f /usr/include/sgx_dcap_ql_wrapper.h ]] && pass "DCAP headers (-dev packages)" || fail "DCAP headers missing: install libsgx-dcap-ql-dev and libsgx-dcap-quote-verify-dev (--hw)"

# libsgx-dcap-ql quotes in-process (QE3/PCE loaded by the server itself)
# unless SGX_AESM_ADDR is set; then it asks the aesmd service instead, which
# neither this artifact nor docker/Dockerfile.sgx-hw installs.
if [[ -n "${SGX_AESM_ADDR:-}" ]]; then
  if [[ -S /var/run/aesmd/aesm.socket ]]; then
    warn "SGX_AESM_ADDR is set: quotes come from the aesmd service (out-of-process), not in-process"
  else
    fail "SGX_AESM_ADDR is set but no aesmd is running (/var/run/aesmd/aesm.socket): unset SGX_AESM_ADDR for in-process quoting"
  fi
fi
for ae in libsgx_qe3.signed.so libsgx_pce.signed.so; do
  if compgen -G "/usr/lib/x86_64-linux-gnu/$ae*" >/dev/null || compgen -G "/usr/lib/$ae*" >/dev/null; then pass "$ae (in-process quoting enclave)"
  else fail "$ae missing: install libsgx-ae-qe3 / libsgx-ae-pce (--hw)"; fi
done
QP1=$(lib_path libdcap_quoteprov.so.1); QP0=$(lib_path libdcap_quoteprov.so)
if [[ -n "$QP1" ]]; then
  pass "quote provider: $QP1 (Intel QPL; loaded first)"
  if [[ -f /etc/sgx_default_qcnl.conf ]] && grep -q acccache.azure.net /etc/sgx_default_qcnl.conf; then
    pass "/etc/sgx_default_qcnl.conf points at Azure THIM (PCK certificates)"
  elif grep -qi microsoft /sys/class/dmi/id/sys_vendor 2>/dev/null; then
    fail "on Azure, /etc/sgx_default_qcnl.conf must point at THIM: sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure"
  else
    warn "/etc/sgx_default_qcnl.conf does not point at Azure THIM: fine only if it names your PCCS"
  fi
  # The collateral must be current, or every quote fails verification with
  # "collateral has expired" (the global THIM cache served a 2021 QE identity
  # on the first hardware run).
  CS=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("collateral_service") or json.load(open(sys.argv[1])).get("pccs_url",""))' \
       /etc/sgx_default_qcnl.conf 2>/dev/null || true)
  if [[ -n "$CS" ]]; then
    QE_NEXT=$(curl -fsS -m 10 "${CS%/}/qe/identity" 2>/dev/null \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["enclaveIdentity"]["nextUpdate"])' 2>/dev/null || true)
    if [[ -z "$QE_NEXT" ]]; then
      warn "could not read the QE identity from $CS (collateral freshness not checked)"
    elif [[ $(date -u -d "$QE_NEXT" +%s 2>/dev/null || echo 0) -gt $(date -u +%s) ]]; then
      pass "collateral from $CS is current (QE identity nextUpdate $QE_NEXT)"
    else
      fail "collateral from $CS has expired (QE identity nextUpdate $QE_NEXT): quotes will fail; set collateral_service to https://api.trustedservices.intel.com/sgx/certification/v4/ (sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure)"
    fi
  fi
elif [[ -n "$QP0" ]]; then
  pass "quote provider: $QP0 (az-dcap-client)"
else
  fail "no DCAP quote provider (libdcap_quoteprov): sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure"
fi
if grep -qi microsoft /sys/class/dmi/id/sys_vendor 2>/dev/null; then
  if curl -fsS -m 5 -H metadata:true \
      "http://169.254.169.254/metadata/THIM/sgx/certification/v3/pckcert?api-version=2021-07-22-preview" \
      -o /dev/null 2>/dev/null; then
    pass "Azure THIM endpoint answers"
  else
    # The endpoint needs query parameters for a real certificate; an HTTP
    # error still proves it is reachable.
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H metadata:true \
      "http://169.254.169.254/metadata/THIM/sgx/certification/v3/pckcert?api-version=2021-07-22-preview")
    [[ "$code" =~ ^[1-5][0-9][0-9]$ ]] && pass "Azure THIM endpoint reachable (HTTP $code without parameters)" \
      || warn "Azure THIM endpoint 169.254.169.254 not reachable"
  fi
fi

if [[ -n "$B" ]]; then
  echo "== build folder $B"
  S="$B/opir_server_sgx"
  if [[ ! -x "$S" ]]; then fail "$S missing: bash scripts/build_sgx.sh HW"
  else
    if readelf -d "$S" | grep -E 'R(UN)?PATH' >/dev/null; then fail "$S has a run path: $(readelf -d "$S" | grep -E 'R(UN)?PATH')"
    else pass "$S has no run path"; fi
    for l in libsgx_urts.so.2 libsgx_dcap_ql.so.1; do
      readelf -d "$S" | grep "NEEDED.*$l" >/dev/null && pass "$S needs $l" || fail "$S does not link $l: it is not a HW build"
    done
    got=$(ldd "$S" 2>/dev/null | awk '$1 == "libsgx_urts.so.2" && $3 ~ /^\// { print $3 }')
    [[ -n "$got" && "$got" != "$SDK"/* && "$got" != /opt/intel/sgxsdk/* ]] && pass "at run time libsgx_urts.so.2 -> $got" \
      || fail "at run time libsgx_urts.so.2 -> ${got:-not found}"
  fi
  [[ -f "$B/opir_enclave.signed.so" ]] && pass "signed enclave" || fail "$B/opir_enclave.signed.so missing"
  # The default build commits HeapMaxSize and every TCS stack when the
  # enclave is loaded (no EDMM), so they must fit in the EPC; otherwise the
  # kernel pages EPC and every enclave memory access slows down.
  X="$B/sgx/Enclave.config.xml"
  if [[ -f "$X" ]]; then
    xv() { sed -n "s:.*<$1>\(.*\)</$1>.*:\1:p" "$X" | head -1; }
    HEAP=$(( $(xv HeapMaxSize) )); HMIN=$(( $(xv HeapMinSize) ))
    STK=$(( $(xv StackMaxSize) )); TCS=$(( $(xv TCSNum) )); MISC=$(( $(xv MiscSelect) ))
    NEED=$(( HEAP + TCS * STK ))
    if (( MISC & 1 )); then
      pass "EDMM build: $(( HMIN >> 20 )) MB of heap at load, up to $(( HEAP >> 20 )) MB on demand"
      (( KERNEL_EDMM )) || fail "EDMM build (-DOPIR_SGX_EDMM=ON) needs a kernel >= 6.0; rebuild without it"
    else
      pass "heap $(( HEAP >> 20 )) MB and $TCS stacks of $(( STK >> 20 )) MB committed at load (no EDMM)"
    fi
    if (( EPC_BYTES > 0 )); then
      if (( NEED > EPC_BYTES )); then
        fail "heap + stacks ($(( NEED >> 30 )) GiB) exceed the EPC ($(( EPC_BYTES >> 30 )) GiB): lower -DOPIR_SGX_HEAP_MB"
      elif (( NEED * 10 > EPC_BYTES * 9 )); then
        warn "heap + stacks ($(( NEED >> 30 )) GiB) use more than 90% of the EPC ($(( EPC_BYTES >> 30 )) GiB)"
      fi
    fi
    if (( EPC_BYTES == 0 )); then
      warn "heap + stacks = $(( NEED >> 20 )) MB not checked against the EPC (EPC size unknown, see above)"
    fi
  else
    warn "$X missing: cannot check the enclave size against the EPC"
  fi
  if [[ -f "$X" ]]; then
    DD=$(sed -n 's:.*<DisableDebug>\(.*\)</DisableDebug>.*:\1:p' "$X" | head -1)
    if [[ "$DD" == 1 ]]; then pass "enclave signed with DisableDebug=1 (production; O and C refuse debug enclaves)"
    else fail "enclave signed as a debug enclave (DisableDebug=${DD:-?}, -DOPIR_SGX_DEBUG=ON): O and C refuse its quote unless --allow-debug-enclave"; fi
  fi
  [[ -s "$B/opir_enclave.mrenclave" ]] && pass "MRENCLAVE $(cut -c1-16 "$B/opir_enclave.mrenclave")..." || fail "$B/opir_enclave.mrenclave missing"
  if grep -q 'SGX_MODE:STRING=HW' "$B/CMakeCache.txt" 2>/dev/null; then pass "configured with SGX_MODE=HW"
  else fail "$B is not a HW build (SGX_MODE in CMakeCache.txt)"; fi
  grep -q 'OPIR_DCAP_VERIFY:BOOL=ON' "$B/CMakeCache.txt" 2>/dev/null && pass "O and C built with DCAP verification" \
    || fail "O and C in $B were built without -DOPIR_DCAP_VERIFY=ON: they refuse DCAP quotes"
fi

echo
if [[ $FAIL -eq 0 ]]; then echo "preflight: no failures"; else echo "preflight: fix the FAIL lines above"; fi
exit $FAIL
