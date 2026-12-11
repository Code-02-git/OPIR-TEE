#pragma once
// Verification of Intel SGX ECDSA (DCAP) quotes by the owner O and client C.
//
// A quote is accepted when
//   1. Intel's Quote Verification Library (libsgx_dcap_quoteverify) verifies
//      its signature chain up to Intel's root CA and the platform's TCB
//      status is in the accepted set (collateral is fetched by the library's
//      quote provider: Azure's THIM via az-dcap-client, or a PCCS);
//   2. the enclave identity matches the policy (MRENCLAVE, and/or MRSIGNER
//      with ISV product id and minimum ISVSVN);
//   3. the enclave is not a debug enclave (unless explicitly allowed); and
//   4. REPORTDATA[0..32) equals ReportDataBinding(pk1, params) and
//      REPORTDATA[32..64) is zero, which binds pk1 and the enforced parameters
//      to the attested enclave.
//
// Steps 2-4 are plain parsing and are always compiled. Step 1 needs Intel's
// library and is compiled only with OPIR_DCAP_VERIFY (CMake option of the same
// name, Linux only). A build without it refuses DCAP quotes instead of
// skipping the signature check.

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "common/crypto.hpp"
#include "common/util.hpp"

namespace opir::dcap {

// Fields of sgx_report_body_t that the policy looks at.
struct ReportBody {
  std::array<uint8_t, 16> cpu_svn{};
  uint32_t misc_select = 0;
  uint64_t attributes_flags = 0;
  uint64_t attributes_xfrm = 0;
  crypto::Digest mr_enclave{};
  crypto::Digest mr_signer{};
  uint16_t isv_prod_id = 0;
  uint16_t isv_svn = 0;
  std::array<uint8_t, 64> report_data{};
};

struct ParsedQuote {
  uint16_t version = 0;
  uint16_t attestation_key_type = 0;
  uint32_t tee_type = 0;
  ReportBody body;
};

inline constexpr uint64_t kSgxFlagsDebug = 0x2;  // SGX_FLAGS_DEBUG

// Layout of sgx_quote3_t (Intel SGX ECDSA Quote Library Reference, "Quote
// Format") that ParseQuote reads: a 48-byte header, the 384-byte
// sgx_report_body_t, a u32 signature length and the signature data. The SGX
// build checks every value against Intel's own headers at compile time
// (sgx/host/quote_layout_check.cpp), so a mistake here cannot wait until the
// first run on SGX hardware.
namespace layout {
inline constexpr size_t kHeaderBytes = 48;
inline constexpr size_t kBodyBytes = 384;
inline constexpr size_t kOffSignatureLength = kHeaderBytes + kBodyBytes;
inline constexpr size_t kMinQuoteBytes = kOffSignatureLength + 4;
// Header fields.
inline constexpr size_t kOffVersion = 0;
inline constexpr size_t kOffAttestationKeyType = 2;
inline constexpr size_t kOffTeeType = 4;  // quote v4; reserved (0) in v3
// Offsets inside sgx_report_body_t.
inline constexpr size_t kOffCpuSvn = 0;
inline constexpr size_t kOffMiscSelect = 16;
inline constexpr size_t kOffAttributes = 48;
inline constexpr size_t kOffMrEnclave = 64;
inline constexpr size_t kOffMrSigner = 128;
inline constexpr size_t kOffIsvProdId = 256;
inline constexpr size_t kOffIsvSvn = 258;
inline constexpr size_t kOffReportData = 320;
}  // namespace layout

// Parses an SGX quote v3 (sgx_quote3_t). Throws DecodeError if malformed.
ParsedQuote ParseQuote(const Bytes& quote);

struct Policy {
  std::optional<crypto::Digest> mr_enclave;
  std::optional<crypto::Digest> mr_signer;
  std::optional<uint16_t> isv_prod_id;  // checked together with mr_signer
  uint16_t min_isv_svn = 0;
  bool allow_debug = false;
  // TCB statuses (sgx_ql_qv_result_t names) that are accepted. "OK" always
  // is. Cloud platforms commonly report SW_HARDENING_NEEDED, meaning the
  // platform is up to date but the CPU needs software mitigations the
  // enclave is expected to apply.
  std::vector<std::string> accepted_tcb = {"OK"};
};

struct VerifyResult {
  bool ok = false;
  std::string error;       // reason when !ok
  std::string tcb_status;  // QVL verdict, e.g. "OK", "SW_HARDENING_NEEDED"
  ParsedQuote quote;
};

VerifyResult VerifyQuote(const Bytes& quote, const Policy& policy,
                         const crypto::Digest& expected_binding);

// The parts of VerifyQuote that do not need Intel's library. VerifyQuote runs
// them only after the library has verified the quote's signature chain, so
// they are separate functions for the unit tests, which cannot produce a
// genuinely signed quote. Each returns "" on success, otherwise the reason.
//
// Step 1's TCB policy: "OK" is always accepted, any other status only if
// listed in policy.accepted_tcb (--accept-tcb).
std::string CheckTcbStatus(const std::string& tcb_status, const Policy& policy);
// Checks one name given to --accept-tcb: "" if it is a TCB status that QVL
// reports (the sgx_ql_qv_result_t names printed by VerifyQuote, e.g.
// SW_HARDENING_NEEDED), otherwise the reason. Names are only ever compared
// as strings, so without this check a misspelt status (CONFIGURATION_NEEDED,
// or the PCS/MAA spelling SWHardeningNeeded) would be accepted silently and
// verification would fail only on SGX hardware. INVALID_SIGNATURE, REVOKED
// and UNSPECIFIED are verification failures, not TCB levels, and cannot be
// accepted.
std::string CheckAcceptableTcbName(const std::string& name);
// Steps 2-4: enclave identity, no debug enclave, and the REPORTDATA binding
// of pk1 and the public parameters.
std::string CheckReportBody(const ReportBody& body, const Policy& policy,
                            const crypto::Digest& expected_binding);

// True if this build links Intel's quote verification library.
bool HaveQuoteVerificationLibrary();

// "abcd..." (64 hex digits) -> digest. Throws std::invalid_argument.
crypto::Digest ParseDigestHex(const std::string& hex);

}  // namespace opir::dcap
