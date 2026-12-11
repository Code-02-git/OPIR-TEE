#include "common/dcap.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <vector>

#ifdef OPIR_DCAP_VERIFY
#include <sgx_dcap_quoteverify.h>
#include <sgx_ql_quote.h>
#endif

namespace opir::dcap {
namespace {

using namespace layout;

template <typename T>
T Load(const uint8_t* p) {
  T v;
  std::memcpy(&v, p, sizeof(T));
  return v;
}

#ifdef OPIR_DCAP_VERIFY
std::string QvResultName(sgx_ql_qv_result_t r) {
  switch (r) {
    case SGX_QL_QV_RESULT_OK: return "OK";
    case SGX_QL_QV_RESULT_CONFIG_NEEDED: return "CONFIG_NEEDED";
    case SGX_QL_QV_RESULT_OUT_OF_DATE: return "OUT_OF_DATE";
    case SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED:
      return "OUT_OF_DATE_CONFIG_NEEDED";
    case SGX_QL_QV_RESULT_INVALID_SIGNATURE: return "INVALID_SIGNATURE";
    case SGX_QL_QV_RESULT_REVOKED: return "REVOKED";
    case SGX_QL_QV_RESULT_UNSPECIFIED: return "UNSPECIFIED";
    case SGX_QL_QV_RESULT_SW_HARDENING_NEEDED: return "SW_HARDENING_NEEDED";
    case SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED:
      return "CONFIG_AND_SW_HARDENING_NEEDED";
    default: return "UNKNOWN(" + std::to_string(static_cast<int>(r)) + ")";
  }
}

// Signature chain and TCB check with Intel's QVL. Collateral (PCK CRLs, TCB
// info, QE identity) is fetched by the library through the platform's quote
// provider (libdcap_quoteprov.so: az-dcap-client on Azure, or Intel's
// PCCS-backed provider), so passing no collateral here is the intended use.
std::string UtcString(time_t t) {
  char buf[32] = "?";
  std::tm tm{};
  if (gmtime_r(&t, &tm) != nullptr) {
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
  }
  return buf;
}

std::string VerifySignatureChain(const Bytes& quote, std::string* tcb) {
  uint32_t collateral_expired = 1;
  sgx_ql_qv_result_t verdict = SGX_QL_QV_RESULT_UNSPECIFIED;
  // The supplemental data says which dates the collateral carries, so that
  // an expired collateral can be reported with its dates (first hardware
  // run: Azure's THIM cache served collateral past its nextUpdate).
  uint32_t supp_size = 0;
  std::vector<uint8_t> supp;
  if (sgx_qv_get_quote_supplemental_data_size(&supp_size) == SGX_QL_SUCCESS &&
      supp_size >= sizeof(sgx_ql_qv_supplemental_t)) {
    supp.assign(supp_size, 0);
  }
  const time_t now = std::time(nullptr);
  const quote3_error_t err = sgx_qv_verify_quote(
      quote.data(), static_cast<uint32_t>(quote.size()), /*collateral=*/nullptr,
      now, &collateral_expired, &verdict,
      /*qve_report_info=*/nullptr, static_cast<uint32_t>(supp.size()),
      supp.empty() ? nullptr : supp.data());
  if (err != SGX_QL_SUCCESS) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "0x%04x", static_cast<unsigned>(err));
    return std::string("Intel quote verification library error ") + buf;
  }
  *tcb = QvResultName(verdict);
  if (collateral_expired != 0) {
    std::string why =
        "verification collateral has expired (refresh the PCCS/THIM cache)";
    if (!supp.empty()) {
      sgx_ql_qv_supplemental_t sd;
      std::memcpy(&sd, supp.data(), sizeof(sd));
      why += ": earliest expiration " + UtcString(sd.earliest_expiration_date) +
             ", latest issue " + UtcString(sd.latest_issue_date) +
             ", now " + UtcString(now) + ", TCB status " + *tcb;
    }
    return why;
  }
  return "";
}
#endif

}  // namespace

ParsedQuote ParseQuote(const Bytes& quote) {
  if (quote.size() < kMinQuoteBytes) throw DecodeError("SGX quote too short");
  const uint8_t* p = quote.data();
  ParsedQuote q;
  q.version = Load<uint16_t>(p + kOffVersion);
  q.attestation_key_type = Load<uint16_t>(p + kOffAttestationKeyType);
  q.tee_type = Load<uint32_t>(p + kOffTeeType);
  if (q.version != 3 && q.version != 4) {
    throw DecodeError("unsupported SGX quote version " +
                      std::to_string(q.version));
  }
  if (q.version == 4 && q.tee_type != 0) {
    throw DecodeError("quote is not from an SGX enclave");
  }
  const uint32_t sig_len = Load<uint32_t>(p + kOffSignatureLength);
  if (sig_len != quote.size() - kMinQuoteBytes) {
    throw DecodeError("SGX quote signature length does not match its size");
  }
  const uint8_t* b = p + kHeaderBytes;
  std::memcpy(q.body.cpu_svn.data(), b + kOffCpuSvn, 16);
  q.body.misc_select = Load<uint32_t>(b + kOffMiscSelect);
  q.body.attributes_flags = Load<uint64_t>(b + kOffAttributes);
  q.body.attributes_xfrm = Load<uint64_t>(b + kOffAttributes + 8);
  std::memcpy(q.body.mr_enclave.data(), b + kOffMrEnclave, 32);
  std::memcpy(q.body.mr_signer.data(), b + kOffMrSigner, 32);
  q.body.isv_prod_id = Load<uint16_t>(b + kOffIsvProdId);
  q.body.isv_svn = Load<uint16_t>(b + kOffIsvSvn);
  std::memcpy(q.body.report_data.data(), b + kOffReportData, 64);
  return q;
}

bool HaveQuoteVerificationLibrary() {
#ifdef OPIR_DCAP_VERIFY
  return true;
#else
  return false;
#endif
}

std::string CheckTcbStatus(const std::string& tcb_status, const Policy& policy) {
  const auto& ok = policy.accepted_tcb;
  if (tcb_status == "OK" ||
      std::find(ok.begin(), ok.end(), tcb_status) != ok.end()) {
    return "";
  }
  return "platform TCB status " + tcb_status +
         " is not accepted (see --accept-tcb)";
}

std::string CheckAcceptableTcbName(const std::string& name) {
  static const char* const kLevels[] = {
      "OK",          "SW_HARDENING_NEEDED", "CONFIG_NEEDED",
      "CONFIG_AND_SW_HARDENING_NEEDED", "OUT_OF_DATE",
      "OUT_OF_DATE_CONFIG_NEEDED"};
  for (const char* l : kLevels) {
    if (name == l) return "";
  }
  if (name == "INVALID_SIGNATURE" || name == "REVOKED" || name == "UNSPECIFIED") {
    return "--accept-tcb " + name + ": a failed verification cannot be accepted";
  }
  return "--accept-tcb: unknown TCB status '" + name +
         "' (use OK, SW_HARDENING_NEEDED, CONFIG_NEEDED, "
         "CONFIG_AND_SW_HARDENING_NEEDED, OUT_OF_DATE or OUT_OF_DATE_CONFIG_NEEDED)";
}

std::string CheckReportBody(const ReportBody& body, const Policy& policy,
                            const crypto::Digest& expected_binding) {
  if (!policy.mr_enclave && !policy.mr_signer) {
    return "no enclave identity to check: give MRENCLAVE or MRSIGNER";
  }
  // 2. Enclave identity.
  if (policy.mr_enclave &&
      !crypto::ConstTimeEqual(body.mr_enclave.data(), policy.mr_enclave->data(),
                              32)) {
    return "MRENCLAVE mismatch: quote has " + ToHex(body.mr_enclave);
  }
  if (policy.mr_signer) {
    if (!crypto::ConstTimeEqual(body.mr_signer.data(),
                                policy.mr_signer->data(), 32)) {
      return "MRSIGNER mismatch: quote has " + ToHex(body.mr_signer);
    }
    if (policy.isv_prod_id && body.isv_prod_id != *policy.isv_prod_id) {
      return "ISV product id mismatch";
    }
    if (body.isv_svn < policy.min_isv_svn) {
      return "enclave ISVSVN " + std::to_string(body.isv_svn) +
             " is below the required " + std::to_string(policy.min_isv_svn);
    }
  }

  // 3. No debug enclaves: their memory is readable by the host.
  if ((body.attributes_flags & kSgxFlagsDebug) && !policy.allow_debug) {
    return "the enclave runs in debug mode (memory readable by the host)";
  }

  // 4. pk1 and the public parameters are bound to this enclave.
  uint8_t expected[64] = {0};
  std::memcpy(expected, expected_binding.data(), 32);
  if (!crypto::ConstTimeEqual(body.report_data.data(), expected, 64)) {
    return "REPORTDATA does not bind the presented pk1 and parameters";
  }
  return "";
}

VerifyResult VerifyQuote(const Bytes& quote, const Policy& policy,
                         const crypto::Digest& expected_binding) {
  VerifyResult r;
  auto fail = [&](std::string why) {
    r.ok = false;
    r.error = std::move(why);
    return r;
  };
  if (!policy.mr_enclave && !policy.mr_signer) {
    return fail("no enclave identity to check: give MRENCLAVE or MRSIGNER");
  }
  try {
    r.quote = ParseQuote(quote);
  } catch (const DecodeError& e) {
    return fail(e.what());
  }

  // 1. Signature chain and TCB.
#ifdef OPIR_DCAP_VERIFY
  {
    const std::string err = VerifySignatureChain(quote, &r.tcb_status);
    if (!err.empty()) return fail(err);
    const std::string tcb_err = CheckTcbStatus(r.tcb_status, policy);
    if (!tcb_err.empty()) return fail(tcb_err);
  }
#else
  return fail(
      "this build cannot verify SGX DCAP quotes: rebuild with "
      "-DOPIR_DCAP_VERIFY=ON on Linux with libsgx-dcap-quote-verify-dev");
#endif

  // 2-4. Identity, debug bit, REPORTDATA.
  const std::string err = CheckReportBody(r.quote.body, policy, expected_binding);
  if (!err.empty()) return fail(err);
  r.ok = true;
  return r;
}

crypto::Digest ParseDigestHex(const std::string& text) {
  std::string hex;
  for (char c : text) {
    if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(c);
  }
  if (hex.size() != 64) {
    throw std::invalid_argument("expected 32 bytes (64 hex digits), got '" +
                                text + "'");
  }
  crypto::Digest d{};
  for (size_t i = 0; i < 32; ++i) {
    d[i] = static_cast<uint8_t>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
  }
  return d;
}

}  // namespace opir::dcap
