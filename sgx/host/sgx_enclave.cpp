#include "sgx/host/sgx_enclave.hpp"

#include <sgx_urts.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <vector>

#include "Enclave_u.h"
#include "common/protocol.hpp"

#ifdef OPIR_SGX_HW
#include <sgx_dcap_ql_wrapper.h>
#endif

// ---------------------------------------------------------------------------
// OCALLs (declared by sgx_edger8r in Enclave_u.h)
// ---------------------------------------------------------------------------
extern "C" {

void ocall_print_string(const char* str) { std::fputs(str, stderr); }

void ocall_FAIL() {
  std::fputs("enclave: fatal assertion failure\n", stderr);
  std::abort();
}

uint64_t ocall_measure_time() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

uint8_t* ocall_untrusted_alloc(uint64_t bytes) {
  // Pages are committed lazily by the OS; the ORAM writes every page before
  // it reads it.
  return static_cast<uint8_t*>(std::malloc(bytes == 0 ? 1 : bytes));
}

void ocall_untrusted_free(uint8_t* p) { std::free(p); }

}  // extern "C"

namespace opir::sgxhost {
namespace {

std::string SgxError(const char* what, sgx_status_t st) {
  char buf[160];
  std::snprintf(buf, sizeof(buf), "%s failed: sgx_status_t 0x%04x", what,
                static_cast<unsigned>(st));
  std::string s = buf;
  switch (st) {
    case SGX_ERROR_NO_DEVICE:
      s += " (no SGX device: check /dev/sgx_enclave and the BIOS/VM settings)";
      break;
    case SGX_ERROR_OUT_OF_EPC:
      s += " (out of EPC memory: the heap (-DOPIR_SGX_HEAP_MB) and the TCS stacks are committed at load and must fit in the EPC)";
      break;
    case SGX_ERROR_OUT_OF_MEMORY:
      s += " (out of memory: lower -DOPIR_SGX_HEAP_MB or --capacity)";
      break;
    case SGX_ERROR_ENCLAVE_FILE_ACCESS:
      s += " (cannot open the enclave file)";
      break;
    case SGX_ERROR_INVALID_ENCLAVE:
    case SGX_ERROR_INVALID_SIGNATURE:
      s += " (invalid or unsigned enclave image)";
      break;
    case SGX_ERROR_NDEBUG_ENCLAVE:
      s += " (enclave is signed for production; run without --debug)";
      break;
    default:
      break;
  }
  return s;
}

void Check(const char* what, sgx_status_t st) {
  if (st != SGX_SUCCESS) throw std::runtime_error(SgxError(what, st));
}

}  // namespace

bool HardwareMode() {
#ifdef OPIR_SGX_HW
  return true;
#else
  return false;
#endif
}

SgxEnclave::SgxEnclave(const std::string& path, bool debug) {
  sgx_enclave_id_t eid = 0;
  Check("sgx_create_enclave",
        sgx_create_enclave(path.c_str(), debug ? 1 : 0, nullptr, nullptr, &eid,
                           nullptr));
  eid_ = eid;
}

SgxEnclave::~SgxEnclave() {
  // There is no destroy ECALL: the trusted state lives until the enclave is
  // torn down here, after the host has stopped serving.
  if (eid_ != 0) sgx_destroy_enclave(eid_);
}

void SgxEnclave::Init(const sgxcfg::InitConfig& cfg) {
  const Bytes blob = sgxcfg::Encode(cfg);
  char msg[512] = {0};
  int ret = -1;
  Check("ecall_init",
        ecall_init(eid_, &ret, blob.data(), blob.size(), msg, sizeof(msg)));
  if (ret != 0) throw std::runtime_error(std::string("enclave: ") + msg);
}

size_t SgxEnclave::AttachDcapQuote() {
#ifdef OPIR_SGX_HW
  sgx_target_info_t qe_target;
  std::memset(&qe_target, 0, sizeof(qe_target));
  quote3_error_t qe = sgx_qe_get_target_info(&qe_target);
  if (qe != SGX_QL_SUCCESS) {
    char buf[200];
    std::snprintf(buf, sizeof(buf),
                  "sgx_qe_get_target_info failed: 0x%04x (is the DCAP quote "
                  "provider installed and configured? see docs/AZURE.md)",
                  static_cast<unsigned>(qe));
    throw std::runtime_error(buf);
  }
  sgx_report_t report;
  std::memset(&report, 0, sizeof(report));
  int ret = -1;
  Check("ecall_create_report",
        ecall_create_report(eid_, &ret, &qe_target, &report));
  if (ret != 0) throw std::runtime_error("enclave could not create a report");

  uint32_t size = 0;
  qe = sgx_qe_get_quote_size(&size);
  if (qe != SGX_QL_SUCCESS) {
    throw std::runtime_error("sgx_qe_get_quote_size failed: " +
                             std::to_string(static_cast<unsigned>(qe)));
  }
  Bytes quote(size);
  qe = sgx_qe_get_quote(&report, size, quote.data());
  if (qe != SGX_QL_SUCCESS) {
    char buf[200];
    std::snprintf(buf, sizeof(buf),
                  "sgx_qe_get_quote failed: 0x%04x (the platform may lack PCK "
                  "certificates: check the quote provider / PCCS)",
                  static_cast<unsigned>(qe));
    throw std::runtime_error(buf);
  }
  Check("ecall_set_quote", ecall_set_quote(eid_, &ret, quote.data(), quote.size()));
  if (ret != 0) throw std::runtime_error("enclave refused the quote");
  return quote.size();
#else
  throw std::runtime_error(
      "DCAP quotes need the hardware build (SGX_MODE=HW); the simulation "
      "build uses a simulated quote (--sim-attest-root-key)");
#endif
}

Identity SgxEnclave::GetIdentity() {
  Identity id;
  int ret = -1;
  Check("ecall_identity",
        ecall_identity(eid_, &ret, id.mr_enclave.data(), id.mr_signer.data(),
                       &id.isv_prod_id, &id.isv_svn, &id.attributes));
  return id;
}

Reply SgxEnclave::Handle(uint8_t type, const Bytes& payload) {
  // The edge routine copies the whole [out] buffer back, so keep it small:
  // every reply except INFO is a few hundred bytes. INFO (which may carry a
  // DCAP quote with its certificate chain) is idempotent and is retried with
  // the size the enclave reports.
  static constexpr size_t kReplyCap = 16u << 10;
  thread_local std::vector<uint8_t> buf(kReplyCap);
  Reply r;
  for (int attempt = 0; attempt < 2; ++attempt) {
    size_t out_len = 0;
    int ret = -1;
    const sgx_status_t st = ecall_handle(
        eid_, &ret, type, payload.empty() ? nullptr : payload.data(),
        payload.size(), &r.type, buf.data(), buf.size(), &out_len);
    if (st != SGX_SUCCESS) {
      r.type = static_cast<uint8_t>(proto::Msg::kError);
      r.payload = proto::EncodeErrorMessage(SgxError("ecall_handle", st));
      return r;
    }
    if (ret == 0) {
      r.payload.assign(buf.begin(), buf.begin() + out_len);
      return r;
    }
    if (type != static_cast<uint8_t>(proto::Msg::kGetInfo) || out_len > (64u << 20)) {
      break;
    }
    buf.resize(out_len);
  }
  r.type = static_cast<uint8_t>(proto::Msg::kError);
  r.payload = proto::EncodeErrorMessage("enclave reply too large");
  return r;
}
}  // namespace opir::sgxhost
