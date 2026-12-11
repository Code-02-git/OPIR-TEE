// Trusted side of the SGX build: ECALL bodies and the small runtime services
// the shared OPIR code and the vendored libraries need inside the enclave
// (clock, untrusted memory).
//
// The protocol logic itself is src/server/enclave.cpp and
// src/server/dispatch.cpp, compiled unchanged into the enclave.

#include <sgx_trts.h>
#include <sgx_utils.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>

#include "Enclave_t.h"
#include "sgx/common/init_config.hpp"
#include "server/dispatch.hpp"
#include "server/enclave.hpp"

using namespace opir;

// ---------------------------------------------------------------------------
// Services used by util.hpp (Stopwatch) and the vendored backends
// (serverBackend.hpp, OPIR PATCH 6).
// ---------------------------------------------------------------------------
extern "C" uint64_t opir_enclave_now_ns() {
  uint64_t t = 0;
  if (ocall_measure_time(&t) != SGX_SUCCESS) return 0;
  return t;
}

extern "C" uint8_t* opir_untrusted_alloc(uint64_t bytes) {
  uint8_t* p = nullptr;
  if (ocall_untrusted_alloc(&p, bytes) != SGX_SUCCESS || p == nullptr) {
    throw std::runtime_error("host could not allocate untrusted memory");
  }
  // A malicious host could hand back a pointer into the enclave and make the
  // ORAM overwrite enclave memory. Refuse anything not entirely outside.
  if (!sgx_is_outside_enclave(p, bytes)) {
    throw std::runtime_error("host returned memory that overlaps the enclave");
  }
  return p;
}

extern "C" void opir_untrusted_free(uint8_t* p) {
  if (p != nullptr) ocall_untrusted_free(p);
}

// printf for the vendored libraries (declared in shim/opir_enclave_prelude.h).
// Diagnostics only; the text goes to the host's stderr.
extern "C" int printf(const char* fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  const int n = std::vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  ocall_print_string(buf);
  return n;
}

extern "C" int puts(const char* s) {
  ocall_print_string(s);
  ocall_print_string("\n");
  return 0;
}

// ---------------------------------------------------------------------------
// Enclave state
// ---------------------------------------------------------------------------
namespace {

// The Enclave object is created once by ecall_init and lives as long as the
// enclave: there is no destroy ECALL, so no request can ever race with its
// destruction. Other ECALLs read the pointer with acquire semantics; it is
// published only after construction has finished.
std::mutex g_init_mu;
std::atomic<Enclave*> g_enclave{nullptr};

Enclave* Current() { return g_enclave.load(std::memory_order_acquire); }

void CopyMsg(char* msg, size_t cap, const char* text) {
  if (msg == nullptr || cap == 0) return;
  std::snprintf(msg, cap, "%s", text);
}

#ifndef OPIR_SGX_HW_ENCLAVE
// MRENCLAVE of this enclave, from a report targeted at itself.
crypto::Digest SelfMeasurement() {
  const sgx_report_t* r = sgx_self_report();
  crypto::Digest d{};
  std::memcpy(d.data(), r->body.mr_enclave.m, d.size());
  return d;
}
#endif

}  // namespace

// ---------------------------------------------------------------------------
// ECALLs
// ---------------------------------------------------------------------------
int ecall_init(const uint8_t* cfg_bytes, size_t cfg_len, char* msg,
               size_t msg_cap) {
  try {
    std::lock_guard<std::mutex> lock(g_init_mu);
    if (Current() != nullptr) throw std::runtime_error("enclave already initialised");
    if (cfg_bytes == nullptr) throw std::runtime_error("missing init config");
    const sgxcfg::InitConfig ic = sgxcfg::Decode(cfg_bytes, cfg_len);

    EnclaveConfig cfg;
    cfg.capacity = ic.capacity;
    cfg.update = UpdateParams{ic.b_plus_max, ic.b_minus_max};
    cfg.map_kind = ic.map_kind;
    cfg.enclave_cache_bytes = ic.enclave_cache_bytes;
    cfg.shuffle_heap_bytes = ic.shuffle_heap_bytes;
    cfg.max_query_batch = ic.max_query_batch;
    // Every OpenMP thread and every concurrent ECALL occupies a TCS
    // (sgxcfg::CheckTcsBudget, unit-tested in tests/test_sgx_config.cpp).
    const std::string tcs_err = sgxcfg::CheckTcsBudget(ic, TCS_NUM);
    if (!tcs_err.empty()) throw std::runtime_error(tcs_err);
    cfg.threads = ic.threads;
    // Report the OpenMP team and the lookup batching on the host's stderr
    // (public facts; see EnclaveConfig::log_stats).
    cfg.log_stats = true;

    switch (ic.quote_mode) {
      case sgxcfg::QuoteMode::kSimulated:
#ifdef OPIR_SGX_HW_ENCLAVE
        // The hardware enclave never signs a simulated quote: a host could
        // otherwise make a production enclave vouch for a key of its choice
        // under an attestation root it controls.
        throw std::runtime_error(
            "the hardware enclave only produces DCAP quotes");
#else
        cfg.attestation_root_der = ic.sim_root_der;
        cfg.measurement = SelfMeasurement();
        break;
#endif
      case sgxcfg::QuoteMode::kDcap:
        cfg.external_quote = true;
        break;
    }
    auto* e = new Enclave(cfg);
    g_enclave.store(e, std::memory_order_release);
    CopyMsg(msg, msg_cap, "");
    return 0;
  } catch (const std::exception& e) {
    CopyMsg(msg, msg_cap, e.what());
    return 1;
  } catch (...) {
    CopyMsg(msg, msg_cap, "enclave initialisation failed");
    return 1;
  }
}

int ecall_create_report(const sgx_target_info_t* qe_target,
                        sgx_report_t* report) {
  try {
    Enclave* e = Current();
    if (e == nullptr || qe_target == nullptr || report == nullptr) return 1;
    const auto rd = e->ReportData();
    sgx_report_data_t data;
    static_assert(sizeof(data.d) == 64);
    std::memcpy(data.d, rd.data(), 64);
    return sgx_create_report(qe_target, &data, report) == SGX_SUCCESS ? 0 : 1;
  } catch (...) {
    return 1;
  }
}

int ecall_set_quote(const uint8_t* quote, size_t len) {
  try {
    Enclave* e = Current();
    if (e == nullptr || quote == nullptr) return 1;
    e->SetExternalQuote(Bytes(quote, quote + len));
    return 0;
  } catch (...) {
    return 1;
  }
}

int ecall_handle(uint8_t type, const uint8_t* in, size_t in_len,
                 uint8_t* out_type, uint8_t* out, size_t out_cap,
                 size_t* out_len) {
  Reply r;
  Enclave* e = Current();
  if (e == nullptr) {
    r = Reply{static_cast<uint8_t>(proto::Msg::kError),
              proto::EncodeErrorMessage("enclave not initialised")};
  } else {
    r = HandleRequest(*e, type, in, in == nullptr ? 0 : in_len);
  }
  *out_type = r.type;
  *out_len = r.payload.size();
  if (r.payload.size() > out_cap) return 1;
  if (!r.payload.empty()) std::memcpy(out, r.payload.data(), r.payload.size());
  return 0;
}

int ecall_identity(uint8_t* mr_enclave, uint8_t* mr_signer,
                   uint16_t* isv_prod_id, uint16_t* isv_svn,
                   uint64_t* attributes) {
  const sgx_report_t* r = sgx_self_report();
  std::memcpy(mr_enclave, r->body.mr_enclave.m, 32);
  std::memcpy(mr_signer, r->body.mr_signer.m, 32);
  *isv_prod_id = r->body.isv_prod_id;
  *isv_svn = r->body.isv_svn;
  *attributes = r->body.attributes.flags;
  return 0;
}
