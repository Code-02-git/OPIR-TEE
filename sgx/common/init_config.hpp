#pragma once
// Configuration the untrusted host passes to ecall_init. Everything in it is
// public: the enclave generates (pk1, sk1) itself and receives the owner key
// k only later, encrypted under pk1 (PROVISION_KEY). The parameters below
// are bound into the attestation quote, so a host that passes different
// values is detected by the owner and clients.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>

#include "common/crypto.hpp"
#include "common/types.hpp"
#include "common/util.hpp"

namespace opir::sgxcfg {

enum class QuoteMode : uint8_t {
  kSimulated = 1,  // simulated quote signed by sim_root_der (SGX_MODE=SIM only)
  kDcap = 2,       // genuine DCAP quote, attached after init (SGX_MODE=HW)
};

struct InitConfig {
  uint64_t capacity = 0;
  uint32_t b_plus_max = 256;
  uint32_t b_minus_max = 32;
  MapKind map_kind = MapKind::kOMap;
  uint64_t enclave_cache_bytes = 64ULL << 20;
  uint64_t shuffle_heap_bytes = 64ULL << 20;
  // OpenMP worker threads inside the enclave (EnclaveConfig::threads).
  uint32_t threads = 8;
  // Most lookups per ParOMap::FindBatch (EnclaveConfig::max_query_batch).
  uint32_t max_query_batch = 256;
  // Most ECALLs the host makes at once (the --max-inflight option). The
  // enclave checks that threads + max_inflight + 1 TCS fit in its TCSNum.
  uint32_t max_inflight = 16;
  QuoteMode quote_mode = QuoteMode::kDcap;
  Bytes sim_root_der;          // kSimulated
};

// TCS budget (checked by ecall_init). Every OpenMP thread and every
// concurrent ECALL occupies a TCS. All parallel regions run on one enclave
// thread (ParExecutor) with `threads` threads, that thread included;
// ParOMap's write-back runs 2 threads per shard, i.e. at least 4 (2 shards).
// One TCS stays spare (ecall_init itself, GET_INFO during start-up).
inline uint64_t TcsNeeded(uint32_t threads, uint32_t max_inflight) {
  return std::max<uint64_t>(threads, 4) + uint64_t{max_inflight} + 1;
}

// Empty if c fits an enclave with tcs_num TCS, otherwise the reason.
inline std::string CheckTcsBudget(const InitConfig& c, uint64_t tcs_num) {
  if (c.threads == 0 || c.max_inflight == 0) {
    return "threads and max_inflight must be positive";
  }
  if (TcsNeeded(c.threads, c.max_inflight) > tcs_num) {
    return "threads (" + std::to_string(c.threads) + ") + max-inflight (" +
           std::to_string(c.max_inflight) + ") + 1 exceeds the " +
           std::to_string(tcs_num) +
           " TCS of this enclave; rebuild with a larger -DOPIR_SGX_TCS or lower them";
  }
  return "";
}

inline Bytes Encode(const InitConfig& c) {
  ByteWriter w;
  w.Raw("OPIRinit4", 9);
  w.U64(c.capacity);
  w.U32(c.b_plus_max);
  w.U32(c.b_minus_max);
  w.U8(static_cast<uint8_t>(c.map_kind));
  w.U64(c.enclave_cache_bytes);
  w.U64(c.shuffle_heap_bytes);
  w.U32(c.threads);
  w.U32(c.max_query_batch);
  w.U32(c.max_inflight);
  w.U8(static_cast<uint8_t>(c.quote_mode));
  w.Blob(c.sim_root_der);
  return w.Take();
}

inline InitConfig Decode(const uint8_t* p, size_t n) {
  ByteReader r(p, n);
  char magic[9];
  r.Raw(magic, 9);
  if (std::memcmp(magic, "OPIRinit4", 9) != 0) throw DecodeError("bad init config");
  InitConfig c;
  c.capacity = r.U64();
  c.b_plus_max = r.U32();
  c.b_minus_max = r.U32();
  const uint8_t kind = r.U8();
  if (kind != static_cast<uint8_t>(MapKind::kOMap)) {
    throw DecodeError("bad map kind");
  }
  c.map_kind = static_cast<MapKind>(kind);
  c.enclave_cache_bytes = r.U64();
  c.shuffle_heap_bytes = r.U64();
  c.threads = r.U32();
  c.max_query_batch = r.U32();
  c.max_inflight = r.U32();
  const uint8_t qm = r.U8();
  if (qm != 1 && qm != 2) throw DecodeError("bad quote mode");
  c.quote_mode = static_cast<QuoteMode>(qm);
  c.sim_root_der = r.Blob(4096);
  r.ExpectEnd();
  return c;
}

}  // namespace opir::sgxcfg
