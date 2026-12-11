#pragma once
// The trusted part of server S (Figures 1 and 2). The SGX build (sgx/)
// compiles this class into the enclave and reaches it through one ECALL per
// request (sgx/enclave/opir.edl); the unit tests run it directly. In
// both, everything the untrusted host can observe goes through:
//   * the arguments and return values of these methods (ciphertexts and
//     public sizes/timings only), and
//   * the external-memory backends of obliviouslabs/oram and odslib/oblsort
//     (encrypted, authenticated 4 KB pages; the access trace is what the
//     obliviousness tests record).
//
// Concurrency. Every method may be called from several host threads at once.
// The public-key work of a query (Dec(sk1, encindex), Enc(pk2, item)) runs
// concurrently on the calling threads. The lookups themselves are group-
// committed: queries that arrive while a batch is running wait, and the next
// batch serves all of them with one ParOMap::FindBatch, which spreads the
// lookups over the map's shards and runs the shards in parallel (OpenMP
// worker threads inside the enclave). Every OpenMP parallel region runs on
// one dedicated enclave thread (ParExecutor), so the enclave has exactly
// EnclaveConfig::threads OpenMP threads whichever ECALL asked for the work. The batch size is the number of
// queries in flight, which the host sees anyway (one ECALL each). Updates
// take the same map lock, so a query sees the map before or after an epoch.
// GetInfo never waits for preprocessing, a batch or an update.
//
// Fail-stop. If an operation on the map fails part-way (an exception from
// the ORAM, e.g. a page that does not authenticate, or out of memory), the
// map may be inconsistent. The enclave then refuses every later request
// instead of answering from a damaged map.

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "common/attestation.hpp"
#include "common/crypto.hpp"
#include "common/protocol.hpp"
#include "common/types.hpp"
#include "server/omap_backend.hpp"
#include "server/par_executor.hpp"

namespace opir {

struct EnclaveError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct EnclaveConfig {
  uint64_t capacity = 0;  // maximum number of records ever stored
  UpdateParams update;
  MapKind map_kind = MapKind::kOMap;
  uint64_t enclave_cache_bytes = 64ULL << 20;  // ORAM tree-top cache
  uint64_t shuffle_heap_bytes = 64ULL << 20;   // oblsort working memory
  // OpenMP worker threads for the batched map operations, the shuffles and
  // record decryption (0 = OpenMP default). In SGX hardware mode each one
  // needs a TCS of its own, on top of the host threads that make ECALLs.
  uint32_t threads = 0;
  // Most lookups in one FindBatch (queries waiting beyond it go in the next).
  uint32_t max_query_batch = 256;

  // Simulated quote (SGX SIM, unit tests): DER private key of the simulated
  // quoting enclave, and the measurement the quote reports (default:
  // attest::EnclaveMeasurement(); the SGX simulation build passes its real
  // MRENCLAVE).
  Bytes attestation_root_der;
  std::optional<crypto::Digest> measurement;
  // SGX hardware: the quote is produced outside the class (EREPORT over
  // ReportData(), then Intel's quoting enclave) and attached with
  // SetExternalQuote().
  bool external_quote = false;

  // Print run-time facts to stderr (inside SGX through ocall_print_string):
  // the OpenMP team the enclave's parallel regions get, and how lookups were
  // batched. Only values the host can count anyway (team size, number and
  // sizes of lookup batches, timings). The servers turn it on; tests do not.
  bool log_stats = false;
};

class Enclave {
 public:
  explicit Enclave(const EnclaveConfig& cfg);
  ~Enclave();

  proto::Info GetInfo();

  // REPORTDATA for the SGX quote: ReportDataBinding(pk1, params) || 0^32.
  std::array<uint8_t, 64> ReportData() const;
  // Attaches the hardware quote (external_quote mode, once). The enclave does
  // not need to trust it: owner and client verify it.
  void SetExternalQuote(const Bytes& quote);

  // Setup (Figure 1): k <- Dec(sk1, enck). The first k is kept; re-sending
  // the same k is accepted (the owner may not have seen the first
  // acknowledgement), a different k is refused.
  void ProvisionKey(const proto::ProvisionKey& m);

  // Preprocessing (Figure 1): receive the encrypted DB in chunks, then
  // OblivShuffleDB, InitializeDB and CreateTree.
  void PreprocessBegin(const proto::PreprocessBegin& m);
  void PreprocessChunk(const proto::PreprocessChunk& m);
  PreprocessStats PreprocessEnd();

  // Online phase (Figure 1): index <- Dec(sk1, encindex);
  // item <- FindItemTree(index, T_IS); encitem <- Enc(pk2, item).
  proto::QueryResponse Query(const proto::Query& m);

  // Update epoch (Figure 2).
  UpdateStats Update(const proto::Update& m);

  // True once a map operation failed part-way; every request is refused.
  bool Failed() const { return failed_.load(); }

  // Threads that the enclave's OpenMP parallel regions run on, measured at
  // start-up (ParExecutor::TeamSize).
  int OpenMPTeamSize() const { return exec_->TeamSize(); }

  // Lookup batching so far (group commit): ParOMap::FindBatch calls, the
  // lookups they served, the largest batch and the time spent in them.
  // Public: the host sees every query ECALL and every batch's memory trace.
  struct BatchStats {
    uint64_t batches = 0;
    uint64_t lookups = 0;
    uint64_t largest = 0;
    double find_sec = 0;  // total time inside ParOMap::FindBatch
  };
  BatchStats LookupBatches() const;

  // Test hooks (never reachable from the network).
  OMapBackend* MapForTesting() { return map_.get(); }

 private:
  void RequireServing() const;

  const EnclaveConfig cfg_;
  // Runs all OpenMP work (declared first, so it outlives map_).
  std::unique_ptr<ParExecutor> exec_;
  crypto::EcKey sk1_;
  crypto::PubKey pk1_{};
  attest::EnclaveParams params_;

  // Setup and preprocessing state, guarded by setup_mu_.
  std::mutex setup_mu_;
  // The quote, guarded by info_mu_ (never held for long).
  std::mutex info_mu_;
  attest::QuoteKind quote_kind_ = attest::QuoteKind::kNone;
  Bytes quote_;
  crypto::Key128 k_{};
  crypto::DbId db_id_{};
  bool preprocessing_ = false;
  uint64_t expected_records_ = 0;
  uint64_t received_records_ = 0;
  std::vector<PlainRecord> staging_;
  double decrypt_sec_ = 0;
  std::atomic<uint64_t> num_records_{0};

  // k_ and db_id_ are written once, before key_set_ is released.
  std::atomic<bool> key_set_{false};
  // map_ is built once, before preprocessed_ is released.
  std::atomic<bool> preprocessed_{false};
  std::atomic<bool> failed_{false};

  // The oblivious map, guarded by map_mu_. next_epoch_ only changes under
  // map_mu_; it is atomic so that GetInfo can read it without the lock.
  std::mutex map_mu_;
  std::unique_ptr<OMapBackend> map_;
  std::atomic<uint64_t> next_epoch_{1};

  // Group commit of lookups (see "Concurrency" above).
  struct PendingFind;
  void FindGrouped(PendingFind* pf);
  mutable std::mutex q_mu_;
  std::condition_variable q_cv_;
  std::vector<PendingFind*> q_pending_;
  bool q_leader_active_ = false;
  BatchStats batch_stats_;  // guarded by q_mu_
};

}  // namespace opir
