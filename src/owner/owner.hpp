#pragma once
// Database owner O (Figures 1 and 2).
//
//   Setup        : verify the enclave by remote attestation, choose k,
//                  record it locally, then send enck = Enc(pk1, k).
//   Preprocessing: EncryptDB_k(DB_Ns), stream it to S.
//   Updates      : queue additions/deletions; cut them into epochs of exactly
//                  B+max additions and B-max deletions, padding with dummies
//                  and carrying the excess over to later epochs (Figure 2).
//
// The owner keeps the exact set of indices it has outsourced, so it can
// (a) drop deletions of absent indices before they cost an epoch slot and
// (b) guarantee that no epoch pushes the server past its public capacity.
// Real batch sizes never leave the owner (assumption H6).

#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "common/crypto.hpp"
#include "common/session.hpp"
#include "common/types.hpp"

namespace opir {

struct OwnerError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct PendingOp {
  bool is_add = true;
  uint64_t index = 0;
  uint64_t data = 0;  // additions only
};

struct OwnerState {
  crypto::Key128 k{};
  crypto::DbId db_id{};
  crypto::PubKey pk1{};  // enclave key that k was provisioned to
  attest::EnclaveParams params;
  bool outsourced = false;
  uint64_t next_epoch = 1;
  std::vector<uint64_t> keys;  // sorted indices currently stored at S
  std::deque<PendingOp> pending;
  // Epoch sent to S whose acknowledgement has not been recorded yet (0 if
  // none), and how many pending ops it covered. Lets O recover when the
  // reply to an update is lost: S's next_epoch tells whether it was applied.
  uint64_t inflight_epoch = 0;
  uint64_t inflight_ops = 0;

  Bytes Serialize() const;
  static OwnerState Parse(const Bytes& b);
  void Save(const std::string& path) const;
  static OwnerState Load(const std::string& path);
};

// One epoch as the owner will send it.
struct EpochPlan {
  uint64_t epoch = 0;
  std::vector<PlainRecord> additions;  // exactly B+max (dummies flagged)
  std::vector<PlainRecord> deletions;  // exactly B-max
  size_t ops_consumed = 0;             // pending ops this epoch covers
  uint32_t real_additions = 0;         // owner-local only, never sent
  uint32_t real_deletions = 0;         // owner-local only, never sent
  std::vector<uint64_t> keys_after;    // the index set after this epoch
};

class Owner {
 public:
  explicit Owner(OwnerState state) : st_(std::move(state)) {}

  // Setup (Figure 1). Verifies the server against `trust`, generates k and a
  // fresh database id, calls persist(state) so k is on disk before it leaves
  // the owner, and provisions k into the enclave.
  static OwnerState Setup(
      Connection& conn, const ServerTrust& trust,
      const std::function<void(const OwnerState&)>& persist = nullptr);
  // Sends PROVISION_KEY for st (again). The enclave accepts a repeat of the
  // same k, so this completes a setup whose acknowledgement was lost.
  static void Provision(Connection& conn, const OwnerState& st);

  // Preprocessing (Figure 1): EncryptDB_k and upload in chunks.
  PreprocessStats Outsource(Connection& conn, const std::vector<Record>& db,
                            size_t chunk_records = 200000);

  void EnqueueAddition(uint64_t index, uint64_t data);
  void EnqueueDeletion(uint64_t index);
  size_t Pending() const { return st_.pending.size(); }

  // Cuts the next epoch from the pending queue without changing state,
  // looking at no more than max_ops pending operations.
  EpochPlan PlanEpoch(size_t max_ops = SIZE_MAX) const;
  // Encrypts and sends one epoch (it may be all dummies) and commits the
  // plan to the local state once the server acknowledges it.
  //
  // persist (optional) is called whenever the state must reach disk: once
  // before the epoch is sent (recording it as in flight) and once after it
  // is acknowledged. If an earlier epoch is still in flight, SendEpoch first
  // asks S whether it was applied and either commits it (returning its
  // stats with only epoch set) or re-plans it.
  UpdateStats SendEpoch(Connection& conn,
                        const std::function<void()>& persist = nullptr);
  // Sends epochs until the queue is empty (at most max_epochs).
  std::vector<UpdateStats> Flush(Connection& conn, size_t max_epochs = SIZE_MAX,
                                 const std::function<void()>& persist = nullptr);

  const OwnerState& State() const { return st_; }
  bool Contains(uint64_t index) const;

  // Encrypt a whole epoch plan (exposed for tests and benchmarks).
  proto::Update EncryptEpoch(const EpochPlan& plan) const;

 private:
  void Commit(EpochPlan& plan);
  OwnerState st_;
};

// Utilities for experiments: a database of n records with distinct indices.
std::vector<Record> GenerateDatabase(uint64_t n, uint64_t seed,
                                     bool sequential_indices = false);
// Text format: one "index,data" per line ('#' comments allowed).
std::vector<Record> ReadRecordsCsv(const std::string& path);

}  // namespace opir
