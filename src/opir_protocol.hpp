#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "crypto_primitives.hpp"

namespace opir {

// (64, 64)-bit database record as specified in Section 6.
struct DBRecord {
  uint64_t index = 0;
  uint64_t data = 0;
};

struct PreProcessMetrics {
  double owner_encrypt_sec = 0.0;
  double obl_shuffle_sec = 0.0;
  double init_and_create_tree_sec = 0.0;
  double total_server_preprocess_sec = 0.0;
  size_t num_records = 0;
  size_t logical_db_bytes = 0;
  size_t num_shards = 0;
  uint64_t backend_allocated_bytes = 0;
};

struct UpdateMetrics {
  double owner_pad_encrypt_sec = 0.0;
  double obl_shuffle_sec = 0.0;
  double addition_sec = 0.0;
  double deletion_sec = 0.0;
  double total_server_update_sec = 0.0;
  size_t real_additions = 0;
  size_t real_deletions = 0;
  size_t b_plus_max = 0;
  size_t b_minus_max = 0;
};

struct QueryMetrics {
  double client_prepare_sec = 0.0;
  double server_decrypt_index_sec = 0.0;
  double server_find_item_sec = 0.0;
  double server_encrypt_resp_sec = 0.0;
  double server_total_sec = 0.0;
  double client_decode_sec = 0.0;
  size_t query_bytes = 0;
  size_t response_bytes = 0;
};

// Public parameters for Updatable OPIR (Figures 2 & 6, Assumption H6).
struct PublicUpdateParams {
  size_t b_plus_max = 256;  // Fixed per-epoch insertion capacity B^+_max
  size_t b_minus_max = 32;  // Fixed per-epoch deletion capacity B^-_max
};

// Resource-constrained Database Owner O.
class DatabaseOwner {
 public:
  explicit DatabaseOwner(PublicUpdateParams update_params = {});

  // Setup + PreProcessDB (Owner side):
  // Verifies enclave attestation quote (Appendix A.2), generates k,
  // computes DB_hat <- EncryptDB_k(DB) and enck <- Encrypt(k, pk1).
  void SetupAndEncryptDB(const std::vector<DBRecord>& db,
                         const EnclaveQuote& quote,
                         const AttestationAuthority& attestation,
                         const std::array<uint8_t, 32>& expected_measurement,
                         PkeCiphertext& out_enck,
                         std::vector<EncryptedRecord>& out_enc_db);

  // Enqueues real additions (DB^{+n}) and deletions (DB^{-n}), splitting any
  // excess beyond (B^+_max, B^-_max) into subsequent epochs (Figure 2 lines 23-25),
  // pads the current epoch with \bot dummies (Assumption H6), and encrypts under k.
  void PrepareEpochUpdate(const std::vector<DBRecord>& add_items,
                          const std::vector<uint64_t>& del_indices,
                          std::vector<EncryptedRecord>& out_enc_add_pad,
                          std::vector<EncryptedRecord>& out_enc_del_pad,
                          size_t& out_real_adds, size_t& out_real_dels);

  // Processes the next queued epoch when excess updates were split across epochs.
  bool HasPendingUpdates() const;
  void PrepareNextPendingEpoch(std::vector<EncryptedRecord>& out_enc_add_pad,
                               std::vector<EncryptedRecord>& out_enc_del_pad,
                               size_t& out_real_adds, size_t& out_real_dels);

  const PublicUpdateParams& UpdateParams() const { return update_params_; }

 private:
  PublicUpdateParams update_params_;
  SymKey sym_key_{};
  bool has_key_ = false;
  std::deque<DBRecord> pending_adds_;
  std::deque<uint64_t> pending_dels_;
};

// Stateless Client C (strictly O(1) storage: pk1 + per-session (pk2, sk2)).
class Client {
 public:
  explicit Client(const PkePublicKey& enclave_pk1);

  // Generates per-session (pk2, sk2).
  void RefreshSessionKeys();
  const PkePublicKey& SessionPublicKey() const { return session_kp_.pk; }

  // PrepareQuery(index) -> encindex <- Encrypt(index, pk1)
  PkeCiphertext PrepareQuery(uint64_t index) const;

  // DecodeResponse(encitem) -> Decrypt(sk2, encitem)
  QueryResponsePayload DecodeResponse(const PkeCiphertext& encitem) const;

 private:
  PkePublicKey enclave_pk1_;
  PkeKeyPair session_kp_;
};

// Server S (Untrusted Host + Trusted Enclave).
// Untrusted memory backend is managed via obliviouslabs/oram's MemServerBackend,
// while enclave secrets (sk1, k, ORAM position map roots/stashes) remain sealed
// inside the enclave abstraction.
class ServerEnclave {
 public:
  static constexpr size_t kPreprocessBatchSize = 200000;  // 2 x 10^5 (Section 6)

  explicit ServerEnclave(PublicUpdateParams update_params = {},
                         uint64_t enclave_cache_bytes = (128ULL << 20),
                         uint64_t shuffle_heap_bytes = (64ULL << 20),
                         uint32_t shard_count = 0);
  ~ServerEnclave();

  ServerEnclave(const ServerEnclave&) = delete;
  ServerEnclave& operator=(const ServerEnclave&) = delete;

  // Enclave initialization: (pk1, sk1) <- Gen(params2) and quote generation.
  const PkePublicKey& GetPublicKey() const { return enclave_kp_.pk; }
  EnclaveQuote GetAttestationQuote(const AttestationAuthority& auth) const;
  static std::array<uint8_t, 32> ExpectedMeasurement();

  // PreProcessDB (Server side, Figure 1 & Section A.3):
  // Decrypts k, decrypts DB_hat inside enclave, runs OblivShuffleDB (odslib/oblsort),
  // InitializeDB (stage 1 in 2e5 batches), and CreateTree (stage 2 via obliviouslabs/oram).
  PreProcessMetrics PreProcessDB(const PkeCiphertext& enck,
                                 const std::vector<EncryptedRecord>& enc_db,
                                 size_t max_capacity = 0);
  PreProcessMetrics PreProcessDB(const PkeCiphertext& enck,
                                 std::vector<EncryptedRecord>&& enc_db,
                                 size_t max_capacity = 0);

  // ExecuteQuery (Server side \Pi_{singleserveropir}, Figure 1 & 3):
  // index <- Decrypt(sk1, encindex)
  // item <- FindItemTree(index, T)
  // encitem <- Encrypt(pk2, item)
  PkeCiphertext ExecuteQuery(const PkeCiphertext& encindex,
                             const PkePublicKey& client_pk2,
                             QueryMetrics* metrics = nullptr);

  // Update (Server side, Figure 2 & 6):
  // Enforces |enc_add_pad| == B^+_max and |enc_del_pad| == B^-_max (H6),
  // shuffles both batches via OblivShuffleDB, and executes fixed B^+_max Addition
  // iterations and fixed B^-_max Deletion iterations (real or dummy-op).
  UpdateMetrics Update(const std::vector<EncryptedRecord>& enc_add_pad,
                       const std::vector<EncryptedRecord>& enc_del_pad);

  size_t CurrentLogicalItemCount() const { return current_item_count_; }
  size_t Capacity() const { return map_capacity_; }
  uint32_t ShardCount() const { return shard_count_; }
  uint64_t BackendTotalBytes() const { return backend_bytes_; }

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  std::mutex enclave_mu_;

  PublicUpdateParams update_params_;
  uint64_t enclave_cache_bytes_;
  uint64_t shuffle_heap_bytes_;
  uint32_t shard_count_;
  PkeKeyPair enclave_kp_;
  SymKey owner_sym_key_{};
  bool has_sym_key_ = false;
  size_t current_item_count_ = 0;
  size_t map_capacity_ = 0;
  uint64_t backend_bytes_ = 0;
};

}  // namespace opir
