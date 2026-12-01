#include "opir_protocol.hpp"

#include <omp.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <stdexcept>

#include "common/encutils.hpp"
#include "external_memory/server/serverBackend.hpp"
#include "odsl/par_omap.hpp"

namespace opir {

namespace {

using Clock = std::chrono::steady_clock;

// Tracks which ServerEnclave instance currently owns EM::Backend::g_DefaultBackend.
std::mutex g_backend_owner_mu;
const ServerEnclave* g_backend_owner = nullptr;

double ElapsedSec(Clock::time_point start, Clock::time_point end) {
  return std::chrono::duration<double>(end - start).count();
}

uint64_t EstimateBackendBytes(size_t map_capacity) {
  // Observed ParOMap allocation for (uint64_t, uint64_t) with PositionType=uint32_t
  // is ~89 B/item at 2^24. Reserve 144 B/item (~155 GB at 2^30) with a 256 MiB floor.
  uint64_t est = static_cast<uint64_t>(map_capacity) * 144ULL;
  return std::max<uint64_t>(256ULL << 20, est);
}

}  // namespace

// -------------------- DatabaseOwner --------------------

DatabaseOwner::DatabaseOwner(PublicUpdateParams update_params)
    : update_params_(update_params) {}

void DatabaseOwner::SetupAndEncryptDB(
    const std::vector<DBRecord>& db, const EnclaveQuote& quote,
    const AttestationAuthority& attestation,
    const std::array<uint8_t, 32>& expected_measurement,
    PkeCiphertext& out_enck, std::vector<EncryptedRecord>& out_enc_db) {
  if (!attestation.VerifyQuote(quote, expected_measurement)) {
    throw std::runtime_error(
        "DatabaseOwner: enclave remote attestation verification failed");
  }

  sym_key_ = GenerateSymKey();
  has_key_ = true;

  std::vector<PlaintextRecord> pt_records(db.size());
#pragma omp parallel for schedule(static) if (db.size() >= 1024)
  for (int64_t i = 0; i < static_cast<int64_t>(db.size()); ++i) {
    PlaintextRecord rec{};
    rec.index = db[static_cast<size_t>(i)].index;
    rec.data = db[static_cast<size_t>(i)].data;
    rec.is_dummy = 0;
    pt_records[static_cast<size_t>(i)] = rec;
  }

  out_enc_db = EncryptDB(sym_key_, pt_records);
  out_enck = EncryptSymKey(quote.enclave_pk1, sym_key_);
}

void DatabaseOwner::PrepareEpochUpdate(
    const std::vector<DBRecord>& add_items,
    const std::vector<uint64_t>& del_indices,
    std::vector<EncryptedRecord>& out_enc_add_pad,
    std::vector<EncryptedRecord>& out_enc_del_pad, size_t& out_real_adds,
    size_t& out_real_dels) {
  if (!has_key_) {
    throw std::runtime_error("DatabaseOwner: SetupAndEncryptDB not called");
  }
  for (const auto& item : add_items) {
    pending_adds_.push_back(item);
  }
  for (uint64_t idx : del_indices) {
    pending_dels_.push_back(idx);
  }
  PrepareNextPendingEpoch(out_enc_add_pad, out_enc_del_pad, out_real_adds,
                          out_real_dels);
}

bool DatabaseOwner::HasPendingUpdates() const {
  return !pending_adds_.empty() || !pending_dels_.empty();
}

void DatabaseOwner::PrepareNextPendingEpoch(
    std::vector<EncryptedRecord>& out_enc_add_pad,
    std::vector<EncryptedRecord>& out_enc_del_pad, size_t& out_real_adds,
    size_t& out_real_dels) {
  if (!has_key_) {
    throw std::runtime_error("DatabaseOwner: SetupAndEncryptDB not called");
  }

  const size_t real_adds =
      std::min(pending_adds_.size(), update_params_.b_plus_max);
  const size_t real_dels =
      std::min(pending_dels_.size(), update_params_.b_minus_max);
  out_real_adds = real_adds;
  out_real_dels = real_dels;

  std::vector<PlaintextRecord> add_pad(update_params_.b_plus_max);
  for (size_t i = 0; i < update_params_.b_plus_max; ++i) {
    PlaintextRecord rec{};
    if (i < real_adds) {
      rec.index = pending_adds_.front().index;
      rec.data = pending_adds_.front().data;
      rec.is_dummy = 0;
      pending_adds_.pop_front();
    } else {
      rec.index = 0;
      rec.data = 0;
      rec.is_dummy = 1;  // \bot dummy
    }
    add_pad[i] = rec;
  }

  std::vector<PlaintextRecord> del_pad(update_params_.b_minus_max);
  for (size_t i = 0; i < update_params_.b_minus_max; ++i) {
    PlaintextRecord rec{};
    if (i < real_dels) {
      rec.index = pending_dels_.front();
      rec.data = 0;
      rec.is_dummy = 0;
      pending_dels_.pop_front();
    } else {
      rec.index = 0;
      rec.data = 0;
      rec.is_dummy = 1;  // \bot dummy
    }
    del_pad[i] = rec;
  }

  out_enc_add_pad = EncryptDB(sym_key_, add_pad);
  out_enc_del_pad = EncryptDB(sym_key_, del_pad);
}

// -------------------- Client --------------------

Client::Client(const PkePublicKey& enclave_pk1)
    : enclave_pk1_(enclave_pk1), session_kp_(GeneratePkeKeyPair()) {}

void Client::RefreshSessionKeys() { session_kp_ = GeneratePkeKeyPair(); }

PkeCiphertext Client::PrepareQuery(uint64_t index) const {
  return EncryptIndex(enclave_pk1_, index);
}

QueryResponsePayload Client::DecodeResponse(
    const PkeCiphertext& encitem) const {
  return DecryptResponse(session_kp_.sk, encitem);
}

// -------------------- ServerEnclave --------------------

struct ServerEnclave::Impl {
  // PositionType = uint32_t supports up to 2^32 entries while halving position-map footprint.
  std::unique_ptr<ODSL::ParOMap<uint64_t, uint64_t, uint32_t>> omap;
  bool use_direct_fallback = false;
  std::unique_ptr<ODSL::OHashMap<uint64_t, uint64_t, ODSL::FULL_OBLIVIOUS,
                                 uint32_t>>
      small_omap;
};

ServerEnclave::ServerEnclave(PublicUpdateParams update_params,
                             uint64_t enclave_cache_bytes,
                             uint64_t shuffle_heap_bytes,
                             uint32_t shard_count)
    : impl_(std::make_unique<Impl>()),
      update_params_(update_params),
      enclave_cache_bytes_(enclave_cache_bytes),
      shuffle_heap_bytes_(shuffle_heap_bytes),
      shard_count_(shard_count),
      enclave_kp_(GeneratePkeKeyPair()) {
  if (shard_count_ == 0) {
    shard_count_ = ODSL::ParOMap<uint64_t, uint64_t, uint32_t>::
        GetSuitableShardCount(static_cast<uint32_t>(omp_get_max_threads()),
                              false);
  }
}

ServerEnclave::~ServerEnclave() {
  std::lock_guard<std::mutex> lock(enclave_mu_);
  impl_->omap.reset();
  impl_->small_omap.reset();
  std::lock_guard<std::mutex> b_lock(g_backend_owner_mu);
  if (g_backend_owner == this && EM::Backend::g_DefaultBackend != nullptr) {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
    g_backend_owner = nullptr;
  }
}

std::array<uint8_t, 32> ServerEnclave::ExpectedMeasurement() {
  std::array<uint8_t, 32> m{};
  const char* tag = "OPIR-SGX-ENIGMAP-OBLSORT-V1";
  std::memcpy(m.data(), tag, std::strlen(tag));
  return m;
}

EnclaveQuote ServerEnclave::GetAttestationQuote(
    const AttestationAuthority& auth) const {
  return auth.IssueQuote(ExpectedMeasurement(), enclave_kp_.pk);
}

PreProcessMetrics ServerEnclave::PreProcessDB(
    const PkeCiphertext& enck, const std::vector<EncryptedRecord>& enc_db,
    size_t max_capacity) {
  std::vector<EncryptedRecord> copy = enc_db;
  return PreProcessDB(enck, std::move(copy), max_capacity);
}

PreProcessMetrics ServerEnclave::PreProcessDB(
    const PkeCiphertext& enck, std::vector<EncryptedRecord>&& enc_db,
    size_t max_capacity) {
  std::lock_guard<std::mutex> lock(enclave_mu_);
  PreProcessMetrics metrics;
  metrics.num_records = enc_db.size();
  metrics.logical_db_bytes = enc_db.size() * sizeof(DBRecord);

  auto t_total_start = Clock::now();

  // 1. Decrypt symmetric key k into candidate local (leave state intact on fail).
  SymKey candidate_key = DecryptSymKey(enclave_kp_.sk, enck);

  // 2. Decrypt DB_hat inside enclave, then release enc_db memory.
  std::vector<PlaintextRecord> records(enc_db.size());
  {
    std::exception_ptr first_exc;
    std::mutex exc_mu;
#pragma omp parallel for schedule(static) if (enc_db.size() >= 1024)
    for (int64_t i = 0; i < static_cast<int64_t>(enc_db.size()); ++i) {
      try {
        records[static_cast<size_t>(i)] =
            DecryptRecord(candidate_key, enc_db[static_cast<size_t>(i)]);
      } catch (...) {
        std::lock_guard<std::mutex> exc_lock(exc_mu);
        if (!first_exc) first_exc = std::current_exception();
      }
    }
    if (first_exc) std::rethrow_exception(first_exc);
  }
  {
    std::vector<EncryptedRecord>().swap(enc_db);
  }

  // 3. OblivShuffleDB using odslib/oblsort (KWayButterflyOShuffle).
  auto t_shuf_start = Clock::now();
  if (!records.empty()) {
    ObliviousShuffleRecords(records.data(), records.size(),
                            shuffle_heap_bytes_);
  }
  auto t_shuf_end = Clock::now();
  metrics.obl_shuffle_sec = ElapsedSec(t_shuf_start, t_shuf_end);

  // 4. InitializeDB + CreateTree using obliviouslabs/oram.
  auto t_tree_start = Clock::now();

  const size_t min_cap = std::max<size_t>(
      records.size() + update_params_.b_plus_max * 8ULL + 64ULL, 256ULL);
  const size_t next_capacity = std::max(max_capacity, min_cap);
  const uint64_t next_backend_bytes = EstimateBackendBytes(next_capacity);

  has_sym_key_ = false;
  current_item_count_ = 0;
  map_capacity_ = 0;
  impl_->omap.reset();
  impl_->small_omap.reset();
  try {
    {
      std::lock_guard<std::mutex> b_lock(g_backend_owner_mu);
      if (EM::Backend::g_DefaultBackend != nullptr) {
        delete EM::Backend::g_DefaultBackend;
        EM::Backend::g_DefaultBackend = nullptr;
      }
      EM::Backend::g_DefaultBackend =
          new EM::Backend::MemServerBackend(next_backend_bytes);
      g_backend_owner = this;
    }

    // For very small datasets (< 256 items), ParOMap butterfly bucket sizing has
    // fewer elements than shard bucket thresholds; use single-shard OHashMap
    // (CircuitORAM-backed) directly while keeping identical oblivious semantics.
    size_t real_count = 0;
    if (records.size() < 256) {
      impl_->use_direct_fallback = true;
      impl_->small_omap = std::make_unique<
          ODSL::OHashMap<uint64_t, uint64_t, ODSL::FULL_OBLIVIOUS, uint32_t>>(
          static_cast<uint32_t>(next_capacity), enclave_cache_bytes_);
      auto* ctx = impl_->small_omap->NewInitContext(enclave_cache_bytes_);
      for (size_t off = 0; off < records.size(); off += kPreprocessBatchSize) {
        size_t end = std::min(records.size(), off + kPreprocessBatchSize);
        std::vector<std::pair<uint64_t, uint64_t>> batch;
        batch.reserve(end - off);
        for (size_t i = off; i < end; ++i) {
          if (!records[i].is_dummy) {
            batch.emplace_back(records[i].index, records[i].data);
            ++real_count;
          }
        }
        ctx->InsertBatch(batch.begin(), batch.end());
      }
      ctx->Finalize();
      delete ctx;
      metrics.num_shards = 1;
      std::vector<PlaintextRecord>().swap(records);
    } else {
      impl_->use_direct_fallback = false;
      impl_->omap =
          std::make_unique<ODSL::ParOMap<uint64_t, uint64_t, uint32_t>>(
              static_cast<uint32_t>(next_capacity), shard_count_);
      auto* ctx = impl_->omap->NewInitContext(
          static_cast<uint32_t>(records.size()), enclave_cache_bytes_);

      // Process data in discrete batches of 2 x 10^5 items (Section 6).
      std::vector<std::pair<uint64_t, uint64_t>> batch;
      batch.reserve(std::min(kPreprocessBatchSize, records.size()));
      for (size_t off = 0; off < records.size(); off += kPreprocessBatchSize) {
        size_t end = std::min(records.size(), off + kPreprocessBatchSize);
        batch.clear();
        for (size_t i = off; i < end; ++i) {
          if (!records[i].is_dummy) {
            batch.emplace_back(records[i].index, records[i].data);
            ++real_count;
          }
        }
        ctx->InsertBatch(batch.begin(), batch.end());
      }
      {
        std::vector<PlaintextRecord>().swap(records);
      }
      ctx->Finalize();
      delete ctx;
      metrics.num_shards = shard_count_;
    }

    owner_sym_key_ = candidate_key;
    has_sym_key_ = true;
    map_capacity_ = next_capacity;
    backend_bytes_ = next_backend_bytes;
    current_item_count_ = real_count;
  } catch (...) {
    impl_->omap.reset();
    impl_->small_omap.reset();
    std::lock_guard<std::mutex> b_lock(g_backend_owner_mu);
    if (g_backend_owner == this && EM::Backend::g_DefaultBackend != nullptr) {
      delete EM::Backend::g_DefaultBackend;
      EM::Backend::g_DefaultBackend = nullptr;
      g_backend_owner = nullptr;
    }
    throw;
  }

  auto t_tree_end = Clock::now();
  metrics.init_and_create_tree_sec = ElapsedSec(t_tree_start, t_tree_end);
  metrics.total_server_preprocess_sec = ElapsedSec(t_total_start, t_tree_end);
  uint64_t free_bytes = 0;
  for (const auto& s : EM::Backend::g_DefaultBackend->freeList) {
    free_bytes += s.size;
  }
  metrics.backend_allocated_bytes =
      EM::Backend::g_DefaultBackend->size - free_bytes;

  return metrics;
}

PkeCiphertext ServerEnclave::ExecuteQuery(const PkeCiphertext& encindex,
                                          const PkePublicKey& client_pk2,
                                          QueryMetrics* metrics) {
  std::lock_guard<std::mutex> lock(enclave_mu_);
  if (!has_sym_key_ || (!impl_->omap && !impl_->small_omap)) {
    throw std::runtime_error("ServerEnclave: database not preprocessed");
  }

  auto t0 = Clock::now();
  uint64_t index = DecryptIndex(enclave_kp_.sk, encindex);
  auto t1 = Clock::now();

  uint64_t value = 0;
  bool found = false;
  if (impl_->use_direct_fallback) {
    found = impl_->small_omap->Find(index, value, false);
  } else {
    found = impl_->omap->FindSingleOblivious(index, value);
  }
  auto t2 = Clock::now();

  QueryResponsePayload resp{};
  resp.index = index;
  resp.data = found ? value : 0;
  resp.found = found ? 1 : 0;
  PkeCiphertext encitem = EncryptResponse(client_pk2, resp);
  auto t3 = Clock::now();

  if (metrics) {
    metrics->server_decrypt_index_sec = ElapsedSec(t0, t1);
    metrics->server_find_item_sec = ElapsedSec(t1, t2);
    metrics->server_encrypt_resp_sec = ElapsedSec(t2, t3);
    metrics->server_total_sec = ElapsedSec(t0, t3);
    metrics->query_bytes = encindex.SerializedSize();
    metrics->response_bytes = encitem.SerializedSize();
  }
  return encitem;
}

UpdateMetrics ServerEnclave::Update(
    const std::vector<EncryptedRecord>& enc_add_pad,
    const std::vector<EncryptedRecord>& enc_del_pad) {
  std::lock_guard<std::mutex> lock(enclave_mu_);
  if (!has_sym_key_ || (!impl_->omap && !impl_->small_omap)) {
    throw std::runtime_error("ServerEnclave: database not preprocessed");
  }
  // Enforce Assumption (H6): constant public batch sizes B^+_max, B^-_max.
  if (enc_add_pad.size() != update_params_.b_plus_max ||
      enc_del_pad.size() != update_params_.b_minus_max) {
    throw std::invalid_argument(
        "ServerEnclave::Update: padded batch size mismatch (H6 violation)");
  }

  UpdateMetrics metrics;
  metrics.b_plus_max = update_params_.b_plus_max;
  metrics.b_minus_max = update_params_.b_minus_max;
  auto t_total_start = Clock::now();

  // Decrypt both padded batches inside enclave.
  std::vector<PlaintextRecord> add_recs(enc_add_pad.size());
  std::vector<PlaintextRecord> del_recs(enc_del_pad.size());
  for (size_t i = 0; i < enc_add_pad.size(); ++i) {
    add_recs[i] = DecryptRecord(owner_sym_key_, enc_add_pad[i]);
    if (!add_recs[i].is_dummy) {
      ++metrics.real_additions;
    }
  }
  for (size_t i = 0; i < enc_del_pad.size(); ++i) {
    del_recs[i] = DecryptRecord(owner_sym_key_, enc_del_pad[i]);
    if (!del_recs[i].is_dummy) {
      ++metrics.real_deletions;
    }
  }
  if (current_item_count_ > map_capacity_ ||
      metrics.real_additions > (map_capacity_ - current_item_count_)) {
    throw std::runtime_error(
        "ServerEnclave::Update: database capacity exceeded");
  }

  // OblivShuffleDB on both batches (Figure 2 & 6: lines 5-8 of Update).
  auto t_shuf_start = Clock::now();
  if (!add_recs.empty()) {
    ObliviousShuffleRecords(add_recs.data(), add_recs.size(),
                            shuffle_heap_bytes_);
  }
  if (!del_recs.empty()) {
    ObliviousShuffleRecords(del_recs.data(), del_recs.size(),
                            shuffle_heap_bytes_);
  }
  auto t_shuf_end = Clock::now();
  metrics.obl_shuffle_sec = ElapsedSec(t_shuf_start, t_shuf_end);

  // Server addition: fixed B^+_max iterations (real or dummy-op).
  auto t_add_start = Clock::now();
  for (size_t i = 0; i < update_params_.b_plus_max; ++i) {
    const auto& rec = add_recs[i];
    const bool is_dummy = (rec.is_dummy != 0);
    if (impl_->use_direct_fallback) {
      bool existed = impl_->small_omap->OInsert(rec.index, rec.data, is_dummy);
      if (!is_dummy && !existed) {
        ++current_item_count_;
      }
    } else {
      bool existed =
          impl_->omap->OInsertSingleOblivious(rec.index, rec.data, is_dummy);
      if (!is_dummy && !existed) {
        ++current_item_count_;
      }
    }
  }
  auto t_add_end = Clock::now();
  metrics.addition_sec = ElapsedSec(t_add_start, t_add_end);

  // Server deletion: fixed B^-_max iterations (real or dummy-op).
  auto t_del_start = Clock::now();
  for (size_t i = 0; i < update_params_.b_minus_max; ++i) {
    const auto& rec = del_recs[i];
    const bool is_dummy = (rec.is_dummy != 0);
    if (impl_->use_direct_fallback) {
      bool erased = impl_->small_omap->OErase(rec.index, is_dummy);
      if (!is_dummy && erased && current_item_count_ > 0) {
        --current_item_count_;
      }
    } else {
      bool erased = impl_->omap->OEraseSingleOblivious(rec.index, is_dummy);
      if (!is_dummy && erased && current_item_count_ > 0) {
        --current_item_count_;
      }
    }
  }
  auto t_del_end = Clock::now();
  metrics.deletion_sec = ElapsedSec(t_del_start, t_del_end);
  metrics.total_server_update_sec = ElapsedSec(t_total_start, t_del_end);

  return metrics;
}

}  // namespace opir
