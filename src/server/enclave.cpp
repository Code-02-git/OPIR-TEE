#include "server/enclave.hpp"

#include <omp.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "server/oshuffle.hpp"

namespace opir {

int MeasureOpenMPTeam() {
  std::atomic<int> ran{0};
#pragma omp parallel
  { ran.fetch_add(1, std::memory_order_relaxed); }
  return ran.load();
}

namespace {

// Opens `count` record ciphertexts in parallel (OpenMP; sgx_omp inside the
// enclave). Each thread uses its own RecordCipher. Returns the position of
// the first record that does not authenticate, or count if all do.
// No exception may leave an OpenMP region, so failures are collected.
uint64_t OpenRecords(const crypto::Key128& k, const crypto::DbId& db,
                     crypto::RecordContext ctx, uint64_t epoch,
                     uint64_t first_position, const uint8_t* cts,
                     uint64_t count, PlainRecord* out) {
  uint64_t bad = count;
  const int64_t n = static_cast<int64_t>(count);
#pragma omp parallel
  {
    std::unique_ptr<crypto::RecordCipher> cipher;
    try {
      cipher = std::make_unique<crypto::RecordCipher>(k, db);
    } catch (...) {
    }
#pragma omp for schedule(static)
    for (int64_t j = 0; j < n; ++j) {
      const bool ok =
          cipher && cipher->Open(ctx, epoch, first_position + uint64_t(j),
                                 cts + size_t(j) * crypto::kEncRecordBytes,
                                 &out[j]);
      if (!ok) {
#pragma omp critical(opir_open_records)
        bad = std::min<uint64_t>(bad, uint64_t(j));
      }
    }
  }
  return bad;
}

void Cleanse(std::vector<PlainRecord>& v) {
  if (!v.empty()) OPENSSL_cleanse(v.data(), v.size() * sizeof(PlainRecord));
}

// One line of EnclaveConfig::log_stats output, to the server's stderr
// (inside SGX via ocall_print_string, which writes to the host's stderr).
void Log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void Log(const char* fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  std::vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
#ifdef OPIR_ENCLAVE
  printf("[enclave] %s\n", buf);
#else
  std::fprintf(stderr, "[enclave] %s\n", buf);
#endif
}

}  // namespace

Enclave::Enclave(const EnclaveConfig& cfg) : cfg_(cfg) {
  if (cfg.capacity == 0) throw EnclaveError("capacity must be positive");
  // (pk1, sk1) is generated inside the enclave and never leaves it.
  sk1_ = crypto::EcKey::Generate();
  pk1_ = sk1_.Public();

  if (cfg.max_query_batch == 0) throw EnclaveError("max_query_batch must be positive");
  // All OpenMP work runs on this one thread with cfg.threads threads; see
  // par_executor.hpp.
  exec_ = std::make_unique<ParExecutor>(cfg.threads);

  // Room for the attested capacity, plus the B+max additions of an epoch
  // that go in before its deletions run, plus the reserved key that the
  // dummy additions of an epoch share (erased again at the end of it). The
  // owner keeps the store within the capacity after every epoch
  // (Owner::PlanEpoch), so the map never holds more than this.
  OMapConfig mc;
  mc.capacity = cfg.capacity + cfg.update.b_plus_max + 1;
  mc.enclave_cache_bytes = cfg.enclave_cache_bytes;
  mc.threads = cfg.threads;
  map_ = MakeOMap(mc);

  params_.capacity = cfg.capacity;
  params_.update = cfg.update;
  params_.map_kind = cfg.map_kind;
  params_.shards = map_->Shards();

  if (cfg.log_stats) {
    Log("OpenMP: parallel regions run on %d threads (--threads %u); "
        "ParOMap: %u shards; up to %u lookups per ParOMap::FindBatch",
        exec_->TeamSize(), cfg.threads, map_->Shards(), cfg.max_query_batch);
  }

  if (!cfg.external_quote) {
#ifdef OPIR_SGX_HW_ENCLAVE
    throw EnclaveError("the hardware enclave only produces DCAP quotes");
#endif
    if (cfg.attestation_root_der.empty()) {
      throw EnclaveError("the simulated quote needs an attestation root key");
    }
    const crypto::EcKey root =
        crypto::EcKey::FromPrivateDer(cfg.attestation_root_der);
    quote_ = attest::MakeQuote(root, pk1_, params_,
                               cfg.measurement.value_or(
                                   attest::EnclaveMeasurement()))
                 .Serialize();
    quote_kind_ = attest::QuoteKind::kSimulated;
  }
}

std::array<uint8_t, 64> Enclave::ReportData() const {
  std::array<uint8_t, 64> rd{};
  const crypto::Digest d = attest::ReportDataBinding(pk1_, params_);
  std::memcpy(rd.data(), d.data(), d.size());
  return rd;
}

void Enclave::SetExternalQuote(const Bytes& quote) {
  std::lock_guard<std::mutex> lock(info_mu_);
  if (!cfg_.external_quote) throw EnclaveError("quote is generated internally");
  if (quote_kind_ != attest::QuoteKind::kNone) {
    throw EnclaveError("quote already set");
  }
  quote_ = quote;
  quote_kind_ = attest::QuoteKind::kSgxDcap;
}

Enclave::~Enclave() {
  OPENSSL_cleanse(k_.data(), k_.size());
  Cleanse(staging_);
}

proto::Info Enclave::GetInfo() {
  // Never takes setup_mu_ or map_mu_, so it answers during preprocessing,
  // a lookup batch or an update epoch.
  proto::Info info;
  {
    std::lock_guard<std::mutex> lock(info_mu_);
    info.quote_kind = quote_kind_;
    info.quote = quote_;
  }
  info.num_records = num_records_.load();
  info.pk1 = pk1_;
  info.params = params_;
  info.key_provisioned = key_set_.load();
  info.preprocessed = preprocessed_.load();
  info.next_epoch = next_epoch_.load();
  return info;
}

void Enclave::RequireServing() const {
  if (failed_.load()) {
    throw EnclaveError(
        "enclave stopped: an earlier map operation failed part-way, so the "
        "map is not trusted any more (restart the server and re-run setup)");
  }
  if (!preprocessed_.load()) {
    throw EnclaveError("database not preprocessed yet");
  }
}

void Enclave::ProvisionKey(const proto::ProvisionKey& m) {
  // k <- Dec(sk1, enck) (Figure 1, line 15). Semi-honest model: the server
  // forwards the owner's enck as the protocol prescribes.
  Bytes pt;
  try {
    pt = crypto::EciesDecrypt(sk1_, m.enck.data(), m.enck.size(),
                              proto::ProvisionAad(pk1_));
  } catch (const crypto::CryptoError&) {
    throw EnclaveError("enck does not decrypt under sk1");
  }
  if (pt.size() != proto::kProvisionPlainBytes) {
    OPENSSL_cleanse(pt.data(), pt.size());
    throw EnclaveError("bad provisioning payload");
  }
  std::lock_guard<std::mutex> lock(setup_mu_);
  if (key_set_.load()) {
    // Idempotent: the owner re-sends enck when it did not see our OK.
    const bool same = crypto::ConstTimeEqual(pt.data(), k_.data(), 16) &
                      crypto::ConstTimeEqual(pt.data() + 16, db_id_.data(), 16);
    OPENSSL_cleanse(pt.data(), pt.size());
    if (!same) throw EnclaveError("a different key is already provisioned");
    return;
  }
  std::memcpy(k_.data(), pt.data(), 16);
  std::memcpy(db_id_.data(), pt.data() + 16, 16);
  OPENSSL_cleanse(pt.data(), pt.size());
  key_set_.store(true);
}

// ---------------------------------------------------------------------------
// Preprocessing
// ---------------------------------------------------------------------------
void Enclave::PreprocessBegin(const proto::PreprocessBegin& m) {
  std::lock_guard<std::mutex> lock(setup_mu_);
  if (!key_set_.load()) {
    throw EnclaveError("owner key k has not been provisioned");
  }
  if (failed_.load()) throw EnclaveError("enclave stopped after an error");
  if (preprocessed_.load()) throw EnclaveError("database already preprocessed");
  if (m.num_records > cfg_.capacity) {
    throw EnclaveError("database larger than the enclave capacity");
  }
  Cleanse(staging_);
  staging_.clear();
  staging_.reserve(m.num_records);
  preprocessing_ = true;
  expected_records_ = m.num_records;
  received_records_ = 0;
  decrypt_sec_ = 0;
}

void Enclave::PreprocessChunk(const proto::PreprocessChunk& m) {
  std::lock_guard<std::mutex> lock(setup_mu_);
  if (!preprocessing_) throw EnclaveError("no preprocessing in progress");
  if (m.first != received_records_) {
    throw EnclaveError("preprocess chunks must arrive in order");
  }
  if (m.count > expected_records_ - received_records_ ||
      m.records.size() != m.count * crypto::kEncRecordBytes) {
    throw EnclaveError("malformed preprocess chunk");
  }
  Stopwatch sw;
  const size_t base = staging_.size();
  staging_.resize(base + m.count);
  uint64_t bad = m.count;
  exec_->Run([&] {
    bad = OpenRecords(k_, db_id_, crypto::RecordContext::kPreprocess, 0,
                      m.first, m.records.data(), m.count,
                      staging_.data() + base);
  });
  uint64_t invalid = 0;
  for (uint64_t j = 0; j < m.count; ++j) {
    const PlainRecord& r = staging_[base + j];
    invalid |= static_cast<uint64_t>(r.IsDummy() | (r.index == kReservedIndex));
  }
  if (bad != m.count || invalid) {
    preprocessing_ = false;
    Cleanse(staging_);
    staging_.clear();
    if (bad != m.count) {
      throw EnclaveError("record " + std::to_string(m.first + bad) +
                         " does not authenticate under k");
    }
    throw EnclaveError("invalid record in the initial database");
  }
  received_records_ += m.count;
  decrypt_sec_ += sw.Seconds();
}

PreprocessStats Enclave::PreprocessEnd() {
  std::lock_guard<std::mutex> lock(setup_mu_);
  if (!preprocessing_) throw EnclaveError("no preprocessing in progress");
  if (received_records_ != expected_records_) {
    throw EnclaveError("received fewer records than announced");
  }
  preprocessing_ = false;
  PreprocessStats st;
  st.num_records = staging_.size();
  st.capacity = cfg_.capacity;
  st.shards = map_->Shards();
  st.decrypt_sec = decrypt_sec_;

  Stopwatch total;
  // OblivShuffleDB: hides any correlation between the order in which the
  // owner uploaded records and where they end up.
  Stopwatch sw;
  try {
    exec_->Run([&] {
      oshuffle::Shuffle(staging_.data(), staging_.size(),
                        cfg_.shuffle_heap_bytes);
    });
  } catch (...) {
    Cleanse(staging_);
    staging_.clear();
    throw;  // nothing was built: the owner may start preprocessing again
  }
  st.shuffle_sec = sw.Seconds();

  // InitializeDB and CreateTree, both inside ParOMap's parallel bulk load:
  // InitializeDB routes the shuffled records to the shards through an
  // oblivious multi-way butterfly network; CreateTree builds every shard's
  // oblivious hash tables in ORAM, one shard per thread. The ORAM is
  // allocated only now, after the shuffle buffers are gone. Duplicate
  // indices are detected during routing and reject the upload (a public
  // outcome); the owner may then preprocess again. Any other failure
  // part-way leaves a half-built map: fail-stop.
  OMapBackend::BuildTiming bt;
  {
    std::lock_guard<std::mutex> map_lock(map_mu_);
    try {
      exec_->Run([&] { map_->Build(staging_.data(), staging_.size(), &bt); });
    } catch (const std::invalid_argument& e) {
      Cleanse(staging_);
      staging_.clear();
      throw EnclaveError(e.what());
    } catch (...) {
      failed_.store(true);
      Cleanse(staging_);
      staging_.clear();
      throw;
    }
    st.untrusted_bytes = map_->UntrustedBytes();
  }
  st.initialize_sec = bt.initialize_sec;
  st.create_tree_sec = bt.create_tree_sec;
  st.total_sec = st.decrypt_sec + total.Seconds();

  num_records_.store(staging_.size());
  Cleanse(staging_);
  staging_.clear();
  staging_.shrink_to_fit();
  preprocessed_.store(true);
  if (cfg_.log_stats) {
    Log("preprocessed %llu records on %d threads in %.3f s: decrypt %.3f, "
        "OblivShuffleDB %.3f, InitializeDB %.3f, CreateTree %.3f (%u shards)",
        static_cast<unsigned long long>(st.num_records), exec_->TeamSize(),
        st.total_sec, st.decrypt_sec, st.shuffle_sec, st.initialize_sec,
        st.create_tree_sec, st.shards);
  }
  return st;
}

// ---------------------------------------------------------------------------
// Online phase
// ---------------------------------------------------------------------------
struct Enclave::PendingFind {
  uint64_t key = 0;
  uint64_t value = 0;
  bool found = false;
  bool done = false;
  // Failure of the batch that served this lookup. A message, not a
  // std::exception_ptr: the SGX SDK's C++ runtime has no exception_ptr.
  bool failed = false;
  std::string error;
  uint64_t t_start = 0, t_end = 0;  // the batch that served this lookup
};

// Group commit: the first thread to find no batch running becomes the
// leader. It takes every waiting lookup (up to max_query_batch), runs them
// as one FindBatch under the map lock, hands out the results and wakes the
// others; a waiter not yet served then leads the next batch.
void Enclave::FindGrouped(PendingFind* pf) {
  std::unique_lock<std::mutex> lk(q_mu_);
  q_pending_.push_back(pf);
  while (!pf->done) {
    if (q_leader_active_) {
      q_cv_.wait(lk);
      continue;
    }
    q_leader_active_ = true;
    const size_t take =
        std::min<size_t>(q_pending_.size(), cfg_.max_query_batch);
    std::vector<PendingFind*> batch(q_pending_.begin(),
                                    q_pending_.begin() + take);
    q_pending_.erase(q_pending_.begin(), q_pending_.begin() + take);
    lk.unlock();

    bool err = false;
    std::string err_msg;
    std::vector<uint64_t> keys(take), values(take, 0);
    std::vector<uint8_t> found(take, 0);
    for (size_t i = 0; i < take; ++i) keys[i] = batch[i]->key;
    uint64_t t_start = 0, t_end = 0;
    {
      std::lock_guard<std::mutex> map_lock(map_mu_);
      try {
        RequireServing();
        t_start = NowNs();
        try {
          exec_->Run([&] {
            map_->FindBatch(keys.data(), take, values.data(), found.data());
          });
        } catch (...) {
          failed_.store(true);  // a lookup failed part-way: fail-stop
          throw;
        }
        t_end = NowNs();
      } catch (const std::exception& e) {
        err = true;
        err_msg = e.what();
      } catch (...) {
        err = true;
        err_msg = "lookup batch failed";
      }
    }
    OPENSSL_cleanse(keys.data(), keys.size() * sizeof(uint64_t));

    lk.lock();
    batch_stats_.batches += 1;
    batch_stats_.lookups += take;
    batch_stats_.largest = std::max<uint64_t>(batch_stats_.largest, take);
    if (t_end >= t_start) batch_stats_.find_sec += (t_end - t_start) * 1e-9;
    for (size_t i = 0; i < take; ++i) {
      PendingFind* p = batch[i];
      p->value = values[i];
      p->found = found[i] != 0;
      p->failed = err;
      p->error = err_msg;
      p->t_start = t_start;
      p->t_end = t_end;
      p->done = true;
    }
    OPENSSL_cleanse(values.data(), values.size() * sizeof(uint64_t));
    q_leader_active_ = false;
    q_cv_.notify_all();
  }
  lk.unlock();
  if (pf->failed) throw EnclaveError(pf->error);
}

Enclave::BatchStats Enclave::LookupBatches() const {
  std::lock_guard<std::mutex> lk(q_mu_);
  return batch_stats_;
}

proto::QueryResponse Enclave::Query(const proto::Query& m) {
  RequireServing();
  proto::QueryResponse resp;
  // Clock readings (each one an OCALL inside SGX): t0 start, t1 decrypted,
  // t3 lookup returned, t4 encrypted, plus two per lookup batch.
  const uint64_t t0 = NowNs();

  // Dec(sk1, encindex): concurrent across queries.
  uint64_t index = 0;
  {
    Bytes pt;
    try {
      pt = crypto::EciesDecrypt(sk1_, m.encindex.data(), m.encindex.size(),
                                proto::QueryAad(pk1_, m.pk2));
    } catch (const crypto::CryptoError&) {
      throw EnclaveError("query does not decrypt");
    }
    if (pt.size() != proto::kQueryPlainBytes) {
      OPENSSL_cleanse(pt.data(), pt.size());
      throw EnclaveError("bad query");
    }
    index = proto::UnpackQuery(pt.data());
    OPENSSL_cleanse(pt.data(), pt.size());
  }
  const uint64_t t1 = NowNs();

  // FindItemTree, group-committed with the other queries in flight.
  PendingFind pf;
  pf.key = index;
  FindGrouped(&pf);
  // The reserved key only exists inside an update epoch, which lookups never
  // observe; mask it anyway.
  const bool found = pf.found & (index != kReservedIndex);
  const uint64_t data = pf.value;
  const uint64_t t3 = NowNs();

  // Enc(pk2, item): concurrent across queries.
  uint8_t item[proto::kResponsePlainBytes];
  proto::PackResponse(found, index, data, item);
  try {
    resp.encitem = crypto::EciesEncrypt(m.pk2, item, sizeof(item),
                                        proto::ResponseAad(m.pk2, m.encindex));
  } catch (const crypto::CryptoError&) {
    OPENSSL_cleanse(item, sizeof(item));
    throw EnclaveError("invalid client public key");
  }
  OPENSSL_cleanse(item, sizeof(item));
  const uint64_t t4 = NowNs();
  resp.timing.decrypt_sec = (t1 - t0) * 1e-9;
  // The lookup batch this query was served in (all its queries share the
  // time); waiting for an earlier batch is excluded.
  resp.timing.find_sec = (pf.t_end - pf.t_start) * 1e-9;
  resp.timing.encrypt_sec = (t4 - t3) * 1e-9;
  resp.timing.total_sec = (t4 - t0) * 1e-9;
  return resp;
}

// ---------------------------------------------------------------------------
// Updates (Figure 2)
// ---------------------------------------------------------------------------
UpdateStats Enclave::Update(const proto::Update& m) {
  RequireServing();
  const uint32_t bp = cfg_.update.b_plus_max, bm = cfg_.update.b_minus_max;
  if (m.num_add != bp || m.num_del != bm ||
      m.additions.size() != size_t{bp} * crypto::kEncRecordBytes ||
      m.deletions.size() != size_t{bm} * crypto::kEncRecordBytes) {
    throw EnclaveError("update batches must hold exactly B+max and B-max items");
  }
  UpdateStats st;
  st.epoch = m.epoch;
  Stopwatch total;

  // The whole epoch holds the map lock. Besides ordering epochs against
  // lookups, this keeps the enclave's OpenMP parallel regions (decryption,
  // shuffles, batched map operations) one at a time, so the worker threads
  // never exceed EnclaveConfig::threads (each needs a TCS in SGX).
  std::lock_guard<std::mutex> lock(map_mu_);
  RequireServing();

  // Decrypt and authenticate everything before touching the map, so a bad
  // batch changes nothing. The AAD binds each item to (epoch, batch, slot),
  // so a batch of another epoch fails here or at the epoch check below.
  Stopwatch sw;
  std::vector<PlainRecord> adds(bp), dels(bm);
  uint64_t bad_add = bp, bad_del = bm;
  exec_->Run([&] {
    bad_add = OpenRecords(k_, db_id_, crypto::RecordContext::kAddition,
                          m.epoch, 0, m.additions.data(), bp, adds.data());
    bad_del = OpenRecords(k_, db_id_, crypto::RecordContext::kDeletion,
                          m.epoch, 0, m.deletions.data(), bm, dels.data());
  });
  if (bad_add != bp) {
    Cleanse(adds);
    Cleanse(dels);
    throw EnclaveError("addition item does not authenticate");
  }
  if (bad_del != bm) {
    Cleanse(adds);
    Cleanse(dels);
    throw EnclaveError("deletion item does not authenticate");
  }
  st.decrypt_sec = sw.Seconds();

  if (m.epoch != next_epoch_) {
    Cleanse(adds);
    Cleanse(dels);
    throw EnclaveError("unexpected epoch " + std::to_string(m.epoch) +
                       " (expected " + std::to_string(next_epoch_.load()) + ")");
  }

  // From here on the map changes; any failure is fail-stop.
  try {
    // Shuffle both batches (Figure 2), so where the dummies sat in the
    // owner's batch is forgotten.
    OMapBackend::EpochTiming et;
    exec_->Run([&] {
      sw.Reset();
      oshuffle::Shuffle(adds.data(), adds.size(), cfg_.shuffle_heap_bytes);
      oshuffle::Shuffle(dels.data(), dels.size(), cfg_.shuffle_heap_bytes);
      st.shuffle_sec = sw.Seconds();

      // One batch of exactly B+max additions (ParOMap::InsertBatch), then
      // one batch of B-max deletions plus the reserved key (EraseBatch).
      // Each batch is spread over the shards in parallel; its cost depends
      // only on its size, never on which entries are dummies.
      map_->ApplyEpoch(adds.data(), adds.size(), dels.data(), dels.size(),
                       &et);
    });
    st.addition_sec = et.addition_sec;
    st.deletion_sec = et.deletion_sec;
  } catch (...) {
    failed_.store(true);
    Cleanse(adds);
    Cleanse(dels);
    throw;
  }

  Cleanse(adds);
  Cleanse(dels);
  // Nothing is dropped: the map has room for an epoch's additions on top of
  // a full store, and the owner never ends an epoch above the capacity.
  next_epoch_.fetch_add(1);
  st.total_sec = total.Seconds();
  if (cfg_.log_stats) {
    const BatchStats b = LookupBatches();
    Log("epoch %llu: one InsertBatch of %u and one EraseBatch of %u in "
        "%.3f s; lookups so far: %llu in %llu FindBatch calls (largest %llu), "
        "%.3f s in FindBatch",
        static_cast<unsigned long long>(m.epoch), bp, bm + 1, st.total_sec,
        static_cast<unsigned long long>(b.lookups),
        static_cast<unsigned long long>(b.batches),
        static_cast<unsigned long long>(b.largest), b.find_sec);
  }
  return st;
}

}  // namespace opir
