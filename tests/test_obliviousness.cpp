// Obliviousness checks for T_IS (Definitions 11/12 of the paper).
//
// What the host sees of the index structure is the sequence of encrypted,
// authenticated 4 KB pages that obliviouslabs/oram's ParOMap touches in
// untrusted memory. EM::Backend::g_TraceHook reports every page read and
// write. The shards are processed in parallel, so the order of the events
// varies between runs; what must not depend on the secret inputs is
//
//  * the number of pages read and written by an operation, and
//  * the distribution of the page addresses.
// Both are random (Circuit ORAM reads uniformly random paths, and the paths
// of one batch overlap near the root by chance), so the tests compare
// distributions with conservative bounds.
//
// Secret inputs: which keys are looked up, whether they are present, whether
// a batch repeats a key, which batch entries are dummies, how many real
// operations an update epoch carries, and the database itself (its indices
// and values). Public inputs: the database size, the capacity, the shard
// count and the batch sizes.
//
// Preprocessing has a second trace: OblivShuffleDB stages the records in
// odslib/oblsort's own encrypted pages. oblsort's backend reports those
// accesses through opir::oshuffle::SetPageTraceForTesting (OPIR PATCH 13).

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <mutex>
#include <numeric>
#include <random>
#include <string>
#include <vector>

#include "external_memory/server/serverBackend.hpp"
#include "owner/owner.hpp"
#include "server/enclave.hpp"
#include "server/omap_backend.hpp"
#include "server/oshuffle.hpp"
#include "test_util.hpp"

using namespace opir;

namespace {

struct PageEvent {
  bool write;
  uint64_t offset;
};

std::mutex g_pages_mu;
std::vector<PageEvent>* g_pages = nullptr;
void PageHook(bool w, uint64_t off, uint64_t /*size*/) {
  std::lock_guard<std::mutex> lock(g_pages_mu);  // shards run in parallel
  if (g_pages) g_pages->push_back({w, off});
}

// Records every untrusted page access while alive.
struct PageRecorder {
  std::vector<PageEvent> pages;
  PageRecorder() {
    g_pages = &pages;
    EM::Backend::g_TraceHook = &PageHook;
  }
  ~PageRecorder() {
    EM::Backend::g_TraceHook = nullptr;
    g_pages = nullptr;
  }
  void Clear() { pages.clear(); }
  uint64_t Reads() const {
    return std::count_if(pages.begin(), pages.end(),
                         [](const PageEvent& e) { return !e.write; });
  }
  uint64_t Writes() const { return pages.size() - Reads(); }
  void Offsets(std::vector<uint64_t>* out) const {
    for (const auto& p : pages) out->push_back(p.offset);
  }
};

std::vector<PlainRecord> Db(uint64_t n, uint64_t stride) {
  std::vector<PlainRecord> v;
  for (uint64_t i = 0; i < n; ++i) v.push_back(PlainRecord{(i + 1) * stride, i, 0});
  return v;
}

// Two-sample chi-square over page addresses; returns (chi2, df).
std::pair<double, int> TwoSampleChi2(const std::vector<uint64_t>& a,
                                     const std::vector<uint64_t>& b,
                                     size_t bins = 32) {
  const uint64_t max_off = std::max(*std::max_element(a.begin(), a.end()),
                                    *std::max_element(b.begin(), b.end())) + 1;
  std::vector<double> ha(bins, 0), hb(bins, 0);
  for (uint64_t o : a) ha[o * bins / max_off] += 1;
  for (uint64_t o : b) hb[o * bins / max_off] += 1;
  const double na = a.size(), nb = b.size();
  double chi2 = 0;
  int df = -1;
  for (size_t i = 0; i < bins; ++i) {
    const double t = ha[i] + hb[i];
    if (t == 0) continue;
    const double ea = t * na / (na + nb), eb = t * nb / (na + nb);
    chi2 += (ha[i] - ea) * (ha[i] - ea) / ea + (hb[i] - eb) * (hb[i] - eb) / eb;
    ++df;
  }
  return {chi2, df};
}

// Welch z-statistic for the difference of two sample means. |z| > 5 has
// probability < 1e-6 when both samples come from one distribution.
double WelchZ(const std::vector<double>& a, const std::vector<double>& b) {
  auto mean = [](const std::vector<double>& v) {
    return std::accumulate(v.begin(), v.end(), 0.0) / v.size();
  };
  auto var = [&](const std::vector<double>& v) {
    const double m = mean(v);
    double s = 0;
    for (double x : v) s += (x - m) * (x - m);
    return s / (v.size() - 1);
  };
  const double ma = mean(a), mb = mean(b);
  const double se = std::sqrt(var(a) / a.size() + var(b) / b.size());
  return se > 0 ? std::fabs(ma - mb) / se : (ma == mb ? 0 : 1e9);
}
// A map small enough for a unit test but larger than its enclave cache
// (ParOMap gives the shards at least the cache the bulk load needs, about
// 1 MB per shard), so most of it lives in untrusted memory.
std::unique_ptr<OMapBackend> SmallMap(uint64_t cap, uint64_t n,
                                      uint32_t threads = 4) {
  auto map = MakeOMap(OMapConfig{cap, 1ULL << 20, threads});
  auto db = Db(n, 2);
  map->Build(db.data(), db.size());
  return map;
}

// Records every page oblsort's shuffle reads or writes, in order, while
// alive. oshuffle serialises its calls, so no lock is needed here.
struct ShufflePage {
  bool write;
  uint64_t offset;
  uint64_t size;
  bool operator==(const ShufflePage&) const = default;
};
std::vector<ShufflePage>* g_shuffle_pages = nullptr;
void ShuffleHook(bool w, uint64_t off, uint64_t size) {
  if (g_shuffle_pages) g_shuffle_pages->push_back({w, off, size});
}
struct ShuffleRecorder {
  std::vector<ShufflePage> pages;
  ShuffleRecorder() {
    g_shuffle_pages = &pages;
    oshuffle::SetPageTraceForTesting(&ShuffleHook);
  }
  ~ShuffleRecorder() {
    oshuffle::SetPageTraceForTesting(nullptr);
    g_shuffle_pages = nullptr;
  }
};

// oblsort's trace split into its reads and its writes, each in order, and
// where the reads sit in the whole sequence (mean position, 0..1). The
// butterfly's last pass interleaves its reads and writes according to how
// many real records the random routing sent to each bucket; that varies from
// run to run but must not depend on the input.
struct SplitTrace {
  std::vector<ShufflePage> reads, writes;
  double mean_read_position = 0;
};
SplitTrace Split(const std::vector<ShufflePage>& pages) {
  SplitTrace t;
  double pos = 0;
  for (size_t i = 0; i < pages.size(); ++i) {
    (pages[i].write ? t.writes : t.reads).push_back(pages[i]);
    if (!pages[i].write) pos += static_cast<double>(i) / pages.size();
  }
  if (!t.reads.empty()) t.mean_read_position = pos / t.reads.size();
  return t;
}

// The distinct pages of a trace, sorted.
std::vector<uint64_t> DistinctPages(const std::vector<PageEvent>& pages) {
  std::vector<uint64_t> d;
  for (const auto& p : pages) d.push_back(p.offset);
  std::sort(d.begin(), d.end());
  d.erase(std::unique(d.begin(), d.end()), d.end());
  return d;
}

// Three databases of the same size that differ in everything secret: small
// consecutive indices, random 63-bit indices with random values, and indices
// just below 2^64.
std::vector<Record> SecretDb(int kind, uint64_t n, std::mt19937_64& rng) {
  std::vector<Record> db;
  for (uint64_t i = 0; i < n; ++i) {
    if (kind == 0) db.push_back(Record{i + 1, i});
    else if (kind == 1) db.push_back(Record{rng() >> 1, rng()});
    else db.push_back(Record{~0ULL - 2 - 3 * i, ~i});
  }
  if (kind == 1) {  // random indices must still be distinct
    std::sort(db.begin(), db.end(), [](const Record& a, const Record& b) { return a.index < b.index; });
    for (size_t i = 1; i < db.size(); ++i) {
      if (db[i].index <= db[i - 1].index) db[i].index = db[i - 1].index + 1;
    }
    std::shuffle(db.begin(), db.end(), rng);
  }
  return db;
}

// An enclave after setup and preprocessing of `db` (Figure 1, lines 6-18),
// with the owner state that produced it.
struct LoadedEnclave {
  std::unique_ptr<Enclave> enclave;
  OwnerState st;
};
EnclaveConfig TraceConfig(uint64_t capacity) {
  EnclaveConfig cfg;
  cfg.capacity = capacity;  // large enough that the tables leave the cache
  cfg.update = UpdateParams{16, 4};
  cfg.attestation_root_der = crypto::EcKey::Generate().PrivateDer();
  cfg.enclave_cache_bytes = 1ULL << 20;
  cfg.shuffle_heap_bytes = 1ULL << 20;  // OblivShuffleDB makes external passes
  cfg.threads = 4;
  return cfg;
}
void ProvisionAndBegin(LoadedEnclave& e, uint64_t n) {
  e.st.k = crypto::RandomKey128();
  e.st.pk1 = e.enclave->GetInfo().pk1;
  e.st.params = e.enclave->GetInfo().params;
  e.enclave->ProvisionKey(testutil::MakeProvision(e.st.pk1, e.st.k, e.st.db_id));
  e.enclave->PreprocessBegin(proto::PreprocessBegin{n});
}
void SendDb(LoadedEnclave& e, const std::vector<Record>& db) {
  proto::PreprocessChunk chunk;
  chunk.count = db.size();
  chunk.records.resize(db.size() * crypto::kEncRecordBytes);
  for (size_t i = 0; i < db.size(); ++i) {
    crypto::SealRecord(e.st.k, e.st.db_id, crypto::RecordContext::kPreprocess, 0, i,
                       PlainRecord{db[i].index, db[i].data, 0},
                       chunk.records.data() + i * crypto::kEncRecordBytes);
  }
  e.enclave->PreprocessChunk(chunk);
}
void FinishOwnerState(LoadedEnclave& e, const std::vector<Record>& db) {
  e.st.outsourced = true;
  e.st.keys.clear();
  for (const auto& r : db) e.st.keys.push_back(r.index);
  std::sort(e.st.keys.begin(), e.st.keys.end());
}
LoadedEnclave Load(const std::vector<Record>& db, uint64_t capacity) {
  LoadedEnclave e;
  e.enclave = std::make_unique<Enclave>(TraceConfig(capacity));
  ProvisionAndBegin(e, db.size());
  SendDb(e, db);
  e.enclave->PreprocessEnd();
  FinishOwnerState(e, db);
  return e;
}

}  // namespace

// ---------------------------------------------------------------------------
// Lookups (FindItemTree, batched)
// ---------------------------------------------------------------------------
TEST(Obliviousness, FindBatchPageCountIsIndependentOfTheKeys) {
  const uint64_t cap = 1 << 17, n = 100000;
  auto map = SmallMap(cap, n);
  ASSERT_GT(map->UntrustedBytes(), 0u) << "test needs pages outside the enclave";
  const size_t B = 32;

  // Batches of the same size with very different secret contents.
  std::vector<std::vector<uint64_t>> batches;
  batches.push_back(std::vector<uint64_t>(B, 2));        // one present key, repeated
  batches.push_back(std::vector<uint64_t>(B, 3));        // one absent key, repeated
  std::vector<uint64_t> present, absent, mixed;
  for (size_t i = 0; i < B; ++i) {
    present.push_back(2 * (i + 1));                     // all present
    absent.push_back(2 * (i + 1) + 1);                  // all absent
    mixed.push_back(i % 2 ? 2 * (i + 1) : ~0ULL - i);   // half absent, huge keys
  }
  batches.push_back(present);
  batches.push_back(absent);
  batches.push_back(mixed);

  // The number of pages a batch touches varies with the random ORAM paths
  // (paths of one batch share their upper nodes), so compare distributions:
  // the mean page count of every kind of batch against the first kind.
  PageRecorder rec;
  std::vector<uint64_t> values(B);
  std::vector<uint8_t> found(B);
  std::vector<std::vector<double>> reads(batches.size()), writes(batches.size());
  for (int round = 0; round < 40; ++round) {
    for (size_t k = 0; k < batches.size(); ++k) {
      rec.Clear();
      map->FindBatch(batches[k].data(), B, values.data(), found.data());
      reads[k].push_back(static_cast<double>(rec.Reads()));
      writes[k].push_back(static_cast<double>(rec.Writes()));
    }
  }
  ASSERT_GT(reads[0][0], 0);
  for (size_t k = 1; k < batches.size(); ++k) {
    EXPECT_LT(WelchZ(reads[0], reads[k]), 5.0) << "reads, batch kind " << k;
    EXPECT_LT(WelchZ(writes[0], writes[k]), 5.0) << "writes, batch kind " << k;
  }
}
TEST(Obliviousness, FindBatchAddressesDoNotDependOnTheKeys) {
  const uint64_t cap = 1 << 17, n = 100000;
  auto map = SmallMap(cap, n);
  const size_t B = 8;
  std::vector<uint64_t> off_a, off_b, values(B);
  std::vector<uint8_t> found(B);
  PageRecorder rec;
  // A: the same present key in every slot, every time. B: fresh absent keys.
  // Interleaved, so slow drift of the backend state affects both alike.
  for (int i = 0; i < 150; ++i) {
    std::vector<uint64_t> a(B, 34), b(B);
    for (size_t j = 0; j < B; ++j) b[j] = 2 * (i * B + j) + 1;
    rec.Clear();
    map->FindBatch(a.data(), B, values.data(), found.data());
    rec.Offsets(&off_a);
    rec.Clear();
    map->FindBatch(b.data(), B, values.data(), found.data());
    rec.Offsets(&off_b);
  }
  ASSERT_FALSE(off_a.empty());
  ASSERT_FALSE(off_b.empty());
  const auto [chi2, df] = TwoSampleChi2(off_a, off_b);
  // Very conservative bound (p << 1e-4 for df <= 31) to keep the test
  // stable; a key-dependent trace fails it by far.
  EXPECT_LT(chi2, 3.0 * df + 40) << "df=" << df;
}

// ---------------------------------------------------------------------------
// Update epochs (Figure 2)
// ---------------------------------------------------------------------------
TEST(Obliviousness, ApplyEpochPageCountIsIndependentOfRealness) {
  const uint64_t cap = 1 << 17, n = 100000;
  const size_t bp = 16, bm = 4;
  auto map = SmallMap(cap + bp + 1, n);
  PageRecorder rec;
  std::vector<std::vector<double>> pages(4);
  uint64_t next_new = 1;  // odd keys are absent
  for (int round = 0; round < 25; ++round) {
    // (a) all real: new keys and deletions of present keys,
    // (b) all dummies, (c) overwrites of present keys and deletions of
    // absent keys, (d) one real addition, the rest dummies.
    for (int kind = 0; kind < 4; ++kind) {
      std::vector<PlainRecord> adds(bp, PlainRecord::Dummy());
      std::vector<PlainRecord> dels(bm, PlainRecord::Dummy());
      if (kind == 0) {
        for (size_t i = 0; i < bp; ++i) adds[i] = PlainRecord{next_new += 2, i, 0};
        for (size_t i = 0; i < bm; ++i) dels[i] = PlainRecord{2 * (round * 8 + i + 1), 0, 0};
      } else if (kind == 2) {
        for (size_t i = 0; i < bp; ++i) adds[i] = PlainRecord{2000 + 2 * i, 7, 0};
        for (size_t i = 0; i < bm; ++i) dels[i] = PlainRecord{(1ULL << 40) + i, 0, 0};
      } else if (kind == 3) {
        adds[5] = PlainRecord{next_new += 2, 1, 0};
      }
      rec.Clear();
      map->ApplyEpoch(adds.data(), bp, dels.data(), bm);
      pages[kind].push_back(static_cast<double>(rec.pages.size()));
    }
  }
  ASSERT_GT(pages[0][0], 0);
  for (int kind = 1; kind < 4; ++kind) {
    EXPECT_LT(WelchZ(pages[0], pages[kind]), 5.0) << "epoch kind " << kind;
  }
  EXPECT_EQ(map->SecretSize(), n + 25 * (bp + 1 - bm));
}

TEST(Obliviousness, UpdateEpochTraceIndependentOfRealCounts) {
  // Figure 2 at the enclave level: epochs with B+max real additions and
  // B-max real deletions and epochs of only dummies must touch untrusted map
  // pages alike, and must run the same map operations in the same order
  // (Definition 12 counts the oblivious map operations of each step).
  const auto db = GenerateDatabase(1000, 3, true);
  LoadedEnclave e = Load(db, 1 << 17);
  Enclave& enclave = *e.enclave;
  Owner owner(e.st);

  static std::vector<std::string> stages;
  opir::testing::g_map_fault_hook = [](const char* stage) { stages.push_back(stage); };

  // Alternate epochs of B+max real additions and B-max real deletions with
  // epochs of only dummies (the owner sends one when its queue is empty).
  PageRecorder rec;
  std::vector<double> real_pages, dummy_pages;
  std::vector<std::string> real_stages, dummy_stages;
  for (int it = 0; it < 30; ++it) {
    const bool real = it % 2 == 0;
    if (real) {
      for (uint64_t i = 0; i < 16; ++i) owner.EnqueueAddition((1ULL << 40) | (it * 16 + i), i);
      for (uint64_t i = 0; i < 4; ++i) owner.EnqueueDeletion(db[it * 4 + i].index);
    }
    EpochPlan plan = owner.PlanEpoch();
    ASSERT_EQ(plan.real_additions, real ? 16u : 0u);
    rec.Clear();
    stages.clear();
    enclave.Update(owner.EncryptEpoch(plan));
    (real ? real_pages : dummy_pages).push_back(static_cast<double>(rec.pages.size()));
    (real ? real_stages : dummy_stages) = stages;
    OwnerState next = owner.State();
    next.pending.erase(next.pending.begin(),
                       next.pending.begin() + plan.ops_consumed);
    next.keys = plan.keys_after;
    ++next.next_epoch;
    owner = Owner(next);
  }
  opir::testing::g_map_fault_hook = nullptr;
  EXPECT_GT(real_pages[0], 0);
  EXPECT_LT(WelchZ(real_pages, dummy_pages), 5.0);
  // One InsertBatch of B+max, then one EraseBatch of B-max + 1, every epoch.
  EXPECT_EQ(real_stages, (std::vector<std::string>{"after-additions", "after-deletions"}));
  EXPECT_EQ(dummy_stages, real_stages);
  EXPECT_EQ(enclave.MapForTesting()->SecretSize(), 1000u + 15 * (16 - 4));
}

// ---------------------------------------------------------------------------
// Queries through the enclave (Figure 4)
// ---------------------------------------------------------------------------
TEST(Obliviousness, QueryTraceThroughTheEnclaveDoesNotDependOnTheIndex) {
  // Enclave::Query as the host sees it: Dec(sk1, encindex), FindItemTree and
  // Enc(pk2, item) for an index that is present, one that is absent, the
  // reserved index 2^64-1 and a present index that was just queried. The
  // untrusted pages are the only trace; the response has a fixed size.
  const uint64_t n = 5000;
  const auto db = GenerateDatabase(n, 4, /*sequential_indices=*/true);
  LoadedEnclave e = Load(db, 1 << 17);
  ASSERT_GT(e.enclave->MapForTesting()->UntrustedBytes(), 0u);
  const crypto::EcKey sk2 = crypto::EcKey::Generate();
  std::mt19937_64 rng(9);

  PageRecorder rec;
  const int kKinds = 4;
  std::vector<std::vector<double>> counts(kKinds);
  std::vector<std::vector<uint64_t>> offsets(kKinds);
  uint64_t last_present = 0;
  for (int round = 0; round < 60; ++round) {
    for (int kind = 0; kind < kKinds; ++kind) {
      uint64_t index;
      if (kind == 0) index = last_present = rng() % n;   // present
      else if (kind == 1) index = n + rng() % (1ULL << 40);  // absent
      else if (kind == 2) index = ~0ULL;                 // reserved, never stored
      else index = last_present;                         // the same index again
      rec.Clear();
      const proto::QueryResponse r =
          e.enclave->Query(testutil::MakeQuery(e.st.pk1, sk2, index));
      ASSERT_EQ(r.encitem.size(), proto::kResponseCtBytes);
      counts[kind].push_back(static_cast<double>(rec.pages.size()));
      rec.Offsets(&offsets[kind]);
    }
  }
  ASSERT_GT(counts[0][0], 0);
  for (int kind = 1; kind < kKinds; ++kind) {
    EXPECT_LT(WelchZ(counts[0], counts[kind]), 5.0) << "query kind " << kind;
    const auto [chi2, df] = TwoSampleChi2(offsets[0], offsets[kind]);
    EXPECT_LT(chi2, 3.0 * df + 40) << "query kind " << kind << ", df=" << df;
  }
}

// ---------------------------------------------------------------------------
// Preprocessing (Figure 1, lines 16-18; Figure 2, lines 5-8)
// ---------------------------------------------------------------------------
TEST(Obliviousness, OblivShuffleDBTraceDependsOnlyOnTheSize) {
  // odslib/oblsort's flex-way butterfly shuffle stages the records in its
  // own encrypted pages. For every input of a given size (sorted, random,
  // all dummies as in an empty update batch, or mixed) the host must see
  //  * the same reads in the same order, and the same writes in the same
  //    order (exact); and
  //  * the same interleaving of the two, in distribution. In the last pass
  //    it follows how many records the random routing sent to each bucket
  //    (the bucket loads of a bucket oblivious random permutation), which is
  //    random but independent of the input.
  // n = 300 takes oblsort's in-enclave path (n <= 512, as for update
  // batches); with 1 MB of enclave memory, 50,000 records make several
  // passes over untrusted memory.
  std::mt19937_64 rng(3);
  for (uint64_t n : {300ULL, 5000ULL, 50000ULL}) {
    const int runs = n == 50000 ? 24 : 2;
    SplitTrace first;
    std::vector<std::vector<double>> interleaving(4);
    for (int kind = 0; kind < 4; ++kind) {
      for (int run = 0; run < runs; ++run) {
        std::vector<PlainRecord> v(n);
        for (uint64_t i = 0; i < n; ++i) {
          if (kind == 0) v[i] = PlainRecord{i, i, 0};
          else if (kind == 1) v[i] = PlainRecord{rng(), rng(), 0};
          else if (kind == 2) v[i] = PlainRecord::Dummy();
          else v[i] = (i % 3) ? PlainRecord{n - i, 7, 0} : PlainRecord::Dummy();
        }
        ShuffleRecorder rec;
        oshuffle::Shuffle(v.data(), n, 1ULL << 20);
        ASSERT_FALSE(rec.pages.empty()) << "n=" << n;
        const SplitTrace t = Split(rec.pages);
        interleaving[kind].push_back(t.mean_read_position);
        if (kind == 0 && run == 0) {
          first = t;
          continue;
        }
        EXPECT_TRUE(t.reads == first.reads) << "n=" << n << ", input kind " << kind;
        EXPECT_TRUE(t.writes == first.writes) << "n=" << n << ", input kind " << kind;
      }
    }
    if (runs > 2) {
      for (int kind = 1; kind < 4; ++kind) {
        EXPECT_LT(WelchZ(interleaving[0], interleaving[kind]), 5.0)
            << "n=" << n << ", input kind " << kind;
      }
    }
  }
}

TEST(Obliviousness, BulkLoadTraceDoesNotDependOnTheRecords) {
  // InitializeDB and CreateTree (ParOMap's bulk load) for databases of the
  // same size that differ in everything secret. The ORAM positions are
  // random, so how often each page is read or written varies a little from
  // build to build. What must not depend on the records: the set of pages
  // touched (exact), the number of accesses and the address distribution
  // (statistical).
  const uint64_t cap = 1 << 15, n = 20000;
  const int kReps = 10;
  std::mt19937_64 rng(7);
  std::vector<std::vector<double>> counts(3);
  std::vector<std::vector<uint64_t>> offsets(3);
  std::vector<uint64_t> pages0;
  for (int rep = 0; rep < kReps; ++rep) {
    for (int kind = 0; kind < 3; ++kind) {
      std::vector<PlainRecord> db;
      for (const Record& r : SecretDb(kind, n, rng)) db.push_back(PlainRecord{r.index, r.data, 0});
      auto map = MakeOMap(OMapConfig{cap, 1ULL << 20, 4});
      PageRecorder rec;
      map->Build(db.data(), db.size());
      ASSERT_EQ(map->SecretSize(), n);
      counts[kind].push_back(static_cast<double>(rec.pages.size()));
      const std::vector<uint64_t> pages = DistinctPages(rec.pages);
      if (rep == 0 && kind == 0) {
        pages0 = pages;
        ASSERT_FALSE(pages0.empty());
      } else {
        EXPECT_EQ(pages, pages0) << "rep " << rep << ", database kind " << kind;
      }
      if (rep == 0) rec.Offsets(&offsets[kind]);
    }
  }
  for (int kind = 1; kind < 3; ++kind) {
    EXPECT_LT(WelchZ(counts[0], counts[kind]), 5.0) << "database kind " << kind;
    const auto [chi2, df] = TwoSampleChi2(offsets[0], offsets[kind]);
    EXPECT_LT(chi2, 3.0 * df + 40) << "database kind " << kind << ", df=" << df;
  }
}

TEST(Obliviousness, PreprocessingTraceThroughTheEnclaveDoesNotDependOnTheDatabase) {
  // Figure 1, lines 16-18 as the host sees them, end to end through the
  // enclave: everything it reads and writes outside itself while it runs
  // OblivShuffleDB, InitializeDB and CreateTree, for three databases of the
  // same size with different contents. The shuffle must make the same reads
  // and the same writes, each in the same order (how they interleave is
  // random; see OblivShuffleDBTraceDependsOnlyOnTheSize), and the bulk load
  // must touch the same set of pages.
  const uint64_t n = 20000;
  std::mt19937_64 rng(11);
  std::vector<ShufflePage> shuffle0;
  std::vector<uint64_t> map0;
  for (int kind = 0; kind < 3; ++kind) {
    const std::vector<Record> db = SecretDb(kind, n, rng);
    LoadedEnclave e;
    e.enclave = std::make_unique<Enclave>(TraceConfig(1 << 15));
    ProvisionAndBegin(e, n);
    SendDb(e, db);
    ShuffleRecorder shuffle;
    PageRecorder map;
    const PreprocessStats st = e.enclave->PreprocessEnd();
    ASSERT_EQ(st.num_records, n);
    ASSERT_FALSE(shuffle.pages.empty());
    ASSERT_FALSE(map.pages.empty());
    if (kind == 0) {
      shuffle0 = shuffle.pages;
      map0 = DistinctPages(map.pages);
      continue;
    }
    const SplitTrace a = Split(shuffle.pages), b = Split(shuffle0);
    EXPECT_TRUE(a.reads == b.reads) << "database kind " << kind;
    EXPECT_TRUE(a.writes == b.writes) << "database kind " << kind;
    EXPECT_EQ(DistinctPages(map.pages), map0) << "database kind " << kind;
  }
}
// ---------------------------------------------------------------------------
// Correctness of the batched map itself (the semantics T_IS must have)
// ---------------------------------------------------------------------------
TEST(OMap, BatchesBehaveLikeAMap) {
  const uint64_t cap = 4096;
  auto map = MakeOMap(OMapConfig{cap + 9, 1ULL << 20, 4});
  auto db = Db(3000, 3);
  map->Build(db.data(), db.size());
  EXPECT_EQ(map->SecretSize(), 3000u);
  EXPECT_EQ(map->Shards(), ShardCountFor(4));

  auto find = [&](std::vector<uint64_t> keys) {
    std::vector<uint64_t> v(keys.size());
    std::vector<uint8_t> f(keys.size());
    map->FindBatch(keys.data(), keys.size(), v.data(), f.data());
    std::vector<std::pair<bool, uint64_t>> out;
    for (size_t i = 0; i < keys.size(); ++i) out.push_back({f[i] != 0, f[i] ? v[i] : 0});
    return out;
  };
  using P = std::pair<bool, uint64_t>;
  EXPECT_EQ(find({3, 6, 4, 9000, 3, 1}),
            (std::vector<P>{{true, 0}, {true, 1}, {false, 0}, {true, 2999},
                            {true, 0}, {false, 0}}));

  // One epoch: overwrite 3, add 4 and 5, two dummies; delete 6, delete the
  // absent 7, one dummy.
  std::vector<PlainRecord> adds = {{3, 100, 0}, PlainRecord::Dummy(), {4, 40, 0},
                                   {5, 50, 0}, PlainRecord::Dummy()};
  std::vector<PlainRecord> dels = {{6, 0, 0}, {7, 0, 0}, PlainRecord::Dummy()};
  map->ApplyEpoch(adds.data(), adds.size(), dels.data(), dels.size());
  EXPECT_EQ(find({3, 4, 5, 6, 7, kReservedIndex}),
            (std::vector<P>{{true, 100}, {true, 40}, {true, 50}, {false, 0},
                            {false, 0}, {false, 0}}));
  EXPECT_EQ(map->SecretSize(), 3000u + 2 - 1);
}

TEST(OMap, BuildRejectsDuplicatesAndCanBeRetried) {
  auto map = MakeOMap(OMapConfig{1024, 1ULL << 20, 2});
  auto db = Db(500, 1);
  db[100].index = db[200].index;
  EXPECT_THROW(map->Build(db.data(), db.size()), std::invalid_argument);
  db[100].index = 1ULL << 50;
  map->Build(db.data(), db.size());
  uint64_t v = 0;
  uint8_t f = 0;
  const uint64_t k = 1ULL << 50;
  map->FindBatch(&k, 1, &v, &f);
  EXPECT_TRUE(f);
  EXPECT_EQ(v, 100u);
}

TEST(OMap, ShardCountFollowsThreads) {
  EXPECT_EQ(ShardCountFor(1), 2u);
  EXPECT_EQ(ShardCountFor(32), 16u);
  EXPECT_LE(ShardCountFor(256), 64u);
}
