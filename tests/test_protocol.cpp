// Protocol rules: wire encodings, the owner's epoch planner (Figure 2) and the
// enclave's input validation. No network here; see test_network.cpp.

#include <gtest/gtest.h>

#include <omp.h>

#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "owner/owner.hpp"
#include "server/enclave.hpp"
#include "test_util.hpp"

using namespace opir;
using testutil::MakeProvision;
using testutil::MakeQuery;

namespace {

OwnerState FakeOwnerState(uint64_t cap, uint32_t bp, uint32_t bm,
                          std::vector<uint64_t> keys) {
  OwnerState st;
  st.k = crypto::RandomKey128();
  st.params.capacity = cap;
  st.params.update = UpdateParams{bp, bm};
  st.outsourced = true;
  std::sort(keys.begin(), keys.end());
  st.keys = keys;
  return st;
}

int CountReal(const std::vector<PlainRecord>& v) {
  int n = 0;
  for (const auto& r : v) n += !r.IsDummy();
  return n;
}

// An enclave (its code run inside the test process), provisioned and preprocessed.
struct Fixture {
  Enclave enclave;
  OwnerState st;
  explicit Fixture(const EnclaveConfig& cfg, uint64_t n)
      : enclave(cfg) {
    const proto::Info info = enclave.GetInfo();
    st.k = crypto::RandomKey128();
    crypto::RandomBytes(st.db_id.data(), 16);
    st.pk1 = info.pk1;
    st.params = info.params;
    enclave.ProvisionKey(MakeProvision(st.pk1, st.k, st.db_id));
    enclave.PreprocessBegin(proto::PreprocessBegin{n});
    proto::PreprocessChunk c;
    c.count = n;
    c.records.resize(n * crypto::kEncRecordBytes);
    for (uint64_t i = 0; i < n; ++i) {
      crypto::SealRecord(st.k, st.db_id, crypto::RecordContext::kPreprocess, 0,
                         i, PlainRecord{i, i * 7, 0},
                         c.records.data() + i * crypto::kEncRecordBytes);
      st.keys.push_back(i);
    }
    enclave.PreprocessChunk(c);
    enclave.PreprocessEnd();
    st.outsourced = true;
  }
  QueryResult Query(uint64_t index) {
    const crypto::EcKey sk2 = crypto::EcKey::Generate();
    const proto::Query q = MakeQuery(st.pk1, sk2, index);
    const proto::QueryResponse resp = enclave.Query(q);
    const Bytes item =
        crypto::EciesDecrypt(sk2, resp.encitem.data(), resp.encitem.size(),
                             proto::ResponseAad(q.pk2, q.encindex));
    return proto::UnpackResponse(item.data());
  }
};

EnclaveConfig SmallConfig(uint32_t threads = 4) {
  EnclaveConfig cfg;
  cfg.capacity = 300;
  cfg.update = UpdateParams{8, 4};
  cfg.threads = threads;
  cfg.enclave_cache_bytes = 1ULL << 20;
  cfg.attestation_root_der = crypto::EcKey::Generate().PrivateDer();
  return cfg;
}

}  // namespace

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------
TEST(Wire, UpdateMessageSizeIsIndependentOfRealCounts) {
  Owner busy(FakeOwnerState(1000, 16, 4, {1, 2, 3, 4, 5}));
  Owner idle(FakeOwnerState(1000, 16, 4, {1, 2, 3, 4, 5}));
  for (uint64_t i = 0; i < 16; ++i) busy.EnqueueAddition(100 + i, i);
  for (uint64_t i = 1; i <= 4; ++i) busy.EnqueueDeletion(i);
  const Bytes a = proto::Encode(busy.EncryptEpoch(busy.PlanEpoch()));
  const Bytes b = proto::Encode(idle.EncryptEpoch(idle.PlanEpoch()));
  EXPECT_EQ(a.size(), b.size());
  EXPECT_EQ(a.size(), 16 + (16 + 4) * crypto::kEncRecordBytes);
}

TEST(Wire, RoundTrips) {
  proto::Info info;
  info.quote_kind = attest::QuoteKind::kSimulated;
  info.quote = {1, 2, 3};
  info.pk1[0] = 4;
  info.params = attest::EnclaveParams{77, UpdateParams{5, 6}, MapKind::kOMap, 0};
  info.key_provisioned = true;
  info.num_records = 99;
  info.next_epoch = 12;
  const proto::Info back = proto::DecodeInfo(proto::Encode(info));
  EXPECT_EQ(back.quote_kind, info.quote_kind);
  EXPECT_EQ(back.quote, info.quote);
  EXPECT_EQ(back.params, info.params);
  EXPECT_EQ(back.num_records, 99u);
  EXPECT_EQ(back.next_epoch, 12u);
  EXPECT_TRUE(back.key_provisioned);
  EXPECT_FALSE(back.preprocessed);

  PreprocessStats s;
  s.num_records = 5;
  s.shuffle_sec = 1.5;
  s.shards = 9;
  const PreprocessStats s2 = proto::DecodePreprocessStats(proto::Encode(s));
  EXPECT_EQ(s2.num_records, 5u);
  EXPECT_EQ(s2.shards, 9u);
  EXPECT_DOUBLE_EQ(s2.shuffle_sec, 1.5);

  // Truncated and oversized inputs are rejected, not misread.
  Bytes enc = proto::Encode(info);
  enc.pop_back();
  EXPECT_THROW(proto::DecodeInfo(enc), DecodeError);
  proto::Update u;
  u.epoch = 1;
  u.num_add = 2;
  u.num_del = 0;
  u.additions.resize(crypto::kEncRecordBytes);  // one short
  EXPECT_THROW(proto::DecodeUpdate(proto::Encode(u)), DecodeError);

  proto::QueryResponse qr;
  qr.encitem.assign(proto::kResponseCtBytes, 9);
  qr.timing.find_sec = 0.25;
  qr.host_sec = 0.5;
  const proto::QueryResponse qr2 = proto::DecodeQueryResponse(proto::Encode(qr));
  EXPECT_EQ(qr2.encitem, qr.encitem);
  EXPECT_DOUBLE_EQ(qr2.timing.find_sec, 0.25);
  EXPECT_DOUBLE_EQ(qr2.host_sec, 0.5);

  proto::ProvisionKey pk;
  pk.enck.assign(proto::kProvisionCtBytes, 1);

  const proto::ProvisionKey pk2 = proto::DecodeProvisionKey(proto::Encode(pk));
  EXPECT_EQ(pk2.enck, pk.enck);

}

TEST(Wire, OwnerStateRoundTrip) {
  OwnerState st = FakeOwnerState(10, 2, 1, {3, 1, 2});
  st.pending.push_back(PendingOp{true, 9, 99});
  st.pending.push_back(PendingOp{false, 3, 0});
  st.next_epoch = 4;
  st.inflight_epoch = 4;
  st.inflight_ops = 1;
  const OwnerState back = OwnerState::Parse(st.Serialize());
  EXPECT_EQ(back.inflight_epoch, 4u);
  EXPECT_EQ(back.inflight_ops, 1u);
  EXPECT_EQ(back.k, st.k);
  EXPECT_EQ(back.keys, st.keys);
  EXPECT_EQ(back.next_epoch, 4u);
  ASSERT_EQ(back.pending.size(), 2u);
  EXPECT_EQ(back.pending[0].data, 99u);
  EXPECT_FALSE(back.pending[1].is_add);
}

// ---------------------------------------------------------------------------
// Owner epoch planning (Figure 2)
// ---------------------------------------------------------------------------
TEST(EpochPlanner, PadsToExactlyBMaxAndCarriesOverExcess) {
  Owner o(FakeOwnerState(1000, 4, 2, {1, 2, 3}));
  for (uint64_t i = 0; i < 10; ++i) o.EnqueueAddition(100 + i, i);
  EpochPlan p = o.PlanEpoch();
  EXPECT_EQ(p.additions.size(), 4u);
  EXPECT_EQ(p.deletions.size(), 2u);
  EXPECT_EQ(CountReal(p.additions), 4);
  EXPECT_EQ(CountReal(p.deletions), 0);
  EXPECT_EQ(p.ops_consumed, 4u);  // the other 6 wait for later epochs
  EXPECT_EQ(p.keys_after.size(), 7u);
}

TEST(EpochPlanner, DropsDeletionsOfAbsentKeys) {
  Owner o(FakeOwnerState(1000, 4, 2, {1, 2, 3}));
  o.EnqueueDeletion(50);
  o.EnqueueDeletion(2);
  o.EnqueueDeletion(2);
  EpochPlan p = o.PlanEpoch();
  EXPECT_EQ(CountReal(p.deletions), 1);
  EXPECT_EQ(p.ops_consumed, 3u);
  EXPECT_EQ(p.keys_after, (std::vector<uint64_t>{1, 3}));
}

TEST(EpochPlanner, AdditionAfterDeletionOfSameKeyIsDeferred) {
  // The server runs all additions before all deletions; re-adding a key that
  // was deleted earlier in the same epoch would be undone. Defer it.
  Owner o(FakeOwnerState(1000, 4, 2, {1, 2, 3}));
  o.EnqueueDeletion(2);
  o.EnqueueAddition(2, 22);
  EpochPlan p = o.PlanEpoch();
  EXPECT_EQ(p.ops_consumed, 1u);
  EXPECT_EQ(CountReal(p.additions), 0);
  EXPECT_EQ(CountReal(p.deletions), 1);
}

TEST(EpochPlanner, AddThenDeleteInOneEpochIsFine) {
  Owner o(FakeOwnerState(1000, 4, 2, {1}));
  o.EnqueueAddition(5, 1);
  o.EnqueueAddition(5, 2);  // overwrites in place, no extra slot
  o.EnqueueDeletion(5);
  EpochPlan p = o.PlanEpoch();
  EXPECT_EQ(p.ops_consumed, 3u);
  EXPECT_EQ(CountReal(p.additions), 1);
  EXPECT_EQ(p.additions[0].data, 2u);
  EXPECT_EQ(CountReal(p.deletions), 1);
  EXPECT_EQ(p.keys_after, (std::vector<uint64_t>{1}));
}

TEST(EpochPlanner, NeverEndsAnEpochAboveCapacity) {
  Owner o(FakeOwnerState(4, 4, 2, {1, 2, 3}));
  o.EnqueueAddition(10, 0);
  o.EnqueueAddition(11, 0);  // would be the 5th record
  EpochPlan p = o.PlanEpoch();
  EXPECT_EQ(CountReal(p.additions), 1);
  EXPECT_EQ(p.ops_consumed, 1u);

  Owner full(FakeOwnerState(3, 4, 2, {1, 2, 3}));
  full.EnqueueAddition(10, 0);
  EXPECT_THROW(full.PlanEpoch(), OwnerError);
  Owner overwrite(FakeOwnerState(3, 4, 2, {1, 2, 3}));
  overwrite.EnqueueAddition(2, 5);  // existing key: no growth
  EXPECT_EQ(CountReal(overwrite.PlanEpoch().additions), 1);

  // Full store: an addition followed by a deletion fits in one epoch, since
  // the epoch ends at the capacity (the map has room for the additions that
  // run before the deletions).
  Owner paired(FakeOwnerState(3, 4, 2, {1, 2, 3}));
  paired.EnqueueAddition(10, 0);
  paired.EnqueueAddition(11, 0);
  paired.EnqueueDeletion(1);
  paired.EnqueueDeletion(2);
  paired.EnqueueAddition(12, 0);  // would end at 4: next epoch
  EpochPlan pp = paired.PlanEpoch();
  EXPECT_EQ(pp.ops_consumed, 4u);
  EXPECT_EQ(CountReal(pp.additions), 2);
  EXPECT_EQ(CountReal(pp.deletions), 2);
  EXPECT_EQ(pp.keys_after, (std::vector<uint64_t>{3, 10, 11}));
  // Replanning the same prefix (recovery) gives the same epoch.
  EXPECT_EQ(paired.PlanEpoch(4).keys_after, pp.keys_after);
}

// ---------------------------------------------------------------------------
// Enclave validation and semantics
// ---------------------------------------------------------------------------
TEST(Enclave, QueriesAndUpdateSemantics) {
  for (uint32_t threads : {1u, 8u}) {
    Fixture f(SmallConfig(threads), 100);
    EXPECT_TRUE(f.Query(5).found);
    EXPECT_EQ(f.Query(5).data, 35u);
    EXPECT_FALSE(f.Query(500).found);

    Owner o(f.st);
    o.EnqueueAddition(500, 1);
    o.EnqueueAddition(5, 99);
    o.EnqueueDeletion(6);
    EpochPlan p = o.PlanEpoch();
    f.enclave.Update(o.EncryptEpoch(p));
    EXPECT_TRUE(f.Query(500).found) << threads;
    EXPECT_EQ(f.Query(5).data, 99u);
    EXPECT_FALSE(f.Query(6).found);
    EXPECT_EQ(f.enclave.GetInfo().next_epoch, 2u);
  }
}

TEST(Enclave, RejectsReplayedReorderedAndForgedUpdates) {
  Fixture f(SmallConfig(), 50);
  Owner o(f.st);
  o.EnqueueAddition(1000, 1);
  const proto::Update u1 = o.EncryptEpoch(o.PlanEpoch());

  // Reordered slots: swap two addition ciphertexts.
  proto::Update swapped = u1;
  std::swap_ranges(swapped.additions.begin(),
                   swapped.additions.begin() + crypto::kEncRecordBytes,
                   swapped.additions.begin() + crypto::kEncRecordBytes);
  EXPECT_THROW(f.enclave.Update(swapped), EnclaveError);
  // A deletion ciphertext presented as an addition.
  proto::Update moved = u1;
  std::copy(u1.deletions.begin(), u1.deletions.begin() + crypto::kEncRecordBytes,
            moved.additions.begin());
  EXPECT_THROW(f.enclave.Update(moved), EnclaveError);
  // Wrong batch sizes.
  proto::Update shorter = u1;
  shorter.num_add -= 1;
  shorter.additions.resize(shorter.additions.size() - crypto::kEncRecordBytes);
  EXPECT_THROW(f.enclave.Update(shorter), EnclaveError);
  // None of the rejected batches changed anything.
  EXPECT_FALSE(f.Query(1000).found);
  EXPECT_EQ(f.enclave.GetInfo().next_epoch, 1u);

  f.enclave.Update(u1);
  EXPECT_TRUE(f.Query(1000).found);
  // Replay of epoch 1, and a future epoch.
  EXPECT_THROW(f.enclave.Update(u1), EnclaveError);
  proto::Update future = u1;
  future.epoch = 5;
  EXPECT_THROW(f.enclave.Update(future), EnclaveError);
}

TEST(Enclave, RejectsBadPreprocessing) {
  EnclaveConfig cfg = SmallConfig();
  {
    Enclave e(cfg);
    EXPECT_THROW(e.PreprocessBegin(proto::PreprocessBegin{10}), EnclaveError)
        << "no key yet";
  }
  {
    Fixture f(cfg, 10);
    EXPECT_THROW(f.enclave.PreprocessBegin(proto::PreprocessBegin{10}),
                 EnclaveError)
        << "already preprocessed";
  }
  // Duplicate indices.
  Enclave e(cfg);
  const proto::Info info = e.GetInfo();
  const crypto::Key128 k = crypto::RandomKey128();
  crypto::DbId db{};
  e.ProvisionKey(MakeProvision(info.pk1, k, db));
  // A repeat of the same k is accepted (lost acknowledgement); the first k
  // stays, and a different one is refused.
  EXPECT_NO_THROW(e.ProvisionKey(MakeProvision(info.pk1, k, db)));
  EXPECT_THROW(e.ProvisionKey(MakeProvision(info.pk1, crypto::RandomKey128(), db)),
               EnclaveError);
  EXPECT_THROW(e.PreprocessBegin(proto::PreprocessBegin{cfg.capacity + 1}),
               EnclaveError);
  e.PreprocessBegin(proto::PreprocessBegin{3});
  proto::PreprocessChunk c;
  c.count = 3;
  c.records.resize(3 * crypto::kEncRecordBytes);
  for (uint64_t i = 0; i < 3; ++i) {
    crypto::SealRecord(k, db, crypto::RecordContext::kPreprocess, 0, i,
                       PlainRecord{i == 2 ? 0 : i, 0, 0},
                       c.records.data() + i * crypto::kEncRecordBytes);
  }
  e.PreprocessChunk(c);
  EXPECT_THROW(e.PreprocessEnd(), EnclaveError);
}

TEST(Enclave, QueryCiphertextCannotBeRedirected) {
  // The host swaps the client's pk2 for its own: the query no longer
  // decrypts, because pk2 is bound into the query's AAD.
  Fixture f(SmallConfig(), 10);
  const crypto::EcKey client = crypto::EcKey::Generate();
  proto::Query q = MakeQuery(f.st.pk1, client, 3);
  q.pk2 = crypto::EcKey::Generate().Public();
  EXPECT_THROW(f.enclave.Query(q), EnclaveError);
}

TEST(Enclave, FailsClosedAfterAPartialMapOperation) {
  // A map batch that throws half-way through an update (e.g. a page that
  // fails authentication) may leave the map inconsistent. The enclave must
  // stop answering instead of serving from it.
  Fixture f(SmallConfig(), 50);
  Owner o(f.st);
  o.EnqueueAddition(1000, 1);
  const proto::Update u = o.EncryptEpoch(o.PlanEpoch());
  opir::testing::g_map_fault_hook = [](const char* stage) {
    if (std::string(stage) == "after-additions") {
      throw std::runtime_error("injected map failure");
    }
  };
  EXPECT_ANY_THROW(f.enclave.Update(u));
  opir::testing::g_map_fault_hook = nullptr;
  EXPECT_TRUE(f.enclave.Failed());
  EXPECT_THROW(f.Query(1), EnclaveError);
  EXPECT_THROW(f.enclave.Update(u), EnclaveError);
}

TEST(Enclave, FailedLookupBatchFailsEveryWaiterAndStops) {
  Fixture f(SmallConfig(), 50);
  opir::testing::g_map_fault_hook = [](const char* stage) {
    if (std::string(stage) == "after-find") {
      throw std::runtime_error("injected lookup failure");
    }
  };
  std::atomic<int> threw{0};
  std::vector<std::thread> ts;
  for (int t = 0; t < 6; ++t) {
    ts.emplace_back([&, t] {
      try {
        f.Query(static_cast<uint64_t>(t));
      } catch (...) {
        ++threw;
      }
    });
  }
  for (auto& th : ts) th.join();
  opir::testing::g_map_fault_hook = nullptr;
  EXPECT_EQ(threw.load(), 6);
  EXPECT_TRUE(f.enclave.Failed());
  EXPECT_THROW(f.Query(1), EnclaveError);
}

TEST(Enclave, ConcurrentQueriesAndUpdatesStayCorrect) {
  // Queries run their public-key work concurrently and serialise only on the
  // map; updates take the same lock. Every answer must be either the value
  // before or after the concurrent epochs, never garbage.
  Fixture f(SmallConfig(), 100);
  std::atomic<bool> stop{false};
  std::atomic<int> errors{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&, t] {
      uint64_t i = static_cast<uint64_t>(t);
      while (!stop) {
        const uint64_t idx = i++ % 100;
        const QueryResult r = f.Query(idx);
        const bool ok = r.found && r.index == idx &&
                        (r.data == idx * 7 || r.data == idx * 7 + 1);
        if (!ok) ++errors;
      }
    });
  }
  Owner o(f.st);
  for (uint64_t e = 0; e < 5; ++e) {
    for (uint64_t j = 0; j < 8; ++j) {
      const uint64_t idx = e * 8 + j;
      o.EnqueueAddition(idx, idx * 7 + 1);  // overwrite in place
    }
    EpochPlan p = o.PlanEpoch();
    f.enclave.Update(o.EncryptEpoch(p));
    OwnerState s = o.State();
    s.next_epoch += 1;
    s.pending.erase(s.pending.begin(),
                    s.pending.begin() + static_cast<std::ptrdiff_t>(p.ops_consumed));
    s.keys = p.keys_after;
    o = Owner(s);
  }
  stop = true;
  for (auto& t : readers) t.join();
  EXPECT_EQ(errors.load(), 0);
  for (uint64_t idx = 0; idx < 40; ++idx) EXPECT_EQ(f.Query(idx).data, idx * 7 + 1);
}

TEST(Enclave, AllParallelWorkRunsOnOneThreadWithTheConfiguredThreadCount) {
  // OpenMP keeps the thread count, and its team of worker threads, per
  // thread that opens a parallel region. Lookup batches are led by
  // whichever query thread arrives first, so the map operations must not
  // run on that thread: otherwise --threads is ignored and, inside SGX, a
  // new team of workers (each on a TCS) is created for every batch.
  Fixture f(SmallConfig(/*threads=*/3), 60);
  static std::mutex mu;
  static std::set<std::thread::id> runners;
  static std::set<int> max_threads;
  opir::testing::g_map_fault_hook = [](const char*) {
    std::lock_guard<std::mutex> lk(mu);
    runners.insert(std::this_thread::get_id());
    max_threads.insert(omp_get_max_threads());
  };
  std::vector<std::thread> ts;
  for (int t = 0; t < 8; ++t) {
    ts.emplace_back([&, t] {
      for (uint64_t i = 0; i < 5; ++i) {
        EXPECT_EQ(f.Query(uint64_t(t) * 5 + i).data, (uint64_t(t) * 5 + i) * 7);
      }
    });
  }
  for (auto& th : ts) th.join();
  Owner o(f.st);
  o.EnqueueAddition(1000, 1);
  f.enclave.Update(o.EncryptEpoch(o.PlanEpoch()));
  opir::testing::g_map_fault_hook = nullptr;
  EXPECT_EQ(runners.size(), 1u);
  EXPECT_EQ(max_threads, std::set<int>{3});
  EXPECT_EQ(runners.count(std::this_thread::get_id()), 0u);
}

TEST(Enclave, ConcurrentLookupsAreServedInBatchesOnTheConfiguredTeam) {
  // The enclave measures its OpenMP team at start-up: ParOMap's parallel
  // regions run on exactly --threads threads.
  Fixture f(SmallConfig(/*threads=*/4), 80);
  EXPECT_EQ(f.enclave.OpenMPTeamSize(), 4);
  // Group commit: lookups that arrive while a ParOMap::FindBatch runs wait
  // and are served together by the next one. Hold the first batch until the
  // other queries have queued behind it.
  static std::atomic<bool> held{false};
  held = false;
  opir::testing::g_map_fault_hook = [](const char* stage) {
    if (std::string(stage) == "after-find" && !held.exchange(true)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
  };
  std::vector<std::thread> ts;
  for (int t = 0; t < 8; ++t) {
    ts.emplace_back([&, t] {
      EXPECT_EQ(f.Query(uint64_t(t)).data, uint64_t(t) * 7);
    });
  }
  for (auto& th : ts) th.join();
  opir::testing::g_map_fault_hook = nullptr;
  const Enclave::BatchStats b = f.enclave.LookupBatches();
  EXPECT_EQ(b.lookups, 8u);
  EXPECT_GE(b.largest, 2u);
  EXPECT_LT(b.batches, 8u);
}

// ---------------------------------------------------------------------------
// Differential check of Figures 2-3 against a plain map
// ---------------------------------------------------------------------------
TEST(Enclave, RandomEpochsMatchAReferenceMap) {
  // Owner (PlanEpoch/EncryptEpoch) and enclave (Update) over many epochs of
  // random additions, overwrites, deletions, re-additions and deletions of
  // absent keys, drawn from a small key range so that the same key comes
  // back within one epoch and across epochs. Small B+max/B-max force the
  // queue to be split into many epochs; a tight capacity exercises the
  // capacity rule. After every epoch the whole key range is looked up in one
  // FindBatch (present keys, absent keys, the reserved key) and compared with
  // the reference map built from the owner's queue in order.
  EnclaveConfig cfg = SmallConfig(4);
  cfg.capacity = 160;
  cfg.update = UpdateParams{6, 3};
  const uint64_t n0 = 120;
  Fixture f(cfg, n0);
  std::map<uint64_t, uint64_t> ref;
  for (uint64_t i = 0; i < n0; ++i) ref[i] = i * 7;
  Owner owner(f.st);

  // OPIR_TEST_SEED=N runs the same check on another random workload.
  const char* seed_env = std::getenv("OPIR_TEST_SEED");
  std::mt19937_64 rng(seed_env ? std::strtoull(seed_env, nullptr, 10) : 2027);
  const uint64_t kRange = 220;  // keys 0..219; n0 of them present at start
  std::map<uint64_t, uint64_t> queued = ref;  // reference after the queue
  uint64_t epochs = 0;
  for (int round = 0; round < 25; ++round) {
    // Enqueue a burst; keep the reference store within the capacity, as the
    // owner's own planner requires (it refuses only a queue that cannot fit).
    for (int j = 0; j < 14; ++j) {
      const uint64_t key = rng() % kRange;
      if (rng() % 3 == 0) {
        owner.EnqueueDeletion(key);
        queued.erase(key);
      } else if (queued.count(key) || queued.size() < cfg.capacity) {
        const uint64_t val = rng();
        owner.EnqueueAddition(key, val);
        queued[key] = val;
      }
    }
    while (owner.Pending() > 0) {
      EpochPlan plan = owner.PlanEpoch();
      ASSERT_EQ(plan.additions.size(), cfg.update.b_plus_max);
      ASSERT_EQ(plan.deletions.size(), cfg.update.b_minus_max);
      ASSERT_LE(plan.keys_after.size(), cfg.capacity);
      ASSERT_GT(plan.ops_consumed, 0u);
      f.enclave.Update(owner.EncryptEpoch(plan));
      ++epochs;
      // Apply the same ops to `ref` in queue order.
      OwnerState next = owner.State();
      for (size_t i = 0; i < plan.ops_consumed; ++i) {
        const PendingOp& op = next.pending[i];
        if (op.is_add) ref[op.index] = op.data;
        else ref.erase(op.index);
      }
      next.pending.erase(next.pending.begin(),
                         next.pending.begin() + plan.ops_consumed);
      next.keys = plan.keys_after;
      ++next.next_epoch;
      owner = Owner(next);
      // The owner's key set is the reference's.
      std::vector<uint64_t> ref_keys;
      for (const auto& kv : ref) ref_keys.push_back(kv.first);
      ASSERT_EQ(owner.State().keys, ref_keys) << "epoch " << epochs;
      ASSERT_EQ(f.enclave.MapForTesting()->SecretSize(), ref.size());

      std::vector<uint64_t> keys(kRange + 1);
      for (uint64_t k = 0; k < kRange; ++k) keys[k] = k;
      keys[kRange] = kReservedIndex;
      std::vector<uint64_t> vals(keys.size());
      std::vector<uint8_t> found(keys.size());
      f.enclave.MapForTesting()->FindBatch(keys.data(), keys.size(),
                                           vals.data(), found.data());
      for (uint64_t k = 0; k < kRange; ++k) {
        const auto it = ref.find(k);
        ASSERT_EQ(found[k] != 0, it != ref.end()) << "key " << k << " epoch " << epochs;
        if (it != ref.end()) ASSERT_EQ(vals[k], it->second) << "key " << k;
      }
      ASSERT_FALSE(found[kRange]) << "reserved key left behind";
    }
    ASSERT_EQ(ref, queued);
  }
  EXPECT_GT(epochs, 40u);
  EXPECT_EQ(f.enclave.GetInfo().next_epoch, epochs + 1);
  // Spot-check through the full query path (Figure 4).
  for (uint64_t k = 0; k < kRange; k += 17) {
    const QueryResult r = f.Query(k);
    EXPECT_EQ(r.found, ref.count(k) == 1);
    if (r.found) EXPECT_EQ(r.data, ref[k]);
  }
}
