// Bulk load of obliviouslabs/oram's ParOMap (InitializeDB and CreateTree in
// Figure 1): regression test for OPIR PATCH 14 (third_party/PATCHES.md).
//
// The bulk load routes the records through a butterfly network in batches
// of buckets and inserts every slot of a batch, dummies included, into a
// per-shard staging hash map sized for the buckets the input needs. Upstream
// padded the last batch to a full batch, so with a batch a little smaller
// than the input almost twice that many entries went into the staging maps:
// past their capacity, into the stash, and the bulk load became up to 50x
// slower at 2^20 records for some --enclave-cache-mb values (the cache size
// sets the batch size). PATCH 14 routes only the bucket groups the last
// batch uses.
#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <vector>

#include "odsl/par_omap.hpp"
#include "server/omap_backend.hpp"

namespace opir {
namespace {

using PMap = ODSL::ParOMap<uint64_t, uint64_t>;

struct BulkLoadResult {
  uint64_t full_batches_bkts = 0;  // bucket groups per shard routed before Finalize
  uint64_t last_batch_bkts = 0;    // bucket groups per shard Finalize routed
  uint64_t bkt_size = 0;
  std::vector<uint64_t> staged;    // entries per staging map after the load
  std::vector<uint64_t> capacity;  // what each staging map was sized for
};

// Loads keys 3i -> 7i (i = 1..n) into a fresh map with `shards` shards and
// `cache_bytes`, checks every key and a few absent ones, and reports how
// many entries went into each shard's staging map.
BulkLoadResult LoadAndCheck(uint64_t n, uint32_t shards, uint64_t cache_bytes) {
  BulkLoadResult r;
  oram_backend::Acquire(n * 256 + (64ULL << 20));
  {
    PMap map(n, shards);
    std::unique_ptr<PMap::InitContext> ctx(map.NewInitContext(n, cache_bytes));
    for (uint64_t i = 1; i <= n; ++i) ctx->Insert(3 * i, 7 * i);

    r.bkt_size = ctx->bktSize;
    const bool partial = ctx->currBktIdx != 0 || ctx->currBktOffset != 0;
    std::vector<uint64_t> before;
    for (auto* m : ctx->nonOMaps) {
      before.push_back(m->GetLoad());
      r.capacity.push_back(m->size());
    }
    r.full_batches_bkts = before[0] / ctx->bktSize;
    ctx->Finalize();
    r.last_batch_bkts = partial ? ctx->parBatchCount : 0;
    for (uint64_t b : before) {
      r.staged.push_back(b + (partial ? ctx->perBatchShardSize : 0));
    }

    std::vector<uint64_t> keys, values;
    for (uint64_t i = 1; i <= n; i += 97) keys.push_back(3 * i);
    keys.push_back(3 * n);
    keys.push_back(1);
    keys.push_back(3 * n + 3);
    values.resize(keys.size());
    const std::vector<uint8_t> found = map.FindBatch(keys.begin(), keys.end(), values.begin());
    for (size_t k = 0; k < keys.size(); ++k) {
      const bool present = keys[k] % 3 == 0 && keys[k] <= 3 * n;
      EXPECT_EQ(found[k] != 0, present) << "key " << keys[k];
      if (present && found[k]) {
        EXPECT_EQ(values[k], keys[k] / 3 * 7) << "key " << keys[k];
      }
    }
  }
  oram_backend::Release();
  return r;
}

TEST(ParOMapBulkLoad, LastBatchStaysWithinTheStagingMaps) {
  // 2^16 records over 2 shards fill 5 buckets of 8192 slots per shard. The
  // cache sizes give batches of 2, 3 and 4 buckets per shard (so the last
  // batch is partial) and one batch for everything.
  const uint64_t n = 1ULL << 16;
  bool saw_short_last_batch = false;
  for (uint64_t cache : {5ULL << 19, 7ULL << 19, 9ULL << 19, 8ULL << 20}) {
    SCOPED_TRACE(::testing::Message() << "cache " << cache << " bytes");
    const BulkLoadResult r = LoadAndCheck(n, 2, cache);
    for (size_t s = 0; s < r.staged.size(); ++s) {
      EXPECT_LE(r.staged[s], r.capacity[s]) << "shard " << s;
    }
    if (r.full_batches_bkts > 0 && r.last_batch_bkts > 0) {
      // The last batch routes only what is left: together they make the
      // buckets the input needs, not two full batches.
      EXPECT_EQ((r.full_batches_bkts + r.last_batch_bkts) * r.bkt_size, r.capacity[0]);
      saw_short_last_batch = true;
    }
  }
  // At least one cache size must exercise a partial last batch after a full
  // one, or the test checks nothing.
  EXPECT_TRUE(saw_short_last_batch);
}

// OPIR PATCH 15: databases of a handful of records. With one record the
// bulk load's buckets had a single slot and the butterfly read out of bounds
// (the server crashed with SIGSEGV); with a few records two-slot buckets
// overflowed often enough to exhaust the retries. Every size from 1 to 40
// records must now load, on 2, 4 and 8 shards, every time.
TEST(ParOMapBulkLoad, TinyDatabasesLoad) {
  for (uint32_t shards : {2u, 4u, 8u}) {
    for (uint64_t n = 1; n <= 40; ++n) {
      for (int rep = 0; rep < 3; ++rep) {
        SCOPED_TRACE(::testing::Message() << shards << " shards, " << n << " records");
        const BulkLoadResult r = LoadAndCheck(n, shards, 1ULL << 20);
        EXPECT_GE(r.bkt_size, 64u);
      }
    }
  }
}

}  // namespace
}  // namespace opir
