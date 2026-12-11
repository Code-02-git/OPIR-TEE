// T_IS backed by obliviouslabs/oram's ODSL::ParOMap; see omap_backend.hpp.

#include "server/omap_backend.hpp"

#include <omp.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <vector>

// par_omap.hpp (via omap_short_kv.hpp) first: virtualvector.hpp is not
// self-contained upstream.
#include "odsl/par_omap.hpp"
#include "external_memory/virtualvector.hpp"

namespace opir {

// ---------------------------------------------------------------------------
// Shared external-memory backend of obliviouslabs/oram.
// ---------------------------------------------------------------------------
namespace oram_backend {
namespace {
std::mutex g_mu;
int g_live = 0;
uint64_t g_size = 0;
uint64_t g_reserved = 0;
}  // namespace

void Acquire(uint64_t bytes) {
  std::lock_guard<std::mutex> lock(g_mu);
  bytes = std::max<uint64_t>(bytes, 64ULL << 20);
  if (g_live == 0) {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
    EM::Backend::g_DefaultBackend = new EM::Backend::MemServerBackend(bytes);
    g_size = bytes;
    g_reserved = 0;
  } else if (g_reserved + bytes > g_size) {
    throw std::runtime_error(
        "oram backend: another map is alive and the shared untrusted-memory "
        "backend is too small for a second one");
  }
  g_reserved += bytes;
  ++g_live;
}

void Release() {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_live > 0) --g_live;
  if (g_live == 0) g_reserved = 0;
}

uint64_t UsedBytes() {
  auto* b = EM::Backend::g_DefaultBackend;
  if (b == nullptr) return 0;
  uint64_t free_bytes = 0;
  for (const auto& slot : b->freeList) free_bytes += slot.size;
  return b->size - free_bytes;
}
}  // namespace oram_backend

namespace testing {
MapFaultHook g_map_fault_hook = nullptr;
}

uint32_t ShardCountFor(uint32_t threads) {
  if (threads == 0) threads = static_cast<uint32_t>(omp_get_max_threads());
  return ODSL::ParOMap<uint64_t, uint64_t>::GetSuitableShardCount(threads);
}

namespace {

using PMap = ODSL::ParOMap<uint64_t, uint64_t>;

// InitFromReader buffers two butterfly batches of up to 8192-element buckets
// per shard in enclave memory; it refuses a smaller budget.
uint64_t CacheBytesFor(uint64_t requested, uint32_t shards) {
  const uint64_t init_min = uint64_t{2} * 64 * 8192 * shards + (1ULL << 20);
  return std::max(requested, init_min);
}

void Fault(const char* stage) {
  if (testing::g_map_fault_hook) testing::g_map_fault_hook(stage);
}

class ParOMapBackend final : public OMapBackend {
 public:
  explicit ParOMapBackend(const OMapConfig& cfg)
      : capacity_(cfg.capacity),
        shards_(ShardCountFor(cfg.threads)),
        cache_bytes_(CacheBytesFor(cfg.enclave_cache_bytes, shards_)) {
    if (cfg.capacity == 0) throw std::invalid_argument("capacity must be > 0");
  }
  ~ParOMapBackend() override {
    map_.reset();
    if (acquired_) oram_backend::Release();
  }

  uint64_t Capacity() const override { return capacity_; }
  uint32_t Shards() const override { return shards_; }
  uint64_t UntrustedBytes() const override { return untrusted_bytes_; }
  uint64_t SecretSize() const override { return count_; }

  void Build(const PlainRecord* records, size_t n,
             BuildTiming* timing) override {
    if (n > capacity_) throw std::invalid_argument("Build: n > capacity");
    if (map_) throw std::logic_error("Build: map already built");
    // The untrusted memory is reserved only now, after OblivShuffleDB has
    // released its buffers. Two cuckoo tables per shard in recursive ORAMs
    // take about 120 bytes per element of capacity (measured at 2^20 and
    // 2^22: tables plus position maps, cached part included); reserve twice
    // that. It is a virtual reservation: pages are committed when written.
    oram_backend::Acquire(capacity_ * 256 + (256ULL << 20));
    acquired_ = true;
    const uint64_t before = oram_backend::UsedBytes();

    // Routing through the butterfly fails with negligible probability (a
    // bucket overflows); upstream's advice is to retry with fresh hashing.
    for (int attempt = 0;; ++attempt) {
      map_ = std::make_unique<PMap>(capacity_, shards_);
      try {
        if (n == 0) {
          Stopwatch sw;
          map_->Init(cache_bytes_);
          if (timing) timing->create_tree_sec = sw.Seconds();
        } else {
          Stopwatch sw;
          std::unique_ptr<PMap::InitContext> ctx(
              map_->NewInitContext(n, cache_bytes_));
          for (size_t i = 0; i < n; ++i) {
            ctx->Insert(records[i].index, records[i].data);
          }
          if (timing) timing->initialize_sec = sw.Seconds();
          sw.Reset();
          ctx->Finalize();
          if (timing) timing->create_tree_sec = sw.Seconds();
        }
        break;
      } catch (const std::runtime_error& e) {
        const std::string what = e.what();
        const bool retry = attempt < 2 && what.find("retry") != std::string::npos;
        map_.reset();
        if (!retry) {
          // Leave the backend as if Build had never run, so a corrected
          // upload can be built.
          oram_backend::Release();
          acquired_ = false;
          if (what.find("duplicate") != std::string::npos) {
            throw std::invalid_argument("duplicate indices in the database");
          }
          throw;
        }
      }
    }
    untrusted_bytes_ = oram_backend::UsedBytes() - before;
    count_ = n;
  }

  void FindBatch(const uint64_t* keys, size_t n, uint64_t* values,
                 uint8_t* found) override {
    Require();
    if (n == 0) return;
    const std::vector<uint8_t> f = map_->FindBatch(keys, keys + n, values);
    std::copy(f.begin(), f.end(), found);
    Fault("after-find");
  }

  void ApplyEpoch(const PlainRecord* additions, size_t num_add,
                  const PlainRecord* deletions, size_t num_del,
                  EpochTiming* timing) override {
    Require();
    Stopwatch sw;
    // Dummy entries become the reserved key, which no real record uses.
    // ParOMap merges repeated keys, so however many dummies a batch holds
    // they cost the same as the padded batch size: the per-shard slot
    // counts are fixed by the batch size alone.
    std::vector<uint64_t> ak(num_add), av(num_add);
    std::vector<uint8_t> areal(num_add);
    for (size_t i = 0; i < num_add; ++i) {
      const PlainRecord& r = additions[i];
      const bool real = !r.IsDummy() & (r.index != kReservedIndex);
      uint64_t k = kReservedIndex;
      obliMove(real, k, r.index);
      ak[i] = k;
      av[i] = r.data;
      areal[i] = real;
    }
    if (num_add > 0) {
      const std::vector<uint8_t> existed =
          map_->InsertBatch(ak.begin(), ak.end(), av.begin());
      for (size_t i = 0; i < num_add; ++i) {
        count_ += static_cast<uint64_t>(areal[i] & !existed[i]);
      }
    }
    Fault("after-additions");
    if (timing) timing->addition_sec = sw.Seconds();
    sw.Reset();

    // Deletions, plus one erase of the reserved key that dummy additions may
    // have inserted. The batch size is B-max + 1 in every epoch.
    std::vector<uint64_t> dk(num_del + 1, kReservedIndex);
    std::vector<uint8_t> dreal(num_del);
    for (size_t i = 0; i < num_del; ++i) {
      const PlainRecord& r = deletions[i];
      const bool real = !r.IsDummy() & (r.index != kReservedIndex);
      obliMove(real, dk[i], r.index);
      dreal[i] = real;
    }
    const std::vector<uint8_t> erased = map_->EraseBatch(dk.begin(), dk.end());
    for (size_t i = 0; i < num_del; ++i) {
      count_ -= static_cast<uint64_t>(dreal[i] & erased[i]);
    }
    Fault("after-deletions");
    if (timing) timing->deletion_sec = sw.Seconds();
    OPENSSL_cleanse(ak.data(), ak.size() * sizeof(uint64_t));
    OPENSSL_cleanse(av.data(), av.size() * sizeof(uint64_t));
    OPENSSL_cleanse(dk.data(), dk.size() * sizeof(uint64_t));
  }

 private:
  void Require() const {
    if (!map_) throw std::logic_error("oblivious map used before Build");
  }

  const uint64_t capacity_;
  const uint32_t shards_;
  const uint64_t cache_bytes_;
  std::unique_ptr<PMap> map_;
  bool acquired_ = false;
  uint64_t count_ = 0;
  uint64_t untrusted_bytes_ = 0;
};

}  // namespace

std::unique_ptr<OMapBackend> MakeOMap(const OMapConfig& cfg) {
  return std::make_unique<ParOMapBackend>(cfg);
}

}  // namespace opir
