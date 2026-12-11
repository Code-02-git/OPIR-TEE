#pragma once
// The oblivious index structure T_IS that lives inside the enclave (Figure 1).
//
// It is obliviouslabs/oram's parallel oblivious map, ODSL::ParOMap
// (odsl/par_omap.hpp), used as upstream intends:
//
//   * the map is split into S shards; each shard is an oblivious cuckoo hash
//     map (ODSL::OHashMap) whose tables live in recursive Circuit ORAMs in
//     untrusted memory as encrypted, authenticated 4 KB pages;
//   * the initial database is loaded in parallel (InitFromReader: an
//     oblivious multi-way butterfly routes the records to their shards, then
//     every shard builds its ORAMs on its own thread);
//   * lookups, insertions and erasures run as batches: the batch is
//     obliviously sorted and load-balanced over the shards (each shard gets
//     a fixed, public number of slots, padded with dummies), and the shards
//     are processed in parallel with OpenMP.
//
// The untrusted-memory trace of every method depends only on public values:
// the capacity, the shard count and the batch size. It never depends on the
// keys, the values, whether a key is present or which batch entries are
// dummies.

#include <cstdint>
#include <memory>
#include <string>

#include "common/types.hpp"
#include "common/util.hpp"

namespace opir {

struct OMapConfig {
  uint64_t capacity = 0;
  // Enclave memory for the tops of the ORAM trees (all shards together); the
  // rest lives in untrusted memory.
  uint64_t enclave_cache_bytes = 64ULL << 20;
  // Worker threads for the batched operations (0 = OpenMP default). The
  // shard count follows from it (ParOMap::GetSuitableShardCount).
  uint32_t threads = 0;
};

class OMapBackend {
 public:
  virtual ~OMapBackend() = default;

  // Bulk-load n distinct real records, in any order. n <= Capacity().
  // initialize_sec: routing the records to their shards through the
  // oblivious butterfly network (InitializeDB); create_tree_sec: building
  // each shard's oblivious tables in ORAM, in parallel (CreateTree).
  struct BuildTiming {
    double initialize_sec = 0;
    double create_tree_sec = 0;
  };
  virtual void Build(const PlainRecord* records, size_t n,
                     BuildTiming* timing = nullptr) = 0;

  // FindItemTree for a batch of n keys: values[i] and found[i] for keys[i].
  // Keys may repeat. A single query is a batch of one.
  virtual void FindBatch(const uint64_t* keys, size_t n, uint64_t* values,
                         uint8_t* found) = 0;

  // One update epoch (Figure 2): all additions (insert, or overwrite an
  // existing key) as one batch, then all deletions as one batch. Entries
  // flagged as dummies (IsDummy()) change nothing but cost the same. The
  // batch sizes are public. The map holds Capacity() records; inserting
  // beyond it still works but is no longer oblivious (upstream's cuckoo
  // stash grows), so callers keep the count within it.
  struct EpochTiming {
    double addition_sec = 0;
    double deletion_sec = 0;
  };
  virtual void ApplyEpoch(const PlainRecord* additions, size_t num_add,
                          const PlainRecord* deletions, size_t num_del,
                          EpochTiming* timing = nullptr) = 0;

  virtual uint64_t Capacity() const = 0;
  // S, the number of shards (public; part of the attested parameters).
  virtual uint32_t Shards() const = 0;
  // Bytes of encrypted map state held in untrusted (host) memory.
  virtual uint64_t UntrustedBytes() const = 0;
  // Secret, enclave-internal element count. Never sent to the host; used by
  // tests only.
  virtual uint64_t SecretSize() const = 0;
};

std::unique_ptr<OMapBackend> MakeOMap(const OMapConfig& cfg);

// The shard count ParOMap uses for `threads` worker threads.
uint32_t ShardCountFor(uint32_t threads);

// Never a valid record index: the enclave rejects it in uploads and uses it
// as the key of dummy batch entries.
inline constexpr uint64_t kReservedIndex = ~0ULL;

// The obliviouslabs/oram external-memory backend is one process-wide object.
// Maps reserve space in it through this helper; it (re)creates the backend
// when no map is alive. Exposed for tests and the microbenchmark.
namespace oram_backend {
void Acquire(uint64_t bytes);
void Release();
uint64_t UsedBytes();
}  // namespace oram_backend

// Test instrumentation: when set, called at fixed points of a batch
// ("after-find", "after-additions", "after-deletions"); a test may throw
// from it to simulate a failure part-way through. Null in normal runs.
namespace testing {
using MapFaultHook = void (*)(const char* stage);
extern MapFaultHook g_map_fault_hook;
}  // namespace testing

}  // namespace opir
