#define OBLSORT_BRIDGE_EXPORTS
#include "oblsort_bridge.hpp"

#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <vector>

#include "external_memory/noncachedvector.hpp"
using EM::NonCachedVector::Vector;
#include "external_memory/algorithm/kway_butterfly_sort.hpp"
#include "external_memory/server/serverBackend.hpp"

EM::Backend::MemServerBackend* EM::Backend::g_DefaultBackend = nullptr;

namespace opir {

namespace {
std::mutex g_shuffle_mutex;
}  // namespace

void ObliviousShuffleRecords(ShuffledRecord* records, size_t count,
                             uint64_t heap_size_bytes) {
  if (count <= 1) {
    return;
  }
  if (!records) {
    throw std::invalid_argument("ObliviousShuffleRecords: null records pointer");
  }

  std::lock_guard<std::mutex> lock(g_shuffle_mutex);

  // Size backend for NonCachedVector + internal DynamicPageVector + KWayButterflySort
  // inside KWayButterflyOShuffle (~280-320 B/item peak across concurrent vectors).
  // Use OPIR_SWAP_DIR on Linux for N_s >= 2^30 to back onto local NVMe SSD.
  const uint64_t required_bytes =
      std::max<uint64_t>(64ULL << 20, static_cast<uint64_t>(count) * 352ULL);

  if (EM::Backend::g_DefaultBackend != nullptr) {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
  }
  EM::Backend::g_DefaultBackend = new EM::Backend::MemServerBackend(required_bytes);

  try {
    // 4096-byte encrypted/authenticated external memory pages (Section 6: 4 KB page swaps).
    using ExtVec = EM::NonCachedVector::Vector<ShuffledRecord, 4096, true, true, false>;
    ExtVec ext_vec(count);
    EM::NonCachedVector::CopyOut(records, records + count, ext_vec.begin(), 0);

    // Execute flex-way butterfly oblivious shuffle (Gu et al. [17] via odslib/oblsort).
    EM::Algorithm::KWayButterflyOShuffle(ext_vec.begin(), ext_vec.end(), 0,
                                         heap_size_bytes);

    // KWayButterflyOShuffle increments the page authentication counter to 1.
    EM::NonCachedVector::CopyIn(ext_vec.begin(), ext_vec.end(), records, 1);
  } catch (...) {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
    throw;
  }

  delete EM::Backend::g_DefaultBackend;
  EM::Backend::g_DefaultBackend = nullptr;
}

}  // namespace opir
