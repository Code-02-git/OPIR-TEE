// Thin wrapper over odslib/oblsort. Built into its own shared library; see
// oshuffle.hpp for why.

#include "common/mov_intrinsics.hpp"

#include <cstring>
#include <mutex>
#include <stdexcept>

#include "server/oshuffle.hpp"

// Element type handed to oblsort (the comparison is part of the element
// interface oblsort expects; the shuffle does not use it). It has to live in
// the global namespace so oblsort's unqualified CMOV calls find the
// overload below.
struct OShufElem {
  uint64_t index;
  uint64_t data;
  uint64_t flags;

  uint64_t SortKeyHi() const { return flags & opir::PlainRecord::kDummy; }
  bool operator<(const OShufElem& o) const {
    const uint64_t a = SortKeyHi(), b = o.SortKeyHi();
    return (a < b) | ((a == b) & (index < o.index));
  }
  bool operator==(const OShufElem& o) const {
    return index == o.index && data == o.data && flags == o.flags;
  }
#ifndef ENCLAVE_MODE
  friend std::ostream& operator<<(std::ostream& os, const OShufElem& e) {
    return os << "(" << e.index << "," << e.data << "," << e.flags << ")";
  }
#endif
};
static_assert(sizeof(OShufElem) == sizeof(opir::PlainRecord));

INLINE void CMOV(const uint64_t& cond, OShufElem& a, const OShufElem& b) {
  CMOV(cond, a.index, b.index);
  CMOV(cond, a.data, b.data);
  CMOV(cond, a.flags, b.flags);
}
OVERLOAD_TSET_CXCHG(OShufElem, )

// Same include order as oblsort's own tests: ca_bucket_sort.hpp brings
// EM::NonCachedVector::Vector into EM::Algorithm, which
// kway_butterfly_sort.hpp relies on.
#include "external_memory/algorithm/ca_bucket_sort.hpp"
#include "external_memory/algorithm/kway_butterfly_sort.hpp"
#include "external_memory/noncachedvector.hpp"
#include "external_memory/server/serverBackend.hpp"

namespace opir::oshuffle {
namespace {

// oblsort keeps one process-wide external-memory backend, so calls are
// serialized.
std::mutex g_mu;

// Encrypted + authenticated 4 KB pages, matching the paper's setup.
using ExtVec = EM::NonCachedVector::Vector<OShufElem, 4096, true, true>;

struct BackendScope {
  explicit BackendScope(size_t n) {
    // Peak external-memory use of the butterfly algorithms is a small
    // constant factor of the input size: the input vector (1x), the padded
    // bucket vector of tagged elements (~2x elements, larger elements). 8x
    // plus slack covers it; the
    // backend only commits pages that are actually written.
    const uint64_t bytes =
        std::max<uint64_t>(64ULL << 20, static_cast<uint64_t>(n) * 8 *
                                            sizeof(OShufElem) + (64ULL << 20));
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = new EM::Backend::MemServerBackend(bytes);
  }
  ~BackendScope() {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
  }
};

void Run(PlainRecord* records, size_t n, uint64_t heap_bytes) {
  if (n <= 1) return;
  if (records == nullptr) throw std::invalid_argument("oshuffle: null input");
  std::lock_guard<std::mutex> lock(g_mu);
  BackendScope scope(n);
  auto* elems = reinterpret_cast<OShufElem*>(records);
  ExtVec ext(n);
  // Records leave the enclave only as encrypted, authenticated pages.
  EM::NonCachedVector::CopyOut(elems, elems + n, ext.begin(), 0);
  EM::Algorithm::KWayButterflyOShuffle(ext.begin(), ext.end(), 0, heap_bytes);
  // The algorithms rewrite the input pages with authentication counter
  // inAuth + 1 = 1 on every path: the n <= 512 in-enclave path (CopyOut with
  // inAuth + 1) and the shuffle's output writer (inAuth + 1). A page with any other counter
  // (e.g. a stale page replayed by the host) fails authentication.
  EM::NonCachedVector::CopyIn(ext.begin(), ext.end(), elems, 1);
}

}  // namespace

void Shuffle(PlainRecord* records, size_t n, uint64_t heap_bytes) {
  Run(records, n, heap_bytes);
}

#ifndef OPIR_ENCLAVE
void SetPageTraceForTesting(PageTraceFn fn) {
  std::lock_guard<std::mutex> lock(g_mu);
  EM::Backend::g_TraceHook = fn;
}
#endif

}  // namespace opir::oshuffle
