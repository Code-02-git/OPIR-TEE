#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#ifdef _WIN32
  #ifdef OBLSORT_BRIDGE_EXPORTS
    #define OBLSORT_API __declspec(dllexport)
  #else
    #define OBLSORT_API __declspec(dllimport)
  #endif
#else
  #define OBLSORT_API __attribute__((visibility("default")))
#endif

namespace opir {

// Fixed-size plaintext record inside the enclave / external-memory oblivious shuffle.
// Logical payload is a (64, 64)-bit tuple as specified in Section 6, plus an 8-bit
// dummy marker (1 for \bot dummy entries in padded update batches, 0 for real items).
struct alignas(8) ShuffledRecord {
  uint64_t index;
  uint64_t data;
  uint8_t is_dummy;
  uint8_t reserved[7];

  bool operator<(const ShuffledRecord& other) const {
    return (index < other.index) ||
           (index == other.index && data < other.data);
  }
  bool operator==(const ShuffledRecord& other) const {
    return index == other.index && data == other.data &&
           is_dummy == other.is_dummy;
  }
};
static_assert(sizeof(ShuffledRecord) == 24);
static_assert(std::is_trivial_v<ShuffledRecord> &&
              std::is_standard_layout_v<ShuffledRecord>);

// Executes odslib/oblsort's flex-way butterfly oblivious shuffle
// (EM::Algorithm::KWayButterflyOShuffle) over encrypted 4096-byte external-memory pages.
OBLSORT_API void ObliviousShuffleRecords(ShuffledRecord* records, size_t count,
                                         uint64_t heap_size_bytes = (64ULL << 20));

}  // namespace opir
