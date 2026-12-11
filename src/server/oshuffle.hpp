#pragma once
// Oblivious shuffle from odslib/oblsort (Gu et al.,
// "Efficient Oblivious Sorting and Shuffling for Hardware Enclaves",
// reference [17] of the paper).
//
// oblsort and obliviouslabs/oram define the same global symbols, so this code
// is built as a separate shared library (opir_oshuffle) that exports only the
// function below. Records are staged in oblsort's own encrypted,
// authenticated 4 KB external-memory pages while the algorithm runs.

#include <cstddef>
#include <cstdint>

#include "common/types.hpp"

#if defined(_WIN32)
#if defined(OPIR_OSHUFFLE_BUILD)
#define OPIR_OSHUFFLE_API __declspec(dllexport)
#else
#define OPIR_OSHUFFLE_API __declspec(dllimport)
#endif
#else
#define OPIR_OSHUFFLE_API __attribute__((visibility("default")))
#endif

namespace opir::oshuffle {

// OblivShuffleDB: flex-way butterfly oblivious shuffle (KWayButterflyOShuffle).
// heap_bytes is the enclave memory the algorithm may use (M in the paper).
OPIR_OSHUFFLE_API void Shuffle(PlainRecord* records, size_t n,
                               uint64_t heap_bytes);

#ifndef OPIR_ENCLAVE
// Tests only: `fn` is called for every untrusted 4 KB page that Shuffle reads
// or writes (oblsort's backend, OPIR PATCH 13), i.e. the trace the host sees.
// Pass nullptr to stop. Not compiled into the enclave.
using PageTraceFn = void (*)(bool is_write, uint64_t offset, uint64_t size);
OPIR_OSHUFFLE_API void SetPageTraceForTesting(PageTraceFn fn);
#endif

}  // namespace opir::oshuffle
