#pragma once
#include <cinttypes>
#include <concepts>
#include <cstring>
#include <vector>

#include "common/lrucache.hpp"
#include "common/tracing/tracer.hpp"
#include "external_memory/server/serverAllocator.hpp"

#ifdef ENCLAVE_MODE
// [OPIR PATCH 6] SGX build: untrusted memory is obtained from the host with
// an OCALL. The enclave-side glue (sgx/enclave/trusted_glue.cpp) checks that
// the returned range lies entirely outside the enclave. Upstream used a
// single global buffer on the host side, which cannot serve oblsort and the
// ORAM at the same time.
extern "C" uint8_t* opir_untrusted_alloc(uint64_t bytes);
extern "C" void opir_untrusted_free(uint8_t* p);
#endif
namespace EM {
enum PageSlotState { EMPTY_PAGE, PENDING_PAGE, DONE_PAGE };
namespace Backend {

// [OPIR PATCH 3] Observation hook for the untrusted-memory access trace.
// Every page the enclave reads from or writes to untrusted memory goes through
// ocall_Read / ocall_Write below, so this hook sees exactly what the
// adversarial host sees (Definition 11). The tests use it to check that the
// trace does not depend on the queried index. It is null in normal runs.
using TraceHookFn = void (*)(bool is_write, uint64_t offset, uint64_t size);
extern TraceHookFn g_TraceHook;

template <class FS>
concept BackendServer = requires(
    FS fs, uint64_t indexType, const EM::LargeBlockAllocator::AllocatorSlot cas,
    uint8_t* u8p, const uint8_t* cu8p) {
  { FS(indexType) };
  {
    fs.Allocate(indexType)
  } -> std::same_as<const EM::LargeBlockAllocator::AllocatorSlot>;
  { fs.Free(cas) };
  { fs.Write(indexType, indexType, cu8p) };
  { fs.Read(indexType, indexType, u8p) };
};

struct ServerBackend : EM::LargeBlockAllocator {
  // Read and Write bytes, contains an allocator.
  //
  using typename EM::LargeBlockAllocator::AllocatorSlot;
  using typename EM::LargeBlockAllocator::Size_t;

  explicit ServerBackend(uint64_t _size) : EM::LargeBlockAllocator(_size) {}
};

struct MemServerBackend : ServerBackend {
  uint8_t* data;
#ifndef ENCLAVE_MODE
  void ocall_InitServer(uint8_t** data_ptr, uint64_t pageBytes,
                        uint64_t numPage) {
    *data_ptr = new uint8_t[pageBytes * numPage];
  }

  void ocall_DeleteServer() { delete[] (data); }
#else
  // [OPIR PATCH 6]
  void ocall_InitServer(uint8_t** data_ptr, uint64_t pageSize,
                        uint64_t numPage) {
    *data_ptr = opir_untrusted_alloc(pageSize * numPage);
  }
  void ocall_DeleteServer() { opir_untrusted_free(data); }
#endif

#ifndef DISK_IO
  void ocall_Read(uint64_t offset, uint64_t sz, uint8_t* buffer) {
    if (g_TraceHook) g_TraceHook(false, offset, sz);  // [OPIR PATCH 3]
    std::memcpy(buffer, &data[offset], sz);
  }
  void ocall_Write(uint64_t offset, uint64_t sz, const uint8_t* buffer) {
    if (g_TraceHook) g_TraceHook(true, offset, sz);  // [OPIR PATCH 3]
    std::memcpy(&data[offset], buffer, sz);
  }
#endif

  explicit MemServerBackend(uint64_t _size) : ServerBackend(_size) {
    ocall_InitServer(&data, 4096, (size - 1) / 4096 + 1);
  }

  ~MemServerBackend() { ocall_DeleteServer(); }

  void Read(uint64_t offset, uint64_t sz, uint8_t* to) {
    ocall_Read(offset, sz, to);
  }

  void Write(uint64_t offset, uint64_t sz, const uint8_t* from) {
    ocall_Write(offset, sz, from);
  }

#ifndef DISK_IO
  void ocall_Read_Batch(uint64_t batchSize, uint64_t pageBytes,
                        uint64_t totalBytes, uint64_t* offsets,
                        uint8_t* buffer) {
    uint8_t* pos = buffer;
    for (uint64_t i = 0; i < batchSize; ++i) {
      uint64_t offset = *(offsets + i);
      ocall_Read(offset, pageBytes, pos);
      pos += pageBytes;
    }
  }
  void ocall_Write_Batch(uint64_t batchSize, uint64_t pageBytes,
                         uint64_t totalBytes, uint64_t* offsets,
                         uint8_t* buffer) {
    uint8_t* pos = buffer;
    for (uint64_t i = 0; i < batchSize; ++i) {
      uint64_t offset = *(offsets + i);
      ocall_Write(offset, pageBytes, pos);
      pos += pageBytes;
    }
  }
#endif
  void ReadBatch(uint64_t batchSize, uint64_t pageBytes, uint64_t* offsets,
                 uint8_t* out) {
    ocall_Read_Batch(batchSize, pageBytes, pageBytes * batchSize, offsets, out);
  }

  void WriteBatch(uint64_t batchSize, uint64_t pageBytes, uint64_t* offsets,
                  uint8_t* in) {
    ocall_Write_Batch(batchSize, pageBytes, pageBytes * batchSize, offsets, in);
  }
};
extern MemServerBackend* g_DefaultBackend;
}  // namespace Backend
}  // namespace EM