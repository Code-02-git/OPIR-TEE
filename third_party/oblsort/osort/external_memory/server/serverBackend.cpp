#include "external_memory/server/serverBackend.hpp"
// #include "external_memory/server/batchBackend.hpp"

EM::Backend::MemServerBackend* EM::Backend::g_DefaultBackend = nullptr;
EM::Backend::TraceHookFn EM::Backend::g_TraceHook = nullptr;  // [OPIR PATCH 13]

// [OPIR PATCH 6] No backend at static-initialisation time inside an SGX
// enclave (OCALLs are not allowed then); OPIR creates its backends itself.
#ifndef ENCLAVE_MODE
struct MemServerInstaller {
  MemServerInstaller() {
    // EM::Backend::g_DefaultBackend = new EM::Backend::MemServerBackend(1<<28);
    EM::Backend::g_DefaultBackend = new EM::Backend::MemServerBackend(1 << 28);
  }
};
MemServerInstaller g_MemServerInstaller;
#endif
