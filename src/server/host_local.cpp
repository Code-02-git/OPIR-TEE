// Host constructor for the unit tests' enclave (enclave code in the test
// process). Kept out of host.cpp so the
// SGX host binary (which only talks to the enclave through ECALLs) does not
// link the enclave code.

#include "server/host.hpp"
#include "server/local_service.hpp"

namespace opir {

Host::Host(Enclave& enclave, const std::string& bind_addr, uint16_t port,
           const HostOptions& opts)
    : owned_service_(std::make_unique<LocalEnclaveService>(enclave)),
      service_(*owned_service_),
      listener_(bind_addr, port),
      opts_(opts) {}

}  // namespace opir