#pragma once
// One request -> one reply. This is the whole interface between the untrusted
// host and the enclave: the host forwards each framed request it receives
// over TCP and sends back the reply. In the SGX build it is the body of the
// single request ECALL (sgx/enclave/opir.edl, ecall_handle); in the
// unit tests the host calls it directly.

#include <cstdint>
#include <memory>

#include "common/util.hpp"
#include "server/enclave.hpp"

namespace opir {

struct Reply {
  uint8_t type = 0;
  Bytes payload;
};

// Never throws: failures become an ERROR reply carrying the reason.
Reply HandleRequest(Enclave& enclave, uint8_t type, const uint8_t* payload,
                    size_t len);

// What the host talks to.
class EnclaveService {
 public:
  virtual ~EnclaveService() = default;
  virtual Reply Handle(uint8_t type, const Bytes& payload) = 0;
};

// The unit tests' implementation, LocalEnclaveService, is in
// server/local_service.hpp. It is kept out of this header so that code shared
// with the SGX host (server/host.cpp) never sees a concrete service: GCC would
// otherwise speculatively devirtualize EnclaveService::Handle into a direct
// call to HandleRequest, which the SGX host does not link (it lives in the
// enclave).

}  // namespace opir
