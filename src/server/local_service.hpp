#pragma once
// Enclave service for the unit tests: the host calls HandleRequest directly
// on enclave code compiled into the test process. The server that runs is
// opir_server_sgx, which goes through ECALLs (sgx/host/sgx_enclave.cpp).

#include "server/dispatch.hpp"

namespace opir {

class LocalEnclaveService final : public EnclaveService {
 public:
  explicit LocalEnclaveService(Enclave& e) : enclave_(e) {}
  Reply Handle(uint8_t type, const Bytes& payload) override {
    return HandleRequest(enclave_, type, payload.data(), payload.size());
  }

 private:
  Enclave& enclave_;
};

}  // namespace opir
