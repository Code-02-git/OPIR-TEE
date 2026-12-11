#pragma once
// Untrusted host side of the SGX build: loads the signed enclave, obtains the
// DCAP quote (hardware mode), and forwards protocol requests to ecall_handle.

#include <cstdint>
#include <string>

#include "sgx/common/init_config.hpp"
#include "server/dispatch.hpp"

namespace opir::sgxhost {

struct Identity {
  crypto::Digest mr_enclave{};
  crypto::Digest mr_signer{};
  uint16_t isv_prod_id = 0;
  uint16_t isv_svn = 0;
  uint64_t attributes = 0;
  bool debug() const { return (attributes & 0x2) != 0; }
};

// True if this binary was built for SGX hardware (SGX_MODE=HW).
bool HardwareMode();

class SgxEnclave final : public EnclaveService {
 public:
  // debug: create a debuggable enclave (required for enclaves signed with
  // DisableDebug=0 in simulation and for development on hardware).
  SgxEnclave(const std::string& signed_enclave_path, bool debug);
  ~SgxEnclave() override;
  SgxEnclave(const SgxEnclave&) = delete;
  SgxEnclave& operator=(const SgxEnclave&) = delete;

  void Init(const sgxcfg::InitConfig& cfg);

  // Hardware mode: EREPORT -> Intel quoting enclave -> quote, attached to the
  // enclave's INFO. Returns the quote size.
  size_t AttachDcapQuote();

  Identity GetIdentity();

  Reply Handle(uint8_t type, const Bytes& payload) override;

 private:
  uint64_t eid_ = 0;
};

}  // namespace opir::sgxhost
