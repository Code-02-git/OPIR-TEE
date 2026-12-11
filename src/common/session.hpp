#pragma once
// Client-side RPC helper and server verification, shared by owner O and
// client C.

#include <optional>
#include <string>

#include "common/attestation.hpp"
#include "common/dcap.hpp"
#include "common/net.hpp"
#include "common/protocol.hpp"

namespace opir {

// The server answered with an ERROR message.
struct RemoteError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

class Connection {
 public:
  Connection(const std::string& host, uint16_t port);
  explicit Connection(const std::string& host_port);

  // Sends one request and waits for the reply. Throws RemoteError if the
  // server reports an error, DecodeError if the reply has the wrong type.
  Bytes Call(proto::Msg request, const Bytes& payload, proto::Msg reply);

  proto::Info GetInfo();

  uint64_t BytesSent() const { return sock_.BytesSent(); }
  uint64_t BytesReceived() const { return sock_.BytesReceived(); }

 private:
  net::Socket sock_;
};

// What the owner/client trusts to authenticate the enclave's pk1.
struct ServerTrust {
  // Attestation with a genuine SGX DCAP quote (hardware build).
  std::optional<dcap::Policy> sgx;
  // Attestation with a simulated quote (SGX simulation build): public key
  // of the attestation root, and the enclave's MRENCLAVE. The command line
  // requires both (TrustFromArgs); the unit tests, which run the enclave
  // code in the test process, leave the measurement empty and so expect
  // attest::EnclaveMeasurement().
  std::optional<crypto::PubKey> attestation_root;
  std::optional<crypto::Digest> simulated_measurement;
  // Owner only, after setup: the pk1 that k was provisioned to. Its
  // attestation was checked by `opir_owner setup`; later commands only make
  // sure they still talk to that same enclave instance.
  std::optional<crypto::PubKey> pinned_pk1;

  // If set, the enclave must enforce exactly these parameters.
  std::optional<attest::EnclaveParams> expected_params;
  // Individual expectations (command line --expect-*).
  std::optional<uint64_t> expect_capacity;
  std::optional<uint32_t> expect_b_plus;
  std::optional<uint32_t> expect_b_minus;
  std::optional<uint32_t> expect_shards;
};

// Verifies the server's INFO against `trust` and returns the authenticated
// pk1. Throws std::runtime_error with the reason on failure.
crypto::PubKey VerifyServer(const proto::Info& info, const ServerTrust& trust);

// Builds the trust anchor from the common command-line flags of opir_owner,
// opir_client and opir_bench (see kTrustUsage).
ServerTrust TrustFromArgs(const Args& args);
extern const char* const kTrustUsage;

// Key files: public keys as hex text, private keys as DER (written 0600).
crypto::PubKey ReadPublicKeyFile(const std::string& path);
void WritePublicKeyFile(const std::string& path, const crypto::PubKey& pk);
crypto::PubKey ParsePublicKeyHex(const std::string& hex);
crypto::EcKey ReadPrivateKeyFile(const std::string& path);
void WritePrivateKeyFile(const std::string& path, const crypto::EcKey& key);
// Generates a P-256 key pair: DIR/<name>.key (private) and DIR/<name>.pub.
crypto::EcKey GenerateKeyPairFiles(const std::string& dir,
                                   const std::string& name);

}  // namespace opir
