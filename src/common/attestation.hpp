#pragma once
// Remote attestation (Section 3.3, "TTP-free initialization via enclave
// attestation"; the only setup model this artifact implements). Two kinds of
// quote bind the enclave's pk1 and its public parameters to an enclave
// identity:
//
//  * kSgxDcap: a genuine Intel SGX ECDSA (DCAP) quote, produced by the
//    hardware build (sgx/, SGX_MODE=HW). Its REPORTDATA[0..32) is
//    ReportDataBinding(pk1, params); owner and client verify it with Intel's
//    quote verification library (common/dcap.hpp).
//  * kSimulated: an ECDSA signature by an "attestation root" key that plays
//    the role of the platform's quoting enclave. Used by the unit tests
//    and by the SGX simulation build (SGX_MODE=SIM, where Intel's quoting
//    enclave is unavailable). The checks are the same; only the trust anchor
//    is simulated. See docs/DESIGN.md, section 5.

#include <cstdint>
#include <string>

#include "common/crypto.hpp"
#include "common/types.hpp"
#include "common/util.hpp"

namespace opir::attest {

// Public parameters the enclave commits to and enforces. Owners and clients
// check these in the quote, so a host cannot e.g. silently shrink B+max.
struct EnclaveParams {
  uint64_t capacity = 0;
  UpdateParams update;
  MapKind map_kind = MapKind::kOMap;
  uint32_t shards = 0;  // shard count of the parallel oblivious map
  bool operator==(const EnclaveParams&) const = default;
};
void Encode(ByteWriter& w, const EnclaveParams& p);
EnclaveParams DecodeEnclaveParams(ByteReader& r);

enum class QuoteKind : uint8_t { kNone = 0, kSimulated = 1, kSgxDcap = 2 };
std::string QuoteKindName(QuoteKind k);

// The value an SGX quote carries in REPORTDATA[0..32) (the other 32 bytes are
// zero): H("OPIR-reportdata-v4" || pk1 || params).
crypto::Digest ReportDataBinding(const crypto::PubKey& pk1,
                                 const EnclaveParams& params);

// Measurement used by the unit tests: a hash over the enclave's code
// identity, standing in for MRENCLAVE. The SGX builds use the real MRENCLAVE.
crypto::Digest EnclaveMeasurement();

struct Quote {
  crypto::Digest measurement{};
  crypto::PubKey enclave_pk{};  // pk1
  EnclaveParams params;
  Bytes signature;  // by the attestation root over all fields above

  Bytes SignedPayload() const;
  Bytes Serialize() const;
  static Quote Parse(const Bytes& b);
};

Quote MakeQuote(const crypto::EcKey& root, const crypto::PubKey& enclave_pk,
                const EnclaveParams& params,
                const crypto::Digest& measurement = EnclaveMeasurement());

// Checks signature, measurement and that pk1 is a valid curve point.
// Returns an empty string on success, otherwise the reason.
std::string VerifyQuote(const Quote& q, const crypto::PubKey& root_pub,
                        const crypto::Digest& expected_measurement);

}  // namespace opir::attest
