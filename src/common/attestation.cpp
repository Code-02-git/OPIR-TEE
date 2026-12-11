#include "common/attestation.hpp"

#include <cstring>

namespace opir::attest {

void Encode(ByteWriter& w, const EnclaveParams& p) {
  w.U64(p.capacity);
  w.U32(p.update.b_plus_max);
  w.U32(p.update.b_minus_max);
  w.U8(static_cast<uint8_t>(p.map_kind));
  w.U32(p.shards);
}

EnclaveParams DecodeEnclaveParams(ByteReader& r) {
  EnclaveParams p;
  p.capacity = r.U64();
  p.update.b_plus_max = r.U32();
  p.update.b_minus_max = r.U32();
  const uint8_t kind = r.U8();
  if (kind != static_cast<uint8_t>(MapKind::kOMap)) {
    throw DecodeError("bad map kind");
  }
  p.map_kind = static_cast<MapKind>(kind);
  p.shards = r.U32();
  return p;
}

std::string QuoteKindName(QuoteKind k) {
  switch (k) {
    case QuoteKind::kNone: return "none";
    case QuoteKind::kSimulated: return "simulated";
    case QuoteKind::kSgxDcap: return "sgx-dcap";
  }
  return "unknown";
}

crypto::Digest ReportDataBinding(const crypto::PubKey& pk1,
                                 const EnclaveParams& params) {
  ByteWriter w;
  w.Raw("OPIR-reportdata-v4", 18);
  w.Arr(pk1);
  Encode(w, params);
  return crypto::Sha256(w.Buffer());
}

crypto::Digest EnclaveMeasurement() {
  // In SGX this would be MRENCLAVE, computed by the hardware over the loaded
  // enclave pages. Here: a fixed identity string that changes with the
  // protocol version.
  static const char kIdentity[] =
      "OPIR enclave | protocol v4 | "
      "obliviouslabs/oram ParOMap (sharded oblivious hash map on Circuit ORAM) | "
      "odslib/oblsort";
  return crypto::Sha256(reinterpret_cast<const uint8_t*>(kIdentity),
                        sizeof(kIdentity) - 1);
}

Bytes Quote::SignedPayload() const {
  ByteWriter w;
  w.Raw("OPIRquote-v4", 12);
  w.Arr(measurement);
  w.Arr(enclave_pk);
  Encode(w, params);
  return w.Take();
}

Bytes Quote::Serialize() const {
  ByteWriter w;
  w.Arr(measurement);
  w.Arr(enclave_pk);
  Encode(w, params);
  w.Blob(signature);
  return w.Take();
}

Quote Quote::Parse(const Bytes& b) {
  ByteReader r(b);
  Quote q;
  r.Arr(q.measurement);
  r.Arr(q.enclave_pk);
  q.params = DecodeEnclaveParams(r);
  q.signature = r.Blob(256);
  r.ExpectEnd();
  return q;
}

Quote MakeQuote(const crypto::EcKey& root, const crypto::PubKey& enclave_pk,
                const EnclaveParams& params,
                const crypto::Digest& measurement) {
  Quote q;
  q.measurement = measurement;
  q.enclave_pk = enclave_pk;
  q.params = params;
  const Bytes payload = q.SignedPayload();
  q.signature = crypto::Sign(root, payload.data(), payload.size());
  return q;
}

std::string VerifyQuote(const Quote& q, const crypto::PubKey& root_pub,
                        const crypto::Digest& expected_measurement) {
  const Bytes payload = q.SignedPayload();
  if (!crypto::Verify(root_pub, payload.data(), payload.size(), q.signature)) {
    return "quote signature does not verify under the attestation root key";
  }
  if (!crypto::ConstTimeEqual(q.measurement.data(), expected_measurement.data(),
                              q.measurement.size())) {
    return "enclave measurement mismatch";
  }
  if (!crypto::IsValidPublicKey(q.enclave_pk)) {
    return "enclave public key is not a valid P-256 point";
  }
  return "";
}

}  // namespace opir::attest
