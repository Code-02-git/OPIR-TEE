#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "oblsort_bridge.hpp"

namespace opir {

// 128-bit symmetric key k for AES-128-GCM database encryption (Section A.3).
struct SymKey {
  std::array<uint8_t, 16> bytes{};
};

// Plaintext database tuple (64, 64)-bit + dummy tag (H6, Section 6).
using PlaintextRecord = ShuffledRecord;

// Fixed-size IND-CPA + AEAD encrypted record stored in untrusted memory/network.
struct EncryptedRecord {
  std::array<uint8_t, 12> iv{};
  std::array<uint8_t, sizeof(PlaintextRecord)> ciphertext{};
  std::array<uint8_t, 16> tag{};
};
static_assert(sizeof(EncryptedRecord) == 12 + 24 + 16);

// NIST P-256 keypair (Section 3.1: RSA or NIST P-256).
struct PkePublicKey {
  std::array<uint8_t, 65> bytes{};  // Uncompressed X9.62 P-256 point
};

struct PkePrivateKey {
  std::array<uint8_t, 32> bytes{};  // 256-bit private scalar
};

struct PkeKeyPair {
  PkePublicKey pk;
  PkePrivateKey sk;
};

// IND-CPA ECIES ciphertext (ephemeral P-256 key + AES-128-GCM).
struct PkeCiphertext {
  std::array<uint8_t, 65> ephem_pk{};
  std::array<uint8_t, 12> iv{};
  std::array<uint8_t, 16> tag{};
  std::vector<uint8_t> ciphertext;

  size_t SerializedSize() const {
    return ephem_pk.size() + iv.size() + tag.size() + ciphertext.size();
  }
};

// Result returned inside encitem from Server Enclave to Client.
#pragma pack(push, 1)
struct QueryResponsePayload {
  uint64_t index;
  uint64_t data;
  uint8_t found;
};
#pragma pack(pop)
static_assert(sizeof(QueryResponsePayload) == 17);

// Attestation quote for TTP-free initialization (Appendix A.2).
struct EnclaveQuote {
  std::array<uint8_t, 32> measurement{};
  PkePublicKey enclave_pk1{};
  std::vector<uint8_t> signature;
};

// Cryptographic primitives.
SymKey GenerateSymKey();
EncryptedRecord EncryptRecord(const SymKey& key, const PlaintextRecord& rec);
PlaintextRecord DecryptRecord(const SymKey& key, const EncryptedRecord& enc);
std::vector<EncryptedRecord> EncryptDB(const SymKey& key,
                                       const std::vector<PlaintextRecord>& db);

PkeKeyPair GeneratePkeKeyPair();
PkeCiphertext PkeEncrypt(const PkePublicKey& pk, const uint8_t* pt, size_t len);
std::vector<uint8_t> PkeDecrypt(const PkePrivateKey& sk, const PkeCiphertext& ct);

// Typed convenience helpers for protocol messages.
PkeCiphertext EncryptSymKey(const PkePublicKey& pk1, const SymKey& k);
SymKey DecryptSymKey(const PkePrivateKey& sk1, const PkeCiphertext& enck);

PkeCiphertext EncryptIndex(const PkePublicKey& pk1, uint64_t index);
uint64_t DecryptIndex(const PkePrivateKey& sk1, const PkeCiphertext& encindex);

PkeCiphertext EncryptResponse(const PkePublicKey& pk2,
                              const QueryResponsePayload& payload);
QueryResponsePayload DecryptResponse(const PkePrivateKey& sk2,
                                     const PkeCiphertext& encitem);

// Simulated SGX remote attestation authority for Appendix A.2 TTP-free setup.
class AttestationAuthority {
 public:
  AttestationAuthority();
  EnclaveQuote IssueQuote(const std::array<uint8_t, 32>& measurement,
                          const PkePublicKey& pk1) const;
  bool VerifyQuote(const EnclaveQuote& quote,
                   const std::array<uint8_t, 32>& expected_measurement) const;

 private:
  PkeKeyPair root_signing_key_;
};

}  // namespace opir
