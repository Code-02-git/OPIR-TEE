#pragma once
// Cryptographic primitives of the protocol (OpenSSL 3).
//
//   * Symmetric scheme under the owner key k (Figure 1, EncryptDB_k):
//     AES-128-GCM. Every record ciphertext is bound by its associated data to
//     where it belongs (preprocessing vs. update epoch, addition vs. deletion
//     batch, position in the batch), so the untrusted host can neither reorder
//     records between batches nor replay old update batches.
//   * Public-key encryption Enc(pk, m) for encindex, enck and encitem:
//     ECIES over P-256 (ephemeral ECDH, HKDF-SHA256, AES-128-GCM).
//   * Signatures for the simulated attestation quote: ECDSA P-256 / SHA-256.

#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>

#include "common/types.hpp"
#include "common/util.hpp"

typedef struct evp_pkey_st EVP_PKEY;

namespace opir::crypto {

struct CryptoError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

using Key128 = std::array<uint8_t, 16>;
using Digest = std::array<uint8_t, 32>;
inline constexpr size_t kPubKeyBytes = 65;  // uncompressed P-256 point
using PubKey = std::array<uint8_t, kPubKeyBytes>;

inline constexpr size_t kGcmNonceBytes = 12;
inline constexpr size_t kGcmTagBytes = 16;
// ECIES ciphertext = ephemeral public key || nonce || ciphertext || tag.
inline constexpr size_t kEciesOverhead =
    kPubKeyBytes + kGcmNonceBytes + kGcmTagBytes;

void RandomBytes(uint8_t* out, size_t n);
Key128 RandomKey128();
Digest Sha256(const uint8_t* data, size_t n);
inline Digest Sha256(const Bytes& b) { return Sha256(b.data(), b.size()); }
// Constant-time equality.
bool ConstTimeEqual(const uint8_t* a, const uint8_t* b, size_t n);

// P-256 key pair.
class EcKey {
 public:
  EcKey() = default;
  ~EcKey();
  EcKey(EcKey&& o) noexcept;
  EcKey& operator=(EcKey&& o) noexcept;
  EcKey(const EcKey&) = delete;
  EcKey& operator=(const EcKey&) = delete;

  static EcKey Generate();
  static EcKey FromPrivateDer(const Bytes& der);
  Bytes PrivateDer() const;
  PubKey Public() const;
  bool Valid() const { return pkey_ != nullptr; }
  EVP_PKEY* get() const { return pkey_; }

 private:
  explicit EcKey(EVP_PKEY* p) : pkey_(p) {}
  EVP_PKEY* pkey_ = nullptr;
};

// Checks that `pk` encodes a point on P-256 (rejects invalid-curve inputs).
bool IsValidPublicKey(const PubKey& pk);

// AES-128-GCM with a random 96-bit nonce. Output: nonce || ct || tag.
Bytes GcmSeal(const Key128& key, const uint8_t* pt, size_t pt_len,
              const uint8_t* aad, size_t aad_len);
// Throws CryptoError if authentication fails.
Bytes GcmOpen(const Key128& key, const uint8_t* in, size_t in_len,
              const uint8_t* aad, size_t aad_len);

// ECIES. aad is authenticated but not encrypted.
Bytes EciesEncrypt(const PubKey& recipient, const uint8_t* msg, size_t len,
                   const Bytes& aad);
Bytes EciesDecrypt(const EcKey& recipient, const uint8_t* ct, size_t len,
                   const Bytes& aad);

// ECDSA-P256-SHA256, DER signature.
Bytes Sign(const EcKey& key, const uint8_t* msg, size_t len);
bool Verify(const PubKey& pk, const uint8_t* msg, size_t len, const Bytes& sig);

// ---------------------------------------------------------------------------
// Record encryption under the owner key k.
// ---------------------------------------------------------------------------

// Which batch a record ciphertext belongs to. Part of the AAD.
enum class RecordContext : uint8_t {
  kPreprocess = 1,  // the initial database DB_Ns
  kAddition = 2,    // DB+_Ns of an update epoch
  kDeletion = 3,    // DB-_Ns of an update epoch
};

inline constexpr size_t kPlainRecordBytes = sizeof(PlainRecord);  // 24
inline constexpr size_t kEncRecordBytes =
    kGcmNonceBytes + kPlainRecordBytes + kGcmTagBytes;  // 52
using EncRecord = std::array<uint8_t, kEncRecordBytes>;

// `db_id` is a random 16-byte identifier of this outsourced database
// instance, so ciphertexts of one deployment cannot be replayed into another
// that happens to use the same k.
using DbId = std::array<uint8_t, 16>;

void SealRecord(const Key128& k, const DbId& db, RecordContext ctx,
                uint64_t epoch, uint64_t position, const PlainRecord& rec,
                uint8_t* out /* kEncRecordBytes */);
// Returns false if the ciphertext does not authenticate for this context.
bool OpenRecord(const Key128& k, const DbId& db, RecordContext ctx,
                uint64_t epoch, uint64_t position, const uint8_t* in,
                PlainRecord* rec);

// Batched record encryption/decryption with a cached cipher context (the
// preprocessing path handles millions of records).
class RecordCipher {
 public:
  RecordCipher(const Key128& k, const DbId& db);
  ~RecordCipher();
  RecordCipher(const RecordCipher&) = delete;
  RecordCipher& operator=(const RecordCipher&) = delete;
  void Seal(RecordContext ctx, uint64_t epoch, uint64_t position,
            const PlainRecord& rec, uint8_t* out);
  bool Open(RecordContext ctx, uint64_t epoch, uint64_t position,
            const uint8_t* in, PlainRecord* rec);

 private:
  // Keys the context for one direction (1 = seal, 0 = open). After that,
  // each record only sets its nonce, so the AES key schedule is reused.
  void KeyFor(int encrypt);

  void* ctx_ = nullptr;     // EVP_CIPHER_CTX
  void* cipher_ = nullptr;  // EVP_CIPHER, fetched once
  int keyed_ = -1;          // direction the context is keyed for, -1 none
  Key128 key_;
  DbId db_;
};

}  // namespace opir::crypto
