#include "common/crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <cstring>

namespace opir::crypto {
namespace {

constexpr const char* kCurve = "prime256v1";
constexpr const char* kEciesInfo = "OPIR-ECIES-P256-HKDF-SHA256-AES128GCM-v1";

[[noreturn]] void Fail(const char* what) { throw CryptoError(what); }

struct PkeyCtx {
  EVP_PKEY_CTX* p;
  explicit PkeyCtx(EVP_PKEY_CTX* c) : p(c) {
    if (!p) Fail("EVP_PKEY_CTX allocation failed");
  }
  ~PkeyCtx() { EVP_PKEY_CTX_free(p); }
};

struct CipherCtx {
  EVP_CIPHER_CTX* p;
  CipherCtx() : p(EVP_CIPHER_CTX_new()) {
    if (!p) Fail("EVP_CIPHER_CTX_new failed");
  }
  ~CipherCtx() { EVP_CIPHER_CTX_free(p); }
};

struct Pkey {
  EVP_PKEY* p = nullptr;
  ~Pkey() { EVP_PKEY_free(p); }
};

EVP_PKEY* PublicFromRaw(const PubKey& pk) {
  OSSL_PARAM params[3];
  char group[] = "prime256v1";
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                               group, 0);
  params[1] = OSSL_PARAM_construct_octet_string(
      OSSL_PKEY_PARAM_PUB_KEY, const_cast<uint8_t*>(pk.data()), pk.size());
  params[2] = OSSL_PARAM_construct_end();
  PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* out = nullptr;
  if (EVP_PKEY_fromdata_init(ctx.p) <= 0 ||
      EVP_PKEY_fromdata(ctx.p, &out, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
    return nullptr;
  }
  // fromdata does not always check that the point is on the curve.
  PkeyCtx check(EVP_PKEY_CTX_new_from_pkey(nullptr, out, nullptr));
  if (EVP_PKEY_public_check(check.p) != 1) {
    EVP_PKEY_free(out);
    return nullptr;
  }
  return out;
}

void GcmEncrypt(EVP_CIPHER_CTX* c, const uint8_t* key, const uint8_t* nonce,
                const uint8_t* aad, size_t aad_len, const uint8_t* pt,
                size_t pt_len, uint8_t* ct, uint8_t* tag) {
  int len = 0;
  if (EVP_EncryptInit_ex(c, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceBytes, nullptr) != 1 ||
      EVP_EncryptInit_ex(c, nullptr, nullptr, key, nonce) != 1) {
    Fail("GCM init failed");
  }
  if (aad_len > 0 &&
      EVP_EncryptUpdate(c, nullptr, &len, aad, static_cast<int>(aad_len)) != 1) {
    Fail("GCM aad failed");
  }
  if (pt_len > 0 &&
      EVP_EncryptUpdate(c, ct, &len, pt, static_cast<int>(pt_len)) != 1) {
    Fail("GCM encrypt failed");
  }
  if (EVP_EncryptFinal_ex(c, ct + pt_len, &len) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, kGcmTagBytes, tag) != 1) {
    Fail("GCM final failed");
  }
}

bool GcmDecrypt(EVP_CIPHER_CTX* c, const uint8_t* key, const uint8_t* nonce,
                const uint8_t* aad, size_t aad_len, const uint8_t* ct,
                size_t ct_len, const uint8_t* tag, uint8_t* pt) {
  int len = 0;
  if (EVP_DecryptInit_ex(c, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceBytes, nullptr) != 1 ||
      EVP_DecryptInit_ex(c, nullptr, nullptr, key, nonce) != 1) {
    Fail("GCM init failed");
  }
  if (aad_len > 0 &&
      EVP_DecryptUpdate(c, nullptr, &len, aad, static_cast<int>(aad_len)) != 1) {
    return false;
  }
  if (ct_len > 0 &&
      EVP_DecryptUpdate(c, pt, &len, ct, static_cast<int>(ct_len)) != 1) {
    return false;
  }
  if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, kGcmTagBytes,
                          const_cast<uint8_t*>(tag)) != 1) {
    return false;
  }
  return EVP_DecryptFinal_ex(c, pt + ct_len, &len) == 1;
}

Key128 Hkdf(const uint8_t* ikm, size_t ikm_len, const Bytes& salt,
            const char* info) {
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  if (!kdf) Fail("HKDF unavailable");
  EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
  EVP_KDF_free(kdf);
  if (!kctx) Fail("HKDF ctx failed");
  char digest[] = "SHA256";
  OSSL_PARAM params[5];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
  params[1] = OSSL_PARAM_construct_octet_string(
      OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm), ikm_len);
  params[2] = OSSL_PARAM_construct_octet_string(
      OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size());
  params[3] = OSSL_PARAM_construct_octet_string(
      OSSL_KDF_PARAM_INFO, const_cast<char*>(info), std::strlen(info));
  params[4] = OSSL_PARAM_construct_end();
  Key128 out{};
  const int ok = EVP_KDF_derive(kctx, out.data(), out.size(), params);
  EVP_KDF_CTX_free(kctx);
  if (ok != 1) Fail("HKDF derive failed");
  return out;
}

Bytes Ecdh(EVP_PKEY* priv, EVP_PKEY* peer) {
  PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr));
  size_t len = 0;
  if (EVP_PKEY_derive_init(ctx.p) != 1 ||
      EVP_PKEY_derive_set_peer(ctx.p, peer) != 1 ||
      EVP_PKEY_derive(ctx.p, nullptr, &len) != 1) {
    Fail("ECDH failed");
  }
  Bytes secret(len);
  if (EVP_PKEY_derive(ctx.p, secret.data(), &len) != 1) Fail("ECDH failed");
  secret.resize(len);
  return secret;
}

void RecordAad(const DbId& db, RecordContext ctx, uint64_t epoch,
               uint64_t position, uint8_t out[42]) {
  // "OPIRrec1" || db_id || ctx || epoch || position, little-endian.
  std::memcpy(out, "OPIRrec1", 8);
  std::memcpy(out + 8, db.data(), 16);
  out[24] = static_cast<uint8_t>(ctx);
  out[25] = 0;
  std::memcpy(out + 26, &epoch, 8);
  std::memcpy(out + 34, &position, 8);
}
constexpr size_t kRecordAadBytes = 42;

}  // namespace

void RandomBytes(uint8_t* out, size_t n) {
  if (n == 0) return;
  if (RAND_bytes(out, static_cast<int>(n)) != 1) Fail("RAND_bytes failed");
}

Key128 RandomKey128() {
  Key128 k;
  RandomBytes(k.data(), k.size());
  return k;
}

Digest Sha256(const uint8_t* data, size_t n) {
  Digest d{};
  unsigned int len = 0;
  if (EVP_Digest(data, n, d.data(), &len, EVP_sha256(), nullptr) != 1) {
    Fail("SHA-256 failed");
  }
  return d;
}

bool ConstTimeEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  return CRYPTO_memcmp(a, b, n) == 0;
}

// ---- EcKey ------------------------------------------------------------------
EcKey::~EcKey() { EVP_PKEY_free(pkey_); }
EcKey::EcKey(EcKey&& o) noexcept : pkey_(o.pkey_) { o.pkey_ = nullptr; }
EcKey& EcKey::operator=(EcKey&& o) noexcept {
  if (this != &o) {
    EVP_PKEY_free(pkey_);
    pkey_ = o.pkey_;
    o.pkey_ = nullptr;
  }
  return *this;
}

EcKey EcKey::Generate() {
  EVP_PKEY* p = EVP_EC_gen(kCurve);
  if (!p) Fail("EC key generation failed");
  return EcKey(p);
}

EcKey EcKey::FromPrivateDer(const Bytes& der) {
  const uint8_t* ptr = der.data();
  EVP_PKEY* p = d2i_AutoPrivateKey(nullptr, &ptr, static_cast<long>(der.size()));
  if (!p) Fail("cannot parse EC private key");
  if (EVP_PKEY_get_base_id(p) != EVP_PKEY_EC) {
    EVP_PKEY_free(p);
    Fail("not an EC key");
  }
  return EcKey(p);
}

Bytes EcKey::PrivateDer() const {
  if (!pkey_) Fail("empty key");
  uint8_t* buf = nullptr;
  const int len = i2d_PrivateKey(pkey_, &buf);
  if (len <= 0) Fail("cannot encode EC private key");
  Bytes out(buf, buf + len);
  OPENSSL_clear_free(buf, static_cast<size_t>(len));
  return out;
}

PubKey EcKey::Public() const {
  if (!pkey_) Fail("empty key");
  PubKey pk{};
  size_t len = 0;
  if (EVP_PKEY_get_octet_string_param(pkey_, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                      pk.data(), pk.size(), &len) != 1 ||
      len != kPubKeyBytes || pk[0] != 0x04) {
    Fail("cannot export EC public key");
  }
  return pk;
}

bool IsValidPublicKey(const PubKey& pk) {
  EVP_PKEY* p = PublicFromRaw(pk);
  EVP_PKEY_free(p);
  return p != nullptr;
}

// ---- AES-GCM ----------------------------------------------------------------
Bytes GcmSeal(const Key128& key, const uint8_t* pt, size_t pt_len,
              const uint8_t* aad, size_t aad_len) {
  Bytes out(kGcmNonceBytes + pt_len + kGcmTagBytes);
  RandomBytes(out.data(), kGcmNonceBytes);
  CipherCtx c;
  GcmEncrypt(c.p, key.data(), out.data(), aad, aad_len, pt, pt_len,
             out.data() + kGcmNonceBytes, out.data() + kGcmNonceBytes + pt_len);
  return out;
}

Bytes GcmOpen(const Key128& key, const uint8_t* in, size_t in_len,
              const uint8_t* aad, size_t aad_len) {
  if (in_len < kGcmNonceBytes + kGcmTagBytes) Fail("ciphertext too short");
  const size_t ct_len = in_len - kGcmNonceBytes - kGcmTagBytes;
  Bytes pt(ct_len);
  CipherCtx c;
  if (!GcmDecrypt(c.p, key.data(), in, aad, aad_len, in + kGcmNonceBytes,
                  ct_len, in + kGcmNonceBytes + ct_len, pt.data())) {
    OPENSSL_cleanse(pt.data(), pt.size());
    Fail("authentication failed");
  }
  return pt;
}

// ---- ECIES ------------------------------------------------------------------
Bytes EciesEncrypt(const PubKey& recipient, const uint8_t* msg, size_t len,
                   const Bytes& aad) {
  Pkey peer;
  peer.p = PublicFromRaw(recipient);
  if (!peer.p) Fail("invalid recipient public key");
  EcKey eph = EcKey::Generate();
  const PubKey eph_pub = eph.Public();
  Bytes secret = Ecdh(eph.get(), peer.p);
  Bytes salt(eph_pub.begin(), eph_pub.end());
  salt.insert(salt.end(), recipient.begin(), recipient.end());
  Key128 k = Hkdf(secret.data(), secret.size(), salt, kEciesInfo);
  OPENSSL_cleanse(secret.data(), secret.size());

  Bytes out(kEciesOverhead + len);
  std::memcpy(out.data(), eph_pub.data(), kPubKeyBytes);
  uint8_t* nonce = out.data() + kPubKeyBytes;
  RandomBytes(nonce, kGcmNonceBytes);
  CipherCtx c;
  GcmEncrypt(c.p, k.data(), nonce, aad.data(), aad.size(), msg, len,
             nonce + kGcmNonceBytes, nonce + kGcmNonceBytes + len);
  OPENSSL_cleanse(k.data(), k.size());
  return out;
}

Bytes EciesDecrypt(const EcKey& recipient, const uint8_t* ct, size_t len,
                   const Bytes& aad) {
  if (len < kEciesOverhead) Fail("ECIES ciphertext too short");
  PubKey eph_pub;
  std::memcpy(eph_pub.data(), ct, kPubKeyBytes);
  Pkey peer;
  peer.p = PublicFromRaw(eph_pub);
  if (!peer.p) Fail("invalid ephemeral key");
  Bytes secret = Ecdh(recipient.get(), peer.p);
  const PubKey self = recipient.Public();
  Bytes salt(eph_pub.begin(), eph_pub.end());
  salt.insert(salt.end(), self.begin(), self.end());
  Key128 k = Hkdf(secret.data(), secret.size(), salt, kEciesInfo);
  OPENSSL_cleanse(secret.data(), secret.size());

  const uint8_t* nonce = ct + kPubKeyBytes;
  const size_t msg_len = len - kEciesOverhead;
  Bytes msg(msg_len);
  CipherCtx c;
  const bool ok =
      GcmDecrypt(c.p, k.data(), nonce, aad.data(), aad.size(),
                 nonce + kGcmNonceBytes, msg_len,
                 nonce + kGcmNonceBytes + msg_len, msg.data());
  OPENSSL_cleanse(k.data(), k.size());
  if (!ok) {
    OPENSSL_cleanse(msg.data(), msg.size());
    Fail("ECIES authentication failed");
  }
  return msg;
}

// ---- ECDSA ------------------------------------------------------------------
Bytes Sign(const EcKey& key, const uint8_t* msg, size_t len) {
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md) Fail("EVP_MD_CTX_new failed");
  size_t sig_len = 0;
  Bytes sig;
  bool ok = EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, key.get()) == 1 &&
            EVP_DigestSign(md, nullptr, &sig_len, msg, len) == 1;
  if (ok) {
    sig.resize(sig_len);
    ok = EVP_DigestSign(md, sig.data(), &sig_len, msg, len) == 1;
    sig.resize(sig_len);
  }
  EVP_MD_CTX_free(md);
  if (!ok) Fail("ECDSA sign failed");
  return sig;
}

bool Verify(const PubKey& pk, const uint8_t* msg, size_t len, const Bytes& sig) {
  Pkey p;
  p.p = PublicFromRaw(pk);
  if (!p.p) return false;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md) Fail("EVP_MD_CTX_new failed");
  const bool ok =
      EVP_DigestVerifyInit(md, nullptr, EVP_sha256(), nullptr, p.p) == 1 &&
      EVP_DigestVerify(md, sig.data(), sig.size(), msg, len) == 1;
  EVP_MD_CTX_free(md);
  return ok;
}

// ---- records ----------------------------------------------------------------
void SealRecord(const Key128& k, const DbId& db, RecordContext ctx,
                uint64_t epoch, uint64_t position, const PlainRecord& rec,
                uint8_t* out) {
  RecordCipher c(k, db);
  c.Seal(ctx, epoch, position, rec, out);
}

bool OpenRecord(const Key128& k, const DbId& db, RecordContext ctx,
                uint64_t epoch, uint64_t position, const uint8_t* in,
                PlainRecord* rec) {
  RecordCipher c(k, db);
  return c.Open(ctx, epoch, position, in, rec);
}

RecordCipher::RecordCipher(const Key128& k, const DbId& db) : key_(k), db_(db) {
  ctx_ = EVP_CIPHER_CTX_new();
  if (!ctx_) Fail("EVP_CIPHER_CTX_new failed");
  // Fetched once per RecordCipher. Passing EVP_aes_128_gcm() to every init
  // made OpenSSL 3 look the cipher up again for each record, under a lock
  // that all threads share, so decrypting records on several threads (the
  // enclave's OpenRecords) took as long as on one.
  cipher_ = EVP_CIPHER_fetch(nullptr, "AES-128-GCM", nullptr);
  if (!cipher_) {
    EVP_CIPHER_CTX_free(static_cast<EVP_CIPHER_CTX*>(ctx_));
    Fail("AES-128-GCM unavailable");
  }
}

RecordCipher::~RecordCipher() {
  EVP_CIPHER_CTX_free(static_cast<EVP_CIPHER_CTX*>(ctx_));
  EVP_CIPHER_free(static_cast<EVP_CIPHER*>(cipher_));
  OPENSSL_cleanse(key_.data(), key_.size());
}

void RecordCipher::KeyFor(int encrypt) {
  if (keyed_ == encrypt) return;
  auto* c = static_cast<EVP_CIPHER_CTX*>(ctx_);
  keyed_ = -1;
  if (EVP_CipherInit_ex(c, static_cast<EVP_CIPHER*>(cipher_), nullptr, nullptr,
                        nullptr, encrypt) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceBytes, nullptr) != 1 ||
      EVP_CipherInit_ex(c, nullptr, nullptr, key_.data(), nullptr, encrypt) != 1) {
    Fail("GCM init failed");
  }
  keyed_ = encrypt;
}

void RecordCipher::Seal(RecordContext ctx, uint64_t epoch, uint64_t position,
                        const PlainRecord& rec, uint8_t* out) {
  uint8_t aad[kRecordAadBytes];
  RecordAad(db_, ctx, epoch, position, aad);
  KeyFor(1);
  auto* c = static_cast<EVP_CIPHER_CTX*>(ctx_);
  uint8_t* nonce = out;
  uint8_t* ct = out + kGcmNonceBytes;
  uint8_t* tag = ct + kPlainRecordBytes;
  RandomBytes(nonce, kGcmNonceBytes);
  int len = 0;
  // A new nonce under the key already in the context.
  if (EVP_EncryptInit_ex(c, nullptr, nullptr, nullptr, nonce) != 1 ||
      EVP_EncryptUpdate(c, nullptr, &len, aad, static_cast<int>(sizeof(aad))) != 1 ||
      EVP_EncryptUpdate(c, ct, &len, reinterpret_cast<const uint8_t*>(&rec),
                        static_cast<int>(kPlainRecordBytes)) != 1 ||
      EVP_EncryptFinal_ex(c, ct + kPlainRecordBytes, &len) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, kGcmTagBytes, tag) != 1) {
    keyed_ = -1;
    Fail("GCM record encryption failed");
  }
}

bool RecordCipher::Open(RecordContext ctx, uint64_t epoch, uint64_t position,
                        const uint8_t* in, PlainRecord* rec) {
  uint8_t aad[kRecordAadBytes];
  RecordAad(db_, ctx, epoch, position, aad);
  KeyFor(0);
  auto* c = static_cast<EVP_CIPHER_CTX*>(ctx_);
  const uint8_t* nonce = in;
  const uint8_t* ct = in + kGcmNonceBytes;
  const uint8_t* tag = ct + kPlainRecordBytes;
  auto* pt = reinterpret_cast<uint8_t*>(rec);
  int len = 0;
  // A new nonce under the key already in the context; this also resets the
  // GCM state after an earlier record failed to authenticate.
  if (EVP_DecryptInit_ex(c, nullptr, nullptr, nullptr, nonce) != 1) {
    keyed_ = -1;
    Fail("GCM init failed");
  }
  return EVP_DecryptUpdate(c, nullptr, &len, aad, static_cast<int>(sizeof(aad))) == 1 &&
         EVP_DecryptUpdate(c, pt, &len, ct, static_cast<int>(kPlainRecordBytes)) == 1 &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, kGcmTagBytes,
                             const_cast<uint8_t*>(tag)) == 1 &&
         EVP_DecryptFinal_ex(c, pt + kPlainRecordBytes, &len) == 1;
}

}  // namespace opir::crypto
