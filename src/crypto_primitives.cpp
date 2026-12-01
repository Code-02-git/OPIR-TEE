#include "crypto_primitives.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace opir {

namespace {

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
struct EvpCipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); }
};
struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};
struct BnDeleter {
  void operator()(BIGNUM* p) const { BN_clear_free(p); }
};
struct OsslParamDeleter {
  void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); }
};
struct OsslParamBldDeleter {
  void operator()(OSSL_PARAM_BLD* p) const { OSSL_PARAM_BLD_free(p); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using OsslParamPtr = std::unique_ptr<OSSL_PARAM, OsslParamDeleter>;
using OsslParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, OsslParamBldDeleter>;

EvpPkeyPtr GenerateP256Key() {
  EvpPkeyCtxPtr kctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  if (!kctx || EVP_PKEY_keygen_init(kctx.get()) <= 0) {
    throw std::runtime_error("EVP_PKEY_keygen_init failed");
  }
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                       const_cast<char*>("prime256v1"), 0),
      OSSL_PARAM_construct_end()};
  if (EVP_PKEY_CTX_set_params(kctx.get(), params) <= 0) {
    throw std::runtime_error("EVP_PKEY_CTX_set_params failed");
  }
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_keygen(kctx.get(), &raw) <= 0) {
    throw std::runtime_error("EVP_PKEY_keygen failed");
  }
  return EvpPkeyPtr(raw);
}

EvpPkeyPtr LoadP256PublicKey(const PkePublicKey& pk) {
  OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
  if (!bld ||
      !OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                       "prime256v1", 0) ||
      !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                        pk.bytes.data(), pk.bytes.size())) {
    throw std::runtime_error("OSSL_PARAM_BLD public key failed");
  }
  OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
  EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* raw = nullptr;
  if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
      EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) <=
          0) {
    throw std::runtime_error("EVP_PKEY_fromdata public key failed");
  }
  return EvpPkeyPtr(raw);
}

EvpPkeyPtr LoadP256PrivateKey(const PkePrivateKey& sk) {
  BnPtr priv_bn(BN_bin2bn(sk.bytes.data(), static_cast<int>(sk.bytes.size()),
                          nullptr));
  if (!priv_bn) {
    throw std::runtime_error("BN_bin2bn failed");
  }
  OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
  if (!bld ||
      !OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                       "prime256v1", 0) ||
      !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY,
                              priv_bn.get())) {
    throw std::runtime_error("OSSL_PARAM_BLD private key failed");
  }
  OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
  EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* raw = nullptr;
  if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
      EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, params.get()) <= 0) {
    throw std::runtime_error("EVP_PKEY_fromdata private key failed");
  }
  return EvpPkeyPtr(raw);
}

PkePublicKey ExportPublicKey(const EVP_PKEY* pkey) {
  PkePublicKey pk;
  size_t len = 0;
  if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                      pk.bytes.data(), pk.bytes.size(),
                                      &len) <= 0 ||
      len != pk.bytes.size()) {
    throw std::runtime_error("ExportPublicKey failed");
  }
  return pk;
}

std::array<uint8_t, 16> DeriveEciesKey(const EVP_PKEY* my_priv,
                                       const EVP_PKEY* peer_pub,
                                       const std::array<uint8_t, 65>& ephem_pk) {
  EvpPkeyCtxPtr dctx(EVP_PKEY_CTX_new(const_cast<EVP_PKEY*>(my_priv), nullptr));
  if (!dctx || EVP_PKEY_derive_init(dctx.get()) <= 0 ||
      EVP_PKEY_derive_set_peer(dctx.get(), const_cast<EVP_PKEY*>(peer_pub)) <=
          0) {
    throw std::runtime_error("ECDH derive init failed");
  }
  size_t secret_len = 0;
  if (EVP_PKEY_derive(dctx.get(), nullptr, &secret_len) <= 0 ||
      secret_len == 0) {
    throw std::runtime_error("ECDH derive length failed");
  }
  std::vector<uint8_t> secret(secret_len);
  if (EVP_PKEY_derive(dctx.get(), secret.data(), &secret_len) <= 0) {
    throw std::runtime_error("ECDH derive failed");
  }

  // SHA-256(secret || ephem_pk) -> first 16 bytes AES-128 key.
  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
  unsigned int dlen = 0;
  if (!mdctx || EVP_DigestInit_ex(mdctx.get(), EVP_sha256(), nullptr) != 1 ||
      EVP_DigestUpdate(mdctx.get(), secret.data(), secret_len) != 1 ||
      EVP_DigestUpdate(mdctx.get(), ephem_pk.data(), ephem_pk.size()) != 1 ||
      EVP_DigestFinal_ex(mdctx.get(), digest.data(), &dlen) != 1) {
    throw std::runtime_error("SHA-256 key derivation failed");
  }

  std::array<uint8_t, 16> aes_key{};
  std::memcpy(aes_key.data(), digest.data(), aes_key.size());
  OPENSSL_cleanse(secret.data(), secret.size());
  OPENSSL_cleanse(digest.data(), digest.size());
  return aes_key;
}

void Aes128GcmEncrypt(const uint8_t key[16], const uint8_t iv[12],
                      const uint8_t* aad, size_t aad_len, const uint8_t* pt,
                      size_t len, uint8_t* ct, uint8_t tag[16]) {
  EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  int out_len = 0;
  if (!ctx ||
      EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) !=
          1 ||
      EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
    throw std::runtime_error("AES-128-GCM encrypt init failed");
  }
  if (aad && aad_len > 0) {
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &out_len, aad,
                          static_cast<int>(aad_len)) != 1) {
      throw std::runtime_error("AES-128-GCM AAD failed");
    }
  }
  if (len > 0) {
    if (EVP_EncryptUpdate(ctx.get(), ct, &out_len, pt, static_cast<int>(len)) !=
        1) {
      throw std::runtime_error("AES-128-GCM update failed");
    }
  }
  if (EVP_EncryptFinal_ex(ctx.get(), ct + out_len, &out_len) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
    throw std::runtime_error("AES-128-GCM final failed");
  }
}

void Aes128GcmDecrypt(const uint8_t key[16], const uint8_t iv[12],
                      const uint8_t* aad, size_t aad_len, const uint8_t* ct,
                      size_t len, const uint8_t tag[16], uint8_t* pt) {
  EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  int out_len = 0;
  if (!ctx ||
      EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) !=
          1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
    throw std::runtime_error("AES-128-GCM decrypt init failed");
  }
  if (aad && aad_len > 0) {
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &out_len, aad,
                          static_cast<int>(aad_len)) != 1) {
      throw std::runtime_error("AES-128-GCM decrypt AAD failed");
    }
  }
  if (len > 0) {
    if (EVP_DecryptUpdate(ctx.get(), pt, &out_len, ct, static_cast<int>(len)) !=
        1) {
      throw std::runtime_error("AES-128-GCM decrypt update failed");
    }
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16,
                          const_cast<uint8_t*>(tag)) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), pt + out_len, &out_len) != 1) {
    throw std::runtime_error("AES-128-GCM authentication failed");
  }
}

}  // namespace

SymKey GenerateSymKey() {
  SymKey k;
  if (RAND_bytes(k.bytes.data(), static_cast<int>(k.bytes.size())) != 1) {
    throw std::runtime_error("RAND_bytes failed for SymKey");
  }
  return k;
}

EncryptedRecord EncryptRecord(const SymKey& key, const PlaintextRecord& rec) {
  EncryptedRecord enc{};
  if (RAND_bytes(enc.iv.data(), static_cast<int>(enc.iv.size())) != 1) {
    throw std::runtime_error("RAND_bytes failed for IV");
  }
  Aes128GcmEncrypt(key.bytes.data(), enc.iv.data(), nullptr, 0,
                   reinterpret_cast<const uint8_t*>(&rec), sizeof(rec),
                   enc.ciphertext.data(), enc.tag.data());
  return enc;
}

PlaintextRecord DecryptRecord(const SymKey& key, const EncryptedRecord& enc) {
  PlaintextRecord rec{};
  Aes128GcmDecrypt(key.bytes.data(), enc.iv.data(), nullptr, 0,
                   enc.ciphertext.data(), enc.ciphertext.size(),
                   enc.tag.data(), reinterpret_cast<uint8_t*>(&rec));
  return rec;
}

std::vector<EncryptedRecord> EncryptDB(const SymKey& key,
                                       const std::vector<PlaintextRecord>& db) {
  std::vector<EncryptedRecord> out(db.size());
  std::exception_ptr first_exc;
  std::mutex exc_mu;
#pragma omp parallel for schedule(static) if (db.size() >= 1024)
  for (int64_t i = 0; i < static_cast<int64_t>(db.size()); ++i) {
    try {
      out[static_cast<size_t>(i)] = EncryptRecord(key, db[static_cast<size_t>(i)]);
    } catch (...) {
      std::lock_guard<std::mutex> exc_lock(exc_mu);
      if (!first_exc) first_exc = std::current_exception();
    }
  }
  if (first_exc) std::rethrow_exception(first_exc);
  return out;
}

PkeKeyPair GeneratePkeKeyPair() {
  EvpPkeyPtr pkey = GenerateP256Key();
  PkeKeyPair kp;
  kp.pk = ExportPublicKey(pkey.get());

  BIGNUM* priv_bn = nullptr;
  if (EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_PRIV_KEY, &priv_bn) <=
      0) {
    throw std::runtime_error("EVP_PKEY_get_bn_param failed");
  }
  BnPtr bn_guard(priv_bn);
  if (BN_bn2binpad(priv_bn, kp.sk.bytes.data(),
                   static_cast<int>(kp.sk.bytes.size())) !=
      static_cast<int>(kp.sk.bytes.size())) {
    throw std::runtime_error("BN_bn2binpad failed");
  }
  return kp;
}

PkeCiphertext PkeEncrypt(const PkePublicKey& pk, const uint8_t* pt,
                         size_t len) {
  EvpPkeyPtr peer_pub = LoadP256PublicKey(pk);
  EvpPkeyPtr ephem = GenerateP256Key();

  PkeCiphertext ct;
  ct.ephem_pk = ExportPublicKey(ephem.get()).bytes;
  if (RAND_bytes(ct.iv.data(), static_cast<int>(ct.iv.size())) != 1) {
    throw std::runtime_error("RAND_bytes failed for PKE IV");
  }
  auto aes_key = DeriveEciesKey(ephem.get(), peer_pub.get(), ct.ephem_pk);
  ct.ciphertext.resize(len);
  Aes128GcmEncrypt(aes_key.data(), ct.iv.data(), ct.ephem_pk.data(),
                   ct.ephem_pk.size(), pt, len, ct.ciphertext.data(),
                   ct.tag.data());
  OPENSSL_cleanse(aes_key.data(), aes_key.size());
  return ct;
}

std::vector<uint8_t> PkeDecrypt(const PkePrivateKey& sk,
                                const PkeCiphertext& ct) {
  EvpPkeyPtr my_priv = LoadP256PrivateKey(sk);
  EvpPkeyPtr ephem_pub = LoadP256PublicKey(PkePublicKey{ct.ephem_pk});
  auto aes_key = DeriveEciesKey(my_priv.get(), ephem_pub.get(), ct.ephem_pk);
  std::vector<uint8_t> pt(ct.ciphertext.size());
  Aes128GcmDecrypt(aes_key.data(), ct.iv.data(), ct.ephem_pk.data(),
                   ct.ephem_pk.size(), ct.ciphertext.data(),
                   ct.ciphertext.size(), ct.tag.data(), pt.data());
  OPENSSL_cleanse(aes_key.data(), aes_key.size());
  return pt;
}

PkeCiphertext EncryptSymKey(const PkePublicKey& pk1, const SymKey& k) {
  return PkeEncrypt(pk1, k.bytes.data(), k.bytes.size());
}

SymKey DecryptSymKey(const PkePrivateKey& sk1, const PkeCiphertext& enck) {
  auto pt = PkeDecrypt(sk1, enck);
  if (pt.size() != sizeof(SymKey)) {
    throw std::runtime_error("DecryptSymKey: invalid plaintext size");
  }
  SymKey k;
  std::memcpy(k.bytes.data(), pt.data(), sizeof(SymKey));
  return k;
}

PkeCiphertext EncryptIndex(const PkePublicKey& pk1, uint64_t index) {
  return PkeEncrypt(pk1, reinterpret_cast<const uint8_t*>(&index),
                    sizeof(index));
}

uint64_t DecryptIndex(const PkePrivateKey& sk1,
                      const PkeCiphertext& encindex) {
  auto pt = PkeDecrypt(sk1, encindex);
  if (pt.size() != sizeof(uint64_t)) {
    throw std::runtime_error("DecryptIndex: invalid plaintext size");
  }
  uint64_t index = 0;
  std::memcpy(&index, pt.data(), sizeof(index));
  return index;
}

PkeCiphertext EncryptResponse(const PkePublicKey& pk2,
                              const QueryResponsePayload& payload) {
  return PkeEncrypt(pk2, reinterpret_cast<const uint8_t*>(&payload),
                    sizeof(payload));
}

QueryResponsePayload DecryptResponse(const PkePrivateKey& sk2,
                                     const PkeCiphertext& encitem) {
  auto pt = PkeDecrypt(sk2, encitem);
  if (pt.size() != sizeof(QueryResponsePayload)) {
    throw std::runtime_error("DecryptResponse: invalid plaintext size");
  }
  QueryResponsePayload payload{};
  std::memcpy(&payload, pt.data(), sizeof(payload));
  return payload;
}

AttestationAuthority::AttestationAuthority()
    : root_signing_key_(GeneratePkeKeyPair()) {}

EnclaveQuote AttestationAuthority::IssueQuote(
    const std::array<uint8_t, 32>& measurement,
    const PkePublicKey& pk1) const {
  EnclaveQuote q;
  q.measurement = measurement;
  q.enclave_pk1 = pk1;

  EvpPkeyPtr priv = LoadP256PrivateKey(root_signing_key_.sk);
  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  size_t sig_len = 0;
  if (!mdctx ||
      EVP_DigestSignInit(mdctx.get(), nullptr, EVP_sha256(), nullptr,
                         priv.get()) <= 0 ||
      EVP_DigestSignUpdate(mdctx.get(), q.measurement.data(),
                           q.measurement.size()) <= 0 ||
      EVP_DigestSignUpdate(mdctx.get(), q.enclave_pk1.bytes.data(),
                           q.enclave_pk1.bytes.size()) <= 0 ||
      EVP_DigestSignFinal(mdctx.get(), nullptr, &sig_len) <= 0) {
    throw std::runtime_error("IssueQuote DigestSign size failed");
  }
  q.signature.resize(sig_len);
  if (EVP_DigestSignFinal(mdctx.get(), q.signature.data(), &sig_len) <= 0) {
    throw std::runtime_error("IssueQuote DigestSign failed");
  }
  q.signature.resize(sig_len);
  return q;
}

bool AttestationAuthority::VerifyQuote(
    const EnclaveQuote& quote,
    const std::array<uint8_t, 32>& expected_measurement) const {
  if (quote.measurement != expected_measurement) {
    return false;
  }
  EvpPkeyPtr pub = LoadP256PublicKey(root_signing_key_.pk);
  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  if (!mdctx ||
      EVP_DigestVerifyInit(mdctx.get(), nullptr, EVP_sha256(), nullptr,
                           pub.get()) <= 0 ||
      EVP_DigestVerifyUpdate(mdctx.get(), quote.measurement.data(),
                             quote.measurement.size()) <= 0 ||
      EVP_DigestVerifyUpdate(mdctx.get(), quote.enclave_pk1.bytes.data(),
                             quote.enclave_pk1.bytes.size()) <= 0) {
    return false;
  }
  return EVP_DigestVerifyFinal(mdctx.get(), quote.signature.data(),
                               quote.signature.size()) == 1;
}

}  // namespace opir
