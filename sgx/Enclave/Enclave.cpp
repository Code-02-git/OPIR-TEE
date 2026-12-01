#include "Enclave_t.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <algorithm>
#include <array>
#include <memory>
#include <mutex>
#include <vector>

#include "sgx_tcrypto.h"
#include "sgx_trts.h"

#include "algorithm/or_compact_shuffle.hpp"
#include "common/encutils.hpp"
#include "external_memory/server/serverBackend.hpp"
#include "odsl/par_omap.hpp"

EM::Backend::MemServerBackend* EM::Backend::g_DefaultBackend = nullptr;

extern "C" int printf(const char* fmt, ...) {
  char buf[BUFSIZ] = {'\0'};
  va_list ap;
  va_start(ap, fmt);
  int ret = vsnprintf(buf, BUFSIZ, fmt, ap);
  va_end(ap);
  ocall_print_string(buf);
  return ret;
}

namespace {

struct alignas(8) PlaintextRecord {
  uint64_t index;
  uint64_t data;
  uint8_t is_dummy;
  uint8_t reserved[7];
};
static_assert(sizeof(PlaintextRecord) == 24);

#pragma pack(push, 1)
struct EncryptedRecordWire {
  uint8_t iv[12];
  uint8_t ciphertext[24];
  uint8_t tag[16];
};

struct QueryResponsePayload {
  uint64_t index;
  uint64_t data;
  uint8_t found;
};
#pragma pack(pop)
static_assert(sizeof(EncryptedRecordWire) == 52);
static_assert(sizeof(QueryResponsePayload) == 17);

// Convert between X9.62 uncompressed P-256 (0x04 || X_be || Y_be) and SGX LE.
bool X962ToSgxPub(const uint8_t x962[65], sgx_ec256_public_t& out) {
  if (x962[0] != 0x04) return false;
  for (int i = 0; i < 32; ++i) {
    out.gx[i] = x962[1 + 31 - i];
    out.gy[i] = x962[33 + 31 - i];
  }
  return true;
}

void SgxPubToX962(const sgx_ec256_public_t& pub, uint8_t x962[65]) {
  x962[0] = 0x04;
  for (int i = 0; i < 32; ++i) {
    x962[1 + i] = pub.gx[31 - i];
    x962[33 + i] = pub.gy[31 - i];
  }
}

bool DeriveEciesKey(const sgx_ec256_private_t& my_sk,
                    const uint8_t peer_x962[65], const uint8_t ephem_x962[65],
                    uint8_t aes_key[16]) {
  sgx_ec256_public_t peer_pub{};
  if (!X962ToSgxPub(peer_x962, peer_pub)) return false;

  sgx_ecc_state_handle_t ecc = nullptr;
  if (sgx_ecc256_open_context(&ecc) != SGX_SUCCESS) return false;

  sgx_ec256_dh_shared_t shared{};
  sgx_status_t st = sgx_ecc256_compute_shared_dhkey(
      const_cast<sgx_ec256_private_t*>(&my_sk), &peer_pub, &shared, ecc);
  sgx_ecc256_close_context(ecc);
  if (st != SGX_SUCCESS) return false;

  // SGX DH shared x-coordinate is little-endian; OpenSSL ECDH is big-endian.
  uint8_t secret_be[32];
  for (int i = 0; i < 32; ++i) {
    secret_be[i] = shared.s[31 - i];
  }

  sgx_sha_state_handle_t sha = nullptr;
  sgx_sha256_hash_t digest{};
  if (sgx_sha256_init(&sha) != SGX_SUCCESS) return false;
  bool ok = (sgx_sha256_update(secret_be, 32, sha) == SGX_SUCCESS) &&
            (sgx_sha256_update(ephem_x962, 65, sha) == SGX_SUCCESS) &&
            (sgx_sha256_get_hash(sha, &digest) == SGX_SUCCESS);
  sgx_sha256_close(sha);
  memset(secret_be, 0, sizeof(secret_be));
  memset(&shared, 0, sizeof(shared));
  if (!ok) return false;
  memcpy(aes_key, digest, 16);
  memset(digest, 0, sizeof(digest));
  return true;
}

bool EciesDecrypt(const sgx_ec256_private_t& sk, const uint8_t* wire,
                  size_t wire_len, uint8_t* pt, size_t expected_pt_len) {
  if (wire_len != 65 + 12 + 16 + expected_pt_len) return false;
  const uint8_t* ephem_pk = wire;
  const uint8_t* iv = wire + 65;
  const uint8_t* tag = wire + 65 + 12;
  const uint8_t* ct = wire + 65 + 12 + 16;

  uint8_t aes_key[16];
  if (!DeriveEciesKey(sk, ephem_pk, ephem_pk, aes_key)) return false;

  sgx_aes_gcm_128bit_tag_t gcm_tag{};
  memcpy(gcm_tag, tag, 16);
  sgx_status_t st = sgx_rijndael128GCM_decrypt(
      reinterpret_cast<const sgx_aes_gcm_128bit_key_t*>(aes_key), ct,
      static_cast<uint32_t>(expected_pt_len), pt, iv, 12, ephem_pk, 65,
      &gcm_tag);
  memset(aes_key, 0, sizeof(aes_key));
  return st == SGX_SUCCESS;
}

bool EciesEncrypt(const uint8_t peer_x962[65], const uint8_t* pt, size_t pt_len,
                  uint8_t* wire, size_t wire_cap, size_t& out_len) {
  out_len = 65 + 12 + 16 + pt_len;
  if (wire_cap < out_len) return false;

  sgx_ecc_state_handle_t ecc = nullptr;
  if (sgx_ecc256_open_context(&ecc) != SGX_SUCCESS) return false;
  sgx_ec256_private_t ephem_sk{};
  sgx_ec256_public_t ephem_pk{};
  sgx_status_t st = sgx_ecc256_create_key_pair(&ephem_sk, &ephem_pk, ecc);
  sgx_ecc256_close_context(ecc);
  if (st != SGX_SUCCESS) return false;

  uint8_t* ephem_x962 = wire;
  uint8_t* iv = wire + 65;
  uint8_t* tag = wire + 65 + 12;
  uint8_t* ct = wire + 65 + 12 + 16;
  SgxPubToX962(ephem_pk, ephem_x962);

  if (sgx_read_rand(iv, 12) != SGX_SUCCESS) {
    memset(&ephem_sk, 0, sizeof(ephem_sk));
    return false;
  }

  uint8_t aes_key[16];
  if (!DeriveEciesKey(ephem_sk, peer_x962, ephem_x962, aes_key)) {
    memset(&ephem_sk, 0, sizeof(ephem_sk));
    return false;
  }
  memset(&ephem_sk, 0, sizeof(ephem_sk));

  sgx_aes_gcm_128bit_tag_t gcm_tag{};
  st = sgx_rijndael128GCM_encrypt(
      reinterpret_cast<const sgx_aes_gcm_128bit_key_t*>(aes_key), pt,
      static_cast<uint32_t>(pt_len), ct, iv, 12, ephem_x962, 65, &gcm_tag);
  memset(aes_key, 0, sizeof(aes_key));
  if (st != SGX_SUCCESS) return false;
  memcpy(tag, gcm_tag, 16);
  return true;
}

bool Aes128GcmDecryptRecord(const uint8_t sym_k[16],
                            const EncryptedRecordWire& enc,
                            PlaintextRecord& out) {
  sgx_aes_gcm_128bit_tag_t tag{};
  memcpy(tag, enc.tag, 16);
  return sgx_rijndael128GCM_decrypt(
             reinterpret_cast<const sgx_aes_gcm_128bit_key_t*>(sym_k),
             enc.ciphertext, sizeof(PlaintextRecord),
             reinterpret_cast<uint8_t*>(&out), enc.iv, 12, nullptr, 0, &tag) ==
         SGX_SUCCESS;
}

struct EnclaveOpirState {
  sgx_ec256_private_t sk1{};
  sgx_ec256_public_t pk1{};
  uint8_t sym_k[16]{};
  bool initialized = false;
  bool preprocessed = false;
  size_t map_capacity = 0;
  size_t item_count = 0;
  std::unique_ptr<ODSL::ParOMap<uint64_t, uint64_t, uint32_t>> omap;
};

EnclaveOpirState g_state;
std::mutex g_enclave_mu;

}  // namespace

int ecall_opir_setup(uint8_t* out_pk1) {
  std::lock_guard<std::mutex> lock(g_enclave_mu);
  sgx_ecc_state_handle_t ecc = nullptr;
  if (sgx_ecc256_open_context(&ecc) != SGX_SUCCESS) return -1;
  sgx_status_t st =
      sgx_ecc256_create_key_pair(&g_state.sk1, &g_state.pk1, ecc);
  sgx_ecc256_close_context(ecc);
  if (st != SGX_SUCCESS) return -2;

  SgxPubToX962(g_state.pk1, out_pk1);
  g_state.initialized = true;
  return 0;
}

int ecall_opir_provision_and_preprocess(
    const uint8_t* enc_k, size_t enc_k_len, const uint8_t* enc_db,
    size_t enc_db_bytes, size_t num_records, size_t max_capacity,
    uint64_t cache_bytes, uint32_t shard_count) {
  std::lock_guard<std::mutex> lock(g_enclave_mu);
  if (!g_state.initialized) return -1;
  if (enc_db_bytes != num_records * sizeof(EncryptedRecordWire)) return -2;
  uint8_t cand_sym_k[16]{};
  if (!EciesDecrypt(g_state.sk1, enc_k, enc_k_len, cand_sym_k, 16)) {
    return -3;
  }

  const auto* wire_recs = reinterpret_cast<const EncryptedRecordWire*>(enc_db);
  std::vector<PlaintextRecord> records(num_records);
  for (size_t i = 0; i < num_records; ++i) {
    if (!Aes128GcmDecryptRecord(cand_sym_k, wire_recs[i], records[i])) {
      memset(cand_sym_k, 0, sizeof(cand_sym_k));
      return -4;
    }
  }
  memcpy(g_state.sym_k, cand_sym_k, sizeof(cand_sym_k));
  memset(cand_sym_k, 0, sizeof(cand_sym_k));

  if (records.size() > 1) {
    Algorithm::OrShuffle(records.begin(), records.end());
  }

  const size_t cap = std::max<size_t>(max_capacity, std::max<size_t>(256, num_records));
  const uint64_t backend_bytes =
      std::max<uint64_t>(256ULL << 20, static_cast<uint64_t>(cap) * 144ULL);
  if (EM::Backend::g_DefaultBackend != nullptr) {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
  }
  EM::Backend::g_DefaultBackend =
      new EM::Backend::MemServerBackend(backend_bytes);

  uint32_t effective_shards = (num_records < 256) ? 2 : shard_count;
  size_t init_est = std::max<size_t>(256, num_records);
  g_state.omap =
      std::make_unique<ODSL::ParOMap<uint64_t, uint64_t, uint32_t>>(
          static_cast<uint32_t>(cap), effective_shards);
  auto* ctx = g_state.omap->NewInitContext(static_cast<uint32_t>(init_est),
                                           cache_bytes);
  constexpr size_t kBatch = 200000;
  std::vector<std::pair<uint64_t, uint64_t>> batch;
  batch.reserve(std::min(kBatch, num_records));
  size_t real_count = 0;
  for (size_t off = 0; off < num_records; off += kBatch) {
    size_t end = std::min(num_records, off + kBatch);
    batch.clear();
    for (size_t i = off; i < end; ++i) {
      if (!records[i].is_dummy) {
        batch.emplace_back(records[i].index, records[i].data);
        ++real_count;
      }
    }
    ctx->InsertBatch(batch.begin(), batch.end());
  }
  std::vector<PlaintextRecord>().swap(records);
  ctx->Finalize();
  delete ctx;

  g_state.map_capacity = cap;
  g_state.item_count = real_count;
  g_state.preprocessed = true;
  return 0;
}

int ecall_opir_query(const uint8_t* enc_idx, size_t enc_idx_len,
                     const uint8_t* client_pk2, uint8_t* out_enc_resp,
                     size_t resp_cap, size_t* out_resp_len) {
  std::lock_guard<std::mutex> lock(g_enclave_mu);
  if (!g_state.preprocessed || !g_state.omap) return -1;

  uint64_t index = 0;
  if (!EciesDecrypt(g_state.sk1, enc_idx, enc_idx_len,
                    reinterpret_cast<uint8_t*>(&index), sizeof(index))) {
    return -2;
  }

  uint64_t val = 0;
  bool found = g_state.omap->FindSingleOblivious(index, val);

  QueryResponsePayload payload{index, found ? val : 0ULL,
                               static_cast<uint8_t>(found ? 1 : 0)};
  size_t written = 0;
  if (!EciesEncrypt(client_pk2, reinterpret_cast<const uint8_t*>(&payload),
                    sizeof(payload), out_enc_resp, resp_cap, written)) {
    return -3;
  }
  *out_resp_len = written;
  return 0;
}

int ecall_opir_update(const uint8_t* enc_adds, size_t add_bytes,
                      size_t b_plus_max, const uint8_t* enc_dels,
                      size_t del_bytes, size_t b_minus_max) {
  std::lock_guard<std::mutex> lock(g_enclave_mu);
  if (!g_state.preprocessed || !g_state.omap) return -1;
  if (add_bytes != b_plus_max * sizeof(EncryptedRecordWire) ||
      del_bytes != b_minus_max * sizeof(EncryptedRecordWire)) {
    return -2;
  }

  const auto* add_wire =
      reinterpret_cast<const EncryptedRecordWire*>(enc_adds);
  const auto* del_wire =
      reinterpret_cast<const EncryptedRecordWire*>(enc_dels);

  std::vector<PlaintextRecord> adds(b_plus_max);
  std::vector<PlaintextRecord> dels(b_minus_max);
  size_t real_adds = 0;
  for (size_t i = 0; i < b_plus_max; ++i) {
    if (!Aes128GcmDecryptRecord(g_state.sym_k, add_wire[i], adds[i])) return -3;
    if (!adds[i].is_dummy) ++real_adds;
  }
  for (size_t i = 0; i < b_minus_max; ++i) {
    if (!Aes128GcmDecryptRecord(g_state.sym_k, del_wire[i], dels[i])) return -4;
  }
  if (g_state.item_count > g_state.map_capacity ||
      real_adds > (g_state.map_capacity - g_state.item_count)) {
    return -5;
  }

  if (adds.size() > 1) Algorithm::OrShuffle(adds.begin(), adds.end());
  if (dels.size() > 1) Algorithm::OrShuffle(dels.begin(), dels.end());

  for (size_t i = 0; i < b_plus_max; ++i) {
    bool is_dummy = (adds[i].is_dummy != 0);
    bool existed =
        g_state.omap->OInsertSingleOblivious(adds[i].index, adds[i].data, is_dummy);
    if (!is_dummy && !existed) ++g_state.item_count;
  }
  for (size_t i = 0; i < b_minus_max; ++i) {
    bool is_dummy = (dels[i].is_dummy != 0);
    bool erased = g_state.omap->OEraseSingleOblivious(dels[i].index, is_dummy);
    if (!is_dummy && erased && g_state.item_count > 0) --g_state.item_count;
  }
  return 0;
}

void ecall_opir_destroy(void) {
  std::lock_guard<std::mutex> lock(g_enclave_mu);
  g_state.omap.reset();
  if (EM::Backend::g_DefaultBackend != nullptr) {
    delete EM::Backend::g_DefaultBackend;
    EM::Backend::g_DefaultBackend = nullptr;
  }
  memset(g_state.sym_k, 0, sizeof(g_state.sym_k));
  memset(&g_state.sk1, 0, sizeof(g_state.sk1));
  g_state.map_capacity = 0;
  g_state.item_count = 0;
  g_state.initialized = false;
  g_state.preprocessed = false;
}
