#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

#include "Enclave_u.h"
#include "sgx_urts.h"

#ifdef DISK_IO
#include "external_memory/server/enclaveMmapFileServer_untrusted.hpp"
#else
#include "external_memory/server/enclaveMemServer_untrusted.hpp"
#endif

#include "../../src/crypto_primitives.hpp"

sgx_enclave_id_t global_eid = 0;

void ocall_print_string(const char* str) { printf("%s", str); }

void ocall_FAIL(void) {
  printf("Enclave called ocall_FAIL\n");
  std::abort();
}

uint64_t ocall_measure_time(void) {
  auto now_c = std::chrono::steady_clock::now();
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          now_c.time_since_epoch())
          .count());
}

namespace {

std::vector<uint8_t> SerializeCiphertext(const opir::PkeCiphertext& ct) {
  std::vector<uint8_t> out(ct.SerializedSize());
  size_t off = 0;
  std::memcpy(out.data() + off, ct.ephem_pk.data(), ct.ephem_pk.size());
  off += ct.ephem_pk.size();
  std::memcpy(out.data() + off, ct.iv.data(), ct.iv.size());
  off += ct.iv.size();
  std::memcpy(out.data() + off, ct.tag.data(), ct.tag.size());
  off += ct.tag.size();
  std::memcpy(out.data() + off, ct.ciphertext.data(), ct.ciphertext.size());
  return out;
}

opir::PkeCiphertext DeserializeCiphertext(const uint8_t* buf, size_t len) {
  opir::PkeCiphertext ct;
  const size_t hdr = ct.ephem_pk.size() + ct.iv.size() + ct.tag.size();
  if (len < hdr) {
    throw std::runtime_error("DeserializeCiphertext: truncated buffer");
  }
  size_t off = 0;
  std::memcpy(ct.ephem_pk.data(), buf + off, ct.ephem_pk.size());
  off += ct.ephem_pk.size();
  std::memcpy(ct.iv.data(), buf + off, ct.iv.size());
  off += ct.iv.size();
  std::memcpy(ct.tag.data(), buf + off, ct.tag.size());
  off += ct.tag.size();
  ct.ciphertext.assign(buf + off, buf + len);
  return ct;
}

}  // namespace

int main(int argc, char** argv) {
  size_t n = (argc > 1) ? std::stoull(argv[1]) : (1ULL << 16);
  uint32_t shards = (argc > 2) ? static_cast<uint32_t>(std::stoul(argv[2])) : 4;
  uint64_t cache_bytes = (argc > 3) ? (std::stoull(argv[3]) << 20) : (128ULL << 20);

#ifdef DEBUG
  constexpr int kSgxDebugFlag = 1;
#else
  constexpr int kSgxDebugFlag = 0;
#endif
  sgx_status_t ret = sgx_create_enclave("enclave.signed.so", kSgxDebugFlag,
                                        nullptr, nullptr, &global_eid, nullptr);
  if (ret != SGX_SUCCESS) {
    std::cerr << "sgx_create_enclave failed: 0x" << std::hex << ret << "\n";
    return 1;
  }

  opir::PkePublicKey pk1{};
  int ecall_rc = 0;
  ret = ecall_opir_setup(global_eid, &ecall_rc, pk1.bytes.data());
  if (ret != SGX_SUCCESS || ecall_rc != 0) {
    std::cerr << "ecall_opir_setup failed\n";
    return 1;
  }

  opir::SymKey k = opir::GenerateSymKey();
  std::vector<opir::PlaintextRecord> pt(n);
  for (size_t i = 0; i < n; ++i) {
    pt[i].index = i + 1;
    pt[i].data = (i + 1) * 0x9e3779b97f4a7c15ULL;
    pt[i].is_dummy = 0;
  }
  auto enc_db = opir::EncryptDB(k, pt);
  auto enck = SerializeCiphertext(opir::EncryptSymKey(pk1, k));

  auto t0 = std::chrono::steady_clock::now();
  ret = ecall_opir_provision_and_preprocess(
      global_eid, &ecall_rc, enck.data(), enck.size(),
      reinterpret_cast<const uint8_t*>(enc_db.data()),
      enc_db.size() * sizeof(opir::EncryptedRecord), n, n + 512, cache_bytes,
      shards);
  auto t1 = std::chrono::steady_clock::now();
  if (ret != SGX_SUCCESS || ecall_rc != 0) {
    std::cerr << "ecall_opir_provision_and_preprocess failed: " << ecall_rc
              << "\n";
    return 1;
  }
  double pre_s = std::chrono::duration<double>(t1 - t0).count();
  std::cout << "SGX PreProcessDB (N=" << n << "): " << pre_s << " s\n";

  // Query test.
  auto client_kp = opir::GeneratePkeKeyPair();
  auto enc_idx = SerializeCiphertext(opir::EncryptIndex(pk1, 42));
  std::vector<uint8_t> resp_buf(256);
  size_t resp_len = 0;
  auto q0 = std::chrono::steady_clock::now();
  ret = ecall_opir_query(global_eid, &ecall_rc, enc_idx.data(), enc_idx.size(),
                         client_kp.pk.bytes.data(), resp_buf.data(),
                         resp_buf.size(), &resp_len);
  auto q1 = std::chrono::steady_clock::now();
  if (ret != SGX_SUCCESS || ecall_rc != 0) {
    std::cerr << "ecall_opir_query failed: " << ecall_rc << "\n";
    return 1;
  }
  auto resp = opir::DecryptResponse(
      client_kp.sk, DeserializeCiphertext(resp_buf.data(), resp_len));
  std::cout << "SGX Query(42) -> found=" << int(resp.found)
            << ", data=" << resp.data << ", time="
            << std::chrono::duration<double, std::milli>(q1 - q0).count()
            << " ms\n";

  // Updatable-OPIR epoch check (B^+_max = 16, B^-_max = 4).
  constexpr size_t kBPlus = 16;
  constexpr size_t kBMinus = 4;
  std::vector<opir::PlaintextRecord> add_pad(kBPlus), del_pad(kBMinus);
  for (size_t i = 0; i < kBPlus; ++i) {
    if (i == 0) {
      add_pad[i] = {n + 100ULL, 0xCAFEBABE12345678ULL, 0, {0}};
    } else {
      add_pad[i] = {0ULL, 0ULL, 1, {0}};
    }
  }
  for (size_t i = 0; i < kBMinus; ++i) {
    if (i == 0) {
      del_pad[i] = {42ULL, 0ULL, 0, {0}};
    } else {
      del_pad[i] = {0ULL, 0ULL, 1, {0}};
    }
  }
  auto enc_adds = opir::EncryptDB(k, add_pad);
  auto enc_dels = opir::EncryptDB(k, del_pad);
  ret = ecall_opir_update(
      global_eid, &ecall_rc,
      reinterpret_cast<const uint8_t*>(enc_adds.data()),
      enc_adds.size() * sizeof(opir::EncryptedRecord), kBPlus,
      reinterpret_cast<const uint8_t*>(enc_dels.data()),
      enc_dels.size() * sizeof(opir::EncryptedRecord), kBMinus);
  if (ret != SGX_SUCCESS || ecall_rc != 0) {
    std::cerr << "ecall_opir_update failed: " << ecall_rc << "\n";
    return 1;
  }

  auto enc_del_idx = SerializeCiphertext(opir::EncryptIndex(pk1, 42));
  ret = ecall_opir_query(global_eid, &ecall_rc, enc_del_idx.data(),
                         enc_del_idx.size(), client_kp.pk.bytes.data(),
                         resp_buf.data(), resp_buf.size(), &resp_len);
  if (ret != SGX_SUCCESS || ecall_rc != 0) {
    std::cerr << "ecall_opir_query (post-delete) failed: " << ecall_rc << "\n";
    return 1;
  }
  auto resp_del = opir::DecryptResponse(
      client_kp.sk, DeserializeCiphertext(resp_buf.data(), resp_len));

  auto enc_add_idx = SerializeCiphertext(opir::EncryptIndex(pk1, n + 100ULL));
  ret = ecall_opir_query(global_eid, &ecall_rc, enc_add_idx.data(),
                         enc_add_idx.size(), client_kp.pk.bytes.data(),
                         resp_buf.data(), resp_buf.size(), &resp_len);
  if (ret != SGX_SUCCESS || ecall_rc != 0) {
    std::cerr << "ecall_opir_query (post-add) failed: " << ecall_rc << "\n";
    return 1;
  }
  auto resp_add = opir::DecryptResponse(
      client_kp.sk, DeserializeCiphertext(resp_buf.data(), resp_len));

  ecall_opir_destroy(global_eid);
  sgx_destroy_enclave(global_eid);
  return (resp.found == 1 && resp.data == 42ULL * 0x9e3779b97f4a7c15ULL &&
          resp_del.found == 0 && resp_add.found == 1 &&
          resp_add.data == 0xCAFEBABE12345678ULL)
             ? 0
             : 1;
}
