#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <random>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#include <vector>

#include "crypto_primitives.hpp"
#include "oblsort_bridge.hpp"
#include "opir_protocol.hpp"

using namespace opir;

TEST(CryptoPrimitivesTest, IndCpaRandomizationAndAttestation) {
  AttestationAuthority auth;
  auto kp1 = GeneratePkeKeyPair();
  auto measurement = ServerEnclave::ExpectedMeasurement();
  auto quote = auth.IssueQuote(measurement, kp1.pk);
  EXPECT_TRUE(auth.VerifyQuote(quote, measurement));

  auto bad_measurement = measurement;
  bad_measurement[0] ^= 0xFF;
  EXPECT_FALSE(auth.VerifyQuote(quote, bad_measurement));

  // Encrypting the same index twice must yield distinct ciphertexts (IND-CPA).
  auto ct1 = EncryptIndex(kp1.pk, 42);
  auto ct2 = EncryptIndex(kp1.pk, 42);
  EXPECT_EQ(ct1.SerializedSize(), ct2.SerializedSize());
  EXPECT_NE(ct1.ephem_pk, ct2.ephem_pk);
  EXPECT_EQ(DecryptIndex(kp1.sk, ct1), 42ULL);
  EXPECT_EQ(DecryptIndex(kp1.sk, ct2), 42ULL);

  // Encrypting identical records under k must yield distinct ciphertexts.
  auto k = GenerateSymKey();
  PlaintextRecord rec{};
  rec.index = 100;
  rec.data = 999;
  rec.is_dummy = 0;
  auto er1 = EncryptRecord(k, rec);
  auto er2 = EncryptRecord(k, rec);
  EXPECT_NE(er1.iv, er2.iv);
  EXPECT_EQ(DecryptRecord(k, er1), rec);
  EXPECT_EQ(DecryptRecord(k, er2), rec);
}

TEST(OblivShuffleTest, SmallAndButterflyShuffleArePermutations) {
  for (size_t n : {size_t{32}, size_t{256}, size_t{4096}}) {
    std::vector<ShuffledRecord> orig(n);
    for (size_t i = 0; i < n; ++i) {
      orig[i].index = i + 1;
      orig[i].data = (i + 1) * 0x9e3779b97f4a7c15ULL;
      orig[i].is_dummy = (i % 7 == 0) ? 1 : 0;
    }
    std::vector<ShuffledRecord> shuffled = orig;
    ObliviousShuffleRecords(shuffled.data(), shuffled.size(), 32ULL << 20);

    // Must be a valid permutation of the input multiset.
    std::sort(orig.begin(), orig.end());
    std::sort(shuffled.begin(), shuffled.end());
    EXPECT_EQ(orig, shuffled);
  }
}

TEST(BaseOpirTest, SmallDatasetEndToEnd) {
  const size_t n = 128;
  std::vector<DBRecord> db(n);
  for (size_t i = 0; i < n; ++i) {
    db[i] = {1000ULL + i, (i + 1) * 1234567ULL};
  }

  AttestationAuthority auth;
  ServerEnclave server({}, 32ULL << 20, 32ULL << 20);
  auto quote = server.GetAttestationQuote(auth);

  DatabaseOwner owner;
  PkeCiphertext enck;
  std::vector<EncryptedRecord> enc_db;
  owner.SetupAndEncryptDB(db, quote, auth, ServerEnclave::ExpectedMeasurement(),
                          enck, enc_db);

  auto pp = server.PreProcessDB(enck, enc_db);
  EXPECT_EQ(pp.num_records, n);

  Client client(server.GetPublicKey());
  for (size_t i : {size_t{0}, size_t{17}, size_t{64}, size_t{127}}) {
    uint64_t target = 1000ULL + i;
    auto encindex = client.PrepareQuery(target);
    QueryMetrics qm;
    auto encitem = server.ExecuteQuery(encindex, client.SessionPublicKey(), &qm);
    auto resp = client.DecodeResponse(encitem);
    EXPECT_EQ(resp.found, 1);
    EXPECT_EQ(resp.index, target);
    EXPECT_EQ(resp.data, (i + 1) * 1234567ULL);
  }

  // Query absent index.
  auto enc_absent = client.PrepareQuery(999999ULL);
  auto resp_absent = client.DecodeResponse(
      server.ExecuteQuery(enc_absent, client.SessionPublicKey()));
  EXPECT_EQ(resp_absent.found, 0);
}

TEST(BaseOpirTest, ShardedParOMapEndToEnd) {
  const size_t n = 4096;
  std::vector<DBRecord> db(n);
  for (size_t i = 0; i < n; ++i) {
    db[i] = {i * 3ULL + 7ULL, i ^ 0xCAFEBABE12345678ULL};
  }

  AttestationAuthority auth;
  ServerEnclave server({}, 64ULL << 20, 32ULL << 20, 4);
  auto quote = server.GetAttestationQuote(auth);

  DatabaseOwner owner;
  PkeCiphertext enck;
  std::vector<EncryptedRecord> enc_db;
  owner.SetupAndEncryptDB(db, quote, auth, ServerEnclave::ExpectedMeasurement(),
                          enck, enc_db);
  auto pp = server.PreProcessDB(enck, enc_db, n + 1024);
  EXPECT_EQ(pp.num_shards, 4ULL);

  Client client(server.GetPublicKey());
  std::mt19937_64 rng(42);
  size_t expected_q_bytes = 0;
  size_t expected_r_bytes = 0;
  for (int t = 0; t < 25; ++t) {
    size_t idx = rng() % n;
    uint64_t key = db[idx].index;
    auto encindex = client.PrepareQuery(key);
    QueryMetrics qm;
    auto encitem =
        server.ExecuteQuery(encindex, client.SessionPublicKey(), &qm);
    auto resp = client.DecodeResponse(encitem);
    EXPECT_EQ(resp.found, 1);
    EXPECT_EQ(resp.data, db[idx].data);
    if (t == 0) {
      expected_q_bytes = qm.query_bytes;
      expected_r_bytes = qm.response_bytes;
    } else {
      // H3 / H5: query and response ciphertext lengths are constant across queries.
      EXPECT_EQ(qm.query_bytes, expected_q_bytes);
      EXPECT_EQ(qm.response_bytes, expected_r_bytes);
    }
  }

  auto enc_miss = client.PrepareQuery(1234567890123ULL);
  auto resp_miss = client.DecodeResponse(
      server.ExecuteQuery(enc_miss, client.SessionPublicKey()));
  EXPECT_EQ(resp_miss.found, 0);
}

TEST(UpdatableOpirTest, EpochPaddingExcessSplittingAndH6Enforcement) {
  const size_t n = 2048;
  PublicUpdateParams params{/*b_plus_max=*/256, /*b_minus_max=*/32};

  std::unordered_map<uint64_t, uint64_t> truth;
  std::vector<DBRecord> db(n);
  for (size_t i = 0; i < n; ++i) {
    uint64_t k = i + 1;
    uint64_t v = (i + 1) * 100ULL;
    db[i] = {k, v};
    truth[k] = v;
  }

  AttestationAuthority auth;
  ServerEnclave server(params, 64ULL << 20, 32ULL << 20, 4);
  auto quote = server.GetAttestationQuote(auth);

  DatabaseOwner owner(params);
  PkeCiphertext enck;
  std::vector<EncryptedRecord> enc_db;
  owner.SetupAndEncryptDB(db, quote, auth, ServerEnclave::ExpectedMeasurement(),
                          enck, enc_db);
  server.PreProcessDB(enck, enc_db, n + 2048);

  // Epoch 1: Under-capacity updates (10 additions, 5 deletions) -> padded with \bot.
  std::vector<DBRecord> adds1;
  for (uint64_t i = 0; i < 10; ++i) {
    uint64_t k = 10000 + i;
    uint64_t v = 777000 + i;
    adds1.push_back({k, v});
    truth[k] = v;
  }
  std::vector<uint64_t> dels1 = {5, 50, 500, 1000, 1500};
  for (uint64_t k : dels1) {
    truth.erase(k);
  }

  std::vector<EncryptedRecord> enc_adds, enc_dels;
  size_t real_a = 0, real_d = 0;
  owner.PrepareEpochUpdate(adds1, dels1, enc_adds, enc_dels, real_a, real_d);
  EXPECT_EQ(real_a, 10ULL);
  EXPECT_EQ(real_d, 5ULL);
  // H6: transmitted padded batch sizes MUST equal B^+_max and B^-_max.
  EXPECT_EQ(enc_adds.size(), params.b_plus_max);
  EXPECT_EQ(enc_dels.size(), params.b_minus_max);
  EXPECT_FALSE(owner.HasPendingUpdates());

  // Verify H6 enforcement rejects unpadded batches.
  std::vector<EncryptedRecord> bad_adds(10);
  EXPECT_THROW(server.Update(bad_adds, enc_dels), std::invalid_argument);

  auto um1 = server.Update(enc_adds, enc_dels);
  EXPECT_EQ(um1.real_additions, 10ULL);
  EXPECT_EQ(um1.real_deletions, 5ULL);

  // Epoch 2: Over-capacity updates (300 additions > 256, 40 deletions > 32)
  // triggers excess splitting into Epoch 3 (Figure 2 lines 23-25).
  std::vector<DBRecord> adds2;
  for (uint64_t i = 0; i < 300; ++i) {
    uint64_t k = 20000 + i;
    uint64_t v = 888000 + i;
    adds2.push_back({k, v});
    truth[k] = v;
  }
  std::vector<uint64_t> dels2;
  for (uint64_t i = 0; i < 40; ++i) {
    uint64_t k = 100 + i;
    dels2.push_back(k);
    truth.erase(k);
  }

  owner.PrepareEpochUpdate(adds2, dels2, enc_adds, enc_dels, real_a, real_d);
  EXPECT_EQ(real_a, 256ULL);
  EXPECT_EQ(real_d, 32ULL);
  EXPECT_TRUE(owner.HasPendingUpdates());
  server.Update(enc_adds, enc_dels);

  // Process excess in subsequent epoch.
  owner.PrepareNextPendingEpoch(enc_adds, enc_dels, real_a, real_d);
  EXPECT_EQ(real_a, 44ULL);
  EXPECT_EQ(real_d, 8ULL);
  EXPECT_EQ(enc_adds.size(), params.b_plus_max);
  EXPECT_EQ(enc_dels.size(), params.b_minus_max);
  EXPECT_FALSE(owner.HasPendingUpdates());
  server.Update(enc_adds, enc_dels);

  // Verify queries reflect exact post-update truth across original, added, and deleted keys.
  Client client(server.GetPublicKey());
  auto check_key = [&](uint64_t k) {
    auto resp = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(k), client.SessionPublicKey()));
    auto it = truth.find(k);
    if (it == truth.end()) {
      EXPECT_EQ(resp.found, 0) << "Deleted/absent key " << k << " was found";
    } else {
      EXPECT_EQ(resp.found, 1) << "Expected key " << k << " was missing";
      EXPECT_EQ(resp.data, it->second) << "Wrong value for key " << k;
    }
  };

  for (uint64_t k : {1ULL, 5ULL, 50ULL, 100ULL, 139ULL, 140ULL, 500ULL, 2000ULL,
                     10000ULL, 10009ULL, 20000ULL, 20299ULL}) {
    check_key(k);
  }
}

TEST(ObliviousnessTest, TranscriptSizesInvariantAcrossQueriesAndEpochs) {
  const size_t n = 1024;
  PublicUpdateParams params{/*b_plus_max=*/64, /*b_minus_max=*/16};
  std::vector<DBRecord> db(n);
  for (size_t i = 0; i < n; ++i) {
    db[i] = {i + 1ULL, (i + 1ULL) * 42ULL};
  }

  AttestationAuthority auth;
  ServerEnclave server(params, 32ULL << 20, 32ULL << 20, 4);
  DatabaseOwner owner(params);
  PkeCiphertext enck;
  std::vector<EncryptedRecord> enc_db;
  owner.SetupAndEncryptDB(db, server.GetAttestationQuote(auth), auth,
                          ServerEnclave::ExpectedMeasurement(), enck, enc_db);
  server.PreProcessDB(enck, std::move(enc_db), n + 256);

  Client client(server.GetPublicKey());
  QueryMetrics q_present, q_absent;
  auto r_present = client.DecodeResponse(server.ExecuteQuery(
      client.PrepareQuery(500), client.SessionPublicKey(), &q_present));
  auto r_absent = client.DecodeResponse(server.ExecuteQuery(
      client.PrepareQuery(999999), client.SessionPublicKey(), &q_absent));
  EXPECT_EQ(r_present.found, 1);
  EXPECT_EQ(r_absent.found, 0);
  EXPECT_EQ(q_present.query_bytes, q_absent.query_bytes);
  EXPECT_EQ(q_present.response_bytes, q_absent.response_bytes);

  // Two update epochs with 0 real updates vs 50 real additions / 12 real deletions
  // must produce identical padded batch sizes and execute fixed iterations.
  std::vector<EncryptedRecord> add_empty, del_empty, add_full, del_full;
  size_t ra = 0, rd = 0;
  owner.PrepareEpochUpdate({}, {}, add_empty, del_empty, ra, rd);
  EXPECT_EQ(ra, 0ULL);
  EXPECT_EQ(rd, 0ULL);
  EXPECT_EQ(add_empty.size(), params.b_plus_max);
  EXPECT_EQ(del_empty.size(), params.b_minus_max);
  auto um_empty = server.Update(add_empty, del_empty);
  EXPECT_EQ(um_empty.real_additions, 0ULL);
  EXPECT_EQ(um_empty.real_deletions, 0ULL);

  std::vector<DBRecord> real_adds(50);
  for (size_t i = 0; i < 50; ++i) real_adds[i] = {50000ULL + i, i * 9ULL};
  std::vector<uint64_t> real_dels(12);
  for (size_t i = 0; i < 12; ++i) real_dels[i] = i + 1ULL;

  owner.PrepareEpochUpdate(real_adds, real_dels, add_full, del_full, ra, rd);
  EXPECT_EQ(add_full.size(), add_empty.size());
  EXPECT_EQ(del_full.size(), del_empty.size());
  auto um_full = server.Update(add_full, del_full);
  EXPECT_EQ(um_full.real_additions, 50ULL);
  EXPECT_EQ(um_full.real_deletions, 12ULL);
}

TEST(CryptoPrimitivesTest, TamperedCiphertextsAndWrongKeysThrow) {
  auto sym_k1 = GenerateSymKey();
  auto sym_k2 = GenerateSymKey();
  PlaintextRecord pt{123ULL, 456ULL, 0, {}};
  auto enc_rec = EncryptRecord(sym_k1, pt);
  auto dec_rec = DecryptRecord(sym_k1, enc_rec);
  EXPECT_EQ(dec_rec.index, 123ULL);
  EXPECT_EQ(dec_rec.data, 456ULL);
  EXPECT_EQ(dec_rec.is_dummy, 0);

  // Wrong symmetric key or any bit-flip in IV/ciphertext/tag must fail AEAD.
  EXPECT_THROW(DecryptRecord(sym_k2, enc_rec), std::runtime_error);
  {
    auto tampered = enc_rec;
    tampered.iv[0] ^= 0x01;
    EXPECT_THROW(DecryptRecord(sym_k1, tampered), std::runtime_error);
  }
  {
    auto tampered = enc_rec;
    tampered.ciphertext[0] ^= 0x80;
    EXPECT_THROW(DecryptRecord(sym_k1, tampered), std::runtime_error);
  }
  {
    auto tampered = enc_rec;
    tampered.tag[15] ^= 0x01;
    EXPECT_THROW(DecryptRecord(sym_k1, tampered), std::runtime_error);
  }

  // Wrong PKE key or tampered ECIES fields must fail decryption.
  auto kp1 = GeneratePkeKeyPair();
  auto kp2 = GeneratePkeKeyPair();
  auto ct = EncryptIndex(kp1.pk, 987654321ULL);
  EXPECT_EQ(DecryptIndex(kp1.sk, ct), 987654321ULL);
  EXPECT_THROW(DecryptIndex(kp2.sk, ct), std::runtime_error);
  {
    auto tampered = ct;
    tampered.ephem_pk[1] ^= 0x01;
    EXPECT_THROW(DecryptIndex(kp1.sk, tampered), std::runtime_error);
  }
  {
    auto tampered = ct;
    tampered.iv[0] ^= 0x01;
    EXPECT_THROW(DecryptIndex(kp1.sk, tampered), std::runtime_error);
  }
  {
    auto tampered = ct;
    tampered.tag[0] ^= 0x01;
    EXPECT_THROW(DecryptIndex(kp1.sk, tampered), std::runtime_error);
  }
  {
    auto tampered = ct;
    tampered.ciphertext[0] ^= 0x01;
    EXPECT_THROW(DecryptIndex(kp1.sk, tampered), std::runtime_error);
  }

  // DatabaseOwner must reject an untrusted attestation quote.
  AttestationAuthority auth;
  ServerEnclave server;
  auto quote = server.GetAttestationQuote(auth);
  auto wrong_meas = ServerEnclave::ExpectedMeasurement();
  wrong_meas[0] ^= 0xFF;

  DatabaseOwner owner;
  PkeCiphertext enck;
  std::vector<EncryptedRecord> enc_db;
  EXPECT_THROW(owner.SetupAndEncryptDB({{1, 10}}, quote, auth, wrong_meas, enck,
                                       enc_db),
               std::runtime_error);

  auto forged_quote = quote;
  forged_quote.signature[0] ^= 0x01;
  EXPECT_THROW(owner.SetupAndEncryptDB({{1, 10}}, forged_quote, auth,
                                       ServerEnclave::ExpectedMeasurement(),
                                       enck, enc_db),
               std::runtime_error);
}

TEST(BaseOpirTest, BoundaryKeysZeroAndMaxAndEmptyDb) {
  AttestationAuthority auth;
  PublicUpdateParams params{16, 8};

  // 1) Small (< 256) fallback path with key = 0 and key = UINT64_MAX.
  {
    ServerEnclave server(params, (64ULL << 20), (32ULL << 20), 1);
    DatabaseOwner owner(params);
    std::vector<DBRecord> db = {
        {0ULL, 1111ULL},
        {std::numeric_limits<uint64_t>::max(), 2222ULL},
        {42ULL, 3333ULL},
    };
    PkeCiphertext enck;
    std::vector<EncryptedRecord> enc_db;
    owner.SetupAndEncryptDB(db, server.GetAttestationQuote(auth), auth,
                            ServerEnclave::ExpectedMeasurement(), enck, enc_db);
    server.PreProcessDB(enck, enc_db, 1024);

    Client client(server.GetPublicKey());
    auto r0 = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(0ULL), client.SessionPublicKey()));
    auto rmax = client.DecodeResponse(server.ExecuteQuery(
        client.PrepareQuery(std::numeric_limits<uint64_t>::max()),
        client.SessionPublicKey()));
    auto rmiss = client.DecodeResponse(server.ExecuteQuery(
        client.PrepareQuery(77ULL), client.SessionPublicKey()));

    EXPECT_EQ(r0.found, 1);
    EXPECT_EQ(r0.data, 1111ULL);
    EXPECT_EQ(rmax.found, 1);
    EXPECT_EQ(rmax.data, 2222ULL);
    EXPECT_EQ(rmiss.found, 0);
  }

  // 2) ParOMap (>= 256) path with key = 0, key = UINT64_MAX, and duplicate rejection.
  {
    ServerEnclave server(params, (64ULL << 20), (32ULL << 20), 4);
    DatabaseOwner owner(params);
    std::vector<DBRecord> db;
    db.reserve(300);
    db.push_back({0ULL, 9000ULL});
    for (uint64_t i = 1; i < 299; ++i) db.push_back({i * 10ULL, i * 100ULL});
    db.push_back({std::numeric_limits<uint64_t>::max(), 9999ULL});

    PkeCiphertext enck;
    std::vector<EncryptedRecord> enc_db;
    owner.SetupAndEncryptDB(db, server.GetAttestationQuote(auth), auth,
                            ServerEnclave::ExpectedMeasurement(), enck, enc_db);
    server.PreProcessDB(enck, enc_db, 1024);

    Client client(server.GetPublicKey());
    auto r0 = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(0ULL), client.SessionPublicKey()));
    auto rmax = client.DecodeResponse(server.ExecuteQuery(
        client.PrepareQuery(std::numeric_limits<uint64_t>::max()),
        client.SessionPublicKey()));
    EXPECT_EQ(r0.found, 1);
    EXPECT_EQ(r0.data, 9000ULL);
    EXPECT_EQ(rmax.found, 1);
    EXPECT_EQ(rmax.data, 9999ULL);

    // PreProcessDB must reject tampered sym-key or tampered DB records AND
    // preserve the existing preprocessed DB cleanly on failure.
    auto bad_enck = enck;
    bad_enck.tag[0] ^= 0x01;
    EXPECT_THROW(server.PreProcessDB(bad_enck, enc_db, 512), std::runtime_error);
    auto bad_enc_db = enc_db;
    bad_enc_db[0].tag[0] ^= 0x01;
    EXPECT_THROW(server.PreProcessDB(enck, bad_enc_db, 512), std::runtime_error);

    auto r0_after_fail = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(0ULL), client.SessionPublicKey()));
    EXPECT_EQ(r0_after_fail.found, 1);
    EXPECT_EQ(r0_after_fail.data, 9000ULL);
  }

  // 3) Empty initial database (N_s = 0) populated later via Update.
  {
    ServerEnclave server(params, (64ULL << 20), (32ULL << 20), 1);
    DatabaseOwner owner(params);
    PkeCiphertext enck;
    std::vector<EncryptedRecord> enc_db;
    owner.SetupAndEncryptDB({}, server.GetAttestationQuote(auth), auth,
                            ServerEnclave::ExpectedMeasurement(), enck, enc_db);
    auto pm = server.PreProcessDB(enck, enc_db, 512);
    EXPECT_EQ(pm.num_records, 0ULL);
    EXPECT_EQ(server.CurrentLogicalItemCount(), 0ULL);

    std::vector<EncryptedRecord> add_pad, del_pad;
    size_t ra = 0, rd = 0;
    owner.PrepareEpochUpdate({{0ULL, 77ULL}, {100ULL, 88ULL}}, {}, add_pad,
                             del_pad, ra, rd);
    server.Update(add_pad, del_pad);
    EXPECT_EQ(server.CurrentLogicalItemCount(), 2ULL);

    Client client(server.GetPublicKey());
    auto r0 = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(0ULL), client.SessionPublicKey()));
    auto r100 = client.DecodeResponse(server.ExecuteQuery(
        client.PrepareQuery(100ULL), client.SessionPublicKey()));
    EXPECT_EQ(r0.found, 1);
    EXPECT_EQ(r0.data, 77ULL);
    EXPECT_EQ(r100.found, 1);
    EXPECT_EQ(r100.data, 88ULL);
  }
}

TEST(UpdatableOpirTest, ZeroKeyProtectedAgainstDummiesOverwriteAndSameEpochOrder) {
  AttestationAuthority auth;
  PublicUpdateParams params{16, 16};

  for (size_t initial_n : {size_t{20}, size_t{300}}) {
    ServerEnclave server(params, (64ULL << 20), (32ULL << 20),
                         initial_n >= 256 ? 4 : 1);
    DatabaseOwner owner(params);
    std::vector<DBRecord> db;
    db.reserve(initial_n);
    db.push_back({0ULL, 424242ULL});
    for (size_t i = 1; i < initial_n; ++i) {
      db.push_back({i * 10ULL, i * 100ULL});
    }

    PkeCiphertext enck;
    std::vector<EncryptedRecord> enc_db;
    owner.SetupAndEncryptDB(db, server.GetAttestationQuote(auth), auth,
                            ServerEnclave::ExpectedMeasurement(), enck, enc_db);
    server.PreProcessDB(enck, enc_db, 1024);

    // Epoch 1: dummy-only updates must NOT erase or overwrite key = 0,
    // and deleting absent keys must not alter logical item count.
    std::vector<EncryptedRecord> add_pad, del_pad;
    size_t ra = 0, rd = 0;
    owner.PrepareEpochUpdate({}, {9999999ULL}, add_pad, del_pad, ra, rd);
    server.Update(add_pad, del_pad);
    EXPECT_EQ(server.CurrentLogicalItemCount(), initial_n);

    Client client(server.GetPublicKey());
    auto r0 = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(0ULL), client.SessionPublicKey()));
    EXPECT_EQ(r0.found, 1);
    EXPECT_EQ(r0.data, 424242ULL);

    // Epoch 2: in-place overwrite of existing keys (0 and 10) keeps count unchanged.
    owner.PrepareEpochUpdate({{0ULL, 555555ULL}, {10ULL, 777777ULL}}, {},
                             add_pad, del_pad, ra, rd);
    server.Update(add_pad, del_pad);
    EXPECT_EQ(server.CurrentLogicalItemCount(), initial_n);

    r0 = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(0ULL), client.SessionPublicKey()));
    auto r10 = client.DecodeResponse(
        server.ExecuteQuery(client.PrepareQuery(10ULL), client.SessionPublicKey()));
    EXPECT_EQ(r0.found, 1);
    EXPECT_EQ(r0.data, 555555ULL);
    EXPECT_EQ(r10.found, 1);
    EXPECT_EQ(r10.data, 777777ULL);

    // Epoch 3: same-epoch add+delete on same index applies additions then deletions.
    owner.PrepareEpochUpdate({{888888ULL, 123ULL}}, {888888ULL}, add_pad,
                             del_pad, ra, rd);
    server.Update(add_pad, del_pad);
    EXPECT_EQ(server.CurrentLogicalItemCount(), initial_n);
    auto r888 = client.DecodeResponse(server.ExecuteQuery(
        client.PrepareQuery(888888ULL), client.SessionPublicKey()));
    EXPECT_EQ(r888.found, 0);
  }

  // Capacity overflow guard in ServerEnclave::Update.
  {
    PublicUpdateParams cap_params{64, 8};
    ServerEnclave server(cap_params, (64ULL << 20), (32ULL << 20), 1);
    DatabaseOwner owner(cap_params);
    std::vector<DBRecord> db(20);
    for (size_t i = 0; i < db.size(); ++i) db[i] = {i + 1ULL, i * 10ULL};

    PkeCiphertext enck;
    std::vector<EncryptedRecord> enc_db;
    owner.SetupAndEncryptDB(db, server.GetAttestationQuote(auth), auth,
                            ServerEnclave::ExpectedMeasurement(), enck, enc_db);
    server.PreProcessDB(enck, enc_db, 0);
    const size_t cap = server.Capacity();  // 20 + 64*8 + 64 = 596

    uint64_t next_key = 1000ULL;
    while (server.CurrentLogicalItemCount() + cap_params.b_plus_max <= cap) {
      std::vector<DBRecord> adds(cap_params.b_plus_max);
      for (size_t i = 0; i < adds.size(); ++i) {
        adds[i] = {next_key++, 42ULL};
      }
      std::vector<EncryptedRecord> add_pad, del_pad;
      size_t ra = 0, rd = 0;
      owner.PrepareEpochUpdate(adds, {}, add_pad, del_pad, ra, rd);
      server.Update(add_pad, del_pad);
    }
    const size_t count_before_overflow = server.CurrentLogicalItemCount();
    const size_t rem = cap - count_before_overflow;
    std::vector<DBRecord> overflow_adds(rem + 1);
    for (size_t i = 0; i < overflow_adds.size(); ++i) {
      overflow_adds[i] = {next_key++, 99ULL};
    }
    std::vector<EncryptedRecord> add_pad, del_pad;
    size_t ra = 0, rd = 0;
    owner.PrepareEpochUpdate(overflow_adds, {}, add_pad, del_pad, ra, rd);
    EXPECT_THROW(server.Update(add_pad, del_pad), std::runtime_error);
    EXPECT_EQ(server.CurrentLogicalItemCount(), count_before_overflow);
  }
}

TEST(BaseOpirTest, ErrorStatesMultiClientKeyRotationAndLifecycle) {
  AttestationAuthority auth;
  PublicUpdateParams params{16, 8};

  // Lifecycle pass 1: verify pre-init guards, multi-client, key rotation, concurrency.
  {
    ServerEnclave server(params, (64ULL << 20), (32ULL << 20), 4);
    DatabaseOwner owner(params);
    Client uninit_client(server.GetPublicKey());

    std::vector<EncryptedRecord> tmp_add, tmp_del;
    size_t tmp_ra = 0, tmp_rd = 0;
    EXPECT_THROW(
        owner.PrepareEpochUpdate({{1, 2}}, {}, tmp_add, tmp_del, tmp_ra, tmp_rd),
        std::runtime_error);
    EXPECT_THROW(server.ExecuteQuery(uninit_client.PrepareQuery(1ULL),
                                     uninit_client.SessionPublicKey()),
                 std::runtime_error);
    EXPECT_THROW(server.Update({}, {}), std::runtime_error);

    std::vector<DBRecord> db(320);
    for (size_t i = 0; i < db.size(); ++i) db[i] = {i + 1ULL, (i + 1ULL) * 13ULL};

    PkeCiphertext enck;
    std::vector<EncryptedRecord> enc_db;
    owner.SetupAndEncryptDB(db, server.GetAttestationQuote(auth), auth,
                            ServerEnclave::ExpectedMeasurement(), enck, enc_db);
    server.PreProcessDB(enck, std::move(enc_db), 1024);

    // Wrong batch size passed to Update must throw std::invalid_argument.
    EXPECT_THROW(server.Update({}, {}), std::invalid_argument);

    // Two independent clients and RefreshSessionKeys().
    Client c1(server.GetPublicKey());
    Client c2(server.GetPublicKey());
    auto old_pk = c1.SessionPublicKey();
    auto q1 = c1.PrepareQuery(50ULL);
    auto resp1 = server.ExecuteQuery(q1, c1.SessionPublicKey());
    EXPECT_EQ(c1.DecodeResponse(resp1).data, 50ULL * 13ULL);

    c1.RefreshSessionKeys();
    EXPECT_NE(c1.SessionPublicKey().bytes, old_pk.bytes);
    // Response encrypted for old session key cannot be decoded with new session key.
    EXPECT_THROW(c1.DecodeResponse(resp1), std::runtime_error);

    auto q1_new = c1.PrepareQuery(50ULL);
    EXPECT_EQ(c1.DecodeResponse(server.ExecuteQuery(q1_new, c1.SessionPublicKey())).data,
              50ULL * 13ULL);
    EXPECT_EQ(c2.DecodeResponse(
                  server.ExecuteQuery(c2.PrepareQuery(120ULL), c2.SessionPublicKey()))
                  .data,
              120ULL * 13ULL);

    // Concurrent ExecuteQuery calls across 4 threads.
    std::vector<std::thread> threads;
    std::vector<uint64_t> results(4, 0);
    for (size_t t = 0; t < 4; ++t) {
      threads.emplace_back([&, t]() {
        Client local_client(server.GetPublicKey());
        uint64_t key = (t + 1ULL) * 70ULL;
        auto res = local_client.DecodeResponse(
            server.ExecuteQuery(local_client.PrepareQuery(key),
                                local_client.SessionPublicKey()));
        if (res.found == 1 && res.index == key) results[t] = res.data;
      });
    }
    for (auto& th : threads) th.join();
    for (size_t t = 0; t < 4; ++t) {
      EXPECT_EQ(results[t], (t + 1ULL) * 70ULL * 13ULL);
    }
  }

  // Lifecycle pass 2: creating a second ServerEnclave after first is destroyed works.
  {
    ServerEnclave server2(params, (64ULL << 20), (32ULL << 20), 2);
    DatabaseOwner owner2(params);
    std::vector<DBRecord> db2(300);
    for (size_t i = 0; i < db2.size(); ++i) db2[i] = {1000ULL + i, 5000ULL + i};

    PkeCiphertext enck2;
    std::vector<EncryptedRecord> enc_db2;
    owner2.SetupAndEncryptDB(db2, server2.GetAttestationQuote(auth), auth,
                             ServerEnclave::ExpectedMeasurement(), enck2, enc_db2);
    server2.PreProcessDB(enck2, enc_db2, 1024);

    Client c(server2.GetPublicKey());
    auto res = c.DecodeResponse(
        server2.ExecuteQuery(c.PrepareQuery(1150ULL), c.SessionPublicKey()));
    EXPECT_EQ(res.found, 1);
    EXPECT_EQ(res.data, 5150ULL);
  }
}
