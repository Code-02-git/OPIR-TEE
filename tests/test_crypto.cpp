// Cryptographic building blocks and the simulated attestation quote.

#include <gtest/gtest.h>

#include <cstring>
#include <vector>

#include "common/attestation.hpp"
#include "common/crypto.hpp"
#include "common/protocol.hpp"

using namespace opir;
using namespace opir::crypto;

TEST(Crypto, EciesRoundTripAndBinding) {
  const EcKey sk = EcKey::Generate();
  const PubKey pk = sk.Public();
  const uint8_t msg[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  const Bytes aad = {'a', 'a', 'd'};
  Bytes ct = EciesEncrypt(pk, msg, sizeof(msg), aad);
  EXPECT_EQ(ct.size(), kEciesOverhead + sizeof(msg));
  const Bytes pt = EciesDecrypt(sk, ct.data(), ct.size(), aad);
  ASSERT_EQ(pt.size(), sizeof(msg));
  EXPECT_EQ(std::memcmp(pt.data(), msg, sizeof(msg)), 0);

  // Wrong AAD, wrong key, any flipped bit: all rejected.
  EXPECT_THROW(EciesDecrypt(sk, ct.data(), ct.size(), Bytes{'x'}), CryptoError);
  const EcKey other = EcKey::Generate();
  EXPECT_THROW(EciesDecrypt(other, ct.data(), ct.size(), aad), CryptoError);
  for (size_t i = kPubKeyBytes; i < ct.size(); i += 7) {
    Bytes bad = ct;
    bad[i] ^= 0x01;
    EXPECT_THROW(EciesDecrypt(sk, bad.data(), bad.size(), aad), CryptoError) << i;
  }
  // Two encryptions of the same message differ (fresh ephemeral key).
  EXPECT_NE(ct, EciesEncrypt(pk, msg, sizeof(msg), aad));
}

TEST(Crypto, RejectsInvalidCurvePoints) {
  PubKey bad{};
  bad[0] = 0x04;
  bad[1] = 1;
  EXPECT_FALSE(IsValidPublicKey(bad));
  const uint8_t m[1] = {0};
  EXPECT_THROW(EciesEncrypt(bad, m, 1, {}), CryptoError);
  EXPECT_TRUE(IsValidPublicKey(EcKey::Generate().Public()));
}

TEST(Crypto, PrivateKeyDerRoundTrip) {
  const EcKey sk = EcKey::Generate();
  const EcKey back = EcKey::FromPrivateDer(sk.PrivateDer());
  EXPECT_EQ(sk.Public(), back.Public());
}

TEST(Crypto, GcmSealOpen) {
  const Key128 k = RandomKey128();
  const Bytes pt = {9, 8, 7};
  const Bytes aad = {1};
  Bytes ct = GcmSeal(k, pt.data(), pt.size(), aad.data(), aad.size());
  EXPECT_EQ(GcmOpen(k, ct.data(), ct.size(), aad.data(), aad.size()), pt);
  ct.back() ^= 1;
  EXPECT_THROW(GcmOpen(k, ct.data(), ct.size(), aad.data(), aad.size()),
               CryptoError);
}

TEST(Crypto, RecordCiphertextIsBoundToItsSlot) {
  const Key128 k = RandomKey128();
  DbId db{};
  RandomBytes(db.data(), db.size());
  const PlainRecord rec{42, 4242, 0};
  EncRecord ct;
  SealRecord(k, db, RecordContext::kAddition, 7, 3, rec, ct.data());
  PlainRecord out;
  ASSERT_TRUE(OpenRecord(k, db, RecordContext::kAddition, 7, 3, ct.data(), &out));
  EXPECT_EQ(out.index, 42u);
  EXPECT_EQ(out.data, 4242u);
  EXPECT_FALSE(out.IsDummy());
  // Another epoch (replay), slot (reorder), batch (add vs delete),
  // database instance or key: rejected.
  EXPECT_FALSE(OpenRecord(k, db, RecordContext::kAddition, 8, 3, ct.data(), &out));
  EXPECT_FALSE(OpenRecord(k, db, RecordContext::kAddition, 7, 4, ct.data(), &out));
  EXPECT_FALSE(OpenRecord(k, db, RecordContext::kDeletion, 7, 3, ct.data(), &out));
  DbId db2 = db;
  db2[0] ^= 1;
  EXPECT_FALSE(OpenRecord(k, db2, RecordContext::kAddition, 7, 3, ct.data(), &out));
  EXPECT_FALSE(OpenRecord(RandomKey128(), db, RecordContext::kAddition, 7, 3,
                          ct.data(), &out));
}

TEST(Crypto, OneRecordCipherSealsAndOpensManyRecords) {
  // RecordCipher keys its context once per direction and then only sets each
  // record's nonce. Mixing directions and failed records must not matter.
  const Key128 k = RandomKey128();
  DbId db{};
  RandomBytes(db.data(), db.size());
  RecordCipher c(k, db);
  std::vector<EncRecord> cts(64);
  for (uint64_t i = 0; i < cts.size(); ++i) {
    c.Seal(RecordContext::kPreprocess, 0, i, PlainRecord{i, i * 3, 0}, cts[i].data());
  }
  EXPECT_NE(std::memcmp(cts[0].data(), cts[1].data(), kGcmNonceBytes), 0);
  for (uint64_t i = 0; i < cts.size(); ++i) {
    PlainRecord out;
    if (i % 7 == 3) {  // a tampered record fails; the next one still opens
      EncRecord bad = cts[i];
      bad[kGcmNonceBytes] ^= 1;
      EXPECT_FALSE(c.Open(RecordContext::kPreprocess, 0, i, bad.data(), &out));
    }
    ASSERT_TRUE(c.Open(RecordContext::kPreprocess, 0, i, cts[i].data(), &out));
    EXPECT_EQ(out.index, i);
    EXPECT_EQ(out.data, i * 3);
    // Sealing in between switches the context to encryption and back.
    if (i % 9 == 4) {
      EncRecord again;
      c.Seal(RecordContext::kAddition, 1, i, out, again.data());
      PlainRecord back;
      ASSERT_TRUE(OpenRecord(k, db, RecordContext::kAddition, 1, i, again.data(), &back));
      EXPECT_EQ(back.index, i);
    }
    // Interoperates with the one-shot helpers.
    PlainRecord one;
    ASSERT_TRUE(OpenRecord(k, db, RecordContext::kPreprocess, 0, i, cts[i].data(), &one));
    EXPECT_EQ(one.data, i * 3);
  }
}

TEST(Crypto, DummyAndRealRecordsHaveEqualLength) {
  const Key128 k = RandomKey128();
  DbId db{};
  EncRecord a, b;
  SealRecord(k, db, RecordContext::kAddition, 1, 0, PlainRecord{1, 2, 0}, a.data());
  SealRecord(k, db, RecordContext::kAddition, 1, 1,
             PlainRecord{0, 0, PlainRecord::kDummy}, b.data());
  EXPECT_EQ(a.size(), b.size());
  EXPECT_EQ(a.size(), kEncRecordBytes);
}

TEST(Crypto, SignVerify) {
  const EcKey sk = EcKey::Generate();
  const uint8_t msg[3] = {1, 2, 3};
  const Bytes sig = Sign(sk, msg, 3);
  EXPECT_TRUE(Verify(sk.Public(), msg, 3, sig));
  const uint8_t msg2[3] = {1, 2, 4};
  EXPECT_FALSE(Verify(sk.Public(), msg2, 3, sig));
  EXPECT_FALSE(Verify(EcKey::Generate().Public(), msg, 3, sig));
}

TEST(Attestation, QuoteVerifiesAndDetectsTampering) {
  const EcKey root = EcKey::Generate();
  const EcKey sk1 = EcKey::Generate();
  attest::EnclaveParams p{1000, UpdateParams{256, 32}, MapKind::kOMap, 15};
  const attest::Quote q = attest::MakeQuote(root, sk1.Public(), p);
  const auto meas = attest::EnclaveMeasurement();
  EXPECT_EQ(attest::VerifyQuote(q, root.Public(), meas), "");

  const attest::Quote parsed = attest::Quote::Parse(q.Serialize());
  EXPECT_EQ(attest::VerifyQuote(parsed, root.Public(), meas), "");
  EXPECT_EQ(parsed.params, p);

  EXPECT_NE(attest::VerifyQuote(q, EcKey::Generate().Public(), meas), "");
  attest::Quote t = q;
  t.params.update.b_plus_max = 1;  // host tries to weaken padding
  EXPECT_NE(attest::VerifyQuote(t, root.Public(), meas), "");
  t = q;
  t.enclave_pk = EcKey::Generate().Public();  // host swaps in its own pk1
  EXPECT_NE(attest::VerifyQuote(t, root.Public(), meas), "");
  auto wrong = meas;
  wrong[0] ^= 1;
  EXPECT_NE(attest::VerifyQuote(q, root.Public(), wrong), "");
}

TEST(Protocol, CiphertextSizesAreFixed) {
  const EcKey sk1 = EcKey::Generate(), sk2 = EcKey::Generate();
  for (uint64_t idx : {0ULL, 1ULL, ~0ULL - 1}) {
    uint8_t pt[proto::kQueryPlainBytes];
    proto::PackQuery(idx, pt);
    EXPECT_EQ(proto::UnpackQuery(pt), idx);
    const Bytes q = EciesEncrypt(sk1.Public(), pt, sizeof(pt),
                                 proto::QueryAad(sk1.Public(), sk2.Public()));
    EXPECT_EQ(q.size(), proto::kQueryCtBytes);
  }
  uint8_t found[proto::kResponsePlainBytes], missing[proto::kResponsePlainBytes];
  proto::PackResponse(true, 5, 6, found);
  proto::PackResponse(false, 5, 0, missing);
  const Bytes a = EciesEncrypt(sk2.Public(), found, sizeof(found), {});
  const Bytes b = EciesEncrypt(sk2.Public(), missing, sizeof(missing), {});
  EXPECT_EQ(a.size(), b.size());
  EXPECT_EQ(a.size(), proto::kResponseCtBytes);
  const QueryResult fr = proto::UnpackResponse(found);
  EXPECT_TRUE(fr.found);
  EXPECT_EQ(fr.data, 6u);
  EXPECT_FALSE(proto::UnpackResponse(missing).found);
}
