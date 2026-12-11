// The configuration the untrusted host passes to ecall_init
// (sgx/common/init_config.hpp) and the TCS budget the enclave checks there.
// Both are compiled into the SGX enclave; these tests run the same code
// inside the test process, so they also cover the hardware build on machines without SGX.

#include <gtest/gtest.h>

#include <string>

#include "sgx/common/init_config.hpp"

using namespace opir;
using sgxcfg::InitConfig;

namespace {

InitConfig Sample() {
  InitConfig c;
  c.capacity = (1ULL << 30) + 7;
  c.b_plus_max = 1000;
  c.b_minus_max = 77;
  c.enclave_cache_bytes = 256ULL << 20;
  c.shuffle_heap_bytes = 1ULL << 30;
  c.threads = 32;
  c.max_query_batch = 4096;
  c.max_inflight = 32;
  c.quote_mode = sgxcfg::QuoteMode::kSimulated;
  c.sim_root_der = Bytes(121, 0xA5);
  return c;
}

InitConfig Decode(const Bytes& b) { return sgxcfg::Decode(b.data(), b.size()); }

// Offsets in the encoding (see sgxcfg::Encode).
constexpr size_t kOffMapKind = 9 + 8 + 4 + 4;
constexpr size_t kOffQuoteMode = kOffMapKind + 1 + 8 + 8 + 4 + 4 + 4;

}  // namespace

TEST(SgxInitConfig, RoundTripsEveryField) {
  const InitConfig c = Sample();
  const InitConfig d = Decode(sgxcfg::Encode(c));
  EXPECT_EQ(d.capacity, c.capacity);
  EXPECT_EQ(d.b_plus_max, c.b_plus_max);
  EXPECT_EQ(d.b_minus_max, c.b_minus_max);
  EXPECT_EQ(d.map_kind, MapKind::kOMap);
  EXPECT_EQ(d.enclave_cache_bytes, c.enclave_cache_bytes);
  EXPECT_EQ(d.shuffle_heap_bytes, c.shuffle_heap_bytes);
  EXPECT_EQ(d.threads, c.threads);
  EXPECT_EQ(d.max_query_batch, c.max_query_batch);
  EXPECT_EQ(d.max_inflight, c.max_inflight);
  EXPECT_EQ(d.quote_mode, sgxcfg::QuoteMode::kSimulated);
  EXPECT_EQ(d.sim_root_der, c.sim_root_der);

  InitConfig hw = Sample();
  hw.quote_mode = sgxcfg::QuoteMode::kDcap;
  hw.sim_root_der.clear();
  const InitConfig e = Decode(sgxcfg::Encode(hw));
  EXPECT_EQ(e.quote_mode, sgxcfg::QuoteMode::kDcap);
  EXPECT_TRUE(e.sim_root_der.empty());
}

TEST(SgxInitConfig, RejectsMalformedInput) {
  const Bytes good = sgxcfg::Encode(Sample());
  ASSERT_EQ(good[kOffMapKind], static_cast<uint8_t>(MapKind::kOMap));
  ASSERT_EQ(good[kOffQuoteMode], 1);

  Bytes b = good;
  b[0] ^= 1;  // magic
  EXPECT_THROW(Decode(b), DecodeError);

  b = good;
  b[kOffMapKind] = 1;  // only the oblivious map exists
  EXPECT_THROW(Decode(b), DecodeError);

  for (uint8_t qm : {0, 3, 255}) {
    b = good;
    b[kOffQuoteMode] = qm;
    EXPECT_THROW(Decode(b), DecodeError) << int(qm);
  }

  // Every truncation, and trailing bytes.
  for (size_t n = 0; n < good.size(); ++n) {
    EXPECT_THROW(sgxcfg::Decode(good.data(), n), DecodeError) << n;
  }
  b = good;
  b.push_back(0);
  EXPECT_THROW(Decode(b), DecodeError);

  // The simulated attestation root is a DER key: at most 4 KB.
  InitConfig big = Sample();
  big.sim_root_der = Bytes(4097, 1);
  EXPECT_THROW(Decode(sgxcfg::Encode(big)), DecodeError);
  big.sim_root_der = Bytes(4096, 1);
  EXPECT_NO_THROW(Decode(sgxcfg::Encode(big)));
}

TEST(SgxTcsBudget, MatchesTheDocumentedFormula) {
  // threads + max-inflight + 1 <= TCSNum, with at least 4 worker threads.
  EXPECT_EQ(sgxcfg::TcsNeeded(32, 32), 65u);
  EXPECT_EQ(sgxcfg::TcsNeeded(1, 1), 6u);
  EXPECT_EQ(sgxcfg::TcsNeeded(4, 16), 21u);
  EXPECT_EQ(sgxcfg::TcsNeeded(5, 16), 22u);
}

TEST(SgxTcsBudget, DefaultsFitTheDefaultEnclave) {
  // opir_server_sgx on the paper's 32-vCPU DC32ds_v3: --threads 32 (cores,
  // at most 32) and --max-inflight 32, on the default 72 TCS.
  InitConfig c;
  c.threads = 32;
  c.max_inflight = 32;
  EXPECT_EQ(sgxcfg::CheckTcsBudget(c, 72), "");
  // The largest team that still fits with 32 ECALLs (e2e_sgx.sh step 4 uses
  // one more).
  c.threads = 39;
  EXPECT_EQ(sgxcfg::CheckTcsBudget(c, 72), "");
  c.threads = 40;
  const std::string err = sgxcfg::CheckTcsBudget(c, 72);
  EXPECT_NE(err.find("exceeds the 72 TCS"), std::string::npos) << err;
}

TEST(SgxTcsBudget, RefusesZeroAndCountsAtLeastFourWorkers) {
  InitConfig c;
  c.threads = 0;
  c.max_inflight = 8;
  EXPECT_NE(sgxcfg::CheckTcsBudget(c, 1000), "");
  c.threads = 8;
  c.max_inflight = 0;
  EXPECT_NE(sgxcfg::CheckTcsBudget(c, 1000), "");
  // One OpenMP thread still needs 4 TCS (ParOMap's write-back on 2 shards).
  c.threads = 1;
  c.max_inflight = 2;
  EXPECT_NE(sgxcfg::CheckTcsBudget(c, 6), "");
  EXPECT_EQ(sgxcfg::CheckTcsBudget(c, 7), "");
}
