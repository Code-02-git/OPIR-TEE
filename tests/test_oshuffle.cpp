// OblivShuffleDB / InitializeDB sort from odslib/oblsort.

#include <gtest/gtest.h>

#include <algorithm>
#include <random>
#include <vector>

#include "server/oshuffle.hpp"

using namespace opir;

namespace {

std::vector<PlainRecord> MakeRecords(size_t n, size_t dummies, uint64_t seed) {
  std::mt19937_64 rng(seed);
  std::vector<PlainRecord> v;
  for (size_t i = 0; i < n; ++i) v.push_back(PlainRecord{rng(), i, 0});
  for (size_t i = 0; i < dummies; ++i) {
    v.push_back(PlainRecord{rng(), 1000000 + i, PlainRecord::kDummy});
  }
  std::shuffle(v.begin(), v.end(), rng);
  return v;
}

bool SameMultiset(std::vector<PlainRecord> a, std::vector<PlainRecord> b) {
  auto key = [](const PlainRecord& r) {
    return std::tuple(r.index, r.data, r.flags);
  };
  auto cmp = [&](const PlainRecord& x, const PlainRecord& y) {
    return key(x) < key(y);
  };
  std::sort(a.begin(), a.end(), cmp);
  std::sort(b.begin(), b.end(), cmp);
  return std::equal(a.begin(), a.end(), b.begin(), b.end(),
                    [&](const auto& x, const auto& y) { return key(x) == key(y); });
}

class OShuffleSizes : public ::testing::TestWithParam<size_t> {};

}  // namespace

// Sizes on both sides of oblsort's in-enclave cutoff (512) and well above it,
// so both the one-pass and the external-memory paths (and their page
// authentication counters) are exercised.
TEST_P(OShuffleSizes, ShuffleIsAPermutation) {
  const size_t n = GetParam();
  auto in = MakeRecords(n, n / 10, n);
  auto v = in;
  oshuffle::Shuffle(v.data(), v.size(), 1ULL << 20);
  EXPECT_TRUE(SameMultiset(in, v));
  if (n >= 100) {
    // A shuffle that left the input untouched would be a (very) bad sign.
    size_t fixed = 0;
    for (size_t i = 0; i < n; ++i) fixed += in[i].data == v[i].data;
    EXPECT_LT(fixed, n / 4);
  }
}

INSTANTIATE_TEST_SUITE_P(Sizes, OShuffleSizes,
                         ::testing::Values(0, 1, 2, 3, 100, 511, 512, 513, 4096,
                                           50000));

TEST(OShuffle, OutputPositionIsRoughlyUniform) {
  // Chi-square test on where the first record lands, n = 8, 4000 trials.
  const size_t n = 8, trials = 4000;
  std::vector<int> hist(n, 0);
  for (size_t t = 0; t < trials; ++t) {
    std::vector<PlainRecord> v;
    for (size_t i = 0; i < n; ++i) v.push_back(PlainRecord{i, i, 0});
    oshuffle::Shuffle(v.data(), n, 1ULL << 20);
    for (size_t i = 0; i < n; ++i) {
      if (v[i].index == 0) ++hist[i];
    }
  }
  double chi2 = 0;
  const double expect = static_cast<double>(trials) / n;
  for (int h : hist) chi2 += (h - expect) * (h - expect) / expect;
  // df = 7; P(chi2 > 29.9) < 1e-4.
  EXPECT_LT(chi2, 29.9);
}
