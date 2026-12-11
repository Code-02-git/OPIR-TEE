// Strict parsing of numbers given on the command line and in the owner's
// CSV files (ParseU64, ReadRecordsCsv). Before final15 these used
// std::stoull(..., 0), which silently read "010" as 8 (octal), wrapped "-1"
// to 2^64-1 and accepted "12abc" as 12, so a database or update file could
// be uploaded with different indices than the owner wrote.

#include <gtest/gtest.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

#include "common/util.hpp"
#include "owner/owner.hpp"

using namespace opir;

namespace {

std::string WriteTemp(const std::string& name, const std::string& body) {
  const auto p = std::filesystem::temp_directory_path() / name;
  std::ofstream(p) << body;
  return p.string();
}

}  // namespace

TEST(ParseU64, DecimalAndHex) {
  EXPECT_EQ(ParseU64("0", "x"), 0u);
  EXPECT_EQ(ParseU64("42", "x"), 42u);
  EXPECT_EQ(ParseU64("  42\r", "x"), 42u);
  EXPECT_EQ(ParseU64("0x2a", "x"), 42u);
  EXPECT_EQ(ParseU64("0X2A", "x"), 42u);
  EXPECT_EQ(ParseU64("18446744073709551615", "x"), ~0ULL);
  EXPECT_EQ(ParseU64("0xffffffffffffffff", "x"), ~0ULL);
}

TEST(ParseU64, LeadingZerosAreDecimalNotOctal) {
  EXPECT_EQ(ParseU64("010", "x"), 10u);
  EXPECT_EQ(ParseU64("007", "x"), 7u);
  EXPECT_EQ(ParseU64("09", "x"), 9u);  // stoull base 0 stopped at "0"
}

TEST(ParseU64, RejectsWhatStoullAccepted) {
  for (const char* bad : {"", "   ", "-1", "+1", "12abc", "1 2", "0x", "0x1g",
                          "1e3", "18446744073709551616", "0x10000000000000000",
                          "index"}) {
    EXPECT_THROW(ParseU64(bad, "x"), std::invalid_argument) << "'" << bad << "'";
  }
}

TEST(ParseU64, ErrorNamesTheField) {
  try {
    ParseU64("12abc", "--index");
    FAIL();
  } catch (const std::invalid_argument& e) {
    EXPECT_NE(std::string(e.what()).find("--index"), std::string::npos);
  }
}

TEST(ParseU64List, SkipsEmptyEntriesOnly) {
  const auto v = ParseU64List("1, 010,0x10,,");
  ASSERT_EQ(v.size(), 3u);
  EXPECT_EQ(v[0], 1u);
  EXPECT_EQ(v[1], 10u);
  EXPECT_EQ(v[2], 16u);
  EXPECT_THROW(ParseU64List("1,-2"), std::invalid_argument);
}

TEST(ReadRecordsCsv, ReadsDecimalHexCommentsAndBlankLines) {
  const std::string p = WriteTemp(
      "opir_parse_ok.csv",
      "# index,data\n010,1\n\n0x20, 0xff  # comment\r\n  7 ,  08\n");
  const auto r = ReadRecordsCsv(p);
  ASSERT_EQ(r.size(), 3u);
  EXPECT_EQ(r[0].index, 10u);
  EXPECT_EQ(r[0].data, 1u);
  EXPECT_EQ(r[1].index, 32u);
  EXPECT_EQ(r[1].data, 255u);
  EXPECT_EQ(r[2].index, 7u);
  EXPECT_EQ(r[2].data, 8u);
  std::remove(p.c_str());
}

TEST(ReadRecordsCsv, RejectsHeaderNegativeAndTrailingGarbageWithLineNumber) {
  struct Case { const char* body; const char* where; };
  for (const Case& c : {Case{"index,data\n1,2\n", ":1 index"},
                        Case{"1,2\n-1,5\n", ":2 index"},
                        Case{"1,2\n3,4x\n", ":2 data"},
                        Case{"1,2\n3\n", ":2"}}) {
    const std::string p = WriteTemp("opir_parse_bad.csv", c.body);
    try {
      ReadRecordsCsv(p);
      ADD_FAILURE() << "accepted: " << c.body;
    } catch (const std::exception& e) {
      EXPECT_NE(std::string(e.what()).find(c.where), std::string::npos)
          << e.what();
    }
    std::remove(p.c_str());
  }
}

TEST(Args, NarrowOptionsRejectValuesInsteadOfTruncating) {
  // A 16- or 32-bit option used to be read with GetU64 and cast, so
  // --min-isv-svn 65536 became 0 (accepting every ISVSVN) and --b-plus
  // 4294967297 became 1.
  const char* argv[] = {"prog",          "--min-isv-svn", "65536",
                        "--b-plus",      "4294967297",    "--ok16",
                        "65535",         "--ok32",        "4294967295",
                        "--mb",          "1099511627777"};
  Args args(static_cast<int>(sizeof(argv) / sizeof(argv[0])),
            const_cast<char**>(argv));
  EXPECT_THROW(args.GetU16("min-isv-svn", 0), std::invalid_argument);
  EXPECT_THROW(args.GetU32("b-plus", 0), std::invalid_argument);
  EXPECT_EQ(args.GetU16("ok16", 0), 65535u);
  EXPECT_EQ(args.GetU32("ok32", 0), 4294967295u);
  EXPECT_THROW(args.GetU64Max("mb", 64, 1ULL << 40), std::invalid_argument);
  EXPECT_EQ(args.GetU16("absent", 7), 7u);
}
