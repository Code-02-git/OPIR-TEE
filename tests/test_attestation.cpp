// SGX DCAP attestation as O and C check it (src/common/dcap.hpp), and the
// REPORTDATA binding between the enclave and them (Figure 1, lines 6-7: pk1
// reaches O and C through attestation).
//
// On SGX hardware a quote is first verified by Intel's library (signature
// chain up to Intel's root, TCB status). Everything after that is parsing and
// policy, tested here on synthetic quotes laid out like Intel's sgx_quote3_t,
// so these hardware-only paths are covered on machines without SGX. The SGX
// build also checks the layout constants against Intel's headers at compile
// time (sgx/host/quote_layout_check.cpp).

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

#include "common/attestation.hpp"
#include "common/dcap.hpp"
#include "common/session.hpp"
#include "common/util.hpp"
#include "server/enclave.hpp"

using namespace opir;
namespace L = dcap::layout;

namespace {

template <typename T>
void Put(Bytes& b, size_t off, T v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

struct QuoteFields {
  uint16_t version = 3;
  uint32_t tee_type = 0;  // v4 header: 0 = SGX
  dcap::ReportBody body;
  size_t signature_bytes = 64;
};

// A quote laid out like sgx_quote3_t, with a junk signature.
Bytes MakeQuote(const QuoteFields& f) {
  Bytes q(L::kMinQuoteBytes + f.signature_bytes, 0xA5);
  std::memset(q.data(), 0, L::kMinQuoteBytes);
  Put<uint16_t>(q, L::kOffVersion, f.version);
  Put<uint16_t>(q, L::kOffAttestationKeyType, 2);  // ECDSA-256-with-P-256
  Put<uint32_t>(q, L::kOffTeeType, f.tee_type);
  const size_t b = L::kHeaderBytes;
  std::memcpy(q.data() + b + L::kOffCpuSvn, f.body.cpu_svn.data(), 16);
  Put<uint32_t>(q, b + L::kOffMiscSelect, f.body.misc_select);
  Put<uint64_t>(q, b + L::kOffAttributes, f.body.attributes_flags);
  Put<uint64_t>(q, b + L::kOffAttributes + 8, f.body.attributes_xfrm);
  std::memcpy(q.data() + b + L::kOffMrEnclave, f.body.mr_enclave.data(), 32);
  std::memcpy(q.data() + b + L::kOffMrSigner, f.body.mr_signer.data(), 32);
  Put<uint16_t>(q, b + L::kOffIsvProdId, f.body.isv_prod_id);
  Put<uint16_t>(q, b + L::kOffIsvSvn, f.body.isv_svn);
  std::memcpy(q.data() + b + L::kOffReportData, f.body.report_data.data(), 64);
  Put<uint32_t>(q, L::kOffSignatureLength, static_cast<uint32_t>(f.signature_bytes));
  return q;
}

crypto::Digest Fill(uint8_t v) {
  crypto::Digest d;
  d.fill(v);
  return d;
}

// The report body of a production OPIR enclave: no debug bit, REPORTDATA =
// binding || 0^32.
dcap::ReportBody GoodBody(const crypto::Digest& binding) {
  dcap::ReportBody b;
  b.mr_enclave = Fill(0x11);
  b.mr_signer = Fill(0x22);
  b.isv_prod_id = 1;
  b.isv_svn = 1;
  b.attributes_flags = 0x5;  // INITTED | MODE64BIT
  b.attributes_xfrm = 0x3;
  std::memcpy(b.report_data.data(), binding.data(), 32);
  return b;
}

dcap::Policy MrEnclavePolicy() {
  dcap::Policy p;
  p.mr_enclave = Fill(0x11);
  return p;
}

EnclaveConfig SmallEnclave() {
  EnclaveConfig cfg;
  cfg.capacity = 1000;
  cfg.update = UpdateParams{16, 4};
  cfg.attestation_root_der = crypto::EcKey::Generate().PrivateDer();
  cfg.enclave_cache_bytes = 1ULL << 20;
  cfg.threads = 2;
  return cfg;
}

}  // namespace

TEST(Dcap, ParseQuoteReadsTheFieldsThePolicyChecks) {
  QuoteFields f;
  f.body = GoodBody(Fill(0x33));
  f.body.cpu_svn.fill(7);
  f.body.misc_select = 0x1234;
  const dcap::ParsedQuote q = dcap::ParseQuote(MakeQuote(f));
  EXPECT_EQ(q.version, 3);
  EXPECT_EQ(q.attestation_key_type, 2);
  EXPECT_EQ(q.body.cpu_svn, f.body.cpu_svn);
  EXPECT_EQ(q.body.misc_select, 0x1234u);
  EXPECT_EQ(q.body.attributes_flags, 0x5u);
  EXPECT_EQ(q.body.attributes_xfrm, 0x3u);
  EXPECT_EQ(q.body.mr_enclave, f.body.mr_enclave);
  EXPECT_EQ(q.body.mr_signer, f.body.mr_signer);
  EXPECT_EQ(q.body.isv_prod_id, 1);
  EXPECT_EQ(q.body.isv_svn, 1);
  EXPECT_EQ(q.body.report_data, f.body.report_data);

  // A v4 quote from an SGX enclave is read the same way; one from another
  // TEE (e.g. TDX, tee_type 0x81) is not an enclave quote.
  QuoteFields v4 = f;
  v4.version = 4;
  EXPECT_EQ(dcap::ParseQuote(MakeQuote(v4)).body.mr_enclave, f.body.mr_enclave);
  v4.tee_type = 0x81;
  EXPECT_THROW(dcap::ParseQuote(MakeQuote(v4)), DecodeError);

  // Malformed quotes.
  QuoteFields bad = f;
  bad.version = 2;
  EXPECT_THROW(dcap::ParseQuote(MakeQuote(bad)), DecodeError);
  Bytes q2 = MakeQuote(f);
  q2.resize(L::kMinQuoteBytes - 1);
  EXPECT_THROW(dcap::ParseQuote(q2), DecodeError);
  q2 = MakeQuote(f);
  q2.push_back(0);  // signature length no longer matches the size
  EXPECT_THROW(dcap::ParseQuote(q2), DecodeError);
}

TEST(Dcap, PolicyAcceptsOnlyTheExpectedProductionEnclave) {
  const crypto::Digest binding = Fill(0x33);
  const dcap::ReportBody good = GoodBody(binding);
  EXPECT_EQ(dcap::CheckReportBody(good, MrEnclavePolicy(), binding), "");

  // Identity by MRENCLAVE.
  dcap::Policy other = MrEnclavePolicy();
  other.mr_enclave = Fill(0x12);
  EXPECT_NE(dcap::CheckReportBody(good, other, binding).find("MRENCLAVE"),
            std::string::npos);

  // Identity by MRSIGNER, product id and minimum ISVSVN.
  dcap::Policy signer;
  signer.mr_signer = Fill(0x22);
  signer.isv_prod_id = 1;
  signer.min_isv_svn = 1;
  EXPECT_EQ(dcap::CheckReportBody(good, signer, binding), "");
  dcap::Policy s = signer;
  s.mr_signer = Fill(0x23);
  EXPECT_NE(dcap::CheckReportBody(good, s, binding), "");
  s = signer;
  s.isv_prod_id = 2;
  EXPECT_NE(dcap::CheckReportBody(good, s, binding), "");
  s = signer;
  s.min_isv_svn = 2;
  EXPECT_NE(dcap::CheckReportBody(good, s, binding), "");

  // No identity at all is refused rather than accepting any enclave.
  EXPECT_NE(dcap::CheckReportBody(good, dcap::Policy{}, binding), "");

  // A debug enclave (memory readable by the host) only with
  // --allow-debug-enclave.
  dcap::ReportBody debug = good;
  debug.attributes_flags |= dcap::kSgxFlagsDebug;
  EXPECT_NE(dcap::CheckReportBody(debug, MrEnclavePolicy(), binding).find("debug"),
            std::string::npos);
  dcap::Policy allow = MrEnclavePolicy();
  allow.allow_debug = true;
  EXPECT_EQ(dcap::CheckReportBody(debug, allow, binding), "");

  // REPORTDATA must bind exactly the pk1 and parameters in INFO, and its
  // upper half must be zero.
  EXPECT_NE(dcap::CheckReportBody(good, MrEnclavePolicy(), Fill(0x34))
                .find("REPORTDATA"),
            std::string::npos);
  dcap::ReportBody upper = good;
  upper.report_data[40] = 1;
  EXPECT_NE(dcap::CheckReportBody(upper, MrEnclavePolicy(), binding), "");
}

TEST(Dcap, TcbStatusMustBeAccepted) {
  dcap::Policy p = MrEnclavePolicy();
  EXPECT_EQ(dcap::CheckTcbStatus("OK", p), "");
  for (const char* status :
       {"SW_HARDENING_NEEDED", "CONFIG_NEEDED", "CONFIG_AND_SW_HARDENING_NEEDED",
        "OUT_OF_DATE", "OUT_OF_DATE_CONFIG_NEEDED", "REVOKED",
        "INVALID_SIGNATURE", "UNSPECIFIED"}) {
    EXPECT_NE(dcap::CheckTcbStatus(status, p).find("--accept-tcb"),
              std::string::npos)
        << status;
  }
  // Azure hosts usually report SW_HARDENING_NEEDED (docs/AZURE.md).
  p.accepted_tcb.push_back("SW_HARDENING_NEEDED");
  EXPECT_EQ(dcap::CheckTcbStatus("SW_HARDENING_NEEDED", p), "");
  EXPECT_NE(dcap::CheckTcbStatus("OUT_OF_DATE", p), "");
  // "OK" is accepted even if a caller empties the list.
  p.accepted_tcb.clear();
  EXPECT_EQ(dcap::CheckTcbStatus("OK", p), "");
}

// --accept-tcb names are compared as strings with QVL's verdict, so a
// misspelt name must be refused when the option is read, not discovered as a
// failed verification on SGX hardware.
TEST(Dcap, AcceptTcbRefusesUnknownOrFailedStatuses) {
  for (const char* ok : {"OK", "SW_HARDENING_NEEDED", "CONFIG_NEEDED",
                         "CONFIG_AND_SW_HARDENING_NEEDED", "OUT_OF_DATE",
                         "OUT_OF_DATE_CONFIG_NEEDED"}) {
    EXPECT_EQ(dcap::CheckAcceptableTcbName(ok), "") << ok;
  }
  for (const char* bad : {"CONFIGURATION_NEEDED", "SWHardeningNeeded",
                          "sw_hardening_needed", "REVOKED", "INVALID_SIGNATURE",
                          "UNSPECIFIED", " OK"}) {
    EXPECT_NE(dcap::CheckAcceptableTcbName(bad), "") << bad;
  }
  const std::string hex(64, '1');
  std::vector<std::string> argv_s = {"opir_client", "--mrenclave", hex,
                                     "--accept-tcb",
                                     "SW_HARDENING_NEEDED,CONFIGURATION_NEEDED"};
  std::vector<char*> argv;
  for (auto& a : argv_s) argv.push_back(a.data());
  Args args(static_cast<int>(argv.size()), argv.data());
  EXPECT_THROW(TrustFromArgs(args), std::invalid_argument);
}

TEST(Dcap, OwnerAndClientReadTheAttestationOptions) {
  const std::string hex(64, '1');  // MRENCLAVE 0x11...11
  {
    std::vector<std::string> argv_s = {"opir_client", "--mrenclave", hex,
                                       "--accept-tcb",
                                       "SW_HARDENING_NEEDED,CONFIG_NEEDED"};
    std::vector<char*> argv;
    for (auto& a : argv_s) argv.push_back(a.data());
    Args args(static_cast<int>(argv.size()), argv.data());
    const ServerTrust t = TrustFromArgs(args);
    ASSERT_TRUE(t.sgx.has_value());
    ASSERT_TRUE(t.sgx->mr_enclave.has_value());
    EXPECT_EQ(*t.sgx->mr_enclave, Fill(0x11));
    EXPECT_FALSE(t.sgx->allow_debug);
    EXPECT_EQ(t.sgx->accepted_tcb,
              (std::vector<std::string>{"OK", "SW_HARDENING_NEEDED", "CONFIG_NEEDED"}));
    EXPECT_FALSE(t.attestation_root.has_value());
  }
  {
    // Exactly one trust anchor.
    std::vector<std::string> argv_s = {"opir_client"};
    std::vector<char*> argv;
    for (auto& a : argv_s) argv.push_back(a.data());
    Args args(static_cast<int>(argv.size()), argv.data());
    EXPECT_THROW(TrustFromArgs(args), std::invalid_argument);
  }
}

TEST(Attestation, SimulatedQuoteNeedsThePinnedMrenclave) {
  // There is no server without an SGX enclave: a simulated quote always
  // comes from the SGX simulation build, whose MRENCLAVE O and C must pin.
  const std::string dir = ::testing::TempDir();
  const crypto::EcKey root = crypto::EcKey::Generate();
  WritePublicKeyFile(dir + "/opir_root.pub", root.Public());
  const std::string hex(64, '2');
  auto parse = [](std::vector<std::string> argv_s) {
    std::vector<char*> argv;
    for (auto& a : argv_s) argv.push_back(a.data());
    Args args(static_cast<int>(argv.size()), argv.data());
    return TrustFromArgs(args);
  };
  EXPECT_THROW(parse({"opir_client", "--attest-root", dir + "/opir_root.pub"}),
               std::invalid_argument);
  const ServerTrust t = parse({"opir_client", "--attest-root",
                               dir + "/opir_root.pub", "--sim-mrenclave", hex});
  ASSERT_TRUE(t.attestation_root.has_value());
  EXPECT_EQ(*t.attestation_root, root.Public());
  ASSERT_TRUE(t.simulated_measurement.has_value());
  EXPECT_EQ(*t.simulated_measurement, Fill(0x22));
}

TEST(Dcap, ClientsRefuseQuotesTheyCannotVerify) {
  const crypto::Digest binding = Fill(0x33);
  QuoteFields f;
  f.body = GoodBody(binding);
  ServerTrust trust;
  trust.sgx = MrEnclavePolicy();

  // A client expecting SGX hardware attestation and a server presenting a
  // simulated quote (a SIM server, or a host that skips the quoting enclave).
  proto::Info info;
  info.quote_kind = attest::QuoteKind::kSimulated;
  info.quote = MakeQuote(f);
  EXPECT_THROW(VerifyServer(info, trust), std::runtime_error);

  // A build without Intel's verification library fails closed instead of
  // skipping the signature check.
  if (dcap::HaveQuoteVerificationLibrary()) {
    GTEST_SKIP() << "this build verifies DCAP quotes with Intel's library";
  }
  const dcap::VerifyResult r = dcap::VerifyQuote(MakeQuote(f), MrEnclavePolicy(), binding);
  EXPECT_FALSE(r.ok);
  EXPECT_NE(r.error.find("OPIR_DCAP_VERIFY"), std::string::npos) << r.error;
  info.quote_kind = attest::QuoteKind::kSgxDcap;
  EXPECT_THROW(VerifyServer(info, trust), std::runtime_error);
}

TEST(Attestation, EnclaveReportDataBindsItsKeyAndParameters) {
  // On SGX hardware the quoting enclave signs Enclave::ReportData(); O and C
  // accept the quote only if it equals ReportDataBinding(pk1, params) || 0^32
  // for the pk1 and parameters in INFO. A mismatch would make every
  // attestation on Azure fail, so check it here.
  const EnclaveConfig cfg = SmallEnclave();
  Enclave e(cfg);
  const proto::Info info = e.GetInfo();
  const std::array<uint8_t, 64> rd = e.ReportData();
  const crypto::Digest binding = attest::ReportDataBinding(info.pk1, info.params);
  EXPECT_EQ(std::memcmp(rd.data(), binding.data(), 32), 0);
  for (size_t i = 32; i < 64; ++i) EXPECT_EQ(rd[i], 0) << i;

  // The policy accepts a quote that carries it...
  dcap::ReportBody body = GoodBody(binding);
  std::memcpy(body.report_data.data(), rd.data(), 64);
  EXPECT_EQ(dcap::CheckReportBody(body, MrEnclavePolicy(), binding), "");

  // ...but not for another enclave instance (another pk1) or other public
  // parameters (e.g. a smaller B+max, which would weaken the padding).
  Enclave e2(cfg);
  const proto::Info info2 = e2.GetInfo();
  ASSERT_NE(info2.pk1, info.pk1);
  EXPECT_NE(dcap::CheckReportBody(body, MrEnclavePolicy(),
                                  attest::ReportDataBinding(info2.pk1, info.params)),
            "");
  attest::EnclaveParams weaker = info.params;
  weaker.update.b_plus_max = 1;
  EXPECT_NE(dcap::CheckReportBody(body, MrEnclavePolicy(),
                                  attest::ReportDataBinding(info.pk1, weaker)),
            "");
}
