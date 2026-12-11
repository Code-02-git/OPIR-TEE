#include "common/session.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cctype>

namespace opir {

using proto::Msg;

Connection::Connection(const std::string& host, uint16_t port)
    : sock_(net::Connect(host, port)) {}

Connection::Connection(const std::string& host_port) {
  std::string host;
  uint16_t port = 0;
  net::SplitHostPort(host_port, &host, &port);
  sock_ = net::Connect(host, port);
}

Bytes Connection::Call(Msg request, const Bytes& payload, Msg reply) {
  net::SendFrame(sock_, static_cast<uint8_t>(request), payload);
  net::Frame f;
  if (!net::RecvFrame(sock_, &f)) throw net::NetError("server closed connection");
  if (f.type == static_cast<uint8_t>(Msg::kError)) {
    throw RemoteError("server: " + proto::DecodeErrorMessage(f.payload));
  }
  if (f.type != static_cast<uint8_t>(reply)) {
    throw DecodeError("unexpected reply type " + std::to_string(f.type));
  }
  return std::move(f.payload);
}

proto::Info Connection::GetInfo() {
  return proto::DecodeInfo(Call(Msg::kGetInfo, {}, Msg::kInfo));
}

crypto::PubKey VerifyServer(const proto::Info& info, const ServerTrust& trust) {
  using attest::QuoteKind;
  crypto::PubKey pk1{};
  if (trust.sgx) {
    if (info.quote_kind != QuoteKind::kSgxDcap) {
      throw std::runtime_error(
          "expected an SGX DCAP quote, server presented a quote of kind '" +
          attest::QuoteKindName(info.quote_kind) + "'");
    }
    const dcap::VerifyResult r = dcap::VerifyQuote(
        info.quote, *trust.sgx, attest::ReportDataBinding(info.pk1, info.params));
    if (!r.ok) throw std::runtime_error("SGX attestation failed: " + r.error);
    if (!crypto::IsValidPublicKey(info.pk1)) {
      throw std::runtime_error("enclave public key is not a valid P-256 point");
    }
    pk1 = info.pk1;
  } else if (trust.attestation_root) {
    if (info.quote_kind != QuoteKind::kSimulated || info.quote.empty()) {
      throw std::runtime_error("server did not present a simulated quote");
    }
    const attest::Quote q = attest::Quote::Parse(info.quote);
    const std::string err = attest::VerifyQuote(
        q, *trust.attestation_root,
        trust.simulated_measurement.value_or(attest::EnclaveMeasurement()));
    if (!err.empty()) throw std::runtime_error("attestation failed: " + err);
    if (!(q.params == info.params) || q.enclave_pk != info.pk1) {
      throw std::runtime_error("INFO does not match the attested quote");
    }
    pk1 = q.enclave_pk;
  } else if (trust.pinned_pk1) {
    if (info.pk1 != *trust.pinned_pk1) {
      throw std::runtime_error(
          "server pk1 differs from the enclave key k was provisioned to "
          "(the enclave was restarted; run setup again)");
    }
    pk1 = *trust.pinned_pk1;
  } else {
    throw std::runtime_error(
        "no trust anchor: pass an attestation root key (--attest-root) or an "
        "SGX enclave identity (--mrenclave/--mrsigner)");
  }

  if (trust.expected_params && !(*trust.expected_params == info.params)) {
    throw std::runtime_error("enclave parameters differ from the expected ones");
  }
  if (trust.expect_capacity && info.params.capacity != *trust.expect_capacity) {
    throw std::runtime_error("enclave capacity differs from --expect-capacity");
  }
  if (trust.expect_b_plus &&
      info.params.update.b_plus_max != *trust.expect_b_plus) {
    throw std::runtime_error("enclave B+max differs from --expect-b-plus");
  }
  if (trust.expect_b_minus &&
      info.params.update.b_minus_max != *trust.expect_b_minus) {
    throw std::runtime_error("enclave B-max differs from --expect-b-minus");
  }
  if (trust.expect_shards && info.params.shards != *trust.expect_shards) {
    throw std::runtime_error("enclave shard count differs from --expect-shards");
  }
  return pk1;
}

const char* const kTrustUsage =
R"(trust anchor (exactly one of):
  --mrenclave HEX|FILE      SGX hardware: accept a DCAP quote from this enclave
  --mrsigner HEX|FILE       SGX hardware: ... or any enclave by this signer
     [--isv-prod-id N] [--min-isv-svn N]  (with --mrsigner)
     [--accept-tcb S1,S2]   extra accepted TCB statuses, e.g. SW_HARDENING_NEEDED
     [--allow-debug-enclave]  accept debug enclaves (testing only)
  --attest-root FILE.pub    SGX simulation: simulated quote signed by this
                            root key (opir_keygen attest-root), with
     --sim-mrenclave HEX|FILE  the enclave's MRENCLAVE (required;
                            build-sgx-sim/opir_enclave.mrenclave)
optional checks of the attested parameters:
  --expect-capacity N  --expect-b-plus N  --expect-b-minus N  --expect-shards N
)";

namespace {
crypto::Digest DigestArg(const std::string& v) {
  // Either the hex value itself or a file holding it.
  std::string text = v;
  if (v.size() != 64) {
    const Bytes b = ReadFileBytes(v);
    text.assign(b.begin(), b.end());
  }
  return dcap::ParseDigestHex(text);
}
}  // namespace

ServerTrust TrustFromArgs(const Args& args) {
  ServerTrust t;
  int anchors = 0;
  if (args.Has("mrenclave") || args.Has("mrsigner")) {
    ++anchors;
    dcap::Policy p;
    if (args.Has("mrenclave")) p.mr_enclave = DigestArg(args.Require("mrenclave"));
    if (args.Has("mrsigner")) {
      p.mr_signer = DigestArg(args.Require("mrsigner"));
      if (args.Has("isv-prod-id")) {
        p.isv_prod_id = args.GetU16("isv-prod-id", 0);
      }
      p.min_isv_svn = args.GetU16("min-isv-svn", 0);
    }
    p.allow_debug = args.Has("allow-debug-enclave");
    if (args.Has("accept-tcb")) {
      const std::string list = args.Require("accept-tcb");
      size_t start = 0;
      while (start <= list.size()) {
        const size_t comma = std::min(list.find(',', start), list.size());
        if (comma > start) {
          const std::string name = list.substr(start, comma - start);
          const std::string err = dcap::CheckAcceptableTcbName(name);
          if (!err.empty()) throw std::invalid_argument(err);
          p.accepted_tcb.push_back(name);
        }
        start = comma + 1;
      }
    }
    t.sgx = p;
  }
  if (args.Has("attest-root")) {
    ++anchors;
    t.attestation_root = ReadPublicKeyFile(args.Require("attest-root"));
    // The SGX simulation server reports the signed enclave's MRENCLAVE in
    // its simulated quote; O and C must pin it.
    if (!args.Has("sim-mrenclave")) {
      throw std::invalid_argument(
          "--attest-root needs --sim-mrenclave HEX|FILE (the SGX simulation "
          "build's opir_enclave.mrenclave)");
    }
    t.simulated_measurement = DigestArg(args.Require("sim-mrenclave"));
  }
  if (anchors != 1) {
    throw std::invalid_argument(std::string("give exactly one trust anchor\n") +
                                kTrustUsage);
  }
  if (args.Has("expect-capacity")) {
    t.expect_capacity = args.GetU64("expect-capacity", 0);
  }
  if (args.Has("expect-b-plus")) {
    t.expect_b_plus = args.GetU32("expect-b-plus", 0);
  }
  if (args.Has("expect-b-minus")) {
    t.expect_b_minus = args.GetU32("expect-b-minus", 0);
  }
  if (args.Has("expect-shards")) {
    t.expect_shards = args.GetU32("expect-shards", 0);
  }
  return t;
}

crypto::EcKey ReadPrivateKeyFile(const std::string& path) {
  Bytes der = ReadFileBytes(path);
  crypto::EcKey k = crypto::EcKey::FromPrivateDer(der);
  OPENSSL_cleanse(der.data(), der.size());
  return k;
}

void WritePrivateKeyFile(const std::string& path, const crypto::EcKey& key) {
  Bytes der = key.PrivateDer();
  WriteFileBytes(path, der, /*secret=*/true);
  OPENSSL_cleanse(der.data(), der.size());
}

crypto::EcKey GenerateKeyPairFiles(const std::string& dir,
                                   const std::string& name) {
  crypto::EcKey key = crypto::EcKey::Generate();
  const std::string base = dir.empty() ? name : dir + "/" + name;
  WritePrivateKeyFile(base + ".key", key);
  WritePublicKeyFile(base + ".pub", key.Public());
  return key;
}
crypto::PubKey ParsePublicKeyHex(const std::string& text) {
  std::string hex;
  for (char c : text) {
    if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(c);
  }
  if (hex.size() != 2 * crypto::kPubKeyBytes) {
    throw std::runtime_error("public key must be 65 bytes of hex");
  }
  crypto::PubKey pk{};
  for (size_t i = 0; i < pk.size(); ++i) {
    pk[i] = static_cast<uint8_t>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
  }
  if (!crypto::IsValidPublicKey(pk)) {
    throw std::runtime_error("public key is not a valid P-256 point");
  }
  return pk;
}

crypto::PubKey ReadPublicKeyFile(const std::string& path) {
  const Bytes b = ReadFileBytes(path);
  return ParsePublicKeyHex(std::string(b.begin(), b.end()));
}

void WritePublicKeyFile(const std::string& path, const crypto::PubKey& pk) {
  const std::string s = ToHex(pk) + "\n";
  WriteFileBytes(path, Bytes(s.begin(), s.end()));
}

}  // namespace opir
