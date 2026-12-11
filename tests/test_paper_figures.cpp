// One test per protocol step of the paper's figures that no other test
// checks on its own. Figure numbers follow the current revision:
//   Figure 1  OPIR (setup, preprocessing, online phase)
//   Figure 2  OPIR with database update (owner epochs, lines 20-34)
//   Figure 3  Update(T_IS, DB+n, DB-n) inside the enclave (lines 1-19)
//   Figure 4  the single-server subroutine (client key pair, query, answer)
//
// The network tests put a recording relay between a party and the server,
// so they check what actually crosses the wire. There is no secure channel
// (section 3.3): everything secret must travel under public-key or
// symmetric encryption, which is what these tests look for.

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <set>
#include <thread>

#include "client/client.hpp"
#include "common/net.hpp"
#include "owner/owner.hpp"
#include "server/host.hpp"
#include "test_util.hpp"

using namespace opir;
using testutil::MakeProvision;
using testutil::MakeQuery;

namespace {

EnclaveConfig Config(const crypto::EcKey& root, uint64_t capacity = 2000,
                     uint32_t bp = 16, uint32_t bm = 4) {
  EnclaveConfig cfg;
  cfg.capacity = capacity;
  cfg.update = UpdateParams{bp, bm};
  cfg.threads = 2;
  cfg.enclave_cache_bytes = 1ULL << 20;
  cfg.attestation_root_der = root.PrivateDer();
  return cfg;
}

ServerTrust Trust(const crypto::EcKey& root) {
  ServerTrust t;
  t.attestation_root = root.Public();
  return t;
}

struct Server {
  std::unique_ptr<Enclave> enclave;
  std::unique_ptr<Host> host;
  explicit Server(const EnclaveConfig& cfg) {
    enclave = std::make_unique<Enclave>(cfg);
    host = std::make_unique<Host>(*enclave, "127.0.0.1", 0, HostOptions{});
    host->Start();
  }
  ~Server() { host->Stop(); }
  uint16_t Port() const { return host->Port(); }
};

// A frame-level TCP relay that records every frame in both directions. The
// protocol is strictly request/response, so one connection is relayed as
// "client frame, server frame" pairs until the client hangs up.
class RecordingRelay {
 public:
  struct Seen {
    uint8_t type;
    Bytes payload;
  };

  explicit RecordingRelay(uint16_t server_port)
      : listener_("127.0.0.1", 0), server_port_(server_port) {
    thread_ = std::thread([this] { Run(); });
  }
  ~RecordingRelay() {
    stop_ = true;
    listener_.Close();
    thread_.join();
  }
  std::string Addr() const { return "127.0.0.1:" + std::to_string(listener_.Port()); }

  // Frames sent by the party (up) and by the server (down), in order.
  std::vector<Seen> Up() {
    std::lock_guard<std::mutex> l(mu_);
    return up_;
  }
  std::vector<Seen> Down() {
    std::lock_guard<std::mutex> l(mu_);
    return down_;
  }

 private:
  void Run() {
    while (!stop_) {
      net::Socket party;
      try {
        party = listener_.Accept();
      } catch (const net::NetError&) {
        return;  // closed
      }
      net::Socket server = net::Connect("127.0.0.1", server_port_);
      try {
        net::Frame f;
        while (net::RecvFrame(party, &f)) {
          {
            std::lock_guard<std::mutex> l(mu_);
            up_.push_back({f.type, f.payload});
          }
          net::SendFrame(server, f.type, f.payload);
          if (!net::RecvFrame(server, &f)) break;
          {
            std::lock_guard<std::mutex> l(mu_);
            down_.push_back({f.type, f.payload});
          }
          net::SendFrame(party, f.type, f.payload);
        }
      } catch (const std::exception&) {
        // the party hung up mid-frame: next connection
      }
    }
  }

  net::Listener listener_;
  uint16_t server_port_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  std::mutex mu_;
  std::vector<Seen> up_, down_;
};

bool Contains(const Bytes& hay, const uint8_t* needle, size_t n) {
  return std::search(hay.begin(), hay.end(), needle, needle + n) != hay.end();
}

// Both byte orders of a 64-bit value.
bool ContainsU64(const Bytes& hay, uint64_t v) {
  uint8_t le[8], be[8];
  for (int i = 0; i < 8; ++i) {
    le[i] = static_cast<uint8_t>(v >> (8 * i));
    be[7 - i] = le[i];
  }
  return Contains(hay, le, 8) || Contains(hay, be, 8);
}

std::vector<RecordingRelay::Seen> OfType(const std::vector<RecordingRelay::Seen>& v,
                                         proto::Msg t) {
  std::vector<RecordingRelay::Seen> out;
  for (const auto& s : v) {
    if (s.type == static_cast<uint8_t>(t)) out.push_back(s);
  }
  return out;
}

// Distinctive 64-bit values, so that finding one of them in a ciphertext by
// chance has probability about 2^-60 per frame.
constexpr uint64_t kSecretIndex = 0x5EC12E7140DE7A11ULL;
constexpr uint64_t kSecretData = 0x0DDBA11CAFEF00D5ULL;

}  // namespace

// Figure 1, lines 6-7: (pk1, sk1) <- Gen() inside the server's enclave, and
// pk1 goes to C and O. Every enclave instance has its own key pair, and a
// key k encrypted for one enclave cannot be provisioned into another.
TEST(PaperFigures, Figure1EachEnclaveGeneratesItsOwnKeyPair) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Enclave a(Config(root)), b(Config(root));
  const crypto::PubKey pk_a = a.GetInfo().pk1, pk_b = b.GetInfo().pk1;
  EXPECT_NE(pk_a, pk_b);
  EXPECT_EQ(a.GetInfo().pk1, pk_a);  // stable for the enclave's lifetime

  const crypto::Key128 k = crypto::RandomKey128();
  crypto::DbId db_id{};
  crypto::RandomBytes(db_id.data(), db_id.size());
  EXPECT_THROW(b.ProvisionKey(MakeProvision(pk_a, k, db_id)), EnclaveError);
  EXPECT_NO_THROW(a.ProvisionKey(MakeProvision(pk_a, k, db_id)));
}

// Figure 1, lines 9-13: the owner sends only enck = Enc(pk1, k) and
// EncryptDB_k(DB). Neither k nor any plaintext record crosses the wire.
TEST(PaperFigures, Figure1OwnerSendsOnlyEnckAndTheEncryptedDatabase) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(root));
  RecordingRelay relay(server.Port());

  std::vector<Record> db = GenerateDatabase(500, 7);
  db[123] = Record{kSecretIndex, kSecretData};
  Connection oc(relay.Addr());
  Owner owner(Owner::Setup(oc, Trust(root)));
  owner.Outsource(oc, db, 200);  // 3 chunks

  const auto up = relay.Up();
  ASSERT_EQ(OfType(up, proto::Msg::kProvisionKey).size(), 1u);
  ASSERT_EQ(OfType(up, proto::Msg::kPreprocessChunk).size(), 3u);
  const crypto::Key128& k = owner.State().k;
  for (const auto& f : up) {
    EXPECT_FALSE(Contains(f.payload, k.data(), k.size()))
        << "k in the clear in a frame of type " << int(f.type);
    EXPECT_FALSE(ContainsU64(f.payload, kSecretIndex)) << int(f.type);
    EXPECT_FALSE(ContainsU64(f.payload, kSecretData)) << int(f.type);
  }
  // enck is one public-key ciphertext of (k || db_id) under pk1.
  const proto::ProvisionKey pk =
      proto::DecodeProvisionKey(OfType(up, proto::Msg::kProvisionKey)[0].payload);
  EXPECT_EQ(pk.enck.size(), crypto::kEciesOverhead + proto::kProvisionPlainBytes);
  // Every record is a fixed-size ciphertext.
  uint64_t records = 0;
  for (const auto& f : OfType(up, proto::Msg::kPreprocessChunk)) {
    const proto::PreprocessChunk c = proto::DecodePreprocessChunk(f.payload);
    EXPECT_EQ(c.records.size(), c.count * crypto::kEncRecordBytes);
    records += c.count;
  }
  EXPECT_EQ(records, db.size());
}

// Figure 4, lines 3-5 and 10: for every query the client draws a fresh
// (pk2, sk2) and sends pk2 with encindex = Enc(pk1, index); the server
// answers encitem = Enc(pk2, item). Asking for the same index three times
// gives three unrelated queries, and neither the index nor the record is
// ever on the wire in the clear.
TEST(PaperFigures, Figure4FreshClientKeyPairPerQueryAndNothingInTheClear) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(root));
  {
    Connection oc("127.0.0.1:" + std::to_string(server.Port()));
    Owner owner(Owner::Setup(oc, Trust(root)));
    std::vector<Record> db = GenerateDatabase(300, 9);
    db[17] = Record{kSecretIndex, kSecretData};
    owner.Outsource(oc, db);
  }
  RecordingRelay relay(server.Port());
  {
    Client client(relay.Addr(), Trust(root));
    for (int i = 0; i < 3; ++i) {
      const QueryResult r = client.Query(kSecretIndex);
      ASSERT_TRUE(r.found);
      EXPECT_EQ(r.data, kSecretData);
    }
  }
  const auto queries = OfType(relay.Up(), proto::Msg::kQuery);
  const auto answers = OfType(relay.Down(), proto::Msg::kQueryResponse);
  ASSERT_EQ(queries.size(), 3u);
  ASSERT_EQ(answers.size(), 3u);
  std::set<crypto::PubKey> pk2s;
  std::set<std::string> encindexes, encitems;
  for (const auto& f : queries) {
    const proto::Query q = proto::DecodeQuery(f.payload);
    EXPECT_EQ(q.encindex.size(), proto::kQueryCtBytes);
    pk2s.insert(q.pk2);
    encindexes.insert(std::string(q.encindex.begin(), q.encindex.end()));
    EXPECT_FALSE(ContainsU64(f.payload, kSecretIndex));
  }
  for (const auto& f : answers) {
    const proto::QueryResponse a = proto::DecodeQueryResponse(f.payload);
    EXPECT_EQ(a.encitem.size(), proto::kResponseCtBytes);
    encitems.insert(std::string(a.encitem.begin(), a.encitem.end()));
    EXPECT_FALSE(ContainsU64(f.payload, kSecretIndex));
    EXPECT_FALSE(ContainsU64(f.payload, kSecretData));
  }
  EXPECT_EQ(pk2s.size(), 3u) << "pk2 must be fresh for every query";
  EXPECT_EQ(encindexes.size(), 3u);
  EXPECT_EQ(encitems.size(), 3u);
}

// Figure 4, lines 10-12: only the sk2 of the query that asked can open the
// answer; another client's key, or the right key with another query's
// context, fails.
TEST(PaperFigures, Figure4OnlyTheQuerysOwnSk2OpensTheAnswer) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Enclave e(Config(root));
  const proto::Info info = e.GetInfo();
  const crypto::Key128 k = crypto::RandomKey128();
  crypto::DbId db_id{};
  crypto::RandomBytes(db_id.data(), db_id.size());
  e.ProvisionKey(MakeProvision(info.pk1, k, db_id));
  e.PreprocessBegin(proto::PreprocessBegin{1});
  proto::PreprocessChunk c;
  c.count = 1;
  c.records.resize(crypto::kEncRecordBytes);
  crypto::SealRecord(k, db_id, crypto::RecordContext::kPreprocess, 0, 0,
                     PlainRecord{42, 4242, 0}, c.records.data());
  e.PreprocessChunk(c);
  e.PreprocessEnd();

  const crypto::EcKey sk2 = crypto::EcKey::Generate();
  const crypto::EcKey other = crypto::EcKey::Generate();
  const proto::Query q = MakeQuery(info.pk1, sk2, 42);
  const proto::QueryResponse r = e.Query(q);
  const Bytes aad = proto::ResponseAad(q.pk2, q.encindex);
  EXPECT_THROW(crypto::EciesDecrypt(other, r.encitem.data(), r.encitem.size(), aad),
               crypto::CryptoError);
  const proto::Query q2 = MakeQuery(info.pk1, sk2, 42);
  EXPECT_THROW(crypto::EciesDecrypt(sk2, r.encitem.data(), r.encitem.size(),
                                    proto::ResponseAad(q2.pk2, q2.encindex)),
               crypto::CryptoError);
  const Bytes item = crypto::EciesDecrypt(sk2, r.encitem.data(), r.encitem.size(), aad);
  const QueryResult got = proto::UnpackResponse(item.data());
  EXPECT_TRUE(got.found);
  EXPECT_EQ(got.data, 4242u);
}

// Figure 2, lines 21-30: more operations than B+max / B-max are split over
// several epochs, and every epoch on the wire holds exactly B+max additions
// and B-max deletions (real ones padded with dummies), all of the same size.
// After the epochs, every operation has been applied.
TEST(PaperFigures, Figure2ExcessIsSplitIntoFullSizeEpochs) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  const uint32_t bp = 16, bm = 4;
  Server server(Config(root, 2000, bp, bm));
  RecordingRelay relay(server.Port());
  Connection oc(relay.Addr());
  Owner owner(Owner::Setup(oc, Trust(root)));
  const auto db = GenerateDatabase(400, 3, /*sequential_indices=*/true);
  owner.Outsource(oc, db);

  std::map<uint64_t, uint64_t> ref;
  for (const auto& r : db) ref[r.index] = r.data;
  // 2 * B+max + 3 additions, then B-max + 1 deletions, in queue order:
  // epochs of 16 | 16 | 3 additions + 4 deletions | 1 deletion.
  for (uint64_t i = 0; i < 2 * bp + 3; ++i) {
    owner.EnqueueAddition(10000 + i, i);
    ref[10000 + i] = i;
  }
  for (uint64_t i = 0; i < bm + 1; ++i) {
    owner.EnqueueDeletion(i);
    ref.erase(i);
  }
  const auto epochs = owner.Flush(oc);
  EXPECT_EQ(epochs.size(), 4u);
  EXPECT_EQ(owner.Pending(), 0u);
  // One more epoch with nothing queued: all dummies, same size on the wire.
  owner.SendEpoch(oc);

  const auto updates = OfType(relay.Up(), proto::Msg::kUpdate);
  ASSERT_EQ(updates.size(), 5u);
  for (const auto& f : updates) {
    const proto::Update u = proto::DecodeUpdate(f.payload);
    EXPECT_EQ(u.num_add, bp);
    EXPECT_EQ(u.num_del, bm);
    EXPECT_EQ(f.payload.size(), updates[0].payload.size());
  }

  Client client("127.0.0.1:" + std::to_string(server.Port()), Trust(root));
  for (uint64_t idx : {uint64_t{0}, uint64_t{4}, uint64_t{5}, uint64_t{399},
                       uint64_t{10000}, uint64_t{10000 + 2 * bp + 2}}) {
    const QueryResult r = client.Query(idx);
    EXPECT_EQ(r.found, ref.count(idx) == 1) << idx;
    if (r.found) EXPECT_EQ(r.data, ref[idx]) << idx;
  }
}

// Figure 3, lines 10-11 and 15-16: a dummy entry runs Addition(dummy-op) or
// Deletion(dummy-op), which changes nothing. An epoch made only of dummies
// leaves every record as it was; only the epoch counter moves.
TEST(PaperFigures, Figure3DummyOperationsChangeNoRecord) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(root));
  const std::string addr = "127.0.0.1:" + std::to_string(server.Port());
  Connection oc(addr);
  Owner owner(Owner::Setup(oc, Trust(root)));
  const auto db = GenerateDatabase(200, 5, /*sequential_indices=*/true);
  owner.Outsource(oc, db);
  Client client(addr, Trust(root));

  const uint64_t before = server.enclave->GetInfo().next_epoch;
  for (int i = 0; i < 3; ++i) owner.SendEpoch(oc);  // nothing queued
  EXPECT_EQ(server.enclave->GetInfo().next_epoch, before + 3);
  for (const auto& r : db) {
    const QueryResult got = client.Query(r.index);
    ASSERT_TRUE(got.found) << r.index;
    ASSERT_EQ(got.data, r.data) << r.index;
  }
  EXPECT_FALSE(client.Query(200).found);
}

// Figure 3: the enclave runs the B+max additions (lines 9-13) before the
// B-max deletions (lines 14-18). An index added and deleted in the same
// epoch is therefore gone afterwards, and a deletion of an existing index
// paired with an addition of a new one leaves the store at the same size.
TEST(PaperFigures, Figure3AdditionsRunBeforeDeletions) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(root, 100, 8, 4));
  const std::string addr = "127.0.0.1:" + std::to_string(server.Port());
  Connection oc(addr);
  Owner owner(Owner::Setup(oc, Trust(root)));
  owner.Outsource(oc, GenerateDatabase(100, 1, /*sequential_indices=*/true));  // full

  owner.EnqueueAddition(5000, 1);  // added, then deleted, in one epoch
  owner.EnqueueDeletion(5000);
  owner.EnqueueAddition(6000, 2);  // full store: fits because 7 is deleted
  owner.EnqueueDeletion(7);
  const auto epochs = owner.Flush(oc);
  EXPECT_EQ(epochs.size(), 1u);

  Client client(addr, Trust(root));
  EXPECT_FALSE(client.Query(5000).found);
  EXPECT_FALSE(client.Query(7).found);
  const QueryResult r = client.Query(6000);
  EXPECT_TRUE(r.found);
  EXPECT_EQ(r.data, 2u);
  EXPECT_EQ(owner.State().keys.size(), 100u);
}
