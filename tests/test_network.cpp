// End to end over TCP: server S (Host + Enclave), owner O and client C talk
// only through sockets (attestation-based setup, Section 3.3).

#include <gtest/gtest.h>

#include <filesystem>
#include <map>
#include <random>
#include <thread>

#include "client/client.hpp"
#include "owner/owner.hpp"
#include "server/host.hpp"

using namespace opir;

namespace {

struct Server {
  std::unique_ptr<Enclave> enclave;
  std::unique_ptr<Host> host;
  explicit Server(const EnclaveConfig& cfg, const HostOptions& opts = {}) {
    enclave = std::make_unique<Enclave>(cfg);
    host = std::make_unique<Host>(*enclave, "127.0.0.1", 0, opts);
    host->Start();
  }
  ~Server() { host->Stop(); }
  std::string Addr() const { return "127.0.0.1:" + std::to_string(host->Port()); }
};

// threads = OpenMP workers for the batched map; 1 and 4 give 2 shards, 8
// gives 4.
EnclaveConfig Config(uint32_t threads, const crypto::EcKey& root) {
  EnclaveConfig cfg;
  cfg.capacity = 3000;
  cfg.update = UpdateParams{32, 8};
  cfg.threads = threads;
  cfg.enclave_cache_bytes = 1ULL << 20;
  cfg.attestation_root_der = root.PrivateDer();
  return cfg;
}

// What O and C trust: the (simulated) attestation root.
ServerTrust Trust(const crypto::EcKey& root) {
  ServerTrust t;
  t.attestation_root = root.Public();
  return t;
}

class EndToEnd : public ::testing::TestWithParam<uint32_t> {};

}  // namespace

TEST_P(EndToEnd, AttestationModeRandomWorkload) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(GetParam(), root));
  const ServerTrust trust = Trust(root);

  // Setup + preprocessing (owner).
  Connection oc(server.Addr());
  Owner owner(Owner::Setup(oc, trust));
  const auto db = GenerateDatabase(2000, 11);
  const PreprocessStats ps = owner.Outsource(oc, db, 700);  // 3 chunks
  EXPECT_EQ(ps.num_records, 2000u);
  std::map<uint64_t, uint64_t> ref;
  for (const auto& r : db) ref[r.index] = r.data;

  // Online phase (client).
  Client client(server.Addr(), trust);
  std::mt19937_64 rng(5);
  for (int i = 0; i < 40; ++i) {
    const uint64_t idx = (i % 2) ? db[rng() % db.size()].index : rng();
    ClientQueryStats st;
    const QueryResult r = client.Query(idx, &st);
    ASSERT_EQ(r.found, ref.count(idx) == 1) << idx;
    if (r.found) ASSERT_EQ(r.data, ref[idx]);
    EXPECT_EQ(st.bytes_up, 8 + 65 + 4 + proto::kQueryCtBytes);
  }

  // Three update rounds with more operations than fit in one epoch.
  for (int round = 0; round < 3; ++round) {
    for (int j = 0; j < 50; ++j) {
      const uint64_t idx = rng() % 5000;
      const uint64_t val = rng();
      owner.EnqueueAddition(idx, val);
      ref[idx] = val;
    }
    for (int j = 0; j < 12; ++j) {
      auto it = ref.begin();
      std::advance(it, rng() % ref.size());
      owner.EnqueueDeletion(it->first);
      ref.erase(it);
    }
    const auto epochs = owner.Flush(oc);
    EXPECT_GE(epochs.size(), 2u);  // 50 additions > B+max = 32
    EXPECT_EQ(owner.Pending(), 0u);
  }
  EXPECT_EQ(owner.State().keys.size(), ref.size());

  for (int i = 0; i < 60; ++i) {
    uint64_t idx;
    if (i % 3 == 0) {
      auto it = ref.begin();
      std::advance(it, rng() % ref.size());
      idx = it->first;
    } else {
      idx = rng() % 5000;
    }
    const QueryResult r = client.Query(idx);
    ASSERT_EQ(r.found, ref.count(idx) == 1) << idx;
    if (r.found) ASSERT_EQ(r.data, ref[idx]) << idx;
  }
}

TEST_P(EndToEnd, ConcurrentClients) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(GetParam(), root));
  const ServerTrust trust = Trust(root);
  Connection oc(server.Addr());
  Owner owner(Owner::Setup(oc, trust));
  const auto db = GenerateDatabase(500, 2, /*sequential_indices=*/true);
  owner.Outsource(oc, db);

  // 12 clients at once: their lookups are group-committed into FindBatch
  // calls of several queries each.
  const int kClients = 12;
  std::atomic<int> failures{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kClients; ++t) {
    threads.emplace_back([&, t] {
      try {
        Client c(server.Addr(), trust);
        for (uint64_t i = t; i < 500; i += kClients) {
          const QueryResult r = c.Query(i);
          if (!r.found || r.data != db[i].data) ++failures;
        }
      } catch (...) {
        ++failures;
      }
    });
  }
  for (auto& th : threads) th.join();
  EXPECT_EQ(failures.load(), 0);
}

INSTANTIATE_TEST_SUITE_P(Backends, EndToEnd,
                         ::testing::Values(1u, 8u),
                         [](const auto& info) {
                           return "threads" + std::to_string(info.param);
                         });

// A crash or lost reply after O sent an epoch must not desynchronise O and S:
// the in-flight epoch recorded in O's state is committed if S applied it and
// resent otherwise.
TEST(EndToEndSetup, OwnerRecoversFromLostUpdateAcknowledgement) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(4, root));
  const ServerTrust trust = Trust(root);
  Connection oc(server.Addr());
  Owner owner(Owner::Setup(oc, trust));
  owner.Outsource(oc, GenerateDatabase(100, 3, /*sequential_indices=*/true));
  owner.EnqueueAddition(1000, 1);
  owner.EnqueueDeletion(5);
  owner.EnqueueAddition(1001, 2);

  // Snapshot as it reaches disk just before the epoch is sent.
  OwnerState before_ack;
  owner.SendEpoch(oc, [&] {
    if (owner.State().inflight_epoch != 0) before_ack = owner.State();
  });
  ASSERT_EQ(before_ack.inflight_epoch, 1u);
  const OwnerState acked = owner.State();
  EXPECT_EQ(acked.next_epoch, 2u);
  EXPECT_EQ(acked.inflight_epoch, 0u);

  // Case 1: S applied the epoch; O restarts from the pre-ack snapshot. It
  // must commit without sending the epoch a second time.
  Owner restarted(OwnerState::Parse(before_ack.Serialize()));
  restarted.EnqueueAddition(2000, 3);  // queued after the crash
  const UpdateStats st = restarted.SendEpoch(oc);
  EXPECT_EQ(st.epoch, 1u);
  EXPECT_EQ(restarted.State().next_epoch, 2u);
  EXPECT_EQ(restarted.State().keys, acked.keys);
  ASSERT_EQ(restarted.Pending(), 1u);  // only the op queued after the crash
  restarted.Flush(oc);
  EXPECT_EQ(server.enclave->GetInfo().next_epoch, 3u);

  Client c(server.Addr(), trust);
  EXPECT_TRUE(c.Query(1000).found);
  EXPECT_TRUE(c.Query(1001).found);
  EXPECT_TRUE(c.Query(2000).found);
  EXPECT_FALSE(c.Query(5).found);

  // Case 2: an epoch marked in flight that S never received is resent.
  OwnerState never_sent = restarted.State();
  never_sent.pending.push_back(PendingOp{false, 6, 0});
  never_sent.inflight_epoch = never_sent.next_epoch;
  never_sent.inflight_ops = 1;
  Owner o2(std::move(never_sent));
  o2.Flush(oc);
  EXPECT_EQ(server.enclave->GetInfo().next_epoch, 4u);
  EXPECT_FALSE(c.Query(6).found);

  // A state file that is behind S (e.g. an old copy) is refused.
  Owner stale(OwnerState::Parse(acked.Serialize()));
  stale.EnqueueAddition(3000, 1);
  EXPECT_THROW(stale.SendEpoch(oc), OwnerError);
}

TEST(EndToEndSetup, WrongAttestationRootIsRejected) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(4, root));
  ServerTrust trust = Trust(root);
  trust.attestation_root = crypto::EcKey::Generate().Public();
  Connection oc(server.Addr());
  EXPECT_THROW(Owner::Setup(oc, trust), std::runtime_error);
  EXPECT_THROW(Client(server.Addr(), trust), std::runtime_error);
  // Expected parameters that differ from what the enclave attests.
  trust = Trust(root);
  trust.expected_params = attest::EnclaveParams{3000, UpdateParams{1, 1},
                                                MapKind::kOMap, 2};
  EXPECT_THROW(Client(server.Addr(), trust), std::runtime_error);
  trust = Trust(root);
  trust.expect_capacity = 4000;
  EXPECT_THROW(Client(server.Addr(), trust), std::runtime_error);
  trust = Trust(root);
  trust.expect_b_plus = 32;
  trust.expect_b_minus = 8;
  trust.expect_capacity = 3000;
  trust.expect_shards = server.enclave->GetInfo().params.shards;
  EXPECT_NO_THROW(Client(server.Addr(), trust));
}

TEST(EndToEndSetup, SetupPersistsKeyFirstAndCanBeResumed) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  Server server(Config(4, root));
  Connection oc(server.Addr());

  // k is persisted before it is sent; a lost acknowledgement is completed by
  // sending the same k again.
  OwnerState saved;
  Owner owner(Owner::Setup(oc, Trust(root),
                           [&](const OwnerState& s) { saved = s; }));
  EXPECT_EQ(saved.k, owner.State().k);
  EXPECT_TRUE(server.enclave->GetInfo().key_provisioned);
  EXPECT_NO_THROW(Owner::Provision(oc, saved));
  // A fresh setup against the provisioned enclave is refused (the enclave
  // keeps the first k).
  EXPECT_THROW(Owner::Setup(oc, Trust(root)), OwnerError);

  owner.Outsource(oc, {{10, 100}, {20, 200}});
  Client c(server.Addr(), Trust(root));
  EXPECT_EQ(c.Query(20).data, 200u);
  EXPECT_FALSE(c.Query(30).found);
}
TEST(EndToEndSetup, FullStoreAcceptsAnAdditionPairedWithALaterDeletion) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  EnclaveConfig cfg = Config(4, root);
  cfg.capacity = 20;
  cfg.update = UpdateParams{4, 2};
  Server server(cfg);
  Connection oc(server.Addr());
  Owner owner(Owner::Setup(oc, Trust(root)));
  owner.Outsource(oc, GenerateDatabase(20, 1, /*sequential_indices=*/true));

  // The store is full. An addition queued before the deletion that makes
  // room for it goes in the same epoch (the map holds the B+max additions
  // that precede an epoch's deletions).
  owner.EnqueueAddition(100, 7);
  owner.EnqueueDeletion(3);
  const auto epochs = owner.Flush(oc);
  EXPECT_EQ(epochs.size(), 1u);
  EXPECT_EQ(owner.State().keys.size(), 20u);
  Client c(server.Addr(), Trust(root));
  EXPECT_EQ(c.Query(100).data, 7u);
  EXPECT_FALSE(c.Query(3).found);

  // Nothing frees room for this one: refused by the owner, nothing sent.
  owner.EnqueueAddition(101, 1);
  EXPECT_THROW(owner.Flush(oc), OwnerError);
  EXPECT_EQ(server.enclave->GetInfo().next_epoch, 2u);
  // Queue the deletion and the stuck addition goes through.
  owner.EnqueueDeletion(4);
  owner.Flush(oc);
  EXPECT_TRUE(c.Query(101).found);
  EXPECT_FALSE(c.Query(4).found);
}

TEST(EndToEndSetup, HostRefusesConnectionsBeyondItsLimit) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  HostOptions opts;
  opts.max_connections = 2;
  Server server(Config(4, root), opts);
  auto a = std::make_unique<Connection>(server.Addr());
  auto b = std::make_unique<Connection>(server.Addr());
  EXPECT_NO_THROW(a->GetInfo());
  EXPECT_NO_THROW(b->GetInfo());
  // The third gets "server busy".
  EXPECT_THROW(Connection(server.Addr()).GetInfo(), std::runtime_error);
  // Closing one frees its slot.
  a.reset();
  for (int i = 0; i < 100 && server.host->ActiveConnections() > 1; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_NO_THROW(Connection(server.Addr()).GetInfo());
}

TEST(EndToEndSetup, InflightLimitQueuesRequestsInTheHost) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  HostOptions opts;
  opts.max_inflight = 1;  // every request enters the enclave alone
  Server server(Config(4, root), opts);
  Connection oc(server.Addr());
  Owner owner(Owner::Setup(oc, Trust(root)));
  const auto db = GenerateDatabase(200, 9, /*sequential_indices=*/true);
  owner.Outsource(oc, db);
  std::atomic<int> failures{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 6; ++t) {
    threads.emplace_back([&, t] {
      try {
        Client c(server.Addr(), Trust(root));
        for (uint64_t i = t; i < 200; i += 6) {
          if (c.Query(i).data != db[i].data) ++failures;
        }
      } catch (...) {
        ++failures;
      }
    });
  }
  for (auto& th : threads) th.join();
  EXPECT_EQ(failures.load(), 0);
}

TEST(KeyFiles, RoundTripWithOwnerOnlyPermissions) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("opir_keys_" + std::to_string(std::random_device{}()));
  std::filesystem::create_directories(dir);
  const crypto::EcKey k = GenerateKeyPairFiles(dir.string(), "attest_root");
  EXPECT_EQ(ReadPrivateKeyFile((dir / "attest_root.key").string()).Public(), k.Public());
  EXPECT_EQ(ReadPublicKeyFile((dir / "attest_root.pub").string()), k.Public());
#ifndef _WIN32
  const auto perms = std::filesystem::status(dir / "attest_root.key").permissions();
  EXPECT_EQ(perms & (std::filesystem::perms::group_all | std::filesystem::perms::others_all),
            std::filesystem::perms::none);
#endif
  std::filesystem::remove_all(dir);
}


// Table 3's "Comm." column and Appendix A.3: a query costs the same bytes on
// the wire whatever the index (present, absent, largest) and whatever the
// database size. Up: one encrypted index with the client's fresh pk2
// (Figure 4, lines 3-5); down: one fixed-size encrypted item (line 10).
TEST(EndToEndSetup, QueryCommunicationDoesNotDependOnIndexOrDatabaseSize) {
  const crypto::EcKey root = crypto::EcKey::Generate();
  uint64_t up = 0, down = 0;
  for (uint64_t n : {256ULL, 8192ULL}) {
    EnclaveConfig cfg = Config(2, root);
    cfg.capacity = n + 64;
    Server server(cfg);
    Connection oc(server.Addr());
    Owner owner(Owner::Setup(oc, Trust(root)));
    const auto db = GenerateDatabase(n, 3, /*sequential_indices=*/true);
    owner.Outsource(oc, db);
    Client client(server.Addr(), Trust(root));
    for (uint64_t idx : {uint64_t{0}, uint64_t{n - 1}, uint64_t{n + 5}, uint64_t{~0ULL - 1}}) {
      ClientQueryStats st;
      const QueryResult r = client.Query(idx, &st);
      EXPECT_EQ(r.found, idx < n) << "n=" << n << ", index " << idx;
      if (up == 0) {
        up = st.bytes_up;
        down = st.bytes_down;
      }
      EXPECT_EQ(st.bytes_up, up) << "n=" << n << ", index " << idx;
      EXPECT_EQ(st.bytes_down, down) << "n=" << n << ", index " << idx;
    }
  }
  // Frame header, pk2, length prefix and the ECIES ciphertext of the index.
  EXPECT_EQ(up, 8 + 65 + 4 + proto::kQueryCtBytes);
  EXPECT_GT(down, proto::kResponseCtBytes);
  RecordProperty("bytes_per_query", std::to_string(up + down));
}
