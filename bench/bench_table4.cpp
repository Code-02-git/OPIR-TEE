// Reproduces Table 4 of the paper: online time per query and server
// throughput |DB| / T_server for OPIR (Figure 1) and Updatable-OPIR
// (Figure 2), plus the preprocessing cost reported in Section 6.
//
// The benchmark plays owner O and client C and drives an opir_server_sgx
// (SGX simulation or hardware) given with --server, over TCP. One size per
// run; scripts/run_table4_sgx.sh starts a fresh server for each size.
//
// Times reported per query:
//   T_server  wall time of the enclave call that served the query, measured
//             by the server's untrusted host around the ECALL. It covers everything the server does
//             for a query except network I/O: the ECALL transition,
//             Dec(sk1, encindex), FindItemTree and Enc(pk2, item). This is
//             the value the throughput column |DB| / T_server uses.
//   enclave   the same work timed inside the enclave (no ECALL transition).
//   E2E       the client's end-to-end latency, including key generation,
//             encryption, the network round trip and decryption.
// The paper does not say which of these its T_server is; we report all
// three and use the host-measured one (the most inclusive server-side time)
// for throughput.

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <numeric>
#include <random>
#include <thread>
#include <unordered_set>

#include "client/client.hpp"
#include "owner/owner.hpp"
#include "common/session.hpp"

using namespace opir;

namespace {

struct Summary {
  double mean = 0, median = 0, p95 = 0, stdev = 0;
};

Summary Summarize(std::vector<double> v) {
  Summary s;
  if (v.empty()) return s;
  std::sort(v.begin(), v.end());
  s.mean = std::accumulate(v.begin(), v.end(), 0.0) / v.size();
  s.median = v[v.size() / 2];
  s.p95 = v[std::min(v.size() - 1, static_cast<size_t>(v.size() * 0.95))];
  double var = 0;
  for (double x : v) var += (x - s.mean) * (x - s.mean);
  s.stdev = std::sqrt(var / v.size());
  return s;
}

struct OnlineResult {
  Summary server;   // T_server: enclave call, host clock
  Summary enclave;  // inside the enclave
  Summary e2e;      // client end to end
  Summary find;     // FindItemTree alone
  uint64_t bytes_up = 0, bytes_down = 0;
};

// Picks a record known to be in the database (and its expected value).
using Picker = std::function<Record(std::mt19937_64&)>;

// `repeats` rounds of `queries` lookups; every answer is checked.
OnlineResult RunQueries(Client& client, const Picker& pick, size_t queries,
                        size_t repeats, uint64_t seed) {
  std::mt19937_64 rng(seed);
  std::vector<double> server, enclave, e2e, find;
  OnlineResult r;
  for (size_t rep = 0; rep < repeats; ++rep) {
    for (size_t q = 0; q < queries; ++q) {
      const Record rec = pick(rng);
      ClientQueryStats st;
      const QueryResult res = client.Query(rec.index, &st);
      if (!res.found || res.data != rec.data) {
        throw std::runtime_error("benchmark query returned a wrong answer");
      }
      server.push_back(st.server_host_sec);
      enclave.push_back(st.server.total_sec);
      e2e.push_back(st.total_sec);
      find.push_back(st.server.find_sec);
      r.bytes_up = st.bytes_up;
      r.bytes_down = st.bytes_down;
    }
  }
  r.server = Summarize(server);
  r.enclave = Summarize(enclave);
  r.e2e = Summarize(e2e);
  r.find = Summarize(find);
  return r;
}

// Aggregate queries per second with `clients` concurrent clients, each on
// its own connection (and so its own server thread). Every client connects
// and verifies the enclave's quote before the clock starts: with real DCAP
// quotes that verification (Intel's QVL, plus collateral fetched from the
// quote provider on first use) can take longer than the lookups themselves,
// while the simulated quote of the SIM build costs almost nothing, so timing
// it would make SIM and HW throughput incomparable.
double RunConcurrent(const std::string& addr, const ServerTrust& trust,
                     const Picker& pick, size_t clients, size_t per_client) {
  std::atomic<int> failures{0};
  std::vector<std::unique_ptr<Client>> conns(clients);
  {
    std::vector<std::thread> setup;
    for (size_t t = 0; t < clients; ++t) {
      setup.emplace_back([&, t] {
        try {
          conns[t] = std::make_unique<Client>(addr, trust);
        } catch (...) {
          ++failures;
        }
      });
    }
    for (auto& th : setup) th.join();
  }
  if (failures) throw std::runtime_error("concurrent benchmark: a client could not attest the server");
  std::vector<std::thread> threads;
  Stopwatch sw;
  for (size_t t = 0; t < clients; ++t) {
    threads.emplace_back([&, t] {
      try {
        Client& c = *conns[t];
        std::mt19937_64 rng(1000 + t);
        for (size_t q = 0; q < per_client; ++q) {
          const Record rec = pick(rng);
          const QueryResult res = c.Query(rec.index);
          if (!res.found || res.data != rec.data) ++failures;
        }
      } catch (...) {
        ++failures;
      }
    });
  }
  for (auto& th : threads) th.join();
  const double sec = sw.Seconds();
  if (failures) throw std::runtime_error("concurrent benchmark: wrong answers");
  return static_cast<double>(clients * per_client) / sec;
}

std::string Human(double bytes) {
  char buf[32];
  if (bytes >= 1e9) std::snprintf(buf, sizeof(buf), "%.2f GB", bytes / 1e9);
  else std::snprintf(buf, sizeof(buf), "%.1f MB", bytes / 1e6);
  return buf;
}

void Usage() {
  std::cerr <<
R"(usage: opir_bench [options]
  --sizes 16,18,20         log2 of the database sizes N_s (default 16,18,20)
  --queries N              queries per repetition (default 100)
  --repeats N              repetitions (default 10, as in the paper)
  --b-plus N --b-minus N   epoch sizes (default 256 and 32 = 2^8 and 2^5)
  --chunk N                preprocessing upload chunk (default 200000)
  --clients N              also measure aggregate queries/s with N concurrent
                           clients, whose lookups the enclave batches
                           (default 8; 0 = skip)
  --csv FILE               append machine-readable rows
  --server H:P <trust anchor>
                           the opir_server_sgx to measure (required; fresh,
                           not yet set up; runs a single size)
)" << kTrustUsage;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    Args args(argc, argv);
    if (args.Has("help")) {
      Usage();
      return 0;
    }
    const auto sizes = ParseU64List(args.Get("sizes", "16,18,20"));
    const size_t queries = args.GetU64("queries", 100);
    const size_t repeats = args.GetU64("repeats", 10);
    const size_t clients = args.GetU64("clients", 8);
    const UpdateParams up{args.GetU32("b-plus", 256),
                          args.GetU32("b-minus", 32)};
    if (!args.Has("server")) {
      Usage();
      throw std::invalid_argument(
          "--server is required: start opir_server_sgx (SIM or HW) first, "
          "or use scripts/run_table4_sgx.sh");
    }
    if (sizes.size() != 1) {
      throw std::invalid_argument("--server runs exactly one size");
    }

    std::ofstream csv;
    if (args.Has("csv")) {
      const bool fresh = !std::ifstream(args.Get("csv")).good();
      csv.open(args.Get("csv"), std::ios::app);
      if (fresh) {
        csv << "protocol,map,log2_n,n,db_bytes,t_server_mean_s,t_server_median_s,"
               "t_server_p95_s,throughput_gbps,enclave_mean_s,e2e_mean_s,"
               "e2e_median_s,find_mean_s,shards,preprocess_s,shuffle_s,"
               "initialize_s,create_tree_s,update_epoch_s,bytes_up,bytes_down,"
               "concurrent_clients,concurrent_qps\n";
      }
    }

    // Comm(KB): bytes of one query and its answer on the wire (Table 3's
    // "Comm." column), 1 KB = 1024 B; the CSV has bytes_up and bytes_down.
    std::printf("%-16s %-5s %10s %12s %10s %12s %12s %10s %9s\n", "Protocol", "Elem",
                "DB size", "T_server(s)", "Thr(GB/s)", "Enclave(s)", "E2E med(s)",
                "Find(s)", "Comm(KB)");
    for (uint64_t logn : sizes) {
      const uint64_t n = 1ULL << logn;
      const double db_bytes = static_cast<double>(n) * kRecordBytes;

      const std::string addr = args.Require("server");
      const ServerTrust trust = TrustFromArgs(args);

      // ---- Setup and preprocessing (Figure 1) ----
      Connection oc(addr);
      Owner owner(Owner::Setup(oc, trust));
      const auto db = GenerateDatabase(n, 1000 + logn);
      Stopwatch pre;
      const PreprocessStats ps =
          owner.Outsource(oc, db, args.GetU64("chunk", 200000));
      const double pre_e2e = pre.Seconds();
      std::fprintf(stderr,
                   "[N=2^%llu] preprocessing: %.2f s end to end; enclave %.2f s "
                   "(decrypt %.2f, OblivShuffleDB %.2f, InitializeDB %.2f, "
                   "CreateTree %.2f); shards=%u; untrusted %s\n",
                   static_cast<unsigned long long>(logn), pre_e2e, ps.total_sec,
                   ps.decrypt_sec, ps.shuffle_sec, ps.initialize_sec,
                   ps.create_tree_sec, ps.shards,
                   Human(static_cast<double>(ps.untrusted_bytes)).c_str());

      // ---- Online phase, static OPIR ----
      const Picker from_db = [&db](std::mt19937_64& rng) {
        return db[rng() % db.size()];
      };
      Client client(addr, trust);
      // Warm-up (connection, caches).
      RunQueries(client, from_db, std::min<size_t>(queries, 20), 1, 7);
      const OnlineResult base = RunQueries(client, from_db, queries, repeats, 1);
      double base_qps = 0;
      if (clients > 0) {
        base_qps = RunConcurrent(addr, trust, from_db, clients,
                                 std::max<size_t>(queries, 1));
      }

      // ---- Updatable OPIR: one epoch of B+max additions, B-max deletions --
      // The records after the epoch are db[b_minus..] plus `added`; they are
      // sampled in place instead of copying the database (which would double
      // the owner's memory at 2^30).
      std::mt19937_64 rng(99 + logn);
      std::vector<Record> added;
      std::unordered_set<uint64_t> added_idx;
      for (uint32_t i = 0; i < up.b_plus_max; ++i) {
        Record r{rng(), rng()};
        while (r.index == ~0ULL || owner.Contains(r.index) || added_idx.count(r.index)) {
          r.index = rng();
        }
        owner.EnqueueAddition(r.index, r.data);
        added.push_back(r);
        added_idx.insert(r.index);
      }
      const size_t deleted = std::min<size_t>(up.b_minus_max, db.size());
      for (size_t i = 0; i < deleted; ++i) owner.EnqueueDeletion(db[i].index);
      const auto epochs = owner.Flush(oc);
      double epoch_sec = 0;
      for (const auto& e : epochs) epoch_sec += e.total_sec;
      std::fprintf(stderr,
                   "[N=2^%llu] update: %zu epoch(s), enclave %.3f s "
                   "(%u additions, %u deletions)\n",
                   static_cast<unsigned long long>(logn), epochs.size(),
                   epoch_sec, up.b_plus_max, up.b_minus_max);
      const size_t remaining = db.size() - deleted;
      const Picker after_update = [&](std::mt19937_64& r) {
        const uint64_t i = r() % (remaining + added.size());
        return i < remaining ? db[deleted + i] : added[i - remaining];
      };
      const OnlineResult upd = RunQueries(client, after_update, queries, repeats, 2);
      // Deleted records must be gone.
      for (size_t i = 0; i < std::min<size_t>(deleted, 8); ++i) {
        if (client.Query(db[i].index).found) {
          throw std::runtime_error("deleted record still found");
        }
      }
      double upd_qps = 0;
      if (clients > 0) {
        upd_qps = RunConcurrent(addr, trust, after_update, clients,
                                std::max<size_t>(queries, 1));
      }

      auto row = [&](const char* name, const OnlineResult& r, double qps) {
        const double thr = db_bytes / r.server.mean / 1e9;
        std::printf("%-16s %-5s %10s %12.5f %10.2f %12.5f %12.5f %10.5f %9.2f\n", name,
                    "16-B", Human(db_bytes).c_str(), r.server.mean, thr,
                    r.enclave.mean, r.e2e.median, r.find.mean,
                    static_cast<double>(r.bytes_up + r.bytes_down) / 1024.0);
        if (qps > 0) {
          std::printf("%-16s %zu concurrent clients: %.1f queries/s\n", "", clients,
                      qps);
        }
        if (csv.is_open()) {
          csv << name << "," << MapKindName(MapKind::kOMap) << "," << logn << "," << n << ","
              << static_cast<uint64_t>(db_bytes) << "," << r.server.mean << ","
              << r.server.median << "," << r.server.p95 << "," << thr << ","
              << r.enclave.mean << "," << r.e2e.mean << "," << r.e2e.median << ","
              << r.find.mean << "," << ps.shards << "," << ps.total_sec << ","
              << ps.shuffle_sec << "," << ps.initialize_sec << ","
              << ps.create_tree_sec << "," << epoch_sec << "," << r.bytes_up << ","
              << r.bytes_down << "," << clients << "," << qps << "\n";
        }
      };
      std::printf("-- Dataset size N_s = 2^%llu --\n",
                  static_cast<unsigned long long>(logn));
      row("OPIR", base, base_qps);
      row("Updatable-OPIR", upd, upd_qps);
      std::fflush(stdout);
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "opir_bench: " << e.what() << "\n";
    return 1;
  }
}
