#include <omp.h>

#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <vector>

#include "opir_protocol.hpp"

using namespace opir;

namespace {

inline DBRecord ExpectedRecordAt(size_t i) {
  uint64_t k = static_cast<uint64_t>(i) + 1ULL;
  uint64_t v = (k * 0x9e3779b97f4a7c15ULL) ^ 0xA5A5A5A55A5A5A5AULL;
  return {k, v};
}

struct BenchRow {
  std::string label;
  size_t num_items = 0;
  double db_mb = 0.0;
  double preprocess_shuffle_sec = 0.0;
  double preprocess_tree_sec = 0.0;
  double preprocess_total_sec = 0.0;
  double update_total_sec = 0.0;
  double online_decrypt_traverse_sec = 0.0;
  double online_encrypt_sec = 0.0;
  double online_total_sec = 0.0;
  double throughput_gbps = 0.0;
  size_t query_bytes = 0;
  size_t response_bytes = 0;
  bool verified = false;
};

void RunBenchmarkForSize(int log_n, int repeats, bool run_updatable,
                         uint32_t shard_count, uint64_t cache_bytes,
                         uint64_t shuffle_heap_bytes,
                         std::vector<BenchRow>& rows) {
  const size_t n = 1ULL << log_n;
  const double db_bytes = static_cast<double>(n) * 16.0;  // 16-byte (64,64)-bit tuples
  const double db_mb = db_bytes / 1e6;
  const double db_gb = db_bytes / 1e9;

  std::cout << "\n============================================================\n";
  std::cout << "Dataset N_s = 2^" << log_n << " (" << n << " items, "
            << std::fixed << std::setprecision(2) << db_mb << " MB)\n";
  std::cout << "Generating (64, 64)-bit database..." << std::flush;

  // Paper Section 6 updatable OPIR parameters: 2^8 additions and 2^5 deletions.
  PublicUpdateParams up_params{/*b_plus_max=*/256, /*b_minus_max=*/32};

  AttestationAuthority auth;
  ServerEnclave server(up_params, cache_bytes, shuffle_heap_bytes, shard_count);
  auto quote = server.GetAttestationQuote(auth);

  DatabaseOwner owner(up_params);
  PkeCiphertext enck;
  std::vector<EncryptedRecord> enc_db;
  {
    std::vector<DBRecord> db(n);
#pragma omp parallel for schedule(static)
    for (int64_t i = 0; i < static_cast<int64_t>(n); ++i) {
      db[static_cast<size_t>(i)] = ExpectedRecordAt(static_cast<size_t>(i));
    }
    std::cout << " done.\n";

    std::cout << "Owner EncryptDB_k & remote attestation..." << std::flush;
    owner.SetupAndEncryptDB(db, quote, auth, ServerEnclave::ExpectedMeasurement(),
                            enck, enc_db);
    std::cout << " done.\n";
  }  // Free plaintext db before PreProcessDB to minimize peak RAM at 2^28 / 2^30.

  std::cout << "Server PreProcessDB (OblivShuffleDB + InitializeDB + CreateTree, "
            << "shards=" << server.ShardCount() << ")..." << std::flush;
  const size_t cap = n + up_params.b_plus_max * 2ULL;
  auto pp = server.PreProcessDB(enck, std::move(enc_db), cap);
  std::cout << " done in " << std::setprecision(3)
            << pp.total_server_preprocess_sec << " s "
            << "(shuffle=" << pp.obl_shuffle_sec
            << " s, tree=" << pp.init_and_create_tree_sec
            << " s, backend=" << std::setprecision(1)
            << (static_cast<double>(pp.backend_allocated_bytes) / (1024.0 * 1024.0))
            << " MiB)\n";

  Client client(server.GetPublicKey());
  std::mt19937_64 rng(20261201ULL + static_cast<uint64_t>(log_n));

  auto run_online_queries = [&](size_t start_pos, size_t end_pos, BenchRow& row) {
    double sum_dec_trav = 0.0;
    double sum_enc = 0.0;
    double sum_total = 0.0;
    bool all_ok = true;
    const size_t span = end_pos - start_pos;

    for (int r = 0; r < repeats; ++r) {
      size_t pos = start_pos + (rng() % span);
      DBRecord expected = ExpectedRecordAt(pos);

      auto encindex = client.PrepareQuery(expected.index);
      QueryMetrics qm;
      auto encitem =
          server.ExecuteQuery(encindex, client.SessionPublicKey(), &qm);
      auto resp = client.DecodeResponse(encitem);

      if (resp.found != 1 || resp.index != expected.index ||
          resp.data != expected.data) {
        all_ok = false;
      }
      sum_dec_trav += (qm.server_decrypt_index_sec + qm.server_find_item_sec);
      sum_enc += qm.server_encrypt_resp_sec;
      sum_total += qm.server_total_sec;
      row.query_bytes = qm.query_bytes;
      row.response_bytes = qm.response_bytes;
    }

    row.online_decrypt_traverse_sec = sum_dec_trav / repeats;
    row.online_encrypt_sec = sum_enc / repeats;
    row.online_total_sec = sum_total / repeats;
    row.throughput_gbps =
        (row.online_total_sec > 0.0) ? (db_gb / row.online_total_sec) : 0.0;
    row.verified = all_ok;
  };

  BenchRow base_row;
  base_row.label = "Our OPIR";
  base_row.num_items = n;
  base_row.db_mb = db_mb;
  base_row.preprocess_shuffle_sec = pp.obl_shuffle_sec;
  base_row.preprocess_tree_sec = pp.init_and_create_tree_sec;
  base_row.preprocess_total_sec = pp.total_server_preprocess_sec;
  run_online_queries(0, n, base_row);
  rows.push_back(base_row);

  if (run_updatable) {
    std::vector<DBRecord> adds;
    adds.reserve(256);
    for (size_t i = 0; i < 256; ++i) {
      uint64_t k = static_cast<uint64_t>(n) + 1000ULL + i;
      uint64_t v = (k * 0x9e3779b97f4a7c15ULL) ^ 0x5555555555555555ULL;
      adds.push_back({k, v});
    }
    std::vector<uint64_t> dels;
    dels.reserve(32);
    for (size_t i = 0; i < 32; ++i) {
      dels.push_back(ExpectedRecordAt(i).index);
    }

    std::vector<EncryptedRecord> enc_adds, enc_dels;
    size_t real_a = 0, real_d = 0;
    owner.PrepareEpochUpdate(adds, dels, enc_adds, enc_dels, real_a, real_d);
    std::cout << "Server Update (2^8=" << real_a << " additions, 2^5="
              << real_d << " deletions)..." << std::flush;
    auto um = server.Update(enc_adds, enc_dels);
    std::cout << " done in " << std::setprecision(3)
              << um.total_server_update_sec << " s\n";

    bool update_ok = true;
    for (size_t i = 0; i < 8; ++i) {
      auto resp_del = client.DecodeResponse(server.ExecuteQuery(
          client.PrepareQuery(dels[i]), client.SessionPublicKey()));
      if (resp_del.found != 0) {
        update_ok = false;
      }
      auto resp_add = client.DecodeResponse(server.ExecuteQuery(
          client.PrepareQuery(adds[i].index), client.SessionPublicKey()));
      if (resp_add.found != 1 || resp_add.data != adds[i].data) {
        update_ok = false;
      }
    }

    BenchRow upd_row;
    upd_row.label = "Our Updatable-OPIR";
    upd_row.num_items = n;
    upd_row.db_mb = db_mb;
    upd_row.preprocess_shuffle_sec = pp.obl_shuffle_sec;
    upd_row.preprocess_tree_sec = pp.init_and_create_tree_sec;
    upd_row.preprocess_total_sec =
        pp.total_server_preprocess_sec + um.total_server_update_sec;
    upd_row.update_total_sec = um.total_server_update_sec;

    run_online_queries(32, n, upd_row);
    upd_row.verified = upd_row.verified && update_ok;
    rows.push_back(upd_row);
  }
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<int> log_sizes = {20};
  int repeats = 10;  // Footnote 6: each experiment repeated 10 times.
  bool run_updatable = true;
  uint32_t shard_count = 0;
  uint64_t cache_bytes = (128ULL << 20);
  uint64_t shuffle_heap_bytes = (64ULL << 20);

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--sizes" && i + 1 < argc) {
      log_sizes.clear();
      std::string s = argv[++i];
      size_t start = 0;
      while (start < s.size()) {
        size_t comma = s.find(',', start);
        std::string tok = (comma == std::string::npos)
                              ? s.substr(start)
                              : s.substr(start, comma - start);
        log_sizes.push_back(std::stoi(tok));
        if (comma == std::string::npos) break;
        start = comma + 1;
      }
    } else if (arg == "--repeats" && i + 1 < argc) {
      repeats = std::stoi(argv[++i]);
    } else if (arg == "--shards" && i + 1 < argc) {
      shard_count = static_cast<uint32_t>(std::stoul(argv[++i]));
    } else if (arg == "--cache-mb" && i + 1 < argc) {
      cache_bytes = std::stoull(argv[++i]) << 20;
    } else if (arg == "--shuffle-mb" && i + 1 < argc) {
      shuffle_heap_bytes = std::stoull(argv[++i]) << 20;
    } else if (arg == "--no-updatable") {
      run_updatable = false;
    }
  }

  std::cout << "OPIR + Updatable-OPIR Benchmark (OpenMP max threads: "
            << omp_get_max_threads() << ", repeats=" << repeats
            << ", cache=" << (cache_bytes >> 20) << " MiB"
            << ", shuffle_heap=" << (shuffle_heap_bytes >> 20) << " MiB)\n";

  std::vector<BenchRow> rows;
  for (int lg : log_sizes) {
    RunBenchmarkForSize(lg, repeats, run_updatable, shard_count, cache_bytes,
                        shuffle_heap_bytes, rows);
  }

  std::cout << "\n==================== TABLE 4 SUMMARY ====================\n";
  std::cout << std::left << std::setw(20) << "Protocol" << std::right
            << std::setw(10) << "N_s" << std::setw(11) << "DB(MB)"
            << std::setw(12) << "Preproc(s)" << std::setw(11) << "Update(s)"
            << std::setw(13) << "Dec+Trav(ms)" << std::setw(10) << "Enc(ms)"
            << std::setw(12) << "Online(s)" << std::setw(12) << "Tput(GB/s)"
            << std::setw(9) << "Query(B)" << std::setw(9) << "Resp(B)"
            << std::setw(6) << "OK\n";
  for (const auto& r : rows) {
    std::cout << std::left << std::setw(20) << r.label << std::right
              << std::setw(10) << r.num_items << std::setw(11) << std::fixed
              << std::setprecision(2) << r.db_mb << std::setw(12)
              << std::setprecision(3) << r.preprocess_total_sec << std::setw(11)
              << std::setprecision(3) << r.update_total_sec << std::setw(13)
              << std::setprecision(3) << (r.online_decrypt_traverse_sec * 1e3)
              << std::setw(10) << std::setprecision(3)
              << (r.online_encrypt_sec * 1e3) << std::setw(12)
              << std::setprecision(6) << r.online_total_sec << std::setw(12)
              << std::setprecision(3) << r.throughput_gbps << std::setw(9)
              << r.query_bytes << std::setw(9) << r.response_bytes
              << std::setw(6) << (r.verified ? "YES" : "NO") << "\n";
  }

  return 0;
}
