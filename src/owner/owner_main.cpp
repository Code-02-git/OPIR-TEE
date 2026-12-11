// opir_owner: database owner O.

#include <cstdio>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

#include "owner/owner.hpp"

using namespace opir;

static void Usage() {
  std::cerr <<
R"(usage: opir_owner <command> [options]

commands:
  setup      --server H:P --state FILE <trust anchor>
             Verify the enclave by remote attestation, choose k, save it to
             FILE, and provision it as enck = Enc(pk1, k). If FILE exists
             from an interrupted setup, the same k is sent again (the
             enclave accepts a repeat).
  outsource  --server H:P --state FILE (--db FILE.csv | --generate N [--seed S])
             [--chunk 200000]
             Encrypt DB under k and upload it (preprocessing).
  add        --state FILE (--index I --data D | --file FILE.csv)
  delete     --state FILE (--index I | --file FILE.csv)
             Queue updates locally. Nothing is sent.
  flush      --server H:P --state FILE [--max-epochs N]
             Send epochs until the queue is empty.
  epoch      --server H:P --state FILE
             Send exactly one epoch (all dummies if the queue is empty).
  status     --state FILE

CSV files hold one "index,data" per line; for delete only the index is used.

)" << kTrustUsage;
}

namespace {

void PrintUpdate(const UpdateStats& s) {
  std::printf("epoch %llu applied: total %.4f s (decrypt %.4f, shuffle %.4f, "
              "additions %.4f, deletions %.4f)\n",
              static_cast<unsigned long long>(s.epoch), s.total_sec,
              s.decrypt_sec, s.shuffle_sec, s.addition_sec, s.deletion_sec);
}

// Later commands pin the enclave key k was provisioned to (its attestation
// was verified by setup) and the attested parameters.
ServerTrust PinnedTrust(const OwnerState& st) {
  ServerTrust t;
  t.pinned_pk1 = st.pk1;
  t.expected_params = st.params;
  return t;
}

void CheckServer(Connection& conn, const OwnerState& st) {
  VerifyServer(conn.GetInfo(), PinnedTrust(st));
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  const std::string cmd = argv[1];
  try {
    Args args(argc - 1, argv + 1);
    if (cmd == "help" || cmd == "--help") {
      Usage();
      return 0;
    }
    const std::string state_path = args.Require("state");

    if (cmd == "setup") {
      Connection conn(args.Require("server"));
      OwnerState st;
      if (std::filesystem::exists(state_path)) {
        // Resume: k is already on disk; the enclave it was meant for must
        // still be the one serving (same pk1 and parameters).
        st = OwnerState::Load(state_path);
        if (st.outsourced) {
          throw std::runtime_error(state_path +
                                   " belongs to a completed setup; use a new "
                                   "state file for a new enclave");
        }

        CheckServer(conn, st);
        Owner::Provision(conn, st);
        std::printf("resumed setup from %s\n", state_path.c_str());
      } else {
        st = Owner::Setup(conn, TrustFromArgs(args),
                          [&](const OwnerState& s) { s.Save(state_path); });
      }
      std::printf("enclave verified; key provisioned. capacity=%llu B+max=%u "
                  "B-max=%u map=%s shards=%u\nstate written to %s\n",
                  static_cast<unsigned long long>(st.params.capacity),
                  st.params.update.b_plus_max, st.params.update.b_minus_max,
                  MapKindName(st.params.map_kind).c_str(),
                  st.params.shards, state_path.c_str());
      return 0;
    }

    Owner owner(OwnerState::Load(state_path));

    if (cmd == "outsource") {
      std::vector<Record> db;
      if (args.Has("db")) {
        db = ReadRecordsCsv(args.Require("db"));
      } else {
        db = GenerateDatabase(args.GetU64("generate", 0), args.GetU64("seed", 1));
      }
      Connection conn(args.Require("server"));
      CheckServer(conn, owner.State());
      Stopwatch sw;
      const PreprocessStats s =
          owner.Outsource(conn, db, args.GetU64("chunk", 200000));
      owner.State().Save(state_path);
      std::printf(
          "outsourced %llu records (%.1f MB) in %.2f s end to end\n"
          "  server: total %.3f s = decrypt %.3f + OblivShuffleDB %.3f + "
          "InitializeDB %.3f + CreateTree %.3f\n"
          "  shards=%u, untrusted memory %.1f MB\n",
          static_cast<unsigned long long>(s.num_records),
          db.size() * 16.0 / 1e6, sw.Seconds(), s.total_sec, s.decrypt_sec,
          s.shuffle_sec, s.initialize_sec, s.create_tree_sec, s.shards,
          s.untrusted_bytes / 1e6);
      return 0;
    }
    if (cmd == "add" || cmd == "delete") {
      const bool add = cmd == "add";
      size_t n = 0;
      if (args.Has("file")) {
        for (const Record& r : ReadRecordsCsv(args.Require("file"))) {
          add ? owner.EnqueueAddition(r.index, r.data)
              : owner.EnqueueDeletion(r.index);
          ++n;
        }
      } else {
        const uint64_t idx = ParseU64(args.Require("index"), "--index");
        add ? owner.EnqueueAddition(idx, args.GetU64("data", 0))
            : owner.EnqueueDeletion(idx);
        n = 1;
      }
      owner.State().Save(state_path);
      std::printf("queued %zu %s; %zu operations pending\n", n,
                  add ? "additions" : "deletions", owner.Pending());
      return 0;
    }
    if (cmd == "flush" || cmd == "epoch") {
      Connection conn(args.Require("server"));
      CheckServer(conn, owner.State());
      // The state is written before each epoch is sent (marking it in
      // flight) and after it is acknowledged, so a crash or a lost reply
      // never desynchronises O and S: the next run asks S which it was.
      //
      // --test-fault (artifact tests only, scripts/e2e_sgx.sh) simulates the
      // two failures that recovery handles, using the real persistence path:
      //   lost-ack           S applies the epoch but O never records the
      //                      reply (the state file keeps it in flight);
      //   crash-before-send  O dies after marking the epoch in flight but
      //                      before sending it.
      const std::string fault = args.Get("test-fault", "");
      if (!fault.empty() && fault != "lost-ack" && fault != "crash-before-send") {
        throw std::invalid_argument("--test-fault lost-ack|crash-before-send");
      }
      if (!fault.empty() && cmd != "epoch") {
        throw std::invalid_argument("--test-fault applies to the epoch command");
      }
      struct SimulatedCrash {};
      const auto persist = [&] {
        const bool inflight = owner.State().inflight_epoch != 0;
        if (fault.empty() || inflight) owner.State().Save(state_path);
        if (fault == "crash-before-send" && inflight) throw SimulatedCrash{};
      };
      std::vector<UpdateStats> done;
      try {
        if (cmd == "epoch") {
          done.push_back(owner.SendEpoch(conn, persist));
        } else {
          done = owner.Flush(conn, args.GetU64("max-epochs", ~0ULL), persist);
        }
      } catch (const SimulatedCrash&) {
        std::printf("test-fault: stopped before sending epoch %llu (left in flight)\n",
                    static_cast<unsigned long long>(owner.State().inflight_epoch));
        return 0;
      }
      if (!fault.empty()) {
        std::printf("test-fault: epoch acknowledged but not recorded (left in flight)\n");
        return 0;
      }
      owner.State().Save(state_path);
      for (const auto& s : done) PrintUpdate(s);
      std::printf("%zu operations still pending\n", owner.Pending());
      return 0;
    }
    if (cmd == "status") {
      const OwnerState& st = owner.State();
      std::printf("pk1=%s\ncapacity=%llu B+max=%u B-max=%u map=%s shards=%u\n"
                  "outsourced=%s records=%zu next_epoch=%llu pending=%zu\n",
                  ToHex(st.pk1).c_str(),
                  static_cast<unsigned long long>(st.params.capacity),
                  st.params.update.b_plus_max, st.params.update.b_minus_max,
                  MapKindName(st.params.map_kind).c_str(),
                  st.params.shards, st.outsourced ? "yes" : "no",
                  st.keys.size(),
                  static_cast<unsigned long long>(st.next_epoch),
                  st.pending.size());
      return 0;
    }
    Usage();
    return 2;
  } catch (const std::exception& e) {
    std::cerr << "opir_owner " << cmd << ": " << e.what() << "\n";
    return 1;
  }
}
