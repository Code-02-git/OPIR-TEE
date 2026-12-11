#include "owner/owner.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <sstream>
#include <unordered_set>

namespace opir {

using proto::Msg;

namespace {

constexpr uint64_t kReservedIndex = ~0ULL;
constexpr char kStateMagic[8] = {'O', 'P', 'I', 'R', 'O', 'W', 'N', '4'};

bool SortedContains(const std::vector<uint64_t>& v, uint64_t x) {
  return std::binary_search(v.begin(), v.end(), x);
}

PlainRecord Dummy() {
  // Contents are irrelevant (the flag is encrypted); randomize anyway.
  PlainRecord r;
  crypto::RandomBytes(reinterpret_cast<uint8_t*>(&r), 16);
  r.flags = PlainRecord::kDummy;
  return r;
}

}  // namespace

// ---------------------------------------------------------------------------
// State file
// ---------------------------------------------------------------------------
Bytes OwnerState::Serialize() const {
  ByteWriter w;
  w.Raw(kStateMagic, 8);
  w.Arr(k);
  w.Arr(db_id);
  w.Arr(pk1);
  attest::Encode(w, params);
  w.U8(outsourced);
  w.U64(next_epoch);
  w.U64(keys.size());
  w.Raw(keys.data(), keys.size() * sizeof(uint64_t));
  w.U64(pending.size());
  for (const PendingOp& op : pending) {
    w.U8(op.is_add);
    w.U64(op.index);
    w.U64(op.data);
  }
  w.U64(inflight_epoch);
  w.U64(inflight_ops);
  return w.Take();
}

OwnerState OwnerState::Parse(const Bytes& b) {
  ByteReader r(b);
  char magic[8];
  r.Raw(magic, 8);
  if (std::memcmp(magic, kStateMagic, 8) != 0) {
    throw DecodeError("not an OPIR owner state file");
  }
  OwnerState s;
  r.Arr(s.k);
  r.Arr(s.db_id);
  r.Arr(s.pk1);
  s.params = attest::DecodeEnclaveParams(r);
  s.outsourced = r.U8() != 0;
  s.next_epoch = r.U64();
  const uint64_t nkeys = r.U64();
  if (nkeys > r.Remaining() / 8) throw DecodeError("bad key count");
  s.keys.resize(nkeys);
  r.Raw(s.keys.data(), nkeys * 8);
  const uint64_t npending = r.U64();
  if (npending > r.Remaining() / 17) throw DecodeError("bad pending count");
  for (uint64_t i = 0; i < npending; ++i) {
    PendingOp op;
    op.is_add = r.U8() != 0;
    op.index = r.U64();
    op.data = r.U64();
    s.pending.push_back(op);
  }
  s.inflight_epoch = r.U64();
  s.inflight_ops = r.U64();
  if (s.inflight_ops > s.pending.size()) throw DecodeError("bad in-flight count");
  r.ExpectEnd();
  return s;
}

void OwnerState::Save(const std::string& path) const {
  // Holds k: owner-only permissions.
  Bytes b = Serialize();
  WriteFileBytes(path, b, /*secret=*/true);
  OPENSSL_cleanse(b.data(), b.size());
}

OwnerState OwnerState::Load(const std::string& path) {
  return Parse(ReadFileBytes(path));
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------
OwnerState Owner::Setup(Connection& conn, const ServerTrust& trust,
                        const std::function<void(const OwnerState&)>& persist) {
  const proto::Info info = conn.GetInfo();
  const crypto::PubKey pk1 = VerifyServer(info, trust);
  if (info.key_provisioned) {
    throw OwnerError(
        "the enclave already holds a key: if an earlier setup of yours was "
        "interrupted, rerun setup with its --state file to resume it");
  }
  OwnerState st;
  st.k = crypto::RandomKey128();
  crypto::RandomBytes(st.db_id.data(), st.db_id.size());
  st.pk1 = pk1;
  st.params = info.params;
  // k must be on disk before the enclave can hold it: otherwise a crash
  // after PROVISION_KEY would leave an enclave that only accepts a key the
  // owner has lost.
  if (persist) persist(st);
  Provision(conn, st);
  return st;
}

void Owner::Provision(Connection& conn, const OwnerState& st) {
  uint8_t pt[proto::kProvisionPlainBytes];
  std::memcpy(pt, st.k.data(), 16);
  std::memcpy(pt + 16, st.db_id.data(), 16);
  proto::ProvisionKey m;
  m.enck = crypto::EciesEncrypt(st.pk1, pt, sizeof(pt),
                                proto::ProvisionAad(st.pk1));
  OPENSSL_cleanse(pt, sizeof(pt));

  conn.Call(Msg::kProvisionKey, proto::Encode(m), Msg::kOk);
}

// ---------------------------------------------------------------------------
// Preprocessing
// ---------------------------------------------------------------------------
PreprocessStats Owner::Outsource(Connection& conn, const std::vector<Record>& db,
                                 size_t chunk_records) {
  if (st_.outsourced) throw OwnerError("database already outsourced");
  if (db.size() > st_.params.capacity) {
    throw OwnerError("database has " + std::to_string(db.size()) +
                     " records but the server capacity is " +
                     std::to_string(st_.params.capacity));
  }
  std::vector<uint64_t> keys;
  keys.reserve(db.size());
  for (const Record& r : db) {
    if (r.index == kReservedIndex) throw OwnerError("index 2^64-1 is reserved");
    keys.push_back(r.index);
  }
  std::sort(keys.begin(), keys.end());
  if (std::adjacent_find(keys.begin(), keys.end()) != keys.end()) {
    throw OwnerError("database indices must be distinct");
  }
  if (chunk_records == 0) chunk_records = 200000;

  proto::PreprocessBegin begin{db.size()};
  conn.Call(Msg::kPreprocessBegin, proto::Encode(begin), Msg::kOk);

  crypto::RecordCipher cipher(st_.k, st_.db_id);
  for (size_t first = 0; first < db.size(); first += chunk_records) {
    const size_t count = std::min(chunk_records, db.size() - first);
    proto::PreprocessChunk chunk;
    chunk.first = first;
    chunk.count = count;
    chunk.records.resize(count * crypto::kEncRecordBytes);
    for (size_t j = 0; j < count; ++j) {
      const Record& r = db[first + j];
      cipher.Seal(crypto::RecordContext::kPreprocess, 0, first + j,
                  PlainRecord{r.index, r.data, 0},
                  chunk.records.data() + j * crypto::kEncRecordBytes);
    }
    conn.Call(Msg::kPreprocessChunk, proto::Encode(chunk), Msg::kOk);
  }
  const PreprocessStats st = proto::DecodePreprocessStats(
      conn.Call(Msg::kPreprocessEnd, {}, Msg::kPreprocessDone));
  st_.keys = std::move(keys);
  st_.outsourced = true;
  st_.next_epoch = 1;
  return st;
}

// ---------------------------------------------------------------------------
// Updates (Figure 2)
// ---------------------------------------------------------------------------
void Owner::EnqueueAddition(uint64_t index, uint64_t data) {
  if (index == kReservedIndex) throw OwnerError("index 2^64-1 is reserved");
  st_.pending.push_back(PendingOp{true, index, data});
}

void Owner::EnqueueDeletion(uint64_t index) {
  if (index == kReservedIndex) throw OwnerError("index 2^64-1 is reserved");
  st_.pending.push_back(PendingOp{false, index, 0});
}

bool Owner::Contains(uint64_t index) const {
  return SortedContains(st_.keys, index);
}

EpochPlan Owner::PlanEpoch(size_t max_ops) const {
  if (!st_.outsourced) throw OwnerError("outsource the database first");
  const uint32_t bp = st_.params.update.b_plus_max;
  const uint32_t bm = st_.params.update.b_minus_max;
  const uint64_t cap = st_.params.capacity;

  EpochPlan plan;
  plan.epoch = st_.next_epoch;
  // Present/absent overrides on top of st_.keys for this epoch.
  std::unordered_map<uint64_t, bool> overlay;
  std::unordered_map<uint64_t, size_t> add_slot;  // index -> slot in additions
  std::unordered_set<uint64_t> deleted_now;
  auto present = [&](uint64_t x) {
    auto it = overlay.find(x);
    return it != overlay.end() ? it->second : SortedContains(st_.keys, x);
  };
  // Capacity. The server applies all additions before all deletions, so
  // during an epoch the store may hold up to B+max records more than at its
  // start; the enclave's map has room for that (EnclaveParams). What the
  // owner guarantees is that the store holds at most `cap` records after
  // every epoch. So an addition that only fits because of a deletion queued
  // after it can go in the same epoch as that deletion, and a full store
  // never blocks the queue while a deletion that frees room is pending.
  uint64_t size = st_.keys.size();
  size_t fits = 0;  // longest prefix of the scanned ops that ends <= cap

  const size_t limit = std::min(max_ops, st_.pending.size());
  size_t i = 0;
  for (; i < limit; ++i) {
    const PendingOp& op = st_.pending[i];
    if (op.is_add) {
      // An addition after a deletion of the same index in this epoch would
      // be reordered by the server (additions run first): defer it.
      if (deleted_now.count(op.index)) break;
      // Each index appears at most once per batch: ParOMap's InsertBatch
      // keeps an arbitrary one of repeated keys.
      auto slot = add_slot.find(op.index);
      if (slot != add_slot.end()) {  // later addition overwrites the earlier
        plan.additions[slot->second].data = op.data;
      } else {
        if (plan.additions.size() == bp) break;
        const bool is_new = !present(op.index);
        add_slot[op.index] = plan.additions.size();
        plan.additions.push_back(PlainRecord{op.index, op.data, 0});
        overlay[op.index] = true;
        if (is_new) ++size;
      }
    } else if (present(op.index)) {
      if (plan.deletions.size() == bm) break;
      plan.deletions.push_back(PlainRecord{op.index, 0, 0});
      overlay[op.index] = false;
      deleted_now.insert(op.index);
      --size;
    }  // else: nothing to delete, the operation is dropped
    if (size <= cap) fits = i + 1;
  }
  if (fits < i) {
    // The scanned ops end above the capacity: keep the longest prefix that
    // does not. (Deterministic, so recovery re-plans the same epoch.)
    if (fits == 0) {
      throw OwnerError(
          "server capacity reached: queue deletions before more additions");
    }
    return PlanEpoch(fits);
  }
  plan.ops_consumed = i;
  plan.real_additions = static_cast<uint32_t>(plan.additions.size());
  plan.real_deletions = static_cast<uint32_t>(plan.deletions.size());
  while (plan.additions.size() < bp) plan.additions.push_back(Dummy());
  while (plan.deletions.size() < bm) plan.deletions.push_back(Dummy());

  // New index set.
  std::vector<uint64_t> added, removed;
  for (const auto& [x, now_present] : overlay) {
    const bool before = SortedContains(st_.keys, x);
    if (now_present && !before) added.push_back(x);
    if (!now_present && before) removed.push_back(x);
  }
  std::sort(added.begin(), added.end());
  std::sort(removed.begin(), removed.end());
  plan.keys_after.reserve(st_.keys.size() + added.size());
  std::vector<uint64_t> tmp;
  std::set_difference(st_.keys.begin(), st_.keys.end(), removed.begin(),
                      removed.end(), std::back_inserter(tmp));
  std::merge(tmp.begin(), tmp.end(), added.begin(), added.end(),
             std::back_inserter(plan.keys_after));
  return plan;
}

proto::Update Owner::EncryptEpoch(const EpochPlan& plan) const {
  proto::Update m;
  m.epoch = plan.epoch;
  m.num_add = static_cast<uint32_t>(plan.additions.size());
  m.num_del = static_cast<uint32_t>(plan.deletions.size());
  m.additions.resize(plan.additions.size() * crypto::kEncRecordBytes);
  m.deletions.resize(plan.deletions.size() * crypto::kEncRecordBytes);
  crypto::RecordCipher cipher(st_.k, st_.db_id);
  for (size_t i = 0; i < plan.additions.size(); ++i) {
    cipher.Seal(crypto::RecordContext::kAddition, plan.epoch, i,
                plan.additions[i],
                m.additions.data() + i * crypto::kEncRecordBytes);
  }
  for (size_t i = 0; i < plan.deletions.size(); ++i) {
    cipher.Seal(crypto::RecordContext::kDeletion, plan.epoch, i,
                plan.deletions[i],
                m.deletions.data() + i * crypto::kEncRecordBytes);
  }
  return m;
}

void Owner::Commit(EpochPlan& plan) {
  st_.pending.erase(st_.pending.begin(),
                    st_.pending.begin() + static_cast<std::ptrdiff_t>(plan.ops_consumed));
  st_.keys = std::move(plan.keys_after);
  ++st_.next_epoch;
  st_.inflight_epoch = 0;
  st_.inflight_ops = 0;
}

UpdateStats Owner::SendEpoch(Connection& conn,
                             const std::function<void()>& persist) {
  if (!st_.outsourced) throw OwnerError("outsource the database first");
  const uint64_t server_next = conn.GetInfo().next_epoch;

  if (st_.inflight_epoch != 0) {
    // The previous run sent this epoch but never recorded the reply.
    if (st_.inflight_epoch != st_.next_epoch) {
      throw OwnerError("corrupt owner state: in-flight epoch is not the next one");
    }
    // PlanEpoch is deterministic in the real operations, so re-planning over
    // the same pending prefix gives the same index set the server applied.
    EpochPlan plan = PlanEpoch(st_.inflight_ops);
    if (plan.ops_consumed != st_.inflight_ops) {
      throw OwnerError("corrupt owner state: cannot re-plan the in-flight epoch");
    }
    if (server_next == st_.inflight_epoch + 1) {
      Commit(plan);  // it was applied; only the acknowledgement was lost
      if (persist) persist();
      UpdateStats st;
      st.epoch = plan.epoch;
      return st;
    }
    if (server_next != st_.inflight_epoch) {
      throw OwnerError("server is at epoch " + std::to_string(server_next) +
                       ", owner state expects " + std::to_string(st_.next_epoch));
    }
    st_.inflight_epoch = 0;  // never applied: send it (re-planned) below
    st_.inflight_ops = 0;
  } else if (server_next != st_.next_epoch) {
    throw OwnerError("server is at epoch " + std::to_string(server_next) +
                     ", owner state expects " + std::to_string(st_.next_epoch) +
                     " (state file from a different run?)");
  }

  EpochPlan plan = PlanEpoch();
  const proto::Update m = EncryptEpoch(plan);
  st_.inflight_epoch = plan.epoch;
  st_.inflight_ops = plan.ops_consumed;
  if (persist) persist();
  const UpdateStats st = proto::DecodeUpdateStats(
      conn.Call(Msg::kUpdate, proto::Encode(m), Msg::kUpdateDone));
  Commit(plan);
  if (persist) persist();
  return st;
}

std::vector<UpdateStats> Owner::Flush(Connection& conn, size_t max_epochs,
                                      const std::function<void()>& persist) {
  std::vector<UpdateStats> out;
  while ((!st_.pending.empty() || st_.inflight_epoch != 0) &&
         out.size() < max_epochs) {
    out.push_back(SendEpoch(conn, persist));
  }
  return out;
}

// ---------------------------------------------------------------------------
// Data helpers
// ---------------------------------------------------------------------------
std::vector<Record> GenerateDatabase(uint64_t n, uint64_t seed,
                                     bool sequential_indices) {
  std::vector<Record> db(n);
  std::mt19937_64 rng(seed);
  if (sequential_indices) {
    for (uint64_t i = 0; i < n; ++i) db[i] = Record{i, rng()};
    return db;
  }
  // Distinct pseudo-random 64-bit indices: a bijective mix of 0..n-1
  // (splitmix64 finalizer, invertible), offset by a seed-derived constant.
  const uint64_t offset = rng();
  for (uint64_t i = 0; i < n; ++i) {
    uint64_t z = i + offset;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z = z ^ (z >> 31);
    if (z == kReservedIndex) z = 0;  // unreachable in practice
    db[i] = Record{z, rng()};
  }
  return db;
}

std::vector<Record> ReadRecordsCsv(const std::string& path) {
  std::ifstream in(path);
  if (!in) throw std::runtime_error("cannot open " + path);
  std::vector<Record> out;
  std::string line;
  size_t lineno = 0;
  while (std::getline(in, line)) {
    ++lineno;
    const auto hash = line.find('#');
    if (hash != std::string::npos) line.resize(hash);
    if (line.find_first_not_of(" \t\r") == std::string::npos) continue;
    const auto comma = line.find(',');
    if (comma == std::string::npos) {
      throw std::runtime_error(path + ":" + std::to_string(lineno) +
                               ": expected index,data");
    }
    // Strict: decimal or 0x-hex only. A header line, a sign, a stray
    // character or a value above 2^64-1 stops the run with the line number.
    const std::string where = path + ":" + std::to_string(lineno);
    Record r;
    r.index = ParseU64(line.substr(0, comma), where + " index");
    r.data = ParseU64(line.substr(comma + 1), where + " data");
    out.push_back(r);
  }
  return out;
}

}  // namespace opir
