#pragma once
// Plain data types shared by the client C, the database owner O and the
// server S. Nothing in this header depends on ORAM or enclave code.

#include <cstddef>
#include <cstdint>
#include <string>

namespace opir {

// A database entry is a (64, 64)-bit tuple (index, data), i.e. 16 bytes, as in
// Section 6 of the paper ("All database elements are mapped to a (64, 64)-bit
// tuple, yielding a fixed 128-bit representation").
struct Record {
  uint64_t index = 0;
  uint64_t data = 0;
  bool operator==(const Record&) const = default;
};
inline constexpr size_t kRecordBytes = 16;

// The plaintext that the owner encrypts under k. The flags word carries the
// dummy marker (the "⊥" entries of Figure 2) so only the enclave can tell real
// update items from padding (assumption H6).
struct PlainRecord {
  uint64_t index = 0;
  uint64_t data = 0;
  uint64_t flags = 0;  // bit 0: dummy
  static constexpr uint64_t kDummy = 1;
  bool IsDummy() const { return (flags & kDummy) != 0; }
  static PlainRecord Dummy() { return PlainRecord{0, 0, kDummy}; }
};
static_assert(sizeof(PlainRecord) == 24);

// Public, fixed per-epoch update capacities B+_max and B-_max (Figure 2,
// line 3). Chosen once at setup and known to everyone.
struct UpdateParams {
  uint32_t b_plus_max = 256;   // paper's evaluation: 2^8 additions
  uint32_t b_minus_max = 32;   // paper's evaluation: 2^5 deletions
  bool operator==(const UpdateParams&) const = default;
};

// Which oblivious map the enclave uses for T_IS. There is one: the parallel
// oblivious map of obliviouslabs/oram (ODSL::ParOMap). The value is kept in
// the attested parameters so a future index structure cannot be confused
// with it.
enum class MapKind : uint8_t {
  kOMap = 3,
};
std::string MapKindName(MapKind kind);
MapKind ParseMapKind(const std::string& name);

// What the query response decrypts to at the client.
struct QueryResult {
  uint64_t index = 0;
  uint64_t data = 0;
  bool found = false;
};

// Timing reported by the server. These are public: an adversarial host can
// time the enclave anyway, and the paper's threat model excludes timing.
struct PreprocessStats {
  uint64_t num_records = 0;
  uint64_t capacity = 0;
  uint32_t shards = 0;  // shards of the parallel oblivious map (public)
  double decrypt_sec = 0;
  double shuffle_sec = 0;     // OblivShuffleDB
  double initialize_sec = 0;  // InitializeDB (oblivious routing to shards)
  double create_tree_sec = 0; // CreateTree   (build the shard ORAMs)
  double total_sec = 0;
  uint64_t untrusted_bytes = 0;  // size of the encrypted tree in host memory
};

struct UpdateStats {
  uint64_t epoch = 0;
  double decrypt_sec = 0;
  double shuffle_sec = 0;
  double addition_sec = 0;
  double deletion_sec = 0;
  double total_sec = 0;
  // Deliberately no count of real insertions/deletions: that is exactly the
  // quantity H6 hides from the server.
};

struct QueryTiming {
  double decrypt_sec = 0;   // index <- Decrypt(sk1, encindex)
  double find_sec = 0;      // item <- FindItemTree(index, T_IS)
  double encrypt_sec = 0;   // encitem <- Encrypt(pk2, item)
  double total_sec = 0;
};

}  // namespace opir
