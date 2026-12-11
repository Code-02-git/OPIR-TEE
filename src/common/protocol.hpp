#pragma once
// Wire messages between C, O and S. All multi-byte integers are little-endian.
//
//   Owner O -> S : GET_INFO, PROVISION_KEY, PREPROCESS_BEGIN/CHUNK/END, UPDATE
//   Client C -> S: GET_INFO, QUERY
//   S -> any     : INFO, OK, PREPROCESS_DONE, QUERY_RESPONSE, UPDATE_DONE, ERROR
//
// Every message from O or C carries only ciphertexts (records under k,
// indices under pk1) plus public sizes. The update message always carries
// exactly B+max and B-max record ciphertexts (H6).

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "common/attestation.hpp"
#include "common/crypto.hpp"
#include "common/types.hpp"
#include "common/util.hpp"

namespace opir::proto {

enum class Msg : uint8_t {
  kGetInfo = 1,
  kInfo = 2,
  kProvisionKey = 3,
  kOk = 4,
  kPreprocessBegin = 5,
  kPreprocessChunk = 6,
  kPreprocessEnd = 7,
  kPreprocessDone = 8,
  kQuery = 9,
  kQueryResponse = 10,
  kUpdate = 11,
  kUpdateDone = 12,
  kError = 13,
};

// Fixed-size plaintexts so ciphertext lengths reveal nothing.
inline constexpr size_t kQueryPlainBytes = 8;       // index
inline constexpr size_t kResponsePlainBytes = 24;   // found | index | data
inline constexpr size_t kProvisionPlainBytes = 32;  // k | db_id
inline constexpr size_t kQueryCtBytes = crypto::kEciesOverhead + kQueryPlainBytes;
inline constexpr size_t kResponseCtBytes =
    crypto::kEciesOverhead + kResponsePlainBytes;
inline constexpr size_t kProvisionCtBytes =
    crypto::kEciesOverhead + kProvisionPlainBytes;

// Associated data for the three public-key ciphertexts.
Bytes ProvisionAad(const crypto::PubKey& pk1);
Bytes QueryAad(const crypto::PubKey& pk1, const crypto::PubKey& pk2);
Bytes ResponseAad(const crypto::PubKey& pk2, const Bytes& encindex);

// ---- INFO -------------------------------------------------------------------
// Only quote and pk1/params (bound by the quote) are authenticated; the
// status fields are hints from the untrusted host.
struct Info {
  attest::QuoteKind quote_kind = attest::QuoteKind::kNone;
  Bytes quote;  // attest::Quote (kSimulated) or an SGX quote (kSgxDcap)
  crypto::PubKey pk1{};      // also inside the quote
  attest::EnclaveParams params;
  bool key_provisioned = false;
  bool preprocessed = false;
  uint64_t num_records = 0;  // public: |DB_Ns| at preprocessing
  uint64_t next_epoch = 1;   // next update epoch the enclave accepts
};
Bytes Encode(const Info& m);
Info DecodeInfo(const Bytes& b);

// ---- PROVISION_KEY: enck = Enc(pk1, k || db_id) (Figure 1, lines 11-12) ------
struct ProvisionKey {
  Bytes enck;
};
Bytes Encode(const ProvisionKey& m);
ProvisionKey DecodeProvisionKey(const Bytes& b);

// ---- PREPROCESS -------------------------------------------------------------
struct PreprocessBegin {
  uint64_t num_records = 0;
};
Bytes Encode(const PreprocessBegin& m);
PreprocessBegin DecodePreprocessBegin(const Bytes& b);

// A contiguous run of encrypted records [first, first + count).
struct PreprocessChunk {
  uint64_t first = 0;
  uint64_t count = 0;
  Bytes records;  // count * kEncRecordBytes
};
Bytes Encode(const PreprocessChunk& m);
PreprocessChunk DecodePreprocessChunk(const Bytes& b);

Bytes Encode(const PreprocessStats& s);
PreprocessStats DecodePreprocessStats(const Bytes& b);

// ---- QUERY ------------------------------------------------------------------
struct Query {
  crypto::PubKey pk2{};
  Bytes encindex;  // kQueryCtBytes
};
Bytes Encode(const Query& m);
Query DecodeQuery(const Bytes& b);

struct QueryResponse {
  Bytes encitem;  // kResponseCtBytes
  QueryTiming timing;  // measured inside the enclave
  // Set by the untrusted host: wall time of the enclave call that served
  // this query (ECALL in the SGX build), measured with the host clock. This
  // is the T_server of Table 4.
  double host_sec = 0;
};
Bytes Encode(const QueryResponse& m);
QueryResponse DecodeQueryResponse(const Bytes& b);

// ---- UPDATE (Figure 2) -------------------------------------------------------
struct Update {
  uint64_t epoch = 0;
  uint32_t num_add = 0;  // must equal B+max
  uint32_t num_del = 0;  // must equal B-max
  Bytes additions;       // num_add * kEncRecordBytes
  Bytes deletions;       // num_del * kEncRecordBytes
};
Bytes Encode(const Update& m);
Update DecodeUpdate(const Bytes& b);

Bytes Encode(const UpdateStats& s);
UpdateStats DecodeUpdateStats(const Bytes& b);

// ---- ERROR ------------------------------------------------------------------
Bytes EncodeErrorMessage(const std::string& msg);
std::string DecodeErrorMessage(const Bytes& b);

// Plaintext helpers.
void PackQuery(uint64_t index, uint8_t out[kQueryPlainBytes]);
uint64_t UnpackQuery(const uint8_t in[kQueryPlainBytes]);
void PackResponse(bool found, uint64_t index, uint64_t data,
                  uint8_t out[kResponsePlainBytes]);
QueryResult UnpackResponse(const uint8_t in[kResponsePlainBytes]);

}  // namespace opir::proto
