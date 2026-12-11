#include "common/protocol.hpp"

#include <cstring>

namespace opir::proto {
namespace {

Bytes Tagged(const char* tag, std::initializer_list<const Bytes*> parts) {
  Bytes out(tag, tag + std::strlen(tag));
  for (const Bytes* p : parts) out.insert(out.end(), p->begin(), p->end());
  return out;
}

Bytes FromPk(const crypto::PubKey& pk) { return Bytes(pk.begin(), pk.end()); }

void CheckCount(uint64_t count, size_t bytes, const char* what) {
  if (count > bytes / crypto::kEncRecordBytes ||
      count * crypto::kEncRecordBytes != bytes) {
    throw DecodeError(std::string(what) + ": record count does not match size");
  }
}

}  // namespace

Bytes ProvisionAad(const crypto::PubKey& pk1) {
  const Bytes a = FromPk(pk1);
  return Tagged("OPIR-enck-v1", {&a});
}

Bytes QueryAad(const crypto::PubKey& pk1, const crypto::PubKey& pk2) {
  // Binding pk2 stops the host from swapping in its own response key.
  const Bytes a = FromPk(pk1), b = FromPk(pk2);
  return Tagged("OPIR-query-v1", {&a, &b});
}

Bytes ResponseAad(const crypto::PubKey& pk2, const Bytes& encindex) {
  // Binds the response to this exact query ciphertext.
  const crypto::Digest h = crypto::Sha256(encindex);
  const Bytes a = FromPk(pk2), b(h.begin(), h.end());
  return Tagged("OPIR-resp-v1", {&a, &b});
}


// ---- INFO -------------------------------------------------------------------
Bytes Encode(const Info& m) {
  ByteWriter w;
  w.U8(static_cast<uint8_t>(m.quote_kind));
  w.Blob(m.quote);
  w.Arr(m.pk1);
  attest::Encode(w, m.params);
  w.U8(m.key_provisioned);
  w.U8(m.preprocessed);
  w.U64(m.num_records);
  w.U64(m.next_epoch);
  return w.Take();
}

Info DecodeInfo(const Bytes& b) {
  ByteReader r(b);
  Info m;
  const uint8_t kind = r.U8();
  if (kind > 2) throw DecodeError("bad quote kind");
  m.quote_kind = static_cast<attest::QuoteKind>(kind);
  m.quote = r.Blob(64 << 10);  // DCAP quotes carry a PCK certificate chain
  r.Arr(m.pk1);
  m.params = attest::DecodeEnclaveParams(r);
  m.key_provisioned = r.U8() != 0;
  m.preprocessed = r.U8() != 0;
  m.num_records = r.U64();
  m.next_epoch = r.U64();
  r.ExpectEnd();
  return m;
}

// ---- PROVISION_KEY ------------------------------------------------------------
Bytes Encode(const ProvisionKey& m) {
  ByteWriter w;
  w.Blob(m.enck);
  return w.Take();
}

ProvisionKey DecodeProvisionKey(const Bytes& b) {
  ByteReader r(b);
  ProvisionKey m;
  m.enck = r.Blob(1024);
  r.ExpectEnd();
  if (m.enck.size() != kProvisionCtBytes) throw DecodeError("bad enck size");
  return m;
}

// ---- PREPROCESS -------------------------------------------------------------
Bytes Encode(const PreprocessBegin& m) {
  ByteWriter w;
  w.U64(m.num_records);
  return w.Take();
}

PreprocessBegin DecodePreprocessBegin(const Bytes& b) {
  ByteReader r(b);
  PreprocessBegin m;
  m.num_records = r.U64();
  r.ExpectEnd();
  return m;
}

Bytes Encode(const PreprocessChunk& m) {
  ByteWriter w;
  w.Reserve(16 + m.records.size());
  w.U64(m.first);
  w.U64(m.count);
  w.Raw(m.records.data(), m.records.size());
  return w.Take();
}

PreprocessChunk DecodePreprocessChunk(const Bytes& b) {
  ByteReader r(b);
  PreprocessChunk m;
  m.first = r.U64();
  m.count = r.U64();
  const size_t rest = r.Remaining();
  CheckCount(m.count, rest, "preprocess chunk");
  m.records.assign(b.end() - static_cast<std::ptrdiff_t>(rest), b.end());
  return m;
}

Bytes Encode(const PreprocessStats& s) {
  ByteWriter w;
  w.U64(s.num_records);
  w.U64(s.capacity);
  w.U32(s.shards);
  w.F64(s.decrypt_sec);
  w.F64(s.shuffle_sec);
  w.F64(s.initialize_sec);
  w.F64(s.create_tree_sec);
  w.F64(s.total_sec);
  w.U64(s.untrusted_bytes);
  return w.Take();
}

PreprocessStats DecodePreprocessStats(const Bytes& b) {
  ByteReader r(b);
  PreprocessStats s;
  s.num_records = r.U64();
  s.capacity = r.U64();
  s.shards = r.U32();
  s.decrypt_sec = r.F64();
  s.shuffle_sec = r.F64();
  s.initialize_sec = r.F64();
  s.create_tree_sec = r.F64();
  s.total_sec = r.F64();
  s.untrusted_bytes = r.U64();
  r.ExpectEnd();
  return s;
}

// ---- QUERY ------------------------------------------------------------------
Bytes Encode(const Query& m) {
  ByteWriter w;
  w.Arr(m.pk2);
  w.Blob(m.encindex);
  return w.Take();
}

Query DecodeQuery(const Bytes& b) {
  ByteReader r(b);
  Query m;
  r.Arr(m.pk2);
  m.encindex = r.Blob(1024);
  r.ExpectEnd();
  if (m.encindex.size() != kQueryCtBytes) throw DecodeError("bad encindex size");
  return m;
}

Bytes Encode(const QueryResponse& m) {
  ByteWriter w;
  w.Blob(m.encitem);
  w.F64(m.timing.decrypt_sec);
  w.F64(m.timing.find_sec);
  w.F64(m.timing.encrypt_sec);
  w.F64(m.timing.total_sec);
  w.F64(m.host_sec);
  return w.Take();
}

QueryResponse DecodeQueryResponse(const Bytes& b) {
  ByteReader r(b);
  QueryResponse m;
  m.encitem = r.Blob(1024);
  m.timing.decrypt_sec = r.F64();
  m.timing.find_sec = r.F64();
  m.timing.encrypt_sec = r.F64();
  m.timing.total_sec = r.F64();
  m.host_sec = r.F64();
  r.ExpectEnd();
  if (m.encitem.size() != kResponseCtBytes) throw DecodeError("bad encitem size");
  return m;
}

// ---- UPDATE -----------------------------------------------------------------
Bytes Encode(const Update& m) {
  ByteWriter w;
  w.Reserve(16 + m.additions.size() + m.deletions.size());
  w.U64(m.epoch);
  w.U32(m.num_add);
  w.U32(m.num_del);
  w.Raw(m.additions.data(), m.additions.size());
  w.Raw(m.deletions.data(), m.deletions.size());
  return w.Take();
}

Update DecodeUpdate(const Bytes& b) {
  ByteReader r(b);
  Update m;
  m.epoch = r.U64();
  m.num_add = r.U32();
  m.num_del = r.U32();
  const uint64_t add_bytes = uint64_t{m.num_add} * crypto::kEncRecordBytes;
  const uint64_t del_bytes = uint64_t{m.num_del} * crypto::kEncRecordBytes;
  if (r.Remaining() != add_bytes + del_bytes) {
    throw DecodeError("update: batch sizes do not match payload");
  }
  const uint8_t* a = r.View(add_bytes);
  m.additions.assign(a, a + add_bytes);
  const uint8_t* d = r.View(del_bytes);
  m.deletions.assign(d, d + del_bytes);
  return m;
}

Bytes Encode(const UpdateStats& s) {
  ByteWriter w;
  w.U64(s.epoch);
  w.F64(s.decrypt_sec);
  w.F64(s.shuffle_sec);
  w.F64(s.addition_sec);
  w.F64(s.deletion_sec);
  w.F64(s.total_sec);
  return w.Take();
}

UpdateStats DecodeUpdateStats(const Bytes& b) {
  ByteReader r(b);
  UpdateStats s;
  s.epoch = r.U64();
  s.decrypt_sec = r.F64();
  s.shuffle_sec = r.F64();
  s.addition_sec = r.F64();
  s.deletion_sec = r.F64();
  s.total_sec = r.F64();
  r.ExpectEnd();
  return s;
}

// ---- ERROR ------------------------------------------------------------------
Bytes EncodeErrorMessage(const std::string& msg) {
  ByteWriter w;
  w.Str(msg);
  return w.Take();
}

std::string DecodeErrorMessage(const Bytes& b) {
  ByteReader r(b);
  return r.Str(1 << 16);
}

void PackQuery(uint64_t index, uint8_t out[kQueryPlainBytes]) {
  std::memcpy(out, &index, 8);
}

uint64_t UnpackQuery(const uint8_t in[kQueryPlainBytes]) {
  uint64_t index;
  std::memcpy(&index, in, 8);
  return index;
}

void PackResponse(bool found, uint64_t index, uint64_t data,
                  uint8_t out[kResponsePlainBytes]) {
  const uint64_t f = found ? 1 : 0;
  std::memcpy(out, &f, 8);
  std::memcpy(out + 8, &index, 8);
  std::memcpy(out + 16, &data, 8);
}

QueryResult UnpackResponse(const uint8_t in[kResponsePlainBytes]) {
  QueryResult q;
  uint64_t f;
  std::memcpy(&f, in, 8);
  std::memcpy(&q.index, in + 8, 8);
  std::memcpy(&q.data, in + 16, 8);
  q.found = f == 1;
  return q;
}
}  // namespace opir::proto