#include "client/client.hpp"

#include <openssl/crypto.h>

#include <cstring>

namespace opir {

using proto::Msg;

Client::Client(const std::string& host_port, const ServerTrust& trust)
    : conn_(host_port) {
  info_ = conn_.GetInfo();
  pk1_ = VerifyServer(info_, trust);
}

QueryResult Client::Query(uint64_t index, ClientQueryStats* stats) {
  Stopwatch total;
  Stopwatch sw;
  const crypto::EcKey sk2 = crypto::EcKey::Generate();
  proto::Query q;
  q.pk2 = sk2.Public();
  const double keygen = sw.Seconds();

  sw.Reset();
  uint8_t pt[proto::kQueryPlainBytes];
  proto::PackQuery(index, pt);
  q.encindex = crypto::EciesEncrypt(pk1_, pt, sizeof(pt),
                                    proto::QueryAad(pk1_, q.pk2));
  OPENSSL_cleanse(pt, sizeof(pt));
  const double encrypt = sw.Seconds();

  const uint64_t up0 = conn_.BytesSent(), down0 = conn_.BytesReceived();
  sw.Reset();
  const proto::QueryResponse resp = proto::DecodeQueryResponse(
      conn_.Call(Msg::kQuery, proto::Encode(q), Msg::kQueryResponse));
  const double rtt = sw.Seconds();

  sw.Reset();
  Bytes item;
  try {
    item = crypto::EciesDecrypt(sk2, resp.encitem.data(), resp.encitem.size(),
                                proto::ResponseAad(q.pk2, q.encindex));
  } catch (const crypto::CryptoError&) {
    throw std::runtime_error("response does not decrypt under sk2");
  }
  if (item.size() != proto::kResponsePlainBytes) {
    throw std::runtime_error("malformed response");
  }
  QueryResult result = proto::UnpackResponse(item.data());
  OPENSSL_cleanse(item.data(), item.size());
  if (result.index != index) {
    throw std::runtime_error("response is for a different index");
  }
  const double decrypt = sw.Seconds();

  if (stats) {
    stats->keygen_sec = keygen;
    stats->encrypt_sec = encrypt;
    stats->round_trip_sec = rtt;
    stats->decrypt_sec = decrypt;
    stats->total_sec = total.Seconds();
    stats->server = resp.timing;
    stats->server_host_sec = resp.host_sec;
    stats->bytes_up = conn_.BytesSent() - up0;
    stats->bytes_down = conn_.BytesReceived() - down0;
  }
  return result;
}

}  // namespace opir
