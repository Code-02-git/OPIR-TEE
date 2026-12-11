#pragma once
// Client C (Figure 1, online phase). Stateless apart from the authenticated
// enclave key pk1:
//   (pk2, sk2) <- KeyGen()            (fresh for every query)
//   encindex   <- Enc(pk1, index)
//   send (pk2, encindex); receive encitem
//   item       <- Dec(sk2, encitem)

#include <cstdint>
#include <string>

#include "common/crypto.hpp"
#include "common/session.hpp"
#include "common/types.hpp"

namespace opir {

struct ClientQueryStats {
  double keygen_sec = 0;
  double encrypt_sec = 0;
  double round_trip_sec = 0;  // send query .. receive response
  double decrypt_sec = 0;
  double total_sec = 0;
  QueryTiming server;         // as reported by the enclave
  double server_host_sec = 0; // enclave call as timed by the server host
  uint64_t bytes_up = 0;
  uint64_t bytes_down = 0;
};

class Client {
 public:
  // Connects, fetches INFO and authenticates pk1 against `trust`.
  Client(const std::string& host_port, const ServerTrust& trust);

  QueryResult Query(uint64_t index, ClientQueryStats* stats = nullptr);

  const proto::Info& ServerInfo() const { return info_; }
  const crypto::PubKey& Pk1() const { return pk1_; }

 private:
  Connection conn_;
  proto::Info info_;
  crypto::PubKey pk1_{};
};

}  // namespace opir
