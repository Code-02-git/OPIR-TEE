#pragma once
// Helpers shared by the tests: PROVISION_KEY and QUERY messages built the
// way the owner and the client build them.

#include <cstring>

#include "common/crypto.hpp"
#include "common/protocol.hpp"

namespace opir::testutil {

// enck = Enc(pk1, k || db_id) (Figure 1, line 11).
inline proto::ProvisionKey MakeProvision(const crypto::PubKey& pk1,
                                         const crypto::Key128& k,
                                         const crypto::DbId& db_id) {
  uint8_t pt[proto::kProvisionPlainBytes];
  std::memcpy(pt, k.data(), 16);
  std::memcpy(pt + 16, db_id.data(), 16);
  proto::ProvisionKey m;
  m.enck = crypto::EciesEncrypt(pk1, pt, sizeof(pt), proto::ProvisionAad(pk1));
  return m;
}

// encindex = Enc(pk1, index), sent with pk2 (Figure 4, lines 3-5).
inline proto::Query MakeQuery(const crypto::PubKey& pk1, const crypto::EcKey& sk2,
                              uint64_t index) {
  proto::Query q;
  q.pk2 = sk2.Public();
  uint8_t pt[proto::kQueryPlainBytes];
  proto::PackQuery(index, pt);
  q.encindex = crypto::EciesEncrypt(pk1, pt, sizeof(pt), proto::QueryAad(pk1, q.pk2));
  return q;
}

}  // namespace opir::testutil
