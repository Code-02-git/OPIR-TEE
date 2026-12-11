#include "server/dispatch.hpp"

#include "common/protocol.hpp"

namespace opir {

using proto::Msg;

Reply HandleRequest(Enclave& enclave, uint8_t type, const uint8_t* payload,
                    size_t len) {
  auto reply = [](Msg t, Bytes p) { return Reply{static_cast<uint8_t>(t), std::move(p)}; };
  try {
    const Bytes in(payload, payload + len);
    switch (static_cast<Msg>(type)) {
      case Msg::kGetInfo:
        return reply(Msg::kInfo, proto::Encode(enclave.GetInfo()));
      case Msg::kProvisionKey:
        enclave.ProvisionKey(proto::DecodeProvisionKey(in));
        return reply(Msg::kOk, {});
      case Msg::kPreprocessBegin:
        enclave.PreprocessBegin(proto::DecodePreprocessBegin(in));
        return reply(Msg::kOk, {});
      case Msg::kPreprocessChunk:
        enclave.PreprocessChunk(proto::DecodePreprocessChunk(in));
        return reply(Msg::kOk, {});
      case Msg::kPreprocessEnd:
        return reply(Msg::kPreprocessDone, proto::Encode(enclave.PreprocessEnd()));
      case Msg::kQuery:
        return reply(Msg::kQueryResponse,
                     proto::Encode(enclave.Query(proto::DecodeQuery(in))));
      case Msg::kUpdate:
        return reply(Msg::kUpdateDone,
                     proto::Encode(enclave.Update(proto::DecodeUpdate(in))));
      default:
        return reply(Msg::kError, proto::EncodeErrorMessage("unknown message type"));
    }
  } catch (const std::exception& e) {
    return reply(Msg::kError, proto::EncodeErrorMessage(e.what()));
  } catch (...) {
    return reply(Msg::kError, proto::EncodeErrorMessage("enclave error"));
  }
}

}  // namespace opir
