#pragma once
// Minimal blocking TCP transport with length-prefixed frames (POSIX and
// Winsock). Frame = "OP" | type (u8) | reserved (u8) | length (u32 LE) | payload.

#include <atomic>
#include <cstdint>
#include <string>

#include "common/util.hpp"

namespace opir::net {

struct NetError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

inline constexpr uint32_t kMaxFrameBytes = 256u << 20;

class Socket {
 public:
  Socket() = default;
  explicit Socket(intptr_t fd) : fd_(fd) {}
  ~Socket();
  Socket(Socket&& o) noexcept;
  Socket& operator=(Socket&& o) noexcept;
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;

  bool Valid() const { return fd_ != kInvalid; }
  void Close();
  // Unblocks a thread blocked in RecvAll on this socket (used by the server
  // on shutdown). Safe to call from another thread; idempotent.
  void Abort();
  void SendAll(const uint8_t* data, size_t n);
  // Returns false on orderly EOF before the first byte; throws on a short read.
  bool RecvAll(uint8_t* data, size_t n);

  uint64_t BytesSent() const { return sent_; }
  uint64_t BytesReceived() const { return received_; }

  static constexpr intptr_t kInvalid = -1;

 private:
  std::atomic<intptr_t> fd_{kInvalid};
  uint64_t sent_ = 0;
  uint64_t received_ = 0;
};

Socket Connect(const std::string& host, uint16_t port);

class Listener {
 public:
  // port 0 picks a free port; see Port().
  Listener(const std::string& bind_addr, uint16_t port);
  ~Listener();
  Socket Accept();  // throws NetError after Close()
  uint16_t Port() const { return port_; }
  void Close();

 private:
  intptr_t fd_ = Socket::kInvalid;
  uint16_t port_ = 0;
};

struct Frame {
  uint8_t type = 0;
  Bytes payload;
};

void SendFrame(Socket& s, uint8_t type, const Bytes& payload);
// Returns false on orderly EOF between frames.
bool RecvFrame(Socket& s, Frame* f, uint32_t max_bytes = kMaxFrameBytes);

// "host:port" -> parts.
void SplitHostPort(const std::string& addr, std::string* host, uint16_t* port);

}  // namespace opir::net
