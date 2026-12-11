#include "common/net.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using SockLen = int;
#define OPIR_CLOSE closesocket
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
using SockLen = socklen_t;
#define OPIR_CLOSE ::close
#endif

namespace opir::net {
namespace {

void InitOnce() {
#ifdef _WIN32
  static std::once_flag flag;
  std::call_once(flag, [] {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
      throw NetError("WSAStartup failed");
    }
  });
#endif
}

std::string LastError() {
#ifdef _WIN32
  return "winsock error " + std::to_string(WSAGetLastError());
#else
  return std::strerror(errno);
#endif
}

void SetNoDelay(intptr_t fd) {
  int one = 1;
  setsockopt(static_cast<decltype(socket(0, 0, 0))>(fd), IPPROTO_TCP,
             TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
}

using RawSock = decltype(socket(0, 0, 0));
RawSock Raw(intptr_t fd) { return static_cast<RawSock>(fd); }

}  // namespace

Socket::~Socket() { Close(); }

Socket::Socket(Socket&& o) noexcept
    : fd_(o.fd_.exchange(kInvalid)), sent_(o.sent_), received_(o.received_) {}

Socket& Socket::operator=(Socket&& o) noexcept {
  if (this != &o) {
    Close();
    fd_ = o.fd_.exchange(kInvalid);
    sent_ = o.sent_;
    received_ = o.received_;
  }
  return *this;
}

void Socket::Close() {
  const intptr_t fd = fd_.exchange(kInvalid);
  if (fd != kInvalid) OPIR_CLOSE(Raw(fd));
}

void Socket::Abort() {
#ifdef _WIN32
  // Winsock does not wake a blocked recv() on shutdown(); closing does.
  Close();
#else
  const intptr_t fd = fd_.load();
  if (fd != kInvalid) shutdown(Raw(fd), SHUT_RDWR);
#endif
}

void Socket::SendAll(const uint8_t* data, size_t n) {
  while (n > 0) {
    const int chunk = static_cast<int>(std::min<size_t>(n, 1u << 30));
#ifdef _WIN32
    const int r = send(Raw(fd_), reinterpret_cast<const char*>(data), chunk, 0);
#else
    const ssize_t r = send(Raw(fd_), data, chunk, MSG_NOSIGNAL);
#endif
    if (r <= 0) throw NetError("send failed: " + LastError());
    data += r;
    n -= static_cast<size_t>(r);
    sent_ += static_cast<uint64_t>(r);
  }
}

bool Socket::RecvAll(uint8_t* data, size_t n) {
  size_t got = 0;
  while (got < n) {
    const int chunk = static_cast<int>(std::min<size_t>(n - got, 1u << 30));
    const auto r = recv(Raw(fd_), reinterpret_cast<char*>(data + got), chunk, 0);
    if (r == 0) {
      if (got == 0) return false;
      throw NetError("connection closed mid-message");
    }
    if (r < 0) throw NetError("recv failed: " + LastError());
    got += static_cast<size_t>(r);
    received_ += static_cast<uint64_t>(r);
  }
  return true;
}

Socket Connect(const std::string& host, uint16_t port) {
  InitOnce();
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const std::string port_str = std::to_string(port);
  if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
    throw NetError("cannot resolve " + host);
  }
  std::string err;
  for (addrinfo* ai = res; ai; ai = ai->ai_next) {
    RawSock fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd == static_cast<RawSock>(-1)) continue;
    if (connect(fd, ai->ai_addr, static_cast<SockLen>(ai->ai_addrlen)) == 0) {
      freeaddrinfo(res);
      SetNoDelay(static_cast<intptr_t>(fd));
      return Socket(static_cast<intptr_t>(fd));
    }
    err = LastError();
    OPIR_CLOSE(fd);
  }
  freeaddrinfo(res);
  throw NetError("cannot connect to " + host + ":" + port_str + " (" + err + ")");
}

Listener::Listener(const std::string& bind_addr, uint16_t port) {
  InitOnce();
  RawSock fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == static_cast<RawSock>(-1)) throw NetError("socket failed");
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one),
             sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, bind_addr.c_str(), &addr.sin_addr) != 1) {
    OPIR_CLOSE(fd);
    throw NetError("bad bind address " + bind_addr);
  }
  if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      listen(fd, 64) != 0) {
    const std::string e = LastError();
    OPIR_CLOSE(fd);
    throw NetError("cannot listen on " + bind_addr + ":" +
                   std::to_string(port) + " (" + e + ")");
  }
  SockLen len = sizeof(addr);
  getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
  port_ = ntohs(addr.sin_port);
  fd_ = static_cast<intptr_t>(fd);
}

Listener::~Listener() { Close(); }

void Listener::Close() {
  if (fd_ != Socket::kInvalid) {
#ifdef _WIN32
    OPIR_CLOSE(Raw(fd_));
#else
    shutdown(Raw(fd_), SHUT_RDWR);
    OPIR_CLOSE(Raw(fd_));
#endif
    fd_ = Socket::kInvalid;
  }
}

Socket Listener::Accept() {
  if (fd_ == Socket::kInvalid) throw NetError("listener closed");
  RawSock c = accept(Raw(fd_), nullptr, nullptr);
  if (c == static_cast<RawSock>(-1)) throw NetError("accept failed: " + LastError());
  SetNoDelay(static_cast<intptr_t>(c));
  return Socket(static_cast<intptr_t>(c));
}

void SendFrame(Socket& s, uint8_t type, const Bytes& payload) {
  if (payload.size() > kMaxFrameBytes) throw NetError("frame too large");
  uint8_t hdr[8] = {'O', 'P', type, 0};
  const uint32_t len = static_cast<uint32_t>(payload.size());
  std::memcpy(hdr + 4, &len, 4);
  s.SendAll(hdr, sizeof(hdr));
  if (!payload.empty()) s.SendAll(payload.data(), payload.size());
}

bool RecvFrame(Socket& s, Frame* f, uint32_t max_bytes) {
  uint8_t hdr[8];
  if (!s.RecvAll(hdr, sizeof(hdr))) return false;
  if (hdr[0] != 'O' || hdr[1] != 'P' || hdr[3] != 0) {
    throw NetError("bad frame header");
  }
  uint32_t len;
  std::memcpy(&len, hdr + 4, 4);
  if (len > max_bytes) throw NetError("frame exceeds limit");
  f->type = hdr[2];
  f->payload.resize(len);
  if (len > 0 && !s.RecvAll(f->payload.data(), len)) {
    throw NetError("connection closed mid-frame");
  }
  return true;
}

void SplitHostPort(const std::string& addr, std::string* host, uint16_t* port) {
  const auto colon = addr.rfind(':');
  if (colon == std::string::npos) throw std::invalid_argument("expected host:port");
  *host = addr.substr(0, colon);
  const uint64_t p = ParseU64(addr.substr(colon + 1), "port");
  if (p == 0 || p > 65535) throw std::invalid_argument("bad port");
  *port = static_cast<uint16_t>(p);
}

}  // namespace opir::net
