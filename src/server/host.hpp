#pragma once
// Untrusted host of server S: accepts TCP connections from the owner and from
// clients and forwards each request to the enclave (one ECALL per message).
// It only ever handles ciphertexts and public metadata.
//
// Resource limits (public configuration):
//   * max_connections: connections served at once. One more is answered
//     with an ERROR ("server busy") and closed, so a flood of idle
//     connections cannot exhaust the host's threads.
//   * max_inflight: requests inside the enclave at once (0 = no limit).
//     In SGX every concurrent ECALL needs a TCS of its own, so the SGX
//     server sets this to what the enclave was signed for; requests beyond
//     it wait in the host instead of failing with SGX_ERROR_OUT_OF_TCS.

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "common/net.hpp"
#include "server/dispatch.hpp"
#include "server/enclave.hpp"

namespace opir {

struct HostOptions {
  bool verbose = false;
  uint32_t max_connections = 256;
  uint32_t max_inflight = 0;
};

class Host {
 public:
  // Enclave code in this process (unit tests only).
  Host(Enclave& enclave, const std::string& bind_addr, uint16_t port,
       const HostOptions& opts = {});
  // Any enclave service, e.g. the SGX enclave behind its ECALL.
  Host(EnclaveService& service, const std::string& bind_addr, uint16_t port,
       const HostOptions& opts = {});
  ~Host();

  uint16_t Port() const { return listener_.Port(); }

  // Accept loop; returns after Stop().
  void Run();
  // Starts Run() on a background thread.
  void Start();
  // Closes the listener and every open connection, and waits for the
  // connection threads to finish.
  void Stop();

  // Connections being served right now (for tests).
  uint32_t ActiveConnections();

 private:
  void Serve(net::Socket sock);
  void Handle(net::Socket& sock, const net::Frame& f);
  Reply CallEnclave(uint8_t type, const Bytes& payload);

  std::unique_ptr<EnclaveService> owned_service_;
  EnclaveService& service_;
  net::Listener listener_;
  const HostOptions opts_;
  std::atomic<bool> stopping_{false};
  std::thread accept_thread_;

  // Connection threads are detached; active_ counts them and Stop() waits
  // for it to reach zero.
  std::mutex conn_mu_;
  std::condition_variable conn_cv_;
  uint32_t active_ = 0;
  std::list<net::Socket*> open_sockets_;

  // Requests inside the enclave.
  std::mutex inflight_mu_;
  std::condition_variable inflight_cv_;
  uint32_t inflight_ = 0;
};

}  // namespace opir
