#include "server/host.hpp"

#include <cstdio>

#include "common/protocol.hpp"

namespace opir {

using proto::Msg;

Host::Host(EnclaveService& service, const std::string& bind_addr,
           uint16_t port, const HostOptions& opts)
    : service_(service), listener_(bind_addr, port), opts_(opts) {}

Host::~Host() { Stop(); }

void Host::Start() {
  accept_thread_ = std::thread([this] { Run(); });
}

uint32_t Host::ActiveConnections() {
  std::lock_guard<std::mutex> lock(conn_mu_);
  return active_;
}

void Host::Run() {
  while (!stopping_) {
    net::Socket s;
    try {
      s = listener_.Accept();
    } catch (const net::NetError&) {
      if (stopping_) break;
      continue;
    }
    std::unique_lock<std::mutex> lock(conn_mu_);
    if (stopping_) break;
    if (opts_.max_connections != 0 && active_ >= opts_.max_connections) {
      lock.unlock();
      if (opts_.verbose) {
        std::fprintf(stderr, "[host] refusing a connection: %u already open\n",
                     opts_.max_connections);
      }
      try {
        net::SendFrame(s, static_cast<uint8_t>(Msg::kError),
                       proto::EncodeErrorMessage(
                           "server busy: too many open connections"));
      } catch (const std::exception&) {
      }
      continue;  // s closes here
    }
    ++active_;
    lock.unlock();
    try {
      std::thread([this, sock = std::move(s)]() mutable {
        Serve(std::move(sock));
      }).detach();
    } catch (const std::system_error&) {
      // No thread for it: drop the connection.
      std::lock_guard<std::mutex> l(conn_mu_);
      --active_;
      conn_cv_.notify_all();
    }
  }
}

void Host::Stop() {
  if (stopping_.exchange(true)) {
    if (accept_thread_.joinable()) accept_thread_.join();
    std::unique_lock<std::mutex> lock(conn_mu_);
    conn_cv_.wait(lock, [this] { return active_ == 0; });
    return;
  }
  listener_.Close();
  if (accept_thread_.joinable()) accept_thread_.join();
  std::unique_lock<std::mutex> lock(conn_mu_);
  for (net::Socket* s : open_sockets_) s->Abort();
  conn_cv_.wait(lock, [this] { return active_ == 0; });
}

void Host::Serve(net::Socket sock) {
  bool registered = false;
  {
    std::lock_guard<std::mutex> lock(conn_mu_);
    if (!stopping_) {
      open_sockets_.push_back(&sock);
      registered = true;
    }
  }
  if (registered) {
    try {
      net::Frame f;
      while (net::RecvFrame(sock, &f)) Handle(sock, f);
    } catch (const std::exception& e) {
      if (opts_.verbose && !stopping_) {
        std::fprintf(stderr, "[host] connection error: %s\n", e.what());
      }
    }
  }
  std::lock_guard<std::mutex> lock(conn_mu_);
  if (registered) open_sockets_.remove(&sock);
  sock.Close();
  --active_;
  conn_cv_.notify_all();
}

Reply Host::CallEnclave(uint8_t type, const Bytes& payload) {
  if (opts_.max_inflight == 0) return service_.Handle(type, payload);
  {
    std::unique_lock<std::mutex> lock(inflight_mu_);
    inflight_cv_.wait(lock, [this] { return inflight_ < opts_.max_inflight; });
    ++inflight_;
  }
  struct Release {
    Host* h;
    ~Release() {
      std::lock_guard<std::mutex> lock(h->inflight_mu_);
      --h->inflight_;
      h->inflight_cv_.notify_one();
    }
  } release{this};
  return service_.Handle(type, payload);
}

void Host::Handle(net::Socket& sock, const net::Frame& f) {
  // Every connection has its own thread and the enclave serves requests
  // concurrently: the public-key work of queries from different clients
  // overlaps, and their lookups are batched together inside the enclave.
  Stopwatch sw;
  Reply r = CallEnclave(f.type, f.payload);
  const double host_sec = sw.Seconds();
  if (r.type == static_cast<uint8_t>(Msg::kQueryResponse)) {
    // T_server of Table 4: the wall time of the enclave call, measured by
    // the host, i.e. everything the server does for a query except network
    // I/O (ECALL transition, Dec(sk1), FindItemTree, Enc(pk2)). It includes
    // waiting for a free ECALL slot when max_inflight is reached. The
    // enclave's own breakdown stays in timing.
    try {
      proto::QueryResponse q = proto::DecodeQueryResponse(r.payload);
      q.host_sec = host_sec;
      r.payload = proto::Encode(q);
    } catch (const std::exception&) {
    }
  }
  if (opts_.verbose) {
    // Only public metadata: the statistics the enclave returns anyway.
    try {
      switch (static_cast<Msg>(r.type)) {
        case Msg::kPreprocessDone: {
          const PreprocessStats st = proto::DecodePreprocessStats(r.payload);
          std::fprintf(stderr,
                       "[host] preprocessed %llu records in %.3f s "
                       "(shuffle %.3f, initialize %.3f, create tree %.3f)\n",
                       static_cast<unsigned long long>(st.num_records),
                       st.total_sec, st.shuffle_sec, st.initialize_sec,
                       st.create_tree_sec);
          break;
        }
        case Msg::kUpdateDone: {
          const UpdateStats st = proto::DecodeUpdateStats(r.payload);
          std::fprintf(stderr, "[host] applied update epoch %llu in %.3f s\n",
                       static_cast<unsigned long long>(st.epoch), st.total_sec);
          break;
        }
        case Msg::kError:
          std::fprintf(stderr, "[host] request failed: %s\n",
                       proto::DecodeErrorMessage(r.payload).c_str());
          break;
        default:
          break;
      }
    } catch (const std::exception&) {
    }
  }
  net::SendFrame(sock, r.type, r.payload);
}

}  // namespace opir
