// opir_server_sgx: server S with the enclave in Intel SGX.
//
// The trusted part runs in a signed SGX enclave (hardware, SGX_MODE=HW, or the SDK's simulation,
// SGX_MODE=SIM) and is reached through ecall_handle.

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <thread>

#include "common/net.hpp"
#include "common/protocol.hpp"
#include "server/host.hpp"
#include "common/session.hpp"
#include "sgx/host/sgx_enclave.hpp"

using namespace opir;

static void Usage() {
  std::cerr <<
R"(usage:
  opir_server_sgx serve --enclave FILE.signed.so --capacity N
                        (--dcap | --sim-attest-root-key FILE) [options]
  opir_server_sgx identity --enclave FILE.signed.so [--mrenclave-out FILE]

serve options:
  --listen ADDR:PORT        bind address (default 127.0.0.1:7000; port 0 = any)
  --b-plus N --b-minus N    B+max, B-max (default 256, 32)
  --enclave-cache-mb N      ORAM tree-top cache inside the enclave (default 64)
  --shuffle-heap-mb N       oblsort working memory (default 64)
  --threads N               OpenMP worker threads inside the enclave for the
                            batched map operations (default: cores, at most
                            32); the map gets threads/2 shards
  --max-query-batch N       most lookups per FindBatch (default 256)
  --max-connections N       connections served at once (default 256)
  --max-inflight N          ECALLs at once (default 32). The enclave needs
                            threads + max-inflight + 1 <= its TCSNum
                            (-DOPIR_SGX_TCS, default 72)
  quote (pick one):
    --dcap                  hardware: genuine DCAP quote (SGX_MODE=HW build)
    --sim-attest-root-key F simulation build only: quote signed by this root
                            key; it reports the enclave's real MRENCLAVE
  --debug                   load as a debug enclave: only for an enclave
                            built with -DOPIR_SGX_DEBUG=ON (DisableDebug=0),
                            never for the default SIM and HW builds
  --port-file FILE --verbose
)";
}

namespace {

void PrintIdentity(const sgxhost::Identity& id) {
  std::printf("  MRENCLAVE=%s\n  MRSIGNER=%s\n  ISVPRODID=%u ISVSVN=%u%s\n",
              ToHex(id.mr_enclave).c_str(), ToHex(id.mr_signer).c_str(),
              id.isv_prod_id, id.isv_svn, id.debug() ? " (DEBUG enclave)" : "");
}

int Serve(const Args& args) {
  sgxcfg::InitConfig ic;
  ic.capacity = args.GetU64("capacity", 0);
  if (ic.capacity == 0) throw std::invalid_argument("--capacity is required");
  ic.b_plus_max = args.GetU32("b-plus", 256);
  ic.b_minus_max = args.GetU32("b-minus", 32);
  ic.enclave_cache_bytes = args.GetU64Max("enclave-cache-mb", 64, 1ULL << 40) << 20;
  ic.shuffle_heap_bytes = args.GetU64Max("shuffle-heap-mb", 64, 1ULL << 40) << 20;
  const uint32_t cores = std::max(1u, std::thread::hardware_concurrency());
  ic.threads = args.GetU32("threads", std::min(cores, 32u));
  ic.max_query_batch = args.GetU32("max-query-batch", 256);
  ic.max_inflight = args.GetU32("max-inflight", 32);
  HostOptions hopts;
  hopts.verbose = args.Has("verbose");
  hopts.max_connections =
      args.GetU32("max-connections", 256);
  hopts.max_inflight = ic.max_inflight;

  if (args.Has("dcap") == args.Has("sim-attest-root-key")) {
    throw std::invalid_argument("choose one of --dcap and --sim-attest-root-key");
  }
  if (args.Has("dcap")) {
    if (!sgxhost::HardwareMode()) {
      throw std::invalid_argument(
          "--dcap needs the hardware build; this binary is SGX_MODE=SIM");
    }
    ic.quote_mode = sgxcfg::QuoteMode::kDcap;
  } else {
    if (sgxhost::HardwareMode()) {
      throw std::invalid_argument(
          "the hardware build only produces DCAP quotes (--dcap)");
    }
    ic.quote_mode = sgxcfg::QuoteMode::kSimulated;
    ic.sim_root_der = ReadFileBytes(args.Require("sim-attest-root-key"));
  }

  const std::string listen = args.Get("listen", "127.0.0.1:7000");
  // Port 0 = any free port (reported through
  // --port-file). net::SplitHostPort is for connect addresses and rejects 0.
  const auto colon = listen.rfind(':');
  if (colon == std::string::npos) throw std::invalid_argument("--listen ADDR:PORT");
  const std::string host = listen.substr(0, colon);
  const uint64_t port_ul =
      colon + 1 < listen.size()
          ? ParseU64(listen.substr(colon + 1), "--listen port")
          : 0;
  if (port_ul > 65535) throw std::invalid_argument("bad --listen port");
  const uint16_t port = static_cast<uint16_t>(port_ul);

  Stopwatch sw;
  sgxhost::SgxEnclave enclave(args.Require("enclave"), args.Has("debug"));
  enclave.Init(ic);
  size_t quote_bytes = 0;
  if (ic.quote_mode == sgxcfg::QuoteMode::kDcap) quote_bytes = enclave.AttachDcapQuote();
  const sgxhost::Identity id = enclave.GetIdentity();
  const Reply info_reply =
      enclave.Handle(static_cast<uint8_t>(proto::Msg::kGetInfo), {});
  if (info_reply.type != static_cast<uint8_t>(proto::Msg::kInfo)) {
    throw std::runtime_error("enclave did not answer GET_INFO");
  }
  const proto::Info info = proto::DecodeInfo(info_reply.payload);

  Host server(enclave, host, port, hopts);
  if (args.Has("port-file")) {
    const std::string p = std::to_string(server.Port()) + "\n";
    WriteFileBytes(args.Get("port-file"), Bytes(p.begin(), p.end()));
  }
  std::printf(
      "opir_server_sgx listening on %s:%u (%s)\n"
      "  quote=%s%s map=%s capacity=%llu B+max=%u B-max=%u shards=%u "
      "threads=%u max-inflight=%u\n"
      "  pk1=%s\n",
      host.c_str(), server.Port(),
      sgxhost::HardwareMode() ? "SGX hardware" : "SGX simulation",
      attest::QuoteKindName(info.quote_kind).c_str(),
      quote_bytes ? (" (" + std::to_string(quote_bytes) + " bytes)").c_str() : "",
      MapKindName(ic.map_kind).c_str(),
      static_cast<unsigned long long>(ic.capacity), ic.b_plus_max,
      ic.b_minus_max, info.params.shards, ic.threads, ic.max_inflight,
      ToHex(info.pk1).c_str());
  PrintIdentity(id);
  std::printf("  enclave initialised in %.2f s\n", sw.Seconds());
  std::fflush(stdout);
  args.WarnUnused();
  server.Run();
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  const std::string cmd = argv[1];
  try {
    Args args(argc - 1, argv + 1);
    if (cmd == "help" || cmd == "--help") {
      Usage();
      return 0;
    }
    if (cmd == "serve") return Serve(args);
    if (cmd == "identity") {
      sgxhost::SgxEnclave enclave(args.Require("enclave"), args.Has("debug"));
      const sgxhost::Identity id = enclave.GetIdentity();
      PrintIdentity(id);
      if (args.Has("mrenclave-out")) {
        const std::string s = ToHex(id.mr_enclave) + "\n";
        WriteFileBytes(args.Require("mrenclave-out"), Bytes(s.begin(), s.end()));
      }
      return 0;
    }
    Usage();
    return 2;
  } catch (const std::exception& e) {
    std::cerr << "opir_server_sgx " << cmd << ": " << e.what() << "\n";
    return 1;
  }
}
