// opir_client: client C.

#include <cstdio>
#include <iostream>

#include "client/client.hpp"

using namespace opir;

static void Usage() {
  std::cerr <<
R"(usage: opir_client --server H:P <trust anchor> --index I[,I2,...] [--timing]

Retrieves DB[I] privately. Prints "index found data" per query; with
--timing also the client/server time breakdown and bytes on the wire.
A fresh key pair (pk2, sk2) is generated for every query.

)" << kTrustUsage;
}

int main(int argc, char** argv) {
  try {
    Args args(argc, argv);
    if (args.Has("help") || !args.Has("server") || !args.Has("index")) {
      Usage();
      return args.Has("help") ? 0 : 2;
    }
    const ServerTrust trust = TrustFromArgs(args);

    Client client(args.Require("server"), trust);

    const bool timing = args.Has("timing");
    for (uint64_t index : ParseU64List(args.Require("index"))) {
      ClientQueryStats st;
      const QueryResult r = client.Query(index, &st);
      if (r.found) {
        std::printf("%llu found %llu\n", static_cast<unsigned long long>(index),
                    static_cast<unsigned long long>(r.data));
      } else {
        std::printf("%llu not-found\n", static_cast<unsigned long long>(index));
      }
      if (timing) {
        std::printf(
            "  client: keygen %.3f ms, encrypt %.3f ms, round trip %.3f ms, "
            "decrypt %.3f ms, total %.3f ms\n"
            "  server: enclave call %.3f ms (host clock; inside: decrypt %.3f, "
            "FindItemTree %.3f, encrypt %.3f, total %.3f ms)\n"
            "  bytes: up %llu, down %llu\n",
            st.keygen_sec * 1e3, st.encrypt_sec * 1e3, st.round_trip_sec * 1e3,
            st.decrypt_sec * 1e3, st.total_sec * 1e3, st.server_host_sec * 1e3,
            st.server.decrypt_sec * 1e3, st.server.find_sec * 1e3,
            st.server.encrypt_sec * 1e3, st.server.total_sec * 1e3,
            static_cast<unsigned long long>(st.bytes_up),
            static_cast<unsigned long long>(st.bytes_down));
      }
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "opir_client: " << e.what() << "\n";
    return 1;
  }
}
