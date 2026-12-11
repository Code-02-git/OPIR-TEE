// opir_keygen: test keys for the SGX simulation build.
//
//   attest-root  Signing key of the *simulated* quoting enclave used by the
//                SGX simulation build (a stand-in for Intel's attestation
//                infrastructure; the SGX hardware build uses real DCAP quotes
//                and needs no such key).

#include <cstdio>
#include <filesystem>
#include <iostream>

#include "common/session.hpp"

using namespace opir;

static void Usage() {
  std::cerr <<
R"(usage:
  opir_keygen attest-root --out-dir DIR   writes DIR/attest_root.key, .pub
Private keys are DER, written with owner-only permissions; public keys hex.
)";
}

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  const std::string cmd = argv[1];
  try {
    Args args(argc - 1, argv + 1);
    std::string name;
    if (cmd == "attest-root") {
      name = "attest_root";
    } else {
      Usage();
      return cmd == "help" || cmd == "--help" ? 0 : 2;
    }
    const std::filesystem::path dir(args.Get("out-dir", "."));
    std::filesystem::create_directories(dir);
    const std::string key = (dir / (name + ".key")).string();
    if (std::filesystem::exists(key) && !args.Has("force")) {
      throw std::runtime_error(key + " exists (pass --force to replace it)");
    }
    GenerateKeyPairFiles(dir.string(), name);
    std::printf("wrote %s and %s\n", key.c_str(),
                (dir / (name + ".pub")).string().c_str());
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "opir_keygen " << cmd << ": " << e.what() << "\n";
    return 1;
  }
}
