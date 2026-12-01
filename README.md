# OPIR & Updatable-OPIR from Trusted Hardware

C++20 implementation of **OPIR** (Base OPIR) and **Updatable-OPIR** (*Towards Practical Doubly-efficient Outsourced PIR from Trusted Hardware with Reusable Offline Preprocessing*), built on:
- [`obliviouslabs/oram`](third_party/oram-oblmap): `ODSL::ParOMap`, `ODSL::OHashMap`, `RecursiveORAM`, `CircuitORAM`, `HeapTree`, 4 KB encrypted/authenticated external-memory pages, and vendored BearSSL
- [`odslib/oblsort`](third_party/oblsort-main): `EM::Algorithm::KWayButterflyOShuffle` for `OblivShuffleDB`

## Architecture & Repository Layout

- `src/crypto_primitives.{hpp,cpp}`: ECIES (NIST P-256 ECDH + SHA-256 + AES-128-GCM), record AEAD (`EncryptedRecord`), fixed-size query/response payloads (`101 B` query, `110 B` response), and simulated SGX attestation (`AttestationAuthority`)
- `src/oblsort_bridge.{hpp,cpp}`: Isolated shared-library bridge (`oblsort_bridge`) wrapping `KWayButterflyOShuffle` over 4 KB external-memory pages (`ShuffledRecord`, 24 bytes)
- `src/opir_protocol.{hpp,cpp}`: `DatabaseOwner`, `Client`, and `ServerEnclave` implementing:
  - TTP-free initialization & preprocessing (`SetupAndEncryptDB`, `PreProcessDB` with atomic key/state updates and `< 256` `OHashMap` fallback)
  - Oblivious single-item sharded lookups (`ExecuteQuery` / `ParOMap::FindSingleOblivious`)
  - Constant-size epoch updates enforcing Assumption `(H6)` (`PrepareEpochUpdate`, `PrepareNextPendingEpoch`, `Update` with additions then deletions and capacity-overflow checking)
  - Optional `OPIR_SWAP_DIR` `mmap` backing on Linux for large backends (such as $N_s = 2^{30}$)
- `src/main_bench.cpp`: Section 6 / Table 4 throughput and latency benchmark (`opir_bench`)
- `tests/test_opir.cpp`: GoogleTest suite (`test_opir`, 10 tests across 5 suites)
- `sgx/`: Experimental Intel SGXv2 Enclave/App skeleton (`Enclave.edl`, `Enclave.cpp`, `App.cpp`, `Makefile`, `Enclave.config.xml`) targeting Ubuntu 22.04 + Intel SGX SDK (source-patched; requires Linux + Intel SGX SDK to compile)
- `scripts/`: Linux build (`scripts/build_linux.sh`) and Azure `Standard_DC32ds_v3` runner (`scripts/run_azure_dc32ds_v3.sh`)
- `Dockerfile`: Reproducible Ubuntu 22.04 LTS build & test image

## Azure `Standard_DC32ds_v3` (Ubuntu 22.04 LTS SGXv2)

### 1. Host-Mode Linux Build & Benchmarks (up to $2^{30}$)

Install dependencies:
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libboost-dev libgtest-dev
```

Build and run unit tests:
```bash
chmod +x scripts/build_linux.sh scripts/run_azure_dc32ds_v3.sh
./scripts/build_linux.sh
```

Run the benchmark suite (`2^20`, `2^24`, `2^28` in RAM, and `2^30` using `OPIR_SWAP_DIR` on local NVMe/SSD if `/mnt` is writable):
```bash
./scripts/run_azure_dc32ds_v3.sh
```
Or run manually with custom parameters:
```bash
OPIR_SWAP_DIR=/mnt/opir_swap ./build-linux/opir_bench \
  --sizes 20,24,28,30 --repeats 10 --shards 16 --cache-mb 8192 --shuffle-mb 2048
```

### 2. Intel SGXv2 Enclave Build (`sgx/`)

With the Intel SGX SDK installed on Ubuntu 22.04 (`Standard_DC32ds_v3`):
```bash
source /opt/intel/sgxsdk/environment
cd sgx
make SGX_MODE=HW SGX_PRERELEASE=1   # or SGX_MODE=SIM for simulation
./opir_sgx.elf 65536 16 128
```
Notes:
- `sgx/Enclave/Enclave.config.xml` configures `HeapMaxSize = 0x2800000000` (160 GiB inside the 192 GiB EPC) and `TCSNum = 64` for 32-core execution.
- Note that `sgx/Enclave/Enclave.cpp` passes `enc_db` as an EDL `[in]` buffer and uses in-EPC `Algorithm::OrShuffle` (unlike the host library's `oblsort_bridge`), and is intended as an SGX reference wrapper rather than $2^{30}$-scale EPC preprocessing.

### 3. Docker (Ubuntu 22.04 LTS)
```bash
docker build -t opir-tee:linux .
docker run --rm opir-tee:linux
```

## Windows Build (MSYS2 UCRT64)
```bash
export PATH=/ucrt64/bin:$PWD/build:$PATH
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
ninja -C build
ctest --test-dir build --output-on-failure
./build/test_opir.exe
./build/opir_bench.exe --sizes 20,24 --repeats 10
```

## Verification & Observed Results

### Test Suite (`10/10` Passing via `test_opir.exe` & `ctest`)
- `CryptoPrimitivesTest.IndCpaRandomizationAndAttestation`
- `CryptoPrimitivesTest.TamperedCiphertextsAndWrongKeysThrow`
- `OblivShuffleTest.SmallAndButterflyShuffleArePermutations`
- `BaseOpirTest.SmallDatasetEndToEnd`
- `BaseOpirTest.ShardedParOMapEndToEnd`
- `BaseOpirTest.BoundaryKeysZeroAndMaxAndEmptyDb`
- `BaseOpirTest.ErrorStatesMultiClientKeyRotationAndLifecycle`
- `UpdatableOpirTest.EpochPaddingExcessSplittingAndH6Enforcement`
- `UpdatableOpirTest.ZeroKeyProtectedAgainstDummiesOverwriteAndSameEpochOrder`
- `ObliviousnessTest.TranscriptSizesInvariantAcrossQueriesAndEpochs`

### Reference Benchmark (`opir_bench.exe --sizes 20,24 --repeats 10`)
Measured in Release mode on Windows (MSYS2 UCRT64, 8 OpenMP threads, `shards=4`, `cache=128 MiB`, `shuffle_heap=64 MiB`, `B^+_max=256`, `B^-_max=32`):

| Protocol | $N_s$ | DB (MB) | Preproc (s) | Update (s) | Online (s) | Tput (GB/s) | Query / Resp (B) | Verified |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Our OPIR | 1,048,576 ($2^{20}$) | 16.78 | 1.490 | 0.000 | 0.000325 | 51.638 | 101 / 110 | YES |
| Our Updatable-OPIR | 1,048,576 ($2^{20}$) | 16.78 | 1.522 | 0.032 | 0.000278 | 60.267 | 101 / 110 | YES |
| Our OPIR | 16,777,216 ($2^{24}$) | 268.44 | 113.739 | 0.000 | 0.000894 | 300.374 | 101 / 110 | YES |
| Our Updatable-OPIR | 16,777,216 ($2^{24}$) | 268.44 | 113.903 | 0.164 | 0.001104 | 243.199 | 101 / 110 | YES |

## Known Design Notes
- **Simulated Attestation in Host Mode**: `AttestationAuthority` in `src/crypto_primitives.cpp` simulates remote attestation via ECDSA P-256 in process; replace with Intel DCAP quote generation/verification when deploying on hardware SGX.
- **Single Active `ServerEnclave` per Process**: `obliviouslabs/oram` uses a process-global `EM::Backend::g_DefaultBackend`, so sequential `ServerEnclave` lifecycles are supported cleanly, while concurrent preprocessed `ServerEnclave` instances in the same process share one backend slot.
