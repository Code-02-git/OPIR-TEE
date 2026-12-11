# Artifact for the paper:  *Towards Practical Doubly-efficient Outsourced PIR from Trusted Hardware with Reusable Offline Preprocessing*.



OPIR protocol lets a data owner **O** outsource a database to an untrusted server
**S** that has an Intel SGX enclave. A client **C** then retrieves
`DB[index]` without the server learning `index`. During an offline
preprocessing step, the enclave shuffles the database obliviously and loads
it into an oblivious map in untrusted memory. After that, each query costs
O(log² N) work and one fixed-size message in each direction. The owner can
update the database in epochs that are padded to a public size, so the
server does not learn how many records changed.

The artifact implements the protocols of Figures 1–4 as three programs that
talk over TCP, with DCAP remote attestation (the paper's §3.3 setup). It
also has the benchmark behind Tables 3 and 4, and 92 unit tests, including
tests that check the memory-access traces for obliviousness.

| Party | Program | What it does |
|---|---|---|
| Owner **O** | `opir_owner` | Verifies the enclave, provisions the key `k`, encrypts and uploads the database (Fig. 1 in the Paper), sends padded update epochs (Fig. 2 in the Paper). |
| Server **S** | `opir_server_sgx` | Untrusted host plus enclave: oblivious shuffle, oblivious map build, queries (Fig. 4 in the Paper), updates (Fig. 3 in the Paper). |
| Client **C** | `opir_client` | Verifies the enclave, sends `Enc(pk1, index)` with a fresh `pk2`, decrypts the answer. |

---






### 1.  Modes

| Mode | Needs | Enclave | Attestation | Use it for |
|---|---|---|---|---|
| **SGX simulation** (`SGX_MODE=SIM`, default) | Any x86-64 Linux, WSL2 or Docker | The real signed enclave on Intel's SGX simulator | Simulated quote that carries the real MRENCLAVE | Functional badge: the full system without SGX hardware |
| **SGX hardware** (`SGX_MODE=HW`) | SGX2 CPU with DCAP (Azure DCsv3/DCdsv3) | The real enclave on the CPU | Genuine DCAP ECDSA quote, checked by O and C with Intel's QVL | Reproduced badge: the paper's numbers |

Both modes build the same signed enclave from the same code
(`src/server/enclave.cpp`), and use the same wire format and the same
programs. Only the platform under the enclave and its attestation differ.
Simulation mode gives no hardware protection, and its timings are not SGX
timings, since the simulator has no enclave transitions and no EPC paging.

The unit tests (`opir_tests`) are a test-only program. It links the
enclave's code directly so that tests can drive each protocol step and
record the untrusted-memory trace. It is built and run by
`scripts/build_sgx.sh` in both modes, but it is not a way to run the server.



---

## 2. Requirements

**Software** (installed by `scripts/install_sgx_deps_ubuntu.sh`, or already in
the Docker images). These match the paper's appendix A.2:

- Ubuntu 22.04 LTS (the paper's OS; 24.04 also works outside Docker)
- Intel SGX SDK 2.31 (2.23 tested too) and Intel SGX-SSL (OpenSSL 3.5 inside the enclave)
- CMake ≥ 3.20, GNU Make, Ninja, GCC 11 (C++20)
- OpenMP, GoogleTest, Boost headers, OpenSSL 3 (outside the enclave)
- HW mode only: Intel SGX PSW and DCAP libraries (`libsgx-urts`, `libsgx-dcap-ql`,
  `libsgx-dcap-quote-verify`) and a quote provider (Intel's QPL: PCK certificates from Azure THIM,
  collateral from Intel PCS; no PCCS needed)
- Docker (optional, recommended): `docker/Dockerfile.sgx-sim` and
  `docker/Dockerfile.sgx-hw` build everything on Ubuntu 22.04

**Hardware**

- SIM mode: any x86-64 CPU with AES-NI, AVX2 and BMI2, 4+
  cores, 8 GB RAM (the SIM server reserves its 4 GB enclave heap at start).
- HW mode, as in the paper: Azure **Standard_DC32ds_v3** (Intel Xeon
  Platinum 8370C, 32 vCPUs, 256 GB RAM, 192 GB EPC, SGX2), Ubuntu 22.04.
  Use security type *Standard* or *Trusted launch*. A *Confidential VM*
  has no `/dev/sgx_enclave`. A DC4ds_v3 is enough up to about 2^24 records.
  The paper's client was a separate low-end machine (Core i3-1115G4,
  8 GB). Any second Azure VM in the same virtual network works.

**Data.** Synthetic. The benchmark generates N records of 16 bytes
(64-bit index, 64-bit value) from a fixed seed. Nothing has to be
downloaded.

---

## 3. Kick the tires ( SGX simulation)

Run everything from the repository root.

No SGX hardware is needed: the real signed enclave runs on Intel's SGX
simulator.

### Option A: Docker (recommended)

```bash
docker build -f docker/Dockerfile.sgx-sim -t opir-sgx-sim .   # installs SDK + SGX-SSL, builds, runs 92 tests
docker run --rm opir-sgx-sim                                  # three-party end-to-end run on the SGX enclave
```

The build ends with the unit test summary and the enclave identity:

```
[  PASSED  ] 92 tests.
== enclave identity
MRENCLAVE (from sgx_sign): <64 hex digits>
```

`docker run` starts S, O and C as separate processes. It runs queries
before and after an update epoch, recovery from a lost reply, a client
pinned to a wrong MRENCLAVE, setup after a server restart and the TCS limit,
and prints `E2E OK (SIM)` at the end (the script's comments list every step).

### Option B: natively on Ubuntu 22.04 (or WSL2)

```bash
bash scripts/sgx_sim_check.sh      # installs SDK + SGX-SSL (sudo), builds SIM, runs 92 tests and e2e_sgx.sh SIM
```

It ends with `SGX simulation check passed.` On Windows, run it inside WSL2
(Ubuntu 22.04), in a folder under the Linux home, not under `/mnt/c`.



## 4. Full evaluation in SGX simulation mode

On Ubuntu 22.04 (or 24.04, WSL2), natively. Or run the same commands
inside the Docker image from §3:
`docker run --rm -it opir-sgx-sim bash`.

```bash
sudo bash scripts/install_sgx_deps_ubuntu.sh     # SDK -> /opt/intel/sgxsdk, SGX-SSL -> /opt/intel/sgxssl (about 15 min)
bash scripts/build_sgx.sh                        # SGX_MODE=SIM is the default; builds, signs, runs 92 tests (2 min)
bash scripts/e2e_sgx.sh SIM                      # E1, C1-C2               (< 1 min)
bash scripts/stress_sgx.sh SIM                   # E3, C4                  (< 1 min)
bash scripts/check_parallel_sgx.sh SIM --compare # E6, C8 (speed-up only)  (< 1 min)
bash scripts/run_table4_sgx.sh SIM --sizes 16,18,20 --repeats 3   # E4/E5 pipeline (< 1 min)
./build-sgx-sim/opir_tests --gtest_filter='*Oblivious*:PaperFigures.*'   # E2, E1
```

`bash scripts/sgx_sim_check.sh` runs the install, the build and
`e2e_sgx.sh SIM` in one go.

If download.01.org cannot be reached, build the SDK from GitHub sources
first: `bash scripts/build_sgx_sdk_from_source.sh` (about 35 minutes). The
install script then skips the SDK.

**Memory.** The enclave heap (4096 MB by default) is reserved when the
server starts, also in simulation. On a machine with less than 8 GB, build
with `bash scripts/build_sgx.sh SIM -DOPIR_SGX_HEAP_MB=1024`. That is
enough for `e2e_sgx.sh` and `stress_sgx.sh`, but not for `run_table4_sgx.sh`.

**An existing SGX image.** If you already have an Ubuntu 22.04 SGX
development image (for example with the SDK in `/dockerfiles/sgxsdk`),
`docker/Dockerfile.sgx-on-base --build-arg BASE=<image> --build-arg SDK_DIR=/dockerfiles/sgxsdk`
adds SGX-SSL, quote verification and the quote provider, then builds SIM
and HW. All scripts follow `$SGX_SDK`.

---

## 5. Full evaluation on SGX hardware (Azure Standard_DC32ds_v3)

[docs/AZURE.md](docs/AZURE.md) is the full runbook: VM creation, DCAP on
Azure, enclave heap per database size, the two-VM setup and expected run
times. The short version:

**5.1 Create the VM.** Azure Standard_DC32ds_v3, Ubuntu 22.04 LTS Gen2,
security type *Standard* or *Trusted launch*. Then:

```bash
ls /dev/sgx_enclave /dev/sgx_provision                 # both must exist
sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure   # SDK, SGX-SSL, PSW, DCAP, quote provider (THIM + Intel PCS)
sudo usermod -aG sgx,sgx_prv "$USER"                   # log out and in again
bash scripts/check_sgx_hw_env.sh                       # preflight: must end with "no failures"
```

**5.2 Build.** The enclave heap is fixed when the enclave is signed, so
build for the largest size you will run:

```bash
bash scripts/build_sgx.sh HW                           # 4 GB heap: up to 2^20
bash scripts/build_sgx.sh HW -DOPIR_SGX_HEAP_MB=32768  # up to 2^28 (Table 3, Table 4 row 2^28)
bash scripts/build_sgx.sh HW -DOPIR_SGX_HEAP_MB=98304  # up to 2^30
bash scripts/check_sgx_hw_env.sh build-sgx-hw          # checks the build: PSW runtime, heap fits the EPC
```

The HW build also builds O and C with Intel's quote verification library
(`-DOPIR_DCAP_VERIFY=ON`): 91 tests pass and 1 is skipped (it needs the
simulated-quote path).

**5.3 Functional checks on hardware** (Azure VMs report the TCB status
`SW_HARDENING_NEEDED`, which O and C must be told to accept):

```bash
TCB="--accept-tcb SW_HARDENING_NEEDED"
bash scripts/e2e_sgx.sh HW $TCB
bash scripts/stress_sgx.sh HW --threads 32 $TCB
bash scripts/check_parallel_sgx.sh HW --threads 32 --log2n 20 --compare $TCB
```

**5.4 Tables 3 and 4.** First give loopback the paper's network: 2.2 ms
round trip at 10 Gbit/s. Then run:

```bash
sudo bash scripts/netem.sh on lo
bash scripts/run_table4_sgx.sh HW --sizes 20,24 --repeats 10 $TCB                     # Table 4, small rows
bash scripts/run_table4_sgx.sh HW --sizes 28,30 --repeats 10 $TCB                     # Table 4, large rows (heap!)
bash scripts/run_table4_sgx.sh HW --sizes 23,27,28 --repeats 10 $TCB --out results/table3_sgx_hw   # Table 3
sudo bash scripts/netem.sh off lo
```

Results go to `results/table4_sgx_hw/` (text, CSV and the server log). At
2^28 and 2^30, run O and C on a second VM, so that the owner's copy of the
database does not compete with the server for memory (docs/AZURE.md §5).

**HW in Docker.** On the Azure VM :

```bash
docker build -f docker/Dockerfile.sgx-hw -t opir-sgx-hw .
SGX="--device /dev/sgx_enclave --device /dev/sgx_provision --network host"
docker run --rm $SGX opir-sgx-hw                          # preflight, then e2e_sgx.sh HW
docker run --rm -it $SGX -v "$PWD/results:/opir/results" opir-sgx-hw bash   # then 6.3-6.4 as written
```

---

## 6. Running the three parties by hand

Use three terminals in the repository root. `B` is the build folder,
`build-sgx-sim` or `build-sgx-hw`.

```bash
B=build-sgx-sim

# Terminal 1: server S
$B/opir_keygen attest-root --out-dir keys                          # SIM only: test attestation root
$B/opir_server_sgx serve --enclave $B/opir_enclave.signed.so \
   --listen 127.0.0.1:7000 --capacity 200000 \
   --sim-attest-root-key keys/attest_root.key                      # HW: replace this line by --dcap

# Terminals 2 and 3: the trust anchor O and C check the quote against
T="--attest-root keys/attest_root.pub --sim-mrenclave $B/opir_enclave.mrenclave"
#  HW: T="--mrenclave $B/opir_enclave.mrenclave --accept-tcb SW_HARDENING_NEEDED"

# Terminal 2: owner O (setup = attest + provision k; outsource = encrypt, upload, preprocess)
awk 'BEGIN { for (i = 1; i <= 100000; i++) print i "," i * 7 }' > db.csv
$B/opir_owner setup     --server 127.0.0.1:7000 --state o.state $T
$B/opir_owner outsource --server 127.0.0.1:7000 --state o.state --db db.csv

# Terminal 3: client C
$B/opir_client --server 127.0.0.1:7000 $T --index 3,700,123456 --timing

# Terminal 2: updates, sent in padded epochs of exactly B+max additions and B-max deletions
$B/opir_owner add    --state o.state --index 123456 --data 42
$B/opir_owner delete --state o.state --index 3
$B/opir_owner flush  --server 127.0.0.1:7000 --state o.state

# Terminal 3
$B/opir_client --server 127.0.0.1:7000 $T --index 3,123456      # 3 not-found, 123456 found 42
```

The client prints, per query:

```
3 found 21
  client: keygen 0.831 ms, encrypt 0.496 ms, round trip 1.195 ms, decrypt 0.329 ms, total 2.852 ms
  server: enclave call 0.980 ms (host clock; inside: decrypt 0.181, FindItemTree 0.511, encrypt 0.256, total 0.951 ms)
  bytes: up 178, down 169
```

"enclave call" is this query's T_server.

**Database and update files** hold one `index,data` record per line,
both unsigned 64-bit integers in decimal or `0x` hex. Leading zeros are
decimal (`010` is ten). There is no header line, and `#` starts a comment.
Indices must be distinct, 2^64 − 1 is reserved, and at most `--capacity`
records fit. A line that is not two such numbers stops the run with the
file name and line number. In a deletion file the data column is ignored
but must be present. `--generate N --seed S` makes a synthetic database
instead of `--db FILE`.

**Server options** (`--help` lists all): `--capacity` (most records the
store may hold), `--b-plus`/`--b-minus` (B+max/B−max, default 256/32),
`--threads` (enclave OpenMP threads, default = cores, at most 32),
`--enclave-cache-mb`/`--shuffle-heap-mb` (enclave memory for ORAM tree tops
and the shuffle, default 64 MB each), `--max-query-batch` (lookups per
batch, 256), `--max-inflight` (concurrent ECALLs, 32). O and C can pin the
public parameters with `--expect-capacity`, `--expect-b-plus`,
`--expect-b-minus` and `--expect-shards`. Every one of them is bound into
the quote's REPORTDATA ([docs/DESIGN.md §3](docs/DESIGN.md#3-how-attestation-is-bound-to-the-protocol)).

**O and C on other machines.** Start S with `--listen 0.0.0.0:7000`. The
other machine needs only `opir_owner` and `opir_client`, which
`-DOPIR_SGX=OFF` builds without the SGX SDK (only `opir_owner`, `opir_client`, `opir_keygen` and `opir_bench`; no server, enclave or ORAM code is compiled):

- SIM: `cmake -S . -B build-oc -G Ninja -DOPIR_SGX=OFF && cmake --build build-oc`,
  and copy `keys/attest_root.pub` and `opir_enclave.mrenclave` from the server.
- HW: O and C must check DCAP quotes with Intel's library, which needs no
  SGX: `sudo bash scripts/install_sgx_deps_ubuntu.sh --verifier --azure`, then
  build with `-DOPIR_SGX=OFF -DOPIR_DCAP_VERIFY=ON` (docs/AZURE.md §5).

---



### 7.  Table 4 output format



From the paper (Azure DC32ds_v3, SGX hardware, 2.2 ms RTT). These are the
outputs for the HW run:

| N | OPIR T_server | Throughput | Updatable T_server | Throughput | Preprocessing |
|---|---|---|---|---|---|
| 2^20 | 12.0 ms | 1.40 GB/s | 12.2 ms | 1.38 GB/s | 12 s |
| 2^24 | 97.8 ms | 2.74 GB/s | 98.8 ms | 2.72 GB/s | – |
| 2^28 | 142 ms | 30.25 GB/s | 145 ms | 29.62 GB/s | 30.4 min |
| 2^30 | 800 ms | 21.47 GB/s | 812 ms | 21.16 GB/s | 3.98 h |






## 8. Repository layout

```
src/common/    crypto (AES-GCM, ECIES/ECDH, ECDSA), wire protocol, TCP, attestation, DCAP parsing/verification
src/owner/     party O              src/client/   party C              src/keygen/   test attestation root
src/server/    enclave logic (enclave.cpp), request dispatch, untrusted host, ParOMap back end, oblivious shuffle
sgx/           EDL, ECALL glue, enclave config, host loader (opir_server_sgx)
bench/         Table 4 benchmark (opir_bench: plays O and C against opir_server_sgx)
tests/         92 GoogleTest tests, a test-only program (docs/TESTS.md)
scripts/       install, build, preflight, end-to-end, stress, parallelism, netem, Table 4
docker/        Dockerfile.sgx-sim, Dockerfile.sgx-hw, Dockerfile.sgx-on-base (all Ubuntu 22.04)
third_party/   obliviouslabs/oram, odslib/oblsort, BearSSL (VERSIONS.md: commits; PATCHES.md: every change)

```

## License

MIT for the OPIR code. The vendored libraries keep their own MIT licenses
(`third_party/*/LICENSE*`).

## Disclaimer

This codebase is built for research purposes only, not for production use.
