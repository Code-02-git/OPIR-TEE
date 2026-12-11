# Running on Azure SGX hardware (Table 4 setting)

The paper's numbers come from an Azure **Standard_DC32ds_v3** VM: Intel Xeon
Platinum 8370C (Ice Lake) with SGX2 and 192 GiB of EPC, 32 vCPUs, 256 GiB
of RAM, and Ubuntu. The network was 10 Gbit/s with a 2.2 ms round-trip time.
This runbook rebuilds that setup with real DCAP attestation.

## 1. Create the VM

- **Size:** Standard_DC32ds_v3. DC4ds_v3 is enough to check correctness up
  to about 2^24.
- **Image:** Ubuntu Server 22.04 LTS (Gen2), as in the paper. Ubuntu 24.04
  also works with the default quote provider (section 2).
- **Security type:** Standard or Trusted launch. Do not pick "Confidential
  virtual machine": those sizes use AMD SEV-SNP or Intel TDX, not SGX
  enclaves. The paper calls its VM a "Confidential Virtual Machine", but a
  DC32ds_v3 is an SGX application-enclave VM.
- **Disk:** at least 64 GiB for the OS disk. Use a premium SSD.

The SGX driver is in the stock kernel. Check it after logging in:

```bash
ls /dev/sgx_enclave /dev/sgx_provision     # both must exist
grep -c sgx /proc/cpuinfo                  # non-zero
```

## 2. Install the SDK, SGX-SSL and DCAP with the Azure quote provider

```bash
tar xzf opir-artifact-src.tar.gz && cd opir-artifact
sudo bash scripts/install_sgx_deps_ubuntu.sh --hw --azure
sudo usermod -aG sgx,sgx_prv "$USER" && newgrp sgx_prv
```

`--hw` installs the Intel packages from Intel's apt repository:
`libsgx-dcap-ql`, `libsgx-dcap-quote-verify`, `libsgx-enclave-common`,
`libsgx-urts`, and the quoting and provisioning enclaves. `--azure` also
sets up the quote provider, the library that fetches the PCK certificates
and collateral. By default it installs Intel's `libsgx-dcap-default-qpl`
and writes `/etc/sgx_default_qcnl.conf`: PCK certificates come from Azure's
THIM service (the VM's local metadata endpoint, then
`global.acccache.azure.net`), as Microsoft documents, and the verification
collateral (TCB info, QE identity, CRLs) from Intel's PCS
(`api.trustedservices.intel.com/sgx/certification/v4/`, no API key needed).
The old file is kept as `.orig`. This works on 22.04 and 24.04, and no PCCS
is needed. On the first hardware run (December 2026) the global THIM cache
still served a QE identity issued on 2021-07-01 with nextUpdate 2021-07-31,
so with THIM as the collateral service every quote failed with
"verification collateral has expired"; the preflight now checks this.
`AZURE_COLLATERAL=thim` keeps THIM for the collateral as well. `AZURE_QPL=az sudo -E bash
scripts/install_sgx_deps_ubuntu.sh --hw --azure` installs Microsoft's
`az-dcap-client` instead, which is only published for Ubuntu 22.04 and
earlier.

Then run the preflight, which checks the CPU flags, the driver devices and
their groups, the PSW and DCAP libraries, the quote provider and its
configuration, that the configured collateral is not expired, and that the
THIM endpoint answers:

```bash
bash scripts/check_sgx_hw_env.sh
```

Every line must say `ok` (a `warn` is explained on the line). It exits 1 if
anything fails.

## 2b. Or: build and run everything in Docker

Instead of sections 2 and 3 you can use `docker/Dockerfile.sgx-hw`. It
follows the same steps (`install_sgx_deps_ubuntu.sh --azure --image`, then
`build_sgx.sh HW`) inside an Ubuntu 22.04 image, so the VM needs only
Docker and the in-kernel driver, no SGX packages:

```bash
sudo apt-get install -y docker.io && sudo usermod -aG docker "$USER" && newgrp docker
tar xzf opir-artifact-src.tar.gz && cd opir-artifact
docker build -f docker/Dockerfile.sgx-hw -t opir-sgx-hw .   # builds SGX-SSL: allow 30 min
SGX="--device /dev/sgx_enclave --device /dev/sgx_provision --network host"
docker run --rm $SGX opir-sgx-hw        # check_sgx_hw_env.sh build-sgx-hw, then e2e_sgx.sh HW
docker run --rm $SGX opir-sgx-hw bash scripts/stress_sgx.sh HW --threads 32 \
    --accept-tcb SW_HARDENING_NEEDED
docker run --rm $SGX -v "$PWD/results:/opir/results" opir-sgx-hw \
    bash scripts/run_table4_sgx.sh HW --sizes 20,24 --repeats 10 \
    --accept-tcb SW_HARDENING_NEEDED
docker run --rm -it $SGX -v "$PWD/results:/opir/results" opir-sgx-hw bash   # a shell
```

- **Devices.** `--device` passes the two SGX device nodes into the
  container; the processes there run as root, so the `sgx`/`sgx_prv` groups
  of section 2 are not needed. Without the devices, the image still starts,
  but the preflight fails at `/dev/sgx_enclave`.
- **Quotes.** The server gets its quote in-process from `libsgx-dcap-ql`
  (the quoting and provisioning enclaves come with the image), so no
  `aesmd` service is needed. On Azure the quote provider reads PCK
  certificates and collateral from THIM, so no PCCS either.
  `--network host` lets it reach the VM's metadata endpoint
  (169.254.169.254) and lets O and C on another machine reach the server.
  Elsewhere, build with `--build-arg AZURE=0` and mount your PCCS settings:
  `-v /etc/sgx_default_qcnl.conf:/etc/sgx_default_qcnl.conf:ro`.
- **uRTS.** The server is linked without a run path and loads
  `libsgx_urts.so.2` from Intel's runtime package; the image build fails if
  the SDK's stub could be picked up instead.
- **Identity.** The image build generates its own signing key, so each
  image has its own MRENCLAVE and MRSIGNER. Give O and C the one from the
  image that runs the server:
  `docker run --rm opir-sgx-hw cat build-sgx-hw/opir_enclave.mrenclave`.
  The image build cannot load the enclave (no devices during
  `docker build`); `opir_server_sgx identity` works once the container
  runs with the devices.
- **Larger databases.** The heap is fixed at build time (section 3):
  `docker build --build-arg CMAKE_ARGS="-DOPIR_SGX_HEAP_MB=32768" ...`.
  Do not set a memory limit on the container (`--memory`): the shuffle
  and the map's ORAMs live in its untrusted memory.
- **O and C on a second VM.** The same image works there without the
  devices: run `opir_owner`/`opir_client` from `build-sgx-hw/` with
  `--network host` (they only verify quotes, through the same quote
  provider).
- **Network emulation (section 5).** With `--network host` the container
  shares the VM's loopback, so run `sudo bash scripts/netem.sh on lo` and
  `off lo` on the VM itself, around the `docker run`.
- **Versions.** The image pins SDK 2.31 and asks Intel's repository for
  PSW 2.31 / DCAP 1.28 (`--build-arg PSW_PIN=... DCAP_PIN=...`; empty means
  newest). If those are gone, apt installs the newest runtime, which also
  runs enclaves built with SDK 2.31. `/opt/intel/opir-deps.txt` in the
  image lists the packages actually installed; quote it with your results.

To start from an SGX image you already use instead, see
`docker/Dockerfile.sgx-on-base` (README, section 5): it adds SGX-SSL, the
quote verification library and the Azure quote provider, and reuses the
image's SDK wherever it is installed.

## 3. Build the hardware enclave

The enclave's heap and thread count are fixed when it is signed, so choose
them for the largest size you will run.

**Threads and TCS.** The index is obliviouslabs/oram's parallel map
(ParOMap). Its bulk load and its lookup and update batches run on OpenMP
worker threads inside the enclave, and in SGX each of those threads, like
each concurrent ECALL from the host, occupies a TCS. The server takes
`--threads T` (default: cores, at most 32; the map gets T/2 shards) and
`--max-inflight M` (ECALLs at once, default 32; further requests wait in the
host). The enclave refuses to start unless `max(T, 4) + M + 1` is at most
its TCSNum. The default `-DOPIR_SGX_TCS=72` fits the DC32ds_v3 setting
T = 32, M = 32. Every parallel region (lookup batches, update epochs,
preprocessing) runs on one dedicated enclave thread, started at enclave
initialisation, so the enclave has exactly T OpenMP threads (that thread and
T − 1 workers) no matter which ECALL thread asked for the work. Earlier
versions ran each lookup batch on the query's own ECALL thread. The thread
count was then the OpenMP default (min(TCSNum, cores) inside SGX, not T),
and sgx_omp created and tore down a team of worker threads, each on a TCS,
for every batch.

**Memory.** During preprocessing the enclave holds, for N records, the
decrypted batch (24 B per record) and ParOMap's per-shard staging hash maps
for the bulk load (about the same again), so plan for roughly **64 B × N**
at the peak, plus the oblsort working memory and the ORAM cache.
`run_table4_sgx.sh` uses 1024 MB and 256 MB for those two.

| Largest N | `OPIR_SGX_HEAP_MB` | Enclave peak (estimate) | Untrusted RAM: shuffle (transient), then the map's ORAMs |
|-----------|--------------------|-------------------------|-------------------------------------------------------|
| 2^20 | 4096 (default) | ~1.4 GB | 0.2 GB, then 0.12 GB |
| 2^24 | 8192 | ~2.4 GB | 3.2 GB, then 1.7 GB |
| 2^28 | 32768 | ~19 GB | 52 GB, then 27 GB |
| 2^30 | 98304 | ~70 GB | 206 GB, then 108 GB |

The heap sizes leave a margin, but the whole heap is committed in the EPC
when the server starts (below), so do not oversize it. The map figures are scaled from measured 2^20 and 2^22 runs
(126 MB and 402 MB including the enclave cache, about 100–120 B per record
of capacity). The map reserves 256 B per record of capacity as virtual
memory and commits pages only when written. The shuffle figure is the upper
bound that oblsort reserves (8 × 24 B × N). The map is allocated only after
the shuffle has freed its buffers, so the two figures do not add up. These are
estimates: measure the peak RSS of `opir_server_sgx` at 2^24 and 2^26 before
the large runs.
The heap is committed when the enclave is loaded, as in obliviouslabs/oram's
own SGX applications. Loading a large enclave takes longer (expect on the
order of a minute for a 96 GB heap), but no EPC page is added while the
protocol runs, so the measured times contain no page-fault overhead. The
DC32ds_v3 has 192 GB of EPC, so the 2^30 heap (plus 72 stacks of 4 MB) fits
without EPC paging; `scripts/check_sgx_hw_env.sh build-sgx-hw` checks this.

Earlier versions set `HeapMinSize` and described the heap as committed on
demand (EDMM). That never took effect: `sgx_sign` uses `HeapMinSize` only
when `MiscSelect` bit 0 is set, and with `MiscSelect` = 0 it signs SGX1
metadata only and commits the whole `HeapMaxSize` at load (it prints an
INFO line saying so). On-demand commit is now an explicit option,
`-DOPIR_SGX_EDMM=ON` (HW only, `OPIR_SGX_HEAP_MIN_MB` committed at load,
the rest added on first use). It signs an SGX2-only enclave with a
different MRENCLAVE, needs Linux 6.0 or newer, and adds an enclave page
fault for every new 4 KB heap page during preprocessing, so do not use it
for the timing tables.

For 2^30, the untrusted side still needs most of the VM's 256 GB of RAM
during the shuffle, so 2^30 is marginal on one DC32ds_v3. Run the
owner and the client on a second VM (section 5) so that their copies of the
database are not on the server. Let the large `malloc` calls through, and add
a swap file as a safety margin; if the server swaps, the preprocessing time
is no longer comparable:

```bash
sudo sysctl vm.overcommit_memory=1
sudo fallocate -l 64G /mnt/swapfile && sudo chmod 600 /mnt/swapfile \
  && sudo mkswap /mnt/swapfile && sudo swapon /mnt/swapfile
```

`/mnt` is the VM's local temporary SSD.

**Start-up time.** Every page of the heap is added to the EPC when the
server starts, before it listens, so a 96 GB enclave takes minutes to load
(the first DCAP quote can add a few more seconds while the quote provider
contacts THIM). The scripts wait for the server as long as it is running, up
to `OPIR_SERVER_START_TIMEOUT` seconds (default 1800), and stop at once with
its log if it exits. `e2e_sgx.sh` and `stress_sgx.sh` load the enclave they
are given, so for a quick check after building the 2^30 enclave, also keep a
small default build (`bash scripts/build_sgx.sh HW` in another checkout) or
expect each start to take that long.

```bash
bash scripts/build_sgx.sh HW -DOPIR_SGX_HEAP_MB=98304 -DOPIR_SGX_TCS=72
```
This builds `build-sgx-hw/`, signs the enclave and runs the unit tests. It
then prints the enclave identity:

```
MRENCLAVE (from sgx_sign): 3f1c...   <- what O and C pin
  MRENCLAVE=3f1c...
  MRSIGNER=...
  ISVPRODID=1 ISVSVN=1
```

**Signing key.** If `-DOPIR_SGX_SIGNING_KEY=` is not given, the build creates
a fresh RSA-3072 key in the build directory, so MRSIGNER changes on every
fresh build. MRENCLAVE does not depend on the key: it is a hash of the
enclave code and its configuration, and the code includes the SGX SDK's and
SGX-SSL's trusted libraries. Rebuilding the same source with the same
settings against the same SDK and SGX-SSL installation gives the same
MRENCLAVE (the build directory does not matter). Another SDK version, or the
same SDK release built from source on another machine, can give another
MRENCLAVE, so always take the value from the server's own build
(`opir_enclave.mrenclave`). O and C pin MRENCLAVE by default.

**Debug enclaves.** The enclave is built with `DisableDebug=1` unless
`-DOPIR_SGX_DEBUG=ON` is given. O and C refuse a debug enclave unless they are
started with `--allow-debug-enclave`.

## 4. End-to-end check with real DCAP quotes

First check the build: the preflight with the build folder also checks that
`opir_server_sgx` has no run path and loads the PSW's `libsgx_urts.so.2`
(not the SDK's stub), and that the enclave is signed for HW without debug.

```bash
bash scripts/check_sgx_hw_env.sh build-sgx-hw
bash scripts/e2e_sgx.sh HW
```

The script starts the server with `--dcap`, which produces a genuine ECDSA
quote over REPORTDATA = SHA-256("OPIR-reportdata-v4" || pk1 || params).
O and C check that quote with Intel's QVL, using `sgx_qv_verify_quote` and
collateral from the quote provider. Each of them then compares MRENCLAVE,
REPORTDATA, the debug bit and the TCB status. The script also checks that a
wrong MRENCLAVE is rejected, that the owner recovers from a lost update
reply, that after a server restart the owner must run setup again, and that
the enclave refuses to start when `--threads` and `--max-inflight` need more
TCS than it was signed with.

Run every script with `bash` as shown: a copy of the folder made on Windows
loses the execute bit.

**TCB status on Azure.** Azure hosts often report `SW_HARDENING_NEEDED`
because of the INTEL-SA-00615 mitigations. By default only `OK` is
accepted. `--accept-tcb` adds statuses to that list. If verification fails
with that status, accept it explicitly:

```bash
bash scripts/e2e_sgx.sh HW --accept-tcb SW_HARDENING_NEEDED
```

If the verdict printed is `CONFIG_AND_SW_HARDENING_NEEDED` (some hosts also
need a platform configuration change), accept that name instead or as well.
Accepting `OUT_OF_DATE` or `CONFIG_NEEDED` is possible as well, but
it is a policy decision. The names are the ones the verifier prints
(Intel's `sgx_ql_qv_result_t` names, not the `SWHardeningNeeded` spelling of
Intel PCS or Azure Attestation); an unknown name, or `REVOKED`,
`INVALID_SIGNATURE` or `UNSPECIFIED`, is refused when the option is read. The setting is logged and shown in every client
run.

**Batching and multithreading inside the hardware enclave.** This check
runs S, O and C as three processes, with 16 concurrent clients, and reads
the enclave's own log:

```bash
bash scripts/check_parallel_sgx.sh HW --threads 32 --log2n 20 --compare \
     --accept-tcb SW_HARDENING_NEEDED
```

It passes only if the enclave's OpenMP parallel regions ran on 32 threads
(each an `sgx_pthread` on its own TCS), the clients' lookups were answered
by fewer `ParOMap::FindBatch` calls than lookups, every answer was right,
and an update epoch (one `InsertBatch`, one `EraseBatch`) was applied.
`--compare` repeats the run with `--threads 1` and prints the speed-up of
preprocessing and of the time spent inside `FindBatch`. The TCS budget is
32 OpenMP threads + 16 in-flight ECALLs + 1 = 49 of the enclave's 72.

**Concurrent clients during update epochs.**

```bash
bash scripts/stress_sgx.sh HW --threads 32 --accept-tcb SW_HARDENING_NEEDED
```

100,000 records with a 1 MB enclave cache and shuffle heap, then three
rounds in which 24 clients run 20 lookups each while the owner sends an
epoch of B+max = 64 additions and B−max = 16 deletions, a quarter of that,
and none. Every answer must be the value before or after that round's
epoch, every updated index must end with its final value, and the enclave
must report one InsertBatch of 64 and one EraseBatch of 17 for every epoch.
`--records`, `--rounds`, `--clients` and `--queries` scale it up.

## 5. Table 4

The paper's client and server are two machines with a 2.2 ms RTT. On one VM,
reproduce that link on loopback with netem. Each packet is delayed 1.1 ms,
and the link is capped at 10 Gbit/s:

```bash
sudo bash scripts/netem.sh on lo
bash scripts/run_table4_sgx.sh HW --sizes 20,24,28,30 --repeats 10 \
     --accept-tcb SW_HARDENING_NEEDED
sudo bash scripts/netem.sh off lo
```

Results are written to `results/table4_sgx_hw/`:

- `table4.txt`: the table itself.
- `table4.csv`: one row per size and protocol.
- `bench_2p*.log`: the preprocessing breakdown and update-epoch times.
- `server_2p*.log`: the server's own log.

`--clients 8` (the default) also measures aggregate queries per second
with 8 clients at once; their lookups are batched inside the enclave.
`--threads T` sets the enclave's worker threads (default: cores, at most 32).

On one VM the owner and client processes share the server's RAM, and at
2^28–2^30 they hold several copies of the database (the plaintext, the
owner's index list and the encrypted batches). For those sizes use two VMs,
as in the paper. Put both in one virtual network with accelerated
networking. Start the server on the SGX VM:

```bash
build-sgx-hw/opir_server_sgx serve --enclave build-sgx-hw/opir_enclave.signed.so \
  --listen 0.0.0.0:7000 --capacity $(( (1<<28) + 512 )) --dcap \
  --enclave-cache-mb 256 --shuffle-heap-mb 1024 --threads 32 --max-inflight 32
```

Then run the benchmark from the client VM. That VM needs no SGX, only
Intel's quote verification library and the Azure quote provider (for the
collateral). Install them and build O, C and the benchmark with DCAP
verification there:

```bash
sudo bash scripts/install_sgx_deps_ubuntu.sh --verifier --azure
cmake -S . -B build-sgx-hw -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPIR_SGX=OFF -DOPIR_DCAP_VERIFY=ON
cmake --build build-sgx-hw -j
scp SGX_VM:opir-artifact/build-sgx-hw/opir_enclave.mrenclave build-sgx-hw/
```

The same build gives `opir_owner` and `opir_client` for running O and C by
hand on that VM (or on two separate machines) against `SGX_VM_IP:7000`.

```bash
build-sgx-hw/opir_bench --server SGX_VM_IP:7000 --mrenclave build-sgx-hw/opir_enclave.mrenclave \
  --accept-tcb SW_HARDENING_NEEDED --sizes 28 --repeats 10 --clients 8
```

**Table 3** (online computation and communication at 2^23, 2^27 and 2^28)
comes from the same benchmark: its "Comp." column is T_server and its
"Comm." column is the `Comm(KB)` column of `table4.txt`. With an enclave
built for 2^28 (`-DOPIR_SGX_HEAP_MB=32768` or more):

```bash
bash scripts/run_table4_sgx.sh HW --sizes 23,27,28 --repeats 10 \
     --accept-tcb SW_HARDENING_NEEDED --out results/table3_sgx_hw
```

`Comm(KB)` is 0.34 KB at every size (a 178-byte query and a 169-byte
answer); the paper's 4.20, 7.48 and 10.65 KB need explaining or correcting.

**Enclave cache.** `--enclave-cache-mb` sets both the ORAM tree-top cache
and the batch size of ParOMap's bulk load. Before OPIR PATCH 14 some values
made the bulk load far slower (at 2^20, 74 s instead of 1.5 s with an 80 MB
cache), because the last batch was padded to full size. Any value works
now; `run_table4_sgx.sh` uses 256 MB.

Expected run times for the whole size on DC32ds_v3 are dominated by
preprocessing. The paper reports 12 s at 2^20, 30.4 min at 2^28 and 3.98 h
at 2^30. Run the 2^30 point inside `tmux`.

**Reproducible MRENCLAVE.** MRENCLAVE also depends on the SDK, SGX-SSL and
compiler versions. Quote `/opt/intel/opir-deps.txt` (written by the install
script) with your numbers, and install with the same `SGX_SDK_URL` and
`SGXSSL_REF` on every machine that rebuilds the enclave
(`third_party/VERSIONS.md`).

## 6. What each number means

All three times are per query, averaged over `queries × repeats`.

- **T_server:** the server's online time, timed by the untrusted host around
  the ECALL that handles the query. This covers the enclave transition,
  decrypting the encrypted index, the oblivious `FindItemTree` (a ParOMap
  lookup batch), and encrypting the reply. It excludes the network.
- **Enclave:** the same work timed inside the enclave, without the
  transition. Each reading is one OCALL for the clock; there are four per
  query plus two per lookup batch, outside the lookup itself.
- **Throughput:** `|DB| / T_server`, the paper's definition, where |DB| is
  N × 16 bytes.
- **E2E median:** what the client observes, including the network.
- **Comm(KB):** bytes of one query and its answer on the wire (Table 3).
- **Concurrent queries/s:** with `--clients N`, N clients query at once.
  Each client connects and verifies the DCAP quote before the clock starts,
  so the figure does not include quote verification or collateral fetches.
  Their public-key work runs in parallel in the enclave, and their lookups
  are group-committed into ParOMap batches that run the shards in parallel.

T_server is the quantity the paper's throughput column uses, so it is the
one to compare against Table 4.