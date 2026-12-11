# OPIR artifact: design notes

This file holds the details behind the README: how each step of the
paper's figures maps to the code, how attestation is bound to the protocol,
how the vendored oblivious map provides Circuit ORAM, batching and
multithreading, and the security notes and limitations.

1. [Protocol map](#1-protocol-map-the-papers-figures-in-the-code)
2. [Oblivious building blocks](#2-oblivious-building-blocks)
3. [How attestation is bound to the protocol](#3-how-attestation-is-bound-to-the-protocol)
4. [The oblivious map: Circuit ORAM, batching, multithreading](#4-the-oblivious-map-circuit-oram-batching-multithreading)
5. [Security notes and limitations](#5-security-notes-and-limitations)

## 1. Protocol map: the paper's figures in the code

Figure and line numbers are those of the current paper revision (Figure 3
is the enclave's `Update` routine, Figure 4 the single-server subroutine).

| Paper | Step | Code |
|---|---|---|
| Fig. 1, lines 6–7 | (pk1, sk1) ← Gen() inside the enclave; pk1 → C, O | `Enclave::Enclave`; pk1 is sent in `GET_INFO` and bound into the quote's REPORTDATA ([Section 3](#3-how-attestation-is-bound-to-the-protocol)) |
| Fig. 1, lines 9–13 | k ← Gen(); DB̂ ← EncryptDB_k(DB); enck ← Enc(k, pk1); send (enck, DB̂) | `Owner::Setup`, `Owner::Outsource` (`src/owner/owner.cpp`): AES-128-GCM per record, ECIES for k |
| Fig. 1, line 15 | k ← Dec(sk1, enck) | `Enclave::ProvisionKey` (`src/server/enclave.cpp`) |
| Fig. 1, lines 16–18 | OblivShuffleDB, InitializeDB, CreateTree | `Enclave::PreprocessEnd`: odslib/oblsort shuffle (`src/server/oshuffle.cpp`), then ParOMap's bulk load (`OMapBackend::Build`): butterfly routing (InitializeDB), per-shard ORAM build (CreateTree) |
| Fig. 1, lines 21–23; Fig. 4, lines 3–5 | fresh (pk2, sk2) per query; encindex ← Enc(index, pk1); send (pk2, encindex) | `Client::Query` (`src/client/client.cpp`) |
| Fig. 4, lines 8–10 | index ← Dec(sk1, encindex); item ← FindItemTree(index); encitem ← Enc(pk2, item) | `Enclave::Query`; concurrent lookups are one `ParOMap::FindBatch` (`Enclave::FindGrouped`); the answer has a fixed size |
| Fig. 4, line 12 | item ← Dec(sk2, encitem) | `Client::Query` |
| Fig. 2, line 3 | public B+max, B−max | `UpdateParams` (`src/common/types.hpp`); server options `--b-plus`, `--b-minus`; bound into REPORTDATA |
| Fig. 2, lines 21–25 | split the excess into later epochs | `Owner::PlanEpoch` |
| Fig. 2, lines 26–30 | pad with ⊥ to B+max / B−max, EncryptDB_k, send | `Owner::EncryptEpoch`, `Owner::SendEpoch` (the dummy flag is inside the ciphertext) |
| Fig. 2, lines 32–34 | receive; check \|DB̂+n\| = B+max, \|DB̂−n\| = B−max; Update | `Enclave::Update` |
| Fig. 3, lines 4–8 | OblivShuffleDB of both batches | `Enclave::Update` (oblsort shuffle of each batch; InitializeDB of a batch is ParOMap's own routing inside the batch operations) |
| Fig. 3, lines 9–13 | B+max additions, Addition(dummy-op) for ⊥ | `OMapBackend::ApplyEpoch` → one `ParOMap::InsertBatch` of B+max (a ⊥ becomes the reserved key) |
| Fig. 3, lines 14–18 | B−max deletions, Deletion(dummy-op) for ⊥ | one `ParOMap::EraseBatch` of B−max + 1 (the extra erase removes the reserved key) |

Two harmless differences from the figures: the enclave decrypts each update
batch before shuffling it, where Figure 3 shuffles the ciphertexts (both
are data-independent passes, and the shuffle's pages are encrypted under a
random key, OPIR PATCH 7); and the deletion batch has the one extra erase
of the reserved key. `tests/test_paper_figures.cpp` checks these steps one
by one ([docs/TESTS.md](TESTS.md)).

## 2. Oblivious building blocks

The oblivious building blocks are the ones the paper cites. They are vendored
from upstream, and the few changes made to them are listed in
`third_party/PATCHES.md`.

- **The index structure T_IS is obliviouslabs/oram's parallel oblivious map,
  `ODSL::ParOMap`** ([obliviouslabs/oram](https://github.com/obliviouslabs/oram),
  `omap/odsl/par_omap.hpp`), used through its own batch API
  (`src/server/omap_backend.cpp`). The map is split into shards; each shard
  is an oblivious two-table cuckoo hash map (`ODSL::OHashMap`) whose tables
  live in recursive Circuit ORAMs in untrusted memory, as encrypted and
  authenticated 4 KB pages. ParOMap loads the initial database in parallel
  (an oblivious multi-way butterfly network routes the records to their
  shards, then every shard builds its ORAMs on its own thread), and runs
  lookups, insertions and erasures as batches that are obliviously
  load-balanced over the shards and processed in parallel with OpenMP.
- The **flex-way butterfly oblivious shuffle** (`KWayButterflyOShuffle`) from
  [odslib/oblsort](https://github.com/odslib/oblsort) for OblivShuffleDB and
  for the update batches.

**Relation to the paper's wording.** The paper describes T_IS as EnigMap's
oblivious AVL tree (FindItemTree, "EnigMap stages 1 and 2"). EnigMap's AVL
tree lives in a different repository, odslib/EnigMap, which has no license
file and no batched or multithreaded interface. The obliviouslabs/oram
repository, by the same group, provides the parallel batched map used here,
which is a hash map rather than a search tree. So in this artifact
FindItemTree is an oblivious hash-map lookup, InitializeDB is ParOMap's
butterfly routing and CreateTree is its per-shard ORAM build. The security
argument is unchanged (every access to untrusted memory is oblivious), but
the paper's text should name the structure that is actually used.


## 3. How attestation is bound to the protocol

The enclave generates its key pair `pk1`/`sk1` inside the enclave (Figure 1,
lines 6–7). Its quote then carries:

REPORTDATA = SHA-256("OPIR-reportdata-v4" ‖ pk1 ‖ params) ‖ 0^32

`params` are the public parameters: capacity, B+max, B−max, map type and
shard count. O and C accept the server only if all of these hold:

1. The quote verifies. In HW mode that means the DCAP signature chain and an
   accepted TCB status. In the simulated modes it is the root key's
   signature.
2. MRENCLAVE, or MRSIGNER with ISVPRODID and a minimum ISVSVN, matches the
   value the user pinned.
3. The enclave is not a debug enclave, unless `--allow-debug-enclave` is
   given.
4. REPORTDATA matches the `pk1` and `params` that the server presented, and
   any `--expect-*` parameter matches.

Only then does O send `enck = Enc(pk1, k ‖ db_id)`, and C send
`encindex = Enc(pk1, index)`. An owner or client built without
`-DOPIR_DCAP_VERIFY=ON` refuses DCAP quotes instead of accepting them
unchecked.

**Robustness (not extra security).** The enclave keeps the first `k` it
receives; the same `k` sent again is accepted, a different one is refused.
The owner writes its state file, which holds k, atomically (temporary file,
fsync, rename) with owner-only permissions, and before it sends `enck`. If
setup stops after that point, rerunning `opir_owner setup` with the same
state file resends the same key.

## 4. The oblivious map: Circuit ORAM, batching, multithreading

### Where Circuit ORAM, batching and multithreading come from

All three live in the vendored `third_party/oram/omap/odsl/` and
`algorithm/` code that the enclave calls directly. `omap/interface/` contains
no OpenMP and no ORAM code of its own. Its `par_omap_impl.hpp` just forwards
to `ParOMap::InsertBatch`, `FindBatch` and `EraseBatch` (lines 57, 67 and 93
upstream).

The enclave's map is built from these layers, top to bottom:

| Layer | File:line (vendored tree) |
|-------|---------------------------|
| The enclave's map, `ODSL::ParOMap<uint64_t, uint64_t>` | `src/server/omap_backend.cpp:75` |
| Shards: oblivious cuckoo hash maps, `OHashMap<…, FULL_OBLIVIOUS, …>` | `odsl/par_omap.hpp:33` |
| Two cuckoo tables per shard, each a `RecursiveORAM` | `odsl/omap_short_kv.hpp:401`, `:412` |
| Every level of the recursion is an `AdaptiveORAM` | `odsl/recursive_oram.hpp:73`, `:79` |
| …which is Circuit ORAM with Z = 2 and 4 KB pages (a linear scan below 500 entries) | `odsl/adaptive_oram.hpp:23`, `:25`, `:34`; `odsl/circuit_oram.hpp:8` |

Batching:
- Lookups: `ParOMap::FindBatch` (`par_omap.hpp:852`, `:698`). It sorts the
  batch with a parallel bitonic sort (`:726`) and spreads it over the shards
  with oblivious compaction and distribution (`:782`). Each shard gets a
  fixed number of slots, padded with dummies. The shards then run in
  parallel (`:789`), and so does the ORAM write-back (`:832`).
- Updates: `InsertBatch` (`:875`) and `EraseBatch` (`:996`) work the same
  way.
- Bulk load: `InitContext` (`:374`) routes the records to their shards
  through an oblivious butterfly network. `Finalize` (`:571`) then builds the
  shards in parallel, and inside each shard its two tables as OpenMP tasks
  (`omap_short_kv.hpp:1027`).

How the enclave uses them:
- Concurrent queries are group-committed into one `FindBatch`
  (`Enclave::FindGrouped`, `src/server/enclave.cpp:361`).
- An update epoch is one `InsertBatch` of B+max and one `EraseBatch` of
  B-max + 1 (`omap_backend.cpp:192`, `:211`).
- Preprocessing is one bulk load (`omap_backend.cpp:131`).
- All of this runs on `--threads` OpenMP threads, which are `sgx_omp` /
  `sgx_pthread` threads inside the enclave (`src/server/par_executor.hpp`).
  `ParOMap` uses about `--threads / 2` shards: at least 2, at most 64,
  rounded down to a count its butterfly network can factor
  (`GetSuitableShardCount`, `par_omap.hpp:312`), so 16 shards for
  `--threads 32`. Its write-back and bitonic sort ask for 2 × shards
  threads.

**Seeing it at run time.** Both servers print the following on stderr:
- at start-up, how many threads the enclave's OpenMP parallel regions run
  on (measured inside the enclave, not just the setting);
- after preprocessing, the time of each phase;
- after every update epoch, how many lookups were served in how many
  `FindBatch` calls, and the largest batch.

`scripts/check_parallel_sgx.sh SIM|HW --compare` checks all of this
against a real SGX enclave, with 16 concurrent clients. It also repeats the
run with `--threads 1` to show the speed-up.

Threads help where the work is large. At 2^20 records in SGX simulation on
4 cores, preprocessing takes 2.7 s with 4 threads and 5.2 s with 1 (1.9×). Natively, lookup batches of 256 or more run about 2× faster with 4
threads. Batches of a few lookups do not get
faster: their fixed cost dominates. Upstream's own measurements show the
same thing (`applications/omap/perf_tests/erc20DeferWriteParBitonic/` in
obliviouslabs/oram, 10^6 entries): per lookup, 8.8 µs with 2 threads and
7.3 µs with 32 in batches of 100, but 7.3 µs and 1.5 µs in batches of
10,000.

The original EnigMap code (odslib/EnigMap, last commit 4d0bfdb, August
2023) is the AVL tree on Path ORAM or Ring ORAM. It has no Circuit ORAM and
no batch API, and its map code has no OpenMP (only a separate demo enclave,
`applications/omp_example`, does). Those optimisations exist only in
obliviouslabs/oram, which is why the paper cites it (footnotes 5 and 6).

### Why `omap/interface/` is not vendored

The code comes from the head of
obliviouslabs/oram's `oblmap` branch, which is the repository's default
branch (`third_party/VERSIONS.md`). Only its `omap/interface/` folder is
left out. That folder adds no algorithm. It is a thin C, Go and Rust binding
layer: `ParOMapBinding` wraps the same `ODSL::ParOMap<uint64_t, uint64_t>`
that the enclave calls directly, through the same calls, and
`OMapBinding` wraps the single-threaded `ODSL::OMap`, which is also a
cuckoo-hash map rather than a tree. Upstream's own SGX example
(`applications/omap`) includes `odsl/par_omap.hpp` directly, just as this
artifact does.

## 5. Security notes and limitations

- **Simulated quotes.** In the SGX-SIM build, attestation
  uses a quote signed by a locally generated root key. These builds test the
  protocol and binding logic. They give no hardware guarantee. Only
  `SGX_MODE=HW` with DCAP provides real remote attestation, and a HW enclave
  refuses to sign simulated quotes.
- **Side channels.** Access to untrusted memory is oblivious: it goes through
  Circuit ORAM, ParOMap's oblivious batch routing and the oblivious shuffle, and the tests check its
  page trace. Inside the enclave, the code relies on the vendored libraries'
  oblivious primitives (`obliMove`/`CondSwap`), and the protocol glue is
  written the same way where it touches secrets, but the code as a whole is
  **not guaranteed branch-free** (for example, ParOMap's per-shard bulk load
  uses a non-oblivious in-enclave hash map before writing the ORAMs, as
  upstream designed). Like the paper (section 3.4 and assumption H1 in section 4.3), we
  assume enclave-internal control flow and EPC accesses are not observable.
- **Enclave memory.** During preprocessing the enclave holds O(N) data
  (the decrypted batch, 24 B per record, and ParOMap's per-shard staging
  hash maps during the bulk load). Online
  queries and updates use O(log N) enclave memory besides the ORAM's
  tree-top cache. Appendix A.3 of the paper states O(log N) for both.
- **Untrusted storage** is O(N): about 100–120 B per record of capacity,
  measured at 2^20 and 2^22 (the paper's Appendix A.3 states O(N log N)).
- **GCM nonces.** Records are encrypted under k with random 96-bit nonces.
  A 2^30 run plus updates stays well below the 2^32 limit per key. A
  deterministic nonce from (context, epoch, slot) was not used, because an
  owner that resends an epoch after a lost reply would then reuse nonces.
- **Full store.** The owner never ends an epoch above the capacity. Since
  the enclave applies an epoch's additions before its deletions, the map is
  sized for B+max more records than the capacity, so an addition queued
  before the deletion that makes room for it goes in the same epoch. Only
  when nothing in the queue frees room does the owner refuse, and it says
  to queue deletions first.
- **Fail-stop.** If an error happens part-way through a map batch (an
  update or a lookup batch), the enclave marks itself failed, fails every
  query waiting on that batch, and refuses every later request. The owner then has to start over with a new enclave
  instead of re-applying an epoch onto a half-changed tree.
- **Upstream randomness.** Patch 1 replaces upstream's `minstd_rand` with a
  CSPRNG outside SGX (unit tests), and patch 11 gives each thread its own
  generator (the shared one was corrupted when ParOMap's shards ran in
  parallel, which overflowed the ORAM stash). Patch 9 makes the enclave
  abort if `sgx_read_rand` fails. Patch 10 makes ParOMap's dummy erases
  cost the same as real ones.
- **Rollback.** As in the paper, the enclave state is held in memory only
  and is not protected against rollback across restarts. A restarted server
  needs a new setup and preprocessing run.

## 6. Trusted and untrusted code, and why O and C have no enclave

In the paper only the server S runs inside SGX. The owner O and the client
C are ordinary programs: they encrypt with public-key encryption and check
S's attestation before they send anything. So the tree has one enclave,
and its parts map onto the usual Intel SGX SDK sample layout
(`App/` = untrusted host, `Enclave/` = trusted code, `*.edl` = the
boundary) like this:

| SDK sample layout | OPIR | Runs |
|---|---|---|
| `Enclave/Enclave.edl` | `sgx/enclave/Enclave.edl` | boundary (ECALLs/OCALLs) |
| `Enclave/Enclave.cpp`, `Enclave/TrustedLibrary/*` | `sgx/enclave/trusted_glue.cpp` + `src/server/{enclave,dispatch,omap_backend}.cpp`, `src/common/{crypto,attestation,protocol,util}.cpp`, `third_party/oram`, `third_party/oblsort`, BearSSL subset (list in `sgx/CMakeLists.txt`) | inside S's enclave |
| `Enclave/Enclave.config.xml`, `Enclave.lds` | `sgx/enclave/Enclave.config.xml.in`, `sgx/enclave/Enclave.lds` | enclave build |
| `App/App.cpp`, `App/TrustedLibrary/*` (despite the name, untrusted host code that calls the ECALLs) | `sgx/host/{server_sgx_main,sgx_enclave,quote_layout_check}.cpp` + `src/server/host.cpp` | S's untrusted host |
| a separate client program with no enclave | `src/client/` (`opir_client`), `src/owner/` (`opir_owner`) | O's and C's machines, no SGX needed |

`opir_client` links only `opir_common` and OpenSSL: no EDL, no
`Enclave_u.c`, no `sgx_urts`, no signed enclave. It does not need any
"trusted library" in SIM or HW mode. What C (and O) need differs by mode:

- **SIM**: nothing from Intel. They check the simulated quote against
  `keys/attest_root.pub` and `opir_enclave.mrenclave`
  (`src/common/attestation.cpp`).
- **HW**: Intel's DCAP quote verification library (QVL,
  `libsgx-dcap-quote-verify`) plus a quote provider configured for the
  platform (Azure: THIM), used from untrusted code by `sgx_qv_verify_quote`
  in `src/common/dcap.cpp`. Install them with
  `scripts/install_sgx_deps_ubuntu.sh --verifier --azure` (O/C machine) or
  `--hw --azure` (the SGX server, which installs them too). The build
  turns on `OPIR_DCAP_VERIFY` by itself for `SGX_MODE=HW`, and stops at
  configure time with that install hint if the library or its headers are
  missing. On a machine without SGX, build O and C with
  `-DOPIR_SGX=OFF -DOPIR_DCAP_VERIFY=ON`.
