# OPIR artifact: what the tests check

`opir_tests` (GoogleTest) holds 92 tests in 22 suites. It is a test-only
program, built and run by `scripts/build_sgx.sh` in both modes (SIM and HW).
It links the enclave's code directly into the test program, so that tests
can drive the protocol step by step and record the enclave's
untrusted-memory trace; it is not a way to run the server. The real signed
enclave, inside SGX (simulated or hardware), is exercised by the scripts in
the README's sections 5 and 6 (`e2e_sgx.sh`, `stress_sgx.sh`,
`check_parallel_sgx.sh`, `run_table4_sgx.sh`).

```bash
./build-sgx-sim/opir_tests                      # all; under a minute on 4 cores
./build-sgx-sim/opir_tests --gtest_filter='PaperFigures.*'
./build-sgx-sim/opir_tests --gtest_filter='*Oblivious*'
```

In a HW build with DCAP verification (`-DOPIR_DCAP_VERIFY=ON`), one test that
needs the simulated-quote path is skipped: 91 pass, 1 skipped.

- crypto, wire protocol and network round trips, including one record
  cipher that seals and opens many records (tampered records mixed in);
- the batched map's semantics (find, overwrite, insert, erase, dummies,
  duplicate rejection on bulk load);
- shuffle correctness and uniformity;
- many concurrent clients whose lookups are batched, a failed lookup batch
  that must fail every waiting query, the host's connection and in-flight
  limits, and a full store that accepts an addition paired with a later
  deletion;
- a differential check of Figures 2 and 3: the owner's epoch planner and
  the enclave's `Update` run 40+ epochs of random additions, overwrites,
  deletions, re-additions and deletions of absent keys (small B+max/B−max,
  a capacity the store keeps reaching); after every epoch the whole key
  range, plus the reserved key, is looked up and compared with a plain map
  (`Enclave.RandomEpochsMatchAReferenceMap`);
- the full protocol, including updates, deletions, wrong or missing keys,
  resuming an interrupted setup, and concurrent queries during updates;
- fail-stop: an error part-way through a map operation makes the enclave
  refuse every later request;
- every OpenMP parallel region (lookup batches, updates, preprocessing)
  runs on the enclave's one worker thread with the configured `--threads`,
  whichever client thread led the batch;
- the enclave's OpenMP team really has `--threads` members, and 8
  concurrent clients are answered by fewer `ParOMap::FindBatch` calls than
  queries (at least one batch holds 2 or more lookups);
- DCAP policy: MRENCLAVE/MRSIGNER/ISVSVN, debug bit, REPORTDATA binding and
  TCB status checks on parsed quotes, and `--accept-tcb` names: a name QVL
  never reports (e.g. `CONFIGURATION_NEEDED`) or a failed verification
  (`REVOKED`, `INVALID_SIGNATURE`, `UNSPECIFIED`) is refused when the option
  is read (`Dcap.AcceptTcbRefusesUnknownOrFailedStatuses`);
- recovery when the reply to an update epoch is lost (also run against the
  SGX enclave by `e2e_sgx.sh` step 1b, using the test-only
  `opir_owner epoch --test-fault`): the owner records the epoch as in flight
  before sending it and asks the server on the next run whether it was
  applied;
- **obliviousness:** a trace hook records every untrusted-memory page the
  enclave touches (Definition 11). The tests check that:
  - the pages a lookup batch touches do not depend on its keys (one key
    repeated, all present, all absent, mixed): page counts compared with a
    Welch test, page addresses with a two-sample chi-square test;
  - the pages an update epoch touches do not depend on how many of its
    additions and deletions are real, both for the map alone and through
    the enclave's `Update`;
  - the pages a query touches through the enclave's `Query` (decryption,
    lookup, encryption) do not depend on the index: present, absent, the
    reserved index 2^64 − 1, or the same index again;
  - preprocessing (Figure 1, lines 16–18): the oblivious shuffle reads and
    writes exactly the same pages in the same order for every database of a
    given size (sorted, random, all dummies, mixed; up to 50,000 records with
    a 1 MB heap, so it pages through untrusted memory), the bulk load
    touches exactly the same set of pages, and both also hold through the
    enclave's `PreprocessEnd`. A second trace hook in odslib/oblsort (OPIR
    PATCH 13) records the shuffle's pages.
  The counts are random rather than fixed because the ORAM paths of one
  batch overlap near the root by chance, and the shuffle's last pass
  interleaves its reads and writes at random (the order of the reads and the
  order of the writes are fixed).
- **attestation (DCAP):** quote parsing at the offsets of Intel's
  `sgx_quote3_t` (`sgx/host/quote_layout_check.cpp` also checks them against
  the SDK headers at compile time), the identity, debug-bit and REPORTDATA
  policy, which TCB statuses are accepted, the `--mrenclave`/`--mrsigner`
  options, and that O and C built without Intel's quote verification refuse
  DCAP quotes. The signature chain itself needs a real quote (HW run);
- **communication:** a query is 178 bytes and its answer 169 bytes
  (0.34 KB together) for every index and database size;
- **bulk load:** the last batch of ParOMap's bulk load never puts more
  entries into the per-shard staging maps than they were sized for (OPIR
  PATCH 14; upstream's code fails this test), and databases of 1 to 40
  records load on 2, 4 and 8 shards (OPIR PATCH 15; with upstream's
  bucket size a one-record database crashed the server);
- **SGX start-up configuration** (`tests/test_sgx_config.cpp`): the
  configuration the host passes to `ecall_init` round-trips and every
  malformed or truncated encoding is refused, and the TCS budget that
  `ecall_init` enforces (`max(threads, 4) + max-inflight + 1 <= TCSNum`)
  accepts the default HW server settings on the default enclave (32 + 32 + 1
  of 72) and refuses one thread more than fits;
- **the paper's figures, step by step** (`tests/test_paper_figures.cpp`).
  A recording relay between a party and the server checks what crosses the
  wire, since there is no secure channel:

  | Test | Paper |
  |---|---|
  | `PaperFigures.Figure1EachEnclaveGeneratesItsOwnKeyPair` | Fig. 1, lines 6–7: each enclave has its own pk1, and enck made for one enclave is refused by another |
  | `PaperFigures.Figure1OwnerSendsOnlyEnckAndTheEncryptedDatabase` | Fig. 1, lines 9–13: k and the records never appear in the clear in anything O sends |
  | `PaperFigures.Figure4FreshClientKeyPairPerQueryAndNothingInTheClear` | Fig. 4, lines 3–5 and 10: three queries for one index carry three different pk2 and ciphertexts; neither index nor record is on the wire |
  | `PaperFigures.Figure4OnlyTheQuerysOwnSk2OpensTheAnswer` | Fig. 4, lines 10–12: another client's sk2, or another query's context, cannot open the answer |
  | `PaperFigures.Figure2ExcessIsSplitIntoFullSizeEpochs` | Fig. 2, lines 21–30: excess operations go to later epochs, and every epoch on the wire holds exactly B+max and B−max entries of the same size |
  | `PaperFigures.Figure3DummyOperationsChangeNoRecord` | Fig. 3, lines 11 and 16: all-dummy epochs change no record |
  | `PaperFigures.Figure3AdditionsRunBeforeDeletions` | Fig. 3: additions (lines 9–13) run before deletions (lines 14–18) |
- **input parsing** (`tests/test_input_parsing.cpp`): numbers on the
  command line and in the owner's CSV files are read strictly, as decimal or
  `0x` hex; `010` is ten (not octal eight), and `-1`, `12abc`, a header line
  or a value above 2^64 − 1 stop the run with the file and line number.
  Options that are 16 or 32 bits wide (`--min-isv-svn`, `--b-plus`,
  `--threads`, ...) refuse a larger value instead of truncating it.
