# Vendored third-party code

| Library | Upstream | Branch | Commit | Date of commit | License |
|---------|----------|--------|--------|----------------|---------|
| obliviouslabs/oram (`oram/omap`) | https://github.com/obliviouslabs/oram | `oblmap` | `852f3387db4e2744fc023d9cef6eacc744681ee1` | 2026-10-04 | MIT (`oram/LICENSE`) |
| odslib/oblsort (`oblsort/osort`) | https://github.com/odslib/oblsort | `main` | `9355b62a231c093a24d5edb5236e20adba1f28a8` | 2024-12-20 | MIT (`oblsort/LICENSE`) |
| BearSSL (`bearssl`) | https://bearssl.org | release 0.6 | (release tarball) | 2018-08-14 | MIT (`bearssl/LICENSE.txt`) |

The two GitHub libraries were copied from the head of the branch shown on
2026-12-04. The commit column is the head of that branch, read from the
GitHub API. Neither branch had newer commits at the time of copying.

Only the directories the artifact compiles were copied: `omap/` from oram
and `osort/` from oblsort. Our changes are listed in `PATCHES.md`.

`oblmap` is the default branch of obliviouslabs/oram (its `HEAD`). Of
`omap/`, only `omap/interface/` was left out: it is the C/Go/Rust binding
layer (`ParOMapBinding`, `OMapBinding`, `omap_c.h`) around the same
`ODSL::ParOMap` and `ODSL::OMap` classes that are vendored here, and the
enclave calls `ODSL::ParOMap` directly, as upstream's SGX example
`applications/omap` does.

The paper cites obliviouslabs/oram for the oblivious
map and its Circuit ORAM (EnigMap [38], footnotes 5 and 6). It cites odslib/oblsort
for the flex-way butterfly oblivious shuffle ([17], Gu et al., "Efficient
Oblivious Sorting and Shuffling for Hardware Enclaves").

The SGX build uses these external SDKs as well. They are installed by
`scripts/install_sgx_deps_ubuntu.sh` and are not vendored:

- Intel SGX SDK for Linux 2.31 or newer (sgx_edger8r, sgx_sign, trusted runtime, libc++,
  sgx_omp, sgx_pthread), installed in `/opt/intel/sgxsdk`. Set `SGX_SDK_URL`
  to a specific installer to pin it; by default the newest for the Ubuntu
  release is taken.
- Intel SGX-SSL, built from OpenSSL 3.5.x (3.5.9 by default; current SGX-SSL
  accepts only 3.5.x), installed in `/opt/intel/sgxssl`. `SGXSSL_REF` takes a
  branch, tag or commit SHA (default `HEAD`, the default branch `main`; the
  old `master` branch no longer exists upstream).
- Intel SGX DCAP: `libsgx-dcap-ql` (quote generation) and
  `libsgx-dcap-quote-verify` (verification by the owner and client). On
  Azure, `az-dcap-client` is the quote provider.

Each install writes the versions it used (SDK installer URL, SGX-SSL
commit, OpenSSL version) to `/opt/intel/opir-deps.txt`. Quote that file with
any published numbers, and pass the same `SGX_SDK_URL` and `SGXSSL_REF` to
rebuild exactly the same toolchain. The Docker images pin the Ubuntu
release by tag (22.04 / 24.04); for a byte-identical base image, replace the
tag with the digest that `docker image inspect` reports.
