cmake_minimum_required(VERSION 3.20)
project(opir LANGUAGES C CXX VERSION 1.0.0)

# ---------------------------------------------------------------------------
# OPIR artifact: "Towards Practical Doubly-efficient Outsourced PIR from
# Trusted Hardware with Reusable Offline Preprocessing".
#
# Three separate programs talk over TCP:
#   opir_server_sgx - server S: untrusted host + Intel SGX enclave
#                     (SGX_MODE=SIM: SDK simulator; SGX_MODE=HW: hardware)
#   opir_owner      - database owner O
#   opir_client     - client C (stateless, depends only on OpenSSL)
#
# Normal build: scripts/build_sgx.sh [SIM|HW]. With -DOPIR_SGX=OFF only O, C
# and opir_keygen are built (no server), e.g. for O and C on a second
# machine without SGX that verifies the HW server's DCAP quotes
# (-DOPIR_DCAP_VERIFY=ON).
# ---------------------------------------------------------------------------

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(OPIR_NATIVE "Compile with -march=native" OFF)
option(OPIR_BUILD_TESTS "Build the GoogleTest suite" ON)
option(OPIR_SGX "Build the Intel SGX enclave and opir_server_sgx (required)" ON)
option(OPIR_DCAP_VERIFY "Verify SGX DCAP quotes with Intel's QVL (Linux)" OFF)

# In SGX_MODE=HW the server only produces DCAP quotes, so the owner and the
# client built next to it must be able to verify them. Without this, a plain
# `cmake -DOPIR_SGX=ON -DSGX_MODE=HW` (not via scripts/build_sgx.sh) built an
# owner and client that refused every hardware quote at run time.
# The client and the owner never load an enclave (only S runs one); for HW
# they need Intel's quote verification library (QVL) and a quote provider
# (QPL), installed by scripts/install_sgx_deps_ubuntu.sh --verifier [--azure].
if(OPIR_SGX AND SGX_MODE STREQUAL "HW" AND NOT OPIR_DCAP_VERIFY)
  message(STATUS "SGX_MODE=HW: enabling OPIR_DCAP_VERIFY (owner and client "
                 "verify the server's DCAP quotes)")
  set(OPIR_DCAP_VERIFY ON CACHE BOOL "Verify SGX DCAP quotes with Intel's QVL (Linux)" FORCE)
endif()

if(OPIR_NATIVE)
  set(OPIR_ARCH_FLAGS -march=native)
else()
  # The vendored libraries need AES-NI, PCLMUL, AVX2 and BMI2.
  set(OPIR_ARCH_FLAGS -maes -mpclmul -mavx2 -mbmi2 -mpopcnt)
endif()

if(UNIX AND NOT APPLE)
  set(CMAKE_BUILD_RPATH "\$ORIGIN")
  set(CMAKE_INSTALL_RPATH "\$ORIGIN")
endif()

find_package(OpenSSL 3.0 REQUIRED)
find_package(OpenMP REQUIRED)
find_package(Threads REQUIRED)
if(POLICY CMP0167)
  cmake_policy(SET CMP0167 NEW)
endif()
find_package(Boost REQUIRED CONFIG)

set(TP ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

# ---------------------------------------------------------------------------
# 1. BearSSL 0.6 (used by obliviouslabs/oram for page encryption and its DRBG)
# ---------------------------------------------------------------------------
file(GLOB_RECURSE BEARSSL_SOURCES CONFIGURE_DEPENDS ${TP}/bearssl/src/*.c)
add_library(bearssl STATIC EXCLUDE_FROM_ALL ${BEARSSL_SOURCES})
target_include_directories(bearssl PUBLIC ${TP}/bearssl/inc PRIVATE ${TP}/bearssl/src)
target_compile_options(bearssl PRIVATE -O3 -w)

# ---------------------------------------------------------------------------
# 2. obliviouslabs/oram: Circuit ORAM, oblivious hash map, external memory.
#    Header-only apart from these three translation units.
# ---------------------------------------------------------------------------
add_library(oram_core STATIC EXCLUDE_FROM_ALL
  ${TP}/oram/omap/common/encutils.cpp
  ${TP}/oram/omap/common/tracing/tracer.cpp
  ${TP}/oram/omap/external_memory/server/serverBackend.cpp)
# SYSTEM: keep upstream header warnings out of our -Wall output.
target_include_directories(oram_core SYSTEM PUBLIC ${TP}/oram/omap)
target_include_directories(oram_core SYSTEM PUBLIC ${Boost_INCLUDE_DIRS})
target_compile_options(oram_core PUBLIC ${OPIR_ARCH_FLAGS} PRIVATE -w)
target_link_libraries(oram_core PUBLIC bearssl OpenMP::OpenMP_CXX Threads::Threads)
if(WIN32)
  target_link_libraries(oram_core PUBLIC bcrypt)
else()
  target_link_libraries(oram_core PUBLIC ${CMAKE_DL_LIBS})
endif()

# ---------------------------------------------------------------------------
# 3. odslib/oblsort, wrapped in its own shared library. oblsort and
#    obliviouslabs/oram declare the same global symbols (EM::Backend::
#    g_DefaultBackend, default_rand, ...), so oblsort must live in a separate
#    module with hidden symbols. Only opir::oshuffle::* is exported.
# ---------------------------------------------------------------------------
add_library(opir_oshuffle SHARED EXCLUDE_FROM_ALL
  src/server/oshuffle.cpp
  ${TP}/oblsort/osort/common/encutils.cpp
  ${TP}/oblsort/osort/common/tracing/tracer.cpp
  ${TP}/oblsort/osort/external_memory/server/serverBackend.cpp)
target_include_directories(opir_oshuffle PRIVATE ${TP}/oblsort/osort src)
target_include_directories(opir_oshuffle SYSTEM PRIVATE ${Boost_INCLUDE_DIRS})
target_compile_definitions(opir_oshuffle PRIVATE OPIR_OSHUFFLE_BUILD)
target_compile_options(opir_oshuffle PRIVATE ${OPIR_ARCH_FLAGS} -O3)
set_source_files_properties(
  ${TP}/oblsort/osort/common/encutils.cpp
  ${TP}/oblsort/osort/common/tracing/tracer.cpp
  ${TP}/oblsort/osort/external_memory/server/serverBackend.cpp
  PROPERTIES COMPILE_OPTIONS "-w")
set_target_properties(opir_oshuffle PROPERTIES
  CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_link_libraries(opir_oshuffle PRIVATE OpenSSL::Crypto OpenMP::OpenMP_CXX Threads::Threads)
if(UNIX AND NOT APPLE)
  target_link_options(opir_oshuffle PRIVATE -Wl,-Bsymbolic)
  target_link_libraries(opir_oshuffle PRIVATE ${CMAKE_DL_LIBS})
endif()

# ---------------------------------------------------------------------------
# 4. OPIR code shared by all three parties: crypto, attestation, wire format.
#    No ORAM and no enclave code, so the client and owner stay small.
# ---------------------------------------------------------------------------
set(OPIR_WARN -Wall -Wextra -Wno-unused-parameter)

add_library(opir_common STATIC
  src/common/crypto.cpp
  src/common/attestation.cpp
  src/common/dcap.cpp
  src/common/net.cpp
  src/common/protocol.cpp
  src/common/session.cpp
  src/common/util.cpp)
target_include_directories(opir_common PUBLIC src)
target_compile_options(opir_common PRIVATE ${OPIR_WARN})
target_link_libraries(opir_common PUBLIC OpenSSL::Crypto Threads::Threads)
if(OPIR_DCAP_VERIFY)
  # Untrusted quote verification only (no enclave, no QvE): headers and
  # library from libsgx-dcap-quote-verify(-dev). Checked here so a missing
  # package fails at configure time with a hint, not as a link error.
  set(OPIR_QV_HINTS /opt/intel/sgxsdk/include /usr/include/sgx /usr/include)
  if(DEFINED ENV{SGX_SDK})
    list(PREPEND OPIR_QV_HINTS $ENV{SGX_SDK}/include)
  endif()
  find_path(OPIR_QV_INCLUDE_DIR sgx_dcap_quoteverify.h PATHS ${OPIR_QV_HINTS})
  find_path(OPIR_QL_QUOTE_INCLUDE_DIR sgx_ql_quote.h PATHS ${OPIR_QV_HINTS})
  find_library(OPIR_QV_LIBRARY sgx_dcap_quoteverify)
  if(NOT OPIR_QV_INCLUDE_DIR OR NOT OPIR_QL_QUOTE_INCLUDE_DIR OR NOT OPIR_QV_LIBRARY)
    message(FATAL_ERROR
      "OPIR_DCAP_VERIFY (on for SGX_MODE=HW) needs Intel's DCAP quote "
      "verification library (libsgx-dcap-quote-verify, "
      "libsgx-dcap-quote-verify-dev, libsgx-dcap-ql-dev). Install it with "
      "`sudo scripts/install_sgx_deps_ubuntu.sh --hw --azure` on the SGX "
      "server, or `--verifier --azure` on a machine that only runs the "
      "owner and the client.")
  endif()
  target_compile_definitions(opir_common PRIVATE OPIR_DCAP_VERIFY)
  target_include_directories(opir_common PRIVATE ${OPIR_QV_INCLUDE_DIR} ${OPIR_QL_QUOTE_INCLUDE_DIR})
  target_link_libraries(opir_common PUBLIC ${OPIR_QV_LIBRARY})
endif()
if(WIN32)
  target_link_libraries(opir_common PUBLIC ws2_32)
endif()

# Untrusted TCP host of server S (used by opir_server_sgx and the unit tests).
add_library(opir_host STATIC EXCLUDE_FROM_ALL src/server/host.cpp)
target_compile_options(opir_host PRIVATE ${OPIR_WARN})
target_link_libraries(opir_host PUBLIC opir_common)

# The enclave's code (protocol logic + oblivious map) compiled as an ordinary
# library. Used only by the unit tests, which drive the enclave code
# directly; the server that runs is always opir_server_sgx (SGX SIM or HW).
# EXCLUDE_FROM_ALL (here and for bearssl, oram_core, opir_oshuffle and
# opir_host): built only as dependencies of opir_tests and opir_server_sgx,
# so -DOPIR_SGX=OFF (owner and client on a machine without SGX) compiles no
# enclave, ORAM or server code.
add_library(opir_server_lib STATIC EXCLUDE_FROM_ALL
  src/server/omap_backend.cpp
  src/server/enclave.cpp
  src/server/dispatch.cpp
  src/server/host_local.cpp)
target_include_directories(opir_server_lib PUBLIC src)
# -Wno-*uninitialized: false positives inside upstream Circuit ORAM eviction.
target_compile_options(opir_server_lib PRIVATE ${OPIR_WARN} -Wno-sign-compare
  -Wno-uninitialized -Wno-maybe-uninitialized)
target_link_libraries(opir_server_lib PUBLIC opir_host opir_common oram_core opir_oshuffle OpenMP::OpenMP_CXX)

# Database owner O.
add_library(opir_owner_lib STATIC src/owner/owner.cpp)
target_compile_options(opir_owner_lib PRIVATE ${OPIR_WARN})
target_link_libraries(opir_owner_lib PUBLIC opir_common)

# Client C.
add_library(opir_client_lib STATIC src/client/client.cpp)
target_compile_options(opir_client_lib PRIVATE ${OPIR_WARN})
target_link_libraries(opir_client_lib PUBLIC opir_common)


# ---------------------------------------------------------------------------
# Executables
# ---------------------------------------------------------------------------
add_executable(opir_owner src/owner/owner_main.cpp)
target_link_libraries(opir_owner PRIVATE opir_owner_lib)

add_executable(opir_client src/client/client_main.cpp)
target_link_libraries(opir_client PRIVATE opir_client_lib)

# Key tool: the simulated attestation root (SGX-SIM builds).
add_executable(opir_keygen src/keygen/keygen_main.cpp)
target_compile_options(opir_keygen PRIVATE ${OPIR_WARN})
target_link_libraries(opir_keygen PRIVATE opir_common)

add_executable(opir_bench bench/bench_table4.cpp)
target_compile_options(opir_bench PRIVATE ${OPIR_WARN})
target_link_libraries(opir_bench PRIVATE opir_owner_lib opir_client_lib)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(OPIR_BUILD_TESTS AND OPIR_SGX)
  find_package(GTest REQUIRED)
  enable_testing()
  add_executable(opir_tests
    tests/test_crypto.cpp
    tests/test_attestation.cpp
    tests/test_oshuffle.cpp
    tests/test_obliviousness.cpp
    tests/test_parmap_init.cpp
    tests/test_protocol.cpp
    tests/test_network.cpp
    tests/test_paper_figures.cpp
    tests/test_sgx_config.cpp
    tests/test_input_parsing.cpp)
  target_compile_options(opir_tests PRIVATE ${OPIR_WARN} -Wno-sign-compare -Wno-dangling-else)
  # test_sgx_config.cpp includes sgx/common/init_config.hpp (header only).
  target_include_directories(opir_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  # test_parmap_init.cpp instantiates upstream Circuit ORAM (see opir_server_lib).
  set_source_files_properties(tests/test_parmap_init.cpp PROPERTIES
    COMPILE_OPTIONS "-Wno-uninitialized;-Wno-maybe-uninitialized")
  target_link_libraries(opir_tests PRIVATE
    opir_server_lib opir_owner_lib opir_client_lib GTest::gtest_main)
  include(GoogleTest)
  gtest_discover_tests(opir_tests DISCOVERY_TIMEOUT 120 PROPERTIES TIMEOUT 1800)
endif()

if(OPIR_SGX)
  add_subdirectory(sgx)
else()
  message(STATUS "OPIR_SGX=OFF: building only the owner, client and key tool "
                 "(no server; the server is opir_server_sgx, SGX SIM or HW)")
endif()
