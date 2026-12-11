# ---------------------------------------------------------------------------
# Intel SGX build of server S (Linux, Intel SGX SDK + Intel SGX-SSL).
#
#   cmake -B build-sgx -DOPIR_SGX=ON -DSGX_MODE=SIM   # simulation, any x86 CPU
#   cmake -B build-sgx -DOPIR_SGX=ON -DSGX_MODE=HW    # hardware, e.g. Azure DCsv3
#                                    (turns on OPIR_DCAP_VERIFY for O and C)
#
# Only server S has an enclave. The trusted side is sgx/enclave/ plus the
# shared sources listed below; the untrusted side is sgx/host/ plus
# src/server/host.cpp. Owner O (src/owner/) and client C (src/client/) are
# ordinary programs with no EDL, enclave or uRTS; in HW mode they verify
# S's DCAP quote with Intel's QVL (see the top-level CMakeLists.txt).
#
# Produces
#   opir_enclave.signed.so  the enclave: src/server/{enclave,dispatch,
#                           omap_backend,oshuffle}.cpp, src/common/{crypto,
#                           attestation,protocol,util}.cpp, obliviouslabs/oram,
#                           odslib/oblsort, BearSSL (subset) and the trusted glue
#   opir_server_sgx         the untrusted host (TCP server + ECALL bridge)
#   opir_enclave.mrenclave  MRENCLAVE of the signed enclave, from sgx_sign
#
# The structure follows obliviouslabs/oram's applications/omap SGX Makefile
# (same SDK libraries, -std=c++20 against the SDK's libc++, sgx_omp).
# ---------------------------------------------------------------------------

# Default: $SGX_SDK (set by the SDK's environment script), else /opt/intel/sgxsdk.
if(DEFINED ENV{SGX_SDK} AND EXISTS "$ENV{SGX_SDK}/bin/x64/sgx_sign")
  set(OPIR_SGX_SDK_DEFAULT "$ENV{SGX_SDK}")
else()
  set(OPIR_SGX_SDK_DEFAULT "/opt/intel/sgxsdk")
endif()
set(SGX_SDK "${OPIR_SGX_SDK_DEFAULT}" CACHE PATH "Intel SGX SDK install prefix")
set(SGXSSL_DIR "/opt/intel/sgxssl" CACHE PATH "Intel SGX-SSL install prefix (OpenSSL 3.0)")
set(SGX_MODE "SIM" CACHE STRING "SGX build mode: SIM or HW")
set_property(CACHE SGX_MODE PROPERTY STRINGS SIM HW)
set(OPIR_SGX_HEAP_MB 4096 CACHE STRING "Enclave HeapMaxSize in MB")
# By default the whole heap is committed when the enclave is loaded, as in
# obliviouslabs/oram's SGX applications: loading takes longer for a large
# heap, but no page is added while the protocol runs, so the measured times
# contain no EDMM page faults. OPIR_SGX_EDMM=ON signs an SGX2-only enclave
# (MiscSelect[0] = 1) whose heap beyond OPIR_SGX_HEAP_MIN_MB is added on
# demand. sgx_sign ignores HeapMinSize unless MiscSelect[0] is set: it then
# emits SGX1 metadata only, and the heap is committed at load anyway.
option(OPIR_SGX_EDMM "HW only: SGX2-only enclave whose heap is committed on demand (EDMM, Linux >= 6.0)" OFF)
set(OPIR_SGX_HEAP_MIN_MB 256 CACHE STRING
    "With OPIR_SGX_EDMM=ON: heap committed at load, in MB; the rest of HeapMaxSize is added on demand")
# Every OpenMP worker thread and every concurrent ECALL needs a TCS:
# TCSNum >= --threads + --max-inflight + 1. The default fits the DC32ds_v3
# setting (--threads 32 --max-inflight 32).
set(OPIR_SGX_TCS 72 CACHE STRING "Enclave TCSNum (>= --threads + --max-inflight + 1)")
option(OPIR_SGX_DEBUG "Sign a debuggable enclave (DisableDebug=0); never for real attestation" OFF)
set(OPIR_SGX_SIGNING_KEY "" CACHE FILEPATH
    "RSA-3072 (e=3) PEM key for sgx_sign; generated in the build directory if empty")

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "OPIR_SGX requires Linux (Intel SGX SDK)")
endif()
if(NOT SGX_MODE STREQUAL "SIM" AND NOT SGX_MODE STREQUAL "HW")
  message(FATAL_ERROR "SGX_MODE must be SIM or HW")
endif()
if(OPIR_SGX_EDMM AND NOT SGX_MODE STREQUAL "HW")
  message(FATAL_ERROR "OPIR_SGX_EDMM is a hardware feature (SGX2); use it with SGX_MODE=HW")
endif()
foreach(p ${SGX_SDK}/bin/x64/sgx_edger8r ${SGX_SDK}/bin/x64/sgx_sign
          ${SGXSSL_DIR}/lib64/libsgx_tsgxssl.a)
  if(NOT EXISTS ${p})
    message(FATAL_ERROR "missing ${p}: install the SGX SDK / SGX-SSL "
                        "(scripts/install_sgx_deps_ubuntu.sh)")
  endif()
endforeach()

set(SGX_EDGER8R ${SGX_SDK}/bin/x64/sgx_edger8r)
set(SGX_SIGNER ${SGX_SDK}/bin/x64/sgx_sign)
set(SGX_LIB ${SGX_SDK}/lib64)
if(SGX_MODE STREQUAL "HW")
  set(SGX_TRTS sgx_trts)
  set(SGX_TSERVICE sgx_tservice)
  set(SGX_URTS sgx_urts)
else()
  set(SGX_TRTS sgx_trts_sim)
  set(SGX_TSERVICE sgx_tservice_sim)
  set(SGX_URTS sgx_urts_sim)
endif()

set(SGX_GEN ${CMAKE_CURRENT_BINARY_DIR}/gen)
file(MAKE_DIRECTORY ${SGX_GEN})
set(EDL ${CMAKE_CURRENT_SOURCE_DIR}/enclave/Enclave.edl)
set(EDL_SEARCH --search-path ${CMAKE_CURRENT_SOURCE_DIR}/enclave
               --search-path ${SGX_SDK}/include
               --search-path ${SGXSSL_DIR}/include)
# Current SGX-SSL (OpenSSL 3.5) imports sgxssl_file.edl from include/nofilefunc
# (non-FIPS build: no file OCALLs). Older releases have no such directory.
if(EXISTS ${SGXSSL_DIR}/include/nofilefunc/sgxssl_file.edl)
  list(APPEND EDL_SEARCH --search-path ${SGXSSL_DIR}/include/nofilefunc)
endif()

# ---- Edge routines ---------------------------------------------------------
add_custom_command(
  OUTPUT ${SGX_GEN}/Enclave_t.c ${SGX_GEN}/Enclave_t.h
  COMMAND ${SGX_EDGER8R} --trusted ${EDL} ${EDL_SEARCH} --trusted-dir ${SGX_GEN}
  DEPENDS ${EDL}
  COMMENT "sgx_edger8r --trusted Enclave.edl")
add_custom_command(
  OUTPUT ${SGX_GEN}/Enclave_u.c ${SGX_GEN}/Enclave_u.h
  COMMAND ${SGX_EDGER8R} --untrusted ${EDL} ${EDL_SEARCH} --untrusted-dir ${SGX_GEN}
  DEPENDS ${EDL}
  COMMENT "sgx_edger8r --untrusted Enclave.edl")
add_custom_target(opir_sgx_edge DEPENDS ${SGX_GEN}/Enclave_t.h ${SGX_GEN}/Enclave_u.h)

# ---- Trusted compilation flags ---------------------------------------------
# Compiler-provided freestanding headers (immintrin.h, cpuid.h, omp.h,
# stdarg.h) are needed next to the SDK's tlibc/libc++ under -nostdinc.
execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-file-name=include
                OUTPUT_VARIABLE GCC_FREESTANDING_INC OUTPUT_STRIP_TRAILING_WHITESPACE)
execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-libgcc-file-name
                OUTPUT_VARIABLE LIBGCC_A OUTPUT_STRIP_TRAILING_WHITESPACE)

set(T_INCLUDES
  ${CMAKE_CURRENT_SOURCE_DIR}/enclave/shim
  ${SGX_GEN}
  ${PROJECT_SOURCE_DIR}
  ${PROJECT_SOURCE_DIR}/src
  ${SGX_SDK}/include
  ${SGX_SDK}/include/tlibc
  ${SGX_SDK}/include/libcxx
  ${SGXSSL_DIR}/include
  ${TP}/bearssl/inc)
set(T_COMMON_FLAGS -m64 -O2 -nostdinc -fvisibility=hidden -fpie
  -ffunction-sections -fdata-sections -fstack-protector-strong
  "SHELL:-isystem ${GCC_FREESTANDING_INC}"
  "SHELL:-include ${CMAKE_CURRENT_SOURCE_DIR}/enclave/shim/opir_enclave_prelude.h"
  ${OPIR_ARCH_FLAGS})
set(T_DEFS ENCLAVE_MODE ENCLAVE_MODE_ENCLAVE OPIR_ENCLAVE NDEBUG TCS_NUM=${OPIR_SGX_TCS})
# The hardware enclave cannot produce simulated quotes (only DCAP).
if(SGX_MODE STREQUAL "HW")
  list(APPEND T_DEFS OPIR_SGX_HW_ENCLAVE)
endif()
set(T_CXX_FLAGS -nostdinc++ -fvisibility-inlines-hidden -fopenmp -w)

function(opir_trusted_objects name)
  cmake_parse_arguments(A "" "" "SOURCES;INCLUDES" ${ARGN})
  add_library(${name} OBJECT ${A_SOURCES})
  add_dependencies(${name} opir_sgx_edge)
  set_target_properties(${name} PROPERTIES CXX_STANDARD 20 CXX_EXTENSIONS OFF
                        C_STANDARD 11 C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE OFF)
  target_include_directories(${name} PRIVATE ${A_INCLUDES} ${T_INCLUDES})
  target_compile_definitions(${name} PRIVATE ${T_DEFS})
  target_compile_options(${name} PRIVATE ${T_COMMON_FLAGS}
                         $<$<COMPILE_LANGUAGE:CXX>:${T_CXX_FLAGS}>
                         $<$<COMPILE_LANGUAGE:C>:-w>)
endfunction()

# OPIR enclave code + obliviouslabs/oram + edge routines.
opir_trusted_objects(opir_enclave_core
  SOURCES
    ${SGX_GEN}/Enclave_t.c
    ${CMAKE_CURRENT_SOURCE_DIR}/enclave/trusted_glue.cpp
    ${PROJECT_SOURCE_DIR}/src/common/crypto.cpp
    ${PROJECT_SOURCE_DIR}/src/common/attestation.cpp
    ${PROJECT_SOURCE_DIR}/src/common/protocol.cpp
    ${PROJECT_SOURCE_DIR}/src/common/util.cpp
    ${PROJECT_SOURCE_DIR}/src/server/enclave.cpp
    ${PROJECT_SOURCE_DIR}/src/server/dispatch.cpp
    ${PROJECT_SOURCE_DIR}/src/server/omap_backend.cpp
    ${TP}/oram/omap/common/encutils.cpp
    ${TP}/oram/omap/common/tracing/tracer.cpp
    ${TP}/oram/omap/external_memory/server/serverBackend.cpp
  INCLUDES ${TP}/oram/omap)

# BearSSL subset used by obliviouslabs/oram inside the enclave (same list as
# upstream applications/omap/Makefile).
opir_trusted_objects(opir_enclave_bearssl
  SOURCES
    ${TP}/bearssl/src/aead/gcm.c
    ${TP}/bearssl/src/hash/ghash_pclmul.c
    ${TP}/bearssl/src/hash/sha2small.c
    ${TP}/bearssl/src/hash/sha1.c
    ${TP}/bearssl/src/codec/dec32be.c
    ${TP}/bearssl/src/codec/enc32be.c
    ${TP}/bearssl/src/mac/hmac.c
    ${TP}/bearssl/src/symcipher/aes_x86ni_ctr.c
    ${TP}/bearssl/src/symcipher/aes_x86ni.c
    ${TP}/bearssl/src/rand/hmac_drbg.c
    ${TP}/bearssl/src/rand/aesctr_drbg.c
  INCLUDES ${TP}/bearssl/src)

# odslib/oblsort and its wrapper. oblsort defines the same global symbols as
# obliviouslabs/oram (EM::Backend::g_DefaultBackend, default_rand, the AES
# helpers, ...). Outside SGX the two live in separate shared objects; an
# enclave is one static image, so the oblsort side is pre-linked into one
# relocatable object and every hidden symbol in it is made local. Only
# opir::oshuffle::Shuffle (default visibility) stay global.
opir_trusted_objects(opir_enclave_oblsort
  SOURCES
    ${PROJECT_SOURCE_DIR}/src/server/oshuffle.cpp
    ${TP}/oblsort/osort/common/tracing/tracer.cpp
    ${TP}/oblsort/osort/external_memory/server/serverBackend.cpp
  INCLUDES ${TP}/oblsort/osort)
target_compile_definitions(opir_enclave_oblsort PRIVATE OPIR_OSHUFFLE_BUILD)
# -fno-gnu-unique: function-local statics of inline functions shared by both
# libraries (e.g. mm256_decrement_epi32_var_indx()::mask) are otherwise
# STB_GNU_UNIQUE, which objcopy --localize-hidden leaves global, so they clash
# with obliviouslabs/oram's copies. As weak hidden symbols they are localized.
target_compile_options(opir_enclave_oblsort PRIVATE -fno-gnu-unique)

set(OBLSORT_LOCAL ${CMAKE_CURRENT_BINARY_DIR}/oblsort_localized.o)
add_custom_command(
  OUTPUT ${OBLSORT_LOCAL}
  # --force-group-allocation: dissolve COMDAT groups in the pre-linked object.
  # Otherwise the final link de-duplicates oblsort's copies of shared inline
  # code (libc++ templates, ...) against the core's copies and keeps the
  # core's, leaving oblsort's now-local references pointing into discarded
  # sections.
  COMMAND ${CMAKE_LINKER} -r --force-group-allocation -o ${CMAKE_CURRENT_BINARY_DIR}/oblsort_combined.o
          $<TARGET_OBJECTS:opir_enclave_oblsort>
  COMMAND ${CMAKE_OBJCOPY} --localize-hidden
          ${CMAKE_CURRENT_BINARY_DIR}/oblsort_combined.o ${OBLSORT_LOCAL}
  DEPENDS opir_enclave_oblsort $<TARGET_OBJECTS:opir_enclave_oblsort>
  COMMAND_EXPAND_LISTS
  COMMENT "Pre-linking odslib/oblsort and localizing its symbols")

# ---- Link and sign the enclave ---------------------------------------------
if(OPIR_SGX_DEBUG)
  set(OPIR_SGX_DISABLE_DEBUG 0)
else()
  set(OPIR_SGX_DISABLE_DEBUG 1)
endif()
math(EXPR OPIR_SGX_HEAP_BYTES "${OPIR_SGX_HEAP_MB} * 1024 * 1024" OUTPUT_FORMAT HEXADECIMAL)
if(OPIR_SGX_EDMM)
  set(OPIR_SGX_HEAP_MIN_EFFECTIVE_MB ${OPIR_SGX_HEAP_MIN_MB})
  if(OPIR_SGX_HEAP_MIN_EFFECTIVE_MB GREATER OPIR_SGX_HEAP_MB)
    set(OPIR_SGX_HEAP_MIN_EFFECTIVE_MB ${OPIR_SGX_HEAP_MB})
  endif()
  # MiscSelect[0] (EXINFO) with MiscMask[0] = 1: SGX2 metadata only, so the
  # signed enclave has one MRENCLAVE and runs only where EDMM is available.
  set(OPIR_SGX_MISC_SELECT 1)
  set(OPIR_SGX_STACK_MIN 0x2000)  # SDK defaults: stacks and TCSs on demand too
  set(OPIR_SGX_TCS_MIN_POOL 1)
else()
  set(OPIR_SGX_HEAP_MIN_EFFECTIVE_MB ${OPIR_SGX_HEAP_MB})
  set(OPIR_SGX_MISC_SELECT 0)
  # Fully static layout: sgx_sign then has nothing dynamic to drop.
  set(OPIR_SGX_STACK_MIN 0x400000)
  math(EXPR OPIR_SGX_TCS_MIN_POOL "${OPIR_SGX_TCS} - 1")
endif()
math(EXPR OPIR_SGX_HEAP_MIN_BYTES "${OPIR_SGX_HEAP_MIN_EFFECTIVE_MB} * 1024 * 1024" OUTPUT_FORMAT HEXADECIMAL)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/enclave/Enclave.config.xml.in
               ${CMAKE_CURRENT_BINARY_DIR}/Enclave.config.xml @ONLY)

set(ENCLAVE_SO ${CMAKE_CURRENT_BINARY_DIR}/opir_enclave.so)
set(ENCLAVE_SIGNED ${PROJECT_BINARY_DIR}/opir_enclave.signed.so)
set(T_LINK_FLAGS
  -Wl,-z,relro,-z,now,-z,noexecstack
  -Wl,--no-undefined -nostdlib -nodefaultlibs -nostartfiles
  -L${SGX_LIB} -L${SGXSSL_DIR}/lib64
  -Wl,--whole-archive -lsgx_tsgxssl -Wl,--no-whole-archive -lsgx_tsgxssl_crypto
  -Wl,--whole-archive -l${SGX_TRTS} -Wl,--no-whole-archive
  -Wl,--start-group -lsgx_tstdc -lsgx_tcxx -lsgx_omp -lsgx_pthread -lsgx_tcrypto
      -l${SGX_TSERVICE} ${LIBGCC_A} -Wl,--end-group
  -Wl,-Bstatic -Wl,-Bsymbolic -Wl,--no-undefined
  -Wl,-pie,-eenclave_entry -Wl,--export-dynamic
  -Wl,--defsym,__ImageBase=0 -Wl,--gc-sections
  -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/enclave/Enclave.lds)

add_custom_command(
  OUTPUT ${ENCLAVE_SO}
  COMMAND ${CMAKE_CXX_COMPILER} -o ${ENCLAVE_SO}
          $<TARGET_OBJECTS:opir_enclave_core> $<TARGET_OBJECTS:opir_enclave_bearssl>
          ${OBLSORT_LOCAL} ${T_LINK_FLAGS}
  DEPENDS opir_enclave_core opir_enclave_bearssl ${OBLSORT_LOCAL}
          $<TARGET_OBJECTS:opir_enclave_core> $<TARGET_OBJECTS:opir_enclave_bearssl>
          ${CMAKE_CURRENT_SOURCE_DIR}/enclave/Enclave.lds
  COMMAND_EXPAND_LISTS
  COMMENT "Linking opir_enclave.so (SGX_MODE=${SGX_MODE})")

if(OPIR_SGX_SIGNING_KEY)
  set(SIGNING_KEY ${OPIR_SGX_SIGNING_KEY})
else()
  set(SIGNING_KEY ${CMAKE_CURRENT_BINARY_DIR}/enclave_signing_key.pem)
  add_custom_command(
    OUTPUT ${SIGNING_KEY}
    COMMAND openssl genrsa -out ${SIGNING_KEY} -3 3072
    COMMENT "Generating an enclave signing key (MRSIGNER) for this build")
endif()

set(MRENCLAVE_FILE ${PROJECT_BINARY_DIR}/opir_enclave.mrenclave)
add_custom_command(
  OUTPUT ${ENCLAVE_SIGNED} ${MRENCLAVE_FILE}
  COMMAND ${SGX_SIGNER} sign -key ${SIGNING_KEY} -enclave ${ENCLAVE_SO}
          -out ${ENCLAVE_SIGNED} -config ${CMAKE_CURRENT_BINARY_DIR}/Enclave.config.xml
  COMMAND ${SGX_SIGNER} dump -enclave ${ENCLAVE_SIGNED}
          -dumpfile ${CMAKE_CURRENT_BINARY_DIR}/enclave_metadata.txt
  COMMAND ${CMAKE_COMMAND} -DDUMP=${CMAKE_CURRENT_BINARY_DIR}/enclave_metadata.txt
          -DOUT=${MRENCLAVE_FILE} -P ${CMAKE_CURRENT_SOURCE_DIR}/extract_mrenclave.cmake
  DEPENDS ${ENCLAVE_SO} ${SIGNING_KEY} ${CMAKE_CURRENT_BINARY_DIR}/Enclave.config.xml
  COMMENT "Signing opir_enclave.signed.so")
add_custom_target(opir_enclave ALL DEPENDS ${ENCLAVE_SIGNED} ${MRENCLAVE_FILE})

# ---- Untrusted host ----------------------------------------------------------
add_executable(opir_server_sgx
  host/server_sgx_main.cpp
  host/sgx_enclave.cpp
  host/quote_layout_check.cpp
  ${SGX_GEN}/Enclave_u.c)
add_dependencies(opir_server_sgx opir_sgx_edge opir_enclave)
target_include_directories(opir_server_sgx PRIVATE ${SGX_GEN} ${PROJECT_SOURCE_DIR}
                           ${PROJECT_SOURCE_DIR}/src ${SGX_SDK}/include)
target_compile_options(opir_server_sgx PRIVATE
  $<$<COMPILE_LANGUAGE:CXX>:${OPIR_WARN}> $<$<COMPILE_LANGUAGE:C>:-w>)
target_link_directories(opir_server_sgx PRIVATE ${SGX_LIB} ${SGXSSL_DIR}/lib64)
target_link_libraries(opir_server_sgx PRIVATE opir_host
  ${SGX_URTS} sgx_usgxssl Threads::Threads)
if(SGX_MODE STREQUAL "HW")
  target_compile_definitions(opir_server_sgx PRIVATE OPIR_SGX_HW)
  target_link_libraries(opir_server_sgx PRIVATE sgx_dcap_ql)
else()
  # The simulation runtime needs the simulated uae service library.
  target_link_libraries(opir_server_sgx PRIVATE sgx_uae_service_sim)
endif()
# Next to opir_owner/opir_client/opir_enclave.signed.so, where the scripts
# look for it.
set_target_properties(opir_server_sgx PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR})
if(SGX_MODE STREQUAL "HW")
  # No run path in HW mode. The real uRTS is libsgx_urts.so.2 from Intel's
  # PSW package (libsgx-urts) in the system library path. The SDK's lib64
  # holds only a link-time stub of it (the SDK installer also links it as
  # libsgx_urts.so.2), whose sgx_create_enclave prints "Please use the correct
  # uRTS library from PSW package" and fails. A run path to that folder would
  # be searched before the system path, so the stub would be loaded.
  set_target_properties(opir_server_sgx PROPERTIES
    SKIP_BUILD_RPATH TRUE INSTALL_RPATH "")
else()
  # Simulation: libsgx_urts_sim.so and libsgx_uae_service_sim.so exist only
  # in the SDK.
  set_target_properties(opir_server_sgx PROPERTIES
    BUILD_RPATH "${SGX_LIB}" INSTALL_RPATH "${SGX_LIB}")
endif()

if(OPIR_SGX_EDMM)
  set(OPIR_SGX_HEAP_NOTE "${OPIR_SGX_HEAP_MIN_EFFECTIVE_MB} MB at load, rest on demand (EDMM, SGX2 only)")
else()
  set(OPIR_SGX_HEAP_NOTE "all committed at load")
endif()
message(STATUS "OPIR SGX build: SGX_MODE=${SGX_MODE}, heap ${OPIR_SGX_HEAP_MB} MB "
               "(${OPIR_SGX_HEAP_NOTE}), TCS ${OPIR_SGX_TCS}, debug=${OPIR_SGX_DEBUG}")
