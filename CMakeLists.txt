cmake_minimum_required(VERSION 3.18)
project(opir_tee LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

if(UNIX AND NOT APPLE)
  set(CMAKE_BUILD_RPATH "\$ORIGIN")
  set(CMAKE_INSTALL_RPATH "\$ORIGIN")
endif()

find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED)
find_package(OpenMP REQUIRED)
find_package(Threads REQUIRED)
find_package(GTest REQUIRED)

set(ORAM_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/oram-oblmap")
set(OBLSORT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/oblsort-main")
set(BEARSSL_DIR "${ORAM_DIR}/applications/omap/Enclave/bearssl")

# 1. BearSSL static library (from obliviouslabs/oram vendored BearSSL)
file(GLOB_RECURSE BEARSSL_C_SOURCES
  "${BEARSSL_DIR}/src/bearssl/*.c"
)
add_library(bearssl STATIC ${BEARSSL_C_SOURCES})
target_include_directories(bearssl PUBLIC
  "${BEARSSL_DIR}/include"
  "${BEARSSL_DIR}/src/bearssl"
)
target_compile_options(bearssl PRIVATE -O3 -maes -mpclmul)

# 2. obliviouslabs/oram common library
add_library(oram_common STATIC
  "${ORAM_DIR}/omap/common/encutils.cpp"
  "${ORAM_DIR}/omap/common/tracing/tracer.cpp"
  "${ORAM_DIR}/omap/external_memory/server/serverBackend.cpp"
)
target_include_directories(oram_common PUBLIC
  "${ORAM_DIR}/omap"
  "${BEARSSL_DIR}/include"
  "${BEARSSL_DIR}/src/bearssl"
  "${Boost_INCLUDE_DIRS}"
)
target_compile_options(oram_common PRIVATE -O3 -mavx2 -maes -mpclmul -fpermissive)
target_link_libraries(oram_common PUBLIC bearssl OpenMP::OpenMP_CXX Threads::Threads)
if(WIN32)
  target_link_libraries(oram_common PUBLIC bcrypt)
elseif(UNIX)
  target_link_libraries(oram_common PUBLIC ${CMAKE_DL_LIBS})
endif()

# 3. odslib/oblsort bridge (isolated shared library to prevent symbol collisions with oram_common)
add_library(oblsort_bridge SHARED
  src/oblsort_bridge.cpp
  "${OBLSORT_DIR}/osort/common/encutils.cpp"
  "${OBLSORT_DIR}/osort/common/tracing/tracer.cpp"
)
target_include_directories(oblsort_bridge PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${OBLSORT_DIR}/osort"
  "${OPENSSL_INCLUDE_DIR}"
  "${Boost_INCLUDE_DIRS}"
)
target_include_directories(oblsort_bridge PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_compile_options(oblsort_bridge PRIVATE -O3 -mavx2 -maes -mpclmul -fpermissive)
target_link_libraries(oblsort_bridge PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(WIN32)
  target_link_libraries(oblsort_bridge PRIVATE bcrypt)
elseif(UNIX AND NOT APPLE)
  # Isolate oblsort's OpenSSL/g_DefaultBackend symbols from oram_common's BearSSL symbols on ELF.
  target_compile_options(oblsort_bridge PRIVATE -fvisibility=hidden -fvisibility-inlines-hidden)
  target_link_options(oblsort_bridge PRIVATE -Wl,-Bsymbolic)
  target_link_libraries(oblsort_bridge PRIVATE ${CMAKE_DL_LIBS})
endif()

# 4. OPIR + Updatable-OPIR protocol library
add_library(opir_lib STATIC
  src/crypto_primitives.cpp
  src/opir_protocol.cpp
)
target_include_directories(opir_lib PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_compile_options(opir_lib PRIVATE -O3 -mavx2 -maes -mpclmul -fpermissive)
target_link_libraries(opir_lib PUBLIC
  oram_common
  oblsort_bridge
  OpenSSL::SSL
  OpenSSL::Crypto
  OpenMP::OpenMP_CXX
  Threads::Threads
)

# 5. Benchmark executable (Section 6 evaluation)
add_executable(opir_bench src/main_bench.cpp)
target_compile_options(opir_bench PRIVATE -O3 -mavx2 -maes -mpclmul)
target_link_libraries(opir_bench PRIVATE opir_lib)

# 6. GoogleTest suite
enable_testing()
add_executable(test_opir tests/test_opir.cpp)
target_compile_options(test_opir PRIVATE -O3 -mavx2 -maes -mpclmul)
target_link_libraries(test_opir PRIVATE opir_lib GTest::gtest_main)
add_test(NAME opir_tests COMMAND test_opir)
