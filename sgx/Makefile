SGX_SDK ?= /opt/intel/sgxsdk
SGX_MODE ?= HW
SGX_ARCH ?= x64
SGX_DEBUG ?= 0
SGX_PRERELEASE ?= 1
DISK_IO ?= 0

ORAM_DIR := ../third_party/oram-oblmap
BEARSSL_DIR := $(ORAM_DIR)/applications/omap/Enclave/bearssl

ifeq ($(SGX_ARCH), x86)
  SGX_COMMON_FLAGS := -m32
  SGX_LIBRARY_PATH := $(SGX_SDK)/lib
  SGX_ENCLAVE_SIGNER := $(SGX_SDK)/bin/x86/sgx_sign
  SGX_EDGER8R := $(SGX_SDK)/bin/x86/sgx_edger8r
else
  SGX_COMMON_FLAGS := -m64
  SGX_LIBRARY_PATH := $(SGX_SDK)/lib64
  SGX_ENCLAVE_SIGNER := $(SGX_SDK)/bin/x64/sgx_sign
  SGX_EDGER8R := $(SGX_SDK)/bin/x64/sgx_edger8r
endif

ifeq ($(SGX_MODE), HW)
  Urts_Library_Name := sgx_urts
  Trts_Library_Name := sgx_trts
  Service_Library_Name := sgx_tservice
else
  Urts_Library_Name := sgx_urts_sim
  Trts_Library_Name := sgx_trts_sim
  Service_Library_Name := sgx_tservice_sim
endif

Opt_Flags := -O3
ifeq ($(SGX_DEBUG), 1)
  Opt_Flags := -O0 -g -DDEBUG -UNDEBUG -UEDEBUG
else ifeq ($(SGX_PRERELEASE), 1)
  Opt_Flags += -DNDEBUG -DEDEBUG -UDEBUG
else
  Opt_Flags += -DNDEBUG -UEDEBUG -UDEBUG
endif

Disk_Flags :=
ifeq ($(DISK_IO), 1)
  Disk_Flags := -DDISK_IO
endif

App_Name := opir_sgx.elf
Enclave_Name := enclave.so
Signed_Enclave_Name := enclave.signed.so
Enclave_Config_File := Enclave/Enclave.config.xml
Enclave_Test_Key := Enclave/Enclave_private_test.pem

App_Cxx_Flags := $(SGX_COMMON_FLAGS) $(Opt_Flags) $(Disk_Flags) -std=c++20 -fPIC -DENCLAVE_MODE \
  -IApp -I$(SGX_SDK)/include -I$(ORAM_DIR)/omap -I../src
App_Link_Flags := -L$(SGX_LIBRARY_PATH) -l$(Urts_Library_Name) -lsgx_uswitchless -lssl -lcrypto -lpthread -fopenmp

BEARSSL_SRCS := \
  $(BEARSSL_DIR)/src/bearssl/aead/gcm.c \
  $(BEARSSL_DIR)/src/bearssl/hash/ghash_pclmul.c \
  $(BEARSSL_DIR)/src/bearssl/hash/sha2small.c \
  $(BEARSSL_DIR)/src/bearssl/hash/sha1.c \
  $(BEARSSL_DIR)/src/bearssl/codec/dec32be.c \
  $(BEARSSL_DIR)/src/bearssl/codec/enc32be.c \
  $(BEARSSL_DIR)/src/bearssl/mac/hmac.c \
  $(BEARSSL_DIR)/src/bearssl/symcipher/aes_x86ni_ctr.c \
  $(BEARSSL_DIR)/src/bearssl/symcipher/aes_x86ni.c \
  $(BEARSSL_DIR)/src/bearssl/rand/hmac_drbg.c \
  $(BEARSSL_DIR)/src/bearssl/rand/aesctr_drbg.c

Enclave_Include_Paths := -IEnclave -I$(SGX_SDK)/include -I$(SGX_SDK)/include/libcxx \
  -I$(SGX_SDK)/include/tlibc -I$(ORAM_DIR)/omap -I$(BEARSSL_DIR)/include -I$(BEARSSL_DIR)/src/bearssl
Enclave_Flags := $(SGX_COMMON_FLAGS) $(Opt_Flags) $(Disk_Flags) -fvisibility=hidden -fpie -fstack-protector \
  -fno-builtin-printf -march=native -maes -mpclmul -mavx2 $(Enclave_Include_Paths)
Enclave_C_Flags := $(Enclave_Flags) -std=c17
Enclave_Cxx_Flags := $(Enclave_Flags) -std=c++20 -nostdinc++ -fopenmp -DENCLAVE_MODE -DENCLAVE_MODE_ENCLAVE

Enclave_Version_Script := Enclave/Enclave_debug.lds
ifeq ($(SGX_MODE), HW)
ifneq ($(SGX_DEBUG), 1)
ifneq ($(SGX_PRERELEASE), 1)
  Enclave_Version_Script := Enclave/Enclave.lds
endif
endif
endif

Enclave_Link_Flags := -Wl,-z,relro,-z,now,-z,noexecstack \
  -Wl,--no-undefined -nostdlib -nodefaultlibs -nostartfiles -L$(SGX_LIBRARY_PATH) \
  -Wl,--whole-archive -lsgx_tswitchless -l$(Trts_Library_Name) -Wl,--no-whole-archive \
  -Wl,--start-group -lsgx_tstdc -lsgx_tcxx -lsgx_omp -lsgx_pthread -lsgx_tcrypto -l$(Service_Library_Name) -Wl,--end-group \
  -Wl,-Bstatic -Wl,-Bsymbolic -Wl,--no-undefined \
  -Wl,-pie,-eenclave_entry -Wl,--export-dynamic -Wl,--defsym,__ImageBase=0 \
  -Wl,--version-script=$(Enclave_Version_Script) -Wl,--gc-sections

BEARSSL_OBJS := $(patsubst %.c,%.sgx.o,$(BEARSSL_SRCS))

.PHONY: all clean

all: $(App_Name) $(Signed_Enclave_Name)

App/Enclave_u.h App/Enclave_u.c: Enclave/Enclave.edl
	$(SGX_EDGER8R) --untrusted Enclave/Enclave.edl --search-path Enclave --search-path $(SGX_SDK)/include --untrusted-dir App

Enclave/Enclave_t.h Enclave/Enclave_t.c: Enclave/Enclave.edl
	$(SGX_EDGER8R) --trusted Enclave/Enclave.edl --search-path Enclave --search-path $(SGX_SDK)/include --trusted-dir Enclave

App/Enclave_u.o: App/Enclave_u.c
	$(CC) $(SGX_COMMON_FLAGS) $(Opt_Flags) -fPIC -IApp -I$(SGX_SDK)/include -c $< -o $@

App/App.o: App/App.cpp App/Enclave_u.h
	$(CXX) $(App_Cxx_Flags) -c $< -o $@

../src/crypto_primitives.sgx.o: ../src/crypto_primitives.cpp
	$(CXX) $(SGX_COMMON_FLAGS) $(Opt_Flags) -std=c++20 -fPIC -fopenmp -c $< -o $@

$(App_Name): App/Enclave_u.o App/App.o ../src/crypto_primitives.sgx.o
	$(CXX) $^ -o $@ $(App_Link_Flags)

Enclave/Enclave_t.o: Enclave/Enclave_t.c
	$(CC) $(Enclave_C_Flags) -c $< -o $@

Enclave/Enclave.o: Enclave/Enclave.cpp Enclave/Enclave_t.h
	$(CXX) $(Enclave_Cxx_Flags) -c $< -o $@

Enclave/encutils.o: $(ORAM_DIR)/omap/common/encutils.cpp
	$(CXX) $(Enclave_Cxx_Flags) -c $< -o $@

Enclave/tracer.o: $(ORAM_DIR)/omap/common/tracing/tracer.cpp
	$(CXX) $(Enclave_Cxx_Flags) -c $< -o $@

%.sgx.o: %.c
	$(CC) $(Enclave_C_Flags) -c $< -o $@

$(Enclave_Name): Enclave/Enclave_t.o Enclave/Enclave.o Enclave/encutils.o Enclave/tracer.o $(BEARSSL_OBJS)
	$(CXX) $^ -o $@ $(Enclave_Link_Flags)

$(Enclave_Test_Key):
	openssl genrsa -3 -out $@ 3072

$(Signed_Enclave_Name): $(Enclave_Name) $(Enclave_Config_File) $(Enclave_Test_Key)
	$(SGX_ENCLAVE_SIGNER) sign -key $(Enclave_Test_Key) -enclave $(Enclave_Name) -out $@ -config $(Enclave_Config_File)

clean:
	rm -f $(App_Name) $(Enclave_Name) $(Signed_Enclave_Name) $(Enclave_Test_Key) \
	  App/Enclave_u.* Enclave/Enclave_t.* App/*.o Enclave/*.o ../src/*.sgx.o $(BEARSSL_OBJS)
