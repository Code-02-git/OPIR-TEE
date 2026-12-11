// Compile-time check that the quote layout opir::dcap::ParseQuote reads
// (src/common/dcap.hpp, namespace layout) is the layout of Intel's
// sgx_quote3_t and sgx_report_body_t. O and C parse genuine DCAP quotes only
// on SGX hardware, so this is built with opir_server_sgx in both the
// simulation and the hardware build: a wrong offset fails the SIM build
// instead of the first attestation on Azure. Nothing here runs.

#include <cstddef>

#include <sgx_quote_3.h>
#include <sgx_quote_4.h>
#include <sgx_report.h>

#include "common/dcap.hpp"

namespace {
namespace L = opir::dcap::layout;

static_assert(sizeof(sgx_quote_header_t) == L::kHeaderBytes);
static_assert(sizeof(sgx_report_body_t) == L::kBodyBytes);
static_assert(offsetof(sgx_quote3_t, header) == 0);
static_assert(offsetof(sgx_quote3_t, report_body) == L::kHeaderBytes);
static_assert(offsetof(sgx_quote3_t, signature_data_len) == L::kOffSignatureLength);
static_assert(offsetof(sgx_quote3_t, signature_data) == L::kMinQuoteBytes);

static_assert(offsetof(sgx_quote_header_t, version) == L::kOffVersion);
static_assert(offsetof(sgx_quote_header_t, att_key_type) == L::kOffAttestationKeyType);
static_assert(offsetof(sgx_quote4_header_t, tee_type) == L::kOffTeeType);

static_assert(offsetof(sgx_report_body_t, cpu_svn) == L::kOffCpuSvn);
static_assert(offsetof(sgx_report_body_t, misc_select) == L::kOffMiscSelect);
static_assert(offsetof(sgx_report_body_t, attributes) == L::kOffAttributes);
static_assert(offsetof(sgx_report_body_t, mr_enclave) == L::kOffMrEnclave);
static_assert(offsetof(sgx_report_body_t, mr_signer) == L::kOffMrSigner);
static_assert(offsetof(sgx_report_body_t, isv_prod_id) == L::kOffIsvProdId);
static_assert(offsetof(sgx_report_body_t, isv_svn) == L::kOffIsvSvn);
static_assert(offsetof(sgx_report_body_t, report_data) == L::kOffReportData);
static_assert(sizeof(sgx_report_data_t) == 64);
static_assert(sizeof(sgx_measurement_t) == 32);

// The debug bit ParseQuote's caller tests in attributes.flags.
static_assert(opir::dcap::kSgxFlagsDebug == SGX_FLAGS_DEBUG);

}  // namespace
