// Force-included (-include) into every trusted translation unit.
//
// The SDK's tlibc has no FILE and does not declare printf, but obliviouslabs/
// oram and odslib/oblsort call printf in enclave mode (Assert, dbg_printf and
// error paths) and expect the enclave to provide it, as upstream's SGX
// applications do. trusted_glue.cpp defines both on top of ocall_print_string.
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int printf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
// GCC lowers printf("text\n") to puts("text"); tlibc has neither.
int puts(const char* s);
#ifdef __cplusplus
}
#endif
