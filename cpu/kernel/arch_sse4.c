#if !defined(__SSE4_1__) || !defined(__AES__)
#if defined(__clang__)
#pragma clang attribute push(__attribute__((target("sse4.2,ssse3,aes"))), apply_to = function)
#elif defined(__GNUC__)
#pragma GCC target("sse4.2,ssse3,aes")
#endif
#endif

#define XELIS_ARCH_FN(name) xelis_sse4_##name
#define XELIS_HAS_AVX2   0
#define XELIS_HAS_BMI2   0
#define XELIS_HAS_AVX512 0
#define XELIS_HAS_VAES   0
#define XELIS_FAST_DIV64 0
#define XELIS_EXPOSE_MATH_SELFTEST 1

#include "xelis_v3_core.h"

#if defined(__clang__) && (!defined(__SSE4_1__) || !defined(__AES__))
#pragma clang attribute pop
#endif
