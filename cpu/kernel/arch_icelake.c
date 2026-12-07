#if !defined(__AVX512F__) || !defined(__VAES__)
#if defined(__clang__)
#pragma clang attribute push(__attribute__((target("avx512f,avx512dq,avx512bw,avx512vl,avx2,bmi2,lzcnt,aes,vaes"))), apply_to = function)
#elif defined(__GNUC__)
#pragma GCC target("avx512f,avx512dq,avx512bw,avx512vl,avx2,bmi2,lzcnt,aes,vaes")
#endif
#endif

#define XELIS_ARCH_FN(name) xelis_icelake_##name
#define XELIS_HAS_AVX2   1
#define XELIS_HAS_BMI2   1
#define XELIS_HAS_AVX512 1
#define XELIS_HAS_VAES   1
#define XELIS_FAST_DIV64 1

#include "xelis_v3_core.h"

#if defined(__clang__) && (!defined(__AVX512F__) || !defined(__VAES__))
#pragma clang attribute pop
#endif
