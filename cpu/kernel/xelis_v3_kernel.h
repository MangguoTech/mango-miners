#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XELIS_V3_TEMPLATE_SIZE   112
#define XELIS_V3_HASH_SIZE       32
#define XELIS_V3_MEMORY_U64      (531 * 128)        /* 67,968 u64s = 543,744 B */
#define XELIS_V3_BUFFER_U64      (XELIS_V3_MEMORY_U64 / 2) /* 33,984 u64s */
#define XELIS_V3_PAD_STRIDE_BYTES 545792ULL         /* 8528 * 64 B, 1024 mod 4096; 3 pads < 2 MiB */
#define XELIS_V3_PAD_STRIDE_U64   (XELIS_V3_PAD_STRIDE_BYTES / 8ULL) /* 68,224 u64s */
#define XELIS_V3_MAX_LANES       4

typedef enum {
    XELIS_ARCH_SSE4    = 0,  /* x86-64-v2 + aes */
    XELIS_ARCH_AVX2    = 1,  /* x86-64-v3 (avx2+bmi2+aes) */
    XELIS_ARCH_SKX     = 2,  /* skylake-avx512 */
    XELIS_ARCH_ICELAKE = 3,  /* icelake-server (+vaes) */
    XELIS_ARCH_ZEN4    = 4,  /* znver4 (+avx512+vaes) */
    XELIS_ARCH_ZEN5    = 5   /* znver5 (+avx512+vaes) */
} xelis_arch_t;

typedef enum {
    XELIS_DISPATCH_GOTO       = 0, /* computed-goto + fast-div + prefetch */
    XELIS_DISPATCH_BRANCHLESS = 1, /* branchless cheap ops (op3..9,14,15) + grouped div */
    XELIS_DISPATCH_OUTLINED   = 2  /* compact 10-op inline goto + cold noinline div helpers */
} xelis_dispatch_t;

typedef struct xelis_slab xelis_slab_t;

xelis_slab_t* xelis_slab_alloc(size_t num_scratchpads, char* mode_out, size_t mode_out_len);
uint64_t*     xelis_slab_pad(xelis_slab_t* slab, size_t pad_index);
void          xelis_slab_free(xelis_slab_t* slab);

xelis_arch_t  xelis_detect_arch(void);
const char*   xelis_arch_name(xelis_arch_t arch);

void xelis_v3_hash_ref(const uint8_t input[112], uint64_t* scratchpad, uint8_t out_hash[32]);

void xelis_v3_hash_batch(
    const uint8_t* inputs,
    uint64_t* const* pads,
    uint8_t* hashes,
    int lanes,
    xelis_arch_t arch,
    xelis_dispatch_t dispatch,
    int nt_stage1);

typedef struct {
    double stage1_us_per_hash;
    double stage3_us_per_hash;
    double stage4_us_per_hash;
    double total_hs;
} xelis_profile_t;

void xelis_v3_profile_batch(
    uint64_t* const* pads,
    int lanes,
    xelis_arch_t arch,
    xelis_dispatch_t dispatch,
    int nt_stage1,
    int iters,
    xelis_profile_t* out);

int xelis_v3_kernel_selftest(xelis_arch_t arch);

#ifdef __cplusplus
}
#endif
