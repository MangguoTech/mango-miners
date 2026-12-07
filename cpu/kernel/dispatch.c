#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xelis_v3_kernel.h"

/* Declarations for per-arch TUs */
#define DECLARE_ARCH_FNS(prefix) \
    void prefix##_stage1_batch(const uint8_t* inputs, uint64_t* const* pads, int lanes, int nt_stage1); \
    void prefix##_stage3_batch(uint64_t* const* pads, int lanes, xelis_dispatch_t dispatch); \
    void prefix##_stage4_batch(uint64_t* const* pads, uint8_t* hashes, int lanes); \
    void prefix##_hash_batch(const uint8_t* inputs, uint64_t* const* pads, uint8_t* hashes, \
                             int lanes, xelis_dispatch_t dispatch, int nt_stage1);

DECLARE_ARCH_FNS(xelis_sse4)
DECLARE_ARCH_FNS(xelis_avx2)
DECLARE_ARCH_FNS(xelis_skx)
DECLARE_ARCH_FNS(xelis_icelake)
DECLARE_ARCH_FNS(xelis_zen4)
DECLARE_ARCH_FNS(xelis_zen5)
int xelis_sse4_selftest_math_ops(void);

#ifdef __x86_64__
static void x86_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t out[4]) {
    __asm__ __volatile__("cpuid"
                         : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3])
                         : "a"(leaf), "c"(subleaf));
}

static uint64_t x86_xgetbv0(void) {
    uint32_t eax = 0, edx = 0;
    __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return ((uint64_t)edx << 32) | (uint64_t)eax;
}
#endif

xelis_arch_t xelis_detect_arch(void) {
#ifdef __x86_64__
    uint32_t r[4] = {0};
    x86_cpuid(0, 0, r);
    uint32_t max_leaf = r[0];
    int is_amd = (r[1] == 0x68747541U && r[3] == 0x69746e65U && r[2] == 0x444d4163U);

    if (max_leaf < 1U) {
        return XELIS_ARCH_SSE4;
    }

    x86_cpuid(1, 0, r);
    uint32_t eax1 = r[0];
    uint32_t ecx1 = r[2];
    uint32_t base_family = (eax1 >> 8) & 0xFU;
    uint32_t ext_family  = (eax1 >> 20) & 0xFFU;
    uint32_t family      = (base_family == 0xFU) ? (base_family + ext_family) : base_family;

    int has_osxsave = (ecx1 & (1U << 27)) != 0;
    int has_avx     = (ecx1 & (1U << 28)) != 0;
    int has_aes     = (ecx1 & (1U << 25)) != 0;
    if (!has_osxsave || !has_avx || !has_aes) {
        return XELIS_ARCH_SSE4;
    }

    uint64_t xcr0 = x86_xgetbv0();
    int ymm_ok = ((xcr0 & 0x6ULL) == 0x6ULL);
    int zmm_ok = ((xcr0 & 0xE6ULL) == 0xE6ULL);
    if (!ymm_ok || max_leaf < 7U) {
        return XELIS_ARCH_SSE4;
    }

    x86_cpuid(7, 0, r);
    uint32_t ebx7 = r[1];
    uint32_t ecx7 = r[2];

    int has_avx2     = (ebx7 & (1U << 5)) != 0;
    int has_bmi2     = (ebx7 & (1U << 8)) != 0;
    int has_avx512f  = (ebx7 & (1U << 16)) != 0;
    int has_avx512dq = (ebx7 & (1U << 17)) != 0;
    int has_avx512bw = (ebx7 & (1U << 30)) != 0;
    int has_avx512vl = (ebx7 & (1U << 31)) != 0;
    int has_vaes     = (ecx7 & (1U << 9)) != 0;

    if (zmm_ok && has_avx512f && has_avx512dq && has_avx512bw && has_avx512vl && has_bmi2) {
        if (has_vaes) {
            if (is_amd && family >= 0x1AU) {
                return XELIS_ARCH_ZEN5;
            }
            if (is_amd && family == 0x19U) {
                return XELIS_ARCH_ZEN4;
            }
            return XELIS_ARCH_ICELAKE;
        }
        return XELIS_ARCH_SKX;
    }

    if (has_avx2 && has_bmi2) {
        return XELIS_ARCH_AVX2;
    }
#endif
    return XELIS_ARCH_SSE4;
}

const char* xelis_arch_name(xelis_arch_t arch) {
    switch (arch) {
        case XELIS_ARCH_SSE4:    return "sse4";
        case XELIS_ARCH_AVX2:    return "avx2";
        case XELIS_ARCH_SKX:     return "skylake-avx512";
        case XELIS_ARCH_ICELAKE: return "icelake";
        case XELIS_ARCH_ZEN4:    return "zen4";
        case XELIS_ARCH_ZEN5:    return "zen5";
        default:                 return "unknown";
    }
}

static void dispatch_hash_chunk(
    const uint8_t* inputs, uint64_t* const* pads, uint8_t* hashes,
    int lanes, xelis_arch_t arch, xelis_dispatch_t dispatch, int nt_stage1)
{
    switch (arch) {
        case XELIS_ARCH_ZEN5:
            xelis_zen5_hash_batch(inputs, pads, hashes, lanes, dispatch, nt_stage1);
            break;
        case XELIS_ARCH_ZEN4:
            xelis_zen4_hash_batch(inputs, pads, hashes, lanes, dispatch, nt_stage1);
            break;
        case XELIS_ARCH_ICELAKE:
            xelis_icelake_hash_batch(inputs, pads, hashes, lanes, dispatch, nt_stage1);
            break;
        case XELIS_ARCH_SKX:
            xelis_skx_hash_batch(inputs, pads, hashes, lanes, dispatch, nt_stage1);
            break;
        case XELIS_ARCH_AVX2:
            xelis_avx2_hash_batch(inputs, pads, hashes, lanes, dispatch, nt_stage1);
            break;
        case XELIS_ARCH_SSE4:
        default:
            xelis_sse4_hash_batch(inputs, pads, hashes, lanes, dispatch, nt_stage1);
            break;
    }
}

void xelis_v3_hash_batch(
    const uint8_t* inputs,
    uint64_t* const* pads,
    uint8_t* hashes,
    int lanes,
    xelis_arch_t arch,
    xelis_dispatch_t dispatch,
    int nt_stage1)
{
    if (!inputs || !pads || !hashes || lanes <= 0) {
        return;
    }
    int offset = 0;
    while (offset < lanes) {
        int chunk = lanes - offset;
        if (chunk > XELIS_V3_MAX_LANES) {
            chunk = XELIS_V3_MAX_LANES;
        }
        dispatch_hash_chunk(
            inputs + (size_t)offset * XELIS_V3_TEMPLATE_SIZE,
            pads + offset,
            hashes + (size_t)offset * XELIS_V3_HASH_SIZE,
            chunk, arch, dispatch, nt_stage1);
        offset += chunk;
    }
}

static double now_us(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq;
    static int init = 0;
    if (!init) {
        QueryPerformanceFrequency(&freq);
        init = 1;
    }
    LARGE_INTEGER cnt;
    QueryPerformanceCounter(&cnt);
    return ((double)cnt.QuadPart * 1e6) / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
#endif
}

typedef void (*fn_s1_t)(const uint8_t*, uint64_t* const*, int, int);
typedef void (*fn_s3_t)(uint64_t* const*, int, xelis_dispatch_t);
typedef void (*fn_s4_t)(uint64_t* const*, uint8_t*, int);

static void get_stage_fns(xelis_arch_t arch, fn_s1_t* s1, fn_s3_t* s3, fn_s4_t* s4) {
    switch (arch) {
        case XELIS_ARCH_ZEN5:
            *s1 = xelis_zen5_stage1_batch;
            *s3 = xelis_zen5_stage3_batch;
            *s4 = xelis_zen5_stage4_batch;
            break;
        case XELIS_ARCH_ZEN4:
            *s1 = xelis_zen4_stage1_batch;
            *s3 = xelis_zen4_stage3_batch;
            *s4 = xelis_zen4_stage4_batch;
            break;
        case XELIS_ARCH_ICELAKE:
            *s1 = xelis_icelake_stage1_batch;
            *s3 = xelis_icelake_stage3_batch;
            *s4 = xelis_icelake_stage4_batch;
            break;
        case XELIS_ARCH_SKX:
            *s1 = xelis_skx_stage1_batch;
            *s3 = xelis_skx_stage3_batch;
            *s4 = xelis_skx_stage4_batch;
            break;
        case XELIS_ARCH_AVX2:
            *s1 = xelis_avx2_stage1_batch;
            *s3 = xelis_avx2_stage3_batch;
            *s4 = xelis_avx2_stage4_batch;
            break;
        case XELIS_ARCH_SSE4:
        default:
            *s1 = xelis_sse4_stage1_batch;
            *s3 = xelis_sse4_stage3_batch;
            *s4 = xelis_sse4_stage4_batch;
            break;
    }
}

void xelis_v3_profile_batch(
    uint64_t* const* pads,
    int lanes,
    xelis_arch_t arch,
    xelis_dispatch_t dispatch,
    int nt_stage1,
    int iters,
    xelis_profile_t* out)
{
    if (!pads || !out || lanes <= 0 || lanes > XELIS_V3_MAX_LANES || iters <= 0) {
        return;
    }

    fn_s1_t fn_s1 = NULL;
    fn_s3_t fn_s3 = NULL;
    fn_s4_t fn_s4 = NULL;
    get_stage_fns(arch, &fn_s1, &fn_s3, &fn_s4);

    uint8_t inputs[XELIS_V3_MAX_LANES * XELIS_V3_TEMPLATE_SIZE];
    uint8_t hashes[XELIS_V3_MAX_LANES * XELIS_V3_HASH_SIZE];
    for (int i = 0; i < (int)sizeof(inputs); i++) {
        inputs[i] = (uint8_t)(i * 37 + 13);
    }

    /* Warmup */
    int warmup = (iters >= 4) ? 2 : 1;
    for (int i = 0; i < warmup; i++) {
        fn_s1(inputs, pads, lanes, nt_stage1);
        fn_s3(pads, lanes, dispatch);
        fn_s4(pads, hashes, lanes);
    }

    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        fn_s1(inputs, pads, lanes, nt_stage1);
    }
    double t1 = now_us();

    for (int i = 0; i < iters; i++) {
        fn_s3(pads, lanes, dispatch);
    }
    double t2 = now_us();

    for (int i = 0; i < iters; i++) {
        fn_s4(pads, hashes, lanes);
    }
    double t3 = now_us();

    double denom = (double)iters * (double)lanes;
    out->stage1_us_per_hash = (t1 - t0) / denom;
    out->stage3_us_per_hash = (t2 - t1) / denom;
    out->stage4_us_per_hash = (t3 - t2) / denom;
    double total_us = out->stage1_us_per_hash + out->stage3_us_per_hash + out->stage4_us_per_hash;
    out->total_hs = (total_us > 0.0) ? (1e6 / total_us) : 0.0;
}

/* ============================================================================
 * Self-test: official vectors + adversarial math + multi-lane parity
 * ============================================================================ */

static uint64_t splitmix64(uint64_t* state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline uint64_t st_rotl64(uint64_t x, uint32_t r) {
    r &= 63U;
    return (x << r) | (x >> ((64U - r) & 63U));
}

static uint64_t st_mod64_32_fast(uint64_t x, uint64_t d) {
#ifdef __x86_64__
    if (d <= 0xFFFFFFFFULL) {
        uint32_t d32 = (uint32_t)d;
        uint32_t hi  = (uint32_t)(x >> 32);
        if (hi < d32) {
            uint32_t dummy, rem;
            __asm__("divl %[d]"
                    : "=a"(dummy), "=d"(rem)
                    : [d]"r"(d32), "a"((uint32_t)x), "d"(hi) : "cc");
            return (uint64_t)rem;
        }
    }
#endif
    return x % d;
}

static uint64_t st_op11_fast(uint64_t a, uint64_t b, uint64_t c, uint64_t rr) {
    uint64_t hi = rr, lo = a | 2ULL;
    if (hi > b || (hi == b && lo > c)) {
        return c;
    }
    if (hi == 0ULL) {
        __uint128_t t = ((__uint128_t)b << 64) | c;
        return (uint64_t)(t % lo);
    }
    __uint128_t t1 = ((__uint128_t)b << 64) | c;
    __uint128_t t2 = ((__uint128_t)hi << 64) | lo;
    __uint128_t d1 = t1 - t2;
    __uint128_t d2 = d1 - t2;
    __uint128_t d3 = d2 - t2;
    int lt1 = (d1 < t2);
    int lt2 = (d2 < t2);
    int lt3 = (d3 < t2);
    if (lt1 | lt2 | lt3) {
        return lt1 ? (uint64_t)d1 : (lt2 ? (uint64_t)d2 : (uint64_t)d3);
    }
    uint32_t lz = (uint32_t)__builtin_clzll(hi);
    uint64_t v1 = (uint64_t)((t2 << lz) >> 64);
    uint64_t u2 = b >> (64U - lz);
    uint64_t u1 = (b << lz) | (c >> (64U - lz));
    uint64_t q, rem_d;
    __asm__("divq %[v]" : "=a"(q), "=d"(rem_d)
            : [v]"r"(v1), "a"(u1), "d"(u2) : "cc");
    __uint128_t r = t1 - (__uint128_t)q * t2;
    if (r >= t2) { r += t2; }
    if (r >= t2) { r += t2; }
    return (uint64_t)r;
}

static uint64_t st_op13_fast(uint64_t a, uint64_t b, uint64_t c, uint64_t rr) {
    uint64_t lo2 = c | 8ULL;
    if (!(rr > a || (rr == a && b > lo2))) {
        return a ^ b;
    }
    if (a == 0ULL) {
        __uint128_t t = ((__uint128_t)rr << 64) | b;
        return (uint64_t)(t / lo2);
    }
    __uint128_t t1 = ((__uint128_t)rr << 64) | b;
    __uint128_t t2 = ((__uint128_t)a << 64) | lo2;
    __uint128_t d1 = t1 - t2;
    __uint128_t d2 = d1 - t2;
    __uint128_t d3 = d2 - t2;
    int lt1 = (d1 < t2);
    int lt2 = (d2 < t2);
    int lt3 = (d3 < t2);
    if (lt1 | lt2 | lt3) {
        return lt1 ? 1ULL : (lt2 ? 2ULL : 3ULL);
    }
    uint32_t lz = (uint32_t)__builtin_clzll(a);
    uint64_t v1 = (uint64_t)((t2 << lz) >> 64);
    uint64_t u2 = rr >> (64U - lz);
    uint64_t u1 = (rr << lz) | (b >> (64U - lz));
    uint64_t q, rem_d;
    __asm__("divq %[v]" : "=a"(q), "=d"(rem_d)
            : [v]"r"(v1), "a"(u1), "d"(u2) : "cc");
    __uint128_t r = t1 - (__uint128_t)q * t2;
    if (r >= t2) { r += t2; q--; }
    if (r >= t2) { q--; }
    return q;
}

static int selftest_adversarial_math(void) {
    /* 1. isqrt edge cases near u64::MAX and (2^32-1)^2, including sq1 identity */
    static const uint64_t isqrt_cases[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 8ULL, 9ULL, 15ULL, 16ULL,
        (1ULL << 32) - 1ULL, 1ULL << 32,
        0xFFFFFFFE00000000ULL, 0xFFFFFFFE00000001ULL, 0xFFFFFFFE00000002ULL,
        0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFC00ULL, 0xFFFFFFFFFFFFFFFFULL
    };
    for (size_t i = 0; i < sizeof(isqrt_cases) / sizeof(isqrt_cases[0]); i++) {
        uint64_t n = isqrt_cases[i];
        uint64_t expected;
        if (n < 2ULL) {
            expected = n;
        } else {
            uint64_t approx = (uint64_t)sqrt((double)n);
            if (approx * approx > n) expected = approx - 1ULL;
            else if ((approx + 1ULL) * (approx + 1ULL) <= n) expected = approx + 1ULL;
            else expected = approx;
        }
        uint64_t approx = (uint64_t)sqrt((double)n);
        uint64_t sq  = approx * approx;
        uint64_t sq1 = sq + (approx << 1) + 1ULL;
        uint64_t a1  = approx + 1ULL;
        uint64_t got = (sq > n) ? (approx - 1ULL) : ((sq1 <= n) ? a1 : approx);
        if (got != expected) {
            fprintf(stderr, "selftest isqrt mismatch for n=%llu\n", (unsigned long long)n);
            return -1;
        }
    }

    /* 2. op1 32-bit divl edge cases (hi < d, hi == d, hi > d, d=1, d=0xFFFFFFFF, d=2^32, 2^32+1) */
    static const uint64_t op1_divs[] = {
        1ULL, 2ULL, 3ULL, 7ULL, 0x10000ULL, 0x7FFFFFFFULL, 0x80000000ULL,
        0xFFFFFFFEULL, 0xFFFFFFFFULL, 0x100000000ULL, 0x100000001ULL
    };
    static const uint64_t op1_xs[] = {
        0ULL, 1ULL, 2ULL, 0xFFFFFFFFULL, 0x100000000ULL, 0x100000001ULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFF00000000ULL,
        0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL
    };
    for (size_t di = 0; di < sizeof(op1_divs) / sizeof(op1_divs[0]); di++) {
        uint64_t d = op1_divs[di];
        for (size_t xi = 0; xi < sizeof(op1_xs) / sizeof(op1_xs[0]); xi++) {
            uint64_t x = op1_xs[xi];
            if (st_mod64_32_fast(x, d) != (x % d)) {
                fprintf(stderr, "selftest op1 mismatch (matrix)\n");
                return -4;
            }
        }
        if (d <= 0xFFFFFFFFULL) {
            uint64_t x_lt = ((d - 1ULL) << 32) | 0xDEADBEEFULL;
            uint64_t x_eq = (d << 32) | 0xCAFEBABEULL;
            uint64_t x_gt = ((d < 0xFFFFFFFFULL) ? ((d + 1ULL) << 32) : (d << 32)) | 0x12345678ULL;
            if (st_mod64_32_fast(x_lt, d) != (x_lt % d) ||
                st_mod64_32_fast(x_eq, d) != (x_eq % d) ||
                st_mod64_32_fast(x_gt, d) != (x_gt % d)) {
                fprintf(stderr, "selftest op1 mismatch (hi boundary)\n");
                return -5;
            }
        }
    }

    /* 3. Adversarial op11 & op13 edge cases (q = 0,1,2,3,4, huge t2 near 2^127, hi=0/1/2) */
    static const uint64_t edge_vals[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 8ULL, 0x3FFFFFFFFFFFFFFFULL,
        0x4000000000000000ULL, 0x7FFFFFFFFFFFFFFFULL,
        0x8000000000000000ULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFEULL,
        0xFFFFFFFFFFFFFFFFULL
    };
    size_t ne = sizeof(edge_vals) / sizeof(edge_vals[0]);
    uint64_t rng = 0x123456789ABCDEF0ULL;

    /* Explicit q = 0, 1, 2, 3, 4 tests including large t2 near 2^127 */
    for (int q_target = 0; q_target <= 4; q_target++) {
        for (int s = 0; s < 64; s++) {
            uint64_t hi_base = (s == 0) ? 1ULL : (s == 1 ? (1ULL << 62) : (1ULL << 63));
            if (q_target >= 2 && hi_base >= (1ULL << 63)) hi_base = (1ULL << 62) - 1ULL;
            if (q_target >= 4 && hi_base >= (1ULL << 62)) hi_base = (1ULL << 61) - 1ULL;
            uint64_t lo_t2 = splitmix64(&rng) | 10ULL;
            __uint128_t t2 = ((__uint128_t)hi_base << 64) | lo_t2;
            __uint128_t rem_in = (q_target == 0) ? (t2 - 1ULL) : ((__uint128_t)(splitmix64(&rng)) % t2);
            __uint128_t t1 = (q_target == 0) ? (t2 - 1ULL) : ((__uint128_t)q_target * t2 + rem_in);

            uint64_t b11 = (uint64_t)(t1 >> 64), c11 = (uint64_t)t1;
            uint64_t rr11 = (uint64_t)(t2 >> 64), a11 = (uint64_t)t2 & ~2ULL;
            a11 |= 2ULL;
            __uint128_t t2_11 = ((__uint128_t)rr11 << 64) | a11;
            uint64_t exp11 = (t2_11 > t1) ? c11 : (uint64_t)(t1 % t2_11);
            if (st_op11_fast(a11, b11, c11, rr11) != exp11) {
                fprintf(stderr, "selftest op11 q=%d mismatch!\n", q_target);
                return -6;
            }

            uint64_t rr13 = (uint64_t)(t1 >> 64), b13 = (uint64_t)t1;
            uint64_t a13 = (uint64_t)(t2 >> 64), c13 = (uint64_t)t2 | 8ULL;
            __uint128_t t2_13 = ((__uint128_t)a13 << 64) | c13;
            uint64_t exp13 = (t1 > t2_13) ? (uint64_t)(t1 / t2_13) : (a13 ^ b13);
            if (st_op13_fast(a13, b13, c13, rr13) != exp13) {
                fprintf(stderr, "selftest op13 q=%d mismatch!\n", q_target);
                return -7;
            }
        }
    }

    for (size_t i = 0; i < ne * ne + 2000; i++) {
        uint64_t a, b, c, rr;
        if (i < ne * ne) {
            a  = edge_vals[i / ne];
            b  = edge_vals[i % ne];
            c  = edge_vals[(i * 7 + 3) % ne];
            rr = edge_vals[(i * 5 + 1) % ne];
        } else {
            a  = splitmix64(&rng);
            b  = splitmix64(&rng);
            c  = splitmix64(&rng);
            rr = splitmix64(&rng) >> (splitmix64(&rng) & 63U);
        }

        __uint128_t t1_11 = ((__uint128_t)b << 64) | c;
        __uint128_t t2_11 = ((__uint128_t)rr << 64) | (a | 2ULL);
        uint64_t exp11 = (t2_11 > t1_11) ? c : (uint64_t)(t1_11 % t2_11);
        if (st_op11_fast(a, b, c, rr) != exp11) {
            fprintf(stderr, "selftest op11 mismatch!\n");
            return -2;
        }

        __uint128_t t1_13 = ((__uint128_t)rr << 64) | b;
        __uint128_t t2_13 = ((__uint128_t)a << 64) | (c | 8ULL);
        uint64_t exp13 = (t1_13 > t2_13) ? (uint64_t)(t1_13 / t2_13) : (a ^ b);
        if (st_op13_fast(a, b, c, rr) != exp13) {
            fprintf(stderr, "selftest op13 mismatch!\n");
            return -3;
        }
    }
    if (xelis_sse4_selftest_math_ops() != 0) {
        fprintf(stderr, "selftest_math_ops failed!\n");
        return -8;
    }

    return 0;
}

int xelis_v3_kernel_selftest(xelis_arch_t arch) {
    if (selftest_adversarial_math() != 0) {
        return -1;
    }

    char slab_mode[64];
    xelis_slab_t* slab = xelis_slab_alloc(XELIS_V3_MAX_LANES + 1, slab_mode, sizeof(slab_mode));
    if (!slab) {
        return -2;
    }

    uint64_t* ref_pad = xelis_slab_pad(slab, XELIS_V3_MAX_LANES);
    uint64_t* pads[XELIS_V3_MAX_LANES];
    for (int k = 0; k < XELIS_V3_MAX_LANES; k++) {
        pads[k] = xelis_slab_pad(slab, (size_t)k);
    }

    /* Official consensus vector 1: zero input */
    static const uint8_t zero_expected[32] = {
        105, 172, 103, 40, 94, 253, 92, 162,
        42, 252, 5, 196, 236, 238, 91, 218,
        22, 157, 228, 233, 239, 8, 250, 57,
        212, 166, 121, 132, 148, 205, 103, 163
    };
    /* Official consensus vector 2: test_verify_output */
    static const uint8_t vec2_input[112] = {
        172, 236, 108, 212, 181, 31, 109, 45, 44, 242, 54, 225, 143, 133,
        89, 44, 179, 108, 39, 191, 32, 116, 229, 33, 63, 130, 33, 120, 185, 89,
        146, 141, 10, 79, 183, 107, 238, 122, 92, 222, 25, 134, 90, 107, 116,
        110, 236, 53, 255, 5, 214, 126, 24, 216, 97, 199, 148, 239, 253, 102,
        199, 184, 232, 253, 158, 145, 86, 187, 112, 81, 78, 70, 80, 110, 33,
        37, 159, 233, 198, 1, 178, 108, 210, 100, 109, 155, 106, 124, 124, 83,
        89, 50, 197, 115, 231, 32, 74, 2, 92, 47, 25, 220, 135, 249, 122,
        172, 220, 137, 143, 234, 68, 188
    };
    static const uint8_t vec2_expected[32] = {
        242, 8, 176, 222, 203, 27, 104,
        187, 22, 40, 68, 73, 79, 79, 65,
        83, 138, 101, 10, 116, 194, 41, 153,
        21, 92, 163, 12, 206, 231, 156, 70, 83
    };

    uint8_t zero_in[112];
    memset(zero_in, 0, sizeof(zero_in));

    uint8_t ref_out[32];
    xelis_v3_hash_ref(zero_in, ref_pad, ref_out);
    if (memcmp(ref_out, zero_expected, 32) != 0) {
        xelis_slab_free(slab);
        return -3;
    }
    xelis_v3_hash_ref(vec2_input, ref_pad, ref_out);
    if (memcmp(ref_out, vec2_expected, 32) != 0) {
        xelis_slab_free(slab);
        return -4;
    }

    /* Check all lanes 1..4 x both dispatches x both NT modes */
    uint8_t batch_in[XELIS_V3_MAX_LANES * XELIS_V3_TEMPLATE_SIZE];
    uint8_t batch_out[XELIS_V3_MAX_LANES * XELIS_V3_HASH_SIZE];
    uint8_t ref_batch[XELIS_V3_MAX_LANES * XELIS_V3_HASH_SIZE];

    uint64_t rng = 0xDEADBEEFCAFEBABEULL;
    for (int round = 0; round < 6; round++) {
        for (int k = 0; k < XELIS_V3_MAX_LANES; k++) {
            uint8_t* dst = batch_in + (size_t)k * XELIS_V3_TEMPLATE_SIZE;
            if (round == 0 && k == 0) {
                memcpy(dst, zero_in, 112);
            } else if (round == 0 && k == 1) {
                memcpy(dst, vec2_input, 112);
            } else {
                for (int b = 0; b < 112; b += 8) {
                    uint64_t w = splitmix64(&rng);
                    memcpy(dst + b, &w, 8);
                }
            }
            xelis_v3_hash_ref(dst, ref_pad, ref_batch + (size_t)k * XELIS_V3_HASH_SIZE);
        }

        for (int lanes = 1; lanes <= XELIS_V3_MAX_LANES; lanes++) {
            for (int disp = 0; disp <= 2; disp++) {
                for (int nt = 0; nt <= 1; nt++) {
                    xelis_v3_hash_batch(
                        batch_in, pads, batch_out,
                        lanes, arch, (xelis_dispatch_t)disp, nt);
                    if (memcmp(batch_out, ref_batch, (size_t)lanes * XELIS_V3_HASH_SIZE) != 0) {
                        xelis_slab_free(slab);
                        return -(100 + round * 32 + lanes * 6 + disp * 2 + nt);
                    }
                }
            }
        }
    }

    /* Non-contiguous multi-lane fallback test (reversed pad order) */
    uint64_t* pads_noncontig[XELIS_V3_MAX_LANES] = {
        pads[3], pads[2], pads[1], pads[0]
    };
    for (int disp = 0; disp <= 2; disp++) {
        xelis_v3_hash_batch(
            batch_in, pads_noncontig, batch_out,
            XELIS_V3_MAX_LANES, arch, (xelis_dispatch_t)disp, 0);
        if (memcmp(batch_out, ref_batch, (size_t)XELIS_V3_MAX_LANES * XELIS_V3_HASH_SIZE) != 0) {
            xelis_slab_free(slab);
            return -(500 + disp);
        }
    }

    xelis_slab_free(slab);
    return 0;
}
