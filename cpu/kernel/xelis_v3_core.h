#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __x86_64__
#include <immintrin.h>
#include <wmmintrin.h>
#endif

#include "xelis_v3_kernel.h"
#include "chacha8_simd.h"
#include "blake3/blake3.h"

#ifndef XELIS_ARCH_FN
#error "XELIS_ARCH_FN(name) must be defined before including xelis_v3_core.h"
#endif

#define XV3_MURMUR_CONST1  0xff51afd7ed558ccdULL
#define XV3_MURMUR_CONST2  0xc4ceb9fe1a85ec53ULL
#define XV3_GOLDEN_RATIO   0x9e3779b97f4a7c15ULL
#define XV3_SCATTER_CONST  0xd2b74407b1ce6e93ULL
#define XV3_PICK_HALF_BIT  (1ULL << 58)

#if defined(__GNUC__) || defined(__clang__)
#define XV3_ALWAYS_INLINE static inline __attribute__((always_inline))
#define XV3_LIKELY(x)   __builtin_expect(!!(x), 1)
#define XV3_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define XV3_ALWAYS_INLINE static inline
#define XV3_LIKELY(x)   (x)
#define XV3_UNLIKELY(x) (x)
#endif

#if defined(__clang__) && defined(__x86_64__) && !defined(_WIN32)
#define XV3_COLD_CALL __attribute__((noinline, preserve_most))
#elif defined(__GNUC__) || defined(__clang__)
#define XV3_COLD_CALL __attribute__((noinline))
#else
#define XV3_COLD_CALL
#endif

XV3_ALWAYS_INLINE uint64_t xv3_rotl64(uint64_t x, uint32_t r) {
    r &= 63U;
    return (x << r) | (x >> ((64U - r) & 63U));
}

XV3_ALWAYS_INLINE uint64_t xv3_rotr64(uint64_t x, uint32_t r) {
    r &= 63U;
    return (x >> r) | (x << ((64U - r) & 63U));
}

XV3_ALWAYS_INLINE uint64_t xv3_umul64_hi(uint64_t a, uint64_t b) {
    return (uint64_t)(((__uint128_t)a * (__uint128_t)b) >> 64);
}

XV3_ALWAYS_INLINE uint64_t xv3_murmurhash3(uint64_t seed) {
    seed ^= seed >> 55;
    seed *= XV3_MURMUR_CONST1;
    seed ^= seed >> 32;
    seed *= XV3_MURMUR_CONST2;
    seed ^= seed >> 15;
    return seed;
}

XV3_ALWAYS_INLINE size_t xv3_map_index(uint64_t x) {
    x ^= x >> 33;
    x *= XV3_MURMUR_CONST1;
    return (size_t)(((__uint128_t)x * (__uint128_t)XELIS_V3_BUFFER_U64) >> 64);
}

XV3_ALWAYS_INLINE int xv3_pick_half(uint64_t seed) {
    return (xv3_murmurhash3(seed) & XV3_PICK_HALF_BIT) != 0;
}

XV3_ALWAYS_INLINE void xv3_prefetch_l1(const void* p) {
#ifdef __x86_64__
    _mm_prefetch((const char*)p, _MM_HINT_T0);
#else
    __builtin_prefetch(p, 0, 3);
#endif
}

XV3_ALWAYS_INLINE void xv3_prefetch_w(const void* p) {
    __builtin_prefetch(p, 1, 3);
}

/* Exact match to Rust (n as f64).sqrt() as u64 + wrapping_mul adjustment.
 * Uses (approx + 1)^2 == sq + 2*approx + 1 (exact mod 2^64, saves 1 imul). */
XV3_ALWAYS_INLINE uint64_t xv3_isqrt_adjust(uint64_t approx, uint64_t n) {
    uint64_t sq  = approx * approx;
    uint64_t sq1 = sq + (approx << 1) + 1ULL;
    uint64_t a1  = approx + 1ULL;
    uint64_t res = (sq1 <= n) ? a1 : approx;
    return (sq > n) ? (approx - 1ULL) : res;
}

XV3_ALWAYS_INLINE uint64_t xv3_isqrt(uint64_t n) {
#ifdef __x86_64__
    __m128d v = _mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd((double)n));
    uint64_t approx = (uint64_t)_mm_cvtsd_f64(v);
#else
    uint64_t approx = (uint64_t)__builtin_sqrt((double)n);
#endif
    return xv3_isqrt_adjust(approx, n);
}

XV3_ALWAYS_INLINE void xv3_isqrt_pair(uint64_t n0, uint64_t n1, uint64_t* r0, uint64_t* r1) {
#ifdef __x86_64__
    __m128d v = _mm_sqrt_pd(_mm_set_pd((double)n1, (double)n0));
    uint64_t q0 = (uint64_t)_mm_cvtsd_f64(v);
    uint64_t q1 = (uint64_t)_mm_cvtsd_f64(_mm_unpackhi_pd(v, v));
    *r0 = xv3_isqrt_adjust(q0, n0);
    *r1 = xv3_isqrt_adjust(q1, n1);
#else
    *r0 = xv3_isqrt(n0);
    *r1 = xv3_isqrt(n1);
#endif
}

/* Fast 64 % d for op1 where d = isqrt(b | 2) <= 2^32 + 1. */
XV3_ALWAYS_INLINE uint64_t xv3_mod64_32_fast(uint64_t x, uint64_t d) {
#if defined(__x86_64__) && (!defined(XELIS_FAST_DIV64) || !XELIS_FAST_DIV64)
    if (XV3_LIKELY(d <= 0xFFFFFFFFULL)) {
        uint32_t d32 = (uint32_t)d;
        uint32_t hi  = (uint32_t)(x >> 32);
        if (XV3_LIKELY(hi < d32)) {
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

/* Exact Knuth normalized 2-word / 2-word divmod.
 * Preconditions: (uint64_t)(t2 >> 64) >= 1 and t1 >= 8 * t2 (so lz >= 3). */
XV3_ALWAYS_INLINE void xv3_divmod128_knuth(
    __uint128_t t1, __uint128_t t2, uint64_t* out_q, __uint128_t* out_r)
{
    uint64_t t1_hi = (uint64_t)(t1 >> 64);
    uint64_t t1_lo = (uint64_t)t1;
    uint64_t t2_hi = (uint64_t)(t2 >> 64);
    uint32_t lz = (uint32_t)__builtin_clzll(t2_hi);
    uint64_t v1 = (uint64_t)((t2 << lz) >> 64);
    uint64_t u2 = t1_hi >> (64U - lz);
    uint64_t u1 = (t1_hi << lz) | (t1_lo >> (64U - lz));
    uint64_t q, rem_dummy;
    __asm__("divq %[v]"
            : "=a"(q), "=d"(rem_dummy)
            : [v]"r"(v1), "a"(u1), "d"(u2) : "cc");
    __uint128_t r = t1 - (__uint128_t)q * t2;
    if (r >= t2) { r += t2; q--; }
    if (r >= t2) { r += t2; q--; }
    *out_q = q;
    *out_r = r;
}

/* Cold fallback helpers (register-only args on SysV & Win64) */
static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_mod64)(uint64_t x, uint64_t denom) {
    return x % denom;
}

static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_knuth_mod)(
    uint64_t t1_hi, uint64_t t1_lo, uint64_t t2_hi, uint64_t t2_lo)
{
    __uint128_t t1 = ((__uint128_t)t1_hi << 64) | t1_lo;
    __uint128_t t2 = ((__uint128_t)t2_hi << 64) | t2_lo;
    uint64_t q;
    __uint128_t rem;
    xv3_divmod128_knuth(t1, t2, &q, &rem);
    return (uint64_t)rem;
}

static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_knuth_div)(
    uint64_t t1_hi, uint64_t t1_lo, uint64_t t2_hi, uint64_t t2_lo)
{
    __uint128_t t1 = ((__uint128_t)t1_hi << 64) | t1_lo;
    __uint128_t t2 = ((__uint128_t)t2_hi << 64) | t2_lo;
    uint64_t q;
    __uint128_t rem;
    xv3_divmod128_knuth(t1, t2, &q, &rem);
    return q;
}

/* Branchless 4-step binary reduction of hi mod denom -> 96.875% single-divq */
XV3_ALWAYS_INLINE uint64_t xv3_reduce_hi_branchless(uint64_t hi, uint64_t denom) {
    uint64_t rhi = hi;
    { uint64_t d8 = denom << 3; uint64_t s = rhi - d8; int ok = (denom < (1ULL << 61)) & (rhi >= d8); rhi = ok ? s : rhi; }
    { uint64_t d4 = denom << 2; uint64_t s = rhi - d4; int ok = (denom < (1ULL << 62)) & (rhi >= d4); rhi = ok ? s : rhi; }
    { uint64_t d2 = denom << 1; uint64_t s = rhi - d2; int ok = (denom < (1ULL << 63)) & (rhi >= d2); rhi = ok ? s : rhi; }
    { uint64_t s = rhi - denom; rhi = (rhi >= denom) ? s : rhi; }
    if (XV3_UNLIKELY(rhi >= denom)) {
        rhi = XELIS_ARCH_FN(cold_mod64)(rhi, denom);
    }
    return rhi;
}

/* Exact (hi:lo) % denom via 4-step binary reduction + 1 divq */
XV3_ALWAYS_INLINE uint64_t xv3_mod128_64_fast(uint64_t hi, uint64_t lo, uint64_t denom) {
#ifdef __x86_64__
    uint64_t rhi = xv3_reduce_hi_branchless(hi, denom);
    uint64_t dummy, rem;
    __asm__("divq %[d]"
            : "=a"(dummy), "=d"(rem)
            : [d]"r"(denom), "a"(lo), "d"(rhi) : "cc");
    return rem;
#else
    __uint128_t t = ((__uint128_t)hi << 64) | lo;
    return (uint64_t)(t % denom);
#endif
}

/* Exact low 64 bits of (hi:lo) / denom via 4-step binary reduction + 1 divq */
XV3_ALWAYS_INLINE uint64_t xv3_div128_64_lo(uint64_t hi, uint64_t lo, uint64_t denom) {
#ifdef __x86_64__
    uint64_t rhi = xv3_reduce_hi_branchless(hi, denom);
    uint64_t q_lo, rem;
    __asm__("divq %[d]"
            : "=a"(q_lo), "=d"(rem)
            : [d]"r"(denom), "a"(lo), "d"(rhi) : "cc");
    return q_lo;
#else
    __uint128_t t = ((__uint128_t)hi << 64) | lo;
    return (uint64_t)(t / denom);
#endif
}

/* Branchless 3-step 128-bit binary reduction for op11 (q = 0..7 in ~93.75%) */
XV3_ALWAYS_INLINE uint64_t xv3_op11_fast(uint64_t a, uint64_t b, uint64_t c, uint64_t rr) {
    uint64_t lo = a | 2ULL;
    if (XV3_UNLIKELY(rr == 0ULL)) {
        return (b == 0ULL && lo > c) ? c : xv3_mod128_64_fast(b, c, lo);
    }
    __uint128_t t1 = ((__uint128_t)b << 64) | c;
    __uint128_t t2 = ((__uint128_t)rr << 64) | lo;
    __uint128_t rem = t1;
    {
        __uint128_t d4 = t2 << 2;
        int ok4 = (rr < (1ULL << 62)) & (rem >= d4);
        rem -= (d4 & -(__uint128_t)ok4);
    }
    {
        __uint128_t d2 = t2 << 1;
        int ok2 = (rr < (1ULL << 63)) & (rem >= d2);
        rem -= (d2 & -(__uint128_t)ok2);
    }
    {
        int ok1 = (rem >= t2);
        rem -= (t2 & -(__uint128_t)ok1);
    }
    if (XV3_LIKELY(rem < t2)) {
        return (uint64_t)rem;
    }
    return XELIS_ARCH_FN(cold_knuth_mod)(b, c, rr, lo);
}

/* Branchless 3-step 128-bit binary reduction for op13 (t1 <= t2 or q = 1..7 in ~93.75%) */
XV3_ALWAYS_INLINE uint64_t xv3_op13_fast(uint64_t a, uint64_t b, uint64_t c, uint64_t rr) {
    uint64_t lo2 = c | 8ULL;
    if (XV3_UNLIKELY(a == 0ULL)) {
        return (rr > 0ULL || b > lo2) ? xv3_div128_64_lo(rr, b, lo2) : (a ^ b);
    }
    __uint128_t t1 = ((__uint128_t)rr << 64) | b;
    __uint128_t t2 = ((__uint128_t)a << 64) | lo2;
    int gt = (t1 > t2);
    __uint128_t rem = t1;
    uint64_t q = 0ULL;
    {
        __uint128_t d4 = t2 << 2;
        int ok4 = (a < (1ULL << 62)) & (rem >= d4);
        rem -= (d4 & -(__uint128_t)ok4);
        q += ((uint64_t)ok4 << 2);
    }
    {
        __uint128_t d2 = t2 << 1;
        int ok2 = (a < (1ULL << 63)) & (rem >= d2);
        rem -= (d2 & -(__uint128_t)ok2);
        q += ((uint64_t)ok2 << 1);
    }
    {
        int ok1 = (rem >= t2);
        rem -= (t2 & -(__uint128_t)ok1);
        q += (uint64_t)ok1;
    }
    if (XV3_LIKELY(rem < t2)) {
        return gt ? q : (a ^ b);
    }
    return XELIS_ARCH_FN(cold_knuth_div)(rr, b, a, lo2);
}

/* Barrett modular exponentiation (100% bit-exact for all odd/even mod) */
XV3_ALWAYS_INLINE uint64_t xv3_barrett_core(
    __uint128_t x, uint64_t mod, uint64_t mu_lo, uint64_t mu_hi)
{
    uint64_t x_lo = (uint64_t)x;
    uint64_t x_hi = (uint64_t)(x >> 64);

    __uint128_t p1 = (__uint128_t)x_lo * mu_hi;
    __uint128_t p2 = (__uint128_t)x_hi * mu_lo;
    uint64_t p3l = x_hi * mu_hi;

    uint64_t carry = (uint64_t)(((__uint128_t)(uint64_t)p1 + (uint64_t)p2) >> 64);
    uint64_t q = p3l + (uint64_t)(p1 >> 64) + (uint64_t)(p2 >> 64) + carry;

    __uint128_t r = x - (__uint128_t)q * mod;
    if (r >= mod) r -= mod;
    if (r >= mod) r -= mod;
    return (uint64_t)r;
}

static inline uint64_t xv3_modular_power(uint64_t base, uint64_t exp, uint64_t mod) {
    mod += (mod == 0ULL);
    base %= mod;
    if (base < 2ULL) {
        return (exp == 0ULL) ? 1ULL : base;
    }

    uint64_t mu_hi, mu_lo;
#ifdef __x86_64__
    {
        uint64_t rh;
        __asm__("divq %[m]" : "=a"(mu_hi), "=d"(rh)
                : [m]"r"(mod), "a"(~0ULL), "d"(0ULL) : "cc");
        __asm__("divq %[m]" : "=a"(mu_lo), "=d"(rh)
                : [m]"r"(mod), "a"(~0ULL), "d"(rh)   : "cc");
    }
#else
    {
        __uint128_t mu = (~(__uint128_t)0) / mod;
        mu_lo = (uint64_t)mu;
        mu_hi = (uint64_t)(mu >> 64);
    }
#endif

    uint64_t result = 1ULL;
    while (exp > 0ULL) {
        if (exp & 1ULL) {
            result = xv3_barrett_core((__uint128_t)result * base, mod, mu_lo, mu_hi);
        }
        exp >>= 1;
        if (exp > 0ULL) {
            base = xv3_barrett_core((__uint128_t)base * base, mod, mu_lo, mu_hi);
            if (base == 0ULL) return 0ULL;
        }
    }
    return result;
}

/* ============================================================================
 * Cold outlined div helpers (for XELIS_DISPATCH_OUTLINED: 4 divq-guaranteed ops)
 * ============================================================================ */

static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_op0)(
    uint64_t a, uint64_t b, uint64_t c, uint64_t res, uint64_t i, uint64_t j)
{
    uint64_t denom = xv3_murmurhash3(c ^ res ^ i ^ j) | 1ULL;
    return xv3_mod128_64_fast(a + i, xv3_isqrt(b + j), denom);
}

static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_op1)(
    uint64_t a, uint64_t b, uint64_t c, uint64_t i, uint64_t j)
{
    uint64_t sb, sa;
    xv3_isqrt_pair(b | 2ULL, a + j, &sb, &sa);
    return xv3_rotl64(xv3_mod64_32_fast(c + i, sb), (uint32_t)(i + j)) * sa;
}

static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_op10)(
    uint64_t a, uint64_t b, uint64_t c)
{
    return xv3_mod128_64_fast(a, b, c | 1ULL);
}

static XV3_COLD_CALL uint64_t XELIS_ARCH_FN(cold_op12)(
    uint64_t a, uint64_t b, uint64_t c)
{
    return xv3_div128_64_lo(c, a, b | 4ULL);
}

/* Computed-goto single-op macro (local __label__ allows multiple inline uses per function) */
#define XV3_EXEC_OP_GOTO(v_out, idx_expr, a_v, b_v, c_v, rn_v, res_v, i_v, j_v) \
do { \
    __label__ op0, op1, op2, op3, op4, op5, op6, op7, \
              op8, op9, op10, op11, op12, op13, op14, op15, done; \
    static void* const dt[16] = { \
        &&op0, &&op1, &&op2,  &&op3,  &&op4,  &&op5,  &&op6,  &&op7, \
        &&op8, &&op9, &&op10, &&op11, &&op12, &&op13, &&op14, &&op15 \
    }; \
    uint64_t _a = (a_v), _b = (b_v), _c = (c_v), _res = (res_v); \
    uint64_t _i = (i_v), _j = (j_v); \
    uint32_t _rn = (rn_v), _idx = (idx_expr); \
    uint64_t _v; \
    goto *dt[_idx]; \
op0: { \
    uint64_t denom = xv3_murmurhash3(_c ^ _res ^ _i ^ _j) | 1ULL; \
    _v = xv3_mod128_64_fast(_a + _i, xv3_isqrt(_b + _j), denom); \
    goto done; \
} \
op1: { \
    uint64_t sb, sa; \
    xv3_isqrt_pair(_b | 2ULL, _a + _j, &sb, &sa); \
    _v = xv3_rotl64(xv3_mod64_32_fast(_c + _i, sb), (uint32_t)(_i + _j)) * sa; \
    goto done; \
} \
op2: { \
    uint64_t sa, sc; \
    xv3_isqrt_pair(_a + _i, _c + _j, &sa, &sc); \
    _v = (sa * sc) ^ (_b + _i + _j); \
    goto done; \
} \
op3:  _v = (_a + _b) * _c; goto done; \
op4:  _v = (_b - _c) * _a; goto done; \
op5:  _v = _c - _a + _b;   goto done; \
op6:  _v = _a - _b + _c;   goto done; \
op7:  _v = _b * _c + _a;   goto done; \
op8:  _v = _c * _a + _b;   goto done; \
op9:  _v = _a * _b * _c;   goto done; \
op10: _v = xv3_mod128_64_fast(_a, _b, _c | 1ULL); goto done; \
op11: _v = xv3_op11_fast(_a, _b, _c, xv3_rotl64(_res, _rn)); goto done; \
op12: _v = xv3_div128_64_lo(_c, _a, _b | 4ULL); goto done; \
op13: _v = xv3_op13_fast(_a, _b, _c, xv3_rotl64(_res, _rn)); goto done; \
op14: _v = xv3_umul64_hi(_a, _c) + _b * _c; goto done; \
op15: { \
    uint64_t rr = xv3_rotr64(_res, _rn); \
    _v = _a * _b + _c * rr + xv3_umul64_hi(_c, _b); \
    goto done; \
} \
done: \
    (v_out) = _v; \
} while (0)

/* Outlined computed-goto: op11 & op13 inline (93.75% branchless), cold helpers for op0/1/10/12 */
#define XV3_EXEC_OP_OUTLINED(v_out, idx_expr, a_v, b_v, c_v, rn_v, res_v, i_v, j_v) \
do { \
    __label__ op0, op1, op2, op3, op4, op5, op6, op7, \
              op8, op9, op10, op11, op12, op13, op14, op15, done; \
    static void* const dt[16] = { \
        &&op0, &&op1, &&op2,  &&op3,  &&op4,  &&op5,  &&op6,  &&op7, \
        &&op8, &&op9, &&op10, &&op11, &&op12, &&op13, &&op14, &&op15 \
    }; \
    uint64_t _a = (a_v), _b = (b_v), _c = (c_v), _res = (res_v); \
    uint64_t _i = (i_v), _j = (j_v); \
    uint32_t _rn = (rn_v), _idx = (idx_expr); \
    uint64_t _v; \
    goto *dt[_idx]; \
op0:  _v = XELIS_ARCH_FN(cold_op0)(_a, _b, _c, _res, _i, _j); goto done; \
op1:  _v = XELIS_ARCH_FN(cold_op1)(_a, _b, _c, _i, _j); goto done; \
op2: { \
    uint64_t sa, sc; \
    xv3_isqrt_pair(_a + _i, _c + _j, &sa, &sc); \
    _v = (sa * sc) ^ (_b + _i + _j); \
    goto done; \
} \
op3:  _v = (_a + _b) * _c; goto done; \
op4:  _v = (_b - _c) * _a; goto done; \
op5:  _v = _c - _a + _b;   goto done; \
op6:  _v = _a - _b + _c;   goto done; \
op7:  _v = _b * _c + _a;   goto done; \
op8:  _v = _c * _a + _b;   goto done; \
op9:  _v = _a * _b * _c;   goto done; \
op10: _v = XELIS_ARCH_FN(cold_op10)(_a, _b, _c); goto done; \
op11: _v = xv3_op11_fast(_a, _b, _c, xv3_rotl64(_res, _rn)); goto done; \
op12: _v = XELIS_ARCH_FN(cold_op12)(_a, _b, _c); goto done; \
op13: _v = xv3_op13_fast(_a, _b, _c, xv3_rotl64(_res, _rn)); goto done; \
op14: _v = xv3_umul64_hi(_a, _c) + _b * _c; goto done; \
op15: { \
    uint64_t rr = xv3_rotr64(_res, _rn); \
    _v = _a * _b + _c * rr + xv3_umul64_hi(_c, _b); \
    goto done; \
} \
done: \
    (v_out) = _v; \
} while (0)

/* Heavy-op executor for DISPATCH_BRANCHLESS (ops 0,1,2,10,11,12,13) */
XV3_ALWAYS_INLINE uint64_t xv3_exec_op_heavy(
    uint32_t idx, uint64_t a, uint64_t b, uint64_t c,
    uint32_t r_next, uint64_t result, uint64_t i, uint64_t j)
{
    switch (idx) {
        case 0: {
            uint64_t denom = xv3_murmurhash3(c ^ result ^ i ^ j) | 1ULL;
            return xv3_mod128_64_fast(a + i, xv3_isqrt(b + j), denom);
        }
        case 1: {
            uint64_t sb, sa;
            xv3_isqrt_pair(b | 2ULL, a + j, &sb, &sa);
            return xv3_rotl64(xv3_mod64_32_fast(c + i, sb), (uint32_t)(i + j)) * sa;
        }
        case 2: {
            uint64_t sa, sc;
            xv3_isqrt_pair(a + i, c + j, &sa, &sc);
            return (sa * sc) ^ (b + i + j);
        }
        case 10: return xv3_mod128_64_fast(a, b, c | 1ULL);
        case 11: return xv3_op11_fast(a, b, c, xv3_rotl64(result, r_next));
        case 12: return xv3_div128_64_lo(c, a, b | 4ULL);
        case 13: return xv3_op13_fast(a, b, c, xv3_rotl64(result, r_next));
        default: __builtin_unreachable();
    }
}

/* Branchless cheap-op evaluator for ops 3..9, 14, 15 */
XV3_ALWAYS_INLINE uint64_t xv3_eval_cheap_branchless(
    uint32_t op, uint64_t a, uint64_t b, uint64_t c, uint32_t r_next, uint64_t result)
{
    uint64_t bc  = b * c;
    uint64_t abm = a * b;
    uint64_t rr  = xv3_rotr64(result, r_next);

    uint64_t v3  = (a + b) * c;
    uint64_t v4  = (b - c) * a;
    uint64_t v5  = c - a + b;
    uint64_t v6  = a - b + c;
    uint64_t v7  = bc + a;
    uint64_t v8  = c * a + b;
    uint64_t v9  = abm * c;
    uint64_t v14 = xv3_umul64_hi(a, c) + bc;
    uint64_t v15 = abm + c * rr + xv3_umul64_hi(c, b);

    uint64_t v = (op == 3U) ? v3 : v4;
    v = (op == 5U)  ? v5  : v;
    v = (op == 6U)  ? v6  : v;
    v = (op == 7U)  ? v7  : v;
    v = (op == 8U)  ? v8  : v;
    v = (op == 9U)  ? v9  : v;
    v = (op == 14U) ? v14 : v;
    v = (op == 15U) ? v15 : v;
    return v;
}

/* Single-lane Pass 0 / Pass 1 function generator (separate functions = clean CFG & zero warnings) */
#define XV3_DEFINE_LANE1_PASS_FN(DISP_TAG, PASS_TAG, PASS_I, OP_MACRO) \
static void XELIS_ARCH_FN(stage3_lane1_##DISP_TAG##_##PASS_TAG)( \
    uint64_t* __restrict scratch_pad, uint64_t* p_addr_a, uint64_t* p_addr_b) \
{ \
    static const uint8_t key_bytes[16] = { \
        'x','e','l','i','s','h','a','s','h','-','p','o','w','-','v','3' \
    }; \
    const __m128i key_vec = _mm_loadu_si128((const __m128i*)key_bytes); \
    uint64_t* __restrict mem_a = scratch_pad; \
    uint64_t* __restrict mem_b = scratch_pad + XELIS_V3_BUFFER_U64; \
    uint64_t addr_a = *p_addr_a; \
    uint64_t addr_b = *p_addr_b; \
    uint64_t mem_a0 = mem_a[xv3_map_index(addr_a)]; \
    uint64_t mem_b0 = mem_b[xv3_map_index(mem_a0 ^ addr_b)]; \
    __m128i blk = _mm_set_epi64x((long long)mem_a0, (long long)mem_b0); \
    blk = _mm_aesenc_si128(blk, key_vec); \
    uint64_t hash1 = (uint64_t)_mm_extract_epi64(blk, 0); \
    uint64_t hash2 = (uint64_t)_mm_extract_epi64(blk, 1); \
    uint64_t result = ~(hash1 ^ hash2); \
    size_t next_a_idx = xv3_map_index(result); \
    uint64_t rot_res = ~result; \
    xv3_prefetch_l1(&mem_a[next_a_idx]); \
    for (uint64_t j = 0; j < XELIS_V3_BUFFER_U64; j++) { \
        uint64_t a = mem_a[next_a_idx]; \
        uint64_t b = mem_b[xv3_map_index(a ^ rot_res)]; \
        uint64_t c = (PASS_I) ? mem_b[j] : mem_a[j]; \
        uint32_t r_next = (uint32_t)(j + 1ULL); \
        uint32_t op_idx = (uint32_t)(xv3_rotl64(result, (uint32_t)c) & 0xFU); \
        uint64_t v; \
        OP_MACRO(v, op_idx, a, b, c, r_next, result, (PASS_I), j); \
        uint64_t seed = v ^ result; \
        result = xv3_rotl64(seed, r_next); \
        next_a_idx = xv3_map_index(result); \
        rot_res = ~xv3_rotr64(result, r_next); \
        xv3_prefetch_l1(&mem_a[next_a_idx]); \
        int use_b = xv3_pick_half(v); \
        size_t idx_t = xv3_map_index(seed); \
        uint64_t t = scratch_pad[(use_b ? XELIS_V3_BUFFER_U64 : 0U) + idx_t] ^ result; \
        size_t idx_a = xv3_map_index(t ^ result ^ XV3_GOLDEN_RATIO); \
        size_t idx_b = xv3_map_index((uint64_t)idx_a ^ ~result ^ XV3_SCATTER_CONST); \
        xv3_prefetch_w(&mem_a[idx_a]); \
        xv3_prefetch_w(&mem_b[idx_b]); \
        uint64_t prev_a = mem_a[idx_a]; \
        mem_a[idx_a] = t; \
        mem_b[idx_b] ^= prev_a ^ xv3_rotr64(t, (uint32_t)(j + (PASS_I))); \
    } \
    if ((PASS_I) == 0ULL) { \
        uint64_t addr_a_next = xv3_modular_power(addr_a, addr_b, result); \
        uint64_t sq_r, sq_a; \
        xv3_isqrt_pair(result, addr_a_next, &sq_r, &sq_a); \
        *p_addr_b = sq_r * ((uint64_t)XELIS_V3_BUFFER_U64 + 1ULL) * sq_a; \
        *p_addr_a = addr_a_next; \
    } \
}

#define XV3_DEFINE_STAGE3_LANE1(DISP_TAG, OP_MACRO) \
XV3_DEFINE_LANE1_PASS_FN(DISP_TAG, p0, 0ULL, OP_MACRO) \
XV3_DEFINE_LANE1_PASS_FN(DISP_TAG, p1, 1ULL, OP_MACRO) \
static void XELIS_ARCH_FN(stage3_lane1_##DISP_TAG)(uint64_t* __restrict scratch_pad) { \
    uint64_t addr_a = scratch_pad[XELIS_V3_BUFFER_U64 + XELIS_V3_BUFFER_U64 - 1]; \
    uint64_t addr_b = scratch_pad[XELIS_V3_BUFFER_U64 - 1] >> 32; \
    XELIS_ARCH_FN(stage3_lane1_##DISP_TAG##_p0)(scratch_pad, &addr_a, &addr_b); \
    XELIS_ARCH_FN(stage3_lane1_##DISP_TAG##_p1)(scratch_pad, &addr_a, &addr_b); \
}

XV3_DEFINE_STAGE3_LANE1(goto, XV3_EXEC_OP_GOTO)
XV3_DEFINE_STAGE3_LANE1(outlined, XV3_EXEC_OP_OUTLINED)

/* Dispatch-mode-specific op evaluation macros (avoids dead computed-goto CFGs) */
#define XV3_LOCKSTEP_OPS_0(N, PASS_I) \
    for (int k = 0; k < (N); k++) { \
        XV3_EXEC_OP_GOTO(v[k], op[k], a[k], b[k], c[k], r_next, result[k], (PASS_I), j); \
    }

#define XV3_LOCKSTEP_OPS_1(N, PASS_I) \
    for (int k = 0; k < (N); k++) { \
        v[k] = xv3_eval_cheap_branchless(op[k], a[k], b[k], c[k], r_next, result[k]); \
    } \
    for (int k = 0; k < (N); k++) { \
        if (XV3_UNLIKELY((0x3C07U >> op[k]) & 1U)) { \
            v[k] = xv3_exec_op_heavy(op[k], a[k], b[k], c[k], r_next, result[k], (PASS_I), j); \
        } \
    }

#define XV3_LOCKSTEP_OPS_2(N, PASS_I) \
    for (int k = 0; k < (N); k++) { \
        XV3_EXEC_OP_OUTLINED(v[k], op[k], a[k], b[k], c[k], r_next, result[k], (PASS_I), j); \
    }

#define XV3_PA(k) (base + (size_t)(k) * XELIS_V3_PAD_STRIDE_U64)
#define XV3_PB(k) (base + (size_t)(k) * XELIS_V3_PAD_STRIDE_U64 + XELIS_V3_BUFFER_U64)

/* Multi-lane contiguous Pass 0 / Pass 1 function generator (single base pointer register) */
#define XV3_DEFINE_LOCKSTEP_PASS_FN(N, DISP_TAG, DISP_MODE, PASS_TAG, PASS_I) \
static void XELIS_ARCH_FN(stage3_n##N##_##DISP_TAG##_##PASS_TAG)( \
    uint64_t* __restrict base, uint64_t addr_a[N], uint64_t addr_b[N]) \
{ \
    static const uint8_t key_bytes[16] = { \
        'x','e','l','i','s','h','a','s','h','-','p','o','w','-','v','3' \
    }; \
    const __m128i key_vec = _mm_loadu_si128((const __m128i*)key_bytes); \
    uint64_t result[N], rot_res[N]; \
    size_t next_a_idx[N]; \
    for (int k = 0; k < (N); k++) { \
        uint64_t ma0 = XV3_PA(k)[xv3_map_index(addr_a[k])]; \
        uint64_t mb0 = XV3_PB(k)[xv3_map_index(ma0 ^ addr_b[k])]; \
        __m128i blk = _mm_set_epi64x((long long)ma0, (long long)mb0); \
        blk = _mm_aesenc_si128(blk, key_vec); \
        uint64_t h1 = (uint64_t)_mm_extract_epi64(blk, 0); \
        uint64_t h2 = (uint64_t)_mm_extract_epi64(blk, 1); \
        result[k] = ~(h1 ^ h2); \
        next_a_idx[k] = xv3_map_index(result[k]); \
        rot_res[k] = ~result[k]; \
        xv3_prefetch_l1(&XV3_PA(k)[next_a_idx[k]]); \
    } \
    for (uint64_t j = 0; j < XELIS_V3_BUFFER_U64; j++) { \
        uint64_t a[N], b[N], c[N], v[N]; \
        uint32_t op[N]; \
        for (int k = 0; k < (N); k++) { \
            a[k] = XV3_PA(k)[next_a_idx[k]]; \
            c[k] = (PASS_I) ? XV3_PB(k)[j] : XV3_PA(k)[j]; \
        } \
        for (int k = 0; k < (N); k++) { \
            b[k] = XV3_PB(k)[xv3_map_index(a[k] ^ rot_res[k])]; \
        } \
        uint32_t r_next = (uint32_t)(j + 1ULL); \
        for (int k = 0; k < (N); k++) { \
            op[k] = (uint32_t)(xv3_rotl64(result[k], (uint32_t)c[k]) & 0xFU); \
        } \
        XV3_LOCKSTEP_OPS_##DISP_MODE(N, PASS_I) \
        uint64_t seed[N]; \
        size_t idx_t[N]; \
        int use_b[N]; \
        for (int k = 0; k < (N); k++) { \
            seed[k] = v[k] ^ result[k]; \
            result[k] = xv3_rotl64(seed[k], r_next); \
            next_a_idx[k] = xv3_map_index(result[k]); \
            rot_res[k] = ~xv3_rotr64(result[k], r_next); \
            idx_t[k] = xv3_map_index(seed[k]); \
            use_b[k] = xv3_pick_half(v[k]); \
            xv3_prefetch_l1(&XV3_PA(k)[next_a_idx[k]]); \
            xv3_prefetch_l1(&XV3_PA(k)[(use_b[k] ? XELIS_V3_BUFFER_U64 : 0U) + idx_t[k]]); \
        } \
        uint64_t t[N]; \
        size_t idx_a[N], idx_b[N]; \
        for (int k = 0; k < (N); k++) { \
            t[k] = XV3_PA(k)[(use_b[k] ? XELIS_V3_BUFFER_U64 : 0U) + idx_t[k]] ^ result[k]; \
            idx_a[k] = xv3_map_index(t[k] ^ result[k] ^ XV3_GOLDEN_RATIO); \
            idx_b[k] = xv3_map_index((uint64_t)idx_a[k] ^ ~result[k] ^ XV3_SCATTER_CONST); \
            xv3_prefetch_w(&XV3_PA(k)[idx_a[k]]); \
            xv3_prefetch_w(&XV3_PB(k)[idx_b[k]]); \
        } \
        uint32_t ij = (uint32_t)(j + (PASS_I)); \
        for (int k = 0; k < (N); k++) { \
            uint64_t prev_a = XV3_PA(k)[idx_a[k]]; \
            XV3_PA(k)[idx_a[k]] = t[k]; \
            XV3_PB(k)[idx_b[k]] ^= prev_a ^ xv3_rotr64(t[k], ij); \
        } \
    } \
    if ((PASS_I) == 0ULL) { \
        for (int k = 0; k < (N); k++) { \
            uint64_t addr_a_next = xv3_modular_power(addr_a[k], addr_b[k], result[k]); \
            uint64_t sq_r, sq_a; \
            xv3_isqrt_pair(result[k], addr_a_next, &sq_r, &sq_a); \
            addr_b[k] = sq_r * ((uint64_t)XELIS_V3_BUFFER_U64 + 1ULL) * sq_a; \
            addr_a[k] = addr_a_next; \
        } \
    } \
}

#define XV3_DEFINE_STAGE3_LOCKSTEP(N, DISP_TAG, DISP_MODE) \
XV3_DEFINE_LOCKSTEP_PASS_FN(N, DISP_TAG, DISP_MODE, p0, 0ULL) \
XV3_DEFINE_LOCKSTEP_PASS_FN(N, DISP_TAG, DISP_MODE, p1, 1ULL) \
static void XELIS_ARCH_FN(stage3_n##N##_##DISP_TAG)(uint64_t* const* pads) { \
    if ((N) > 1) { \
        int contiguous = 1; \
        for (int k = 1; k < (N); k++) { \
            if (pads[k] != pads[0] + (size_t)k * XELIS_V3_PAD_STRIDE_U64) { \
                contiguous = 0; \
                break; \
            } \
        } \
        if (XV3_UNLIKELY(!contiguous)) { \
            for (int k = 0; k < (N); k++) { \
                if ((DISP_MODE) == 2) { \
                    XELIS_ARCH_FN(stage3_lane1_outlined)(pads[k]); \
                } else { \
                    XELIS_ARCH_FN(stage3_lane1_goto)(pads[k]); \
                } \
            } \
            return; \
        } \
    } \
    uint64_t* __restrict base = pads[0]; \
    uint64_t addr_a[N], addr_b[N]; \
    for (int k = 0; k < (N); k++) { \
        addr_a[k] = XV3_PB(k)[XELIS_V3_BUFFER_U64 - 1]; \
        addr_b[k] = XV3_PA(k)[XELIS_V3_BUFFER_U64 - 1] >> 32; \
    } \
    XELIS_ARCH_FN(stage3_n##N##_##DISP_TAG##_p0)(base, addr_a, addr_b); \
    XELIS_ARCH_FN(stage3_n##N##_##DISP_TAG##_p1)(base, addr_a, addr_b); \
}

XV3_DEFINE_STAGE3_LOCKSTEP(1, bl, 1)
XV3_DEFINE_STAGE3_LOCKSTEP(2, goto, 0)
XV3_DEFINE_STAGE3_LOCKSTEP(2, bl, 1)
XV3_DEFINE_STAGE3_LOCKSTEP(2, outlined, 2)
XV3_DEFINE_STAGE3_LOCKSTEP(3, goto, 0)
XV3_DEFINE_STAGE3_LOCKSTEP(3, bl, 1)
XV3_DEFINE_STAGE3_LOCKSTEP(3, outlined, 2)
XV3_DEFINE_STAGE3_LOCKSTEP(4, goto, 0)
XV3_DEFINE_STAGE3_LOCKSTEP(4, bl, 1)
XV3_DEFINE_STAGE3_LOCKSTEP(4, outlined, 2)

#ifdef XELIS_EXPOSE_MATH_SELFTEST
int XELIS_ARCH_FN(selftest_math_ops)(void) {
    static const uint64_t edge[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 4ULL, 7ULL, 8ULL, 15ULL,
        (1ULL << 61) - 1ULL, 1ULL << 61, (1ULL << 62) - 1ULL, 1ULL << 62,
        (1ULL << 63) - 1ULL, 1ULL << 63,
        0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL
    };
    const size_t n = sizeof(edge) / sizeof(edge[0]);
    uint64_t rng = 0xA5A55A5A01234567ULL;

    for (size_t i = 0; i < n * n + 1024; i++) {
        uint64_t a, b, c, rr;
        if (i < n * n) {
            a = edge[i / n];
            b = edge[i % n];
            c = edge[(i * 5 + 3) % n];
            rr = edge[(i * 7 + 1) % n];
        } else {
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            a = rng * 0x2545F4914F6CDD1DULL;
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            b = rng * 0x2545F4914F6CDD1DULL;
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            c = rng * 0x2545F4914F6CDD1DULL;
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            rr = (rng * 0x2545F4914F6CDD1DULL) >> (a & 63U);
        }

        /* mod128_64_fast */
        {
            uint64_t denom = c | 1ULL;
            __uint128_t t1 = ((__uint128_t)a << 64) | b;
            if (xv3_mod128_64_fast(a, b, denom) != (uint64_t)(t1 % denom)) return -10;
        }
        /* div128_64_lo */
        {
            uint64_t denom = b | 4ULL;
            __uint128_t t1 = ((__uint128_t)c << 64) | a;
            if (xv3_div128_64_lo(c, a, denom) != (uint64_t)(t1 / denom)) return -11;
        }
        /* op11_fast */
        {
            __uint128_t t1 = ((__uint128_t)b << 64) | c;
            __uint128_t t2 = ((__uint128_t)rr << 64) | (a | 2ULL);
            uint64_t exp = (t2 > t1) ? c : (uint64_t)(t1 % t2);
            if (xv3_op11_fast(a, b, c, rr) != exp) return -12;
        }
        /* op13_fast */
        {
            __uint128_t t1 = ((__uint128_t)rr << 64) | b;
            __uint128_t t2 = ((__uint128_t)a << 64) | (c | 8ULL);
            uint64_t exp = (t1 > t2) ? (uint64_t)(t1 / t2) : (a ^ b);
            if (xv3_op13_fast(a, b, c, rr) != exp) return -13;
        }
        /* mod64_32_fast */
        {
            uint64_t d = xv3_isqrt(b | 2ULL);
            if (xv3_mod64_32_fast(c + (i & 1U), d) != ((c + (i & 1U)) % d)) return -14;
        }
    }
    return 0;
}
#endif

void XELIS_ARCH_FN(stage1_batch)(
    const uint8_t* inputs, uint64_t* const* pads, int lanes, int nt_stage1)
{
    for (int k = 0; k < lanes; k++) {
        xelis_stage1_fill(inputs + (size_t)k * XELIS_V3_TEMPLATE_SIZE, pads[k], nt_stage1);
    }
}

void XELIS_ARCH_FN(stage3_batch)(
    uint64_t* const* pads, int lanes, xelis_dispatch_t dispatch)
{
    if (dispatch == XELIS_DISPATCH_OUTLINED) {
        switch (lanes) {
            case 1: XELIS_ARCH_FN(stage3_lane1_outlined)(pads[0]); break;
            case 2: XELIS_ARCH_FN(stage3_n2_outlined)(pads); break;
            case 3: XELIS_ARCH_FN(stage3_n3_outlined)(pads); break;
            case 4: XELIS_ARCH_FN(stage3_n4_outlined)(pads); break;
            default: break;
        }
    } else if (dispatch == XELIS_DISPATCH_BRANCHLESS) {
        switch (lanes) {
            case 1: XELIS_ARCH_FN(stage3_n1_bl)(pads); break;
            case 2: XELIS_ARCH_FN(stage3_n2_bl)(pads); break;
            case 3: XELIS_ARCH_FN(stage3_n3_bl)(pads); break;
            case 4: XELIS_ARCH_FN(stage3_n4_bl)(pads); break;
            default: break;
        }
    } else {
        switch (lanes) {
            case 1: XELIS_ARCH_FN(stage3_lane1_goto)(pads[0]); break;
            case 2: XELIS_ARCH_FN(stage3_n2_goto)(pads); break;
            case 3: XELIS_ARCH_FN(stage3_n3_goto)(pads); break;
            case 4: XELIS_ARCH_FN(stage3_n4_goto)(pads); break;
            default: break;
        }
    }
}

void XELIS_ARCH_FN(stage4_batch)(
    uint64_t* const* pads, uint8_t* hashes, int lanes)
{
    const size_t msg_bytes = (size_t)XELIS_V3_MEMORY_U64 * 8U;
    for (int k = 0; k < lanes; k++) {
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, (const uint8_t*)pads[k], msg_bytes);
        blake3_hasher_finalize(&h, hashes + (size_t)k * XELIS_V3_HASH_SIZE, XELIS_V3_HASH_SIZE);
    }
}

void XELIS_ARCH_FN(hash_batch)(
    const uint8_t* inputs,
    uint64_t* const* pads,
    uint8_t* hashes,
    int lanes,
    xelis_dispatch_t dispatch,
    int nt_stage1)
{
    XELIS_ARCH_FN(stage1_batch)(inputs, pads, lanes, nt_stage1);
    XELIS_ARCH_FN(stage3_batch)(pads, lanes, dispatch);
    XELIS_ARCH_FN(stage4_batch)(pads, hashes, lanes);
}
