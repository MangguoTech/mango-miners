#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __x86_64__
#include <immintrin.h>
#endif

#include "blake3/blake3.h"
#include "xelis_v3_kernel.h"

#define XELIS_S1_BYTES_PER_CHUNK ((size_t)(XELIS_V3_MEMORY_U64 * 8U) / 4U) /* 135,936 */

static inline uint32_t c8_load_le32(const uint8_t* p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void c8_store_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t c8_rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static inline void c8_blake3(const uint8_t* in, size_t len, uint8_t out[32]) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, in, len);
    blake3_hasher_finalize(&h, out, 32);
}

static inline void c8_seek_12bytes(const uint8_t key[32], const uint8_t nonce[12],
                                   size_t offset, uint8_t out12[12]) {
    uint32_t st[16];
    st[0] = 0x61707865U;
    st[1] = 0x3320646eU;
    st[2] = 0x79622d32U;
    st[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) {
        st[4 + i] = c8_load_le32(key + i * 4);
    }
    st[12] = (uint32_t)(offset / 64U);
    st[13] = c8_load_le32(nonce);
    st[14] = c8_load_le32(nonce + 4);
    st[15] = c8_load_le32(nonce + 8);

    uint32_t x[16];
    memcpy(x, st, sizeof(x));

#define C8_S_QR(a, b, c, d) \
    x[a] += x[b]; x[d] = c8_rotl32(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = c8_rotl32(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = c8_rotl32(x[d] ^ x[a], 8);  \
    x[c] += x[d]; x[b] = c8_rotl32(x[b] ^ x[c], 7);

    for (int r = 0; r < 4; r++) {
        C8_S_QR(0, 4,  8, 12);
        C8_S_QR(1, 5,  9, 13);
        C8_S_QR(2, 6, 10, 14);
        C8_S_QR(3, 7, 11, 15);
        C8_S_QR(0, 5, 10, 15);
        C8_S_QR(1, 6, 11, 12);
        C8_S_QR(2, 7,  8, 13);
        C8_S_QR(3, 4,  9, 14);
    }
#undef C8_S_QR

    uint8_t blk[64];
    for (int i = 0; i < 16; i++) {
        c8_store_le32(blk + i * 4, x[i] + st[i]);
    }
    memcpy(out12, blk + (offset % 64U), 12);
}

static inline void xelis_stage1_derive(const uint8_t input[112],
                                       uint8_t K2[4][32],
                                       uint8_t nonces[4][12]) {
    uint8_t buffer[64];
    uint8_t key[128];
    memset(buffer, 0, sizeof(buffer));
    memset(key, 0, sizeof(key));
    memcpy(key, input, 112);

    c8_blake3(input, 112, buffer);
    memcpy(nonces[0], buffer, 12);

    memcpy(buffer + 32, key, 32);
    c8_blake3(buffer, 64, K2[0]);

    for (int i = 1; i < 4; i++) {
        memcpy(buffer, K2[i - 1], 32);
        memcpy(buffer + 32, key + i * 32, 32);
        c8_blake3(buffer, 64, K2[i]);
    }

    for (int i = 0; i < 3; i++) {
        c8_seek_12bytes(K2[i], nonces[i], XELIS_S1_BYTES_PER_CHUNK - 12U, nonces[i + 1]);
    }
}

#ifdef __x86_64__

/* ============================================================================
 * SSSE3 / SSE4 4-stream ChaCha8 (1 block/stream/iter)
 * ============================================================================ */
static inline __m128i c8_rotl7_128(__m128i v) {
    return _mm_or_si128(_mm_slli_epi32(v, 7), _mm_srli_epi32(v, 25));
}
static inline __m128i c8_rotl8_128(__m128i v) {
    return _mm_shuffle_epi8(v, _mm_set_epi8(14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3));
}
static inline __m128i c8_rotl12_128(__m128i v) {
    return _mm_or_si128(_mm_slli_epi32(v, 12), _mm_srli_epi32(v, 20));
}
static inline __m128i c8_rotl16_128(__m128i v) {
    return _mm_shuffle_epi8(v, _mm_set_epi8(13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2));
}

static inline void chacha8_4stream_sse(
    const uint8_t keys[4][32],
    const uint8_t nonces[4][12],
    uint8_t* outputs[4],
    size_t bytes_per_stream,
    int nt)
{
    const __m128i const0 = _mm_set1_epi32(0x61707865);
    const __m128i const1 = _mm_set1_epi32(0x3320646e);
    const __m128i const2 = _mm_set1_epi32(0x79622d32);
    const __m128i const3 = _mm_set1_epi32(0x6b206574);

    __m128i k0, k1, k2, k3, k4, k5, k6, k7;
    {
        __m128i a0 = _mm_loadu_si128((const __m128i*)keys[0]);
        __m128i a1 = _mm_loadu_si128((const __m128i*)keys[1]);
        __m128i a2 = _mm_loadu_si128((const __m128i*)keys[2]);
        __m128i a3 = _mm_loadu_si128((const __m128i*)keys[3]);
        __m128i b0 = _mm_loadu_si128((const __m128i*)(keys[0] + 16));
        __m128i b1 = _mm_loadu_si128((const __m128i*)(keys[1] + 16));
        __m128i b2 = _mm_loadu_si128((const __m128i*)(keys[2] + 16));
        __m128i b3 = _mm_loadu_si128((const __m128i*)(keys[3] + 16));

        __m128i t0 = _mm_unpacklo_epi32(a0, a1);
        __m128i t1 = _mm_unpacklo_epi32(a2, a3);
        __m128i t2 = _mm_unpackhi_epi32(a0, a1);
        __m128i t3 = _mm_unpackhi_epi32(a2, a3);
        k0 = _mm_unpacklo_epi64(t0, t1);
        k1 = _mm_unpackhi_epi64(t0, t1);
        k2 = _mm_unpacklo_epi64(t2, t3);
        k3 = _mm_unpackhi_epi64(t2, t3);

        t0 = _mm_unpacklo_epi32(b0, b1);
        t1 = _mm_unpacklo_epi32(b2, b3);
        t2 = _mm_unpackhi_epi32(b0, b1);
        t3 = _mm_unpackhi_epi32(b2, b3);
        k4 = _mm_unpacklo_epi64(t0, t1);
        k5 = _mm_unpackhi_epi64(t0, t1);
        k6 = _mm_unpacklo_epi64(t2, t3);
        k7 = _mm_unpackhi_epi64(t2, t3);
    }

    __m128i n0 = _mm_setr_epi32(
        (int)c8_load_le32(nonces[0]),     (int)c8_load_le32(nonces[1]),
        (int)c8_load_le32(nonces[2]),     (int)c8_load_le32(nonces[3]));
    __m128i n1 = _mm_setr_epi32(
        (int)c8_load_le32(nonces[0] + 4), (int)c8_load_le32(nonces[1] + 4),
        (int)c8_load_le32(nonces[2] + 4), (int)c8_load_le32(nonces[3] + 4));
    __m128i n2 = _mm_setr_epi32(
        (int)c8_load_le32(nonces[0] + 8), (int)c8_load_le32(nonces[1] + 8),
        (int)c8_load_le32(nonces[2] + 8), (int)c8_load_le32(nonces[3] + 8));

    int use_nt = nt && (((uintptr_t)outputs[0] & 15U) == 0);
    __m128i counter = _mm_setzero_si128();
    const __m128i one = _mm_set1_epi32(1);

    for (size_t pos = 0; pos < bytes_per_stream; pos += 64) {
        __m128i x0 = const0, x1 = const1, x2 = const2, x3 = const3;
        __m128i x4 = k0, x5 = k1, x6 = k2, x7 = k3;
        __m128i x8 = k4, x9 = k5, x10 = k6, x11 = k7;
        __m128i x12 = counter, x13 = n0, x14 = n1, x15 = n2;

        const __m128i s0 = x0, s1 = x1, s2 = x2, s3 = x3;
        const __m128i s4 = x4, s5 = x5, s6 = x6, s7 = x7;
        const __m128i s8 = x8, s9 = x9, s10 = x10, s11 = x11;
        const __m128i s12 = x12, s13 = x13, s14 = x14, s15 = x15;

#define C8_QR128(a, b, c, d) \
    a = _mm_add_epi32(a, b); d = c8_rotl16_128(_mm_xor_si128(d, a)); \
    c = _mm_add_epi32(c, d); b = c8_rotl12_128(_mm_xor_si128(b, c)); \
    a = _mm_add_epi32(a, b); d = c8_rotl8_128(_mm_xor_si128(d, a));  \
    c = _mm_add_epi32(c, d); b = c8_rotl7_128(_mm_xor_si128(b, c));

        for (int r = 0; r < 4; r++) {
            C8_QR128(x0, x4, x8,  x12); C8_QR128(x1, x5, x9,  x13);
            C8_QR128(x2, x6, x10, x14); C8_QR128(x3, x7, x11, x15);
            C8_QR128(x0, x5, x10, x15); C8_QR128(x1, x6, x11, x12);
            C8_QR128(x2, x7, x8,  x13); C8_QR128(x3, x4, x9,  x14);
        }
#undef C8_QR128

        x0 = _mm_add_epi32(x0, s0);   x1 = _mm_add_epi32(x1, s1);
        x2 = _mm_add_epi32(x2, s2);   x3 = _mm_add_epi32(x3, s3);
        x4 = _mm_add_epi32(x4, s4);   x5 = _mm_add_epi32(x5, s5);
        x6 = _mm_add_epi32(x6, s6);   x7 = _mm_add_epi32(x7, s7);
        x8 = _mm_add_epi32(x8, s8);   x9 = _mm_add_epi32(x9, s9);
        x10 = _mm_add_epi32(x10, s10); x11 = _mm_add_epi32(x11, s11);
        x12 = _mm_add_epi32(x12, s12); x13 = _mm_add_epi32(x13, s13);
        x14 = _mm_add_epi32(x14, s14); x15 = _mm_add_epi32(x15, s15);

#define C8_TR_STORE_128(xa, xb, xc, xd, off) do { \
    __m128i t0 = _mm_unpacklo_epi32(xa, xb); \
    __m128i t1 = _mm_unpacklo_epi32(xc, xd); \
    __m128i t2 = _mm_unpackhi_epi32(xa, xb); \
    __m128i t3 = _mm_unpackhi_epi32(xc, xd); \
    __m128i o0 = _mm_unpacklo_epi64(t0, t1); \
    __m128i o1 = _mm_unpackhi_epi64(t0, t1); \
    __m128i o2 = _mm_unpacklo_epi64(t2, t3); \
    __m128i o3 = _mm_unpackhi_epi64(t2, t3); \
    if (use_nt) { \
        _mm_stream_si128((__m128i*)(outputs[0] + pos + (off)), o0); \
        _mm_stream_si128((__m128i*)(outputs[1] + pos + (off)), o1); \
        _mm_stream_si128((__m128i*)(outputs[2] + pos + (off)), o2); \
        _mm_stream_si128((__m128i*)(outputs[3] + pos + (off)), o3); \
    } else { \
        _mm_storeu_si128((__m128i*)(outputs[0] + pos + (off)), o0); \
        _mm_storeu_si128((__m128i*)(outputs[1] + pos + (off)), o1); \
        _mm_storeu_si128((__m128i*)(outputs[2] + pos + (off)), o2); \
        _mm_storeu_si128((__m128i*)(outputs[3] + pos + (off)), o3); \
    } \
} while (0)

        C8_TR_STORE_128(x0,  x1,  x2,  x3,  0);
        C8_TR_STORE_128(x4,  x5,  x6,  x7,  16);
        C8_TR_STORE_128(x8,  x9,  x10, x11, 32);
        C8_TR_STORE_128(x12, x13, x14, x15, 48);
#undef C8_TR_STORE_128

        counter = _mm_add_epi32(counter, one);
    }

    if (use_nt) {
        _mm_sfence();
    }
}

/* ============================================================================
 * AVX2 4-stream x 2-block ChaCha8 (128 bytes/stream/iter)
 * ============================================================================ */
#if defined(__AVX2__) || (defined(XELIS_HAS_AVX2) && XELIS_HAS_AVX2)
static inline __m256i c8_rotl7_256(__m256i v) {
    return _mm256_or_si256(_mm256_slli_epi32(v, 7), _mm256_srli_epi32(v, 25));
}
static inline __m256i c8_rotl8_256(__m256i v) {
    return _mm256_shuffle_epi8(v,
        _mm256_set_epi8(14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3,
                        14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3));
}
static inline __m256i c8_rotl12_256(__m256i v) {
    return _mm256_or_si256(_mm256_slli_epi32(v, 12), _mm256_srli_epi32(v, 20));
}
static inline __m256i c8_rotl16_256(__m256i v) {
    return _mm256_shuffle_epi8(v,
        _mm256_set_epi8(13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2,
                        13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2));
}

static inline void chacha8_4stream_avx2(
    const uint8_t keys[4][32],
    const uint8_t nonces[4][12],
    uint8_t* outputs[4],
    size_t bytes_per_stream,
    int nt)
{
    const __m256i const0 = _mm256_set1_epi32(0x61707865);
    const __m256i const1 = _mm256_set1_epi32(0x3320646e);
    const __m256i const2 = _mm256_set1_epi32(0x79622d32);
    const __m256i const3 = _mm256_set1_epi32(0x6b206574);

    __m256i k0, k1, k2, k3, k4, k5, k6, k7;
    {
        __m128i a0 = _mm_loadu_si128((const __m128i*)keys[0]);
        __m128i a1 = _mm_loadu_si128((const __m128i*)keys[1]);
        __m128i a2 = _mm_loadu_si128((const __m128i*)keys[2]);
        __m128i a3 = _mm_loadu_si128((const __m128i*)keys[3]);
        __m128i b0 = _mm_loadu_si128((const __m128i*)(keys[0] + 16));
        __m128i b1 = _mm_loadu_si128((const __m128i*)(keys[1] + 16));
        __m128i b2 = _mm_loadu_si128((const __m128i*)(keys[2] + 16));
        __m128i b3 = _mm_loadu_si128((const __m128i*)(keys[3] + 16));

        __m128i t0 = _mm_unpacklo_epi32(a0, a1);
        __m128i t1 = _mm_unpacklo_epi32(a2, a3);
        __m128i t2 = _mm_unpackhi_epi32(a0, a1);
        __m128i t3 = _mm_unpackhi_epi32(a2, a3);
        __m128i s0 = _mm_unpacklo_epi64(t0, t1);
        __m128i s1 = _mm_unpackhi_epi64(t0, t1);
        __m128i s2 = _mm_unpacklo_epi64(t2, t3);
        __m128i s3 = _mm_unpackhi_epi64(t2, t3);

        t0 = _mm_unpacklo_epi32(b0, b1);
        t1 = _mm_unpacklo_epi32(b2, b3);
        t2 = _mm_unpackhi_epi32(b0, b1);
        t3 = _mm_unpackhi_epi32(b2, b3);
        __m128i s4 = _mm_unpacklo_epi64(t0, t1);
        __m128i s5 = _mm_unpackhi_epi64(t0, t1);
        __m128i s6 = _mm_unpacklo_epi64(t2, t3);
        __m128i s7 = _mm_unpackhi_epi64(t2, t3);

        k0 = _mm256_set_m128i(s0, s0);
        k1 = _mm256_set_m128i(s1, s1);
        k2 = _mm256_set_m128i(s2, s2);
        k3 = _mm256_set_m128i(s3, s3);
        k4 = _mm256_set_m128i(s4, s4);
        k5 = _mm256_set_m128i(s5, s5);
        k6 = _mm256_set_m128i(s6, s6);
        k7 = _mm256_set_m128i(s7, s7);
    }

    __m128i nn0 = _mm_setr_epi32(
        (int)c8_load_le32(nonces[0]),     (int)c8_load_le32(nonces[1]),
        (int)c8_load_le32(nonces[2]),     (int)c8_load_le32(nonces[3]));
    __m128i nn1 = _mm_setr_epi32(
        (int)c8_load_le32(nonces[0] + 4), (int)c8_load_le32(nonces[1] + 4),
        (int)c8_load_le32(nonces[2] + 4), (int)c8_load_le32(nonces[3] + 4));
    __m128i nn2 = _mm_setr_epi32(
        (int)c8_load_le32(nonces[0] + 8), (int)c8_load_le32(nonces[1] + 8),
        (int)c8_load_le32(nonces[2] + 8), (int)c8_load_le32(nonces[3] + 8));

    __m256i n0 = _mm256_set_m128i(nn0, nn0);
    __m256i n1 = _mm256_set_m128i(nn1, nn1);
    __m256i n2 = _mm256_set_m128i(nn2, nn2);

    int use_nt = nt && (((uintptr_t)outputs[0] & 15U) == 0);
    __m256i counter = _mm256_set_epi32(1, 1, 1, 1, 0, 0, 0, 0);
    const __m256i two = _mm256_set1_epi32(2);

    uint8_t* out0 = outputs[0];
    uint8_t* out1 = outputs[1];
    uint8_t* out2 = outputs[2];
    uint8_t* out3 = outputs[3];
    size_t iterations = bytes_per_stream / 128U;

    for (size_t iter = 0; iter < iterations; iter++) {
        __m256i x0 = const0, x1 = const1, x2 = const2, x3 = const3;
        __m256i x4 = k0, x5 = k1, x6 = k2, x7 = k3;
        __m256i x8 = k4, x9 = k5, x10 = k6, x11 = k7;
        __m256i x12 = counter, x13 = n0, x14 = n1, x15 = n2;

        const __m256i s0 = x0, s1 = x1, s2 = x2, s3 = x3;
        const __m256i s4 = x4, s5 = x5, s6 = x6, s7 = x7;
        const __m256i s8 = x8, s9 = x9, s10 = x10, s11 = x11;
        const __m256i s12 = x12, s13 = x13, s14 = x14, s15 = x15;

#define C8_QR256(a, b, c, d) \
    a = _mm256_add_epi32(a, b); d = c8_rotl16_256(_mm256_xor_si256(d, a)); \
    c = _mm256_add_epi32(c, d); b = c8_rotl12_256(_mm256_xor_si256(b, c)); \
    a = _mm256_add_epi32(a, b); d = c8_rotl8_256(_mm256_xor_si256(d, a));  \
    c = _mm256_add_epi32(c, d); b = c8_rotl7_256(_mm256_xor_si256(b, c));

        for (int r = 0; r < 4; r++) {
            C8_QR256(x0, x4, x8,  x12); C8_QR256(x1, x5, x9,  x13);
            C8_QR256(x2, x6, x10, x14); C8_QR256(x3, x7, x11, x15);
            C8_QR256(x0, x5, x10, x15); C8_QR256(x1, x6, x11, x12);
            C8_QR256(x2, x7, x8,  x13); C8_QR256(x3, x4, x9,  x14);
        }
#undef C8_QR256

        x0 = _mm256_add_epi32(x0, s0);   x1 = _mm256_add_epi32(x1, s1);
        x2 = _mm256_add_epi32(x2, s2);   x3 = _mm256_add_epi32(x3, s3);
        x4 = _mm256_add_epi32(x4, s4);   x5 = _mm256_add_epi32(x5, s5);
        x6 = _mm256_add_epi32(x6, s6);   x7 = _mm256_add_epi32(x7, s7);
        x8 = _mm256_add_epi32(x8, s8);   x9 = _mm256_add_epi32(x9, s9);
        x10 = _mm256_add_epi32(x10, s10); x11 = _mm256_add_epi32(x11, s11);
        x12 = _mm256_add_epi32(x12, s12); x13 = _mm256_add_epi32(x13, s13);
        x14 = _mm256_add_epi32(x14, s14); x15 = _mm256_add_epi32(x15, s15);

#define C8_TR_STORE_256(xa, xb, xc, xd, off0, off1) do { \
    __m256i t0 = _mm256_unpacklo_epi32(xa, xb); \
    __m256i t1 = _mm256_unpackhi_epi32(xa, xb); \
    __m256i t2 = _mm256_unpacklo_epi32(xc, xd); \
    __m256i t3 = _mm256_unpackhi_epi32(xc, xd); \
    __m256i u0 = _mm256_unpacklo_epi64(t0, t2); \
    __m256i u1 = _mm256_unpackhi_epi64(t0, t2); \
    __m256i u2 = _mm256_unpacklo_epi64(t1, t3); \
    __m256i u3 = _mm256_unpackhi_epi64(t1, t3); \
    if (use_nt) { \
        _mm_stream_si128((__m128i*)(out0 + (off0)), _mm256_castsi256_si128(u0)); \
        _mm_stream_si128((__m128i*)(out0 + (off1)), _mm256_extracti128_si256(u0, 1)); \
        _mm_stream_si128((__m128i*)(out1 + (off0)), _mm256_castsi256_si128(u1)); \
        _mm_stream_si128((__m128i*)(out1 + (off1)), _mm256_extracti128_si256(u1, 1)); \
        _mm_stream_si128((__m128i*)(out2 + (off0)), _mm256_castsi256_si128(u2)); \
        _mm_stream_si128((__m128i*)(out2 + (off1)), _mm256_extracti128_si256(u2, 1)); \
        _mm_stream_si128((__m128i*)(out3 + (off0)), _mm256_castsi256_si128(u3)); \
        _mm_stream_si128((__m128i*)(out3 + (off1)), _mm256_extracti128_si256(u3, 1)); \
    } else { \
        _mm_storeu_si128((__m128i*)(out0 + (off0)), _mm256_castsi256_si128(u0)); \
        _mm_storeu_si128((__m128i*)(out0 + (off1)), _mm256_extracti128_si256(u0, 1)); \
        _mm_storeu_si128((__m128i*)(out1 + (off0)), _mm256_castsi256_si128(u1)); \
        _mm_storeu_si128((__m128i*)(out1 + (off1)), _mm256_extracti128_si256(u1, 1)); \
        _mm_storeu_si128((__m128i*)(out2 + (off0)), _mm256_castsi256_si128(u2)); \
        _mm_storeu_si128((__m128i*)(out2 + (off1)), _mm256_extracti128_si256(u2, 1)); \
        _mm_storeu_si128((__m128i*)(out3 + (off0)), _mm256_castsi256_si128(u3)); \
        _mm_storeu_si128((__m128i*)(out3 + (off1)), _mm256_extracti128_si256(u3, 1)); \
    } \
} while (0)

        C8_TR_STORE_256(x0,  x1,  x2,  x3,  0,  64);
        C8_TR_STORE_256(x4,  x5,  x6,  x7,  16, 80);
        C8_TR_STORE_256(x8,  x9,  x10, x11, 32, 96);
        C8_TR_STORE_256(x12, x13, x14, x15, 48, 112);
#undef C8_TR_STORE_256

        out0 += 128; out1 += 128; out2 += 128; out3 += 128;
        counter = _mm256_add_epi32(counter, two);
    }

    if (use_nt) {
        _mm_sfence();
    }
}
#endif /* AVX2 */

/* ============================================================================
 * AVX-512 4-stream x 4-block ChaCha8 (256 bytes/stream/iter, 64B ZMM stores)
 * ============================================================================ */
#if defined(__AVX512F__) || (defined(XELIS_HAS_AVX512) && XELIS_HAS_AVX512)
static inline void chacha8_4stream_avx512(
    const uint8_t keys[4][32],
    const uint8_t nonces[4][12],
    uint8_t* outputs[4],
    size_t bytes_per_stream,
    int nt)
{
    const __m512i const0 = _mm512_set1_epi32(0x61707865);
    const __m512i const1 = _mm512_set1_epi32(0x3320646e);
    const __m512i const2 = _mm512_set1_epi32(0x79622d32);
    const __m512i const3 = _mm512_set1_epi32(0x6b206574);

    __m512i k0, k1, k2, k3, k4, k5, k6, k7;
    {
        __m128i a0 = _mm_loadu_si128((const __m128i*)keys[0]);
        __m128i a1 = _mm_loadu_si128((const __m128i*)keys[1]);
        __m128i a2 = _mm_loadu_si128((const __m128i*)keys[2]);
        __m128i a3 = _mm_loadu_si128((const __m128i*)keys[3]);
        __m128i b0 = _mm_loadu_si128((const __m128i*)(keys[0] + 16));
        __m128i b1 = _mm_loadu_si128((const __m128i*)(keys[1] + 16));
        __m128i b2 = _mm_loadu_si128((const __m128i*)(keys[2] + 16));
        __m128i b3 = _mm_loadu_si128((const __m128i*)(keys[3] + 16));

        __m128i t0 = _mm_unpacklo_epi32(a0, a1);
        __m128i t1 = _mm_unpacklo_epi32(a2, a3);
        __m128i t2 = _mm_unpackhi_epi32(a0, a1);
        __m128i t3 = _mm_unpackhi_epi32(a2, a3);
        k0 = _mm512_broadcast_i32x4(_mm_unpacklo_epi64(t0, t1));
        k1 = _mm512_broadcast_i32x4(_mm_unpackhi_epi64(t0, t1));
        k2 = _mm512_broadcast_i32x4(_mm_unpacklo_epi64(t2, t3));
        k3 = _mm512_broadcast_i32x4(_mm_unpackhi_epi64(t2, t3));

        t0 = _mm_unpacklo_epi32(b0, b1);
        t1 = _mm_unpacklo_epi32(b2, b3);
        t2 = _mm_unpackhi_epi32(b0, b1);
        t3 = _mm_unpackhi_epi32(b2, b3);
        k4 = _mm512_broadcast_i32x4(_mm_unpacklo_epi64(t0, t1));
        k5 = _mm512_broadcast_i32x4(_mm_unpackhi_epi64(t0, t1));
        k6 = _mm512_broadcast_i32x4(_mm_unpacklo_epi64(t2, t3));
        k7 = _mm512_broadcast_i32x4(_mm_unpackhi_epi64(t2, t3));
    }

    __m512i n0 = _mm512_broadcast_i32x4(_mm_setr_epi32(
        (int)c8_load_le32(nonces[0]),     (int)c8_load_le32(nonces[1]),
        (int)c8_load_le32(nonces[2]),     (int)c8_load_le32(nonces[3])));
    __m512i n1 = _mm512_broadcast_i32x4(_mm_setr_epi32(
        (int)c8_load_le32(nonces[0] + 4), (int)c8_load_le32(nonces[1] + 4),
        (int)c8_load_le32(nonces[2] + 4), (int)c8_load_le32(nonces[3] + 4)));
    __m512i n2 = _mm512_broadcast_i32x4(_mm_setr_epi32(
        (int)c8_load_le32(nonces[0] + 8), (int)c8_load_le32(nonces[1] + 8),
        (int)c8_load_le32(nonces[2] + 8), (int)c8_load_le32(nonces[3] + 8)));

    int use_nt = nt && (((uintptr_t)outputs[0] & 63U) == 0);
    __m512i counter = _mm512_setr_epi32(0,0,0,0, 1,1,1,1, 2,2,2,2, 3,3,3,3);
    const __m512i four = _mm512_set1_epi32(4);

    uint8_t* out0 = outputs[0];
    uint8_t* out1 = outputs[1];
    uint8_t* out2 = outputs[2];
    uint8_t* out3 = outputs[3];
    size_t iterations = bytes_per_stream / 256U; /* 531 exact */

    for (size_t iter = 0; iter < iterations; iter++) {
        __m512i x0 = const0, x1 = const1, x2 = const2, x3 = const3;
        __m512i x4 = k0, x5 = k1, x6 = k2, x7 = k3;
        __m512i x8 = k4, x9 = k5, x10 = k6, x11 = k7;
        __m512i x12 = counter, x13 = n0, x14 = n1, x15 = n2;

        const __m512i s0 = x0, s1 = x1, s2 = x2, s3 = x3;
        const __m512i s4 = x4, s5 = x5, s6 = x6, s7 = x7;
        const __m512i s8 = x8, s9 = x9, s10 = x10, s11 = x11;
        const __m512i s12 = x12, s13 = x13, s14 = x14, s15 = x15;

#define C8_QR512(a, b, c, d) \
    a = _mm512_add_epi32(a, b); d = _mm512_rol_epi32(_mm512_xor_si512(d, a), 16); \
    c = _mm512_add_epi32(c, d); b = _mm512_rol_epi32(_mm512_xor_si512(b, c), 12); \
    a = _mm512_add_epi32(a, b); d = _mm512_rol_epi32(_mm512_xor_si512(d, a), 8);  \
    c = _mm512_add_epi32(c, d); b = _mm512_rol_epi32(_mm512_xor_si512(b, c), 7);

        for (int r = 0; r < 4; r++) {
            C8_QR512(x0, x4, x8,  x12); C8_QR512(x1, x5, x9,  x13);
            C8_QR512(x2, x6, x10, x14); C8_QR512(x3, x7, x11, x15);
            C8_QR512(x0, x5, x10, x15); C8_QR512(x1, x6, x11, x12);
            C8_QR512(x2, x7, x8,  x13); C8_QR512(x3, x4, x9,  x14);
        }
#undef C8_QR512

        x0  = _mm512_add_epi32(x0,  s0);  x1  = _mm512_add_epi32(x1,  s1);
        x2  = _mm512_add_epi32(x2,  s2);  x3  = _mm512_add_epi32(x3,  s3);
        x4  = _mm512_add_epi32(x4,  s4);  x5  = _mm512_add_epi32(x5,  s5);
        x6  = _mm512_add_epi32(x6,  s6);  x7  = _mm512_add_epi32(x7,  s7);
        x8  = _mm512_add_epi32(x8,  s8);  x9  = _mm512_add_epi32(x9,  s9);
        x10 = _mm512_add_epi32(x10, s10); x11 = _mm512_add_epi32(x11, s11);
        x12 = _mm512_add_epi32(x12, s12); x13 = _mm512_add_epi32(x13, s13);
        x14 = _mm512_add_epi32(x14, s14); x15 = _mm512_add_epi32(x15, s15);

#define C8_TR_GRP512(xa, xb, xc, xd, s_0, s_1, s_2, s_3) do { \
    __m512i t0 = _mm512_unpacklo_epi32(xa, xb); \
    __m512i t1 = _mm512_unpackhi_epi32(xa, xb); \
    __m512i t2 = _mm512_unpacklo_epi32(xc, xd); \
    __m512i t3 = _mm512_unpackhi_epi32(xc, xd); \
    (s_0) = _mm512_unpacklo_epi64(t0, t2); \
    (s_1) = _mm512_unpackhi_epi64(t0, t2); \
    (s_2) = _mm512_unpacklo_epi64(t1, t3); \
    (s_3) = _mm512_unpackhi_epi64(t1, t3); \
} while (0)

        __m512i a0, a1, a2, a3;
        __m512i b0, b1, b2, b3;
        __m512i c0, c1, c2, c3;
        __m512i d0, d1, d2, d3;

        C8_TR_GRP512(x0,  x1,  x2,  x3,  a0, a1, a2, a3);
        C8_TR_GRP512(x4,  x5,  x6,  x7,  b0, b1, b2, b3);
        C8_TR_GRP512(x8,  x9,  x10, x11, c0, c1, c2, c3);
        C8_TR_GRP512(x12, x13, x14, x15, d0, d1, d2, d3);
#undef C8_TR_GRP512

#define C8_STORE_STREAM512(dst, A, B, C, D) do { \
    __m512i q0 = _mm512_shuffle_i64x2((A), (B), 0x44); \
    __m512i q1 = _mm512_shuffle_i64x2((A), (B), 0xEE); \
    __m512i q2 = _mm512_shuffle_i64x2((C), (D), 0x44); \
    __m512i q3 = _mm512_shuffle_i64x2((C), (D), 0xEE); \
    __m512i r0 = _mm512_shuffle_i64x2(q0, q2, 0x88); \
    __m512i r1 = _mm512_shuffle_i64x2(q0, q2, 0xDD); \
    __m512i r2 = _mm512_shuffle_i64x2(q1, q3, 0x88); \
    __m512i r3 = _mm512_shuffle_i64x2(q1, q3, 0xDD); \
    if (use_nt) { \
        _mm512_stream_si512((__m512i*)((dst) + 0),   r0); \
        _mm512_stream_si512((__m512i*)((dst) + 64),  r1); \
        _mm512_stream_si512((__m512i*)((dst) + 128), r2); \
        _mm512_stream_si512((__m512i*)((dst) + 192), r3); \
    } else { \
        _mm512_storeu_si512((__m512i*)((dst) + 0),   r0); \
        _mm512_storeu_si512((__m512i*)((dst) + 64),  r1); \
        _mm512_storeu_si512((__m512i*)((dst) + 128), r2); \
        _mm512_storeu_si512((__m512i*)((dst) + 192), r3); \
    } \
} while (0)

        C8_STORE_STREAM512(out0, a0, b0, c0, d0);
        C8_STORE_STREAM512(out1, a1, b1, c1, d1);
        C8_STORE_STREAM512(out2, a2, b2, c2, d2);
        C8_STORE_STREAM512(out3, a3, b3, c3, d3);
#undef C8_STORE_STREAM512

        out0 += 256; out1 += 256; out2 += 256; out3 += 256;
        counter = _mm512_add_epi32(counter, four);
    }

    if (use_nt) {
        _mm_sfence();
    }
}
#endif /* AVX512F */

static inline void xelis_stage1_fill(const uint8_t input[112], uint64_t* sp, int nt) {
    uint8_t K2[4][32];
    uint8_t nonces[4][12];
    xelis_stage1_derive(input, K2, nonces);

    uint8_t* base = (uint8_t*)sp;
    uint8_t* outputs[4] = {
        base + 0 * XELIS_S1_BYTES_PER_CHUNK,
        base + 1 * XELIS_S1_BYTES_PER_CHUNK,
        base + 2 * XELIS_S1_BYTES_PER_CHUNK,
        base + 3 * XELIS_S1_BYTES_PER_CHUNK
    };

#if defined(__AVX512F__) || (defined(XELIS_HAS_AVX512) && XELIS_HAS_AVX512)
    chacha8_4stream_avx512(K2, nonces, outputs, XELIS_S1_BYTES_PER_CHUNK, nt);
#elif defined(__AVX2__) || (defined(XELIS_HAS_AVX2) && XELIS_HAS_AVX2)
    chacha8_4stream_avx2(K2, nonces, outputs, XELIS_S1_BYTES_PER_CHUNK, nt);
#else
    chacha8_4stream_sse(K2, nonces, outputs, XELIS_S1_BYTES_PER_CHUNK, nt);
#endif
}

#endif /* __x86_64__ */
