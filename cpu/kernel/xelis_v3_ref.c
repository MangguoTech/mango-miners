#include <math.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "xelis_v3_kernel.h"
#include "blake3/blake3.h"

#define REF_MEMORY_SIZE     XELIS_V3_MEMORY_U64
#define REF_MEMORY_BYTES    (REF_MEMORY_SIZE * 8U)
#define REF_BUFFER_SIZE     XELIS_V3_BUFFER_U64
#define REF_CHUNKS          4U
#define REF_BYTES_PER_CHUNK (REF_MEMORY_BYTES / REF_CHUNKS) /* 135,936 */
#define REF_SCRATCHPAD_ITERS 2U

static inline uint32_t load_le32(const uint8_t* p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint64_t load_le64(const uint8_t* p) {
    return ((uint64_t)load_le32(p)) | ((uint64_t)load_le32(p + 4) << 32);
}

static inline void store_le64(uint8_t* p, uint64_t v) {
    store_le32(p, (uint32_t)v);
    store_le32(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static inline uint64_t rotl64(uint64_t x, uint32_t n) {
    n &= 63U;
    return n ? ((x << n) | (x >> (64U - n))) : x;
}

static inline uint64_t rotr64(uint64_t x, uint32_t n) {
    n &= 63U;
    return n ? ((x >> n) | (x << (64U - n))) : x;
}

static void ref_blake3(const uint8_t* in, size_t len, uint8_t out[32]) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, in, len);
    blake3_hasher_finalize(&h, out, 32);
}

static void ref_chacha8_block(const uint8_t key[32], const uint8_t nonce[12],
                              uint32_t counter, uint8_t out[64]) {
    uint32_t st[16];
    st[0] = 0x61707865U;
    st[1] = 0x3320646eU;
    st[2] = 0x79622d32U;
    st[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) {
        st[4 + i] = load_le32(key + i * 4);
    }
    st[12] = counter;
    st[13] = load_le32(nonce);
    st[14] = load_le32(nonce + 4);
    st[15] = load_le32(nonce + 8);

    uint32_t x[16];
    memcpy(x, st, sizeof(x));

#define QR(a, b, c, d) \
    x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);  \
    x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);

    for (int r = 0; r < 4; r++) {
        QR(0, 4,  8, 12);
        QR(1, 5,  9, 13);
        QR(2, 6, 10, 14);
        QR(3, 7, 11, 15);
        QR(0, 5, 10, 15);
        QR(1, 6, 11, 12);
        QR(2, 7,  8, 13);
        QR(3, 4,  9, 14);
    }
#undef QR

    for (int i = 0; i < 16; i++) {
        store_le32(out + i * 4, x[i] + st[i]);
    }
}

static void ref_stage1(const uint8_t input[112], uint64_t* scratchpad) {
    uint8_t* t = (uint8_t*)scratchpad;
    uint8_t K2[4][32];
    uint8_t nonces[4][12];
    uint8_t buffer[64];
    uint8_t key[128];

    memset(buffer, 0, sizeof(buffer));
    memset(key, 0, sizeof(key));
    memcpy(key, input, 112);

    ref_blake3(input, 112, buffer);
    memcpy(nonces[0], buffer, 12);

    for (int i = 0; i < 4; i++) {
        if (i == 0) {
            memcpy(buffer + 32, key, 32);
        } else {
            memcpy(buffer, K2[i - 1], 32);
            memcpy(buffer + 32, key + i * 32, 32);
        }
        ref_blake3(buffer, 64, K2[i]);
    }

    for (int i = 0; i < 3; i++) {
        uint8_t blk[64];
        size_t offset = REF_BYTES_PER_CHUNK - 12U;
        uint32_t blk_num = (uint32_t)(offset / 64U);
        size_t blk_off = offset % 64U;
        ref_chacha8_block(K2[i], nonces[i], blk_num, blk);
        memcpy(nonces[i + 1], blk + blk_off, 12);
    }

    for (int i = 0; i < 4; i++) {
        uint8_t* dst = t + (size_t)i * REF_BYTES_PER_CHUNK;
        uint32_t blocks = (uint32_t)(REF_BYTES_PER_CHUNK / 64U);
        for (uint32_t ctr = 0; ctr < blocks; ctr++) {
            ref_chacha8_block(K2[i], nonces[i], ctr, dst + (size_t)ctr * 64U);
        }
    }
}

static const uint8_t REF_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint8_t aes_xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1bU : 0x00U));
}

static void ref_aes_cipher_round(uint8_t s[16], const uint8_t key[16]) {
    uint8_t sb[16];
    for (int i = 0; i < 16; i++) {
        sb[i] = REF_AES_SBOX[s[i]];
    }
    /* ShiftRows */
    uint8_t sr[16];
    sr[0]  = sb[0];  sr[4]  = sb[4];  sr[8]  = sb[8];  sr[12] = sb[12];
    sr[1]  = sb[5];  sr[5]  = sb[9];  sr[9]  = sb[13]; sr[13] = sb[1];
    sr[2]  = sb[10]; sr[6]  = sb[14]; sr[10] = sb[2];  sr[14] = sb[6];
    sr[3]  = sb[15]; sr[7]  = sb[3];  sr[11] = sb[7];  sr[15] = sb[11];
    /* MixColumns + AddRoundKey */
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = sr[c * 4 + 0];
        uint8_t a1 = sr[c * 4 + 1];
        uint8_t a2 = sr[c * 4 + 2];
        uint8_t a3 = sr[c * 4 + 3];
        uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        s[c * 4 + 0] = (uint8_t)(a0 ^ t ^ aes_xtime((uint8_t)(a0 ^ a1))) ^ key[c * 4 + 0];
        s[c * 4 + 1] = (uint8_t)(a1 ^ t ^ aes_xtime((uint8_t)(a1 ^ a2))) ^ key[c * 4 + 1];
        s[c * 4 + 2] = (uint8_t)(a2 ^ t ^ aes_xtime((uint8_t)(a2 ^ a3))) ^ key[c * 4 + 2];
        s[c * 4 + 3] = (uint8_t)(a3 ^ t ^ aes_xtime((uint8_t)(a3 ^ a0))) ^ key[c * 4 + 3];
    }
}

static inline uint64_t ref_murmurhash3(uint64_t seed) {
    seed ^= seed >> 55;
    seed *= 0xff51afd7ed558ccdULL;
    seed ^= seed >> 32;
    seed *= 0xc4ceb9fe1a85ec53ULL;
    seed ^= seed >> 15;
    return seed;
}

static inline size_t ref_map_index(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    return (size_t)(((__uint128_t)x * (__uint128_t)REF_BUFFER_SIZE) >> 64);
}

static inline int ref_pick_half(uint64_t seed) {
    return (ref_murmurhash3(seed) & (1ULL << 58)) != 0;
}

static inline uint64_t ref_isqrt(uint64_t n) {
    if (n < 2) {
        return n;
    }
    uint64_t approx = (uint64_t)sqrt((double)n);
    if (approx * approx > n) {
        return approx - 1;
    } else if ((approx + 1) * (approx + 1) <= n) {
        return approx + 1;
    }
    return approx;
}

static uint64_t ref_modular_power(uint64_t base, uint64_t exp, uint64_t mod_) {
    if (mod_ == 0) mod_ = 1;
    uint64_t result = 1;
    base %= mod_;
    while (exp > 0) {
        if (exp & 1U) {
            result = (uint64_t)(((__uint128_t)result * (__uint128_t)base) % mod_);
        }
        base = (uint64_t)(((__uint128_t)base * (__uint128_t)base) % mod_);
        exp >>= 1;
    }
    return result;
}

static inline __uint128_t ref_combine(uint64_t hi, uint64_t lo) {
    return ((__uint128_t)hi << 64) | (__uint128_t)lo;
}

static void ref_stage3(uint64_t* scratchpad) {
    static const uint8_t key[16] = {
        'x','e','l','i','s','h','a','s','h','-','p','o','w','-','v','3'
    };
    uint8_t block[16];
    uint64_t* mem_buffer_a = scratchpad;
    uint64_t* mem_buffer_b = scratchpad + REF_BUFFER_SIZE;

    uint64_t addr_a = mem_buffer_b[REF_BUFFER_SIZE - 1];
    uint64_t addr_b = mem_buffer_a[REF_BUFFER_SIZE - 1] >> 32;
    size_t r = 0;

    for (size_t i = 0; i < REF_SCRATCHPAD_ITERS; i++) {
        size_t idx_a0 = ref_map_index(addr_a);
        uint64_t mem_a = mem_buffer_a[idx_a0];

        size_t idx_b0 = ref_map_index(mem_a ^ addr_b);
        uint64_t mem_b = mem_buffer_b[idx_b0];

        store_le64(block, mem_b);
        store_le64(block + 8, mem_a);
        ref_aes_cipher_round(block, key);

        uint64_t hash1 = load_le64(block);
        uint64_t hash2 = load_le64(block + 8);
        uint64_t result = ~(hash1 ^ hash2);

        for (size_t j = 0; j < REF_BUFFER_SIZE; j++) {
            size_t index_a = ref_map_index(result);
            uint64_t a = mem_buffer_a[index_a];

            size_t index_b = ref_map_index(a ^ ~rotr64(result, (uint32_t)r));
            uint64_t b = mem_buffer_b[index_b];

            uint64_t c = (r < REF_BUFFER_SIZE)
                ? mem_buffer_a[r]
                : mem_buffer_b[r - REF_BUFFER_SIZE];
            r = (r < REF_MEMORY_SIZE - 1) ? (r + 1) : 0;

            uint32_t branch_idx = (uint32_t)(rotl64(result, (uint32_t)c) & 0xfULL);
            uint64_t v;
            switch (branch_idx) {
                case 0: {
                    __uint128_t t1 = ref_combine(a + (uint64_t)i, ref_isqrt(b + (uint64_t)j));
                    uint64_t denom = ref_murmurhash3(c ^ result ^ (uint64_t)i ^ (uint64_t)j) | 1ULL;
                    v = (uint64_t)(t1 % (__uint128_t)denom);
                    break;
                }
                case 1: {
                    uint64_t t1 = (c + (uint64_t)i) % ref_isqrt(b | 2ULL);
                    uint64_t t2 = rotl64(t1, (uint32_t)(i + j));
                    uint64_t t3 = ref_isqrt(a + (uint64_t)j);
                    v = t2 * t3;
                    break;
                }
                case 2: {
                    uint64_t t1 = ref_isqrt(a + (uint64_t)i);
                    uint64_t t2 = ref_isqrt(c + (uint64_t)j);
                    v = (t1 * t2) ^ (b + (uint64_t)i + (uint64_t)j);
                    break;
                }
                case 3:  v = (a + b) * c; break;
                case 4:  v = (b - c) * a; break;
                case 5:  v = c - a + b; break;
                case 6:  v = a - b + c; break;
                case 7:  v = b * c + a; break;
                case 8:  v = c * a + b; break;
                case 9:  v = a * b * c; break;
                case 10: {
                    __uint128_t t1 = ref_combine(a, b);
                    __uint128_t t2 = (__uint128_t)(c | 1ULL);
                    v = (uint64_t)(t1 % t2);
                    break;
                }
                case 11: {
                    __uint128_t t1 = ref_combine(b, c);
                    __uint128_t t2 = ref_combine(rotl64(result, (uint32_t)r), a | 2ULL);
                    v = (t2 > t1) ? c : (uint64_t)(t1 % t2);
                    break;
                }
                case 12: {
                    __uint128_t t1 = ref_combine(c, a);
                    __uint128_t t2 = (__uint128_t)(b | 4ULL);
                    v = (uint64_t)(t1 / t2);
                    break;
                }
                case 13: {
                    __uint128_t t1 = ref_combine(rotl64(result, (uint32_t)r), b);
                    __uint128_t t2 = ref_combine(a, c | 8ULL);
                    v = (t1 > t2) ? (uint64_t)(t1 / t2) : (a ^ b);
                    break;
                }
                case 14: {
                    __uint128_t t1 = ref_combine(b, a);
                    __uint128_t t2 = (__uint128_t)c;
                    v = (uint64_t)((t1 * t2) >> 64);
                    break;
                }
                case 15: {
                    __uint128_t t1 = ref_combine(a, c);
                    __uint128_t t2 = ref_combine(rotr64(result, (uint32_t)r), b);
                    v = (uint64_t)((t1 * t2) >> 64);
                    break;
                }
                default: v = 0; break;
            }

            uint64_t seed = v ^ result;
            result = rotl64(seed, (uint32_t)r);

            int use_buffer_b = ref_pick_half(v);
            size_t index_t = ref_map_index(seed);
            uint64_t t = (use_buffer_b ? mem_buffer_b[index_t] : mem_buffer_a[index_t]) ^ result;

            size_t idx_a = ref_map_index(t ^ result ^ 0x9e3779b97f4a7c15ULL);
            size_t idx_b = ref_map_index((uint64_t)idx_a ^ ~result ^ 0xd2b74407b1ce6e93ULL);

            uint64_t prev_a = mem_buffer_a[idx_a];
            mem_buffer_a[idx_a] = t;
            mem_buffer_b[idx_b] ^= prev_a ^ rotr64(t, (uint32_t)(i + j));
        }

        addr_a = ref_modular_power(addr_a, addr_b, result);
        addr_b = ref_isqrt(result) * ((uint64_t)r + 1ULL) * ref_isqrt(addr_a);
    }
}

void xelis_v3_hash_ref(const uint8_t input[112], uint64_t* scratchpad, uint8_t out_hash[32]) {
    ref_stage1(input, scratchpad);
    ref_stage3(scratchpad);
    ref_blake3((const uint8_t*)scratchpad, REF_MEMORY_BYTES, out_hash);
}
