/*
 * 256-bit VAES + AVX2 Scratchpad Hashing and Fill Kernels for RandomX.
 * Bit-exact equivalent of hashAes1Rx4<false>, fillAes1Rx4<false>,
 * fillAes4Rx4<false>, and hashAndFillAes1Rx4<false>.
 */

#include <cstdint>
#include <cstddef>
#include <cassert>
#include <immintrin.h>

#if defined(__GNUC__) || defined(__clang__)
#define RX_RESTRICT __restrict__
#elif defined(_MSC_VER)
#define RX_RESTRICT __restrict
#else
#define RX_RESTRICT
#endif

static inline __m256i pack_key_128(const __m128i hi, const __m128i lo) {
	return _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
}

static inline __m128i make_rkey_i32(int i3, int i2, int i1, int i0) {
	return _mm_set_epi32(i3, i2, i1, i0);
}

extern "C" {

void hashAes1Rx4_vaes(const void* input, size_t inputSize, void* hash) {
	assert(inputSize % 64 == 0);
	const uint8_t* inptr = (const uint8_t*)input;
	const uint8_t* inputEnd = inptr + inputSize;

	__m256i st_ev = pack_key_128(
		make_rkey_i32(0xe8a07ce4, 0x5079506b, 0xae62c7d0, 0x6a770017),
		make_rkey_i32(0xd7983aad, 0xcc82db47, 0x9fa856de, 0x92b52c0d));
	__m256i st_od = pack_key_128(
		make_rkey_i32(0x7e994948, 0x79a10005, 0x07ad828d, 0x630a240c),
		make_rkey_i32(0xace78057, 0xf59e125a, 0x15c7b798, 0x338d996e));

	while (inptr + 128 <= inputEnd) {
		__m256i a0 = _mm256_loadu_si256((const __m256i*)(inptr + 0));
		__m256i b0 = _mm256_loadu_si256((const __m256i*)(inptr + 32));
		__m256i a1 = _mm256_loadu_si256((const __m256i*)(inptr + 64));
		__m256i b1 = _mm256_loadu_si256((const __m256i*)(inptr + 96));

		__m256i ev0 = _mm256_permute2x128_si256(a0, b0, 0x20);
		__m256i od0 = _mm256_permute2x128_si256(a0, b0, 0x31);
		st_ev = _mm256_aesenc_epi128(st_ev, ev0);
		st_od = _mm256_aesdec_epi128(st_od, od0);

		__m256i ev1 = _mm256_permute2x128_si256(a1, b1, 0x20);
		__m256i od1 = _mm256_permute2x128_si256(a1, b1, 0x31);
		st_ev = _mm256_aesenc_epi128(st_ev, ev1);
		st_od = _mm256_aesdec_epi128(st_od, od1);

		inptr += 128;
	}
	while (inptr < inputEnd) {
		__m256i a = _mm256_loadu_si256((const __m256i*)(inptr + 0));
		__m256i b = _mm256_loadu_si256((const __m256i*)(inptr + 32));
		st_ev = _mm256_aesenc_epi128(st_ev, _mm256_permute2x128_si256(a, b, 0x20));
		st_od = _mm256_aesdec_epi128(st_od, _mm256_permute2x128_si256(a, b, 0x31));
		inptr += 64;
	}

	const __m256i xkey0 = _mm256_broadcastsi128_si256(
		make_rkey_i32(0x06890201, 0x90dc56bf, 0x8b24949f, 0xf6fa8389));
	const __m256i xkey1 = _mm256_broadcastsi128_si256(
		make_rkey_i32(0xed18f99b, 0xee1043c6, 0x51f4e03c, 0x61b263d1));

	st_ev = _mm256_aesenc_epi128(st_ev, xkey0);
	st_od = _mm256_aesdec_epi128(st_od, xkey0);
	st_ev = _mm256_aesenc_epi128(st_ev, xkey1);
	st_od = _mm256_aesdec_epi128(st_od, xkey1);

	_mm256_storeu_si256((__m256i*)((uint8_t*)hash + 0),  _mm256_permute2x128_si256(st_ev, st_od, 0x20));
	_mm256_storeu_si256((__m256i*)((uint8_t*)hash + 32), _mm256_permute2x128_si256(st_ev, st_od, 0x31));
	_mm256_zeroupper();
}

void fillAes1Rx4_vaes(void* RX_RESTRICT state, size_t outputSize, void* RX_RESTRICT buffer) {
	assert(outputSize % 64 == 0);
	uint8_t* outptr = (uint8_t*)buffer;
	const uint8_t* outputEnd = outptr + outputSize;

	const __m256i key_ev = pack_key_128(
		make_rkey_i32(0x3e20e345, 0xf4c0794f, 0x9f947ec6, 0x3f1262f1),
		make_rkey_i32(0xb4f44917, 0xdbb5552b, 0x62716609, 0x6daca553));
	const __m256i key_od = pack_key_128(
		make_rkey_i32(0x49169154, 0x16314c88, 0xb1ba317c, 0x6aef8135),
		make_rkey_i32(0x0da1dc4e, 0x1725d378, 0x846a710d, 0x6d7caf07));

	__m256i sa = _mm256_loadu_si256((const __m256i*)((const uint8_t*)state + 0));
	__m256i sb = _mm256_loadu_si256((const __m256i*)((const uint8_t*)state + 32));
	__m256i st_ev = _mm256_permute2x128_si256(sa, sb, 0x20);
	__m256i st_od = _mm256_permute2x128_si256(sa, sb, 0x31);

	while (outptr + 128 <= outputEnd) {
		st_ev = _mm256_aesdec_epi128(st_ev, key_ev);
		st_od = _mm256_aesenc_epi128(st_od, key_od);
		_mm256_storeu_si256((__m256i*)(outptr + 0),  _mm256_permute2x128_si256(st_ev, st_od, 0x20));
		_mm256_storeu_si256((__m256i*)(outptr + 32), _mm256_permute2x128_si256(st_ev, st_od, 0x31));

		st_ev = _mm256_aesdec_epi128(st_ev, key_ev);
		st_od = _mm256_aesenc_epi128(st_od, key_od);
		_mm256_storeu_si256((__m256i*)(outptr + 64), _mm256_permute2x128_si256(st_ev, st_od, 0x20));
		_mm256_storeu_si256((__m256i*)(outptr + 96), _mm256_permute2x128_si256(st_ev, st_od, 0x31));

		outptr += 128;
	}
	while (outptr < outputEnd) {
		st_ev = _mm256_aesdec_epi128(st_ev, key_ev);
		st_od = _mm256_aesenc_epi128(st_od, key_od);
		_mm256_storeu_si256((__m256i*)(outptr + 0),  _mm256_permute2x128_si256(st_ev, st_od, 0x20));
		_mm256_storeu_si256((__m256i*)(outptr + 32), _mm256_permute2x128_si256(st_ev, st_od, 0x31));
		outptr += 64;
	}

	_mm256_storeu_si256((__m256i*)((uint8_t*)state + 0),  _mm256_permute2x128_si256(st_ev, st_od, 0x20));
	_mm256_storeu_si256((__m256i*)((uint8_t*)state + 32), _mm256_permute2x128_si256(st_ev, st_od, 0x31));
	_mm256_zeroupper();
}

void fillAes4Rx4_vaes(void* RX_RESTRICT state, size_t outputSize, void* RX_RESTRICT buffer) {
	assert(outputSize % 64 == 0);
	uint8_t* outptr = (uint8_t*)buffer;
	const uint8_t* outputEnd = outptr + outputSize;

	const __m256i yk0 = pack_key_128(
		make_rkey_i32(0x229effb4, 0x3d518b6d, 0xe3d6a7a6, 0xb5826f73),
		make_rkey_i32(0x99e5d23f, 0x2f546d2b, 0xd1833ddb, 0x6421aadd));
	const __m256i yk1 = pack_key_128(
		make_rkey_i32(0xb272b7d2, 0xe9024d4e, 0x9c10b3d9, 0xc7566bf3),
		make_rkey_i32(0xa5dfcde5, 0x06f79d53, 0xb6913f55, 0xb20e3450));
	const __m256i yk2 = pack_key_128(
		make_rkey_i32(0xf63befa7, 0x2ba9660a, 0xf765a38b, 0xf273c9e7),
		make_rkey_i32(0x171c02bf, 0x0aa4679f, 0x515e7baf, 0x5c3ed904));
	const __m256i yk3 = pack_key_128(
		make_rkey_i32(0xc0b0762d, 0x0c06d1fd, 0x915839de, 0x7a7cd609),
		make_rkey_i32(0xd8ded291, 0xcd673785, 0xe78f5d08, 0x85623763));

	__m256i sa = _mm256_loadu_si256((const __m256i*)((const uint8_t*)state + 0));
	__m256i sb = _mm256_loadu_si256((const __m256i*)((const uint8_t*)state + 32));
	__m256i st_ev = _mm256_permute2x128_si256(sa, sb, 0x20);
	__m256i st_od = _mm256_permute2x128_si256(sa, sb, 0x31);

	while (outptr < outputEnd) {
		st_ev = _mm256_aesdec_epi128(st_ev, yk0);
		st_od = _mm256_aesenc_epi128(st_od, yk0);

		st_ev = _mm256_aesdec_epi128(st_ev, yk1);
		st_od = _mm256_aesenc_epi128(st_od, yk1);

		st_ev = _mm256_aesdec_epi128(st_ev, yk2);
		st_od = _mm256_aesenc_epi128(st_od, yk2);

		st_ev = _mm256_aesdec_epi128(st_ev, yk3);
		st_od = _mm256_aesenc_epi128(st_od, yk3);

		_mm256_storeu_si256((__m256i*)(outptr + 0),  _mm256_permute2x128_si256(st_ev, st_od, 0x20));
		_mm256_storeu_si256((__m256i*)(outptr + 32), _mm256_permute2x128_si256(st_ev, st_od, 0x31));
		outptr += 64;
	}
	_mm256_zeroupper();
}

void hashAndFillAes1Rx4_vaes(
	void* RX_RESTRICT scratchpad,
	size_t scratchpadSize,
	void* RX_RESTRICT hash,
	void* RX_RESTRICT fill_state
) {
	uint8_t* scratchpadPtr = (uint8_t*)scratchpad;
	const uint8_t* scratchpadEnd = scratchpadPtr + scratchpadSize;

	__m256i hash_ev = pack_key_128(
		make_rkey_i32(0xe8a07ce4, 0x5079506b, 0xae62c7d0, 0x6a770017),
		make_rkey_i32(0xd7983aad, 0xcc82db47, 0x9fa856de, 0x92b52c0d));
	__m256i hash_od = pack_key_128(
		make_rkey_i32(0x7e994948, 0x79a10005, 0x07ad828d, 0x630a240c),
		make_rkey_i32(0xace78057, 0xf59e125a, 0x15c7b798, 0x338d996e));

	const __m256i key_ev = pack_key_128(
		make_rkey_i32(0x3e20e345, 0xf4c0794f, 0x9f947ec6, 0x3f1262f1),
		make_rkey_i32(0xb4f44917, 0xdbb5552b, 0x62716609, 0x6daca553));
	const __m256i key_od = pack_key_128(
		make_rkey_i32(0x49169154, 0x16314c88, 0xb1ba317c, 0x6aef8135),
		make_rkey_i32(0x0da1dc4e, 0x1725d378, 0x846a710d, 0x6d7caf07));

	__m256i fsa = _mm256_loadu_si256((const __m256i*)((const uint8_t*)fill_state + 0));
	__m256i fsb = _mm256_loadu_si256((const __m256i*)((const uint8_t*)fill_state + 32));
	__m256i fill_ev = _mm256_permute2x128_si256(fsa, fsb, 0x20);
	__m256i fill_od = _mm256_permute2x128_si256(fsa, fsb, 0x31);

	constexpr int PREFETCH_DISTANCE = 4096;
	const char* prefetchPtr = ((const char*)scratchpad) + PREFETCH_DISTANCE;
	scratchpadEnd -= PREFETCH_DISTANCE;

	for (int pass = 0; pass < 2; ++pass) {
		while (scratchpadPtr + 128 <= scratchpadEnd) {
			__m256i a0 = _mm256_loadu_si256((const __m256i*)(scratchpadPtr + 0));
			__m256i b0 = _mm256_loadu_si256((const __m256i*)(scratchpadPtr + 32));
			__m256i a1 = _mm256_loadu_si256((const __m256i*)(scratchpadPtr + 64));
			__m256i b1 = _mm256_loadu_si256((const __m256i*)(scratchpadPtr + 96));

			hash_ev = _mm256_aesenc_epi128(hash_ev, _mm256_permute2x128_si256(a0, b0, 0x20));
			hash_od = _mm256_aesdec_epi128(hash_od, _mm256_permute2x128_si256(a0, b0, 0x31));
			fill_ev = _mm256_aesdec_epi128(fill_ev, key_ev);
			fill_od = _mm256_aesenc_epi128(fill_od, key_od);
			_mm256_storeu_si256((__m256i*)(scratchpadPtr + 0),  _mm256_permute2x128_si256(fill_ev, fill_od, 0x20));
			_mm256_storeu_si256((__m256i*)(scratchpadPtr + 32), _mm256_permute2x128_si256(fill_ev, fill_od, 0x31));

			hash_ev = _mm256_aesenc_epi128(hash_ev, _mm256_permute2x128_si256(a1, b1, 0x20));
			hash_od = _mm256_aesdec_epi128(hash_od, _mm256_permute2x128_si256(a1, b1, 0x31));
			fill_ev = _mm256_aesdec_epi128(fill_ev, key_ev);
			fill_od = _mm256_aesenc_epi128(fill_od, key_od);
			_mm256_storeu_si256((__m256i*)(scratchpadPtr + 64), _mm256_permute2x128_si256(fill_ev, fill_od, 0x20));
			_mm256_storeu_si256((__m256i*)(scratchpadPtr + 96), _mm256_permute2x128_si256(fill_ev, fill_od, 0x31));

			_mm_prefetch(prefetchPtr, _MM_HINT_T0);
			_mm_prefetch(prefetchPtr + 64, _MM_HINT_T0);

			scratchpadPtr += 128;
			prefetchPtr += 128;
		}
		while (scratchpadPtr < scratchpadEnd) {
			__m256i a = _mm256_loadu_si256((const __m256i*)(scratchpadPtr + 0));
			__m256i b = _mm256_loadu_si256((const __m256i*)(scratchpadPtr + 32));
			hash_ev = _mm256_aesenc_epi128(hash_ev, _mm256_permute2x128_si256(a, b, 0x20));
			hash_od = _mm256_aesdec_epi128(hash_od, _mm256_permute2x128_si256(a, b, 0x31));
			fill_ev = _mm256_aesdec_epi128(fill_ev, key_ev);
			fill_od = _mm256_aesenc_epi128(fill_od, key_od);
			_mm256_storeu_si256((__m256i*)(scratchpadPtr + 0),  _mm256_permute2x128_si256(fill_ev, fill_od, 0x20));
			_mm256_storeu_si256((__m256i*)(scratchpadPtr + 32), _mm256_permute2x128_si256(fill_ev, fill_od, 0x31));
			_mm_prefetch(prefetchPtr, _MM_HINT_T0);
			scratchpadPtr += 64;
			prefetchPtr += 64;
		}
		prefetchPtr = (const char*)scratchpad;
		scratchpadEnd += PREFETCH_DISTANCE;
	}

	_mm256_storeu_si256((__m256i*)((uint8_t*)fill_state + 0),  _mm256_permute2x128_si256(fill_ev, fill_od, 0x20));
	_mm256_storeu_si256((__m256i*)((uint8_t*)fill_state + 32), _mm256_permute2x128_si256(fill_ev, fill_od, 0x31));

	const __m256i xkey0 = _mm256_broadcastsi128_si256(
		make_rkey_i32(0x06890201, 0x90dc56bf, 0x8b24949f, 0xf6fa8389));
	const __m256i xkey1 = _mm256_broadcastsi128_si256(
		make_rkey_i32(0xed18f99b, 0xee1043c6, 0x51f4e03c, 0x61b263d1));

	hash_ev = _mm256_aesenc_epi128(hash_ev, xkey0);
	hash_od = _mm256_aesdec_epi128(hash_od, xkey0);
	hash_ev = _mm256_aesenc_epi128(hash_ev, xkey1);
	hash_od = _mm256_aesdec_epi128(hash_od, xkey1);

	_mm256_storeu_si256((__m256i*)((uint8_t*)hash + 0),  _mm256_permute2x128_si256(hash_ev, hash_od, 0x20));
	_mm256_storeu_si256((__m256i*)((uint8_t*)hash + 32), _mm256_permute2x128_si256(hash_ev, hash_od, 0x31));
	_mm256_zeroupper();
}

}
