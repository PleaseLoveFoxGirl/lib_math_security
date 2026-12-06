/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "lifox_security.h"

static void pattern(uint8_t *p, size_t n, uint32_t seed)
{
	uint32_t x = seed ? seed : 1;
	size_t i;
	for (i = 0; i < n; i++) {
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		p[i] = (uint8_t)(x >> 16);
	}
}

#define CHECK(c) do { if (!(c)) { \
	printf("DIFF_FAIL line=%d %s\n", __LINE__, #c); return 1; \
} } while (0)

int main(void)
{
	static const size_t fixed[] = { 0,1,15,16,17,31,32,33,63,64,65,127,128,129,255,256,1024,4096 };
	uint8_t key[32], nonce[24], n12[12], ad[113], pt[4096];
	uint8_t ours[4096], ref[4096 + 16], tag[16], dec[4096];
	unsigned long long reflen, declen;
	size_t i, n, adlen;
	int iter;

	CHECK(sodium_init() >= 0);
	pattern(key, sizeof(key), 111); pattern(nonce, sizeof(nonce), 113);
	pattern(n12, sizeof(n12), 127); pattern(ad, sizeof(ad), 117);
	for (i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++) {
		n = fixed[i]; pattern(pt, n, (uint32_t)n + 119);
		adlen = n % (sizeof(ad) + 1);
		CHECK(crypto_aead_xchacha20poly1305_ietf_encrypt(ref, &reflen,
			pt, n, ad, adlen, NULL, nonce, key) == 0);
		CHECK(lifox_aead_encrypt(key, nonce, ad, adlen, pt, n, ours, tag) == 0);
		CHECK(reflen == n + 16 && memcmp(ref, ours, n) == 0);
		CHECK(memcmp(ref + n, tag, 16) == 0);
		CHECK(crypto_aead_xchacha20poly1305_ietf_decrypt(dec, &declen,
			NULL, ref, reflen, ad, adlen, nonce, key) == 0);
		CHECK(declen == n && (n == 0 || memcmp(dec, pt, n) == 0));
		CHECK(crypto_onetimeauth_poly1305(ref, pt, n, key) == 0);
		CHECK(lifox_poly1305(key, pt, n, tag) == 0);
		CHECK(memcmp(ref, tag, 16) == 0);
	}
	for (iter = 0; iter < 200; iter++) {
		n = (size_t)(iter * 997u % 4097u);
		adlen = (size_t)(iter * 37u % 114u);
		pattern(pt, n, (uint32_t)iter + 131);
		CHECK(crypto_aead_xchacha20poly1305_ietf_encrypt(ref, &reflen,
			pt, n, ad, adlen, NULL, nonce, key) == 0);
		CHECK(lifox_aead_encrypt(key, nonce, ad, adlen, pt, n, ours, tag) == 0);
		CHECK(reflen == n + 16 && memcmp(ref, ours, n) == 0 && memcmp(ref + n, tag, 16) == 0);
	}
	for (i = 0; i < 20; i++) {
		n = i * 173u % 4097u; pattern(pt, n, (uint32_t)i + 137);
		CHECK(crypto_stream_chacha20_ietf_xor_ic(ref, pt, n, n12, i, key) == 0);
		CHECK(lifox_chacha20_xor(key, i, n12, pt, ours, n) == 0);
		CHECK(memcmp(ref, ours, n) == 0);
	}
	printf("DIFF_RESULT aead=218 poly1305=18 chacha20=20 failures=0\n");
	return 0;
}
