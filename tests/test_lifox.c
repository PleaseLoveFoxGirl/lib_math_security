/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lifox_security.h"

static int failures;

#define CHECK(c) do { if (!(c)) { \
	printf("FAIL %s:%d: %s\n", __func__, __LINE__, #c); return 1; \
} } while (0)
#define RUN(f) do { int r = f(); printf("%s %s\n", r ? "FAIL" : "PASS", #f); \
	failures += r != 0; } while (0)

static uint32_t rng_counter;
static int test_rng(void *out, size_t len)
{
	uint8_t nonce[12] = { 0 };
	uint8_t key[32], block[64];
	uint8_t *dst = (uint8_t *)out;
	size_t off = 0;

	memset(key, 0x42, sizeof(key));
	while (off < len) {
		size_t n, i;
		lifox_chacha20_block(key, rng_counter++, nonce, block);
		n = len - off < 64 ? len - off : 64;
		for (i = 0; i < n; i++)
			dst[off + i] = block[i];
		off += n;
	}
	lifox_secure_zero(block, sizeof(block));
	return 0;
}

static void pattern(uint8_t *p, size_t n, uint32_t seed)
{
	uint32_t x = seed ? seed : 1;
	size_t i;
	for (i = 0; i < n; i++) {
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		p[i] = (uint8_t)(x >> 16);
	}
}

static int test_vectors(void)
{
	static const uint8_t sha_abc[32] = {
		0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
		0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
	};
	static const uint8_t hmac_expect[32] = {
		0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
		0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
	};
	static const uint8_t poly_key[32] = {
		0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
		0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
	};
	static const uint8_t poly_expect[16] = {
		0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9
	};
	uint8_t hkey[20], out[64], nonce[12] = { 0 };

	CHECK(lifox_math_selftest() == 0);
	CHECK(lifox_selftest() == 0);
	lifox_sha256("abc", 3, out);
	CHECK(memcmp(out, sha_abc, 32) == 0);
	memset(hkey, 0x0b, sizeof(hkey));
	lifox_hmac_sha256(hkey, sizeof(hkey), (const uint8_t *)"Hi There", 8, out);
	CHECK(memcmp(out, hmac_expect, 32) == 0);
	CHECK(lifox_poly1305(poly_key, (const uint8_t *)"Cryptographic Forum Research Group", 34, out) == 0);
	CHECK(memcmp(out, poly_expect, 16) == 0);
	memset(out, 0, sizeof(out));
	CHECK(lifox_chacha20_xor(poly_key, UINT32_MAX, nonce, out, out, 64) == 0);
	CHECK(lifox_chacha20_xor(poly_key, UINT32_MAX, nonce, out, out, 65) == -1);
	return 0;
}

static int test_aead(void)
{
	static const size_t sizes[] = { 0,1,15,16,17,31,32,33,63,64,65,255,1024,32768 };
	uint8_t key[32], nonce[24], ad[37], tag[16], saved[16];
	uint8_t *pt, *ct, *dec;
	size_t i, n;

	pattern(key, sizeof(key), 1); pattern(nonce, sizeof(nonce), 2);
	pattern(ad, sizeof(ad), 3);
	pt = malloc(32768); ct = malloc(32768); dec = malloc(32768);
	CHECK(pt && ct && dec);
	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		n = sizes[i]; pattern(pt, n, (uint32_t)n + 7);
		CHECK(lifox_aead_encrypt(key, nonce, ad, sizeof(ad), pt, n, ct, tag) == 0);
		CHECK(lifox_aead_decrypt(key, nonce, ad, sizeof(ad), ct, n, tag, dec) == 0);
		CHECK(n == 0 || memcmp(pt, dec, n) == 0);
		memcpy(saved, tag, 16); tag[n % 16] ^= 1;
		CHECK(lifox_aead_decrypt(key, nonce, ad, sizeof(ad), ct, n, tag, dec) == LIFOX_ERR_AUTH);
		memcpy(tag, saved, 16);
		if (n) {
			ct[n / 2] ^= 1;
			CHECK(lifox_aead_decrypt(key, nonce, ad, sizeof(ad), ct, n, tag, dec) == LIFOX_ERR_AUTH);
			ct[n / 2] ^= 1;
		}
		ad[0] ^= 1;
		CHECK(lifox_aead_decrypt(key, nonce, ad, sizeof(ad), ct, n, tag, dec) == LIFOX_ERR_AUTH);
		ad[0] ^= 1;
	}
	n = 1024; pattern(pt, n, 99);
	CHECK(lifox_aead_encrypt(key, nonce, NULL, 0, pt, n, pt, tag) == 0);
	CHECK(lifox_aead_decrypt(key, nonce, NULL, 0, pt, n, tag, pt) == 0);
	pattern(dec, n, 99); CHECK(memcmp(pt, dec, n) == 0);
	free(pt); free(ct); free(dec);
	return 0;
}

static int test_generic(void)
{
	uint8_t key[32] = { 0 }, nonce[24] = { 0 }, ad[9] = { 1,2,3 };
	uint8_t pt[200], fp[8], gotfp[8], out[512], dec[256], bad[512];
	size_t n, dn, i;
	int alg;

	pattern(pt, sizeof(pt), 19); pattern(fp, sizeof(fp), 23);
	for (alg = LIFOX_ALG_AEAD; alg <= LIFOX_ALG_HETERO; alg++) {
		CHECK(lifox_generic_encrypt((uint8_t)alg, key, nonce, ad, sizeof(ad),
			pt, sizeof(pt), out, sizeof(out), &n, fp) == 0);
		memset(gotfp, 0, sizeof(gotfp));
		CHECK(lifox_generic_decrypt(key, ad, sizeof(ad), out, n, dec,
			sizeof(dec), &dn, gotfp) == 0);
		CHECK(dn == sizeof(pt) && memcmp(dec, pt, sizeof(pt)) == 0);
		CHECK(memcmp(gotfp, fp, 8) == 0);
		for (i = 0; i < LIFOX_GENERIC_HEADER; i++) {
			memcpy(bad, out, n); bad[i] ^= 1;
			CHECK(lifox_generic_decrypt(key, ad, sizeof(ad), bad, n, dec,
				sizeof(dec), &dn, NULL) != 0);
		}
		memcpy(bad, out, n); bad[n - 1] ^= 1;
		CHECK(lifox_generic_decrypt(key, ad, sizeof(ad), bad, n, dec,
			sizeof(dec), &dn, NULL) == LIFOX_ERR_AUTH);
		CHECK(lifox_generic_decrypt(key, ad, sizeof(ad), out, n - 1, dec,
			sizeof(dec), &dn, NULL) != 0);
		memcpy(bad, out, n); bad[4] = 1;
		CHECK(lifox_generic_decrypt(key, ad, sizeof(ad), bad, n, dec,
			sizeof(dec), &dn, NULL) == LIFOX_ERR_FORMAT);
	}
	n = 99;
	CHECK(lifox_generic_encrypt(LIFOX_ALG_AEAD, key, nonce, NULL, 0, pt,
		sizeof(pt), out, 10, &n, NULL) == LIFOX_ERR_SPACE && n == 0);
	CHECK(lifox_generic_encrypt(LIFOX_ALG_AEAD, key, nonce, NULL, 0, NULL,
		0, out, sizeof(out), &n, NULL) == 0);
	CHECK(lifox_generic_decrypt(key, NULL, 0, out, n, NULL, 0, &dn, NULL) == 0 && dn == 0);
	return 0;
}

static int test_hetero(void)
{
	uint8_t key[32] = { 0 }, nonce[24] = { 0 };
	uint8_t a[256], b[256], sum[256], expect[256];
	uint8_t pa[1200], pb[1200], pc[1200], dec[512];
	size_t an, bn, cn, dn, j;

	pattern(a, sizeof(a), 31); pattern(b, sizeof(b), 37);
	CHECK(lifox_hetero_encode(key, nonce, a, sizeof(a), LIFOX_HETERO_ADD_ALL,
		pa, sizeof(pa), &an) == 0);
	CHECK(lifox_hetero_encode(key, nonce, b, sizeof(b), LIFOX_HETERO_ADD_ALL,
		pb, sizeof(pb), &bn) == 0);
	CHECK(lifox_hetero_eval_add(pa, an, pb, bn, pc, sizeof(pc), &cn) == 0);
	CHECK(lifox_hetero_decode(key, pc, cn, sum, sizeof(sum), &dn) == 0);
	/* All 256 bytes are evaluated as 32 little-endian 64-bit words. */
	for (j = 0; j < 32; j++) {
		uint64_t x, y;
		memcpy(&x, a + j * 8, 8); memcpy(&y, b + j * 8, 8);
		x += y; memcpy(expect + j * 8, &x, 8);
	}
	CHECK(dn == sizeof(expect) && memcmp(sum, expect, sizeof(expect)) == 0);
	CHECK(lifox_hetero_eval_scale(pa, an, 3, pc, sizeof(pc), &cn) == 0);
	CHECK(lifox_hetero_decode(key, pc, cn, sum, sizeof(sum), &dn) == 0);
	for (j = 0; j < 32; j++) {
		uint64_t x; memcpy(&x, a + j * 8, 8); x *= 3;
		memcpy(expect + j * 8, &x, 8);
	}
	CHECK(memcmp(sum, expect, sizeof(expect)) == 0);
	memcpy(pc, pa, an);
	CHECK(lifox_hetero_eval_add(pc, an, pb, bn, pc, an, &cn) == 0);
	CHECK(lifox_hetero_eval_scale(pa, an, 0, pc, sizeof(pc), &cn) == LIFOX_ERR_ARG);
	CHECK(lifox_hetero_encode(key, nonce, NULL, 0, 0, pa, sizeof(pa), &an) == 0);
	CHECK(lifox_hetero_decode(key, pa, an, NULL, 0, &dn) == 0 && dn == 0);
	pa[5] = 3;
	CHECK(lifox_hetero_decode(key, pa, an, dec, sizeof(dec), &dn) != 0);
	return 0;
}

static int test_signature(void)
{
	lifox_signer signer;
	uint8_t sig[2300], badpk[32], msg[32];
	size_t n, valid_n;
	int i, has_fp;

	CHECK(lifox_signer_init(&signer) == 0);
	CHECK(lifox_signer_sign(&signer, (const uint8_t *)"small", 5, sig, 4, &n, 1) == LIFOX_ERR_SPACE);
	for (i = 0; i < 4; i++) {
		memset(msg, i + 1, sizeof(msg));
		CHECK(lifox_signer_sign(&signer, msg, sizeof(msg), sig, sizeof(sig), &n, 1) == 0);
		CHECK(sig[5] == i);
		CHECK(lifox_sig_verify(signer.pk, msg, sizeof(msg), sig, n, NULL) == 0);
		has_fp = 0; CHECK(lifox_sig_verify(signer.pk, msg, sizeof(msg), sig, n, &has_fp) == 0 && has_fp == 1);
		msg[0] ^= 1; CHECK(lifox_sig_verify(signer.pk, msg, sizeof(msg), sig, n, NULL) == LIFOX_ERR_AUTH);
		msg[0] ^= 1; sig[100] ^= 1;
		CHECK(lifox_sig_verify(signer.pk, msg, sizeof(msg), sig, n, NULL) != 0);
		sig[100] ^= 1;
	}
	valid_n = n;
	CHECK(lifox_signer_sign(&signer, msg, sizeof(msg), sig, sizeof(sig), &n, 0) == LIFOX_ERR_STATE);
	memcpy(badpk, signer.pk, 32); badpk[0] ^= 1;
	CHECK(lifox_sig_verify(badpk, msg, sizeof(msg), sig, valid_n, NULL) != 0);
	lifox_signer_clear(&signer);
	return 0;
}

static int test_integrity_math(void)
{
	uint8_t data[10000], bad[10000], mac[32], key[32] = { 0 };
	lifox_regularity d;
	lifox_gf2m a, b, c, e, inv;
	uint32_t subset[100], subset2[100];
	size_t off = 0;
	int i, n;

	pattern(data, sizeof(data), 51);
	CHECK(lifox_integrity_public_digest(data, sizeof(data), 256, &d) == 0);
	CHECK(lifox_integrity_public_verify(data, sizeof(data), &d, &off) == 0);
	CHECK(lifox_regularity_update(&d, data, 1) == -1);
	CHECK(lifox_regularity_final(&d) == 0);
	memcpy(bad, data, sizeof(data)); bad[2600] ^= 1;
	CHECK(lifox_integrity_public_verify(bad, sizeof(bad), &d, &off) != 0);
	CHECK(off == 2560);
	CHECK(lifox_integrity_mac(key, data, sizeof(data), mac) == 0);
	CHECK(lifox_integrity_mac_verify(key, data, sizeof(data), mac) == 0);
	mac[0] ^= 1; CHECK(lifox_integrity_mac_verify(key, data, sizeof(data), mac) != 0);

	for (i = 0; i < 20; i++) {
		uint64_t x = 0x123456789abcdef0ULL + (uint64_t)i;
		CHECK(lifox_gf2m_random(&a) == 0);
		CHECK(lifox_gf2m_random(&b) == 0);
		CHECK(lifox_gf2m_mul(&a, &b, &c) == 0);
		e = b; CHECK(lifox_gf2m_mul(&a, &e, &e) == 0);
		CHECK(memcmp(c.row, e.row, sizeof(c.row)) == 0);
		CHECK(lifox_gf2m_apply(&c, x) == lifox_gf2m_apply(&a, lifox_gf2m_apply(&b, x)));
		CHECK(lifox_gf2m_inv(&a, &inv) == 0);
		CHECK(lifox_gf2m_mul(&a, &inv, &e) == 0);
		lifox_gf2m_identity(&b); CHECK(memcmp(e.row, b.row, sizeof(e.row)) == 0);
	}
	CHECK(lifox_sample_subset(100, 0, key, NULL, 0) == 0);
	n = lifox_sample_subset(100, 10, key, subset, 10);
	CHECK(n == 10 && lifox_sample_subset(100, 10, key, subset2, 10) == 10);
	CHECK(memcmp(subset, subset2, 10 * sizeof(uint32_t)) == 0);
	for (i = 0; i < 10; i++) {
		CHECK(subset[i] < 100 && (i == 0 || subset[i] > subset[i - 1]));
	}
	CHECK(lifox_sample_subset(10, 20, key, subset, 10) == 10);
	return 0;
}

static int test_fuzz_inputs(void)
{
	uint8_t key[32] = { 0 }, in[256], out[256];
	size_t n, i;
	int iter;

	for (iter = 0; iter < 2000; iter++) {
		n = (size_t)(iter * 37u % 257u);
		pattern(in, n, (uint32_t)iter + 77);
		for (i = 0; i < n; i += 17)
			in[i] ^= (uint8_t)iter;
		(void)lifox_generic_decrypt(key, NULL, 0, in, n, out, sizeof(out), &n, NULL);
	}
	return 0;
}

int main(void)
{
	lifox_math_set_rng(test_rng);
	RUN(test_vectors);
	RUN(test_aead);
	RUN(test_generic);
	RUN(test_hetero);
	RUN(test_signature);
	RUN(test_integrity_math);
	RUN(test_fuzz_inputs);
	printf("CORE_RESULT failures=%d\n", failures);
	return failures ? 1 : 0;
}
