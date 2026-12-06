/* SPDX-License-Identifier: GPL-2.0-only */
/* Lifox portable math/security test harness (Windows + Linux). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib_math/include/lifox_math.h"
#include "../lib_security/include/lifox_security.h"

#ifdef _WIN32
#include <windows.h>
BOOLEAN WINAPI SystemFunction036(PVOID pv, ULONG cb);
static int os_rng(void *out, size_t len)
{
	while (len) {
		ULONG take = len > 0x10000u ? 0x10000u : (ULONG)len;

		if (!SystemFunction036(out, take))
			return -1;
		out = (uint8_t *)out + take;
		len -= take;
	}
	return 0;
}
#else
#include <fcntl.h>
#include <unistd.h>
static int os_rng(void *out, size_t len)
{
	int fd = open("/dev/urandom", O_RDONLY);

	if (fd < 0)
		return -1;
	while (len) {
		ssize_t r = read(fd, out, len);

		if (r <= 0) {
			close(fd);
			return -1;
		}
		out = (uint8_t *)out + r;
		len -= (size_t)r;
	}
	close(fd);
	return 0;
}
#endif

static int failures;

#define CHECK(cond, name) do { \
	if (cond) { printf("PASS %s\n", name); } \
	else { printf("FAIL %s\n", name); failures++; } \
} while (0)

typedef struct {
	const uint8_t *buf;
	size_t len, pos;
} mem_reader;

typedef struct {
	uint8_t *buf;
	size_t cap, len;
} mem_writer;

static int mem_read(void *ctx, uint8_t *buf, size_t len)
{
	mem_reader *r = (mem_reader *)ctx;
	size_t left = r->len - r->pos;

	if (left < len)
		len = left;
	memcpy(buf, r->buf + r->pos, len);
	r->pos += len;
	return (int)len;
}

static int mem_write(void *ctx, const uint8_t *buf, size_t len)
{
	mem_writer *w = (mem_writer *)ctx;

	if (w->len + len > w->cap)
		return -1;
	memcpy(w->buf + w->len, buf, len);
	w->len += len;
	return (int)len;
}

static void hexdump(const char *tag, const uint8_t *p, size_t n)
{
	size_t i;

	printf("%s", tag);
	for (i = 0; i < n && i < 32; i++)
		printf("%02x", p[i]);
	printf("\n");
}

int main(void)
{
	uint8_t key[32], nonce[24], pt[512], ct[1024], dec[1024], tag[16];
	uint8_t payload[8192], payload2[8192], eval[8192];
	uint8_t pk[32], sk[32], sig[4096], fp[8], mac[32];
	size_t plen = 0, plen2 = 0, elen = 0, dlen = 0, siglen = 0, off = 0;
	lifox_regularity dig;
	int wf = 0, rc;

	setvbuf(stdout, NULL, _IONBF, 0);
	lifox_math_set_rng(os_rng);

	/* 1. KATs */
	CHECK(lifox_selftest() == 0, "KAT sha256/chacha20/poly1305");

	/* 2. AEAD */
	CHECK(lifox_rng_bytes(key, 32) == 0 && lifox_rng_bytes(nonce, 24) == 0,
	      "RNG os entropy");
	memset(pt, 0x5a, sizeof(pt));
	CHECK(lifox_aead_encrypt(key, nonce, (const uint8_t *)"ad", 2, pt, 200,
				 ct, tag) == 0, "AEAD encrypt");
	CHECK(lifox_aead_decrypt(key, nonce, (const uint8_t *)"ad", 2, ct, 200,
				 tag, dec) == 0 && memcmp(dec, pt, 200) == 0,
	      "AEAD roundtrip");
	tag[0] ^= 1;
	CHECK(lifox_aead_decrypt(key, nonce, (const uint8_t *)"ad", 2, ct, 200,
				 tag, dec) == -2, "AEAD tamper rejected");
	tag[0] ^= 1;

	/* 3. Heteromorphic ADD-only: roundtrip + additive homomorphism */
	{
		uint8_t m2[200];
		int ok = 1;

		for (size_t i = 0; i < sizeof(m2); i++)
			m2[i] = (uint8_t)(i * 7 + 3);

		CHECK(lifox_hetero_encode(key, nonce, pt, 200,
					  LIFOX_HETERO_ADD_ALL, payload,
					  sizeof(payload), &plen) == 0,
		      "Hetero encode ADD");
		CHECK(lifox_hetero_seal(key, nonce, NULL, 0, payload, plen, ct,
					sizeof(ct), &dlen) == 0,
		      "Hetero seal");
		CHECK(lifox_hetero_open(key, nonce, NULL, 0, ct, dlen, payload,
					sizeof(payload), &plen2) == 0,
		      "Hetero open");
		CHECK(lifox_hetero_decode(key, payload, plen2, dec, sizeof(dec),
					  &dlen) == 0 && dlen == 200 &&
		      memcmp(dec, pt, 200) == 0, "Hetero roundtrip");

		CHECK(lifox_hetero_encode(key, nonce, m2, 200,
					  LIFOX_HETERO_ADD_ALL, payload2,
					  sizeof(payload2), &plen2) == 0,
		      "Hetero encode m2");
		CHECK(lifox_hetero_eval_add(payload, plen, payload2, plen2, eval,
					    sizeof(eval), &elen) == 0,
		      "Hetero eval add");
		CHECK(lifox_hetero_decode(key, eval, elen, dec, sizeof(dec),
					  &dlen) == 0, "Hetero eval decode");
		for (size_t j = 0; j < 200 / 8; j++) {
			uint64_t a, b, z;

			memcpy(&a, pt + j * 8, 8);
			memcpy(&b, m2 + j * 8, 8);
			memcpy(&z, dec + j * 8, 8);
			if (z != a + b)
				ok = 0;
		}
		CHECK(ok, "Hetero additive homomorphism");

		CHECK(lifox_hetero_encode(key, nonce, pt, 200,
					  LIFOX_HETERO_XOR_ALL, payload,
					  sizeof(payload), &plen) == 0,
		      "Hetero encode XOR");
		CHECK(lifox_hetero_encode(key, nonce, m2, 200,
					  LIFOX_HETERO_XOR_ALL, payload2,
					  sizeof(payload2), &plen2) == 0,
		      "Hetero encode XOR m2");
		CHECK(lifox_hetero_eval_add(payload, plen, payload2, plen2, eval,
					    sizeof(eval), &elen) == 0,
		      "Hetero XOR eval");
		CHECK(lifox_hetero_decode(key, eval, elen, dec, sizeof(dec),
					  &dlen) == 0, "Hetero XOR decode");
		ok = 1;
		for (size_t i = 0; i < 200; i++)
			if (dec[i] != (uint8_t)(pt[i] ^ m2[i]))
				ok = 0;
		CHECK(ok, "Hetero XOR homomorphism");
	}

	/* 4. eval scale (ADD domain only) */
	{
		uint8_t m[128];
		int ok = 1;

		for (size_t i = 0; i < sizeof(m); i++)
			m[i] = (uint8_t)(i + 1);
		CHECK(lifox_hetero_encode(key, nonce, m, sizeof(m),
					  LIFOX_HETERO_ADD_ALL, payload,
					  sizeof(payload), &plen) == 0,
		      "Scale encode");
		CHECK(lifox_hetero_eval_scale(payload, plen, 3, eval,
					      sizeof(eval), &elen) == 0,
		      "Scale eval");
		CHECK(lifox_hetero_decode(key, eval, elen, dec, sizeof(dec),
					  &dlen) == 0, "Scale decode");
		for (size_t j = 0; j < sizeof(m) / 8; j++) {
			uint64_t a, z;

			memcpy(&a, m + j * 8, 8);
			memcpy(&z, dec + j * 8, 8);
			if (z != a * 3)
				ok = 0;
		}
		CHECK(ok, "Scale additive homomorphism");
	}

	/* 5. Generic envelope + fingerprint */
	{
		uint8_t fp_out[8];
		size_t glen = 0;

		CHECK(lifox_generic_encrypt(LIFOX_ALG_AEAD, key, nonce,
					    (const uint8_t *)"hdr", 3, pt, 100,
					    ct, sizeof(ct), &glen, fp) == 0,
		      "Generic AEAD encrypt");
		CHECK(lifox_generic_decrypt(key, (const uint8_t *)"hdr", 3, ct,
					    glen, dec, sizeof(dec), &dlen,
					    fp_out) == 0 && dlen == 100,
		      "Generic auto-decrypt AEAD");
		CHECK(memcmp(fp, fp_out, 8) == 0, "Generic fingerprint");

		CHECK(lifox_generic_encrypt(LIFOX_ALG_HETERO, key, nonce,
					    (const uint8_t *)"hdr", 3, pt, 100,
					    ct, sizeof(ct), &glen, NULL) == 0,
		      "Generic hetero encrypt");
		CHECK(lifox_generic_decrypt(key, (const uint8_t *)"hdr", 3, ct,
					    glen, dec, sizeof(dec), &dlen,
					    NULL) == 0 && dlen == 100,
		      "Generic auto-decrypt hetero");
	}

	/* 6. Signature */
	CHECK(lifox_sig_keypair(pk, sk) == 0, "Sig keypair");
	CHECK(lifox_sig_sign(sk, 0, (const uint8_t *)"msg0", 4, sig,
			     sizeof(sig), &siglen, 1) == 0, "Sig sign fp");
	CHECK(lifox_sig_verify(pk, (const uint8_t *)"msg0", 4, sig, siglen,
			       &wf) == 0 && wf == 1, "Sig verify fp");
	CHECK(lifox_sig_sign(sk, 1, (const uint8_t *)"msg1", 4, sig,
			     sizeof(sig), &siglen, 0) == 0, "Sig sign no-fp");
	CHECK(lifox_sig_verify(pk, (const uint8_t *)"msg1", 4, sig, siglen,
			       &wf) == 0 && wf == 0, "Sig verify no-fp");
	CHECK(lifox_sig_verify(pk, (const uint8_t *)"msgX", 4, sig, siglen,
			       &wf) != 0, "Sig tamper rejected");

	/* 7. Integrity public + damage localization */
	{
		uint8_t data[1024];

		for (size_t i = 0; i < sizeof(data); i++)
			data[i] = (uint8_t)(i * 31 + 7);
		CHECK(lifox_integrity_public_digest(data, sizeof(data), 64,
						    &dig) == 0,
		      "Integrity public digest");
		CHECK(lifox_integrity_public_verify(data, sizeof(data), &dig,
						    NULL) == 0,
		      "Integrity public verify");
		data[300] ^= 0xff;
		rc = lifox_integrity_public_verify(data, sizeof(data), &dig,
						   &off);
		CHECK(rc == -2 && off == 256, "Integrity damage localization");
		data[300] ^= 0xff;
	}

	/* 8. Integrity keyed MAC */
	CHECK(lifox_integrity_mac(key, pt, 200, mac) == 0, "Integrity MAC");
	CHECK(lifox_integrity_mac_verify(key, pt, 200, mac) == 0,
	      "Integrity MAC verify");
	pt[0] ^= 1;
	CHECK(lifox_integrity_mac_verify(key, pt, 200, mac) == -2,
	      "Integrity MAC tamper");
	pt[0] ^= 1;

	/* 9. File encrypt/decrypt */
	{
		const char *in = "lifox_test_in.bin";
		const char *encf = "lifox_test_enc.bin";
		const char *outf = "lifox_test_out.bin";
		FILE *f = fopen(in, "wb");
		size_t n = 0;

		if (f) {
			n = fwrite(pt, 1, 200, f);
			fclose(f);
		}
		CHECK(n == 200, "File write input");
		CHECK(lifox_file_encrypt(key, nonce, NULL, 0, in, encf,
					 LIFOX_ALG_HETERO, fp) == 0,
		      "File encrypt");
		CHECK(lifox_file_decrypt(key, NULL, 0, encf, outf) == 0,
		      "File decrypt");
		f = fopen(outf, "rb");
		if (f) {
			n = fread(dec, 1, sizeof(dec), f);
			fclose(f);
		} else {
			n = 0;
		}
		CHECK(n == 200 && memcmp(dec, pt, 200) == 0,
		      "File roundtrip");
		remove(in);
		remove(encf);
		remove(outf);
	}

	/* 10. String */
	{
		const char *s = "Lifox 异态加密：A+B 与 A xor B 共存。";
		char back[256];
		size_t blen = 0;

		CHECK(lifox_string_encrypt(key, nonce, NULL, 0, s, ct,
					   sizeof(ct), &dlen,
					   LIFOX_ALG_AEAD) == 0,
		      "String encrypt");
		CHECK(lifox_string_decrypt(key, NULL, 0, ct, dlen, back,
					   sizeof(back), &blen) == 0 &&
		      strcmp(back, s) == 0, "String roundtrip");
	}

	/* 11. Stream */
	{
		mem_reader rd = { pt, 200, 0 };
		mem_writer wr = { ct, sizeof(ct), 0 };
		lifox_stream src = { mem_read, NULL, &rd };
		lifox_stream dst = { NULL, mem_write, &wr };
		uint8_t back[256];

		CHECK(lifox_stream_encrypt(key, nonce, NULL, 0, &src, &dst,
					   LIFOX_ALG_AEAD, fp) == 0,
		      "Stream encrypt");
		rd.buf = ct;
		rd.len = wr.len;
		rd.pos = 0;
		wr.buf = back;
		wr.cap = sizeof(back);
		wr.len = 0;
		CHECK(lifox_stream_decrypt(key, NULL, 0, &src, &dst) == 0 &&
		      wr.len == 200 && memcmp(back, pt, 200) == 0,
		      "Stream roundtrip");
	}

	/* 12. PFR health */
	{
		uint8_t buf[4096];

		CHECK(lifox_rng_bytes(buf, sizeof(buf)) == 0, "PFR sample");
		CHECK(lifox_pfr_health(buf, sizeof(buf)) == 0, "PFR random pass");
		memset(buf, 0, sizeof(buf));
		CHECK(lifox_pfr_health(buf, sizeof(buf)) != 0,
		      "PFR structured fail");
	}

	/* 13. GF(2) inverse */
	{
		lifox_gf2m a, inv, prod;

		CHECK(lifox_gf2m_random(&a) == 0, "GF2 random");
		CHECK(lifox_gf2m_inv(&a, &inv) == 0, "GF2 inverse");
		CHECK(lifox_gf2m_mul(&a, &inv, &prod) == 0, "GF2 multiply");
		{
			int ok = 1;

			for (unsigned i = 0; i < 64; i++) {
				if (lifox_gf2m_apply(&prod, 1ULL << i) != (1ULL << i))
					ok = 0;
			}
			CHECK(ok, "GF2 A*A^-1=I");
		}
	}

	/* 14. Tiler aperiodicity */
	{
		lifox_tiler t;
		int periodic = 0;

		lifox_tiler_init(&t, key);
		for (uint32_t p = 1; p < 256 && !periodic; p++) {
			uint32_t i;

			for (i = 0; i < 512; i++) {
				if (lifox_tiler_bit(&t, i) != lifox_tiler_bit(&t, i + p))
					break;
			}
			if (i == 512)
				periodic = 1;
		}
		CHECK(!periodic, "Tiler no short period");
		CHECK(lifox_tiler_bit(&t, 7) == lifox_tiler_bit(&t, 7),
		      "Tiler deterministic");
	}

	/* 15. Cluster */
	{
		lifox_cluster c1, c2;
		uint8_t d1[32], d2[32];

		lifox_cluster_init(&c1, key);
		lifox_cluster_init(&c2, key);
		lifox_cluster_mutate(&c1, 5);
		lifox_cluster_mutate(&c2, 5);
		lifox_cluster_derive(&c1, d1);
		lifox_cluster_derive(&c2, d2);
		CHECK(memcmp(d1, d2, 32) == 0, "Cluster deterministic");
		lifox_cluster_init(&c2, pt);
		lifox_cluster_mutate(&c2, 5);
		lifox_cluster_derive(&c2, d2);
		CHECK(memcmp(d1, d2, 32) != 0, "Cluster seed separation");
	}

	/* 16. Subset sampling */
	{
		uint32_t sub[16];
		int n = lifox_sample_subset(100, 10, key, sub, 16);
		int ok = (n == 10);

		for (int i = 0; i < n && ok; i++) {
			if (sub[i] >= 100)
				ok = 0;
			if (i && sub[i] <= sub[i - 1])
				ok = 0;
		}
		CHECK(ok, "Subset sampling");
	}

	/* 17. TC hash */
	{
		uint8_t h1[32], h2[32];
		uint8_t dom[16];

		memset(dom, 1, sizeof(dom));
		lifox_tc_hash(pt, 200, dom, h1);
		lifox_tc_hash(pt, 200, dom, h2);
		CHECK(memcmp(h1, h2, 32) == 0, "TC hash deterministic");
		dom[0] ^= 1;
		lifox_tc_hash(pt, 200, dom, h2);
		CHECK(memcmp(h1, h2, 32) != 0, "TC hash domain separation");
	}

	printf("%s\n", failures ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
	hexdump("tag=", tag, 16);
	return failures ? 1 : 0;
}

