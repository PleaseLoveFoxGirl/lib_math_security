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

typedef struct {
	const uint8_t *in;
	uint8_t *out;
	size_t inlen, pos, outcap;
	size_t short_io, fail_after;
} memctx;

static int mem_read(void *v, uint8_t *buf, size_t len)
{
	memctx *m = (memctx *)v;
	size_t n;
	if (m->pos >= m->inlen)
		return 0;
	n = m->inlen - m->pos;
	if (n > len) n = len;
	if (m->short_io && n > m->short_io) n = m->short_io;
	memcpy(buf, m->in + m->pos, n); m->pos += n;
	return (int)n;
}

static int mem_write(void *v, const uint8_t *buf, size_t len)
{
	memctx *m = (memctx *)v;
	if (m->fail_after && m->pos >= m->fail_after)
		return -1;
	if (m->fail_after && len > m->fail_after - m->pos)
		len = m->fail_after - m->pos;
	if (len > m->outcap - m->pos)
		return -1;
	memcpy(m->out + m->pos, buf, len); m->pos += len;
	return (int)len;
}

static int bad_read(void *ctx, uint8_t *buf, size_t len)
{
	(void)ctx; (void)buf;
	return (int)len + 1;
}

static uint32_t rng_counter;
static int test_rng(void *out, size_t len)
{
	uint8_t key[32], block[64], nonce[12] = { 0 };
	uint8_t *dst = (uint8_t *)out;
	size_t off = 0;
	memset(key, 0x42, sizeof(key));
	while (off < len) {
		size_t n = len - off < 64 ? len - off : 64, i;
		lifox_chacha20_block(key, rng_counter++, nonce, block);
		for (i = 0; i < n; i++) dst[off + i] = block[i];
		off += n;
	}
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

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
	       (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int decrypt_mem(const uint8_t key[32], const uint8_t *cipher,
		       size_t clen, uint8_t *plain, size_t pcap, size_t *plen)
{
	memctx src = { 0 }, dst = { 0 };
	lifox_stream s = { mem_read, NULL, &src };
	lifox_stream d = { NULL, mem_write, &dst };
	src.in = cipher; src.inlen = clen; src.short_io = 7;
	dst.out = plain; dst.outcap = pcap;
	if (lifox_stream_decrypt(key, (const uint8_t *)"ad", 2, &s, &d))
		return -1;
	*plen = dst.pos;
	return 0;
}

static int stream_case(uint8_t alg, size_t n, int attacks)
{
	uint8_t key[32], nonce[24], *plain, *cipher, *dec, *bad;
	memctx src = { 0 }, dst = { 0 };
	lifox_stream s = { mem_read, NULL, &src }, d = { NULL, mem_write, &dst };
	size_t frames = n / LIFOX_STREAM_CHUNK + 2, ccap = frames * 40000;
	size_t dn = 0, a, b, c;
	int rc;

	pattern(key, sizeof(key), 71); pattern(nonce, sizeof(nonce), 73);
	plain = malloc(n ? n : 1); cipher = malloc(ccap);
	dec = malloc(n + 1); bad = malloc(ccap);
	CHECK(plain && cipher && dec && bad);
	pattern(plain, n, (uint32_t)n + 3);
	src.in = plain; src.inlen = n; src.short_io = 13;
	dst.out = cipher; dst.outcap = ccap;
	rc = lifox_stream_encrypt(key, nonce, (const uint8_t *)"ad", 2,
		&s, &d, alg, NULL);
	if (rc) printf("stream encrypt alg=%d n=%zu rc=%d\n", alg, n, rc);
	CHECK(rc == 0);
	CHECK(decrypt_mem(key, cipher, dst.pos, dec, n + 1, &dn) == 0);
	CHECK(dn == n && (n == 0 || memcmp(plain, dec, n) == 0));
	if (attacks) {
		memcpy(bad, cipher, dst.pos); bad[dst.pos / 2] ^= 1;
		CHECK(decrypt_mem(key, bad, dst.pos, dec, n + 1, &dn) != 0);
		CHECK(decrypt_mem(key, cipher, dst.pos - 1, dec, n + 1, &dn) != 0);
		memcpy(bad, cipher, dst.pos); bad[dst.pos] = 0;
		CHECK(decrypt_mem(key, bad, dst.pos + 1, dec, n + 1, &dn) != 0);
		if (n > LIFOX_STREAM_CHUNK) {
			a = get32(cipher); b = 8 + a;
			CHECK(b + 8 <= dst.pos);
			c = get32(cipher + b);
			CHECK(b + 8 + c <= dst.pos && a <= ccap && c <= ccap);
			memcpy(bad, cipher + b, 8 + c);
			memcpy(bad + 8 + c, cipher, 8 + a);
			memcpy(bad + 16 + a + c, cipher + b + 8 + c,
				dst.pos - (b + 8 + c));
			CHECK(decrypt_mem(key, bad, dst.pos, dec, n + 1, &dn) != 0);
		}
	}
	free(plain); free(cipher); free(dec); free(bad);
	return 0;
}

static int test_streams(void)
{
	static const size_t aead_sizes[] = {
		0,1,LIFOX_STREAM_CHUNK - 1,LIFOX_STREAM_CHUNK,
		LIFOX_STREAM_CHUNK + 1,2 * LIFOX_STREAM_CHUNK + 17,
		10 * LIFOX_STREAM_CHUNK + 7
	};
	static const size_t hetero_sizes[] = {
		0,1,LIFOX_STREAM_CHUNK,LIFOX_STREAM_CHUNK + 1,2 * LIFOX_STREAM_CHUNK + 17
	};
	uint8_t key[32] = { 0 }, cipher[50000], plain[100];
	memctx src = { 0 }, dst = { 0 };
	lifox_stream s, d;
	size_t i;

	for (i = 0; i < sizeof(aead_sizes) / sizeof(aead_sizes[0]); i++)
		CHECK(stream_case(LIFOX_ALG_AEAD, aead_sizes[i], 1) == 0);
	for (i = 0; i < sizeof(hetero_sizes) / sizeof(hetero_sizes[0]); i++)
		CHECK(stream_case(LIFOX_ALG_HETERO, hetero_sizes[i], 1) == 0);

	src.in = (const uint8_t *)"hello"; src.inlen = 5;
	dst.out = cipher; dst.outcap = sizeof(cipher); dst.fail_after = 10;
	s.read = mem_read; s.write = NULL; s.ctx = &src;
	d.read = NULL; d.write = mem_write; d.ctx = &dst;
	CHECK(lifox_stream_encrypt(key, NULL, NULL, 0, &s, &d, LIFOX_ALG_AEAD, NULL) == LIFOX_ERR_IO);
	s.read = bad_read; s.ctx = &src; dst.pos = 0; dst.fail_after = 0;
	CHECK(lifox_stream_encrypt(key, NULL, NULL, 0, &s, &d, LIFOX_ALG_AEAD, NULL) == LIFOX_ERR_IO);
	(void)plain;
	return 0;
}

static int make_file(const char *path, size_t n, uint32_t seed)
{
	FILE *f = fopen(path, "wb");
	uint8_t buf[8192];
	size_t off = 0;
	uint32_t x = seed ? seed : 1;
	if (!f) return -1;
	while (off < n) {
		size_t take = n - off, i;
		if (take > sizeof(buf)) take = sizeof(buf);
		for (i = 0; i < take; i++) {
			x ^= x << 13; x ^= x >> 17; x ^= x << 5;
			buf[i] = (uint8_t)(x >> 16);
		}
		if (fwrite(buf, 1, take, f) != take) { fclose(f); return -1; }
		off += take;
	}
	return fclose(f) ? -1 : 0;
}

static int files_equal(const char *a, const char *b)
{
	FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
	uint8_t ba[8192], bb[8192];
	size_t na, nb;
	int ok = 1;
	if (!fa || !fb) { if (fa) fclose(fa); if (fb) fclose(fb); return 0; }
	do {
		na = fread(ba, 1, sizeof(ba), fa); nb = fread(bb, 1, sizeof(bb), fb);
		if (na != nb || memcmp(ba, bb, na)) { ok = 0; break; }
	} while (na);
	if (ferror(fa) || ferror(fb)) ok = 0;
	fclose(fa); fclose(fb); return ok;
}

static int test_files(void)
{
	const size_t large = 16u * 1024u * 1024u + 12345u;
	uint8_t key[32], nonce[24];
	const char *raw = "io-large.raw", *enc = "io-large.enc", *dec = "io-large.dec";
	FILE *f;
	uint8_t sentinel[32], readback[32];
	size_t n;

	pattern(key, sizeof(key), 91); pattern(nonce, sizeof(nonce), 93);
	CHECK(make_file(raw, large, 95) == 0);
	CHECK(lifox_file_encrypt(key, nonce, (const uint8_t *)"file", 4,
		raw, enc, LIFOX_ALG_AEAD, NULL) == 0);
	CHECK(lifox_file_decrypt(key, (const uint8_t *)"file", 4, enc, dec) == 0);
	CHECK(files_equal(raw, dec));
	remove(raw); remove(enc); remove(dec);

	CHECK(make_file(raw, 300, 97) == 0);
	CHECK(lifox_file_encrypt(key, NULL, NULL, 0, raw, enc, LIFOX_ALG_HETERO, NULL) == 0);
	CHECK(lifox_file_decrypt(key, NULL, 0, enc, dec) == 0);
	CHECK(files_equal(raw, dec));

	/* A failed decrypt must preserve an existing destination. */
	memcpy(sentinel, "existing-output-must-survive", 29);
	f = fopen("io-sentinel", "wb"); CHECK(f != NULL);
	CHECK(fwrite(sentinel, 1, 29, f) == 29 && fclose(f) == 0);
	f = fopen(enc, "r+b"); CHECK(f != NULL);
	CHECK(fseek(f, 50, SEEK_SET) == 0);
	{
		int c = fgetc(f); CHECK(c >= 0);
		CHECK(fseek(f, 50, SEEK_SET) == 0); fputc(c ^ 1, f);
	}
	CHECK(fclose(f) == 0);
	CHECK(lifox_file_decrypt(key, NULL, 0, enc, "io-sentinel") != 0);
	f = fopen("io-sentinel", "rb"); CHECK(f != NULL);
	n = fread(readback, 1, 29, f); fclose(f);
	CHECK(n == 29 && memcmp(readback, sentinel, 29) == 0);

	/* Same input/output path is safe because output is temporary. */
	CHECK(make_file("io-inplace", 4097, 101) == 0);
	CHECK(make_file("io-inplace-ref", 4097, 101) == 0);
	CHECK(lifox_file_encrypt(key, nonce, NULL, 0, "io-inplace", "io-inplace",
		LIFOX_ALG_AEAD, NULL) == 0);
	CHECK(lifox_file_decrypt(key, NULL, 0, "io-inplace", "io-inplace") == 0);
	CHECK(files_equal("io-inplace", "io-inplace-ref"));
	remove("io-inplace"); remove("io-inplace-ref");
	remove(raw); remove(enc); remove(dec); remove("io-sentinel");
	return 0;
}

int main(void)
{
	lifox_math_set_rng(test_rng);
	RUN(test_streams);
	RUN(test_files);
	printf("IO_RESULT failures=%d\n", failures);
	return failures ? 1 : 0;
}
