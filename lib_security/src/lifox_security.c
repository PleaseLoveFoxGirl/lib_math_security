/* SPDX-License-Identifier: GPL-2.0-only */
/* Lifox portable security core: AEAD, heteromorphic envelope, signatures,
 * integrity and stream/file/string adapters.  Freestanding friendly. */
#include "../include/lifox_security.h"

#if !defined(LIFOX_FREESTANDING) && !defined(LIFOX_KERNEL)
#include <stdio.h>
#include <string.h>
#endif

#define LFX_HETERO_MAGIC 0x4858464cu /* "LFXH" little endian */
#define LFX_GENERIC_MAGIC 0x4758464cu /* "LFXG" little endian */
#define LFX_MAX_IO (16u * 1024u * 1024u)

static void s_copy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;

	while (n--)
		*d++ = *s++;
}

static void s_zero(void *dst, size_t n)
{
	uint8_t *d = (uint8_t *)dst;

	while (n--)
		*d++ = 0;
}

static uint32_t s_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t s_le64(const uint8_t *p)
{
	return (uint64_t)s_le32(p) | ((uint64_t)s_le32(p + 4) << 32);
}

static void s_put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void s_put64(uint8_t *p, uint64_t v)
{
	s_put32(p, (uint32_t)v);
	s_put32(p + 4, (uint32_t)(v >> 32));
}

/* ---------------- Allocator ---------------- */
#ifdef LIFOX_KERNEL
#include <linux/slab.h>
static void *default_alloc(size_t n) { return kmalloc(n ? n : 1, GFP_ATOMIC); }
static void default_free(void *p) { kfree(p); }
#elif !defined(LIFOX_FREESTANDING)
#include <stdlib.h>
static void *default_alloc(size_t n) { return malloc(n ? n : 1); }
static void default_free(void *p) { free(p); }
#else
static void *default_alloc(size_t n) { (void)n; return NULL; }
static void default_free(void *p) { (void)p; }
#endif
static lifox_alloc_fn lfx_alloc = default_alloc;
static lifox_free_fn lfx_free = default_free;

void lifox_security_set_allocator(lifox_alloc_fn a, lifox_free_fn f)
{
	lfx_alloc = a ? a : default_alloc;
	lfx_free = f ? f : default_free;
}

void *lifox_alloc(size_t n)
{
	return lfx_alloc ? lfx_alloc(n) : NULL;
}

void lifox_free(void *p)
{
	if (lfx_free)
		lfx_free(p);
}

/* Derive the RFC 8439 12-byte nonce from the 24-byte caller nonce. */
static void nonce12(const uint8_t nonce[24], uint8_t out[12])
{
	uint8_t h[32];

	lifox_sha256(nonce, 24, h);
	s_copy(out, h, 12);
	lifox_secure_zero(h, sizeof(h));
}

/* ---------------- Poly1305 ---------------- */
typedef struct {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
} poly1305_state;

static void poly1305_init(poly1305_state *st, const uint8_t key[32])
{
	st->r[0] = (s_le32(key + 0)) & 0x3ffffffu;
	st->r[1] = (s_le32(key + 3) >> 2) & 0x3ffff03u;
	st->r[2] = (s_le32(key + 6) >> 4) & 0x3ffc0ffu;
	st->r[3] = (s_le32(key + 9) >> 6) & 0x3f03fffu;
	st->r[4] = (s_le32(key + 12) >> 8) & 0x00fffffu;
	st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
	st->pad[0] = s_le32(key + 16);
	st->pad[1] = s_le32(key + 20);
	st->pad[2] = s_le32(key + 24);
	st->pad[3] = s_le32(key + 28);
}

static void poly1305_blocks(poly1305_state *st, const uint8_t *m, size_t bytes,
			    int add_one)
{
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2];
	uint32_t h3 = st->h[3], h4 = st->h[4];
	uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2];
	uint32_t r3 = st->r[3], r4 = st->r[4];

	while (bytes >= 16) {
		uint64_t d0, d1, d2, d3, d4;
		uint32_t c;

		h0 += (s_le32(m + 0)) & 0x3ffffffu;
		h1 += (s_le32(m + 3) >> 2) & 0x3ffffffu;
		h2 += (s_le32(m + 6) >> 4) & 0x3ffffffu;
		h3 += (s_le32(m + 9) >> 6) & 0x3ffffffu;
		h4 += (s_le32(m + 12) >> 8);
		if (add_one)
			h4 += 1u << 24;

		d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * (r4 * 5) +
		     (uint64_t)h2 * (r3 * 5) + (uint64_t)h3 * (r2 * 5) +
		     (uint64_t)h4 * (r1 * 5);
		d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 +
		     (uint64_t)h2 * (r4 * 5) + (uint64_t)h3 * (r3 * 5) +
		     (uint64_t)h4 * (r2 * 5);
		d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 +
		     (uint64_t)h2 * r0 + (uint64_t)h3 * (r4 * 5) +
		     (uint64_t)h4 * (r3 * 5);
		d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 +
		     (uint64_t)h2 * r1 + (uint64_t)h3 * r0 +
		     (uint64_t)h4 * (r4 * 5);
		d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 +
		     (uint64_t)h2 * r2 + (uint64_t)h3 * r1 +
		     (uint64_t)h4 * r0;

		c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
		d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
		d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
		d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
		d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
		h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

		m += 16;
		bytes -= 16;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2;
	st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_mac(const uint8_t key[32], const uint8_t *msg,
			 size_t len, uint8_t tag[16])
{
	poly1305_state st;
	uint8_t block[16];
	uint32_t h0, h1, h2, h3, h4, c, g0, g1, g2, g3, g4, mask;
	uint32_t s0, s1, s2, s3;

	poly1305_init(&st, key);
	poly1305_blocks(&st, msg, len & ~(size_t)15, 1);
	if (len & 15) {
		size_t rem = len & 15;

		s_zero(block, sizeof(block));
		s_copy(block, msg + (len & ~(size_t)15), rem);
		block[rem] = 1;
		poly1305_blocks(&st, block, 16, 0);
	}

	h0 = st.h[0]; h1 = st.h[1]; h2 = st.h[2]; h3 = st.h[3]; h4 = st.h[4];

	c = h1 >> 26; h1 &= 0x3ffffffu;
	h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
	h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
	h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
	h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

	g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
	g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
	g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
	g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
	g4 = h4 + c - (1u << 26);

	mask = (g4 >> 31) - 1u;
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 &= mask; h1 &= mask; h2 &= mask; h3 &= mask; h4 &= mask;
	h0 |= g0; h1 |= g1; h2 |= g2; h3 |= g3; h4 |= g4;

	s0 = s_le32(key + 16);
	s1 = s_le32(key + 20);
	s2 = s_le32(key + 24);
	s3 = s_le32(key + 28);

	h0 += s0 & 0x3ffffffu; c = h0 >> 26; h0 &= 0x3ffffffu;
	h1 += ((s0 >> 26) | (s1 << 6)) & 0x3ffffffu; h1 += c;
	c = h1 >> 26; h1 &= 0x3ffffffu;
	h2 += ((s1 >> 20) | (s2 << 12)) & 0x3ffffffu; h2 += c;
	c = h2 >> 26; h2 &= 0x3ffffffu;
	h3 += ((s2 >> 14) | (s3 << 18)) & 0x3ffffffu; h3 += c;
	c = h3 >> 26; h3 &= 0x3ffffffu;
	h4 += ((s3 >> 8)) & 0x3ffffffu; h4 += c;
	c = h4 >> 26; h4 &= 0x3ffffffu;
	h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

	h0 = (h0 | (h1 << 26)) & 0xffffffffu;
	h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
	h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
	h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

	s_put32(tag + 0, h0);
	s_put32(tag + 4, h1);
	s_put32(tag + 8, h2);
	s_put32(tag + 12, h3);

	lifox_secure_zero(&st, sizeof(st));
	lifox_secure_zero(block, sizeof(block));
}

/* ---------------- AEAD ---------------- */
static void pad16(uint8_t *buf, size_t *len)
{
	while (*len & 15)
		buf[(*len)++] = 0;
}

int lifox_aead_encrypt(const uint8_t key[32], const uint8_t nonce[24],
		       const uint8_t *ad, size_t adlen,
		       const uint8_t *pt, size_t ptlen,
		       uint8_t *ct, uint8_t tag[16])
{
	uint8_t n12[12], otk[32], block[64], *mac;
	size_t maclen = 0;

	if (!key || !nonce || (!ad && adlen) || (!pt && ptlen) || !ct || !tag)
		return -1;
	mac = (uint8_t *)lifox_alloc(adlen + ptlen + 48);
	if (!mac)
		return -1;
	nonce12(nonce, n12);
	lifox_chacha20_block(key, 0, n12, block);
	s_copy(otk, block, 32);
	lifox_chacha20_xor(key, 1, n12, pt, ct, ptlen);

	s_copy(mac, ad, adlen);
	maclen = adlen;
	pad16(mac, &maclen);
	s_copy(mac + maclen, ct, ptlen);
	maclen += ptlen;
	pad16(mac, &maclen);
	s_put64(mac + maclen, adlen);
	maclen += 8;
	s_put64(mac + maclen, ptlen);
	maclen += 8;

	poly1305_mac(otk, mac, maclen, tag);
	lifox_secure_zero(otk, sizeof(otk));
	lifox_secure_zero(block, sizeof(block));
	lifox_secure_zero(mac, maclen);
	lifox_free(mac);
	return 0;
}

int lifox_aead_decrypt(const uint8_t key[32], const uint8_t nonce[24],
		       const uint8_t *ad, size_t adlen,
		       const uint8_t *ct, size_t ctlen,
		       const uint8_t tag[16], uint8_t *pt)
{
	uint8_t n12[12], otk[32], block[64], *mac, expect[16];
	size_t maclen = 0;
	int ret;

	if (!key || !nonce || (!ad && adlen) || (!ct && ctlen) || !tag || !pt)
		return -1;
	mac = (uint8_t *)lifox_alloc(adlen + ctlen + 48);
	if (!mac)
		return -1;
	nonce12(nonce, n12);
	lifox_chacha20_block(key, 0, n12, block);
	s_copy(otk, block, 32);

	s_copy(mac, ad, adlen);
	maclen = adlen;
	pad16(mac, &maclen);
	s_copy(mac + maclen, ct, ctlen);
	maclen += ctlen;
	pad16(mac, &maclen);
	s_put64(mac + maclen, adlen);
	maclen += 8;
	s_put64(mac + maclen, ctlen);
	maclen += 8;

	poly1305_mac(otk, mac, maclen, expect);
	ret = lifox_consttime_compare(expect, tag, 16) ? -2 : 0;
	if (!ret)
		lifox_chacha20_xor(key, 1, n12, ct, pt, ctlen);
	lifox_secure_zero(otk, sizeof(otk));
	lifox_secure_zero(block, sizeof(block));
	lifox_secure_zero(mac, maclen);
	lifox_free(mac);
	return ret;
}

/* ---------------- HMAC-SHA256 ---------------- */
void lifox_hmac_sha256(const uint8_t *key, size_t keylen,
		       const uint8_t *data, size_t len, uint8_t out[32])
{
	uint8_t k[64], pad[64], inner[32], cat[64 + 32];
	lifox_sha256_ctx c;
	unsigned i;

	s_zero(k, sizeof(k));
	if (keylen > 64)
		lifox_sha256(key, keylen, k);
	else
		s_copy(k, key, keylen);

	for (i = 0; i < 64; i++)
		pad[i] = k[i] ^ 0x36;
	lifox_sha256_init(&c);
	lifox_sha256_update(&c, pad, 64);
	lifox_sha256_update(&c, data, len);
	lifox_sha256_final(&c, inner);

	for (i = 0; i < 64; i++)
		pad[i] = k[i] ^ 0x5c;
	s_copy(cat, pad, 64);
	s_copy(cat + 64, inner, 32);
	lifox_sha256(cat, 96, out);

	lifox_secure_zero(k, sizeof(k));
	lifox_secure_zero(pad, sizeof(pad));
	lifox_secure_zero(inner, sizeof(inner));
	lifox_secure_zero(cat, sizeof(cat));
}

/* ---------------- Heteromorphic payload ---------------- */
size_t lifox_hetero_payload_size(uint32_t blocks)
{
	if (blocks > LIFOX_HETERO_MAX_BLOCKS)
		return 0;
	return 40u + ((blocks + 7u) / 8u) + (size_t)blocks * 8u +
	       (size_t)blocks * 64u;
}

static void hetero_keystream(const uint8_t key[32], const uint8_t n12[12],
			     uint32_t block, uint8_t out[64])
{
	lifox_chacha20_block(key, 0x1000u + block, n12, out);
}

static int hetero_parse(const uint8_t *p, size_t len, uint32_t *blocks,
			uint32_t *orig_len, uint32_t *mask_count,
			const uint8_t **nonce, const uint8_t **dom,
			const uint8_t **r, const uint8_t **ct)
{
	uint32_t b;
	size_t bitmap, total;

	if (!p || len < 40 || s_le32(p) != LFX_HETERO_MAGIC || p[4] != 1)
		return -1;
	b = (uint32_t)p[6] | ((uint32_t)p[7] << 8);
	if (!b || b > LIFOX_HETERO_MAX_BLOCKS)
		return -1;
	*orig_len = s_le32(p + 8);
	*mask_count = s_le32(p + 12);
	if (*orig_len > (size_t)b * 64u || !*mask_count)
		return -1;
	bitmap = (b + 7u) / 8u;
	total = 40u + bitmap + (size_t)b * 8u + (size_t)b * 64u;
	if (len != total)
		return -1;
	*blocks = b;
	*nonce = p + 16;
	*dom = p + 40;
	*r = p + 40 + bitmap;
	*ct = p + 40 + bitmap + (size_t)b * 8u;
	return 0;
}

int lifox_hetero_encode(const uint8_t key[32], const uint8_t nonce[24],
			const uint8_t *pt, size_t ptlen, uint32_t flags,
			uint8_t *payload, size_t cap, size_t *outlen)
{
	uint32_t blocks = (uint32_t)((ptlen + 63u) / 64u);
	uint8_t n12[12], seed[32], ks[64];
	lifox_tiler tiler;
	size_t need;
	unsigned i, j;

	if (!key || !nonce || (!pt && ptlen) || !payload || !outlen)
		return -1;
	if (!blocks)
		blocks = 1;
	need = lifox_hetero_payload_size(blocks);
	if (!need || need > cap)
		return -1;

	s_zero(payload, need);
	s_put32(payload, LFX_HETERO_MAGIC);
	payload[4] = 1;
	payload[5] = (uint8_t)(flags & 0xffu);
	payload[6] = (uint8_t)(blocks & 0xffu);
	payload[7] = (uint8_t)(blocks >> 8);
	s_put32(payload + 8, (uint32_t)ptlen);
	s_put32(payload + 12, 1);
	s_copy(payload + 16, nonce, 24);

	nonce12(nonce, n12);
	lifox_sha256(nonce, 24, seed);
	lifox_tiler_init(&tiler, seed);

	for (i = 0; i < blocks; i++) {
		uint32_t add = (flags & LIFOX_HETERO_ADD_ALL) ? 1u :
			       (flags & LIFOX_HETERO_XOR_ALL) ? 0u :
			       lifox_tiler_bit(&tiler, i);
		const uint8_t *in = pt + (size_t)i * 64u;
		size_t have = ptlen > (size_t)i * 64u ?
			      ptlen - (size_t)i * 64u : 0;
		uint8_t plain[64];
		uint8_t *rp = payload + 40u + (size_t)((blocks + 7u) / 8u) +
			      (size_t)i * 8u;
		uint8_t *cp = payload + 40u + (size_t)((blocks + 7u) / 8u) +
			      (size_t)blocks * 8u + (size_t)i * 64u;

		if (have > 64)
			have = 64;
		s_zero(plain, sizeof(plain));
		s_copy(plain, in, have);
		hetero_keystream(key, n12, i, ks);

		if (add) {
			payload[40u + (i >> 3)] |= (uint8_t)(1u << (i & 7u));
			if (lifox_rng_bytes(rp, 8))
				return -1;
			for (j = 0; j < 8; j++) {
				uint64_t m = s_le64(plain + j * 8);
				uint64_t k = s_le64(ks + j * 8);
				uint64_t rr = s_le64(rp);

				s_put64(cp + j * 8, m + k + rr);
			}
		} else {
			s_put64(rp, 1);	/* XOR key layers */
			for (j = 0; j < 64; j++)
				cp[j] = plain[j] ^ ks[j];
		}
	}
	lifox_secure_zero(seed, sizeof(seed));
	lifox_secure_zero(ks, sizeof(ks));
	*outlen = need;
	return 0;
}

int lifox_hetero_decode(const uint8_t key[32], const uint8_t *payload,
			size_t len, uint8_t *pt, size_t cap, size_t *ptlen)
{
	uint32_t blocks, orig_len, mask_count, i, j;
	const uint8_t *nonce, *dom, *r, *ct;
	uint8_t n12[12], seed[32], ks[64];
	lifox_tiler tiler;

	if (hetero_parse(payload, len, &blocks, &orig_len, &mask_count,
			 &nonce, &dom, &r, &ct))
		return -1;
	if (orig_len > cap)
		return -1;

	nonce12(nonce, n12);
	lifox_sha256(nonce, 24, seed);
	lifox_tiler_init(&tiler, seed);

	for (i = 0; i < blocks; i++) {
		uint32_t add = (dom[i >> 3] >> (i & 7u)) & 1u;
		const uint8_t *rp = r + (size_t)i * 8u;
		const uint8_t *cp = ct + (size_t)i * 64u;
		uint8_t out[64];

		hetero_keystream(key, n12, i, ks);
		if (add) {
			for (j = 0; j < 8; j++) {
				uint64_t c = s_le64(cp + j * 8);
				uint64_t k = s_le64(ks + j * 8);
				uint64_t rr = s_le64(rp);

				s_put64(out + j * 8, c - (uint64_t)mask_count * k - rr);
			}
		} else {
			/* r holds the XOR key-layer count; odd means still keyed */
			if (s_le64(rp) & 1u) {
				for (j = 0; j < 64; j++)
					out[j] = cp[j] ^ ks[j];
			} else {
				s_copy(out, cp, 64);
			}
		}
		if ((size_t)i * 64u < orig_len) {
			size_t have = orig_len - (size_t)i * 64u;

			if (have > 64)
				have = 64;
			s_copy(pt + (size_t)i * 64u, out, have);
		}
	}
	lifox_secure_zero(seed, sizeof(seed));
	lifox_secure_zero(ks, sizeof(ks));
	*ptlen = orig_len;
	return 0;
}

int lifox_hetero_eval_add(const uint8_t *a, size_t alen,
			  const uint8_t *b, size_t blen,
			  uint8_t *out, size_t cap, size_t *outlen)
{
	uint32_t ba, bb, oa, ob, ma, mb, i, j;
	const uint8_t *na, *da, *ra, *ca;
	const uint8_t *nb, *db, *rb, *cb;

	if (hetero_parse(a, alen, &ba, &oa, &ma, &na, &da, &ra, &ca))
		return -1;
	if (hetero_parse(b, blen, &bb, &ob, &mb, &nb, &db, &rb, &cb))
		return -1;
	if (ba != bb || oa != ob || alen != blen)
		return -1;
	if (lifox_consttime_compare(na, nb, 24) ||
	    lifox_consttime_compare(da, db, (ba + 7) / 8))
		return -1;
	if (alen > cap)
		return -1;

	s_copy(out, a, alen);
	s_put32(out + 12, ma + mb);
	{
		size_t bitmap = (ba + 7u) / 8u;
		uint8_t *ro = out + 40u + bitmap;
		uint8_t *co = out + 40u + bitmap + (size_t)ba * 8u;

		for (i = 0; i < ba; i++) {
			uint32_t add = (da[i >> 3] >> (i & 7u)) & 1u;
			const uint8_t *rb_i = rb + (size_t)i * 8u;
			const uint8_t *ca_i = ca + (size_t)i * 64u;
			const uint8_t *cb_i = cb + (size_t)i * 64u;
			uint8_t *ro_i = ro + (size_t)i * 8u;
			uint8_t *co_i = co + (size_t)i * 64u;

			if (add) {
				/* r is one word per block; ct is eight words */
				s_put64(ro_i, s_le64(ro_i) + s_le64(rb_i));
				for (j = 0; j < 8; j++)
					s_put64(co_i + j * 8,
						s_le64(ca_i + j * 8) +
						s_le64(cb_i + j * 8));
			} else {
				s_put64(ro_i, s_le64(ro_i) + s_le64(rb_i));
				for (j = 0; j < 64; j++)
					co_i[j] = ca_i[j] ^ cb_i[j];
			}
		}
	}
	*outlen = alen;
	return 0;
}

int lifox_hetero_eval_scale(const uint8_t *a, size_t alen, uint64_t scalar,
			    uint8_t *out, size_t cap, size_t *outlen)
{
	uint32_t ba, oa, ma, i, j;
	const uint8_t *na, *da, *ra, *ca;

	if (hetero_parse(a, alen, &ba, &oa, &ma, &na, &da, &ra, &ca))
		return -1;
	if (alen > cap)
		return -1;
	s_copy(out, a, alen);
	s_put32(out + 12, (uint32_t)(ma * scalar));
	{
		size_t bitmap = (ba + 7u) / 8u;
		uint8_t *ro = out + 40u + bitmap;
		uint8_t *co = out + 40u + bitmap + (size_t)ba * 8u;

		for (i = 0; i < ba; i++) {
			uint32_t add = (da[i >> 3] >> (i & 7u)) & 1u;
			uint8_t *ro_i = ro + (size_t)i * 8u;
			uint8_t *co_i = co + (size_t)i * 64u;

			if (!add) {
				if (scalar != 1)
					return -1;
				continue;
			}
			s_put64(ro_i, s_le64(ro_i) * scalar);
			for (j = 0; j < 8; j++)
				s_put64(co_i + j * 8, s_le64(co_i + j * 8) * scalar);
		}
	}
	*outlen = alen;
	return 0;
}
int lifox_hetero_seal(const uint8_t key[32], const uint8_t nonce[24],
		      const uint8_t *ad, size_t adlen,
		      const uint8_t *payload, size_t plen,
		      uint8_t *out, size_t cap, size_t *outlen)
{
	uint8_t n2[24];

	if (!out || !outlen || plen + 16 > cap)
		return -1;
	s_copy(n2, nonce, 24);
	n2[0] ^= 0x5a;
	n2[1] ^= 0xa5;
	if (lifox_aead_encrypt(key, n2, ad, adlen, payload, plen, out,
			       out + plen))
		return -1;
	*outlen = plen + 16;
	return 0;
}

int lifox_hetero_open(const uint8_t key[32], const uint8_t nonce[24],
		      const uint8_t *ad, size_t adlen,
		      const uint8_t *in, size_t inlen,
		      uint8_t *payload, size_t cap, size_t *plen)
{
	uint8_t n2[24];

	if (!in || inlen < 16 || inlen - 16 > cap)
		return -1;
	s_copy(n2, nonce, 24);
	n2[0] ^= 0x5a;
	n2[1] ^= 0xa5;
	if (lifox_aead_decrypt(key, n2, ad, adlen, in, inlen - 16,
			       in + inlen - 16, payload))
		return -2;
	*plen = inlen - 16;
	return 0;
}

int lifox_hetero_encrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const uint8_t *pt, size_t ptlen,
			 uint8_t *out, size_t cap, size_t *outlen)
{
	uint32_t blocks = (uint32_t)((ptlen + 63u) / 64u);
	size_t need, plen;

	if (!blocks)
		blocks = 1;
	need = lifox_hetero_payload_size(blocks);
	if (!need || need + 16 > cap)
		return -1;
	if (lifox_hetero_encode(key, nonce, pt, ptlen, 0, out + 16,
				cap - 16, &plen))
		return -1;
	if (lifox_hetero_seal(key, nonce, ad, adlen, out + 16, plen, out,
			      cap, outlen))
		return -1;
	return 0;
}

int lifox_hetero_decrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const uint8_t *in, size_t inlen,
			 uint8_t *pt, size_t cap, size_t *ptlen)
{
	uint8_t *payload;
	size_t plen = 0;
	int ret;

	if (!in || inlen < 16 || inlen - 16 > lifox_hetero_payload_size(LIFOX_HETERO_MAX_BLOCKS))
		return -1;
	payload = (uint8_t *)lifox_alloc(inlen - 16);
	if (!payload)
		return -1;
	ret = lifox_hetero_open(key, nonce, ad, adlen, in, inlen, payload,
				inlen - 16, &plen);
	if (!ret)
		ret = lifox_hetero_decode(key, payload, plen, pt, cap, ptlen);
	lifox_secure_zero(payload, inlen - 16);
	lifox_free(payload);
	return ret;
}

/* ---------------- Generic envelope ---------------- */
int lifox_generic_encrypt(uint8_t alg, const uint8_t key[32],
			  const uint8_t nonce[24],
			  const uint8_t *ad, size_t adlen,
			  const uint8_t *pt, size_t ptlen,
			  uint8_t *out, size_t cap, size_t *outlen,
			  const uint8_t *fingerprint)
{
	size_t body = 0;
	uint8_t flags = 0;

	if (!out || !outlen || cap < LIFOX_GENERIC_HEADER)
		return -1;
	if (fingerprint)
		flags |= LIFOX_FLAG_FINGERPRINT;

	s_zero(out, LIFOX_GENERIC_HEADER);
	s_put32(out, LFX_GENERIC_MAGIC);
	out[4] = 1;
	out[5] = alg;
	out[6] = flags;
	out[7] = 0;
	s_copy(out + 8, nonce, 24);
	if (fingerprint)
		s_copy(out + 48, fingerprint, 8);

	if (alg == LIFOX_ALG_AEAD) {
		if (cap - LIFOX_GENERIC_HEADER < ptlen)
			return -1;
		if (lifox_aead_encrypt(key, nonce, ad, adlen, pt, ptlen,
				       out + LIFOX_GENERIC_HEADER,
				       out + 32))
			return -1;
		body = ptlen;
	} else if (alg == LIFOX_ALG_HETERO) {
		size_t hl = 0;

		if (lifox_hetero_encrypt(key, nonce, ad, adlen, pt, ptlen,
					 out + LIFOX_GENERIC_HEADER,
					 cap - LIFOX_GENERIC_HEADER, &hl))
			return -1;
		s_copy(out + 32, out + LIFOX_GENERIC_HEADER + hl - 16, 16);
		body = hl;
	} else {
		return -1;
	}
	*outlen = LIFOX_GENERIC_HEADER + body;
	return 0;
}

int lifox_generic_decrypt(const uint8_t key[32],
			  const uint8_t *ad, size_t adlen,
			  const uint8_t *in, size_t inlen,
			  uint8_t *pt, size_t cap, size_t *ptlen,
			  uint8_t *fingerprint)
{
	uint8_t alg, flags;

	if (!in || inlen < LIFOX_GENERIC_HEADER || !pt || !ptlen)
		return -1;
	if (s_le32(in) != LFX_GENERIC_MAGIC || in[4] != 1)
		return -1;
	alg = in[5];
	flags = in[6];
	if (fingerprint) {
		if (!(flags & LIFOX_FLAG_FINGERPRINT))
			return -3;
		s_copy(fingerprint, in + 48, 8);
	}
	if (alg == LIFOX_ALG_AEAD) {
		int rc;

		if (inlen - LIFOX_GENERIC_HEADER > cap)
			return -1;
		rc = lifox_aead_decrypt(key, in + 8, ad, adlen,
					in + LIFOX_GENERIC_HEADER,
					inlen - LIFOX_GENERIC_HEADER,
					in + 32, pt);
		if (rc)
			return rc;
		*ptlen = inlen - LIFOX_GENERIC_HEADER;
		return 0;
	}
	if (alg == LIFOX_ALG_HETERO)
		return lifox_hetero_decrypt(key, in + 8, ad, adlen,
					    in + LIFOX_GENERIC_HEADER,
					    inlen - LIFOX_GENERIC_HEADER,
					    pt, cap, ptlen);
	return -1;
}

/* ---------------- WOTS+ + Merkle signature ---------------- */
#define LFX_WOTS_CHAINS 66
#define LFX_WOTS_STEPS 15
#define LFX_WOTS_PK (LFX_WOTS_CHAINS * 32)

static void wots_leaf_pk(const uint8_t seed[32], uint8_t pk[LFX_WOTS_PK])
{
	uint8_t in[33], v[32];
	unsigned i, j;

	s_copy(in, seed, 32);
	for (i = 0; i < LFX_WOTS_CHAINS; i++) {
		in[32] = (uint8_t)i;
		lifox_sha256(in, sizeof(in), v);
		for (j = 0; j < LFX_WOTS_STEPS; j++)
			lifox_sha256(v, 32, v);
		s_copy(pk + i * 32, v, 32);
	}
	lifox_secure_zero(in, sizeof(in));
	lifox_secure_zero(v, sizeof(v));
}

static unsigned wots_nibble(const uint8_t msg[32], unsigned i, unsigned csum)
{
	if (i < 64)
		return (i & 1u) ? (msg[i / 2] & 15u) : (msg[i / 2] >> 4);
	if (i == 64)
		return csum & 15u;
	return (csum >> 4) & 15u;
}

static unsigned wots_checksum(const uint8_t msg[32])
{
	unsigned i, csum = 0;

	for (i = 0; i < 64; i++)
		csum += wots_nibble(msg, i, 0);
	return csum;
}

static void wots_leaf_sign(const uint8_t seed[32], const uint8_t msg[32],
			   uint8_t sig[LFX_WOTS_PK])
{
	uint8_t in[33], v[32];
	unsigned i, j, nib, csum = wots_checksum(msg);

	s_copy(in, seed, 32);
	for (i = 0; i < LFX_WOTS_CHAINS; i++) {
		nib = wots_nibble(msg, i, csum);
		in[32] = (uint8_t)i;
		lifox_sha256(in, sizeof(in), v);
		for (j = 0; j < nib; j++)
			lifox_sha256(v, 32, v);
		s_copy(sig + i * 32, v, 32);
	}
	lifox_secure_zero(in, sizeof(in));
	lifox_secure_zero(v, sizeof(v));
}

static void wots_leaf_recover(const uint8_t msg[32],
			      const uint8_t sig[LFX_WOTS_PK],
			      uint8_t pk[LFX_WOTS_PK])
{
	unsigned i, j, nib, csum = wots_checksum(msg);

	for (i = 0; i < LFX_WOTS_CHAINS; i++) {
		nib = wots_nibble(msg, i, csum);
		s_copy(pk + i * 32, sig + i * 32, 32);
		for (j = 0; j < LFX_WOTS_STEPS - nib; j++)
			lifox_sha256(pk + i * 32, 32, pk + i * 32);
	}
}

static void wots_leaf_hash(const uint8_t pk[LFX_WOTS_PK], uint8_t out[32])
{
	lifox_sha256(pk, LFX_WOTS_PK, out);
}

static void merkle_root(const uint8_t leaves[LIFOX_SIG_LEAVES][32],
			uint8_t root[32])
{
	uint8_t cat[64], n01[32], n23[32];

	s_copy(cat, leaves[0], 32);
	s_copy(cat + 32, leaves[1], 32);
	lifox_sha256(cat, 64, n01);
	s_copy(cat, leaves[2], 32);
	s_copy(cat + 32, leaves[3], 32);
	lifox_sha256(cat, 64, n23);
	s_copy(cat, n01, 32);
	s_copy(cat + 32, n23, 32);
	lifox_sha256(cat, 64, root);
	lifox_secure_zero(cat, sizeof(cat));
}

size_t lifox_sig_size(int with_fingerprint)
{
	return 1u + 64u + (size_t)LFX_WOTS_CHAINS * 32u +
	       (with_fingerprint ? 8u : 0u);
}

int lifox_sig_keypair(uint8_t pk[32], uint8_t sk[32])
{
	uint8_t seed[32], leaves[LIFOX_SIG_LEAVES][32];
	uint8_t cat[33], *wots;
	unsigned i;
	int ret = -1;

	if (!pk || !sk)
		return -1;
	wots = (uint8_t *)lifox_alloc(LFX_WOTS_PK);
	if (!wots)
		return -1;
	if (lifox_rng_bytes(sk, 32))
		goto out;
	for (i = 0; i < LIFOX_SIG_LEAVES; i++) {
		s_copy(cat, sk, 32);
		cat[32] = (uint8_t)i;
		lifox_sha256(cat, 33, seed);
		wots_leaf_pk(seed, wots);
		wots_leaf_hash(wots, leaves[i]);
	}
	merkle_root(leaves, pk);
	ret = 0;
out:
	lifox_secure_zero(seed, sizeof(seed));
	lifox_secure_zero(leaves, sizeof(leaves));
	lifox_secure_zero(wots, LFX_WOTS_PK);
	lifox_free(wots);
	return ret;
}

int lifox_sig_sign(const uint8_t sk[32], uint8_t leaf_index,
		   const uint8_t *msg, size_t msglen,
		   uint8_t *sig, size_t cap, size_t *siglen, int with_fp)
{
	uint8_t leaves[LIFOX_SIG_LEAVES][32], seed[32], cat[64];
	uint8_t msg_hash[32], *wots;
	unsigned i;
	int ret = -1;

	if (!sk || !msg || !sig || !siglen || leaf_index >= LIFOX_SIG_LEAVES)
		return -1;
	if (cap < lifox_sig_size(with_fp))
		return -1;
	wots = (uint8_t *)lifox_alloc(LFX_WOTS_PK);
	if (!wots)
		return -1;
	for (i = 0; i < LIFOX_SIG_LEAVES; i++) {
		s_copy(cat, sk, 32);
		cat[32] = (uint8_t)i;
		lifox_sha256(cat, 33, seed);
		wots_leaf_pk(seed, wots);
		wots_leaf_hash(wots, leaves[i]);
	}
	lifox_sha256(msg, msglen, msg_hash);

	sig[0] = leaf_index;
	s_copy(sig + 1, leaves[leaf_index ^ 1u], 32);
	if (leaf_index < 2) {
		s_copy(cat, leaves[2], 32);
		s_copy(cat + 32, leaves[3], 32);
	} else {
		s_copy(cat, leaves[0], 32);
		s_copy(cat + 32, leaves[1], 32);
	}
	lifox_sha256(cat, 64, sig + 33);
	s_copy(cat, sk, 32);
	cat[32] = leaf_index;
	lifox_sha256(cat, 33, seed);
	wots_leaf_sign(seed, msg_hash, sig + 65);
	if (with_fp) {
		uint8_t root[32];

		merkle_root(leaves, root);
		lifox_sha256(root, 32, root);
		s_copy(sig + 65 + LFX_WOTS_PK, root, 8);
	}
	*siglen = lifox_sig_size(with_fp);
	ret = 0;
	lifox_secure_zero(leaves, sizeof(leaves));
	lifox_secure_zero(seed, sizeof(seed));
	lifox_secure_zero(wots, LFX_WOTS_PK);
	lifox_free(wots);
	return ret;
}

int lifox_sig_verify(const uint8_t pk[32], const uint8_t *msg, size_t msglen,
		     const uint8_t *sig, size_t siglen, int *with_fp)
{
	uint8_t msg_hash[32], leaf[32], node[32], root[32], cat[64];
	uint8_t *wots;
	uint8_t index;
	int ret = -1;

	if (!pk || !msg || !sig || siglen < 65)
		return -1;
	index = sig[0];
	if (index >= LIFOX_SIG_LEAVES)
		return -1;
	if (siglen != 65 + LFX_WOTS_PK && siglen != 73 + LFX_WOTS_PK)
		return -1;
	if (with_fp)
		*with_fp = (siglen == 73 + LFX_WOTS_PK);

	wots = (uint8_t *)lifox_alloc(LFX_WOTS_PK);
	if (!wots)
		return -1;

	lifox_sha256(msg, msglen, msg_hash);
	wots_leaf_recover(msg_hash, sig + 65, wots);
	wots_leaf_hash(wots, leaf);

	if ((index & 1u) == 0) {
		s_copy(cat, leaf, 32);
		s_copy(cat + 32, sig + 1, 32);
	} else {
		s_copy(cat, sig + 1, 32);
		s_copy(cat + 32, leaf, 32);
	}
	lifox_sha256(cat, 64, node);

	if (index < 2) {
		s_copy(cat, node, 32);
		s_copy(cat + 32, sig + 33, 32);
	} else {
		s_copy(cat, sig + 33, 32);
		s_copy(cat + 32, node, 32);
	}
	lifox_sha256(cat, 64, root);

	ret = lifox_consttime_compare(root, pk, 32) ? -3 : 0;
	if (!ret && *with_fp) {
		uint8_t fp[32];

		lifox_sha256(pk, 32, fp);
		if (lifox_consttime_compare(fp, sig + 65 + LFX_WOTS_PK, 8))
			ret = -4;
	}
	lifox_secure_zero(wots, LFX_WOTS_PK);
	lifox_free(wots);
	return ret;
}

/* ---------------- Integrity ---------------- */
int lifox_integrity_public_digest(const uint8_t *data, size_t len,
				  uint32_t chunk, lifox_regularity *d)
{
	return lifox_regularity_digest(data, len, chunk, d);
}

int lifox_integrity_public_verify(const uint8_t *data, size_t len,
				  const lifox_regularity *d,
				  size_t *damage_offset)
{
	return lifox_regularity_verify(data, len, d, damage_offset);
}

int lifox_integrity_mac(const uint8_t key[32], const uint8_t *data,
			size_t len, uint8_t mac[32])
{
	if (!key || (!data && len) || !mac)
		return -1;
	lifox_hmac_sha256(key, 32, data, len, mac);
	return 0;
}

int lifox_integrity_mac_verify(const uint8_t key[32], const uint8_t *data,
			       size_t len, const uint8_t mac[32])
{
	uint8_t expect[32];

	if (!key || (!data && len) || !mac)
		return -1;
	lifox_hmac_sha256(key, 32, data, len, expect);
	return lifox_consttime_compare(expect, mac, 32) ? -2 : 0;
}

/* ---------------- Stream / file / string ---------------- */
static int stream_read_all(const lifox_stream *src, uint8_t *buf,
			   size_t cap, size_t *len)
{
	size_t total = 0;

	if (!src || !src->read)
		return -1;
	for (;;) {
		int r;

		if (total == cap)
			return -1;
		r = src->read(src->ctx, buf + total, cap - total);
		if (r < 0)
			return -1;
		if (!r)
			break;
		total += (size_t)r;
	}
	*len = total;
	return 0;
}

static int stream_write_all(const lifox_stream *dst, const uint8_t *buf,
			    size_t len)
{
	size_t off = 0;

	if (!dst || !dst->write)
		return -1;
	while (off < len) {
		int w = dst->write(dst->ctx, buf + off, len - off);

		if (w <= 0)
			return -1;
		off += (size_t)w;
	}
	return 0;
}

int lifox_stream_encrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const lifox_stream *src, const lifox_stream *dst,
			 uint8_t alg, const uint8_t *fingerprint)
{
	uint8_t *buf, *out;
	size_t len = 0, outlen = 0;
	int ret;

	buf = (uint8_t *)lifox_alloc(LFX_MAX_IO);
	out = (uint8_t *)lifox_alloc(LFX_MAX_IO + LIFOX_GENERIC_HEADER + 64);
	if (!buf || !out) {
		lifox_free(buf);
		lifox_free(out);
		return -1;
	}
	ret = stream_read_all(src, buf, LFX_MAX_IO, &len);
	if (!ret)
		ret = lifox_generic_encrypt(alg, key, nonce, ad, adlen, buf, len,
					    out, LFX_MAX_IO + LIFOX_GENERIC_HEADER + 64,
					    &outlen, fingerprint);
	if (!ret)
		ret = stream_write_all(dst, out, outlen);
	lifox_secure_zero(buf, LFX_MAX_IO);
	lifox_free(buf);
	lifox_free(out);
	return ret;
}

int lifox_stream_decrypt(const uint8_t key[32], const uint8_t *ad,
			 size_t adlen, const lifox_stream *src,
			 const lifox_stream *dst)
{
	uint8_t *buf, *out;
	size_t len = 0, outlen = 0;
	int ret;

	buf = (uint8_t *)lifox_alloc(LFX_MAX_IO);
	out = (uint8_t *)lifox_alloc(LFX_MAX_IO);
	if (!buf || !out) {
		lifox_free(buf);
		lifox_free(out);
		return -1;
	}
	ret = stream_read_all(src, buf, LFX_MAX_IO, &len);
	if (!ret)
		ret = lifox_generic_decrypt(key, ad, adlen, buf, len, out,
					    LFX_MAX_IO, &outlen, NULL);
	if (!ret)
		ret = stream_write_all(dst, out, outlen);
	lifox_secure_zero(buf, LFX_MAX_IO);
	lifox_free(buf);
	lifox_free(out);
	return ret;
}

#if !defined(LIFOX_FREESTANDING) && !defined(LIFOX_KERNEL)
int lifox_file_encrypt(const uint8_t key[32], const uint8_t nonce[24],
		       const uint8_t *ad, size_t adlen,
		       const char *inpath, const char *outpath,
		       uint8_t alg, const uint8_t *fingerprint)
{
	FILE *in = NULL, *out = NULL;
	uint8_t *buf, *enc;
	size_t len = 0, outlen = 0;
	int ret = -1;

	buf = (uint8_t *)lifox_alloc(LFX_MAX_IO);
	enc = (uint8_t *)lifox_alloc(LFX_MAX_IO + LIFOX_GENERIC_HEADER + 64);
	if (!buf || !enc)
		goto out;
	in = fopen(inpath, "rb");
	if (!in)
		goto out;
	len = fread(buf, 1, LFX_MAX_IO, in);
	if (ferror(in))
		goto out;
	fclose(in);
	in = NULL;
	ret = lifox_generic_encrypt(alg, key, nonce, ad, adlen, buf, len, enc,
				    LFX_MAX_IO + LIFOX_GENERIC_HEADER + 64,
				    &outlen, fingerprint);
	if (ret)
		goto out;
	out = fopen(outpath, "wb");
	if (!out) {
		ret = -1;
		goto out;
	}
	if (fwrite(enc, 1, outlen, out) != outlen) {
		ret = -1;
		goto out;
	}
	ret = 0;
out:
	if (in)
		fclose(in);
	if (out)
		fclose(out);
	lifox_secure_zero(buf, LFX_MAX_IO);
	lifox_free(buf);
	lifox_free(enc);
	return ret;
}

int lifox_file_decrypt(const uint8_t key[32], const uint8_t *ad,
		       size_t adlen, const char *inpath,
		       const char *outpath)
{
	FILE *in = NULL, *out = NULL;
	uint8_t *buf, *dec;
	size_t len = 0, outlen = 0;
	int ret = -1;

	buf = (uint8_t *)lifox_alloc(LFX_MAX_IO);
	dec = (uint8_t *)lifox_alloc(LFX_MAX_IO);
	if (!buf || !dec)
		goto out;
	in = fopen(inpath, "rb");
	if (!in)
		goto out;
	len = fread(buf, 1, LFX_MAX_IO, in);
	if (ferror(in))
		goto out;
	fclose(in);
	in = NULL;
	ret = lifox_generic_decrypt(key, ad, adlen, buf, len, dec, LFX_MAX_IO,
				    &outlen, NULL);
	if (ret)
		goto out;
	out = fopen(outpath, "wb");
	if (!out) {
		ret = -1;
		goto out;
	}
	if (fwrite(dec, 1, outlen, out) != outlen) {
		ret = -1;
		goto out;
	}
	ret = 0;
out:
	if (in)
		fclose(in);
	if (out)
		fclose(out);
	lifox_secure_zero(buf, LFX_MAX_IO);
	lifox_free(buf);
	lifox_free(dec);
	return ret;
}

int lifox_string_encrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const char *str, uint8_t *out, size_t cap,
			 size_t *outlen, uint8_t alg)
{
	size_t n = 0;

	if (!str)
		return -1;
	while (str[n])
		n++;
	return lifox_generic_encrypt(alg, key, nonce, ad, adlen,
				     (const uint8_t *)str, n, out, cap,
				     outlen, NULL);
}

int lifox_string_decrypt(const uint8_t key[32], const uint8_t *ad,
			 size_t adlen, const uint8_t *in, size_t inlen,
			 char *out, size_t cap, size_t *outlen)
{
	size_t n = 0;
	int ret;

	if (!out || !cap)
		return -1;
	ret = lifox_generic_decrypt(key, ad, adlen, in, inlen,
				    (uint8_t *)out, cap - 1, &n, NULL);
	if (ret)
		return ret;
	out[n] = 0;
	*outlen = n;
	return 0;
}
#endif /* LIFOX_FREESTANDING */

/* ---------------- Self-test ---------------- */
int lifox_selftest(void)
{
	static const uint8_t sha_empty[32] = {
		0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
		0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
		0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
		0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
	};
	static const uint8_t poly_key[32] = {
		0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
		0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
		0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
		0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
	};
	static const uint8_t poly_msg[] = "Cryptographic Forum Research Group";
	static const uint8_t poly_tag[16] = {
		0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
		0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
	};
	uint8_t h[32], tag[16];
	lifox_sha256_ctx c;

	lifox_sha256_init(&c);
	lifox_sha256_final(&c, h);
	if (lifox_consttime_compare(h, sha_empty, 32))
		return -1;

	lifox_sha256("abc", 3, h);
	if (h[0] != 0xba || h[1] != 0x78 || h[2] != 0x16 || h[3] != 0xbf)
		return -2;

	poly1305_mac(poly_key, poly_msg, sizeof(poly_msg) - 1, tag);
	if (lifox_consttime_compare(tag, poly_tag, 16))
		return -3;

	{
		uint8_t key[32];
		static const uint8_t nonce[12] = {
			0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
			0x00, 0x00, 0x00, 0x00
		};
		uint8_t blk[64];

		for (unsigned i = 0; i < 32; i++)
			key[i] = (uint8_t)i;
		lifox_chacha20_block(key, 1, nonce, blk);
		if (blk[0] != 0x10 || blk[1] != 0xf1 || blk[2] != 0xe7 ||
		    blk[3] != 0xe4)
			return -4;
	}
	return 0;
}






