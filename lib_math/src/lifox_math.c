/* SPDX-License-Identifier: GPL-2.0-only */
/* Lifox portable math core: freestanding, no libc beyond integer types. */
#include "../include/lifox_math.h"

#ifdef LIFOX_KERNEL
#include <linux/slab.h>
#endif

static void lfx_copy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;

	while (n--)
		*d++ = *s++;
}

static void lfx_zero(void *dst, size_t n)
{
	uint8_t *d = (uint8_t *)dst;

	while (n--)
		*d++ = 0;
}

void lifox_secure_zero(void *p, size_t len)
{
	volatile uint8_t *v = (volatile uint8_t *)p;

	while (len--)
		*v++ = 0;
}

int lifox_consttime_compare(const void *a, const void *b, size_t len)
{
	const volatile uint8_t *x = (const volatile uint8_t *)a;
	const volatile uint8_t *y = (const volatile uint8_t *)b;
	uint8_t d = 0;

	while (len--)
		d |= (uint8_t)(*x++ ^ *y++);
	return d;
}

/* ---------------- SHA-256 ---------------- */
static const uint32_t K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t lfx_ror32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32 - n));
}

static uint32_t le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t le64(const uint8_t *p)
{
	return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
	put_le32(p, (uint32_t)v);
	put_le32(p + 4, (uint32_t)(v >> 32));
}

static void sha256_compress(uint32_t h[8], const uint8_t block[64])
{
	uint32_t w[64], a, b, c, d, e, f, g, hh, t1, t2;
	unsigned i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)block[i * 4] << 24) |
		       ((uint32_t)block[i * 4 + 1] << 16) |
		       ((uint32_t)block[i * 4 + 2] << 8) |
		       (uint32_t)block[i * 4 + 3];
	for (i = 16; i < 64; i++) {
		uint32_t s0 = lfx_ror32(w[i - 15], 7) ^ lfx_ror32(w[i - 15], 18) ^
			      (w[i - 15] >> 3);
		uint32_t s1 = lfx_ror32(w[i - 2], 17) ^ lfx_ror32(w[i - 2], 19) ^
			      (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = h[0]; b = h[1]; c = h[2]; d = h[3];
	e = h[4]; f = h[5]; g = h[6]; hh = h[7];

	for (i = 0; i < 64; i++) {
		uint32_t S1 = lfx_ror32(e, 6) ^ lfx_ror32(e, 11) ^ lfx_ror32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t S0 = lfx_ror32(a, 2) ^ lfx_ror32(a, 13) ^ lfx_ror32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);

		t1 = hh + S1 + ch + K256[i] + w[i];
		t2 = S0 + maj;
		hh = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	h[0] += a; h[1] += b; h[2] += c; h[3] += d;
	h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void lifox_sha256_init(lifox_sha256_ctx *c)
{
	c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
	c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
	c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
	c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
	c->len = 0;
	c->buflen = 0;
}

void lifox_sha256_update(lifox_sha256_ctx *c, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;

	c->len += len;
	while (len) {
		uint32_t take = 64 - c->buflen;

		if (take > len)
			take = (uint32_t)len;
		lfx_copy(c->buf + c->buflen, p, take);
		c->buflen += take;
		p += take;
		len -= take;
		if (c->buflen == 64) {
			sha256_compress(c->h, c->buf);
			c->buflen = 0;
		}
	}
}

void lifox_sha256_final(lifox_sha256_ctx *c, uint8_t out[32])
{
	uint64_t bits = c->len * 8;
	unsigned i;

	c->buf[c->buflen++] = 0x80;
	if (c->buflen > 56) {
		while (c->buflen < 64)
			c->buf[c->buflen++] = 0;
		sha256_compress(c->h, c->buf);
		c->buflen = 0;
	}
	while (c->buflen < 56)
		c->buf[c->buflen++] = 0;
	for (i = 0; i < 8; i++)
		c->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
	sha256_compress(c->h, c->buf);
	c->buflen = 0;
	for (i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(c->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)c->h[i];
	}
	lifox_secure_zero(c->buf, sizeof(c->buf));
}

void lifox_sha256(const void *data, size_t len, uint8_t out[32])
{
	lifox_sha256_ctx c;

	lifox_sha256_init(&c);
	lifox_sha256_update(&c, data, len);
	lifox_sha256_final(&c, out);
}

/* ---------------- CSPRNG boundary ---------------- */
static lifox_rng_fn lfx_rng;

void lifox_math_set_rng(lifox_rng_fn fn)
{
	lfx_rng = fn;
}

int lifox_rng_bytes(void *out, size_t len)
{
	if (!lfx_rng)
		return -1; /* fail closed: never fall back to a weak PRNG */
	return lfx_rng(out, len);
}

uint32_t lifox_rng_below(uint32_t bound)
{
	uint32_t r, threshold;

	if (!bound)
		return 0;
	threshold = (uint32_t)(-bound) % bound;
	do {
		if (lifox_rng_bytes(&r, sizeof(r)))
			return 0;
	} while (r < threshold);
	return r % bound;
}

/* ---------------- ChaCha20 ---------------- */
static uint32_t rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32 - n));
}

static void chacha_qr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
	*a += *b; *d ^= *a; *d = rotl32(*d, 16);
	*c += *d; *b ^= *c; *b = rotl32(*b, 12);
	*a += *b; *d ^= *a; *d = rotl32(*d, 8);
	*c += *d; *b ^= *c; *b = rotl32(*b, 7);
}

void lifox_chacha20_block(const uint8_t key[32], uint32_t counter,
			  const uint8_t nonce[12], uint8_t out[64])
{
	uint32_t st[16], x[16];
	unsigned i;

	st[0] = 0x61707865; st[1] = 0x3320646e;
	st[2] = 0x79622d32; st[3] = 0x6b206574;
	for (i = 0; i < 8; i++)
		st[4 + i] = le32(key + i * 4);
	st[12] = counter;
	for (i = 0; i < 3; i++)
		st[13 + i] = le32(nonce + i * 4);

	for (i = 0; i < 16; i++)
		x[i] = st[i];
	for (i = 0; i < 10; i++) {
		chacha_qr(&x[0], &x[4], &x[8], &x[12]);
		chacha_qr(&x[1], &x[5], &x[9], &x[13]);
		chacha_qr(&x[2], &x[6], &x[10], &x[14]);
		chacha_qr(&x[3], &x[7], &x[11], &x[15]);
		chacha_qr(&x[0], &x[5], &x[10], &x[15]);
		chacha_qr(&x[1], &x[6], &x[11], &x[12]);
		chacha_qr(&x[2], &x[7], &x[8], &x[13]);
		chacha_qr(&x[3], &x[4], &x[9], &x[14]);
	}
	for (i = 0; i < 16; i++)
		put_le32(out + i * 4, x[i] + st[i]);
	lifox_secure_zero(x, sizeof(x));
	lifox_secure_zero(st, sizeof(st));
}

void lifox_chacha20_xor(const uint8_t key[32], uint32_t counter,
			const uint8_t nonce[12], const uint8_t *in,
			uint8_t *out, size_t len)
{
	uint8_t block[64];
	size_t off = 0;

	while (off < len) {
		size_t take = len - off;

		if (take > 64)
			take = 64;
		lifox_chacha20_block(key, counter++, nonce, block);
		for (size_t i = 0; i < take; i++)
			out[off + i] = in[off + i] ^ block[i];
		off += take;
	}
	lifox_secure_zero(block, sizeof(block));
}

/* ---------------- GF(2) 64x64 ---------------- */
void lifox_gf2m_identity(lifox_gf2m *m)
{
	unsigned i;

	lfx_zero(m, sizeof(*m));
	for (i = 0; i < 64; i++)
		m->row[i] = 1ULL << i;
}

int lifox_gf2m_rank(const lifox_gf2m *m)
{
	lifox_gf2m t;
	unsigned r = 0, c, i;

	lfx_copy(&t, m, sizeof(t));
	for (c = 0; c < 64 && r < 64; c++) {
		unsigned pivot = 64;

		for (i = r; i < 64; i++) {
			if ((t.row[i] >> c) & 1) {
				pivot = i;
				break;
			}
		}
		if (pivot == 64)
			continue;
		if (pivot != r) {
			uint64_t tmp = t.row[pivot];

			t.row[pivot] = t.row[r];
			t.row[r] = tmp;
		}
		for (i = 0; i < 64; i++) {
			if (i != r && ((t.row[i] >> c) & 1))
				t.row[i] ^= t.row[r];
		}
		r++;
	}
	return (int)r;
}

int lifox_gf2m_random(lifox_gf2m *m)
{
	unsigned attempt;

	for (attempt = 0; attempt < 64; attempt++) {
		if (lifox_rng_bytes(m, sizeof(*m)))
			return -1;
		if (lifox_gf2m_rank(m) == 64)
			return 0;
	}
	return -1;
}

int lifox_gf2m_mul(const lifox_gf2m *a, const lifox_gf2m *b, lifox_gf2m *out)
{
	unsigned i, k;

	for (i = 0; i < 64; i++) {
		uint64_t acc = 0;

		for (k = 0; k < 64; k++) {
			if ((a->row[i] >> k) & 1)
				acc ^= b->row[k];
		}
		out->row[i] = acc;
	}
	return 0;
}

int lifox_gf2m_inv(const lifox_gf2m *m, lifox_gf2m *out)
{
	lifox_gf2m a = *m, inv;
	unsigned r = 0, c, i;

	lifox_gf2m_identity(&inv);
	for (c = 0; c < 64 && r < 64; c++) {
		unsigned pivot = 64;

		for (i = r; i < 64; i++) {
			if ((a.row[i] >> c) & 1) {
				pivot = i;
				break;
			}
		}
		if (pivot == 64)
			continue;
		if (pivot != r) {
			uint64_t t1 = a.row[pivot], t2 = inv.row[pivot];

			a.row[pivot] = a.row[r];
			inv.row[pivot] = inv.row[r];
			a.row[r] = t1;
			inv.row[r] = t2;
		}
		for (i = 0; i < 64; i++) {
			if (i != r && ((a.row[i] >> c) & 1)) {
				a.row[i] ^= a.row[r];
				inv.row[i] ^= inv.row[r];
			}
		}
		r++;
	}
	if (r != 64)
		return -1;
	*out = inv;
	return 0;
}

uint64_t lifox_gf2m_apply(const lifox_gf2m *m, uint64_t x)
{
	uint64_t acc = 0;
	unsigned i;

	for (i = 0; i < 64; i++) {
		if ((x >> i) & 1)
			acc ^= m->row[i];
	}
	return acc;
}

/* ---------------- PFR additive energy ---------------- */
/*
 * Additive energy of the byte histogram, computed in 8.24 fixed point so the
 * same code builds in ring 0 (no SSE/FP).  For uniform bytes the ratio tends
 * to 1.0 (0x01000000); structured input pushes it well above 1.5.
 */
#define LFX_PFR_ONE (1u << 24)
uint64_t lifox_pfr_energy(const uint8_t *data, size_t len)
{
	uint32_t hist[256];
	uint64_t n2, acc = 0;
	unsigned s, v;

	if (!len)
		return LFX_PFR_ONE;
	lfx_zero(hist, sizeof(hist));
	for (size_t i = 0; i < len; i++)
		hist[data[i]]++;

	n2 = (uint64_t)len * (uint64_t)len;
	if (!n2)
		return LFX_PFR_ONE;
	/* u_s = c_s * 2^16 / n^2, computed without 64-bit overflow */
	for (s = 0; s < 256; s++) {
		uint64_t c = 0, u;

		for (v = 0; v < 256; v++)
			c += (uint64_t)hist[v] * hist[(s - v) & 255];
		u = (c / n2) * 65536u + ((c % n2) * 65536u) / n2;
		acc += u * u;
	}
	/* ratio * 2^24 == sum(u_s^2), since u_s = c_s * 2^16 / n^2 */
	return acc;
}

int lifox_pfr_health(const uint8_t *data, size_t len)
{
	if (len < 64)
		return -1;
	return lifox_pfr_energy(data, len) < (LFX_PFR_ONE + LFX_PFR_ONE / 2) ?
	       0 : -1;
}

/* ---------------- Aperiodic tiling schedule (Thue-Morse) ---------------- */
static uint32_t popcnt32(uint32_t x)
{
	uint32_t c = 0;

	while (x) {
		x &= x - 1;
		c++;
	}
	return c;
}

void lifox_tiler_init(lifox_tiler *t, const uint8_t seed[32])
{
	lfx_copy(t->seed, seed, 32);
	t->counter = 0;
}

static uint32_t tiler_prf(const lifox_tiler *t, uint32_t index)
{
	uint8_t nonce[12], blk[64];

	lfx_zero(nonce, sizeof(nonce));
	lifox_chacha20_block(t->seed, index, nonce, blk);
	return le32(blk);
}

uint32_t lifox_tiler_next(lifox_tiler *t, uint32_t bound)
{
	uint32_t v, threshold;

	if (!bound)
		return 0;
	threshold = (uint32_t)(-bound) % bound;
	do {
		v = tiler_prf(t, t->counter++);
	} while (v < threshold);
	return v % bound;
}

uint32_t lifox_tiler_bit(lifox_tiler *t, uint32_t index)
{
	uint32_t tm = popcnt32(index) & 1u;
	uint32_t keyed = tiler_prf(t, index) & 1u;

	return tm ^ keyed;
}

/* ---------------- Cluster mutation schedule ---------------- */
static uint64_t inv64_odd(uint64_t x)
{
	uint64_t inv = x;
	unsigned i;

	for (i = 0; i < 6; i++)
		inv *= 2 - x * inv;
	return inv;
}

void lifox_cluster_init(lifox_cluster *c, const uint8_t seed[32])
{
	uint8_t blk[64], nonce[12];
	unsigned i;

	lfx_copy(c->seed, seed, 32);
	lfx_zero(nonce, sizeof(nonce));
	lifox_chacha20_block(seed, 0, nonce, blk);
	for (i = 0; i < 4; i++) {
		c->y[i] = le64(blk + i * 8) | 1ULL;
	}
	c->steps = 0;
	lifox_secure_zero(blk, sizeof(blk));
}

void lifox_cluster_mutate(lifox_cluster *c, uint32_t steps)
{
	uint32_t s;

	for (s = 0; s < steps; s++) {
		unsigned i = c->steps & 3u;
		uint64_t left = c->y[(i + 1) & 3u];
		uint64_t right = c->y[(i + 3) & 3u];
		uint64_t inv = inv64_odd(c->y[i]);

		c->y[i] = (left * right + 1ULL) * inv;
		c->y[i] |= 1ULL;
		c->steps++;
	}
}

void lifox_cluster_derive(const lifox_cluster *c, uint8_t out[32])
{
	uint8_t buf[32 + 4 * 8 + 4];
	unsigned i;

	lfx_copy(buf, c->seed, 32);
	for (i = 0; i < 4; i++)
		put_le64(buf + 32 + i * 8, c->y[i]);
	put_le32(buf + 64, c->steps);
	lifox_sha256(buf, sizeof(buf), out);
	lifox_secure_zero(buf, sizeof(buf));
}

/* ---------------- Regularity digest ---------------- */
#define LFX_P 0x7fffffffu

static uint32_t mod_add(uint32_t a, uint32_t b)
{
	uint32_t s = a + b;

	return s >= LFX_P ? s - LFX_P : s;
}

static uint32_t mod_mul(uint32_t a, uint32_t b)
{
	return (uint32_t)(((uint64_t)a * b) % LFX_P);
}

static uint32_t mod_pow(uint32_t a, uint32_t e)
{
	uint32_t r = 1;

	while (e) {
		if (e & 1)
			r = mod_mul(r, a);
		a = mod_mul(a, a);
		e >>= 1;
	}
	return r;
}

static uint32_t mod_inv(uint32_t a)
{
	return mod_pow(a, LFX_P - 2);
}

int lifox_regularity_init(lifox_regularity *d, uint32_t chunk)
{
	if (!d || !chunk || chunk > 4096)
		return -1;
	lfx_zero(d, sizeof(*d));
	d->chunk = chunk;
	return 0;
}

static void regularity_push_leaf(lifox_regularity *d)
{
	uint8_t h[32];
	uint32_t sym, idx2;

	lifox_sha256(d->leaf, d->leaf_len ? d->leaf_len : d->chunk, h);
	sym = le32(h) & LFX_P;
	if (sym == LFX_P)
		sym = 0;
	d->s0 = mod_add(d->s0, sym);
	d->s1 = mod_add(d->s1, mod_mul(d->idx, sym));
	idx2 = mod_mul(d->idx, d->idx);
	d->s2 = mod_add(d->s2, mod_mul(idx2, sym));

	lfx_copy(d->mmr[d->mmr_n], h, 32);
	d->mmr_h[d->mmr_n] = 0;
	d->mmr_n++;
	while (d->mmr_n >= 2 &&
	       d->mmr_h[d->mmr_n - 1] == d->mmr_h[d->mmr_n - 2]) {
		uint8_t cat[64];

		lfx_copy(cat, d->mmr[d->mmr_n - 2], 32);
		lfx_copy(cat + 32, d->mmr[d->mmr_n - 1], 32);
		lifox_sha256(cat, 64, d->mmr[d->mmr_n - 2]);
		d->mmr_h[d->mmr_n - 2]++;
		d->mmr_n--;
	}
	d->idx++;
	d->leaves++;
	d->leaf_len = 0;
}

int lifox_regularity_update(lifox_regularity *d, const uint8_t *data, size_t len)
{
	if (!d)
		return -1;
	d->len += len;
	while (len) {
		size_t take = d->chunk - d->leaf_len;

		if (take > len)
			take = len;
		lfx_copy(d->leaf + d->leaf_len, data, take);
		d->leaf_len += (uint32_t)take;
		data += take;
		len -= take;
		if (d->leaf_len == d->chunk)
			regularity_push_leaf(d);
	}
	return 0;
}

int lifox_regularity_final(lifox_regularity *d)
{
	if (!d)
		return -1;
	if (d->leaf_len)
		regularity_push_leaf(d);
	if (!d->mmr_n) {
		lifox_sha256("", 0, d->root);
	} else {
		uint8_t cat[64];
		int i;

		lfx_copy(d->root, d->mmr[d->mmr_n - 1], 32);
		for (i = (int)d->mmr_n - 2; i >= 0; i--) {
			lfx_copy(cat, d->mmr[i], 32);
			lfx_copy(cat + 32, d->root, 32);
			lifox_sha256(cat, 64, d->root);
		}
	}
	return 0;
}

int lifox_regularity_digest(const uint8_t *data, size_t len, uint32_t chunk,
			    lifox_regularity *d)
{
	if (lifox_regularity_init(d, chunk))
		return -1;
	if (lifox_regularity_update(d, data, len))
		return -1;
	return lifox_regularity_final(d);
}

int lifox_regularity_verify(const uint8_t *data, size_t len,
			    const lifox_regularity *d, size_t *damage_offset)
{
#ifdef LIFOX_KERNEL
	lifox_regularity *t = kmalloc(sizeof(*t), GFP_ATOMIC);
#else
	lifox_regularity stack_t;
	lifox_regularity *t = &stack_t;
#endif
	uint32_t ds0, ds1;
	int rc;

	if (!d || !t)
		return -1;
	if (lifox_regularity_digest(data, len, d->chunk, t)) {
		rc = -1;
		goto out;
	}
	if (t->leaves == d->leaves && t->len == d->len &&
	    lifox_consttime_compare(t->root, d->root, 32) == 0 &&
	    t->s0 == d->s0 && t->s1 == d->s1 && t->s2 == d->s2) {
		rc = 0;
		goto out;
	}

	if (damage_offset) {
		ds0 = (uint32_t)(t->s0 + LFX_P - d->s0) % LFX_P;
		ds1 = (uint32_t)(t->s1 + LFX_P - d->s1) % LFX_P;
		if (ds0) {
			uint32_t e = mod_mul(ds1, mod_inv(ds0));

			if (e < d->leaves)
				*damage_offset = (size_t)e * d->chunk;
			else
				*damage_offset = (size_t)-1;
		} else {
			*damage_offset = (size_t)-1;
		}
	}
	rc = -2;
out:
#ifdef LIFOX_KERNEL
	kfree(t);
#endif
	return rc;
}

/* ---------------- Integrable subset sampling ---------------- */
static uint32_t subset_key(const uint8_t seed[32], uint32_t i)
{
	uint8_t nonce[12], blk[64];

	lfx_zero(nonce, sizeof(nonce));
	lifox_chacha20_block(seed, i, nonce, blk);
	return le32(blk);
}

int lifox_sample_subset(uint32_t n, uint32_t k, const uint8_t seed[32],
			uint32_t *out, uint32_t cap)
{
	uint32_t count = 0, i;

	if (!out || !k || k > cap)
		return -1;
	if (k > n)
		k = n;

	for (i = 0; i < n; i++) {
		uint32_t key = subset_key(seed, i);

		if (count < k) {
			uint32_t j = count++;

			while (j > 0 && subset_key(seed, out[j - 1]) > key) {
				out[j] = out[j - 1];
				j--;
			}
			out[j] = i;
		} else {
			uint32_t min_pos = 0, min_key = subset_key(seed, out[0]);
			uint32_t j;

			for (j = 1; j < k; j++) {
				uint32_t kj = subset_key(seed, out[j]);

				if (kj < min_key) {
					min_key = kj;
					min_pos = j;
				}
			}
			if (key > min_key) {
				j = min_pos;
				while (j > 0 && subset_key(seed, out[j - 1]) > key) {
					out[j] = out[j - 1];
					j--;
				}
				out[j] = i;
			}
		}
	}
	for (i = 1; i < count; i++) {
		if (out[i] < out[i - 1]) {
			uint32_t tmp = out[i], j = i;

			while (j > 0 && out[j - 1] > tmp) {
				out[j] = out[j - 1];
				j--;
			}
			out[j] = tmp;
		}
	}
	return (int)count;
}

/* ---------------- TC-style cyclic trace combiner ---------------- */
static uint64_t rotl64(uint64_t x, unsigned n)
{
	return (x << n) | (x >> (64 - n));
}

void lifox_tc_hash(const void *data, size_t len, const uint8_t domain[16],
		   uint8_t out[32])
{
	uint64_t st[8], w;
	uint8_t key[32], nonce[12], blk[64], buf[8];
	const uint8_t *p = (const uint8_t *)data;
	size_t off = 0, rem;
	unsigned r, i;

	lfx_copy(key, domain, 16);
	lfx_copy(key + 16, domain, 16);
	lfx_zero(nonce, sizeof(nonce));
	lifox_chacha20_block(key, 0, nonce, blk);
	for (i = 0; i < 8; i++)
		st[i] = le64(blk + i * 8);

	while (off < len) {
		rem = len - off;
		if (rem >= 8) {
			w = le64(p + off);
			off += 8;
		} else {
			lfx_zero(buf, sizeof(buf));
			for (size_t j = 0; j < rem; j++)
				buf[j] = p[off + j];
			w = le64(buf);
			off += rem;
		}
		for (r = 0; r < 8; r++)
			st[r] = rotl64(st[r] ^ w, (r * 7 + 1) & 63) +
				rotl64(w, (r * 13 + 5) & 63);
		for (r = 0; r < 8; r++)
			st[r] ^= rotl64(st[(r + 1) & 7], 17);
	}
	for (r = 0; r < 4; r++) {
		for (i = 0; i < 8; i++)
			st[i] = rotl64(st[i] + st[(i + 3) & 7], 11) ^
				st[(i + 5) & 7];
	}
	for (i = 0; i < 4; i++)
		put_le64(out + i * 8, st[i]);
	lifox_secure_zero(st, sizeof(st));
	lifox_secure_zero(blk, sizeof(blk));
}

