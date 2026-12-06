/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LIFOX_SECURITY_H
#define LIFOX_SECURITY_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

#include "lifox_math.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIFOX_KEY_SIZE 32
#define LIFOX_NONCE_SIZE 24
#define LIFOX_TAG_SIZE 16
#define LIFOX_HETERO_BLOCK 64
#define LIFOX_HETERO_MAX_BLOCKS 1024
#define LIFOX_HETERO_ADD_ALL 0x01u
#define LIFOX_HETERO_XOR_ALL 0x02u
#define LIFOX_GENERIC_HEADER 56

/* ---------------- AEAD (ChaCha20-Poly1305) ---------------- */
int lifox_aead_encrypt(const uint8_t key[32], const uint8_t nonce[24],
		       const uint8_t *ad, size_t adlen,
		       const uint8_t *pt, size_t ptlen,
		       uint8_t *ct, uint8_t tag[16]);
int lifox_aead_decrypt(const uint8_t key[32], const uint8_t nonce[24],
		       const uint8_t *ad, size_t adlen,
		       const uint8_t *ct, size_t ctlen,
		       const uint8_t tag[16], uint8_t *pt);

void lifox_hmac_sha256(const uint8_t *key, size_t keylen,
		       const uint8_t *data, size_t len, uint8_t out[32]);

/* ---------------- Heteromorphic payload ---------------- */
/* layout: "LFXH" | ver | flags | blocks(u16) | orig_len(u32) | nonce[24] |
 *         domain bitmap | randomizers[blocks*8] | ciphertext[blocks*64] */
size_t lifox_hetero_payload_size(uint32_t blocks);
int lifox_hetero_encode(const uint8_t key[32], const uint8_t nonce[24],
			const uint8_t *pt, size_t ptlen, uint32_t flags,
			uint8_t *payload, size_t cap, size_t *outlen);
int lifox_hetero_decode(const uint8_t key[32], const uint8_t *payload,
			size_t len, uint8_t *pt, size_t cap, size_t *ptlen);
int lifox_hetero_eval_add(const uint8_t *a, size_t alen,
			  const uint8_t *b, size_t blen,
			  uint8_t *out, size_t cap, size_t *outlen);
int lifox_hetero_eval_scale(const uint8_t *a, size_t alen, uint64_t scalar,
			    uint8_t *out, size_t cap, size_t *outlen);

int lifox_hetero_seal(const uint8_t key[32], const uint8_t nonce[24],
		      const uint8_t *ad, size_t adlen,
		      const uint8_t *payload, size_t plen,
		      uint8_t *out, size_t cap, size_t *outlen);
int lifox_hetero_open(const uint8_t key[32], const uint8_t nonce[24],
		      const uint8_t *ad, size_t adlen,
		      const uint8_t *in, size_t inlen,
		      uint8_t *payload, size_t cap, size_t *plen);
int lifox_hetero_encrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const uint8_t *pt, size_t ptlen,
			 uint8_t *out, size_t cap, size_t *outlen);
int lifox_hetero_decrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const uint8_t *in, size_t inlen,
			 uint8_t *pt, size_t cap, size_t *ptlen);

/* ---------------- Generic envelope ---------------- */
#define LIFOX_ALG_AEAD 1
#define LIFOX_ALG_HETERO 2
#define LIFOX_FLAG_FINGERPRINT 0x01u

int lifox_generic_encrypt(uint8_t alg, const uint8_t key[32],
			  const uint8_t nonce[24],
			  const uint8_t *ad, size_t adlen,
			  const uint8_t *pt, size_t ptlen,
			  uint8_t *out, size_t cap, size_t *outlen,
			  const uint8_t *fingerprint /* 8 bytes or NULL */);
int lifox_generic_decrypt(const uint8_t key[32],
			  const uint8_t *ad, size_t adlen,
			  const uint8_t *in, size_t inlen,
			  uint8_t *pt, size_t cap, size_t *ptlen,
			  uint8_t *fingerprint /* 8 bytes or NULL */);

/* ---------------- Hash-based signature (WOTS+ + Merkle) ---------------- */
#define LIFOX_SIG_LEAVES 4
size_t lifox_sig_size(int with_fingerprint);
int lifox_sig_keypair(uint8_t pk[32], uint8_t sk[32]);
int lifox_sig_sign(const uint8_t sk[32], uint8_t leaf_index,
		   const uint8_t *msg, size_t msglen,
		   uint8_t *sig, size_t cap, size_t *siglen, int with_fp);
int lifox_sig_verify(const uint8_t pk[32], const uint8_t *msg, size_t msglen,
		     const uint8_t *sig, size_t siglen, int *with_fp);

/* ---------------- Integrity ---------------- */
int lifox_integrity_public_digest(const uint8_t *data, size_t len,
				  uint32_t chunk, lifox_regularity *d);
int lifox_integrity_public_verify(const uint8_t *data, size_t len,
				  const lifox_regularity *d,
				  size_t *damage_offset);
int lifox_integrity_mac(const uint8_t key[32], const uint8_t *data,
			size_t len, uint8_t mac[32]);
int lifox_integrity_mac_verify(const uint8_t key[32], const uint8_t *data,
			       size_t len, const uint8_t mac[32]);

/* ---------------- I/O: stream, file, string ---------------- */
typedef struct {
	int (*read)(void *ctx, uint8_t *buf, size_t len);
	int (*write)(void *ctx, const uint8_t *buf, size_t len);
	void *ctx;
} lifox_stream;

int lifox_stream_encrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const lifox_stream *src, const lifox_stream *dst,
			 uint8_t alg, const uint8_t *fingerprint);
int lifox_stream_decrypt(const uint8_t key[32], const uint8_t *ad,
			 size_t adlen, const lifox_stream *src,
			 const lifox_stream *dst);

#ifndef LIFOX_FREESTANDING
int lifox_file_encrypt(const uint8_t key[32], const uint8_t nonce[24],
		       const uint8_t *ad, size_t adlen,
		       const char *inpath, const char *outpath,
		       uint8_t alg, const uint8_t *fingerprint);
int lifox_file_decrypt(const uint8_t key[32], const uint8_t *ad,
		       size_t adlen, const char *inpath,
		       const char *outpath);
int lifox_string_encrypt(const uint8_t key[32], const uint8_t nonce[24],
			 const uint8_t *ad, size_t adlen,
			 const char *str, uint8_t *out, size_t cap,
			 size_t *outlen, uint8_t alg);
int lifox_string_decrypt(const uint8_t key[32], const uint8_t *ad,
			 size_t adlen, const uint8_t *in, size_t inlen,
			 char *out, size_t cap, size_t *outlen);
#endif

/* ---------------- Memory allocator (settable, kernel friendly) ---------------- */
typedef void *(*lifox_alloc_fn)(size_t n);
typedef void (*lifox_free_fn)(void *p);
void lifox_security_set_allocator(lifox_alloc_fn a, lifox_free_fn f);
void *lifox_alloc(size_t n);
void lifox_free(void *p);

/* ---------------- Self-test ---------------- */
int lifox_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* LIFOX_SECURITY_H */
