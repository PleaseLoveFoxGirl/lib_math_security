// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel bridge for the portable lib_security.
 *
 * Includes the portable implementation and exposes a small, buffer-only
 * seal/open/digest surface for in-kernel users.  All allocation goes through
 * the portable allocator, whose default in kernel mode is GFP_ATOMIC kmalloc.
 */
#define LIFOX_KERNEL
#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/slab.h>

#include "../../lib_security/src/lifox_security.c"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Lifox portable security core (kernel bridge)");

int lifox_kernel_aead_seal(const uint8_t key[32], const uint8_t nonce[24],
			   const uint8_t *ad, size_t adlen,
			   const uint8_t *pt, size_t ptlen,
			   uint8_t *out, size_t cap, size_t *outlen);
int lifox_kernel_aead_open(const uint8_t key[32], const uint8_t nonce[24],
			   const uint8_t *ad, size_t adlen,
			   const uint8_t *in, size_t inlen,
			   uint8_t *out, size_t cap, size_t *outlen);
int lifox_kernel_integrity_digest(const uint8_t *data, size_t len,
				  uint32_t chunk, lifox_regularity *d);

int lifox_kernel_aead_seal(const uint8_t key[32], const uint8_t nonce[24],
			   const uint8_t *ad, size_t adlen,
			   const uint8_t *pt, size_t ptlen,
			   uint8_t *out, size_t cap, size_t *outlen)
{
	if (!key || !nonce || (!pt && ptlen) || !out || !outlen)
		return -EINVAL;
	if (ptlen > (size_t)-1 - 16 || cap < ptlen + 16)
		return -ENOSPC;
	if (lifox_aead_encrypt(key, nonce, ad, adlen, pt, ptlen, out,
			       out + ptlen))
		return -EIO;
	*outlen = ptlen + 16;
	return 0;
}
EXPORT_SYMBOL(lifox_kernel_aead_seal);

int lifox_kernel_aead_open(const uint8_t key[32], const uint8_t nonce[24],
			   const uint8_t *ad, size_t adlen,
			   const uint8_t *in, size_t inlen,
			   uint8_t *pt, size_t cap, size_t *ptlen)
{
	if (!key || !nonce || !in || !pt || !ptlen || inlen < 16)
		return -EINVAL;
	if (cap < inlen - 16)
		return -ENOSPC;
	if (lifox_aead_decrypt(key, nonce, ad, adlen, in, inlen - 16,
			       in + inlen - 16, pt))
		return -EBADMSG;
	*ptlen = inlen - 16;
	return 0;
}
EXPORT_SYMBOL(lifox_kernel_aead_open);

int lifox_kernel_integrity_digest(const uint8_t *data, size_t len,
				  uint32_t chunk, lifox_regularity *d)
{
	if ((!data && len) || !d || !chunk)
		return -EINVAL;
	return lifox_integrity_public_digest(data, len, chunk, d) ? -EIO : 0;
}
EXPORT_SYMBOL(lifox_kernel_integrity_digest);

static int __init lifox_security_kernel_init(void)
{
	if (lifox_selftest())
		return -EINVAL;
	pr_info("lifox_security: selftest passed\n");
	return 0;
}
static void __exit lifox_security_kernel_exit(void)
{
	pr_info("lifox_security: unloaded\n");
}
module_init(lifox_security_kernel_init);
module_exit(lifox_security_kernel_exit);
