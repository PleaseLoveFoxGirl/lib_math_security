// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel bridge for the portable lib_math.
 *
 * The portable implementation lives in lib_math/src and is included here so
 * that ring 0 and userspace share one source of truth.  This bridge only:
 *   - routes the CSPRNG hook to the kernel entropy pool,
 *   - exports the primitives consumed by the lib_security bridge.
 */
#define LIFOX_KERNEL
#include <linux/module.h>
#include <linux/random.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/slab.h>

#include "../../lib_math/src/lifox_math.c"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Lifox portable math core (kernel bridge)");

static int lifox_kernel_rng(void *out, size_t len)
{
	get_random_bytes(out, len);
	return 0;
}

static int __init lifox_math_kernel_init(void)
{
	lifox_math_set_rng(lifox_kernel_rng);
	if (lifox_math_selftest())
		return -EINVAL;
	pr_info("lifox_math: selftest passed\n");
	return 0;
}
static void __exit lifox_math_kernel_exit(void)
{
	pr_info("lifox_math: unloaded\n");
}
module_init(lifox_math_kernel_init);
module_exit(lifox_math_kernel_exit);

/* Primitives referenced by the lib_security kernel bridge. */
EXPORT_SYMBOL(lifox_sha256);
EXPORT_SYMBOL(lifox_sha256_init);
EXPORT_SYMBOL(lifox_sha256_update);
EXPORT_SYMBOL(lifox_sha256_final);
EXPORT_SYMBOL(lifox_rng_bytes);
EXPORT_SYMBOL(lifox_rng_below);
EXPORT_SYMBOL(lifox_math_set_rng);
EXPORT_SYMBOL(lifox_consttime_compare);
EXPORT_SYMBOL(lifox_secure_zero);
EXPORT_SYMBOL(lifox_chacha20_block);
EXPORT_SYMBOL(lifox_chacha20_xor);
EXPORT_SYMBOL(lifox_hchacha20);
EXPORT_SYMBOL(lifox_math_selftest);
EXPORT_SYMBOL(lifox_gf2m_random);
EXPORT_SYMBOL(lifox_gf2m_identity);
EXPORT_SYMBOL(lifox_gf2m_inv);
EXPORT_SYMBOL(lifox_gf2m_mul);
EXPORT_SYMBOL(lifox_gf2m_rank);
EXPORT_SYMBOL(lifox_gf2m_apply);
EXPORT_SYMBOL(lifox_tiler_init);
EXPORT_SYMBOL(lifox_tiler_next);
EXPORT_SYMBOL(lifox_tiler_bit);
EXPORT_SYMBOL(lifox_cluster_init);
EXPORT_SYMBOL(lifox_cluster_derive);
EXPORT_SYMBOL(lifox_cluster_mutate);
EXPORT_SYMBOL(lifox_pfr_health);
EXPORT_SYMBOL(lifox_pfr_energy);
EXPORT_SYMBOL(lifox_regularity_init);
EXPORT_SYMBOL(lifox_regularity_update);
EXPORT_SYMBOL(lifox_regularity_final);
EXPORT_SYMBOL(lifox_regularity_digest);
EXPORT_SYMBOL(lifox_regularity_verify);
EXPORT_SYMBOL(lifox_sample_subset);
EXPORT_SYMBOL(lifox_tc_hash);
