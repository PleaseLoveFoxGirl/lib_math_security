/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LIFOX_FOURIER_H
#define LIFOX_FOURIER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	double re;
	double im;
} lifox_complex64;

typedef int (*lifox_fourier_read_fn)(void *ctx, size_t index, double *value);
typedef int (*lifox_fourier_write_fn)(void *ctx, size_t index,
									  const lifox_complex64 *value);

/*
 * Bounded-memory, out-of-core DFT. The callbacks may address data larger than
 * RAM; block_size limits scratch allocation and is also a scheduling hint.
 * This is a numerical transform, never a source of cryptographic entropy.
 */
int lifox_fourier_transform(size_t count, size_t block_size,
							lifox_fourier_read_fn read,
							lifox_fourier_write_fn write, void *ctx);

#ifdef __cplusplus
}
#endif
#endif
