/* SPDX-License-Identifier: GPL-2.0-only */
#include "lifox_fourier.h"

#ifndef LIFOX_FREESTANDING
#include <math.h>
#include <stdlib.h>

#define LIFOX_FOURIER_MAX_BLOCK 4096u
#define LIFOX_FOURIER_TAU 6.283185307179586476925286766559

int lifox_fourier_transform(size_t count, size_t block_size,
							lifox_fourier_read_fn read,
							lifox_fourier_write_fn write, void *ctx)
{
	lifox_complex64 *block;
	size_t base;

	if (!read || !write || (count && !block_size) ||
		block_size > LIFOX_FOURIER_MAX_BLOCK)
		return -1;
	if (!count)
		return 0;
	block = (lifox_complex64 *)calloc(block_size, sizeof(*block));
	if (!block)
		return -2;

	for (base = 0; base < count; base += block_size) {
		size_t end = base + block_size;
		size_t k;
		if (end < base || end > count)
			end = count;
		for (k = base; k < end; k++) {
			size_t n;
			double re = 0.0, im = 0.0;
			for (n = 0; n < count; n++) {
				double sample;
				double angle;
				if (read(ctx, n, &sample)) {
					free(block);
					return -3;
				}
				angle = -LIFOX_FOURIER_TAU *
						((double)k * (double)n / (double)count);
				re += sample * cos(angle);
				im += sample * sin(angle);
			}
			block[k - base].re = re;
			block[k - base].im = im;
		}
		for (k = base; k < end; k++) {
			if (write(ctx, k, &block[k - base])) {
				free(block);
				return -4;
			}
		}
	}
	free(block);
	return 0;
}
#else
int lifox_fourier_transform(size_t count, size_t block_size,
							lifox_fourier_read_fn read,
							lifox_fourier_write_fn write, void *ctx)
{
	(void)count;
	(void)block_size;
	(void)read;
	(void)write;
	(void)ctx;
	return -5;
}
#endif
