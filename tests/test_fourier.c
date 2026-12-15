/* SPDX-License-Identifier: GPL-2.0-only */
#include "lifox_fourier.h"

#include <math.h>
#include <stdio.h>

struct fourier_test {
	double input[4];
	lifox_complex64 output[4];
};

static int read_sample(void *opaque, size_t index, double *value) {
	struct fourier_test *test = (struct fourier_test *)opaque;
	*value = test->input[index];
	return 0;
}

static int write_sample(void *opaque, size_t index,
						const lifox_complex64 *value) {
	struct fourier_test *test = (struct fourier_test *)opaque;
	test->output[index] = *value;
	return 0;
}

int main(void) {
	struct fourier_test test = {{1.0, 0.0, -1.0, 0.0}, {{0}}};
	if (lifox_fourier_transform(4, 2, read_sample, write_sample, &test))
		return 1;
	if (fabs(test.output[0].re) > 1e-9 || fabs(test.output[0].im) > 1e-9 ||
		fabs(test.output[1].re - 2.0) > 1e-9 || fabs(test.output[1].im) > 1e-9 ||
		fabs(test.output[2].re) > 1e-9 || fabs(test.output[2].im) > 1e-9 ||
		fabs(test.output[3].re - 2.0) > 1e-9 || fabs(test.output[3].im) > 1e-9)
		return 1;
	puts("Bounded-memory Fourier transform passed");
	return 0;
}
