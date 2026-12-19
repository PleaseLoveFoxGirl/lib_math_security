CC ?= cc
AR ?= ar
BUILD ?= build
KDIR ?= /lib/modules/$(shell uname -r)/build
MINGW_CC ?= x86_64-w64-mingw32-gcc
CFLAGS ?= -O2 -g
WARN := -Wall -Wextra -Wpedantic -Werror -std=c11
CPPFLAGS += -Ilib_math/include -Ilib_security/include
SODIUM_CFLAGS ?= $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBS ?= $(shell pkg-config --libs libsodium 2>/dev/null)

MATH_SRC := lib_math/src/lifox_math.c lib_math/src/lifox_fourier.c
SEC_SRC := lib_security/src/lifox_security.c
HEADERS := lib_math/include/lifox_math.h lib_math/include/lifox_fourier.h lib_security/include/lifox_security.h
MATH_OBJ := $(BUILD)/lifox_math.o
FOURIER_OBJ := $(BUILD)/lifox_fourier.o
SEC_OBJ := $(BUILD)/lifox_security.o
MATH_OBJS := $(MATH_OBJ) $(FOURIER_OBJ)
LIBS := $(BUILD)/liblifox_math.a $(BUILD)/liblifox_security.a
TESTS := $(BUILD)/test_core $(BUILD)/test_io $(BUILD)/test_differential $(BUILD)/test_fourier
MATH_LIBS := -lm

.PHONY: all libs check check-sanitize freestanding kernel windows-cross clean
all: libs $(TESTS)
libs: $(LIBS)

$(BUILD):
	mkdir -p $@

$(MATH_OBJ): lib_math/src/lifox_math.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -c $< -o $@
$(FOURIER_OBJ): lib_math/src/lifox_fourier.c lib_math/include/lifox_fourier.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -c $< -o $@
$(SEC_OBJ): $(SEC_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -c $< -o $@
$(BUILD)/liblifox_math.a: $(MATH_OBJS)
	$(AR) rcs $@ $(MATH_OBJS)
$(BUILD)/liblifox_security.a: $(SEC_OBJ)
	$(AR) rcs $@ $<

$(BUILD)/test_core: tests/test_lifox.c $(LIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $< $(MATH_OBJS) $(SEC_OBJ) -o $@
$(BUILD)/test_io: tests/test_io.c $(LIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $< $(MATH_OBJS) $(SEC_OBJ) -o $@
$(BUILD)/test_differential: tests/test_differential.c $(LIBS)
	$(CC) $(CPPFLAGS) $(SODIUM_CFLAGS) $(CFLAGS) $(WARN) $< $(MATH_OBJS) $(SEC_OBJ) $(SODIUM_LIBS) -o $@
$(BUILD)/test_fourier: tests/test_fourier.c $(LIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $< $(MATH_OBJS) $(SEC_OBJ) $(MATH_LIBS) -o $@

check: all freestanding
	cd $(BUILD) && ./test_core
	cd $(BUILD) && ./test_io
	cd $(BUILD) && ./test_differential
	cd $(BUILD) && ./test_fourier
	test -s $(BUILD)/lifox_math-free.o
	test -s $(BUILD)/lifox_fourier-free.o
	test -s $(BUILD)/security-free.o

check-sanitize:
	$(MAKE) BUILD=build/sanitize \
		CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" \
		check

freestanding: $(BUILD)/lifox_math-free.o $(BUILD)/lifox_fourier-free.o $(BUILD)/security-free.o

$(BUILD)/lifox_math-free.o: lib_math/src/lifox_math.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -DLIFOX_FREESTANDING \
		-ffreestanding -fno-builtin -fno-stack-protector -c $< -o $@

$(BUILD)/lifox_fourier-free.o: lib_math/src/lifox_fourier.c lib_math/include/lifox_fourier.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -DLIFOX_FREESTANDING \
		-ffreestanding -fno-builtin -fno-stack-protector -c $< -o $@

$(BUILD)/security-free.o: $(SEC_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -DLIFOX_FREESTANDING \
		-ffreestanding -fno-builtin -fno-stack-protector -c $< -o $@

kernel:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/lib_math/kernel modules
	$(MAKE) -C $(KDIR) M=$(CURDIR)/lib_security/kernel \
		KBUILD_EXTRA_SYMBOLS=$(CURDIR)/lib_math/kernel/Module.symvers modules

windows-cross: | $(BUILD)
	$(MINGW_CC) $(CPPFLAGS) $(CFLAGS) $(WARN) tests/test_lifox.c $(MATH_SRC) $(SEC_SRC) -o $(BUILD)/test_core.exe
	$(MINGW_CC) $(CPPFLAGS) $(CFLAGS) $(WARN) tests/test_io.c $(MATH_SRC) $(SEC_SRC) -o $(BUILD)/test_io.exe
	$(MINGW_CC) $(CPPFLAGS) $(CFLAGS) $(WARN) tests/test_fourier.c $(MATH_SRC) $(SEC_SRC) -o $(BUILD)/test_fourier.exe

clean:
	rm -rf build
