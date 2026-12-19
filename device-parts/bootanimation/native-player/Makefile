# SPDX-License-Identifier: Apache-2.0
CC ?= clang
CFLAGS ?= -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Wno-unused-parameter -Isrc
CORE_SRCS = src/paeonia_lz4.c src/paeonia_vec_raster.c src/paeonia_colorspace.c src/paeonia_audio.c src/paeonia_uobp.c
GLES_SRCS = $(CORE_SRCS) src/paeonia_renderer_gles.c

.PHONY: all test-cpu test-gpu clean

all: build/test_paeonia_option_c

build:
	mkdir -p build

build/test_paeonia_option_c: $(CORE_SRCS) tests/test_paeonia_option_c.c | build
	$(CC) $(CFLAGS) -pthread $(CORE_SRCS) tests/test_paeonia_option_c.c -lm -lpthread -ldl -o $@

test-cpu: build/test_paeonia_option_c
	./build/test_paeonia_option_c build

build/host_gles_verify: $(GLES_SRCS) tests/host_gles_verify.c | build
	$(CC) $(CFLAGS) $(GLES_SRCS) tests/host_gles_verify.c -lEGL -lGLESv2 -lm -ldl -o $@

test-gpu: build/host_gles_verify
	./build/host_gles_verify "" build

clean:
	rm -f build/test_paeonia_option_c build/host_gles_verify build/*.ppm
