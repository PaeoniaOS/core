# SPDX-License-Identifier: Apache-2.0
CC ?= clang
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -Isrc
CORE_SRCS = src/uniohos_scene.c src/uniohos_wordmark.c src/uniohos_renderer_gles.c src/uniohos_uobp.c

.PHONY: all test-cpu test-gpu clean

all: build/uniohos-bootanim-host

build:
	mkdir -p build

build/uniohos-bootanim-host: $(CORE_SRCS) src/uniohos_ohos_main.c | build
	$(CC) $(CFLAGS) $(CORE_SRCS) src/uniohos_ohos_main.c -lm -ldl -o $@

test-cpu: build/uniohos-bootanim-host
	./build/uniohos-bootanim-host --self-test

build/host_gles_verify: $(CORE_SRCS) tests/host_gles_verify.c | build
	$(CC) $(CFLAGS) $(CORE_SRCS) tests/host_gles_verify.c -lEGL -lGLESv2 -lm -ldl -o $@

test-gpu: build/host_gles_verify
	./build/host_gles_verify "" build

clean:
	rm -f build/uniohos-bootanim-host build/host_gles_verify build/*.ppm
