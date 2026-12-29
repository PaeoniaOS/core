# SPDX-License-Identifier: Apache-2.0
# Offline / cross-compile Makefile for PaeoniaOS / dijun on-demand package installer.
# Default binary remains dijun_pkg_direct_install for 100% backward compatibility,
# with a symlink alias paeonia_pkg_direct_install for multi-device reuse.

CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra
LDFLAGS ?= -pthread
OUT_DIR ?= build

ANCO_V3_SRC := ../../anco-runtime/src/host/dijun_anco_apk_install_v3_core.c
WITH_ANCO_V3 ?= $(shell [ -f "$(ANCO_V3_SRC)" ] && echo 1 || echo 0)

INCLUDES := -I. -Ihap-signer -I../app/native

SIGNER_SRCS := \
	hap-signer/cms_pkcs7.c \
	hap-signer/codesign_block.c \
	hap-signer/profile_gen.c \
	hap-signer/sha256_p256.c \
	hap-signer/zip_inflate_hap.c

PKG_CORE_SRCS := \
	pkg_direct_core.c \
	anco_opt1_pkg_ctl.c \
	$(SIGNER_SRCS)

EXTRA_DEFS :=
ifeq ($(WITH_ANCO_V3),1)
	PKG_CORE_SRCS += $(ANCO_V3_SRC)
	EXTRA_DEFS += -DDIJUN_PKG_DIRECT_WITH_ANCO_V3 -DDIJUN_ANCO_V2_UNIT_TEST
endif

PRIMARY_BIN := $(OUT_DIR)/dijun_pkg_direct_install
ALIAS_BIN := $(OUT_DIR)/paeonia_pkg_direct_install
OPT1_BIN := $(OUT_DIR)/dijun_anco_opt1_pkg_ctl
SIGNER_BIN := $(OUT_DIR)/dijun_hap_signer

.PHONY: all alias opt1 signer clean

all: $(PRIMARY_BIN) $(ALIAS_BIN)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(PRIMARY_BIN): $(PKG_CORE_SRCS) dijun_pkg_direct_install_main.c | $(OUT_DIR)
	$(CC) $(CFLAGS) -pthread $(EXTRA_DEFS) $(INCLUDES) $(PKG_CORE_SRCS) dijun_pkg_direct_install_main.c $(LDFLAGS) -o $@

$(ALIAS_BIN): $(PRIMARY_BIN)
	ln -sfn dijun_pkg_direct_install $@

alias: $(ALIAS_BIN)

$(OPT1_BIN): anco_opt1_pkg_ctl.c dijun_anco_opt1_pkg_ctl_main.c | $(OUT_DIR)
	$(CC) $(CFLAGS) -pthread $(INCLUDES) anco_opt1_pkg_ctl.c dijun_anco_opt1_pkg_ctl_main.c $(LDFLAGS) -o $@

opt1: $(OPT1_BIN)

$(SIGNER_BIN): $(SIGNER_SRCS) hap-signer/dijun_hap_signer.c | $(OUT_DIR)
	$(CC) $(CFLAGS) -pthread $(INCLUDES) $(SIGNER_SRCS) hap-signer/dijun_hap_signer.c $(LDFLAGS) -o $@

signer: $(SIGNER_BIN)

clean:
	rm -f $(PRIMARY_BIN) $(ALIAS_BIN) $(OPT1_BIN) $(SIGNER_BIN)
