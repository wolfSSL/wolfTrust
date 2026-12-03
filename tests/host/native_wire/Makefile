# Makefile
#
# Copyright (C) 2026 wolfSSL Inc.
#
# This file is part of wolfTrust.
#
# wolfTrust is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfTrust is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA

ROOT    := ../../..
WOLFHSM := $(ROOT)/lib/wolfHSM
WOLFSSL := $(ROOT)/lib/wolfSSL
WOLFPSA := $(ROOT)/lib/wolfPSA

CC ?= cc
BUILD_DIR ?= build
# SP_DIRECT=1 builds the direct P-256 keyvault path of the profiles below extended
SP_DIRECT ?= 0

CFLAGS := \
    -DWOLFSSL_USER_SETTINGS -DWT_ENGINE_NATIVE=1 \
    -UHAVE_CONFIG_H \
    -DWOLFHSM_CFG_NO_CRYPTO \
    -DWOLFHSM_CFG_NO_SYS_TIME \
    -I. \
    -I$(ROOT)/include \
    -I$(WOLFHSM) \
    -I$(WOLFSSL) \
    -std=c11 -O0 -g -Wall -Wextra -Werror -pedantic \
    -Wno-unused-function -Wno-unused-parameter
ifeq ($(SP_DIRECT),1)
CFLAGS += -DWOLFPSA_ECC_SP_DIRECT -I$(WOLFPSA)
endif
# VAULT_ECC=0 builds the vault without P-256 key operations, as tiny does;
# KEYVAULT_P256=1 keeps the backend's P-256 for an ECC attestation key.
VAULT_ECC ?= 1
KEYVAULT_P256 ?= $(VAULT_ECC)
NO_ECC := $(if $(filter 00,$(VAULT_ECC)$(KEYVAULT_P256)),1,0)
CFLAGS += -DWT_VAULT_ECC=$(VAULT_ECC) -DWT_KEYVAULT_P256=$(KEYVAULT_P256)
ifeq ($(NO_ECC),1)
CFLAGS += -DWT_NO_ECC=1
endif
CFLAGS += $(EXTRA_CFLAGS)

# wolfCrypt's ECC sources need GNU libc declarations that strict C11
# hides; wolfTrust and test sources keep the strict flags above.
WC_CFLAGS := $(filter-out -std=c11 -Werror -pedantic -Wextra,$(CFLAGS))

# The native crypto wire and its key backend over a RAM-backed NVM store:
# native_wire.c is port-free, so the packet parser and every operation run
# here exactly as SERVICE_HSM's submit hook drives them on target.
_WT_SRCS := \
    $(ROOT)/src/services/native/native_wire.c \
    $(ROOT)/src/services/native/keyvault.c \
    $(ROOT)/src/services/wolfhsm/wt_hsm_aead.c \
    $(ROOT)/src/services/wolfhsm/wt_hsm_vault.c

_WH_SRCS := \
    $(WOLFHSM)/src/wh_nvm.c \
    $(WOLFHSM)/src/wh_nvm_flash.c \
    $(WOLFHSM)/src/wh_flash_ramsim.c \
    $(WOLFHSM)/src/wh_flash_unit.c \
    $(WOLFHSM)/src/wh_utils.c

_WC_SRCS := \
    $(WOLFSSL)/wolfcrypt/src/aes.c      \
    $(WOLFSSL)/wolfcrypt/src/coding.c   \
    $(WOLFSSL)/wolfcrypt/src/ecc.c      \
    $(WOLFSSL)/wolfcrypt/src/sp_int.c   \
    $(WOLFSSL)/wolfcrypt/src/wolfmath.c \
    $(WOLFSSL)/wolfcrypt/src/sha256.c   \
    $(WOLFSSL)/wolfcrypt/src/random.c   \
    $(WOLFSSL)/wolfcrypt/src/memory.c   \
    $(WOLFSSL)/wolfcrypt/src/error.c    \
    $(WOLFSSL)/wolfcrypt/src/logging.c  \
    $(WOLFSSL)/wolfcrypt/src/hash.c     \
    $(WOLFSSL)/wolfcrypt/src/wc_port.c  \
    $(WOLFSSL)/wolfcrypt/src/misc.c
ifeq ($(SP_DIRECT),1)
_WC_SRCS += $(WOLFSSL)/wolfcrypt/src/sp_c32.c $(WOLFSSL)/wolfcrypt/src/sp_c64.c
_WP_SRCS := $(WOLFPSA)/src/psa_p256.c
endif
ifeq ($(NO_ECC),1)
_WC_SRCS := $(filter-out %/ecc.c %/sp_int.c %/wolfmath.c,$(_WC_SRCS))
endif

CFLAGS += -I$(ROOT)/tests/host/support
ifeq ($(NVM_STORE),native)
CFLAGS += -DWT_NVM_STORE_NATIVE=1
_WT_SRCS += $(ROOT)/src/services/nvm_native.c
endif

_TEST_SRCS := main.c

# ASN=1 builds the keyvault as TPM 2.0 and PKCS#11 do, converting r||s through DER.
ASN ?= 0
ifeq ($(ASN),1)
CFLAGS += -DCONFIG_PKCS11=1
WC_CFLAGS += -DCONFIG_PKCS11=1
_WC_SRCS += $(WOLFSSL)/wolfcrypt/src/asn.c
endif

_WT_OBJS   := $(patsubst %.c,wt_%.o,$(notdir $(_WT_SRCS)))
_WH_OBJS   := $(patsubst %.c,wh_%.o,$(notdir $(_WH_SRCS)))
_WC_OBJS   := $(patsubst %.c,wc_%.o,$(notdir $(_WC_SRCS)))
_WP_OBJS   := $(patsubst %.c,wp_%.o,$(notdir $(_WP_SRCS)))
_TEST_OBJS := $(patsubst %.c,%.o,$(notdir $(_TEST_SRCS)))

ALL_OBJS := $(addprefix $(BUILD_DIR)/,$(_WT_OBJS) $(_WH_OBJS) $(_WC_OBJS) \
    $(_WP_OBJS) $(_TEST_OBJS))
TEST_BIN := $(BUILD_DIR)/test_native_wire

.PHONY: all run compilers sanitize valgrind clean

all: $(TEST_BIN)

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/wt_keyvault.o: $(ROOT)/src/services/native/keyvault.c ../zeroize_probe.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -include ../zeroize_probe.h \
		-Dwc_RNG_GenerateBlock=wt_test_generate_block -c -o $@ $<

$(BUILD_DIR)/wt_native_wire.o: $(ROOT)/src/services/native/native_wire.c ../zeroize_probe.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) -include ../zeroize_probe.h \
		-Dwc_InitSha256_ex=wt_test_init_sha256 -c -o $@ $<

$(BUILD_DIR)/wt_%.o: $(ROOT)/src/services/native/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/wt_%.o: $(ROOT)/src/services/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/wt_%.o: $(ROOT)/src/services/wolfhsm/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/wh_%.o: $(WOLFHSM)/src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/wc_%.o: $(WOLFSSL)/wolfcrypt/src/%.c | $(BUILD_DIR)
	$(CC) $(WC_CFLAGS) -c -o $@ $<

$(BUILD_DIR)/wp_%.o: $(WOLFPSA)/src/%.c | $(BUILD_DIR)
	$(CC) $(WC_CFLAGS) -c -o $@ $<

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(TEST_BIN): $(ALL_OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(EXTRA_LDFLAGS) -o $@ $(ALL_OBJS)

run: $(TEST_BIN)
	$(TEST_BIN)
	@result=0; \
	$(TEST_BIN) --aes-setup-failure >$(BUILD_DIR)/aes_setup_failure.log 2>&1 || result=$$?; \
	if [ "$$result" -ne 1 ]; then \
	    cat $(BUILD_DIR)/aes_setup_failure.log; exit 1; \
	fi; \
	if ! grep -q '^PASS: AEAD setup failure returns safely$$' $(BUILD_DIR)/aes_setup_failure.log; then \
	    cat $(BUILD_DIR)/aes_setup_failure.log; exit 1; \
	fi; \
	printf '%s\n' 'PASS: AEAD setup failure remains a failed test'
	$(MAKE) --no-print-directory all BUILD_DIR=$(BUILD_DIR)/asn ASN=1
	$(BUILD_DIR)/asn/test_native_wire
ifneq ($(SP_DIRECT),1)
	$(MAKE) --no-print-directory SP_DIRECT=1 BUILD_DIR=$(BUILD_DIR)/direct \
	    $(BUILD_DIR)/direct/test_native_wire
	$(BUILD_DIR)/direct/test_native_wire
	@printf '%s\n' 'PASS: native wire on the direct P-256 path'
endif
ifeq ($(VAULT_ECC)$(SP_DIRECT),10)
	$(MAKE) --no-print-directory VAULT_ECC=0 BUILD_DIR=$(BUILD_DIR)/noecc \
	    $(BUILD_DIR)/noecc/test_native_wire
	$(BUILD_DIR)/noecc/test_native_wire
	$(MAKE) --no-print-directory VAULT_ECC=0 KEYVAULT_P256=1 \
	    BUILD_DIR=$(BUILD_DIR)/iakecc $(BUILD_DIR)/iakecc/test_native_wire
	$(BUILD_DIR)/iakecc/test_native_wire
	@printf '%s\n' 'PASS: native wire without vault P-256'
endif

compilers:
	$(MAKE) clean run CC=gcc BUILD_DIR=$(BUILD_DIR)/gcc
	$(MAKE) clean run CC=clang BUILD_DIR=$(BUILD_DIR)/clang

sanitize:
	$(MAKE) clean run CC=clang \
		BUILD_DIR=$(BUILD_DIR)/sanitize \
		EXTRA_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
		EXTRA_LDFLAGS="-fsanitize=address,undefined"

valgrind: $(TEST_BIN)
	valgrind --error-exitcode=1 --leak-check=full $(TEST_BIN)

clean:
	rm -rf $(BUILD_DIR)
