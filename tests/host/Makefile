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
# along with this program; if not, see <https://www.gnu.org/licenses/>.

SHELL := /bin/bash
CC ?= cc
BUILD_ROOT ?= build
TEST_KIND ?= unit
LOG_FILE ?= $(BUILD_ROOT)/logs/$(TEST_KIND).log
VERBOSE ?= 0
EXTRA_CFLAGS ?=

ifeq ($(VERBOSE),1)
SUBMAKE_FLAGS := --no-print-directory
else
SUBMAKE_FLAGS := --no-print-directory -s
endif

UNIT_SUITES := domain manifest manifest_ports lifecycle monitor guest_verify rollback sp_recovery \
    fabric_windows periph irq_claim rt700_trng rt700_xspi rt700_lifecycle \
    mcxn947_flash mcxn947_lifecycle mcxn947_rng \
    spm \
    vnet wolfhsm_loopback wolfhsm_relay tpm_relay pkcs11_relay \
    tpm_client tpm_local_provider pkcs11_client pkcs11_proxy pkcs11_provider \
    crypto_profile asn_codec pkcs11_secure_heap native_wire \
    native_wire_client psa_secure_crypto \
    keystore_isolation \
    attestation_service attestation attestation_token \
    attestation_golden attestation_negatives attestation_replay \
    attestation_iak attestation_hmac attest_restore ffm_domain sp_layout tasklet_priv port_binding silicon_rev boot_handoff \
    spm_gate \
    flash_nvm ffm_veneer secure_layout \
    vault_service storage_service ps_service keystore_ipc negatives qcbor_shim \
    fwu_service runtime_verify psa_ffm_client psa_storage_client vnet_relay \
    psa_headers nvm_boot conf_nvm_sync fwu_restore spm_start layout_config boot_seed \
    manifest_render port_flash h5_rng fabric_sau ns_entry_scrub footprint_classify spm_core \
    nvm_native key_face vault_txn
# Suites that also run over the native NVM store (NVM_STORE=native).
NVM_NATIVE_SUITES := vault_service nvm_boot ps_service storage_service \
    negatives psa_storage_client native_wire key_face
# A registered port's own suites (tests/host/<soc>_*/) run without a shared edit.
UNIT_SUITES += $(filter-out $(UNIT_SUITES),$(patsubst %/Makefile,%,$(wildcard \
    $(addsuffix _*/Makefile,$(notdir $(patsubst %/port.json,%,$(wildcard ../../port/*/port.json)))))))

.PHONY: all test test-vault-ccm test-compilers test-sanitize test-valgrind \
    print-suites clean

# The vault and seal callers rerun with WT_AEAD=ccm after the main pass
VAULT_CCM_SUITES := native_wire ps_service keystore_ipc negatives nvm_boot \
    psa_storage_client psa_secure_crypto

all: test

print-suites:
	@echo $(UNIT_SUITES)

test:
	@set -e -o pipefail; mkdir -p "$$(dirname "$(LOG_FILE)")"; : > "$(LOG_FILE)"; \
	for suite in $(UNIT_SUITES); do \
		suite_log="$(BUILD_ROOT)/logs/$(TEST_KIND)-$$suite.log"; \
		echo "RUN: $(TEST_KIND)/$$suite"; \
		echo "RUN: $(TEST_KIND)/$$suite" >> "$(LOG_FILE)"; \
		if [ "$(VERBOSE)" = "1" ]; then \
			if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean run \
				CC="$(CC)" BUILD_DIR="$(BUILD_ROOT)/$$suite" \
				EXTRA_CFLAGS="$(EXTRA_CFLAGS)" \
				2>&1 | tee "$$suite_log"; then \
				status=0; \
			else \
				status=$${PIPESTATUS[0]}; \
			fi; \
		else \
			if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean run \
				CC="$(CC)" BUILD_DIR="$(BUILD_ROOT)/$$suite" \
				EXTRA_CFLAGS="$(EXTRA_CFLAGS)" \
				> "$$suite_log" 2>&1; then \
				status=0; \
			else \
				status=$$?; \
			fi; \
		fi; \
		cat "$$suite_log" >> "$(LOG_FILE)"; \
		if [ $$status -ne 0 ]; then \
			echo "FAIL: $(TEST_KIND)/$$suite"; cat "$$suite_log"; exit 1; \
		fi; \
		grep '^PASS:' "$$suite_log" || true; \
		echo "PASS: $(TEST_KIND)/$$suite"; \
	done
	@set -e -o pipefail; for suite in $(NVM_NATIVE_SUITES); do \
		suite_log="$(BUILD_ROOT)/logs/$(TEST_KIND)-$$suite-nvm-native.log"; \
		echo "RUN: $(TEST_KIND)/$$suite (native NVM store)"; \
		if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean run NVM_STORE=native \
			CC="$(CC)" BUILD_DIR="$(BUILD_ROOT)/$$suite-nvm-native" \
			EXTRA_CFLAGS="$(EXTRA_CFLAGS)" > "$$suite_log" 2>&1; then \
			status=0; \
		else \
			status=$$?; \
		fi; \
		cat "$$suite_log" >> "$(LOG_FILE)"; \
		if [ $$status -ne 0 ]; then \
			echo "FAIL: $(TEST_KIND)/$$suite (native NVM store)"; \
			cat "$$suite_log"; exit 1; \
		fi; \
		echo "PASS: $(TEST_KIND)/$$suite (native NVM store)"; \
	done
	@echo "PASS: $(TEST_KIND)/all"; echo "LOG: $(LOG_FILE)"
ifneq ($(TEST_KIND),vault-ccm)
	@$(MAKE) --no-print-directory test-vault-ccm CC="$(CC)" \
		BUILD_ROOT="$(BUILD_ROOT)" EXTRA_CFLAGS="$(EXTRA_CFLAGS)"
endif

test-vault-ccm:
	@$(MAKE) --no-print-directory test TEST_KIND=vault-ccm CC="$(CC)" \
		UNIT_SUITES="$(VAULT_CCM_SUITES)" \
		BUILD_ROOT="$(BUILD_ROOT)/vault-ccm" \
		LOG_FILE="$(BUILD_ROOT)/vault-ccm/logs/vault-ccm.log" \
		EXTRA_CFLAGS="$(EXTRA_CFLAGS) -DWT_AEAD_CCM"

test-compilers:
	$(MAKE) test TEST_KIND=compiler CC="$(CC)" \
		BUILD_ROOT="$(BUILD_ROOT)/compiler"

test-sanitize: TEST_KIND=sanitizer
test-sanitize: LOG_FILE=$(BUILD_ROOT)/logs/sanitizer.log

test-sanitize:
	@set -e -o pipefail; mkdir -p "$$(dirname "$(LOG_FILE)")"; : > "$(LOG_FILE)"; \
	for suite in $(UNIT_SUITES); do \
		suite_log="$(BUILD_ROOT)/logs/sanitizer-$$suite.log"; \
		echo "RUN: sanitizer/$$suite"; \
		echo "RUN: sanitizer/$$suite" >> "$(LOG_FILE)"; \
		if [ "$(VERBOSE)" = "1" ]; then \
			if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean sanitize \
				BUILD_DIR="$(BUILD_ROOT)/sanitize/$$suite" \
				2>&1 | tee "$$suite_log"; then \
				status=0; \
			else \
				status=$${PIPESTATUS[0]}; \
			fi; \
		else \
			if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean sanitize \
				BUILD_DIR="$(BUILD_ROOT)/sanitize/$$suite" \
				> "$$suite_log" 2>&1; then \
				status=0; \
			else \
				status=$$?; \
			fi; \
		fi; \
		cat "$$suite_log" >> "$(LOG_FILE)"; \
		if [ $$status -ne 0 ]; then \
			echo "FAIL: sanitizer/$$suite"; cat "$$suite_log"; exit 1; \
		fi; \
		echo "PASS: sanitizer/$$suite"; \
	done
	@echo "PASS: sanitizer/all"; echo "LOG: $(LOG_FILE)"

test-valgrind: TEST_KIND=valgrind
test-valgrind: LOG_FILE=$(BUILD_ROOT)/logs/valgrind.log

test-valgrind:
	@set -e -o pipefail; mkdir -p "$$(dirname "$(LOG_FILE)")"; : > "$(LOG_FILE)"; \
	for suite in $(UNIT_SUITES); do \
		suite_log="$(BUILD_ROOT)/logs/valgrind-$$suite.log"; \
		echo "RUN: valgrind/$$suite"; \
		echo "RUN: valgrind/$$suite" >> "$(LOG_FILE)"; \
		if [ "$(VERBOSE)" = "1" ]; then \
			if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean valgrind \
				BUILD_DIR="$(BUILD_ROOT)/valgrind/$$suite" \
				2>&1 | tee "$$suite_log"; then \
				status=0; \
			else \
				status=$${PIPESTATUS[0]}; \
			fi; \
		else \
			if $(MAKE) $(SUBMAKE_FLAGS) -C $$suite clean valgrind \
				BUILD_DIR="$(BUILD_ROOT)/valgrind/$$suite" \
				> "$$suite_log" 2>&1; then \
				status=0; \
			else \
				status=$$?; \
			fi; \
		fi; \
		cat "$$suite_log" >> "$(LOG_FILE)"; \
		if [ $$status -ne 0 ]; then \
			echo "FAIL: valgrind/$$suite"; cat "$$suite_log"; exit 1; \
		fi; \
		echo "PASS: valgrind/$$suite"; \
	done
	@echo "PASS: valgrind/all"; echo "LOG: $(LOG_FILE)"

clean:
	@for suite in $(UNIT_SUITES); do \
		$(MAKE) -C $$suite clean; \
	done
	rm -rf $(BUILD_ROOT)
