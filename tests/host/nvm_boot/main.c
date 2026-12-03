/* main.c
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfTrust.
 *
 * wolfTrust is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfTrust is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/* Host proof of the boot anti-rollback floor store (WT-FFM-0050) over the
 * real wolfHSM NVM stack on the RAM flash simulator: the floor persists on a
 * store whose directory has no free entry but reclaimable ones. */

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/error-crypt.h"
#include "wolfssl/wolfcrypt/random.h"

#include "wolftrust/monitor.h"
#include "wolftrust/rollback.h"
#include "wolftrust/spm_gate.h"
#include "wolftrust/sync/mutex.h"
#include "wolftrust/services/hsm.h"
#include "wolftrust/services/vault_service.h"
#include "wolftrust/zeroize.h"
#include "psa/lifecycle.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_nvm.h"
#include "wolftrust/nvm_store.h"
#include "test_nvm_store.h"
#include "wolfhsm/wh_flash_ramsim.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RAMSIM_SECTOR 4096
#define RAMSIM_SIZE   (2 * RAMSIM_SECTOR)
#define RAMSIM_PAGE   8

#define TEST_GUESTS       2U
#define TEST_FILL_ID_BASE 0x0400U

whNvmContext g_wt_nvm_ctx;

static uint8_t g_flash_memory[RAMSIM_SIZE];
static whFlashRamsimCfg g_ramsim_cfg;
static whFlashRamsimCtx g_ramsim_ctx;
static int g_fail_key_reads;
static uint8_t g_key_bytes[32];

/* Fails any flash read that would return the seal key. */
static int test_flash_read(void* c, uint32_t off, uint32_t size,
                           uint8_t* data)
{
    int rc = whFlashRamsim_Read(c, off, size, data);

    if (rc == WH_ERROR_OK && g_fail_key_reads != 0 &&
            size >= sizeof(g_key_bytes) &&
            memcmp(data, g_key_bytes, sizeof(g_key_bytes)) == 0) {
        rc = WH_ERROR_ABORTED;
    }
    return rc;
}

static const whFlashCb g_ramsim_cb[1] = {{
    .Init          = whFlashRamsim_Init,
    .Cleanup       = whFlashRamsim_Cleanup,
    .PartitionSize = whFlashRamsim_PartitionSize,
    .WriteLock     = whFlashRamsim_WriteLock,
    .WriteUnlock   = whFlashRamsim_WriteUnlock,
    .Read          = test_flash_read,
    .Program       = whFlashRamsim_Program,
    .Erase         = whFlashRamsim_Erase,
    .Verify        = whFlashRamsim_Verify,
    .BlankCheck    = whFlashRamsim_BlankCheck,
}};
static whNvmFlashConfig g_nvm_flash_cfg;
static whNvmFlashContext g_nvm_flash_ctx;
static const whNvmCb g_nvm_cb[1] = {WH_NVM_FLASH_CB};
static whNvmConfig g_nvm_cfg;

static wt_scheduler_state_t g_sched;
static unsigned int g_quarantined;
static int g_failures;
static int g_seal_rng_failure;
static int g_seal_rng_calls;
static int g_seal_key_wipes;

const whFlashCb g_wt_hsm_flash_cb = WH_FLASH_RAMSIM_CB;

int wt_test_init_seal_rng(WC_RNG* rng, void* heap, int dev_id)
{
    if (g_seal_rng_failure != 0) {
        g_seal_rng_calls++;
        return RNG_FAILURE_E;
    }
    return wc_InitRng_ex(rng, heap, dev_id);
}

void wt_test_forceZero(void* memory, size_t size)
{
    wt_forceZero(memory, size);
    if (g_seal_rng_failure != 0 && size == 32U) {
        g_seal_key_wipes++;
    }
}

void* wt_hsm_flash_context(void)
{
    return &g_ramsim_ctx;
}

const void* wt_hsm_flash_config(void)
{
    return &g_ramsim_cfg;
}

int wt_nvm_store_bind(void)
{
    return wh_Nvm_Init(&g_wt_nvm_ctx, &g_nvm_cfg);
}

int wt_hsm_flash_format(void)
{
    /* The next flash init then starts from the erased part. */
    g_ramsim_cfg.initData = NULL;
    (void)memset(g_flash_memory, g_ramsim_cfg.erasedByte,
                 sizeof(g_flash_memory));
    return 0;
}

void wt_nvm_store_pin(void)
{
}

const wt_scheduler_state_t* wt_monitor_state(void)
{
    return &g_sched;
}

void wt_monitor_quarantine_guest(wt_guest_id_t guest_id)
{
    (void)guest_id;
    g_quarantined++;
}

const struct wt_guest_measurement* wt_platform_guest_measurements(
    size_t* count)
{
    if (count != NULL) {
        *count = 0U;
    }
    return NULL;
}

void wt_platform_panic(void)
{
    (void)printf("FAIL: unexpected platform panic\n");
    exit(1);
}

void wt_platform_system_reset(void)
{
    (void)printf("FAIL: unexpected platform reset\n");
    exit(1);
}

void wt_mutex_release_if_holder(wt_mutex_t* mutex, struct wt_co* co)
{
    (void)mutex;
    (void)co;
}

void wt_mutex_remove_waiter(wt_mutex_t* mutex, struct wt_co* co)
{
    (void)mutex;
    (void)co;
}

int wt_spm_transport_direct(wt_ffm_runtime_t* runtime, wt_spm_call_t* call)
{
    (void)runtime;
    (void)call;
    return WT_FFM_ERROR_STATE;
}

static void check(int ok, const char* what)
{
    if (ok) {
        (void)printf("PASS: %s\n", what);
    }
    else {
        (void)printf("FAIL: %s\n", what);
        g_failures++;
    }
}

static int test_nvm_up(void)
{
    (void)memset(g_flash_memory, 0xFF, sizeof(g_flash_memory));
    (void)memset(&g_ramsim_cfg, 0, sizeof(g_ramsim_cfg));
    g_ramsim_cfg.memory = g_flash_memory;
    g_ramsim_cfg.size = RAMSIM_SIZE;
    g_ramsim_cfg.sectorSize = RAMSIM_SECTOR;
    g_ramsim_cfg.pageSize = RAMSIM_PAGE;
    g_ramsim_cfg.erasedByte = 0xFF;
    (void)memset(&g_ramsim_ctx, 0, sizeof(g_ramsim_ctx));
    (void)memset(&g_nvm_flash_cfg, 0, sizeof(g_nvm_flash_cfg));
    g_nvm_flash_cfg.cb = g_ramsim_cb;
    g_nvm_flash_cfg.context = &g_ramsim_ctx;
    g_nvm_flash_cfg.config = &g_ramsim_cfg;
    (void)memset(&g_nvm_flash_ctx, 0, sizeof(g_nvm_flash_ctx));
    (void)memset(&g_nvm_cfg, 0, sizeof(g_nvm_cfg));
    g_nvm_cfg.cb = (whNvmCb*)g_nvm_cb;
    g_nvm_cfg.context = &g_nvm_flash_ctx;
    g_nvm_cfg.config = &g_nvm_flash_cfg;
    (void)memset(&g_wt_nvm_ctx, 0, sizeof(g_wt_nvm_ctx));
    return (wh_Nvm_Init(&g_wt_nvm_ctx, &g_nvm_cfg) == WH_ERROR_OK &&
            wt_hsm_vault_init(&g_wt_nvm_ctx) == 0) ? 0 : -1;
}

/* A store as boot sees it: bound with its seal key (and table). */
static int test_store_up(void)
{
    return (test_nvm_up() == 0 &&
            test_vault_store_ready(&g_wt_nvm_ctx) == WH_ERROR_OK) ? 0 : -1;
}

static int test_add(whNvmId id, uint8_t fill)
{
    whNvmMetadata meta;
    uint8_t data[16];

    (void)memset(data, fill, sizeof(data));
    (void)memset(&meta, 0, sizeof(meta));
    meta.id = id;
    meta.access = WH_NVM_ACCESS_ANY;
    meta.len = (whNvmSize)sizeof(data);
    return wh_Nvm_AddObject(&g_wt_nvm_ctx, &meta, (whNvmSize)sizeof(data),
                            data);
}

/* Leave the directory with no free entry and one reclaimable entry, the
 * steady state a supersede write leaves behind. */
static int test_fill_directory(void)
{
    uint32_t avail_size = 0U;
    uint32_t reclaim_size = 0U;
    whNvmId avail_objects = 0U;
    whNvmId reclaim_objects = 0U;
    whNvmId id = TEST_FILL_ID_BASE;

    for (;;) {
        if (wh_Nvm_GetAvailable(&g_wt_nvm_ctx, &avail_size, &avail_objects,
                                &reclaim_size, &reclaim_objects) !=
                WH_ERROR_OK) {
            return -1;
        }
        if (avail_objects <= 1U) {
            break;
        }
        if (test_add(id, 0x11U) != WH_ERROR_OK) {
            return -1;
        }
        id++;
    }
    if (test_add(TEST_FILL_ID_BASE, 0x22U) != WH_ERROR_OK) {
        return -1;
    }
    if (wh_Nvm_GetAvailable(&g_wt_nvm_ctx, &avail_size, &avail_objects,
                            &reclaim_size, &reclaim_objects) != WH_ERROR_OK) {
        return -1;
    }
    return (avail_objects == 0U && reclaim_objects >= 1U) ? 0 : -1;
}

static int test_avail_size(uint32_t* out)
{
    uint32_t reclaim_size = 0U;
    whNvmId avail_objects = 0U;
    whNvmId reclaim_objects = 0U;

    return wh_Nvm_GetAvailable(&g_wt_nvm_ctx, out, &avail_objects,
                               &reclaim_size, &reclaim_objects) ==
           WH_ERROR_OK ? 0 : -1;
}

/* Leave room for at least tables floor tables but not one more. */
static int test_fill_data(uint32_t tables)
{
    static uint8_t data[512];
    whNvmMetadata meta;
    uint32_t before = 0U;
    uint32_t after = 0U;
    uint32_t extent;
    uint32_t len;
    whNvmId id = TEST_FILL_ID_BASE;

    (void)memset(data, 0x33, sizeof(data));
    (void)memset(&meta, 0, sizeof(meta));
    meta.id = id++;
    meta.access = WH_NVM_ACCESS_ANY;
    meta.len = (whNvmSize)sizeof(wt_rollback_table_t);
    if (test_avail_size(&before) != 0 ||
            wh_Nvm_AddObject(&g_wt_nvm_ctx, &meta, meta.len, data) !=
                WH_ERROR_OK ||
            test_avail_size(&after) != 0 || after >= before) {
        return -1;
    }
    extent = before - after;
    while (after >= (tables + 1U) * extent) {
        len = after - tables * extent - (extent / 2U);
        if (len > sizeof(data)) {
            len = sizeof(data);
        }
        (void)memset(&meta, 0, sizeof(meta));
        meta.id = id++;
        meta.access = WH_NVM_ACCESS_ANY;
        meta.len = (whNvmSize)len;
        if (wh_Nvm_AddObject(&g_wt_nvm_ctx, &meta, (whNvmSize)len, data) !=
                WH_ERROR_OK || test_avail_size(&after) != 0) {
            return -1;
        }
    }
    return after >= tables * extent ? 0 : -1;
}

static int test_floor_is(uint32_t floor)
{
    wt_rollback_table_t table;
    whNvmMetadata meta;

    (void)memset(&table, 0, sizeof(table));
    (void)memset(&meta, 0, sizeof(meta));
    return wh_Nvm_GetMetadata(&g_wt_nvm_ctx, WT_HSM_ROLLBACK_TABLE_ID,
                              &meta) == WH_ERROR_OK &&
           meta.len == sizeof(table) &&
           wh_Nvm_Read(&g_wt_nvm_ctx, WT_HSM_ROLLBACK_TABLE_ID, 0U,
                       (whNvmSize)sizeof(table), (uint8_t*)&table) ==
               WH_ERROR_OK &&
           wt_rollback_table_valid(&table) && table.image_floor == floor;
}

static void test_floor_store_on_full_directory(void)
{
    int ret;

    check(test_store_up() == 0, "boot store initialized");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);

    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(3U);
    check(ret == WT_ROLLBACK_OK && g_quarantined == 0U && test_floor_is(3U),
          "first boot creates the floor table");

    check(test_fill_directory() == 0,
          "directory has no free entry but reclaimable ones");
    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(4U);
    check(ret == WT_ROLLBACK_OK,
          "WT-FFM-0050 floor advance persists on a full directory");
    check(g_quarantined == 0U, "no guest quarantined by the floor store");
    check(test_floor_is(4U), "persisted image floor matches the update");

    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(4U);
    check(ret == WT_ROLLBACK_OK && g_quarantined == 0U,
          "next boot at the same version accepts the persisted floor");

    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(5U);
    check(ret == WT_ROLLBACK_OK && g_quarantined == 0U && test_floor_is(5U),
          "a later update still advances the floor on the same store");

    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(4U);
    check(ret == WT_ROLLBACK_REFUSED && g_quarantined == TEST_GUESTS,
          "downgrade below the persisted floor is refused");
}

/* A floor table is created only with room left for its next supersede, so a
 * later floor advance never fails for space and quarantines every guest. */
static void test_floor_create_keeps_supersede_room(void)
{
    int created;
    int advanced;

    check(test_store_up() == 0 && test_fill_data(1U) == 0,
          "boot store holds room for one floor table but not two");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    created = wt_hsm_rollback_enforce(3U) == WT_ROLLBACK_OK &&
              test_floor_is(3U);
    g_quarantined = 0U;
    advanced = created && wt_hsm_rollback_enforce(4U) == WT_ROLLBACK_OK &&
               test_floor_is(4U);
    check(!created || advanced,
          "WT-FFM-0050 a created floor table can always be advanced");
}

/* A version-0 first boot already writes the table, so the first floor
 * advance on a vault that has since filled is a supersede, never a create. */
static void test_version_zero_boot_writes_table(void)
{
    int ret;

    check(test_store_up() == 0, "boot store initialized");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(0U);
    check(ret == WT_ROLLBACK_OK && g_quarantined == 0U && test_floor_is(0U),
          "a version-0 first boot writes the floor table");
    check(test_fill_directory() == 0,
          "directory has no free entry but reclaimable ones");
    g_quarantined = 0U;
    ret = wt_hsm_rollback_enforce(1U);
    check(ret == WT_ROLLBACK_OK && g_quarantined == 0U && test_floor_is(1U),
          "WT-FFM-0050 the first floor advance lands on a full vault");
}

static void test_seal_setup_failure(void)
{
    int ret;

    ret = test_nvm_up();
    check(ret == 0, "set up the RAM-backed NVM store for sealer setup");
    if (ret != 0) {
        return;
    }
    g_seal_rng_failure = 1;
    ret = wt_hsm_seal_init(&g_wt_nvm_ctx);
    g_seal_rng_failure = 0;
    check(ret != 0 && g_seal_rng_calls == 1,
          "sealer setup reports an unavailable RNG");
    check(g_seal_key_wipes == 1, "failed sealer setup wipes the key slot");
}

#if defined(WT_NVM_STORE_NATIVE)
/* A flash init erases the simulator; keep the current contents instead. */
static void test_keep_flash(void)
{
    static uint8_t snapshot[RAMSIM_SIZE];

    (void)memcpy(snapshot, g_flash_memory, sizeof(snapshot));
    g_ramsim_cfg.initData = snapshot;
}

static int test_bind(void)
{
    test_keep_flash();
    return wt_nvm_vault_bind();
}

static void test_native_seal_pair(void)
{
    whNvmId table = WT_HSM_VAULT_TABLE_ID;

    check(test_nvm_up() == 0 && test_bind() == WH_ERROR_OK &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, table, NULL) == WH_ERROR_OK,
          "a blank native store binds with the seal key and its table");
    check(wh_Nvm_DestroyObjects(&g_wt_nvm_ctx, 1U, &table) == WH_ERROR_OK,
          "counter table removed under the seal key");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    check(test_bind() == WH_ERROR_OK && wt_hsm_vault_was_reformatted() == 0 &&
          wt_hsm_vault_backend.set(5, -1, 1U, WT_VAULT_FLAG_SEALED,
                                   (const uint8_t*)"x", 1U) ==
              PSA_ERROR_NOT_SUPPORTED &&
          wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_REFUSED &&
          g_quarantined == TEST_GUESTS,
          "SECURED: a seal key without its table seals nothing and launches "
          "no guest, without a panic");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_ASSEMBLY_AND_TEST);
    check(test_bind() == WH_ERROR_OK && wt_hsm_vault_was_reformatted() != 0 &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, table, NULL) == WH_ERROR_OK,
          "ASSEMBLY_AND_TEST: the store is reformatted and flagged");
}

static void test_native_seal_key_lost(void)
{
    whNvmId key = WT_HSM_SEAL_KEY_ID;

    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_ASSEMBLY_AND_TEST);
    check(test_nvm_up() == 0 && test_bind() == WH_ERROR_OK &&
          wh_Nvm_DestroyObjects(&g_wt_nvm_ctx, 1U, &key) == WH_ERROR_OK,
          "seal key removed under its counter table");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    check(test_bind() == WH_ERROR_OK &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, key, NULL) == WH_ERROR_NOTFOUND &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, WT_HSM_VAULT_TABLE_ID, NULL) ==
              WH_ERROR_OK &&
          wt_hsm_vault_backend.set(5, -1, 1U, WT_VAULT_FLAG_SEALED,
                                   (const uint8_t*)"x", 1U) ==
              PSA_ERROR_NOT_SUPPORTED &&
          wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_REFUSED &&
          g_quarantined == TEST_GUESTS,
          "SECURED: a table without its seal key seals nothing and launches "
          "no guest, without a panic");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_ASSEMBLY_AND_TEST);
    check(test_bind() == WH_ERROR_OK &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, key, NULL) == WH_ERROR_OK &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, WT_HSM_VAULT_TABLE_ID, NULL) ==
              WH_ERROR_OK,
          "ASSEMBLY_AND_TEST: a table without its key is reformatted to both");
}

/* A seal key that cannot be read proves no mismatch, so even a provisioning
 * lifecycle keeps the store rather than reformatting it. */
static void test_native_seal_read_error(void)
{
    uint32_t avail = 0U;
    whNvmId before = 0U;
    whNvmId after = 0U;
    int rc;

    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_ASSEMBLY_AND_TEST);
    check(test_nvm_up() == 0 && test_bind() == WH_ERROR_OK &&
          wt_hsm_vault_backend.set(5, -1, 1U, 0U, (const uint8_t*)"x", 1U) ==
              PSA_SUCCESS &&
          wh_Nvm_Read(&g_wt_nvm_ctx, WT_HSM_SEAL_KEY_ID, 0U,
                      (whNvmSize)sizeof(g_key_bytes), g_key_bytes) ==
              WH_ERROR_OK &&
          wh_Nvm_GetAvailable(&g_wt_nvm_ctx, &avail, &before, NULL, NULL) ==
              WH_ERROR_OK,
          "a provisioned store holds an object beside the key and table");
    g_fail_key_reads = 1;
    g_quarantined = 0U;
    rc = test_bind();
    g_fail_key_reads = 0;
    check(rc == WH_ERROR_OK && wh_Nvm_GetAvailable(&g_wt_nvm_ctx, &avail,
                                                   &after, NULL, NULL) ==
              WH_ERROR_OK && after == before &&
          wt_hsm_vault_backend.set(6, -1, 1U, WT_VAULT_FLAG_SEALED,
                                   (const uint8_t*)"x", 1U) ==
              PSA_ERROR_NOT_SUPPORTED &&
          wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_REFUSED &&
          g_quarantined == TEST_GUESTS,
          "a seal key read error keeps the store and launches no guest");
    wt_forceZero(g_key_bytes, sizeof(g_key_bytes));
}

/* A populated store whose header carries the WNV1 magic. */
static int test_wnv1_store(void)
{
    uint32_t rec[4];

    if (test_nvm_up() != 0 || test_bind() != WH_ERROR_OK) {
        return -1;
    }
    (void)memcpy(rec, g_flash_memory, sizeof(rec));
    rec[0] = 0x31564E57U;
    rec[2] = ~rec[0];
    (void)memcpy(g_flash_memory, rec, sizeof(rec));
    return 0;
}

static uint32_t test_header_magic(void)
{
    uint32_t magic;

    (void)memcpy(&magic, g_flash_memory, sizeof(magic));
    return magic;
}

static void test_native_wnv1_refused(void)
{
    whNvmMetadata meta;

    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    check(test_wnv1_store() == 0 && test_bind() == WH_ERROR_OK &&
              wh_Nvm_GetMetadata(&g_wt_nvm_ctx, WT_HSM_ROLLBACK_TABLE_ID,
                                 &meta) != WH_ERROR_OK &&
              wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_REFUSED &&
              g_quarantined != 0U && test_header_magic() == 0x31564E57U,
          "SECURED: a WNV1 store is kept, refuses every op, launches no guest");
}

static void test_native_floors_kept(void)
{
    whNvmId floors = WT_HSM_ROLLBACK_TABLE_ID;

    check(test_nvm_up() == 0 && test_bind() == WH_ERROR_OK &&
          wt_hsm_vault_floors_provisioned() == 0,
          "a blank store has not provisioned floors yet");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    check(wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_OK && test_floor_is(1U) &&
          wt_hsm_vault_floors_provisioned() == 1,
          "the first boot writes the floors and records them");
    check(wh_Nvm_DestroyObjects(&g_wt_nvm_ctx, 1U, &floors) == WH_ERROR_OK,
          "floor table lost");
    check(wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_REFUSED &&
          g_quarantined != 0U &&
          wh_Nvm_GetMetadata(&g_wt_nvm_ctx, floors, NULL) == WH_ERROR_NOTFOUND,
          "SECURED: recorded floors that went missing are not recreated");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_ASSEMBLY_AND_TEST);
    g_quarantined = 0U;
    check(wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_OK && test_floor_is(1U),
          "ASSEMBLY_AND_TEST: missing floors are recreated");
}

/* Floors written in a store with no room left to record them. */
static void test_native_floors_unrecorded(void)
{
    check(test_store_up() == 0 && test_fill_data(3U) == 0,
          "store left room for the floor tables but not the mark");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_ASSEMBLY_AND_TEST);
    g_quarantined = 0U;
    check(wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_OK && test_floor_is(1U) &&
          g_quarantined == 0U && wt_hsm_vault_floors_provisioned() == 0,
          "ASSEMBLY_AND_TEST: unrecorded floors retry on the next boot");
    wt_hsm_set_boot_lifecycle(PSA_LIFECYCLE_SECURED);
    g_quarantined = 0U;
    check(wt_hsm_rollback_enforce(1U) == WT_ROLLBACK_REFUSED &&
          g_quarantined == TEST_GUESTS &&
          wt_hsm_vault_floors_provisioned() == 0,
          "SECURED: floors the store cannot record quarantine every guest");
}
#endif

int main(void)
{
    (void)memset(&g_sched, 0, sizeof(g_sched));
    g_sched.guest_count = TEST_GUESTS;

    test_floor_store_on_full_directory();
    test_floor_create_keeps_supersede_room();
    test_version_zero_boot_writes_table();
    test_seal_setup_failure();

#if defined(WT_NVM_STORE_NATIVE)
    test_native_seal_pair();
    test_native_seal_key_lost();
    test_native_seal_read_error();
    test_native_wnv1_refused();
    test_native_floors_kept();
    test_native_floors_unrecorded();
#endif

    if (g_failures != 0) {
        return 1;
    }
    (void)printf("PASS: boot rollback floor store\n");
    return 0;
}
