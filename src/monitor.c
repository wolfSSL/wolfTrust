/* monitor.c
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
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#include "wolftrust/ffm_boot.h"
#include "wolftrust/arch.h"
#include "wolftrust/guest_verify.h"
#include "wolftrust/monitor.h"
#include "wolftrust/restart_policy.h"
#include "wolftrust/spm.h"
#include "wolftrust/static_assert.h"
#include "wolftrust_manifest_generated.h"

#include <stdbool.h>

#ifdef WT_ENGINE_HSM
#include "wolftrust/sched/tasklet.h"
#include "wolftrust/services/hsm.h"
#endif
#ifdef WT_LAUNCH_DEBUG
void wt_platform_launch_debug(int code, uint32_t guest);
#endif
#ifdef CONFIG_VNET
#include "wolftrust/services/vnet_service.h"
#endif
#if defined(CONFIG_TPM) || defined(CONFIG_PKCS11)
#include "wolftrust/spm_sched.h"
#endif

static wt_scheduler_state_t g_scheduler;
#if WT_MANIFEST_RUNTIME_CHECK
static wt_spm_t g_spm;
#else
/* Without the runtime validator only the generator vouches for features. */
WT_STATIC_ASSERT((WT_GEN_MANIFEST_FEATURES & WT_MANIFEST_FEATURE_IPC) != 0U &&
                 (WT_GEN_MANIFEST_FEATURES & ~WT_MANIFEST_FEATURE_IPC) == 0U,
                 "the manifest needs features the SPM does not provide");
#endif
#if defined(WT_MANIFEST_NEG_PROBE) && \
    ((WT_MANIFEST_NEG_PROBE == 1) || (WT_MANIFEST_NEG_PROBE == 2))
#if !WT_MANIFEST_RUNTIME_CHECK
#error "WT_MANIFEST_NEG_PROBE 1 and 2 need WT_MANIFEST_RUNTIME_CHECK=1"
#endif
static wt_system_manifest_t g_wt_manifest_neg_probe;
#endif
/* Restart-engine event counters: non-static so the hardware harness can read
 * them by symbol over the debug port (UART markers can interleave-split). */
volatile uint32_t g_wt_restart_events;
volatile uint32_t g_wt_quarantine_events;
/* WT-FFM-0049 launch-verification outcome, one bit per guest. */
volatile uint32_t g_wt_launch_verified_mask;
volatile uint32_t g_wt_launch_refused_mask;
#if WT_MAX_GUESTS > 1
/* WT-SYS-0002: guests still awaiting their pre-first-dispatch re-measurement.
 * Boot verifies every guest up front, but a guest scheduled first can tamper a
 * peer's flash before the peer runs, so each guest is re-measured immediately
 * before its first dispatch. One bit per guest, cleared once re-measured. */
volatile uint32_t g_wt_first_dispatch_pending;
#endif
/* Consecutive slice expiries the current guest spent in Non-secure Handler
 * mode, where it cannot be switched out; past the limit it is restarted. */
#ifndef WT_GUEST_HANDLER_SLICE_LIMIT
#define WT_GUEST_HANDLER_SLICE_LIMIT 50U
#endif
#if WT_GUEST_HANDLER_SLICE_LIMIT < 1 || WT_GUEST_HANDLER_SLICE_LIMIT > 0xFFFFFFFF
#error "WT_GUEST_HANDLER_SLICE_LIMIT must be 1 to 0xFFFFFFFF"
#endif
static uint32_t g_handler_slices;
/* WT-FFM-0052 runtime re-measurement counters (harness reads by symbol). */
volatile uint32_t g_wt_runtime_verify_pass;
volatile uint32_t g_wt_runtime_verify_fail;
#ifdef WT_ENGINE_HSM
static wt_guest_id_t g_pending_tasklet_guest;
static bool g_pending_tasklet_guest_valid;
#endif

static void wt_schedule_next_guest(void) __attribute__((noreturn));
#ifdef WT_ENGINE_HSM
static void wt_dispatch_hsm_tasklet(wt_guest_id_t guest_id);
#endif

static wt_guest_runtime_t* wt_guest_runtime(wt_guest_id_t guest_id)
{
    if (guest_id >= g_scheduler.guest_count) {
        return NULL;
    }

    return &g_scheduler.runtime[guest_id];
}

static const wt_guest_config_t* wt_guest_config(wt_guest_id_t guest_id)
{
    if (guest_id >= g_scheduler.guest_count) {
        return NULL;
    }

    return &g_scheduler.configs[guest_id];
}

#ifdef WT_ENGINE_HSM
static bool wt_hsm_tasklet_runnable(wt_guest_id_t guest_id)
{
    wt_tasklet_t *tasklet = wt_hsm_guest_tasklet(guest_id);

    if (tasklet == NULL) {
        return false;
    }

    /* A wake that landed while the tasklet was tick-preempted between its
     * NOTREADY poll and its block is latched, not delivered: promote it
     * here so the request it announced is served on the next dispatch. */
    if (wt_tasklet_state(tasklet) == WT_TASKLET_BLOCKED &&
            wt_tasklet_wake_pending(tasklet)) {
        wt_tasklet_wake(tasklet);
    }

    return wt_tasklet_state(tasklet) == WT_TASKLET_RUNNABLE;
}
#endif

#ifdef WT_ENGINE_HSM
static void wt_resume_pending_tasklet_guest(void) __attribute__((noreturn));
static void wt_resume_pending_tasklet_guest(void)
{
    wt_guest_id_t guest_id;

    if (!g_pending_tasklet_guest_valid) {
        wt_platform_panic();
    }

    guest_id = g_pending_tasklet_guest;
    g_pending_tasklet_guest_valid = false;
    wt_dispatch_hsm_tasklet(guest_id);
    wt_schedule_next_guest();
}
#endif

static wt_guest_id_t wt_find_next_runnable(wt_guest_id_t start,
                                           wt_scheduler_rep_t *rep)
{
    size_t attempts;

    for (attempts = 0; attempts < g_scheduler.guest_count; ++attempts) {
        wt_guest_id_t candidate = (start + attempts) % g_scheduler.guest_count;
        wt_guest_runtime_t* runtime = wt_guest_runtime(candidate);

        if (runtime == NULL) {
            continue;
        }
        if (runtime->remaining_delay_ticks > 0U) {
            continue;
        }
        if (runtime->state == WT_GUEST_WAITING_HSM) {
#ifdef WT_ENGINE_HSM
            if (wt_hsm_tasklet_runnable(candidate)) {
                if (rep != NULL) {
                    *rep = WT_SCHED_REP_HSM;
                }
                return candidate;
            }
            wt_platform_note_hsm_wait_skip(candidate);
#endif
            continue;
        }
        if (runtime->state == WT_GUEST_READY ||
            runtime->state == WT_GUEST_RUNNING) {
            if (rep != NULL) {
                *rep = WT_SCHED_REP_NS;
            }
            return candidate;
        }
    }

    return g_scheduler.guest_count;
}

/* WT-SYS-0002 / WT-FFM-0049: measure a guest before it may enter its domain.
 * Guests without a launch policy pass through; a required guest with no
 * pinned record, no executable window, or a failed pin is refused. */
static int wt_verify_guest_launch(wt_guest_id_t guest_id)
{
    const wt_guest_config_t* config = wt_guest_config(guest_id);
    const wt_guest_measurement_t* records;
    const wt_guest_measurement_t* record = NULL;
    const wt_memory_window_t* window = NULL;
    size_t record_count = 0U;
    size_t i;
    int ret;

    if (config == NULL) {
        return WT_GUEST_VERIFY_ERROR_ARGUMENT;
    }
    if (config->launch_required == 0U) {
        return WT_GUEST_VERIFY_OK;
    }

    for (i = 0U; i < config->memory_window_count; ++i) {
        if ((config->memory_windows[i].attributes & WT_MEM_ATTR_EXEC) != 0U) {
            window = &config->memory_windows[i];
            break;
        }
    }

    records = wt_platform_guest_measurements(&record_count);
    for (i = 0U; records != NULL && i < record_count; ++i) {
        if (records[i].guest_id == (uint32_t)guest_id) {
            record = &records[i];
            break;
        }
    }

    if (window == NULL || record == NULL) {
        ret = WT_GUEST_VERIFY_ERROR_ARGUMENT;
    }
    else {
        ret = wt_guest_verify_image((const void*)window->base,
                                    (size_t)window->size, record,
                                    config->launch_min_version);
    }

#if defined(WT_GUEST_FLASH_WRP) && (WT_GUEST_FLASH_WRP == 1)
    /* A verified image is only trustworthy if a peer Non-secure guest cannot
     * reprogram it in flash between now and any later resume. Require the
     * guest's sectors to be hardware write-protected (WRP); fail closed
     * otherwise so a mis-provisioned board never launches an unprotected guest. */
    if (ret == WT_GUEST_VERIFY_OK) {
        ret = wt_platform_guest_flash_wrp_ok(window->base,
                                             (size_t)window->size);
    }
#endif

    if (ret == WT_GUEST_VERIFY_OK) {
        bool recorded = false;

        g_wt_launch_verified_mask |= (uint32_t)1U << guest_id;
        for (i = 0U; i < wt_guest_measurement_count(); ++i) {
            const wt_guest_measurement_t* entry =
                wt_guest_measurement_get(i, NULL);

            if (entry != NULL && entry->guest_id == (uint32_t)guest_id) {
                recorded = true;
                break;
            }
        }
        if (!recorded) {
            (void)wt_guest_measurement_record(record, config->name);
        }
    }
    else {
        g_wt_launch_refused_mask |= (uint32_t)1U << guest_id;
    }

    return ret;
}

static void wt_tick_restart_backoff(void)
{
    size_t i;

    for (i = 0; i < g_scheduler.guest_count; ++i) {
        wt_guest_runtime_t* runtime = &g_scheduler.runtime[i];

        if (runtime->remaining_delay_ticks > 0U) {
            runtime->remaining_delay_ticks--;
        }
        if (runtime->remaining_delay_ticks == 0U &&
            runtime->state == WT_GUEST_RESTARTING) {
            /* A relaunch is a launch: the image must still match its pin
             * before the domain is re-entered. */
            if (wt_verify_guest_launch((wt_guest_id_t)i) ==
                    WT_GUEST_VERIFY_OK) {
                wt_partition_reset_runtime(&g_scheduler.configs[i],
                                           runtime);
            }
            else {
                runtime->state = WT_GUEST_FAULTED;
                g_wt_quarantine_events++;
            }
        }
    }
}

static const wt_memory_window_t* wt_find_restart_clear_window(
    const wt_guest_config_t* config)
{
    size_t i;

    if (config == NULL) {
        return NULL;
    }

    for (i = 0; i < config->memory_window_count; ++i) {
        if ((config->memory_windows[i].attributes & WT_MEM_ATTR_RESTART_CLEAR) != 0U) {
            return &config->memory_windows[i];
        }
    }

    return NULL;
}

static void wt_apply_partition(wt_guest_id_t guest_id)
{
    const wt_guest_config_t* config = wt_guest_config(guest_id);

    if (config == NULL) {
        wt_platform_panic();
    }

    wt_platform_program_memory_windows(config->memory_windows,
                                       config->memory_window_count);
    wt_arch_program_guest_domain(config->memory_regions,
                               config->memory_region_count);
    /* Per-guest irq_mask is authoritative. Guests that want IRQ-driven
     * VNET RX must list WT_VNET_RX_IRQ in their partition config; the
     * dispatch-time reflection in wt_vnet_service_refresh_irq still
     * maintains the pending bit either way, so poll-only guests work
     * via vnet_rx_poll without touching the NVIC. */
    wt_arch_apply_irq_mask(&config->irq_mask);
}

static void wt_dispatch_guest(wt_guest_id_t guest_id)
{
    const wt_guest_config_t* config = wt_guest_config(guest_id);
    wt_guest_runtime_t* runtime = wt_guest_runtime(guest_id);

    if (config == NULL || runtime == NULL) {
        wt_platform_panic();
    }

#if WT_MAX_GUESTS > 1
    /* WT-SYS-0002: re-measure a guest immediately before its first dispatch,
     * so a peer that tampered its flash after boot verification but before it
     * ran cannot launch an unverified image. On mismatch fault the guest and
     * let the scheduler pick another (bounded: each guest re-measures once). */
    if ((g_wt_first_dispatch_pending & ((uint32_t)1U << guest_id)) != 0U) {
        g_wt_first_dispatch_pending &= ~((uint32_t)1U << guest_id);
        if (wt_verify_guest_launch(guest_id) != WT_GUEST_VERIFY_OK) {
            runtime->state = WT_GUEST_FAULTED;
            g_wt_quarantine_events++;
            wt_schedule_next_guest();
        }
    }
#endif

    /* Stop the departing guest's SysTick before replacing its memory
     * protection; a short residual period can otherwise fault in the
     * departing guest's handler under the arriving guest's MPU. */
    wt_arch_guest_context_prepare(guest_id, runtime->context);
    wt_apply_partition(guest_id);
    runtime->state = WT_GUEST_RUNNING;
    g_scheduler.current_guest = guest_id;
    g_scheduler.current_rep = WT_SCHED_REP_NS;
#ifdef CONFIG_VNET
    wt_vnet_service_refresh_irq(guest_id);
#endif
    wt_arch_start_secure_timer(config->timeslice_ms);
    wt_arch_guest_context_restore(runtime->context);
}

#ifdef WT_ENGINE_HSM
static void wt_dispatch_hsm_tasklet(wt_guest_id_t guest_id)
{
    const wt_guest_config_t* config = wt_guest_config(guest_id);
    wt_guest_runtime_t* runtime = wt_guest_runtime(guest_id);
    wt_tasklet_t *tasklet;

    if (config == NULL || runtime == NULL ||
        runtime->state != WT_GUEST_WAITING_HSM) {
        wt_platform_panic();
    }

    tasklet = wt_hsm_guest_tasklet(guest_id);
    if (tasklet == NULL) {
        wt_platform_panic();
    }

#if WT_MAX_GUESTS > 1
    wt_apply_partition(guest_id);
#endif
    g_scheduler.current_guest = guest_id;
    g_scheduler.current_rep = WT_SCHED_REP_HSM;
    wt_arch_start_secure_timer(config->timeslice_ms);
#if WT_MAX_GUESTS > 1
    /* The tasklet completes back into this guest's NS thread via BXNS, not an
     * exception return, so its NS bank must be reinstated here or it resumes
     * on the previous guest's CONTROL_NS/MSP_NS. */
    wt_arch_restore_guest_bank(runtime->context);
#endif
    (void)wt_tasklet_resume(tasklet);
}
#endif

static void wt_save_running_guest(const wt_trap_frame_t* frame)
{
    wt_guest_runtime_t* current;
    wt_guest_state_t state;

    if (g_scheduler.guest_count == 0U) {
        return;
    }

    if (g_scheduler.current_rep != WT_SCHED_REP_NS) {
        return;
    }

    current = wt_guest_runtime(g_scheduler.current_guest);
    if (current != NULL &&
        (current->state == WT_GUEST_RUNNING ||
         current->state == WT_GUEST_WAITING_HSM)) {
        state = current->state;
        wt_arch_guest_context_capture(current->context, frame);
        current->state = (state == WT_GUEST_WAITING_HSM) ?
                         WT_GUEST_WAITING_HSM : WT_GUEST_READY;
    }
}

static void wt_restart_guest(wt_guest_id_t guest_id, wt_fault_reason_t reason)
{
    const wt_guest_config_t* config = wt_guest_config(guest_id);
    wt_guest_runtime_t* runtime = wt_guest_runtime(guest_id);
    const wt_memory_window_t* restart_window;

    if (config == NULL || runtime == NULL) {
        wt_platform_panic();
    }

    runtime->last_fault = reason;
#if defined(WT_SPM_CLIENT_SWEEP)
    /* Quarantined or restarted, the guest will never close its handles. */
    wt_spm_client_gone(-(psa_client_id_t)(guest_id + 1U));
#endif
#ifdef CONFIG_VNET
    wt_vnet_service_reset_guest(guest_id);
#endif
#if defined(CONFIG_TPM) || defined(CONFIG_PKCS11)
    wt_spm_interface_client_departed((uint32_t)guest_id);
#endif
#ifdef WT_ENGINE_HSM
    (void)wt_hsm_reset_guest(guest_id);
#endif
    restart_window = wt_find_restart_clear_window(config);
    if (restart_window != NULL) {
        wt_arch_zero_guest_memory(restart_window->base, restart_window->size);
    }
#if defined(WT_GUEST_RESTART) && (WT_GUEST_RESTART == 1)
    if (wt_restart_policy_evaluate(config->restart_policy.restart_limit,
                                   config->restart_policy.restart_window_ticks,
                                   g_scheduler.monotonic_ticks,
                                   &runtime->restart_count,
                                   &runtime->first_restart_tick) !=
            WT_RESTART_DECISION_FAULT) {
        runtime->state = WT_GUEST_RESTARTING;
        g_wt_restart_events++;
        runtime->remaining_delay_ticks =
            config->restart_policy.initial_delay_ticks;
        return;
    }
#endif
    /* FAULTED is terminal until an external policy action resets or
     * reinitializes the partition. */
    runtime->state = WT_GUEST_FAULTED;
    g_wt_quarantine_events++;
}

static bool wt_all_guests_terminal(void)
{
    size_t i;

    for (i = 0U; i < g_scheduler.guest_count; ++i) {
        if (g_scheduler.runtime[i].state != WT_GUEST_FAULTED &&
            g_scheduler.runtime[i].state != WT_GUEST_STOPPED) {
            return false;
        }
    }
    return true;
}

static void wt_schedule_next_guest(void)
{
    wt_guest_id_t next_guest;
    wt_scheduler_rep_t rep = WT_SCHED_REP_NS;

    g_handler_slices = 0U;

    if (g_scheduler.guest_count == 0U) {
        wt_platform_all_guests_faulted();
    }

    for (;;) {
        next_guest = wt_find_next_runnable((g_scheduler.current_guest + 1U) %
                                           g_scheduler.guest_count,
                                           &rep);

        if (next_guest >= g_scheduler.guest_count) {
            if (wt_all_guests_terminal()) {
                wt_platform_all_guests_faulted();
            }
            /* Backoff must run after the fault handler has unwound. */
            if (wt_arch_in_handler_mode()) {
                wt_arch_return_to_idle_thread(wt_schedule_next_guest);
            }
            wt_arch_wait_for_interrupt();
            continue;
        }

        wt_arch_quarantine_pending_irqs(&g_scheduler.configs[next_guest].irq_mask);
        if (rep == WT_SCHED_REP_NS) {
            wt_dispatch_guest(next_guest);
        }
#ifdef WT_ENGINE_HSM
        else {
            if (wt_arch_in_handler_mode()) {
                g_pending_tasklet_guest = next_guest;
                g_pending_tasklet_guest_valid = true;
                wt_arch_return_to_secure_thread(wt_resume_pending_tasklet_guest);
            }

            wt_dispatch_hsm_tasklet(next_guest);
        }
#endif
    }
}

void wt_monitor_init(void)
{
    size_t count;
    size_t i;
#if WT_MANIFEST_RUNTIME_CHECK
    int spm_result;
#endif
    int launch_ret;

    wt_platform_init();

#if defined(WT_MANIFEST_NEG_PROBE) && \
    ((WT_MANIFEST_NEG_PROBE == 1) || (WT_MANIFEST_NEG_PROBE == 2))
    /* Corrupted-manifest activation negative: strip the required IPC feature
     * bit (probe 1) or declare isolation level 2 (probe 2) so validation must
     * refuse the manifest and the standing panic path below halts boot before
     * any partition or guest is scheduled. Never built into production
     * images. */
    g_wt_manifest_neg_probe = *wt_generated_manifest_get();
#if WT_MANIFEST_NEG_PROBE == 2
    g_wt_manifest_neg_probe.isolation_profile = WT_ISOLATION_PROFILE_LEVEL_2;
#else
    g_wt_manifest_neg_probe.features = 0U;
#endif
    spm_result = wt_spm_init(&g_spm, &g_wt_manifest_neg_probe,
                             WT_MANIFEST_FEATURE_IPC,
                             wt_partitions_profile_capabilities());
#elif WT_MANIFEST_RUNTIME_CHECK
    spm_result = wt_spm_init(&g_spm, wt_generated_manifest_get(),
                             WT_MANIFEST_FEATURE_IPC,
                             wt_partitions_profile_capabilities());
#endif
#if WT_MANIFEST_RUNTIME_CHECK
    if (spm_result != WT_SPM_VALID) {
        wt_platform_panic();
    }
#endif

    g_scheduler.configs = wt_partitions_config_table(&count);
    g_scheduler.runtime = wt_partitions_runtime_table(&count);
#if WT_MANIFEST_RUNTIME_CHECK
    if (wt_partitions_check_manifest(wt_spm_manifest(&g_spm)) != 0) {
        wt_platform_panic();
    }
    for (i = 0; i < count; ++i) {
        if (wt_partition_validate_profile(
                wt_partitions_profile_capabilities(),
                g_scheduler.configs[i].port.provided_capabilities) !=
                    WT_PORT_VALID) {
            wt_platform_panic();
        }
    }
#endif
    wt_ffm_boot_init();
    g_scheduler.guest_count = count;
    g_scheduler.current_guest = 0U;
    g_scheduler.current_rep = WT_SCHED_REP_NS;
    g_scheduler.monotonic_ticks = 0U;
#ifdef WT_ENGINE_HSM
    g_pending_tasklet_guest = 0U;
    g_pending_tasklet_guest_valid = false;
#endif
#ifdef CONFIG_VNET
    wt_vnet_service_init();
#endif

    for (i = 0; i < count; ++i) {
        g_scheduler.runtime[i].restart_count = 0U;
        g_scheduler.runtime[i].first_restart_tick = 0U;
        wt_partition_reset_runtime(&g_scheduler.configs[i], &g_scheduler.runtime[i]);
        if (!wt_arch_guest_context_ready(g_scheduler.runtime[i].context)) {
            wt_platform_panic();
        }
        launch_ret = wt_verify_guest_launch((wt_guest_id_t)i);
#ifdef WT_LAUNCH_DEBUG
        if (launch_ret != WT_GUEST_VERIFY_OK) {
            wt_platform_launch_debug(launch_ret, (uint32_t)i);
        }
#endif
        if (launch_ret != WT_GUEST_VERIFY_OK) {
            g_scheduler.runtime[i].state = WT_GUEST_FAULTED;
            g_wt_quarantine_events++;
        }
    }
#if WT_MAX_GUESTS > 1
    /* Arm the pre-first-dispatch re-measurement for every guest; a faulted
     * guest is never dispatched, so its bit simply never fires. */
    g_wt_first_dispatch_pending = (count >= 32U) ? 0xFFFFFFFFu :
                                  (((uint32_t)1U << count) - 1U);
#endif
}

void wt_monitor_start(void)
{
    wt_guest_id_t next_guest;

    wt_arch_mask_all_guest_irqs();
    next_guest = wt_find_next_runnable(0U, NULL);
    if (next_guest >= g_scheduler.guest_count) {
        wt_platform_all_guests_faulted();
    }

    wt_dispatch_guest(next_guest);
}

static void wt_restart_overrun(const wt_trap_frame_t* frame,
                               wt_fault_reason_t reason)
{
    wt_platform_log_fault(g_scheduler.current_guest, reason, 0U,
                          wt_arch_trap_pc(frame));
    wt_arch_guest_abandon_handler();
    wt_restart_guest(g_scheduler.current_guest, reason);
    wt_schedule_next_guest();
}

/* Give back the enables the guest had, never one its manifest withholds. */
static void wt_tick_restore_irq_enables(wt_irq_mask_t* enables)
{
    const wt_guest_config_t* config = wt_guest_config(g_scheduler.current_guest);
    size_t i;

    if (g_scheduler.current_rep != WT_SCHED_REP_NS || config == NULL) {
        return;
    }
    for (i = 0U; i < WT_MAX_IRQ_WORDS; ++i) {
        enables->words[i] &= config->irq_mask.words[i];
    }
    wt_arch_apply_irq_mask(enables);
}

/* Secure code is never abandoned mid-call, so a limit reached inside an FF-M
 * call is enforced at the first tick back in the guest, Handler or Thread. */
static bool wt_handler_overrun(const wt_trap_frame_t* frame)
{
    if (g_scheduler.current_rep != WT_SCHED_REP_NS ||
            g_handler_slices < WT_GUEST_HANDLER_SLICE_LIMIT) {
        return false;
    }
    wt_restart_overrun(frame, WT_FAULT_HANDLER_OVERRUN);
    return true;
}

void wt_monitor_on_secure_timer(const wt_trap_frame_t* frame)
{
    wt_irq_mask_t enables;

    g_scheduler.monotonic_ticks++;
    wt_arch_read_guest_irq_enables(&enables);
    wt_arch_mask_all_guest_irqs();
    /* Secure IRQs share the tick's priority and SVC and faults sit above it,
     * so a tick in Secure Handler mode preempted Secure code a Non-secure
     * handler called; the Secure main thread means a Thread-mode call. */
    if (g_scheduler.current_rep == WT_SCHED_REP_NS) {
        if (wt_arch_trap_from_secure_main_thread()) {
            g_handler_slices = 0U;
        }
        else if (g_handler_slices < WT_GUEST_HANDLER_SLICE_LIMIT &&
                (wt_arch_trap_from_guest_handler() ||
                 wt_arch_trap_from_secure_handler())) {
            g_handler_slices++;
        }
    }
#ifdef WT_ENGINE_HSM
    if (wt_tasklet_current() != (wt_tasklet_t *)0) {
        wt_guest_id_t tasklet_guest =
            wt_hsm_guest_for_tasklet(wt_tasklet_current());

        wt_tick_restart_backoff();
        /* Preempt only a genuine HSM tasklet that is physically executing
         * on its PSP. FF-M SP coroutines share this machinery but resolve
         * to no HSM guest, and a tick inside the bootstrap's switch window
         * (current already updated, PendSV not yet taken) would corrupt
         * the in-flight switch — the confboot silent-hang/INVPC flake. */
        if (tasklet_guest < g_scheduler.guest_count &&
            g_scheduler.runtime[tasklet_guest].state == WT_GUEST_WAITING_HSM &&
            wt_arch_trap_from_secure_thread()) {
            (void)wt_tasklet_request_preempt();
        }
        else {
            wt_tick_restore_irq_enables(&enables);
        }
        return;
    }
    if (wt_platform_secure_service_active()) {
        wt_tick_restore_irq_enables(&enables);
        return;
    }
#endif
    if (!wt_arch_trap_from_guest_thread()) {
        wt_tick_restart_backoff();
        if (!wt_arch_trap_from_guest_handler() || !wt_handler_overrun(frame)) {
            wt_tick_restore_irq_enables(&enables);
        }
        return;
    }
    wt_tick_restart_backoff();
    if (wt_handler_overrun(frame)) {
        return;
    }
#if WT_MAX_GUESTS > 1
    /* Guests switch only in Thread mode, so the NS IRQ state stays one
     * guest's; a guest that returned to Thread with an IRQ still active is
     * not switched out holding it. */
    if (g_scheduler.current_rep == WT_SCHED_REP_NS &&
            wt_arch_guest_irq_active()) {
        wt_restart_overrun(frame, WT_FAULT_IRQ_LEFT_ACTIVE);
        return;
    }
    /* A system handler such a guest left active would hold off the peer's. */
    wt_arch_guest_drop_handler_active();
#endif
    g_handler_slices = 0U;
#if WT_MAX_GUESTS == 1
    /* No peer to switch to: a running guest keeps the CPU. One quarantined
     * since the last tick, or one with an abandoned IRQ still to retire (one
     * retires per exit), still leaves through the scheduler. */
    if (g_scheduler.current_rep == WT_SCHED_REP_NS &&
            !wt_arch_guest_retire_pending() &&
            wt_guest_runtime(g_scheduler.current_guest) != NULL &&
            wt_guest_runtime(g_scheduler.current_guest)->state ==
                WT_GUEST_RUNNING) {
        wt_tick_restore_irq_enables(&enables);
        return;
    }
#endif
    wt_save_running_guest(frame);
    wt_schedule_next_guest();
}

void wt_monitor_on_guest_fault(const wt_trap_frame_t* frame,
                               wt_fault_reason_t reason)
{
    wt_guest_runtime_t* current = wt_guest_runtime(g_scheduler.current_guest);

    if (current == NULL) {
        wt_platform_panic();
    }

    wt_arch_mask_all_guest_irqs();
    wt_arch_guest_context_capture(current->context, frame);
    wt_platform_log_fault(g_scheduler.current_guest,
                          reason,
                          wt_arch_read_fault_address(),
                          wt_arch_trap_pc(frame));
#if defined(WT_CONFORMANCE) && (WT_CONFORMANCE == 1)
    /* The Arm suite's PROGRAMMER-ERROR checks that fault inside the NS client
     * (e.g. dereferencing a Secure address as an iovec array) expect a system
     * restart so val resumes off its flash boot flag; upstream platforms get
     * this from a PAL watchdog. Production keeps the graceful per-guest
     * restart below instead. */
    wt_platform_system_reset();
#endif
    wt_arch_guest_abandon_handler();
    wt_restart_guest(g_scheduler.current_guest, reason);
    wt_schedule_next_guest();
}

/* Refuse a guest from outside the fault path (launch policy, anti-rollback,
 * runtime verification): terminal FAULTED, never entered until an external
 * policy action reinitializes it. */
void wt_monitor_quarantine_guest(wt_guest_id_t guest_id)
{
    wt_guest_runtime_t* runtime = wt_guest_runtime(guest_id);

    if (runtime == NULL) {
        return;
    }

#if defined(WT_SPM_CLIENT_SWEEP)
    wt_spm_client_gone(-(psa_client_id_t)(guest_id + 1U));
#endif
#ifdef CONFIG_VNET
    wt_vnet_service_reset_guest(guest_id);
#endif
#if defined(CONFIG_TPM) || defined(CONFIG_PKCS11)
    wt_spm_interface_client_departed((uint32_t)guest_id);
#endif
#ifdef WT_ENGINE_HSM
    (void)wt_hsm_reset_guest(guest_id);
#endif
    runtime->state = WT_GUEST_FAULTED;
    g_wt_quarantine_events++;
    g_wt_launch_refused_mask |= (uint32_t)1U << guest_id;
}

/* WT-FFM-0052 / WT-SYS-0013: on-demand post-boot re-measurement. Re-hash the
 * guest's executable window against its manifest-pinned digest; any mismatch
 * (or a launch-required guest that can no longer be measured) drives it through
 * the fail-closed quarantine path instead of trusting the boot-time
 * measurement. A guest with no launch policy has nothing pinned and passes. */
int wt_runtime_verify_guest(wt_guest_id_t guest_id)
{
    const wt_guest_config_t* config = wt_guest_config(guest_id);
    const wt_guest_measurement_t* records;
    const wt_guest_measurement_t* record = NULL;
    const wt_memory_window_t* window = NULL;
    size_t record_count = 0U;
    size_t i;
    int ret;

    if (config == NULL) {
        return WT_GUEST_VERIFY_ERROR_ARGUMENT;
    }

    for (i = 0U; i < config->memory_window_count; ++i) {
        if ((config->memory_windows[i].attributes & WT_MEM_ATTR_EXEC) != 0U) {
            window = &config->memory_windows[i];
            break;
        }
    }
    records = wt_platform_guest_measurements(&record_count);
    for (i = 0U; records != NULL && i < record_count; ++i) {
        if (records[i].guest_id == (uint32_t)guest_id) {
            record = &records[i];
            break;
        }
    }

    ret = wt_runtime_verify_decide(
        (window != NULL) ? (const void*)window->base : NULL,
        (window != NULL) ? (size_t)window->size : 0u,
        record, config->launch_min_version, (int)config->launch_required);

    if (wt_runtime_verify_should_quarantine(ret)) {
        g_wt_runtime_verify_fail++;
        wt_monitor_quarantine_guest(guest_id);
    }
    else {
        g_wt_runtime_verify_pass++;
    }
    return ret;
}

const wt_scheduler_state_t* wt_monitor_state(void)
{
    return &g_scheduler;
}
