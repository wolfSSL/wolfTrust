/* partitions.c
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

/* Non-secure endpoint tables for the QEMU-hosted AArch64 ports. The guest
 * domains come from the generated manifest; nothing launches them until the
 * NS gateway lands, and launch verification fails closed meanwhile. */

#include "wolftrust/arch/aarch64/context.h"
#include "wolftrust/guest_verify.h"
#include "wolftrust/partition.h"
#include "memory_map.h"

#include <string.h>

#ifndef WT_TIMESLICE_MS
#define WT_TIMESLICE_MS 2U
#endif

/* No Normal world yet: the NS gateway (B3) enforces guest domains and
 * turns these endpoints on; until then the port offers none, so the core
 * schedules only Secure Partitions and idles on FF-A. */
#define WT_PORT_NS_GUESTS 0u

static wt_guest_config_t g_partition_configs[WT_MAX_GUESTS];
static wt_guest_runtime_t g_partition_runtime[WT_MAX_GUESTS];
static wt_guest_context_t g_partition_contexts[WT_MAX_GUESTS];
static uintptr_t g_bound_exec_bases[WT_MAX_GUESTS];
static size_t g_bound_exec_sizes[WT_MAX_GUESTS];

/* Security-state isolation, and with it every isolation level, needs a bus
 * fence between the Secure bands and the Normal world. */
#if defined(WT_PORT_NS_MEMORY_FENCE) && (WT_PORT_NS_MEMORY_FENCE == 1)
#define WT_PORT_SECURITY_STATE_CAPABILITY WT_CAPABILITY_SECURITY_STATE
#else
#define WT_PORT_SECURITY_STATE_CAPABILITY 0U
#endif

static const wt_profile_capabilities_t g_profile_capabilities = {
    .capabilities = WT_PORT_SECURITY_STATE_CAPABILITY |
                    WT_CAPABILITY_PRIVILEGE_STATE |
                    WT_CAPABILITY_ROT_ISOLATION |
                    WT_CAPABILITY_DOMAIN_ISOLATION |
                    WT_CAPABILITY_MEMORY_PROTECTION |
                    WT_CAPABILITY_INTERRUPT_ISOLATION |
                    WT_CAPABILITY_RESTART,
    .max_domains = 11U,
    .max_memory_resources_per_domain = 3U,
#if defined(WT_CONFORMANCE) && (WT_CONFORMANCE == 1)
    .max_interrupts_per_domain = 1U,
#else
    /* Manifest IRQs reach their FF-M owner only in conformance builds. */
    .max_interrupts_per_domain = 0U,
#endif
};

const wt_guest_measurement_t* wt_platform_guest_measurements(size_t* count)
{
    if (count != NULL) {
        *count = 0u;
    }
    return NULL;
}

static void wt_partitions_wire(void)
{
    size_t i;

    for (i = 0u; i < WT_MAX_GUESTS; ++i) {
        g_partition_configs[i].guest_id = (wt_guest_id_t)i;
        g_partition_configs[i].name[0] = 'g';
        g_partition_configs[i].name[1] = (char)('0' + i);
        g_partition_configs[i].name[2] = '\0';
        g_partition_configs[i].timeslice_ms = WT_TIMESLICE_MS;
        g_partition_configs[i].initial_state = WT_GUEST_STOPPED;
        g_partition_runtime[i].context = &g_partition_contexts[i];
    }
}

const wt_guest_config_t* wt_partitions_config_table(size_t* count)
{
    wt_partitions_wire();
    if (count != NULL) {
        *count = WT_PORT_NS_GUESTS;
    }
    return g_partition_configs;
}

wt_guest_runtime_t* wt_partitions_runtime_table(size_t* count)
{
    wt_partitions_wire();
    if (count != NULL) {
        *count = WT_PORT_NS_GUESTS;
    }
    return g_partition_runtime;
}

const wt_profile_capabilities_t* wt_partitions_profile_capabilities(void)
{
    return &g_profile_capabilities;
}

#if WT_MANIFEST_RUNTIME_CHECK || !defined(WT_TARGET_BUILD)
/* The port binds no Normal-world endpoint yet, so no guest row to compare. */
int wt_partitions_check_manifest(const wt_system_manifest_t* manifest)
{
    if (manifest == NULL || manifest->domains == NULL) {
        return -1;
    }
    return (WT_PORT_NS_GUESTS == 0u) ? 0 : -1;
}
#endif

void wt_partition_reset_runtime(const wt_guest_config_t* config,
                                wt_guest_runtime_t* runtime)
{
    uint32_t restart_count;
    uint32_t first_restart_tick;

    if (config == NULL || runtime == NULL) {
        return;
    }
    restart_count = runtime->restart_count;
    first_restart_tick = runtime->first_restart_tick;
    (void)memset(runtime, 0, sizeof(*runtime));
    runtime->context =
        &g_partition_contexts[(size_t)(runtime - g_partition_runtime)];
    (void)memset(runtime->context, 0, sizeof(*runtime->context));
    runtime->restart_count = restart_count;
    runtime->first_restart_tick = first_restart_tick;
    runtime->state = config->initial_state;
    runtime->context->sp_el0 = config->initial_msp_ns;
    runtime->context->pc = config->vector_table;
    if (config->guest_id >= WT_MAX_GUESTS ||
            g_bound_exec_sizes[config->guest_id] == 0U ||
            runtime->context->pc < g_bound_exec_bases[config->guest_id] ||
            runtime->context->pc >= g_bound_exec_bases[config->guest_id] +
                g_bound_exec_sizes[config->guest_id]) {
        runtime->context->pc = 0U;
        return;
    }
    runtime->context->elr = runtime->context->pc;
    runtime->context->frame_stacked = false;
}
