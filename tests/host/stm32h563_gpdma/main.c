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

/* Host suite for port/stm32h563/gpdma.c: every channel ends stopped, Secure,
 * privileged and locked, over a GPDMA model whose registers can refuse. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "gpdma.h"

static int checks;
static int failures;

#define EXPECT(cond, what) \
    do { \
        checks++; \
        if (!(cond)) { \
            (void)fprintf(stderr, "line %d: %s\n", __LINE__, (what)); \
            failures++; \
        } \
    } while (0)

#define CTRLS 2u
#define CFG_REGS 3u

/* Register state, the cells the driver writes, and faults: a dead
 * configuration bit always reads 0, a hung channel never reaches SUSPF. */
static uint32_t g_cfg[CTRLS][CFG_REGS];
static volatile uint32_t g_c_cfg[CTRLS][CFG_REGS];
static uint32_t g_cfg_dead[CTRLS][CFG_REGS];
static uint32_t g_ccr[CTRLS][WT_GPDMA_CHANNELS];
static volatile uint32_t g_c_ccr[CTRLS][WT_GPDMA_CHANNELS];
static uint32_t g_csr[CTRLS][WT_GPDMA_CHANNELS];
static volatile uint32_t g_c_csr[CTRLS][WT_GPDMA_CHANNELS];
static int g_hung[CTRLS][WT_GPDMA_CHANNELS];
static uint32_t g_suspends;
static volatile uint32_t g_scratch;
static uint32_t g_unknown_regs;

static void commit_channel(uint32_t c, uint32_t ch)
{
    uint32_t v = g_c_ccr[c][ch];

    if (v != g_ccr[c][ch]) {
        if ((v & WT_GPDMA_CCR_RESET) != 0u) {
            if ((g_ccr[c][ch] & WT_GPDMA_CCR_EN) == 0u ||
                    (g_csr[c][ch] & WT_GPDMA_CSR_SUSPF) != 0u) {
                g_ccr[c][ch] = 0u;
                g_csr[c][ch] = 0u;
            }
        }
        else {
            if ((v & WT_GPDMA_CCR_SUSP) != 0u &&
                    (g_ccr[c][ch] & WT_GPDMA_CCR_EN) != 0u) {
                g_suspends++;
                if (g_hung[c][ch] == 0) {
                    g_csr[c][ch] |= WT_GPDMA_CSR_SUSPF;
                }
            }
            g_ccr[c][ch] = v;
        }
    }
    g_c_ccr[c][ch] = g_ccr[c][ch];
    g_c_csr[c][ch] = g_csr[c][ch];
}

static void commit(void)
{
    uint32_t c;
    uint32_t r;
    uint32_t ch;

    for (c = 0u; c < CTRLS; c++) {
        for (r = 0u; r < CFG_REGS; r++) {
            g_cfg[c][r] = g_c_cfg[c][r] & ~g_cfg_dead[c][r];
            g_c_cfg[c][r] = g_cfg[c][r];
        }
        for (ch = 0u; ch < WT_GPDMA_CHANNELS; ch++) {
            commit_channel(c, ch);
        }
    }
}

volatile uint32_t* wt_mock_reg(uintptr_t address)
{
    static const uintptr_t bases[CTRLS] = {
        WT_GPDMA1_BASE_S, WT_GPDMA2_BASE_S
    };
    uint32_t c;
    uint32_t r;
    uint32_t ch;

    commit();
    for (c = 0u; c < CTRLS; c++) {
        for (r = 0u; r < CFG_REGS; r++) {
            if (address == bases[c] + 4u * r) {
                return &g_c_cfg[c][r];
            }
        }
        for (ch = 0u; ch < WT_GPDMA_CHANNELS; ch++) {
            if (address == bases[c] + 0x64u + 0x80u * ch) {
                return &g_c_ccr[c][ch];
            }
            if (address == bases[c] + 0x60u + 0x80u * ch) {
                return &g_c_csr[c][ch];
            }
        }
    }
    g_unknown_regs++;
    return &g_scratch;
}

static void reset(void)
{
    (void)memset((void*)g_c_cfg, 0, sizeof(g_c_cfg));
    (void)memset(g_cfg, 0, sizeof(g_cfg));
    (void)memset(g_cfg_dead, 0, sizeof(g_cfg_dead));
    (void)memset((void*)g_c_ccr, 0, sizeof(g_c_ccr));
    (void)memset(g_ccr, 0, sizeof(g_ccr));
    (void)memset((void*)g_c_csr, 0, sizeof(g_c_csr));
    (void)memset(g_csr, 0, sizeof(g_csr));
    (void)memset(g_hung, 0, sizeof(g_hung));
    g_suspends = 0u;
    commit();
}

static void start_channel(uint32_t c, uint32_t ch)
{
    g_ccr[c][ch] = WT_GPDMA_CCR_EN;
    g_c_ccr[c][ch] = WT_GPDMA_CCR_EN;
}

static int all_channels_owned(void)
{
    uint32_t c;
    uint32_t r;
    uint32_t ch;
    int ok = 1;

    commit();
    for (c = 0u; c < CTRLS; c++) {
        for (r = 0u; r < CFG_REGS; r++) {
            ok &= (g_cfg[c][r] == WT_GPDMA_CHANNEL_MASK);
        }
        for (ch = 0u; ch < WT_GPDMA_CHANNELS; ch++) {
            ok &= ((g_ccr[c][ch] & WT_GPDMA_CCR_EN) == 0u);
        }
    }
    return ok;
}

int main(void)
{
    reset();
    EXPECT(wt_h563_gpdma_secure() == 0, "an idle GPDMA reads back secured");
    EXPECT(all_channels_owned(),
           "every channel is stopped, Secure, privileged and locked");
    EXPECT(g_suspends == 0u, "an idle channel is reset without a suspend");

    reset();
    start_channel(0u, 0u);
    start_channel(1u, 7u);
    EXPECT(wt_h563_gpdma_secure() == 0,
           "channels left running are stopped and secured");
    EXPECT(all_channels_owned(), "the running channels end stopped and owned");
    EXPECT(g_suspends == 2u, "each running channel was suspended first");

    reset();
    start_channel(1u, 3u);
    g_hung[1][3] = 1;
    EXPECT(wt_h563_gpdma_secure() != 0,
           "a channel that never suspends fails the read-back");

    reset();
    g_cfg_dead[1][0] = 1u << 5;
    EXPECT(wt_h563_gpdma_secure() != 0,
           "a channel that stays Non-secure fails the read-back");

    reset();
    g_cfg_dead[0][1] = 1u << 2;
    EXPECT(wt_h563_gpdma_secure() != 0,
           "a channel that stays unprivileged fails the read-back");

    reset();
    g_cfg_dead[1][2] = 1u << 7;
    EXPECT(wt_h563_gpdma_secure() != 0,
           "a channel left unlocked fails the read-back");

    EXPECT(g_unknown_regs == 0u,
           "only SECCFGR, PRIVCFGR, RCFGLOCKR and the channel CSR/CCR were used");
    (void)printf("stm32h563 gpdma: %d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
