/* gpdma.c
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

#include <stdint.h>

#include "gpdma.h"

static const uint32_t g_wt_gpdma_bases[2] = {
    WT_GPDMA1_BASE_S, WT_GPDMA2_BASE_S
};

/* An enabled channel must be suspended before RESET takes effect. */
static void wt_gpdma_stop(uint32_t base, uint32_t ch)
{
    uint32_t poll;

    if ((WT_GPDMA_CCR(base, ch) & WT_GPDMA_CCR_EN) != 0u) {
        WT_GPDMA_CCR(base, ch) |= WT_GPDMA_CCR_SUSP;
        for (poll = 0u; poll < WT_GPDMA_SUSPEND_POLLS; ++poll) {
            if ((WT_GPDMA_CSR(base, ch) & WT_GPDMA_CSR_SUSPF) != 0u) {
                break;
            }
        }
    }
    WT_GPDMA_CCR(base, ch) = WT_GPDMA_CCR_RESET;
}

/* The GTZC curtain moves per dispatch, but a DMA master is not the CPU: a
 * transfer a guest armed could land in the next guest's window. Guests get
 * no DMA, so every channel is held stopped, Secure, privileged and locked. */
int wt_h563_gpdma_secure(void)
{
    uint32_t b;
    uint32_t ch;
    uint32_t base;
    int ret = 0;

    for (b = 0u; b < 2u; ++b) {
        base = g_wt_gpdma_bases[b];
        for (ch = 0u; ch < WT_GPDMA_CHANNELS; ++ch) {
            wt_gpdma_stop(base, ch);
        }
        WT_GPDMA_SECCFGR(base) = WT_GPDMA_CHANNEL_MASK;
        WT_GPDMA_PRIVCFGR(base) = WT_GPDMA_CHANNEL_MASK;
        WT_GPDMA_RCFGLOCKR(base) = WT_GPDMA_CHANNEL_MASK;
    }
    for (b = 0u; b < 2u; ++b) {
        base = g_wt_gpdma_bases[b];
        if ((WT_GPDMA_SECCFGR(base) & WT_GPDMA_CHANNEL_MASK) !=
                WT_GPDMA_CHANNEL_MASK ||
                (WT_GPDMA_PRIVCFGR(base) & WT_GPDMA_CHANNEL_MASK) !=
                WT_GPDMA_CHANNEL_MASK ||
                (WT_GPDMA_RCFGLOCKR(base) & WT_GPDMA_CHANNEL_MASK) !=
                WT_GPDMA_CHANNEL_MASK) {
            ret = -1;
        }
        for (ch = 0u; ch < WT_GPDMA_CHANNELS; ++ch) {
            if ((WT_GPDMA_CCR(base, ch) & WT_GPDMA_CCR_EN) != 0u) {
                ret = -1;
            }
        }
    }
    return ret;
}
