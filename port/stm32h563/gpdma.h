/* gpdma.h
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

#ifndef WOLFTRUST_STM32H563_GPDMA_H
#define WOLFTRUST_STM32H563_GPDMA_H

#include <stdint.h>

#ifndef WT_GPDMA_REG32
#define WT_GPDMA_REG32(address)  (*(volatile uint32_t*)(uintptr_t)(address))
#endif

/* RM0481 GPDMA: SECCFGR, PRIVCFGR and RCFGLOCKR hold one bit per channel;
 * channel x's registers start at 0x50 + 0x80 * x. */
#define WT_GPDMA1_BASE_S         0x50020000u
#define WT_GPDMA2_BASE_S         0x50021000u
#define WT_GPDMA_CHANNELS        8u
#define WT_GPDMA_CHANNEL_MASK    0xFFu
#define WT_GPDMA_SECCFGR(base)   WT_GPDMA_REG32((base) + 0x00u)
#define WT_GPDMA_PRIVCFGR(base)  WT_GPDMA_REG32((base) + 0x04u)
#define WT_GPDMA_RCFGLOCKR(base) WT_GPDMA_REG32((base) + 0x08u)
#define WT_GPDMA_CSR(base, ch)   WT_GPDMA_REG32((base) + 0x60u + 0x80u * (ch))
#define WT_GPDMA_CCR(base, ch)   WT_GPDMA_REG32((base) + 0x64u + 0x80u * (ch))
#define WT_GPDMA_CCR_EN          (1u << 0)
#define WT_GPDMA_CCR_RESET       (1u << 1)
#define WT_GPDMA_CCR_SUSP        (1u << 2)
#define WT_GPDMA_CSR_SUSPF       (1u << 13)
#define WT_GPDMA_SUSPEND_POLLS   100000u

/* Stops every GPDMA1/GPDMA2 channel and makes it Secure, privileged and
 * locked, then reads that back; returns 0, or -1 when a channel did not
 * stop or a configuration bit did not take. */
int wt_h563_gpdma_secure(void);

#endif /* WOLFTRUST_STM32H563_GPDMA_H */
