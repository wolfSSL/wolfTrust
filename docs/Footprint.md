# Footprint

This page records the measured size of the Secure image and lists every build
option that changes it. The native image with PSA Crypto in the guest
(`WT_SECURE_PSA=0`) is the smallest that keeps every PSA service;
`WT_ATTEST_COSE=0` builds a smaller one without Initial Attestation. Each
option below adds a feature back, and the table gives its cost.
[Crypto Engines](Crypto-Engines.md#psa-crypto-in-the-secure-image-wt_secure_psa1)
has the sizes of the `tiny`, `small`, `default` and `extended` profiles with
PSA Crypto in the Secure image.
[Macros](Macros.md#build-profiles) has the full description of each option.

## How sizes are measured

Every size here comes from the linked Secure ELF and its map, built with Arm
GNU 15.2.1 in `ghcr.io/wolfssl/wolfboot-ci-m33mu:v1.25` with LTO at isolation
level 3. The `interface-footprint` CI job runs in `v1.15`, which ships the same
toolchain and gives byte-identical sizes:

```text
Flash = text + data
RAM   = reserved Secure RAM: SPM .data + .bss, the SPM main stack, and every
        partition data band and stack at its full length
```

`arm-none-eabi-size` cannot give the RAM figure. The level 3 partition stacks
and data bands are linker regions with no section in them, so `data + bss`
leaves them out. `tools/secure_ram.py` reads them from the map. TF-M places its
partition stacks inside its `.bss`, so its `data + bss` already counts them.

To reproduce a size, build the image and read it:

```sh
make TARGET=stm32h563 secure-image
make TARGET=stm32h563 size-report
```

`size-report` prints the reserved Secure RAM with its breakdown, and the
largest sections and `.bss` objects. Use a separate `BUILD_DIR` for each
configuration you compare. The cross-compile workflow fails if the native
`WT_SECURE_PSA=0` image on any port grows past 79,680 bytes of flash or 45,728 bytes of
reserved Secure RAM, TF-M level 3's figures on the STM32L562E-DK. A port that
runs code from a RAM band (`WT_RAMFUNC_SIZE`, 4 KiB on the MIMXRT700) is
allowed that band on top.

## Measured sizes

Measured 2026-11-30 on the `WT_SECURE_PSA=0` image, with wolfCrypt built as
portable C (the default). The `extended` columns turn on the four add-ons the
`extended` profile sets
(`WT_MAX_GUESTS=2 WT_FWU=1 WT_MANIFEST_RUNTIME_CHECK=1 WT_SHA256_FAST=1`).

| Port | Engine | Default flash | Default RAM | `extended` flash | `extended` RAM |
| --- | --- | ---: | ---: | ---: | ---: |
| STM32H563 | native | 70,780 | 45,296 | 80,188 | 58,788 |
| STM32H563 | hsm | 99,168 | 83,968 | 108,988 | 107,956 |
| MIMXRT700 | native | 71,052 | 49,692 | 80,512 | 63,180 |
| MIMXRT700 | hsm | 99,436 | 88,360 | 109,348 | 112,348 |
| MCX N947 | native | 69,556 | 45,492 | 79,024 | 58,980 |
| MCX N947 | hsm | 97,908 | 84,160 | 107,828 | 108,148 |
| STM32L562 | native | 70,304 | 45,280 | 79,708 | 58,764 |

The MIMXRT700 RAM includes its 4 KiB RAM code band (the NSC gateway and the
NOR program code). The STM32L562 port builds the native engine only.
Update this table and its date when a change moves an image size.

## Options that change the size

Costs are over the native default on the STM32H563. Every option is off in
the default.

| Option | Adds | Flash / RAM | Speed |
| --- | --- | ---: | --- |
| `WT_MAX_GUESTS=2` | A second Non-secure guest, the scheduling between two, and an IPC message pool of 8 instead of 4 | +2,360 / +9,372 | Adds SAU, MPU and IRQ reprogramming on every guest switch |
| `WT_FWU=1` | PSA Firmware Update and its 4 KiB stack | +3,476 / +4,120 | None |
| `WT_MANIFEST_RUNTIME_CHECK=1` | The boot-time manifest and port-binding validator | +3,188 / 0 | Adds the validator run at boot |
| `WT_SHA256_FAST=1` | The unrolled SHA-256 transform | +416 / 0 | Faster guest verification at boot, attestation and the PSA hash service |
| `WT_WOLFCRYPT_SP_ASM=1 WT_WOLFCRYPT_ARMASM=1` | wolfCrypt's Cortex-M assembly for ECC, AES and SHA-256, and the 9 KiB native crypto stack its P-256 verify needs | +8,604 / +4,096 | Faster ECC, AES and SHA-256; the AES uses lookup tables and is not constant time |
| `WT_ENGINE=hsm` | The wolfHSM server as the crypto engine, with its 10 KiB crypto stack and 24 KiB data band | +28,388 / +38,672 | Adds the wolfHSM request layer to each crypto call |
| `extended` profile add-ons | The first four together | +9,408 / +13,492 | As above |

With the wolfHSM engine, `WT_MAX_GUESTS=2` costs +2,776 bytes of flash and
+19,868 bytes of RAM, because each guest gets its own server stack.

Each partition stack is sized from the high-water mark measured on M33MU
across the positive, restart, recovery, update and Arm conformance scenarios
on both engines, with at least 512 bytes and 12.5% of headroom, in 1 KiB
steps. `PSPLIM_S` faults a partition that overruns its stack; the SPM restarts
it under its restart policy, and fails closed once that budget is spent. A
data band its sections outgrow fails the link. Each size is a macro in
`port/common/armv8m/l3_layout.h` a port or build can override.

Stack high-water marks on the STM32H563, read from M33MU RAM dumps filled
with `0xA5` (2026-11-17). The native column is the `nativewire` scenario,
which runs the positive lifecycle and every native wire key op from the
guest; the wolfHSM column is `positive` on the default profile and `bothpsa`
on `extended`.

| Stack | Size | Native, default | wolfHSM, default | wolfHSM, `extended` |
| --- | ---: | ---: | ---: | ---: |
| SPM main | 4,096 | 2,200 | 1,124 | 1,244 |
| Crypto | 5,120 native, 10,240 wolfHSM | 4,416 | 7,608 | 7,676 |
| Protected Storage | 3,072 | 1,880 | 1,880 | 1,880 |
| Internal Trusted Storage | 3,072 | 1,880 | 1,880 | 1,880 |
| Vault | 5,120 | 3,508 | 3,616 | 3,616 |
| Attestation | 5,120 | 3,680 | 3,572 | 3,652 |
| Firmware Update | 4,096 | not built | not built | 1,872 |

With `WT_WOLFCRYPT_SP_ASM=1` the native crypto stack peaks at 7,240 bytes in
the P-256 verify, which is why that build reserves 9 KiB.

These options also add code but are not part of a production size budget:

- `CONFIG_VNET=y` links the virtual network switch for the two-guest VNET
  demo.
- `WT_CONFORMANCE=1` builds the Arm PSA API test manifest and sources.
- `WT_GUEST_FLASH_WRP=1` checks hardware write protection of each guest
  window before launch. Turn it on for hardened production images whatever
  the size.

## Smallest image

Build with PSA Crypto in the guest:

```sh
make TARGET=<port> WT_SECURE_PSA=0 secure-image
```

That is the native engine, one guest, LTO on, every add-on off, and PSA
Crypto running in the guest's wolfPSA. A build with no options puts PSA Crypto
in the Secure image instead (the STM32L562 already defaults to
`WT_SECURE_PSA=0`). Keep
`WT_LTO=1`; `WT_LTO=0` is for toolchain diagnostics and builds a larger
image. `-Oz` was measured against the default `-Os` and gave no smaller
image. It keeps Crypto, Internal Trusted Storage, Protected Storage
and Initial Attestation at isolation level 3. `WT_ATTEST_COSE=0` removes
Initial Attestation and wolfCOSE for a smaller image without that service;
CI compile-checks it in the MIMXRT700 and MCX N947 builds, while every M33MU
run and the TF-M comparison keep attestation.

## Fastest image

Add the unrolled SHA-256 transform and wolfCrypt's Cortex-M assembly for
ECC, AES and SHA-256 (+10,076 bytes of flash and +4,096 bytes of RAM together
on the STM32H563):

```sh
make TARGET=<port> WT_SHA256_FAST=1 WT_WOLFCRYPT_SP_ASM=1 WT_WOLFCRYPT_ARMASM=1 secure-image
```

Leave these at their defaults, which already favor speed:

- `WT_ENGINE=native` calls wolfCrypt directly.
- `WT_MAX_GUESTS=1` skips the per-switch reprogramming.
- `WT_MANIFEST_RUNTIME_CHECK=0` skips the boot-time validator.

## TPM 2.0 and PKCS#11

`CONFIG_TPM=y` or `CONFIG_PKCS11=y` replaces PSA Crypto as the application API,
so the comparison covers both images: the Secure image and the application that
calls it. `tools/measure_interface_footprint.sh` builds each port, engine and
API with `WT_INTERFACE_PROFILE=default` and checks that every pair is present;
the cross-compile workflow publishes its CSV. Measured 2026-11-30.

Flash is Secure plus application, in bytes; RAM is reserved Secure RAM.

| Port | Engine | PSA flash | TPM 2.0 flash | PKCS#11 flash | PSA RAM | TPM 2.0 RAM | PKCS#11 RAM |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| STM32H563 | native | 130,063 | 140,044 (+7.7%) | 116,276 (-10.6%) | 47,344 | 83,184 | 98,544 |
| STM32H563 | hsm | 177,152 | 180,164 (+1.7%) | 153,516 (-13.3%) | 83,968 | 123,904 | 139,264 |
| MIMXRT700 | native | 130,303 | 140,284 (+7.7%) | 116,484 (-10.6%) | 51,740 | 87,580 | 102,940 |
| MIMXRT700 | hsm | 177,324 | 180,400 (+1.7%) | 153,788 (-13.3%) | 88,360 | 128,296 | 143,656 |
| MCX N947 | native | 128,807 | 138,788 (+7.7%) | 115,004 (-10.7%) | 47,540 | 83,380 | 98,740 |
| MCX N947 | hsm | 175,796 | 178,904 (+1.8%) | 152,308 (-13.4%) | 84,160 | 124,096 | 139,456 |
| STM32L562 | native | 135,368 | 139,536 (+3.1%) | 115,744 (-14.5%) | 45,280 | 83,168 | 98,528 |

The PKCS#11 application is under 8 KB because its proxy links no PSA Crypto
client. Both interfaces grow the Secure image by the provider (fwTPM or
wolfPKCS11) and its private wolfCrypt copy, so TPM 2.0 is larger than PSA
overall. The wolfTPM client keeps its own
wolfCrypt for sessions and takes its entropy from `TPM2_GetRandom`, so it links
no crypto engine client and is the same size under both engines.

TPM 2.0 includes fwTPM dictionary-attack lockout; `WT_TPM_DA=0` saves about
2.3 KB of Secure flash.

The extra RAM is the interface band above SPM RAM, sized from the `extended`
profile on the STM32H563 with the stack method above:

| Band | Data used / reserved | Stack peak / reserved |
| --- | ---: | ---: |
| TPM 2.0, native | 24,736 / 28,672 | 7,712 / 9,216 |
| TPM 2.0, hsm | 26,144 / 28,672 | 7,384 / 9,216 |
| PKCS#11, native | 42,016 / 45,056 | 6,784 / 8,192 |
| PKCS#11, hsm | 43,008 / 45,056 | 5,288 / 8,192 |

PKCS#11 data includes its 28 KiB token heap (`WT_PKCS11_HEAP_SIZE`). With the
hsm engine the crypto partition band grows from 0x6000 to 0x6800 bytes, because
the interface provider holds its own wolfHSM client namespace. On the STM32L562
both interfaces use the 160 KiB Secure slot of the conformance layout; the
default 128 KiB slot leaves too little room once wolfBoot reserves its last
sector.
