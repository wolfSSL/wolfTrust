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
leaves them out. `tools/secure_ram.py` reads them from the map.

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
The native default serves PSA Crypto from the Secure image (`WT_SECURE_PSA=1`)
on every port but the STM32L562, whose default and the `WT_SECURE_PSA=0` rows
run wolfPSA in the guest. The wolfHSM engine always runs it in the guest.

| Port | Engine | Default flash | Default RAM | `extended` flash | `extended` RAM |
| --- | --- | ---: | ---: | ---: | ---: |
| STM32H563 | native | 57,740 | 34,332 | 69,156 | 43,272 |
| STM32H563 | hsm | 89,216 | 72,300 | 101,048 | 91,784 |
| MIMXRT700 | native | 57,904 | 38,732 | 69,408 | 47,672 |
| MIMXRT700 | hsm | 89,384 | 76,696 | 101,336 | 96,176 |
| MCX N947 | native | 56,472 | 34,532 | 67,920 | 43,472 |
| MCX N947 | hsm | 87,920 | 72,496 | 99,816 | 91,976 |
| STM32L562 | native | 57,092 | 34,316 | 68,476 | 43,256 |

The MIMXRT700 RAM includes its 4 KiB RAM code band (the NSC gateway and the
NOR program code). The STM32L562 builds the native engine only.
Update this table and its date when a change moves an image size.

## Options that change the size

Costs are over the native `WT_SECURE_PSA=0` image on the STM32H563. Every
option is off in the default.

| Option | Adds | Flash / RAM | Speed |
| --- | --- | ---: | --- |
| `WT_MAX_GUESTS=2` | A second Non-secure guest, the scheduling between two, and 8 IPC transfers instead of 4 | +2,120 / +4,612 | Adds SAU, MPU and IRQ reprogramming on every guest switch |
| `WT_FWU=1` | PSA Firmware Update and its 4 KiB stack | +3,232 / +4,316 | None |
| `WT_MANIFEST_RUNTIME_CHECK=1` | The boot-time manifest and port-binding validator, with the descriptive manifest it reads | +5,324 / +16 | Adds the validator run at boot |
| `WT_SHA256_FAST=1` | The unrolled SHA-256 transform | +416 / 0 | Faster guest verification at boot, attestation and the PSA hash service |
| `WT_WOLFCRYPT_SP_ASM=1 WT_WOLFCRYPT_ARMASM=1` | wolfCrypt's Cortex-M assembly for ECC, AES and SHA-256, and the 9 KiB crypto stack its P-256 verify needs | +8,576 / +4,096 | Faster ECC, AES and SHA-256; the AES uses lookup tables and is not constant time |
| `WT_ENGINE=hsm` | The wolfHSM server as the crypto engine, with its 6 KiB crypto stack and 24 KiB data band, and the wolfHSM store with its 5 KiB vault stack and 4 KiB vault band | +31,476 / +37,968 | Adds the wolfHSM request layer to each crypto call |
| `WT_FFM_FORENSICS=1` | The SPM and store forensic words a debugger reads after a fault | +768 / +120 | None |
| `extended` profile add-ons | The first four together | +11,416 / +8,940 | As above |

With the wolfHSM engine, `WT_MAX_GUESTS=2` costs +2,536 bytes of flash and
+15,148 bytes of RAM, because each guest gets its own server stack.

Building out what an image does not need saves, on the same image:
`WT_SP_RESTART=0` 740 bytes of flash, `WT_GUEST_RESTART=0` 96, and the three
Secure Partition call trims (`WT_FFM_SP_DOORBELL=0 WT_FFM_SP_RHANDLE=0
WT_FFM_SP_SKIP=0`) 96 together. See [Macros](Macros.md#build-selection).

Each partition stack is sized from the high-water mark measured on M33MU
across the positive, restart, recovery, update and Arm conformance scenarios
on both engines, with at least 512 bytes and 12.5% of headroom, in 1 KiB
steps. `PSPLIM_S` faults a partition that overruns its stack; the SPM restarts
it under its restart policy, and fails closed once that budget is spent. A
data band its sections outgrow fails the link. Each size is a macro in
`port/common/armv8m/l3_layout.h` a port or build can override.

Stack high-water marks on the STM32H563, read from M33MU RAM dumps filled
with `0xA5` (2026-11-25 for SPM main and crypto, 2026-11-24 for the rest). The native column is the `nativewire` scenario,
which runs the positive lifecycle and every native wire key op from the
guest; the wolfHSM column is `positive` on the default profile and `bothpsa`
on `extended`.

| Stack | Size | Native, default | wolfHSM, default | wolfHSM, `extended` |
| --- | ---: | ---: | ---: | ---: |
| SPM main | 3,072 | 2,264 | 1,056 | 1,244 |
| Crypto | 6,144 | 4,728 | 4,820 | 4,820 |
| Protected Storage | 3,072 | 1,880 | 1,880 | 1,880 |
| Internal Trusted Storage | 3,072 | 1,880 | 1,880 | 1,880 |
| Vault | 4,096 native store, 5,120 wolfHSM store | 2,784 | 3,640 | 3,628 |
| Attestation | 5,120 | 3,680 | 3,696 | 3,776 |
| Firmware Update | 4,096 | not built | not built | 1,872 |

Across 22 scenarios on both engines, the SPM main stack peaked at 2,296
bytes (native `vaultrecover`) and the wolfHSM crypto stack at 4,856 bytes
(`tpm`). The STM32L562 and MCX N947 pass `positive`, `restart`, `devcrypto`
and `confboot` at these sizes on each engine they build.

The Firmware Update stack peaks at 3,108 bytes in the native `extended`
`fwustage` scenario, which stages an update candidate.

With `WT_WOLFCRYPT_SP_ASM=1` the P-256 verify peaks at 7,552 bytes on the
native crypto stack and 7,680 bytes under wolfHSM (`tpm`), which is why that
build reserves 9 KiB on either engine.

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
run and the size gates keep attestation.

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
| STM32H563 | native | 116,863 | 126,816 (+8.5%) | 103,044 (-11.8%) | 36,380 | 72,416 | 87,776 |
| STM32H563 | hsm | 167,168 | 170,028 (+1.7%) | 143,404 (-14.2%) | 72,300 | 112,432 | 127,792 |
| MIMXRT700 | native | 116,995 | 126,952 (+8.5%) | 103,180 (-11.8%) | 40,780 | 76,816 | 92,176 |
| MIMXRT700 | hsm | 167,272 | 170,160 (+1.7%) | 143,540 (-14.2%) | 76,696 | 116,828 | 132,188 |
| MCX N947 | native | 115,563 | 125,520 (+8.6%) | 101,732 (-12.0%) | 36,580 | 72,616 | 87,976 |
| MCX N947 | hsm | 165,808 | 168,696 (+1.7%) | 142,092 (-14.3%) | 72,496 | 112,628 | 127,988 |
| STM32L562 | native | 122,156 | 126,172 (+3.3%) | 102,376 (-16.2%) | 34,316 | 72,400 | 87,760 |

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
