# Building

The Secure build supports the Armv8-M ports listed in [Ports](Ports.md):
STM32H563 (the default), MIMXRT700, MCXN947, and STM32L562. Select one with
`TARGET=<port>`. The root Makefile includes `mk/profile.mk`, `mk/target-<port>.mk`,
`mk/layout.mk`, `mk/arch-armv8m.mk`, and
`mk/common.mk` (profile defaults, target facts, the resolved layout,
architecture facts, and the shared build in that order) and cross-compiles a freestanding
Cortex-M33 image. STM32L562 supports only `WT_ENGINE=native`; the other ports
also support `WT_ENGINE=hsm`. Board guides describe each port's prerequisites
and memory layout.

## Prerequisites

- GNU Make
- Python 3
- Git and initialized submodules
- GNU Arm Embedded tools with the `arm-none-eabi-` prefix
- a native C compiler for host tests

Submodules use public HTTPS URLs. An existing checkout with older URLs should
run `git submodule sync --recursive` first.

```sh
git submodule update --init --recursive
```

The wolfHSM pin is on upstream `main` and includes the 128-bit flash programming
support merged in wolfHSM PR #524. Automatic release bumps require that merge
commit so an older release cannot drop the STM32H563 flash support.

The Zephyr guest build additionally uses a Python virtual environment, CMake,
Ninja, and network access to create its v4.2.0 workspace. The FreeRTOS guest
build uses the Arm cross-toolchain and network access; its default source
reference is the mutable `main` branch, not a pinned workspace.

## Secure image

```sh
make
```

This builds the `default` profile: isolation level 3, one Non-secure image,
Crypto, Internal Trusted Storage, Protected Storage and Initial Attestation,
with the manifest checked at build time. Turn an add-on back on with its Make
variable, alone or together:

```sh
make WT_MAX_GUESTS=2 secure-image              # a second Non-secure guest
make WT_FWU=1 secure-image                     # PSA Firmware Update
make WT_MANIFEST_RUNTIME_CHECK=1 secure-image  # boot-time manifest check
make WT_SHA256_FAST=1 secure-image             # unrolled SHA-256 transform
make WT_ENGINE=hsm secure-image                # the wolfHSM engine
make WT_PROFILE=extended secure-image          # two guests, FWU, boot manifest check, fast SHA-256
make WT_PROFILE=small secure-image             # one AEAD, no AES decryption
make WT_PROFILE=tiny secure-image              # native HMAC attestation, vault P-256 and restart off
```

[Target defaults](Macros.md#target-defaults) and [Build profiles](Macros.md#build-profiles)
list the values Make selects, the exclusions, and the cost of each add-on.

The native engine is the default. It serves PSA Crypto from the Secure
image on STM32H563, MIMXRT700 and MCXN947. STM32L562 sets
`WT_SECURE_PSA=0` by default to keep PSA Crypto in the guest. Use the same
engine and PSA placement for the Secure image and every guest. Keep separate
output directories when comparing builds.

```sh
make secure-image WT_ENGINE=native BUILD_DIR=build-native
make secure-image WT_SECURE_PSA=0 BUILD_DIR=build-guest-local-psa
make secure-image WT_ENGINE=hsm BUILD_DIR=build-hsm
```

`WT_ENGINE_HSM=0` and `WT_ENGINE_HSM=1` remain as legacy aliases for
`native` and `hsm`, respectively. `WT_ENGINE` is the public selector for new
builds. See [Crypto Engines](Crypto-Engines.md) for the behavior, key model,
and measured footprint of each choice.

The default target builds:

| Output | Purpose |
| --- | --- |
| `build/wolftrust.elf` | Secure image with symbols |
| `build/wolftrust.bin` | Flat Secure binary |
| `build/secure_cmse_implib.o` | CMSE import library for Non-secure linking |
| `build/wolftrust.map` | Link map used to audit code and isolation-band placement |
| `build/manifest/wolftrust_manifest_generated.c` | Generated manifest source |
| `build/manifest/wolftrust_manifest_generated.h` | Generated partition and service constants |
| `build/nsc-syms.txt` | Symbol list used to enforce the five-veneer gateway |

Use another output directory or tool prefix as Make variables:

```sh
make BUILD_DIR=build-h5 TOOLPREFIX=/opt/gcc-arm/bin/arm-none-eabi-
```

The build records the variables enumerated by the
`secure_build_mode.stamp` recipe and regenerates when one of those values
changes. The current stamp omits `TOOLPREFIX`, `WT_GUEST_FLASH_WRP`, the VNET
tuning variables (`WT_VNET_POOL_SLOTS`, `WT_VNET_FRAME_MAX`,
`WT_VNET_RX_QUEUE_DEPTH`, `WT_VNET_RX_IRQ`, and
`WT_VNET_UNKNOWN_UCAST_FLOOD`), and the test-only
`WT_VAULT_FOREIGN_PROBE`, `WT_VAULT_PROBE_SECURED`, and
`WT_CONF_DIAG_TRAP` variables. Use a fresh `BUILD_DIR` or clean the active
output directory before changing an option that the recipe does not record.

## Manifest generation

The manifest is rendered into the build directory from the shared template
`manifest/base.json` under the build's layout configuration
(`tools/manifest/render.py`, `WT_LAYOUT_CFLAGS`), so every address and size
in it is the port's `memory_map.h` value for that build. `CONFIG_VNET=y`
applies `manifest/vnet.json`, `WT_CONFORMANCE=1` applies
`manifest/conformance.json`, `CONFIG_TPM=y` applies `manifest/tpm.json`,
and `CONFIG_PKCS11=y` applies `manifest/pkcs11.json`. A port registers
variants in `port/<soc>/port.json` under `build.variants`. The target
test matrix also uses `build.variant_profiles` to select the profiles
qualified for a variant.

```sh
make CONFIG_VNET=y WT_MAX_GUESTS=2
make test-conformance TARGET=stm32h563
```

The generator is constrained to FF-M framework version `0x0100`,
feature mask `0x1` (connection-based IPC), and 32-bit addresses.
Unsupported capabilities or an invalid resource layout stop the build.
The generator also checks the manifest against the shared Armv8-M
`port/common/armv8m/platform_caps.h` limits, any port overrides, and each
partition stack against the linked level 3
layout. It emits constant rows for service access, Secure Partition
dependencies, interrupts and guest memory. The SPM reads those rows in
every image. `WT_MANIFEST_RUNTIME_CHECK=1` also links the descriptive
manifest and validates it against the platform at boot. The boot-time isolation
proofs run when that check is enabled or in the conformance build. Outside the
conformance variant, `WT_FWU=0` removes `PARTITION_FWU` from the
generated policy.

## Build controls

Examples:

```sh
make WT_TIMESLICE_MS=5
make WT_MAX_GUESTS=2
make BUILD_DIR=build-wrp WT_GUEST_FLASH_WRP=1
make CONFIG_VNET=y WT_MAX_GUESTS=2
```

Link-time optimization is enabled by default for the Secure image. It lets GCC
optimize across source-file boundaries while retaining the assembly, CMSE, and
isolation-band objects that must keep stable linker behavior. Disable it for a
toolchain diagnostic or an explicit non-LTO comparison:

```sh
make WT_LTO=0
```

`WT_LTO` is recorded in `secure_build_mode.stamp`, so changing it rebuilds the
affected objects. Every Secure link also checks the final ELF for required
exception entries, zero-heap policy, and writable-state placement.

Use separate output directories when comparing footprints:

```sh
make BUILD_DIR=build-lto size-report
make BUILD_DIR=build-no-lto WT_LTO=0 size-report
```

Record the LTO setting with published size results. [Footprint](Footprint.md)
lists the measured sizes and the options that change them.

The default image runs one guest; `WT_MAX_GUESTS=2` adds the second guest the
reference two-guest demos use (the target runners pass it through the `extended`
profile). Changing
guest addresses or sizes also requires matching manifest, guest linker,
emulator-load, flash, and measurement-record settings. See
[Macros](Macros.md) for the supported values, the build profiles, and what
each add-on costs.

## Reference guests

Set up the pinned Zephyr workspace, then build the Zephyr PSA guest and the
FreeRTOS PSA guest together. The second guest runs only on a Secure image
built with `WT_MAX_GUESTS=2`:

```sh
make -C tests/firmware/zephyr-stm32h5 clone
make -C tests/firmware/zephyr-stm32h5 \
    build-guest0-psa build-freertos-guest1
```

Match both `WT_ENGINE` and `WT_SECURE_PSA` across the Secure image and
guests. The STM32H563 wrappers default to the native engine with Secure PSA
Crypto. Pass the settings on the Make command line to select a configuration.

```sh
make -C tests/firmware/zephyr-stm32h5 WT_ENGINE=native WT_SECURE_PSA=1 \
    build-guest0-psa build-freertos-guest1
make -C tests/firmware/zephyr-stm32h5 WT_ENGINE=native WT_SECURE_PSA=0 \
    build-guest0-psa build-freertos-guest1
make -C tests/firmware/zephyr-stm32h5 WT_ENGINE=hsm \
    build-guest0-psa build-freertos-guest1
```

In a direct Zephyr build, set `CONFIG_WOLFTRUST_NATIVE_CLIENT=y` for
the native engine. Use `CONFIG_WOLFTRUST_SECURE_PSA=y` for the Secure PSA
client and `CONFIG_WOLFTRUST_SECURE_PSA=n` for guest-local wolfPSA. For
wolfHSM, set `CONFIG_WOLFTRUST_WOLFHSM_CLIENT=y` and disable the native
client. The FreeRTOS wrapper selects the equivalent sources from
`WT_ENGINE` and `WT_SECURE_PSA`.

This produces:

- `tests/firmware/zephyr-stm32h5/build/guest0_psa/zephyr/zephyr.bin`
- `tests/firmware/zephyr-stm32h5/build/freertos_guest1/freertos_guest1.bin`

The same Makefile also provides:

| Target | Result |
| --- | --- |
| `build-guest0` | Diagnostic Zephyr guest without the full PSA demo |
| `build-guest0-psa` | Zephyr PSA guest |
| `build-guest1` | Bare-metal heartbeat guest |
| `build-freertos-guest1` | FreeRTOS PSA guest |
| `run` | Zephyr PSA plus bare-metal guest under M33MU |
| `run-uarts` | Same pair with separated UART output |
| `run-tui` | Same pair with the M33MU TUI |
| `zephyr-freertos-uarts` | Zephyr and FreeRTOS PSA guests under M33MU |

## Engine coverage in CI

The cross-compile workflow links a Secure image with each engine. The M33MU
lifecycle job crosses `guest: [zephyr, freertos]` with
`engine: [native, hsm]`. The scenario job also adds the engine as a matrix
dimension, and the label-selected pull-request workflow runs each requested
scenario under both engines.

The `hsmattackneg` and `hsmpinneg` scenarios are intentionally hsm-only.
`hsmattackneg` injects raw wolfHSM protocol packets against a namespace and NVM
relay surface not linked into the native engine; `hsmpinneg` has the crypto
partition forge its own wolfHSM server pointers and proves the relay re-pins
them before its next pump, a server the native engine does not link. The
privileged tasklet stacks and registry are covered by the host `tasklet_priv`
suite and the `check_secure_layout.py` placement rule. All other scenario rows
run under both engines. See [Testing](Testing.md) for the commands and
validation scope.

## Authenticated image assembly

`make` alone produces an unsigned flat Secure binary. The target
runners perform the complete assembly:

1. build wolfBoot and the guest images;
2. copy the unpatched wolfTrust binary;
3. run `tools/measure/patch_guest_digests.py` with each guest ID,
   version, and binary;
4. sign the patched wolfTrust image with the wolfBoot key; and
5. load wolfBoot, signed wolfTrust, and guests at matching addresses.

Do not sign wolfTrust before patching the guest records. An unpatched record
count causes required guest launch to fail.

## Virtual network build

The optional wolfTrust virtual Ethernet switch for wolfIP guests is off by
default:

```sh
make CONFIG_VNET=y WT_MAX_GUESTS=2
make test-vnet
make test-vnet-target
```

The end-to-end VNET guests use
`tests/firmware/stm32h563-vnet/`, not the Zephyr and FreeRTOS demo
images.

## Clean builds

```sh
make clean
make -C tests/host clean
make -C tests/firmware/zephyr-stm32h5 clean
```

The root target removes the Secure build, bare-metal and VNET reference
firmware, and the host suites it names. The second command clears every native
host-suite build; the third clears Zephyr and FreeRTOS guest outputs. Downloaded
guest workspaces under ignored directories may remain.

See [Getting Started](Getting-Started.md) for the shortest path and [Testing](Testing.md) for validation
commands.
