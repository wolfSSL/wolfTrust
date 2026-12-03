# Architecture

wolfTrust places a Secure Partition Manager between a trusted bootloader and
one or more application domains. Reusable policy and service code manages
manifest policy, identity, FF-M IPC, scheduling, lifecycle, recovery, and
Secure service dispatch. Architecture and target ports provide the execution,
memory-protection, interrupt, storage, entropy, and boot mechanisms needed to
enforce that policy.

The only currently supported and validated reference implementation combines
the Armv8-M adapter with the STM32H563 port. Its default configuration runs
one Non-secure guest on one Cortex-M33 (two with `WT_MAX_GUESTS=2`, as the
`extended` build profile does) and exposes Secure services only through FF-M IPC. These are current reference-port choices. The common policy and
service design is intended for reuse, but current internal contracts still
contain Armv8-M-specific types and assumptions.

## Software stack

| Layer | Role |
| --- | --- |
| wolfBoot | Performs the BL2 secure-boot role, authenticates wolfTrust, passes the measured-boot handoff, and swaps authenticated update images. |
| wolfTrust | Configures isolation, validates the manifest at build time and the guest images at boot, schedules guests and Secure Partitions, implements FF-M IPC, and manages lifecycle and recovery. |
| wolfPSA | Implements PSA Crypto entry points over wolfCrypt: in the crypto partition by default (`WT_SECURE_PSA=1`), or in the Non-secure guests with `WT_SECURE_PSA=0` or the wolfHSM engine. |
| wolfCrypt | Supplies cryptographic implementations used by wolfPSA and Secure services. The native engine dispatches it directly and, by default, backs wolfPSA in the crypto partition. |
| wolfHSM | Optional crypto engine providing the client/server key-management model and external-HSM integration path. The hsm engine, and the native engine built with `WT_NVM_STORE=wolfhsm`, keep the vault's objects in its NVM object store; the native engine's default store is wolfTrust's own (`src/services/nvm_native.c`). |
| wolfCOSE | Encodes and signs COSE_Sign1 attestation tokens. |
| wolfIP | Supplies the TCP/IP stack for the optional bare-metal reference guests; the Secure virtual Ethernet switch itself is implemented by wolfTrust. |

## Portability boundary

Most policy and service code lives under `src/` outside `src/arch/`, but the
current internal contracts still expose Armv8-M exception-frame and
MPU-oriented types. `src/arch/armv8m/` supplies the CMSE gateway and pointer
checks, Secure Partition coroutine switching, and the Secure SVC transport.
The companion `port/stm32h563/` supplies device startup and guest exception
paths, context handling, GTZC attribution, guest and Secure MPU programming,
interrupt routing, flash, entropy, timers, and boot handoff.

Additional Cortex-M ports may reuse the existing interfaces when their
execution and protection models match. Cortex-A support is an architectural
goal, not a current capability. It will require a new adapter and changes to
current internal execution and protection contracts; the design goal is to
preserve the public manifest, service, IPC, and PSA API contracts. See
[Porting](Porting.md) for the current boundary.

## Boot flow

1. wolfBoot verifies the wolfTrust image and transfers a measured-boot record
   containing the Secure image measurement, lifecycle, and active image
   version.
2. wolfTrust configures the target's TrustZone, GTZC, Secure MPU, interrupt,
   and memory policies; binds the generated manifest, which the build has
   already validated against the port's capabilities; registers
   the FF-M services; seeds each guest context; and performs an initial
   signed-record, image-size, manifest-version, digest, and optional WRP check.
3. wolfTrust consumes the measured-boot handoff, initializes the selected
   [crypto engine](Crypto-Engines.md) and shared persistent vault backend, and
   checks the persistent Secure-image and guest version floors.
4. wolfTrust starts the scheduled Secure Partitions, runs each one from its
   entry point to its first wait, and drains partition-to-partition IPC until
   all are idle. A partition that faults, or stops anywhere but `psa_wait`,
   refuses boot.
5. Before an accepted guest's first dispatch, the monitor installs that
   guest's active GTZC, Non-secure MPU, and interrupt policy. With two guests
   (`WT_MAX_GUESTS=2`) it first repeats its signed-record, image-size,
   manifest-version, digest, and optional WRP checks, because the other guest
   may have run in between.
6. The monitor begins time-sliced Non-secure execution.

The image assembly and signing order matters: guest records are patched into
`wolftrust.bin` before wolfBoot signs it. See
`tools/measure/patch_guest_digests.py` and the target runners.

## Isolation layers

The reference port combines several mechanisms:

- The Armv8-M SAU/IDAU boundary separates Secure and Non-secure address space.
- STM32 GTZC MPCBB attribution prevents an inactive guest from accessing the
  active guest's RAM through a Non-secure MPU bypass.
- The monitor replaces the Non-secure MPU and allowed interrupt set on each
  guest switch. Reference guests currently run privileged Non-secure code and
  can reprogram those two controls, so they are scheduling policy rather than
  adversarial boundaries.
- CMSE checks require every request pointer to be Non-secure and inside the
  active guest's declared readable or writable window.
- The Secure MPU gives each Secure Partition thread shared read/execute image
  text, read-only constants, its private stack and data, and only its declared
  shared resources.

All shipped service loops are scheduled as unprivileged Secure coroutines.
Operations requiring wider Secure access, including flash programming, entropy,
NVM locking, and platform reset, trap through privileged SVC handlers that
verify the calling partition and operation.

The single-image design shares executable text among Secure Partitions. The
MPU isolates writable state, not code identity; this is an explicit difference
from separately linked partition images.

Both guest images share one Non-secure flash attribution window, so a privileged
guest can read peer flash. Hardware write protection (STM32 WRP or the
MIMXRT700 guest fence) plus `WT_GUEST_FLASH_WRP=1` protects guest-flash
integrity but not confidentiality. Peripheral and Non-secure NVIC attribution
are deployment responsibilities; see [Threat Model](Threat-Model.md).

## FF-M request path

A Non-secure client calls a standard PSA API or the generic FF-M client API:

```text
guest API
  -> WolfTrust_FFM_Connect / Call / Close
  -> CMSE and active-guest window validation
  -> SPM-owned connection and copied vectors
  -> scheduled Secure Partition
  -> SVC-gated backend when privileged hardware access is required
  -> copied reply
```

The gateway never accepts a caller ID from the guest. It derives guest
`N` as PSA client ID `-(N + 1)`. The connect, call, and close veneers mask every
Non-secure exception (Secure `BASEPRI` at the Non-secure priority floor) for
the length of the entry, so a guest handler cannot re-enter the FF-M core
mid-call; the Secure timer, Secure interrupts, and faults stay above the mask.
The caller's Non-secure interrupts, its SysTick and PendSV included, wait for
the call to return, so a long FF-M call (a large crypto operation, for one)
adds its length to that guest's interrupt latency.
An entry that still arrives while another is in flight means that mask failed,
and the gateway stops the system rather than re-enter the core. Handles carry
ownership and generation state, and the SPM rejects stale, cross-owner, or invalid
transitions.

The link step runs `arm-none-eabi-nm` and requires exactly five
Non-secure-callable symbols:

- `WolfTrust_FFM_FrameworkVersion`
- `WolfTrust_FFM_ServiceVersion`
- `WolfTrust_FFM_Connect`
- `WolfTrust_FFM_Call`
- `WolfTrust_FFM_Close`

Any additional `__acle_se_*` symbol, or a missing expected symbol,
fails the build.

## Secure Partition scheduling

Connection-based services use `psa_wait`, `psa_get`,
`psa_read`, `psa_write`, and `psa_reply`. Each
service has a statically allocated coroutine stack and blocks until its signal
or interrupt is ready. The dispatcher continues running ready partitions until
the system is quiescent, which permits partition-to-partition IPC without
executing one partition on another partition's stack.

A Secure Partition fault first releases held synchronization state, completes
its pinned client calls with a communication failure, and releases every
connection the partition held as a client. If policy selects a restart,
wolfTrust clears the partition's stack, returns its data band to its link-time
image, and rebuilds the band from inputs the SPM holds before rearming the
partition. A forbidden or exhausted restart, or a failed rearm, escalates to
the port's fail-closed path.

## Guests and lifecycle

The monitor time-slices the configured Non-secure guests. The Secure SysTick,
PendSV, and Secure interrupts run at a priority above the Non-secure range
(`AIRCR.PRIS` set), so Non-secure `PRIMASK`, `BASEPRI`, or `FAULTMASK` cannot
stop the slice, and each guest's masks are saved and restored with its context.
A guest that stays in a Non-secure handler for `WT_GUEST_HANDLER_SLICE_LIMIT`
consecutive slices, counting Secure calls it makes from that handler, is
restarted under its policy, and its Non-secure system handler activations are
cleared. Armv8-M keeps an external interrupt's active bit read-only, so an
external IRQ the guest abandoned is retired by an exception return on the next
exit to a guest whose `FAULTMASK_NS` is clear; until then it can hold off
Non-secure interrupts of equal or lower priority. A guest fault clears the
same handler state, masks its interrupts and applies the restart policy. If
restart is allowed, wolfTrust clears restart-marked RAM and restores a clean
context after a bounded delay; if the budget is exhausted, the guest remains
faulted. Runtime remeasurement can also quarantine a guest without entering it.

When no guest is runnable but recovery is pending, the monitor idles in
Secure Thread mode so Secure SysTick can finish the backoff. It halts only
when every guest is faulted or stopped.

The PSA lifecycle value comes from the authenticated boot handoff. Scheduled
Secure Partitions can read it through `psa_rot_lifecycle_state()`; there is no
Non-secure client adapter or CMSE veneer for that function. The value also controls
whether persistent storage may self-recover from an unknown or corrupt NVM
pool: assembly-and-test and provisioning may reformat, while every other
lifecycle value fails closed.

See [Security Model](Security-Model.md), [Services](Services.md), and [Threat Model](Threat-Model.md) for the security
properties built on this design.
