# PKCS#11 Interface

wolfTrust lets an application call the standard PKCS#11 `C_*` API through the
Secure Partition Manager. The reference client is a bare-metal application
that builds for every Cortex-M33 port. The application uses a PKCS#11 proxy,
while wolfPKCS11 runs directly inside the `SERVICE_PKCS11` Secure Partition.
No second image, RTOS, or worker is needed. PKCS#11 is a direct application
interface to wolfTrust. It does not use the PSA Crypto API and it does not
depend on TPM support.

PKCS#11 is an alternative application API to PSA, not an addition to it. PSA
stays the primary interface and the default build; `CONFIG_PKCS11=y` is off by
default, and leaving it off keeps the default image byte-for-byte unchanged.

The HSM backend follows this path:

```text
Application
  PKCS#11 C_* API
        |
        v
  wolfTrust PKCS#11 proxy
        |
        | FF-M IPC through the CMSE gateway
        v
  SERVICE_PKCS11 Secure Partition: wolfPKCS11
        |
        | SERVICE_HSM
        v
  isolated wolfHSM service
```

The transport uses `psa_connect`, `psa_call`, and `psa_close` because those are
the standard FF-M IPC operations. That does not make it a PSA Crypto path. The
payload and public API are PKCS#11.

Every Cortex-M33 port (STM32H563, MIMXRT700, MCX N947, STM32L562) registers
the `pkcs11` build variant and runs the application suite under M33MU. The
STM32L562 builds the native engine and the default profile only.

## Build and run

PKCS#11 uses the same `WT_ENGINE=native` (default) or `WT_ENGINE=hsm`
selector as PSA. Native needs no wolfHSM crypto. The application may run bare
metal or under an RTOS; the Secure service uses wolfTrust's existing runtime.
`WT_INTERFACE_PROFILE=default` selects the RNG/SHA-256/P-256 default operation
set; `extended` retains the broader set. Individual operations and mechanisms are
configurable through [operation profiles](Interface-Profiles.md).

[Footprint](Footprint.md#tpm-20-and-pkcs11) has the measured Secure image and
application sizes for every port and engine.

Enable the service and its manifest in the Secure image with:

```sh
make TARGET=mimxrt700 CONFIG_PKCS11=y WT_ENGINE=native secure-image
make -C tests/firmware/interface-guest TARGET=mimxrt700 WT_INTERFACE=pkcs11
```

Run the application suite and the isolation scenario under M33MU:

```sh
WT_ENGINE=hsm tests/target/run_suite.sh mimxrt700 pkcs11 pkcs11neg
WT_ENGINE=native WT_PROFILE=extended tests/target/run_suite.sh mcxn947 pkcs11
WT_ENGINE=hsm tests/target/run_suite.sh qemu-a pkcs11 pkcs11neg
```

On AArch64 the provider is an S-EL0 partition rendered from the same
`manifest/pkcs11.json` overlay, and the application runs in the Normal-world
payload over FF-A.

The default profile runs the `profile` suite; `extended` runs all four groups in
one authenticated boot. `WT_PKCS11_SUITE=core|objects|crypto|negative` builds
one group for focused debugging.

## Application and service boundary

The application image contains the PKCS#11 proxy and FF-M client transport. It
does not contain the wolfPKCS11 implementation, wolfCrypt, wolfTPM, or a TPM
transport. Link-time checks in `tests/firmware/interface-guest` enforce that
separation.

The native configuration runs wolfCrypt directly in the PKCS#11 domain. The
HSM configuration registers the wolfHSM callback and reaches `SERVICE_HSM`
through FF-M IPC. Both use the same application proxy and service protocol.

The proxy supports the PKCS#11 single-threaded initialization contract. It
rejects partial mutex callback sets with `CKR_ARGUMENTS_BAD` and rejects caller
locking callbacks or `CKF_OS_LOCKING_OK` with `CKR_CANT_LOCK`; applications
must serialize `C_*` calls.

`C_OpenSession` accepts `pApplication` and `Notify` and ignores them, as
wolfPKCS11 does. Neither pointer is sent to the provider. A NULL `phSession`
is still forwarded, so the provider returns wolfPKCS11's own error codes in
wolfPKCS11's own order.

wolfPKCS11 runs inside `SERVICE_PKCS11`, with private MPU state and stack
regions in the interface band above SPM RAM. Executable and read-only code can
be shared. Native builds reuse stateless wolfCrypt code already in the Secure
image, while RNG, initialization, PBKDF2 policy, and callback state stay private.

Both engine variants are built with `WOLFPKCS11_NO_STORE`. The native variant
keeps the token's device ID at `INVALID_DEVID` and links no wolfHSM client.
The HSM variant sets `WOLFPKCS11_DEFAULT_DEVID` to the wolfHSM device and
keeps `WC_NO_DEFAULT_DEVID` enabled so explicitly local operations stay local.
PIN PBKDF2 always runs in software; its 600,000 rounds do not become 600,000
individual HSM IPC transactions. Neither variant requires a TPM backend.

The M33MU emulator gate lowers the PBKDF2 count with the test-only
`WT_PKCS11_TEST_PBKDF2_ITERATIONS` setting because emulated hashing is too
slow; production builds keep the 600,000-round default.

The embedded application suite covers:

- library, slot, token, and session behavior;
- object creation, lookup, attributes, and destruction;
- random, digest, HMAC, AES, P-256 ECDSA, and ECDH operations;
- invalid arguments, handles, state transitions, and signatures;
- user PIN lockout after repeated wrong PINs, and SO recovery.

The extended profile requires all 40 cases through the real proxy, service, and
selected engine. The default profile runs nine cases for its selected operations. This is API-level runtime evidence, not a cross-compile-only check.

## PIN attempt limit

The PKCS#11 partition has no trusted clock, so it is built with
`WOLFPKCS11_NO_TIME`, which removes wolfPKCS11's time-based failed-login
lockout. The handler enforces its own attempt limit instead, and that limit
does not use a clock:

- After `WT_PKCS11_PIN_MAX_FAILURES` consecutive failed checks of the user
  PIN (default 3), every later `C_Login` or `C_SetPIN` that would check the
  user PIN returns `CKR_PIN_LOCKED` without checking it.
- The SO PIN has its own count with the same limit. It covers SO `C_Login`,
  `C_SetPIN` in an SO session, and the SO PIN check in `C_InitToken`.
- Only a wrong PIN (`CKR_PIN_INCORRECT`) counts. A correct PIN before the
  limit resets that PIN's count, and a backend error after a correct PIN
  neither consumes nor clears an attempt.
- While a PIN is locked, a call that wolfPKCS11 rejects before it would test
  the PIN, such as a NULL or wrong-length PIN, an invalid user type, a
  read-only session, or a user who is already logged in, keeps its normal
  error code.
- The counts belong to the token slot. Closing sessions, opening new ones, or
  reconnecting to `SERVICE_PKCS11` does not reset them.
- A locked user PIN stays locked until the SO logs in and sets a new user PIN
  with `C_InitPIN`, or until `C_InitToken` re-initializes the token.
- A locked SO PIN stays locked until `C_InitToken` succeeds, and the handler
  refuses `C_InitToken` while the token is still initialized. The token is
  RAM-only (`WOLFPKCS11_NO_STORE`), so it is erased, along with all of its
  objects, when the last `C_Finalize` releases the library or the partition
  restarts. Both counts are cleared with it. A `C_Finalize` that leaves the
  library loaded, because of an extra `C_Initialize`, keeps the counts.
- When the monitor restarts or quarantines the application guest, the next
  request first releases each `C_Initialize` that guest still held, as its
  own `C_Finalize` calls would have. That erases the token, its objects, its
  sessions, and both counts, so the relaunched guest starts with an
  uninitialized token. `pkcs11reset` checks this under M33MU. The AArch64
  SPMC never relaunches the Normal world, so that port has no such reset.
- `C_GetTokenInfo` reports the counts with the standard
  `CKF_USER_PIN_COUNT_LOW`, `CKF_USER_PIN_FINAL_TRY`, and
  `CKF_USER_PIN_LOCKED` flags and their SO equivalents.

The counts live in private PKCS#11 RAM, the same as the token they protect.

## SERVICE_PKCS11

`SERVICE_PKCS11` checks the SPM-stamped application identity and copies bounded
requests and responses into its private state. Messages up to 4096 bytes use
chunks that fit the 1024-byte FF-M transfer budget. The client stages the
request, calls `APP_EXECUTE` once, and reads the completed response in chunks.
No worker fetch or polling loop is involved. Duplicate execution is refused;
transport errors never implicitly replay an operation. Staging is wiped after
completion, abort, or handler failure.

The application cannot register or use the Secure partition's HSM namespace.
An unrelated client or Secure Partition cannot access its requests or objects.

The wire format carries PKCS#11 operation identifiers, handles, attributes,
mechanism parameters, and bounded data buffers. Handles remain provider-owned;
the proxy never receives a provider pointer. Caller buffers, templates, output
lists, and mechanism parameters keep their NULL or non-NULL state across the
boundary, even at length zero, so wolfPKCS11 applies its own argument checks.

Mechanism parameters that contain further pointers cannot cross the wire. The
provider therefore leaves `CKM_RSA_PKCS_OAEP`, `CKM_HKDF_DERIVE`,
`CKM_HKDF_DATA`, `CKM_AES_CBC_ENCRYPT_DATA`, the TLS 1.2 key-derivation
mechanisms, and `CKM_PKCS5_PBKD2` out of `C_GetMechanismList`, and
`C_GetMechanismInfo` returns `CKR_MECHANISM_INVALID` for them.

## Isolation and CI

The PKCS#11 service runs as an isolation-level-3 Secure Partition. `pkcs11neg`
proves that:

- another Secure Partition cannot read or write PKCS#11 state;
- PKCS#11 cannot read SPM-private RAM or execute its writable state;
- deliberate faults are contained and the partition restarts;
- the actual PKCS#11 suite completes after recovery.

The host suite exercises the production copied-transfer service through FF-M,
including 4096-byte messages, malformed chunks, wrong callers, short outputs,
wiping, handler failures, reconnection, and prevention of duplicate execution.

The M33MU workflow runs `pkcs11` and `pkcs11neg` on every port, each engine
the port builds, and each profile the port registers, from the port registry's
`m33mu.groups`: nine default-profile cases and 40 extended-profile cases. The
STM32L562 runs the default profile only. The cross-compile
workflow builds the `CONFIG_PKCS11=y` Secure image on every port and engine.
The AArch64 workflow runs `pkcs11` and `pkcs11neg` on every QEMU cell, engine
and profile and cross-builds the image and application in every job.
