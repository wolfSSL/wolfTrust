# Crypto Engines

wolfTrust provides two Secure crypto engines behind the same Platform Security
Architecture (PSA) Firmware Framework for M (FF-M) service boundary. The native
crypto engine is the default. The wolfHSM engine is an opt-in add-on for
deployments that need the wolfHSM client/server key model or its external-HSM
integration path.

The engine choice does not change the actual Non-secure-to-Secure boundary.
Both builds use the same five CMSE veneers, generated manifest, service IDs,
SPM-owned caller identity, copied IOVEC rules, isolation bands, storage
services, attestation service, firmware-update service, and Secure Partition
recovery path. The STM32H563 manifest requests isolation profile 3 in both
builds. That value is wolfTrust's validated policy profile.

## At a glance

| | Native crypto engine | wolfHSM engine |
| --- | --- | --- |
| Selector | `WT_ENGINE=native` (default) | `WT_ENGINE=hsm` |
| Guest PSA Crypto | wolfPSA and wolfCrypt execute in the Secure image and the guest links only a client (default). With `WT_SECURE_PSA=0` they execute in the Non-secure guest and only DRBG seed requests cross into the Secure vault | wolfPSA routes supported operations through the wolfHSM client and `SERVICE_HSM` to a per-guest Secure wolfHSM server |
| Secure key service | Native request format dispatches wolfCrypt directly; explicitly vault-backed keys are NVM objects | wolfHSM request format dispatches the wolfHSM server and its keystore |
| Guest volatile PSA keys | Held in the Secure image, or in the guest's Non-secure memory with `WT_SECURE_PSA=0` | Keys for supported offloaded operations are held by the Secure wolfHSM server |
| Persistent Secure keys | Native vault objects marked `SENSITIVE` and `NONEXPORTABLE` | wolfHSM server-keystore objects with wolfHSM key policy |
| Attestation IAK | Vault-backed P-256 key used directly by wolfCrypt; with `WT_ATTEST_KEY=hmac`, the port's HMAC key held by the attestation partition | Committed wolfHSM server-keystore key |
| External HSM path | Not provided by this engine | Available through the wolfHSM server model when a deployment configures a backend; the reference build uses software wolfCrypt |
| Secure-image footprint | Lower | Adds the wolfHSM protocol, server, per-guest contexts, and per-guest server stacks |

By default the native engine serves all of PSA Crypto, its keys and its
operation state from the Secure image
([`WT_SECURE_PSA=1`](#psa-crypto-in-the-secure-image-wt_secure_psa1)).
`WT_SECURE_PSA=0` is the smaller opt-out: the
guest runs wolfPSA and wolfCrypt itself, so its volatile keys stay in
Non-secure memory. The native wire is a separate explicit interface for
vault-backed key operations. Secure services such as attestation use that vault
backend directly.

## One service seam

`SERVICE_HSM` keeps its existing name and SID in both builds. The service
copies one request into Secure memory, obtains the caller identity stamped by
the SPM, and passes the opaque packet to the engine selected at build time:

```text
Non-secure guest
  |
  | psa_connect / psa_call / psa_close
  v
five WolfTrust_FFM_* CMSE veneers
  |
  v
SPM: caller identity + manifest policy + copied IOVECs
  |
  v
SERVICE_HSM protocol-opaque relay
  |
  +-- WT_ENGINE=native --> native request --> wolfCrypt + vault key backend
  |
  `-- WT_ENGINE=hsm ----> wolfHSM packet --> per-guest wolfHSM server
```

The binding is the `wt_hsm_relay_set_submit()` call in
`src/spm_partitions.c`. It selects `wt_native_submit()` or
`wt_hsm_relay_submit()`. `src/services/hsm_relay_service.c` does not interpret
either protocol. It enforces the copied request and response bounds and passes
the SPM-stamped client ID to the selected backend.

## Native crypto engine

The native engine links wolfCrypt and the shared flash-backed NVM object store,
but not the wolfHSM server, communication layer, or message layer.

The reference guest configuration behaves as follows:

- by default (`WT_SECURE_PSA=1`), wolfPSA and wolfCrypt execute in the crypto
  partition and each guest links only the PSA Crypto client; with
  `WT_SECURE_PSA=0` they execute locally in each Non-secure guest instead;
- a guest-local wolfCrypt DRBG takes its seed material from the Secure vault
  RNG through one `SERVICE_HSM` call;
- ITS, Protected Storage, attestation, and firmware update continue to use
  their normal Secure services; and
- clients that need a vault-backed key can use the native request format
  explicitly.

Guest-created vault-backed P-256 and AES-256 key objects are indexed by the
`SERVICE_HSM` partition identity, the SPM-stamped client identity, and a
64-bit UID. They are stored with the wolfHSM NVM library's `SENSITIVE` and
`NONEXPORTABLE` flags. The storage face refuses key-flagged objects, checked
NVM reads reject non-exportable objects, and the native request format has no
private-key export operation. Private-key computations run in the Secure
key-vault domain and temporary plaintext key buffers are zeroized after use.
The attestation IAK is a separate fixed vault object used only by the
attestation path; a `WT_ATTEST_KEY=hmac` image stores no IAK in the vault.

The native engine builds wolfCrypt with `NO_ASN` and does not compile
`asn.c`. Its key operations use only raw forms (P-256 scalars, X9.63 public
points, and fixed-width `r || s` signatures), which a `NO_ASN` wolfCrypt signs
and verifies directly, so ASN.1 would be dead code. The wolfHSM engine keeps
ASN because its server stores keys as DER. Attestation signs only through
wolfCOSE's external signer, so both engines build wolfCOSE with
`WOLFCOSE_NO_LOCAL_SIGN`.

### Native request format

One request is a 24-byte `wt_crypto_wire_req_t` followed by an optional
payload. One response is a 32-bit PSA status followed by an optional payload.
Each complete request and response is bounded by the 384-byte
`WT_HSM_RELAY_MSG_MAX` copied buffer.

| Request field | Type | Meaning |
| --- | --- | --- |
| `uid` | `uint64_t` | Key UID for key operations |
| `op` | `uint32_t` | Operation number |
| `usage` | `uint32_t` | Key-usage bits, or requested length for `RANDOM` |
| `key_type` | `uint32_t` | Native P-256 or AES-256 key encoding |
| `reserved` | `uint32_t` | Reserved; must be zero. The Secure parser rejects a nonzero value with `PSA_ERROR_INVALID_ARGUMENT` |
| payload | bytes | Imported key, digest, signature, plaintext, ciphertext, or hash input as required by the operation |

The defined operations are key generate, import, public export, sign, verify,
encrypt, decrypt, and destroy, plus random generation and SHA-256 hashing.
Random responses are limited to 256 bytes per request. P-256 signatures use a
fixed 64-byte `r || s` form and public keys use the 65-byte uncompressed X9.63
form. `WT_VAULT_ECC=0`, which the `tiny` profile sets, builds no P-256 key
operations: generating or importing a P-256 key, public export, sign and
verify return `PSA_ERROR_NOT_SUPPORTED`. AES-256 encrypt and decrypt use AES-GCM, or AES-CCM when `WT_AEAD` is
`ccm` (the default of the `tiny` and `small` Secure PSA profiles), and return or consume
`nonce || ciphertext || tag`. With `WT_SECURE_PSA=1`, both run on wolfPSA's
streaming code (`wolfpsa/psa_gcm.h`, `wolfpsa/psa_ccm.h`), so wolfCrypt's
one-shot GCM and CCM are not linked as well.

The structures are copied directly between the reference Cortex-M client and
Secure image. This is a target-local ABI, not a versioned network protocol.
The header and operation values are declared in
`include/wolftrust/services/crypto_native.h`.

## PSA Crypto in the Secure image (`WT_SECURE_PSA=1`)

The native engine's default, `WT_SECURE_PSA=1`, links wolfPSA into the
crypto partition and serves the whole PSA Crypto API from the Secure image.
The wolfHSM engine defaults to `0` and refuses `1`. The guest links `src/client/psa_crypto_client.c` in place of wolfPSA:
each `psa_*` call becomes one or more `SERVICE_HSM` requests with operation
`WT_CRYPTO_OP_PSA`, and no key, operation state or intermediate secret is
held in Non-secure memory.

`make WT_SECURE_PSA=0 secure-image` opts out, and a port can set
`WT_SECURE_PSA ?= 0` in its `mk/target-<soc>.mk` when its Secure RAM cannot
hold the larger crypto partition. Build every guest with the Secure image's
value; the M33MU runner exports it from the image's build stamp.

Ownership and lifetime:

- Every key and operation belongs to the SPM-stamped client ID of the guest
  that created it; another guest's handle fails as an invalid handle.
- Operation handles are opaque tokens carrying a 24-bit slot generation and
  a per-boot nonce, so a handle from before a service restart never
  validates. A slot whose generations are spent is retired until the service
  restarts rather than reusing a token.
- Volatile keys and operations are limited per client (`WT_PSA_KEY_SLOTS`,
  default 16, and `WT_PSA_OP_SLOTS`, default 8, split across the guests);
  each client's operations come from its own slot range.
- Key IDs map to vault uids in a reserved range that the native key wire
  refuses, so a native key can neither take nor remove a PSA key's record.
- The client is not thread-safe: a large call is several relay messages, so
  a guest serializes its PSA calls, as the reference guests do.
- `psa_crypto_init()` from a client releases that client's volatile keys and
  operations.
- Persistent keys accept only `PSA_KEY_ID_USER_MIN..PSA_KEY_ID_USER_MAX` and
  are stored as vault objects namespaced by client ID, so two guests can use
  the same key ID. A new image in the same guest slot inherits that slot's
  persistent keys. Builtin and vendor key IDs, including the IAK,
  are not reachable from the Non-secure side.

Transport and memory:

- Every call fits one 384-byte relay message. The client runs a one-shot
  hash, MAC, cipher or AEAD that does not fit as the matching multi-part
  sequence, and splits multi-part updates, random output and key derivation
  output into message-sized pieces. A failed split call leaves no partial
  output. A long message to sign or verify is hashed first and handled as a
  hash, so the key must allow hash signing. Key import, asymmetric
  encryption and key derivation input stay single-message and fail larger
  inputs with `PSA_ERROR_INSUFFICIENT_MEMORY`.
- wolfPSA allocates from a pool private to the crypto partition's isolation
  band, `WT_PSA_POOL_BYTES`, split into one arena per guest (2,048 bytes
  each by default). A call allocates only from its caller's arena, so one
  guest's keys and operations cannot starve another guest. Blocks are
  scrubbed on free and no other partition can reach the allocator. A full
  arena fails the call with `PSA_ERROR_INSUFFICIENT_MEMORY`.
- HKDF output is streamed from the previous block, one-shot GCM and CCM
  read the message in place, and multi-part GCM and ChaCha20-Poly1305 take
  additional data straight into the stream, so none of them copies the
  message, the additional data or the derivation into the pool.

`WT_SECURE_PSA_PROFILE` picks the algorithm set compiled into the Secure
image; it follows the [build profile](Macros.md#build-profiles) `WT_PROFILE`
unless set. The wolfCrypt side lives in
`src/services/wolfhsm/runner/secure_psa_profile.h`, which the host suite
includes too:

| Profile | Algorithms | STM32H563 Secure flash / RAM |
| --- | --- | ---: |
| `tiny` | `small` without ECC in the PSA surface; ECC key imports and generation return `PSA_ERROR_NOT_SUPPORTED` | 74,383 / 36,380 |
| `small` | `default` with one AEAD, CCM (`WT_AEAD=gcm` swaps it for GCM), and no AES decryption | 78,007 / 36,380 |
| `default` (default) | P-256 ECDSA (random nonce) and ECDH, AES-GCM, CCM and CTR, SHA-256, HMAC, HKDF | 81,143 / 36,380 |
| `extended` | The reference guest's set: `default` plus deterministic ECDSA, CBC and ECB, PBKDF2, SP 800-108 counter KDF, TLS 1.2 PRF, CCM* without a tag | 92,897 / 37,404 |

Every profile but `extended` signs, verifies and agrees keys on wolfPSA's direct
P-256 path over wolfCrypt's SP code, so `ecc.c` and the multi-precision math
leave the image; `extended` keeps them for deterministic ECDSA. With
`WT_AEAD=gcm`, `small` is 79,447 bytes and `tiny` 75,791.

The `tiny` row is the algorithm set alone, `WT_SECURE_PSA_PROFILE=tiny`: the
attestation key and the vault's keys still use P-256 there.
`make WT_PROFILE=tiny` also sets `WT_ATTEST_KEY=hmac` and `WT_VAULT_ECC=0`,
and with no feature left that uses ECC the image links no curve or
big-number code at all ([ECC options](Macros.md#ecc-options)).

RAM is the Secure RAM the image reserves. The crypto partition's stack is 6 KiB
in `extended` for `ecc.c`'s ECDSA and 5 KiB in the other profiles, as with
`WT_SECURE_PSA=0`; its data band grows from 1.5 KiB to `WT_PSA_POOL_BYTES` plus
1.5 KiB. The opt-out, `WT_SECURE_PSA=0`, is 57,740 / 34,332 bytes. The PSA
guest drops from 65,384 to 34,600 bytes of flash; it keeps wolfCrypt only for
the attestation token verifier.

wolfPSA refuses AES or GHASH whose timing depends on the key or the data, so
the Secure image runs AES on wolfCrypt's touch-lines C core and GHASH on its
masked multiply, and `WT_WOLFCRYPT_ARMASM=1` is refused with `WT_SECURE_PSA=1`.
The vault sealer uses the same AES and GHASH with `WT_SECURE_PSA=0`, unless
`WT_WOLFCRYPT_ARMASM=1` selects the Thumb-2 table AES and the small-table
GHASH, neither of which is constant time.

Moving an existing guest-local application to the `WT_SECURE_PSA=1` default:

- Build the Secure image and every guest with the same value: under `1` the
  reference guests (`tests/firmware/psa-guest`, the Zephyr module's
  `CONFIG_WOLFTRUST_SECURE_PSA` and the FreeRTOS guest) then link
  `psa_crypto_client.c` and wolfPSA's `psa_api_stub.c` in place of wolfPSA.
- Application `psa_*` calls stay unchanged; only `psa/crypto.h` is needed.
- Keys created before the switch lived in guest RAM and are not migrated.
  Persistent keys must be imported or generated again through the Secure
  service.
- Each call is one or more IPC round trips. The M33MU crypto API suite takes
  about 2.6 times the cycles of the guest-local build.
- Code that calls wolfCrypt directly, like the reference attestation token
  verifier, still needs wolfCrypt in the guest.
- To keep the earlier behavior, build the Secure image and the guests with
  `WT_SECURE_PSA=0` (Zephyr: `CONFIG_WOLFTRUST_SECURE_PSA=n`).

`WT_SECURE_PSA=1` covers Non-secure callers. Secure partitions keep using the
vault backend directly. CMAC is not compiled in, so PSA API test c047 stays
skipped as in the guest build. Host coverage is `tests/host/psa_secure_crypto`,
the M33MU `devcrypto` scenario runs the PSA crypto API tests against the
Secure service, and `devcryptolocal` runs them against the `WT_SECURE_PSA=0`
guest.

## NVM object store

Both engines keep every persistent object in one flash-backed object store
behind wolfHSM's `whNvmCb` interface: the vault, Internal Trusted Storage,
Protected Storage, the firmware-update staging metadata, the anti-rollback
version floors, and the native engine's vault key objects. The access policy
(`NONMODIFIABLE`, `NONDESTROYABLE`, `NONEXPORTABLE`, `TRUSTED`) is enforced
in both: by wolfHSM's `wh_nvm.c` over the wolfHSM store, and over the
native store, which links no `wh_nvm.c` layer, by the checked calls in
`include/wolftrust/vault_store.h` and by the vault's storage writes, which
check the flags of the object they just looked up.

`WT_NVM_STORE` selects the store under that API:

- `native` (the native engine's default) links `src/services/nvm_native.c`, a
  compact store written for wolfTrust. It does not implement `wh_Nvm_List`,
  which only wolfHSM's server calls; a listing request returns
  `WH_ERROR_ABORTED`. The vault serves the keystore partitions' key objects
  through its key operations (`WT_VAULT_OP_KEY_PUT`, `KEY_GET`, `KEY_DEL`;
  client `src/services/native/key_client.c`). The keystore partitions never
  open the store themselves, so it needs no cross-partition lock.
- `wolfhsm` links wolfHSM's `wh_nvm_flash.c` and `wh_flash_unit.c`. The hsm
  engine always uses it, and a native build can select it with
  `WT_NVM_STORE=wolfhsm`.

The two stores use different on-flash formats, and neither reads the other's.
When the native store finds flash it cannot read (another format, or a
damaged newest copy), it reformats only while the boot lifecycle still allows
provisioning. Otherwise it keeps the flash untouched instead of erasing its
objects and rollback floors, refuses every store operation, and launches no
guest, while the Secure services stay up. A port built with `WT_ATTEST_COSE=0`
(the MCX N947 and i.MX RT700 defaults) reads no life cycle from wolfBoot, so
its store never reformats: erase the store sectors before first booting an
image whose store format differs from what the flash holds. The wolfHSM store
has no such gate: wolfHSM reinitializes flash it cannot read in any
lifecycle, so a SECURED device must never be moved to it.

Native-engine images built before the native store existed kept the vault in
the wolfHSM store. Build updates for a device provisioned that way with
`WT_NVM_STORE=wolfhsm`: the native default cannot read its store, so a SECURED
device would launch no guest.

Likewise, a device in any lifecycle whose native store cannot open, or whose
seal key or counter table cannot be used, keeps its Secure services up and
launches no guest, so the failure stays observable instead of becoming a
reset loop. Only a seal key without its counter table or the reverse, a seal
key of the wrong length, or a malformed counter table is reformatted, and
only while provisioning is allowed. A missing seal key refuses sealed writes
and reads; a missing or unreadable counter table fails every ITS and PS read
and write.
Choose the engine and the store at provisioning time and keep them for the
device's life.

The Initial Attestation Key is not shared either. The hsm engine keeps the IAK
in the wolfHSM server keystore; the native engine keeps it as a vault key
object, or with `WT_ATTEST_KEY=hmac` takes the device's HMAC key from the port
at each boot and stores none. Neither engine migrates the other's, so
switching engines on an
already-provisioned device does not carry the attestation identity: a
provisioning lifecycle mints a fresh IAK, and a SECURED device with no IAK for
the running engine fails closed rather than adopting a new one.

### Native store format

Each of the two NVM partitions holds a header, a directory of 32 slots, a
data area, and a backup copy of the header in its last unit. Every record is a
whole 16-byte unit that the flash programs once. The build refuses a port
whose flash program unit (`WT_FLASH_PROGRAM_UNIT`) does not divide 16 bytes,
such as a 32-byte flash word; such a port needs the format's unit and
metadata size widened first.

- A slot is its metadata (two units), the object's data in the data area, and
  a commit unit and its twin, programmed last. Only a slot with an intact
  commit unit counts. A commit unit damaged after the slot committed is read
  from its twin, so the last write cannot pass for a torn one and bring back
  the version it replaced.
- Commit and header units store each value next to its complement, so a torn
  program never reads as valid.
- Writes append. A newer slot with the same ID replaces the older one, which
  becomes reclaimable space.
- Destroying objects, or reclaiming space, copies the live objects into the
  other partition and programs that partition's header (with the next epoch)
  last, then erases the old one. On boot the valid header with the higher
  epoch wins. A header unit that no longer reads valid is taken from its
  backup, so damage to one unit cannot hand the boot to an older copy that
  survived its erase. Boot rewrites a copy left with one good header unit
  into the other partition, and an old copy that fails its erase stops the
  store until a boot erases it.
- A sealed vault object and its counter table entry commit together: the
  first slot is written provisional and the second slot's commit makes both
  current, so a cut never leaves a sealed object without its replay counter.
- The vault counter table records that the rollback floors exist. A locked
  device whose store cannot record that refuses to launch its guests, so a
  lost floor table is never taken for a first boot. The wolfHSM store keeps
  no such record: on it, a lost floor table reads as a first boot and the
  floors start again from the running versions.
- A write appends and compacts only when the 32 slots or the data area fill,
  but deleting an object always compacts, then erases the partition it
  leaves. Key objects and ITS values are stored unsealed, so that erase is
  what removes a deleted object's bytes. If it fails, the delete has still
  committed, the store refuses reads and writes until it is next opened (a
  boot or a vault restart), and the old bytes stay until that open erases the
  partition or, failing that, refuses the store. The wolfHSM
  store also rewrites its partition on every delete. Each partition is erased
  once every two deletes, so on flash rated for about 10,000 erase cycles,
  size the store's lifetime by its expected deletes.
- A power cut leaves either the state before the operation or the state after
  it. A slot torn by the cut is dropped by the next write, which first
  compacts.
- A directory whose committed slots are out of order, overlap, or disagree
  with their metadata is refused, as is a partition whose header and backup
  both fail; the store never falls back to the older partition. The one
  exception is a copy garbled through its first slot, as a cut erase leaves
  it, beside a copy with both header units whole: only the older copy is
  ever erased, so the whole copy opens and the garbled one is erased again.

The host suite `tests/host/nvm_native` cuts power at every program and erase
step of an add, a replace, a destroy and a compaction, and checks that the
store recovers to the old or the new state. `tests/host/vault_txn` cuts the
paired seal-key and counter-table commit the same way, and
`tests/host/key_face` covers the vault key operations and their policy
refusals. The vault, PS, ITS, key face and rollback suites run over both
stores.

| Source | Role |
| --- | --- |
| `src/services/nvm_native.c` | The native store (`WT_NVM_STORE=native`) |
| `include/wolftrust/vault_store.h` | Access-policy checks and the paired commit over the native store |
| `src/services/native/key_client.c` | Keystore partitions' key objects through the vault key operations |
| `wh_nvm.c` | Object-store API and the access-policy checks over the wolfHSM store |
| `wh_nvm_flash.c`, `wh_flash_unit.c` | The wolfHSM store (`WT_NVM_STORE=wolfhsm`) |
| `wh_lock.c` | Serialization lock across the confined keystore partitions, wolfHSM store only |
| `wh_utils.c` | Endian, constant-time compare, and force-zero helpers |
| `wh_keyid.c` | Key-id namespace translation between client and server key identifiers |

## wolfHSM engine

Guest initialization completes wolfHSM's `COMM INIT` handshake before enabling
crypto requests. A failed handshake releases the client transport. Transient
connection failures use the existing initialization retry. When that retry is
active, a failed handshake restores its callback so the next crypto request
can retry without an explicit guest initialization call.

The wolfHSM engine links the wolfHSM client/server protocol and creates one
Secure server context for each configured guest. Guest wolfPSA calls use
wolfCrypt's crypto-callback path, the wolfHSM client serializes the request,
and the request crosses the same `SERVICE_HSM` FF-M door used by the native
engine.

The relay derives guest `N` from SPM client ID `-(N + 1)` and forces wolfHSM
server client ID `N + 1`. It rejects guest-facing wolfHSM NVM message groups,
so a guest cannot use the crypto door to read vault, rollback, storage-counter,
or attestation objects. The server keystore provides wolfHSM's key lifecycle,
namespace, and non-exportable-key behavior.

The reference engine runs wolfCrypt in the Secure image. Choosing
`WT_ENGINE=hsm` does not by itself select an external device; it retains the
wolfHSM server integration point for a deployment that supplies one.

## Choosing an engine

Use the native crypto engine when:

- Secure flash or SRAM is constrained (with `WT_SECURE_PSA=0` when guest-local
  wolfPSA and wolfCrypt execution is acceptable);
- the application only needs Secure entropy, the explicit vault-key
  interface, and the other wolfTrust Secure services; or
- the deployment does not need the wolfHSM client/server protocol.

Choose the wolfHSM engine (`WT_ENGINE=hsm`) over the native engine for one of
three reasons, in rough order of how often they apply:

- **External hardware-HSM or secure-element offload.** This is the main reason
  to enable it: the wolfHSM server can front an external device, so crypto and
  keys are delegated off-core rather than run by on-chip wolfCrypt. The native
  engine has no such path.
- **The full wolfHSM server-keystore key-management model**, when a
  deployment's tooling or provisioning flow already expects wolfHSM key
  lifecycle, namespaces, and non-exportable-key semantics as the server
  presents them.
- **Backward compatibility** with existing Non-secure guest code built against
  the wolfHSM client wire (`wh_Client_CryptoCb`), where reworking the guest to
  the native request format is not worth it.

If none of those apply, prefer the native engine: it is smaller, keeps keys
non-exportable in the vault, and needs no wolfHSM server. The wolfHSM engine
adds this key-management and offload model on top of the same isolation
boundary. The native engine is not a weaker FF-M gateway or a reduced-isolation
build.

## Selecting the engine

Build the Secure image with a fresh output directory for each engine:

```sh
make secure-image WT_ENGINE=native BUILD_DIR=build-native
make secure-image WT_ENGINE=hsm BUILD_DIR=build-hsm
```

`WT_ENGINE=native` is the default, so an unset selector builds the native
engine. The legacy selector remains accepted:

| Legacy setting | Equivalent selector |
| --- | --- |
| `WT_ENGINE_HSM=0` | `WT_ENGINE=native` |
| `WT_ENGINE_HSM=1` | `WT_ENGINE=hsm` |

The Secure image and both guest images must use the same engine. See
[Building](Building.md) for the Zephyr and FreeRTOS guest settings.

## Measured Secure-image cost

These Secure-image measurements were taken on 2026-11-25 with Arm GNU 15.2.1
in `ghcr.io/wolfssl/wolfboot-ci-m33mu:v1.25`, LTO on, and the repository
defaults other than the engine, the profile and the output directory:

```sh
make BUILD_DIR=build_size_native WT_ENGINE=native secure-image
make BUILD_DIR=build_size_optout WT_SECURE_PSA=0 secure-image
make BUILD_DIR=build_size_hsm WT_ENGINE=hsm secure-image
arm-none-eabi-size build_size_native/wolftrust.elf \
    build_size_optout/wolftrust.elf build_size_hsm/wolftrust.elf
```

Flash is `text + data`. Secure RAM is everything the image reserves: `data +
bss` plus the SPM main stack and every partition stack and band
([Footprint](Footprint.md#how-sizes-are-measured)). The images use the
STM32H563 reference manifest at isolation level 3. The `default` profile has
one guest, ITS, Protected Storage, vault services and COSE attestation. The
`extended` profile adds `WT_MAX_GUESTS=2 WT_MANIFEST_RUNTIME_CHECK=1 WT_FWU=1 WT_SHA256_FAST=1`
and the `extended` PSA algorithm set.
wolfBoot and Non-secure guest images are not included.

| Engine and profile | `text` | `data` | `bss` | Flash | Secure RAM |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native, `default` | 81,095 bytes | 48 bytes | 12,004 bytes | 81,143 bytes | 36,380 bytes |
| Native, `small` | 77,959 bytes | 48 bytes | 12,004 bytes | 78,007 bytes | 36,380 bytes |
| Native, `default`, `WT_SECURE_PSA_PROFILE=extended` | 92,845 bytes | 52 bytes | 12,004 bytes | 92,897 bytes | 37,404 bytes |
| Native, `WT_SECURE_PSA=0` | 57,700 bytes | 40 bytes | 9,644 bytes | 57,740 bytes | 34,332 bytes |
| wolfHSM, default | 89,164 bytes | 52 bytes | 33,456 bytes | 89,216 bytes | 72,300 bytes |
| wolfHSM over native `WT_SECURE_PSA=0` | 31,464 bytes | 12 bytes | 23,812 bytes | 31,476 bytes | 37,968 bytes |
| Native, `extended` | 104,616 bytes | 52 bytes | 18,892 bytes | 104,668 bytes | 48,392 bytes |
| Native, `extended`, `WT_SECURE_PSA=0` | 69,116 bytes | 40 bytes | 14,484 bytes | 69,156 bytes | 43,272 bytes |
| wolfHSM, `extended` | 100,996 bytes | 52 bytes | 55,148 bytes | 101,048 bytes | 91,784 bytes |

### Stack contribution

The wolfHSM engine adds one server tasklet stack slot per guest. The default
image has one guest and one 10,496-byte slot (10,240-byte stack plus a
256-byte underflow guard). The rest of the 37,968-byte Secure RAM difference
is the crypto partition's larger stack (6 KiB instead of 5 KiB; the wolfHSM
server peaked at 4,856 bytes on it in the 2026-11-25 M33MU runs) and its larger data band (24 KiB
instead of 1.5 KiB), which holds the server, protocol and per-guest state,
plus the wolfHSM store's larger vault stack (5 KiB instead of 4 KiB) and vault
band (4 KiB instead of 1.75 KiB). With
`WT_MAX_GUESTS=2` (the `extended` profile):

```text
2 * (10,240-byte stack + 256-byte underflow guard) = 20,992 bytes
```

The linked two-guest wolfHSM image reports `g_co_stack_slots` as `0x5200`
bytes, matching the calculation.

`WT_CO_STACK_SIZE` defaults to 10,240 bytes. The positive, Crypto-validation,
and FF-M conformance M33MU workloads also passed with an 8 KiB configured stack
and PSPLIM overflow detection enabled. That threshold test establishes a peak
below 8 KiB for those workloads, so the 10 KiB default provides at least 2 KiB
of allocation headroom over the tested peak. It is not a precise high-water
measurement or a guarantee for different workloads. This is a fixed
allocation, not a heap or a claim that every run consumes all 10 KiB.

See [TF-M Compatibility](TF-M-Compatibility.md) for the complete local
footprint comparison and methodology.

## Build invariants

Both engine builds enforce the following after linking:

1. `mk/arch-armv8m.mk` runs `arm-none-eabi-nm` and writes the complete symbol
   list to `BUILD_DIR/nsc-syms.txt`.
2. The link check rejects any `__acle_se_*` symbol outside this exact `nm`
   set: `__acle_se_WolfTrust_FFM_FrameworkVersion`,
   `__acle_se_WolfTrust_FFM_ServiceVersion`,
   `__acle_se_WolfTrust_FFM_Connect`, `__acle_se_WolfTrust_FFM_Call`, and
   `__acle_se_WolfTrust_FFM_Close`.
3. A separate count check requires exactly five `__acle_se_*` symbols, so a
   missing veneer also fails the build.
4. The same symbol list is searched for `malloc`, `free`, `calloc`,
   `realloc`, `_sbrk`, `_malloc_r`, and `_free_r`; finding one fails the
   zero-heap Secure-image build.

The measured native and wolfHSM images contain exactly those five veneers and
none of the guarded heap symbols. The source profile also defines
`NO_WOLFSSL_MEMORY` and `WOLFSSL_NO_MALLOC`.

See [Security Model](Security-Model.md) for the common boundary and
[Testing](Testing.md) for the engine test matrix.
