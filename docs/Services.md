# Services

The STM32H563 manifest describes connection-based FF-M 1.0 IPC services. The
default image contains five Secure services. `WT_FWU=1` adds the update
service, and `CONFIG_VNET=y` selects a manifest with the network service.
`CONFIG_TPM=y` and `CONFIG_PKCS11=y` select a manifest with a TPM 2.0 or a
PKCS#11 service, an application API offered instead of PSA Crypto.

## Service registry

| Service | SID | Non-secure clients | Purpose |
| --- | ---: | --- | --- |
| `SERVICE_ATTEST` | `0x1000` | Yes | PSA Initial Attestation token generation |
| `SERVICE_VAULT` | `0x0102` | No | Secure-only persistent objects, sealing, and randomness |
| `SERVICE_ITS` | `0x1003` | Yes | PSA Internal Trusted Storage |
| `SERVICE_PS` | `0x1004` | Yes | PSA Protected Storage |
| `SERVICE_FWU` | `0x1005` | Yes, `WT_FWU=1` | PSA Firmware Update staging for wolfBoot |
| `SERVICE_HSM` | `0x0106` | Yes | Copied request relay for the selected native or wolfHSM crypto engine, plus the attestation partition's signing door (not built with `WT_ATTEST_KEY=hmac`); with `WT_SECURE_PSA=1` it also serves the PSA Crypto API |
| `SERVICE_VNET` | `0x0107` | Yes, optional | Secure virtual Ethernet switch implemented by wolfTrust for optional Non-secure wolfIP guests |
| `SERVICE_TPM` | `0x0108` | Yes, `CONFIG_TPM=y` | wolfTPM firmware TPM 2.0 serving one TPM 2.0 command frame per call |
| `SERVICE_PKCS11` | `0x0109` | Yes, `CONFIG_PKCS11=y` | wolfPKCS11 token serving the PKCS#11 `C_*` API through the client proxy |

All service versions are `1`. ITS and Protected Storage declare a
dependency on the Secure-only vault. The manifest is rendered for every
port from `manifest/base.json`; the network variant adds
`manifest/vnet.json`, and the interface variants add `manifest/tpm.json` or
`manifest/pkcs11.json`. The VNET, TPM 2.0 and PKCS#11 variants share one band
above SPM RAM, so a build selects at most one of them.

## Runtime model

Every service loop is a scheduled unprivileged Secure coroutine. It waits for
its signal, obtains one message, reads copied input, writes copied output, and
replies. Each thread receives shared Secure text plus its own stack and
manifest-declared data. Privileged hardware operations are performed by narrow
SVC gates that verify which partition issued the request.

## Crypto engines and PSA Crypto

Zephyr and FreeRTOS reference guests expose wolfPSA's PSA Crypto API. The
`WT_ENGINE` build selector chooses how those guests and `SERVICE_HSM` are
wired. Both engines use one input and one output vector, bounded to 384 bytes,
through the same copied FF-M call.

With the default native engine, wolfPSA and wolfCrypt execute in the crypto
partition (`WT_SECURE_PSA=1`) and each guest calls PSA Crypto through the
client library. With `WT_SECURE_PSA=0` they execute in the Non-secure guest,
and DRBG seed requests use the native client to reach the Secure vault RNG. The native wire also exposes explicit vault-backed P-256 and
AES-256 key operations, random generation, and SHA-256. Vault key objects are
namespaced by the SPM-stamped client ID and stored `SENSITIVE` and
`NONEXPORTABLE`.

With the wolfHSM engine, wolfPSA uses a wolfHSM client transport that places
one complete wolfHSM packet in the FF-M call. The relay maps guest `N` to its
dedicated server, forces server client ID `N + 1`, and rejects guest-facing
wolfHSM NVM message groups. The reference build executes the server with
software wolfCrypt; deployments can configure wolfHSM's external-HSM path.

The cryptographic profile is the Secure image's `WT_SECURE_PSA_PROFILE`
under `WT_SECURE_PSA=1`, and each guest's wolfCrypt `user_settings.h` under
`WT_SECURE_PSA=0` or the wolfHSM engine. Consult the vendored
`lib/wolfPSA/wolfpsa/psa/crypto.h` and the active guest configuration
before assuming a particular algorithm is available. See
[Crypto Engines](Crypto-Engines.md) for the protocol, key-protection, and
footprint differences.

## Vault

`SERVICE_VAULT` is inaccessible to Non-secure clients. It provides backing
operations for the storage front ends, a Secure randomness operation, and the
crypto partition's keystore object door. Each storage object is indexed by:

```text
(calling Secure Partition, delegated end-client, UID)
```

This lets ITS and Protected Storage forward a guest's stamped client ID without
allowing either front end to escape its own vault namespace.

The vault keeps its objects in one NVM store: wolfTrust's native store by
default in the native engine, or wolfHSM's NVM object store in the hsm engine
and with `WT_NVM_STORE=wolfhsm`. Over either store it applies the write-once
and object-metadata policy itself. Storage calls cannot create, read, or
overwrite the reserved key-object type. The crypto engine's persistent key
objects live in the vault's store, and the crypto partition alone reaches them
through a keystore interface: the key face (`WT_VAULT_OP_KEY_PUT/GET/DEL`) in
the native engine, or the keystore object door (`WT_VAULT_OP_NVM_*`) in the hsm
engine, which admits only wolfHSM keystore ids and key-flagged vault objects.
Neither reaches the directory, seal key, rollback table, or a storage front
end's objects. The crypto partition is confined to that interface: every other
vault request from it (storage, `RANDOM`) returns `PSA_ERROR_NOT_PERMITTED`,
and keys are managed behind `SERVICE_HSM`.

## Internal Trusted Storage

`SERVICE_ITS` implements PSA ITS 1.0:

- `psa_its_set`
- `psa_its_get`
- `psa_its_get_info`
- `psa_its_remove`

UID zero is invalid. The current public client shim limits each write, and
therefore every ITS object it creates, to 512 bytes. The underlying Secure
vault uses a 1024-byte object buffer, and its 24-byte request header caps one
copied vault response at 1000 bytes. A client can use `data_offset` when its own
output buffer is smaller than the object. The write-once flag is enforced by
both the front end and checked NVM metadata. ITS data is held in Secure-only
storage, but ITS does not add the Protected Storage sealing flag.

The current storage path always enforces `PSA_STORAGE_FLAG_WRITE_ONCE`,
including during `PSA_ROT_PROVISIONING`. This differs from PSA Secure Storage
1.0, which requires the flag not to be enforced in that lifecycle state. The
same deviation applies to Protected Storage objects created with the flag.

## Protected Storage

`SERVICE_PS` implements the core PSA Protected Storage 1.0
set/get/get-info/remove operations. `psa_ps_get_support()` returns
`0`; `psa_ps_create` and
`psa_ps_set_extended` return
`PSA_ERROR_NOT_SUPPORTED`.

Every Protected Storage object created through the public shim is likewise
limited to 512 bytes. The underlying Secure vault still uses a 1024-byte object
buffer and caps one copied vault response at 1000 bytes.

Every stored object is AES-256-GCM sealed (AES-256-CCM when `WT_AEAD` is
`ccm`, the default of the `tiny` and `small` Secure PSA profiles) in the vault under a device-local
non-exportable key in the shared NVM store. A persisted write counter supplies
the nonce and the object label is authenticated data. Confidentiality and
replay-protection hint flags do not weaken storage: Protected Storage still
seals and counter-binds the object.
`psa_ps_get_info()` reports the protection applied and preserves the
object's write-once flag.

## Initial Attestation

`SERVICE_ATTEST` implements the token and exact-size API operations from PSA
Initial Attestation 1.0. It accepts a 32-, 48-, or 64-byte challenge and returns
a token wolfCOSE encodes. With the default P-256 attestation key
(`WT_ATTEST_KEY=ecc`) that is a tagged COSE_Sign1 signed with ES256 through an
external signer backed by the selected engine's protected attestation key;
with an HMAC key it is a COSE_Mac0, described at the end of this section.

The token uses the `tag:psacertified.org,2023:psa#tfm` identifier from
RFC 9783. The SPM generates a public 32-byte boot seed from the platform RNG at
system boot and retains it across attestation partition restarts. The signer
ID and implementation ID are software-label hashes. These claims are known
deviations from the profile's signer and hardware identity requirements.
[RFC 9783](https://www.rfc-editor.org/rfc/rfc9783.html)

The compatibility register records the token-profile and API deviations.
[TF-M Compatibility](TF-M-Compatibility.md)

The EAT/PSA claim set binds:

- the challenge;
- device and implementation identifiers;
- the SPM-stamped client ID;
- authenticated lifecycle state;
- the measured wolfTrust boot; and
- one software component for each guest that passed launch verification.

The service also supports internal call types for exact token-size and
uncompressed P-256 public-key queries. With a P-256 key the attestation
partition holds no key
material: every signature and the public key come from `SERVICE_HSM`'s
attestation door (`WT_HSM_OP_ATTEST_SIGN`, `WT_HSM_OP_ATTEST_PUBLIC_KEY`),
which serves the attestation partition alone and refuses every other client.
`SERVICE_HSM`'s ordinary crypto wire (`PSA_IPC_CALL`) serves Non-secure clients
only, so the attestation partition cannot use it. The private attestation key
is never exported.

With `WT_ATTEST_KEY=hmac`, which the `tiny` profile sets, the token is a
tagged COSE_Mac0 authenticated with HMAC 256/256 instead. The key is the
device's 32-byte key from the port
([Porting](Porting.md#attestation-key)); the privileged boot path copies it
into the attestation partition's own data band, which no guest and no other
partition can read at isolation level 3. The Instance ID is
`0x01 || SHA-256(SHA-256(key))`, the public-key query returns
`PSA_ERROR_NOT_SUPPORTED`, the attestation door is not built, and no call
exports the key. A verifier needs the same key, so an HMAC token
authenticates the device only to parties that hold it.

## Firmware Update

`SERVICE_FWU` is an add-on: it exists only in images built with `WT_FWU=1`
(see [Macros](Macros.md#wt_fwu-psa-firmware-update)). It exposes a
single-component subset of PSA Firmware Update 1.0.
The component advertises volatile staging because an uninstalled
candidate is discarded on reset.
It pads unaligned blocks to the backend write alignment and returns
`PSA_ERROR_DOES_NOT_EXIST` for an unknown component ID. The normal flow is:

```text
READY -> WRITING -> CANDIDATE -> STAGED -> authenticated reboot
```

Writes are copied, bounded, offset-aligned, padded with erased-flash bytes when
needed, and staged in the wolfBoot update partition. Finish validates the image
header and binds the candidate version. Install checks the candidate again
against the persistent version floor loaded when the Firmware Update partition
started, then writes the wolfBoot update trigger. A reboot request is allowed
only for the client that owns an armed staged update.

The integration commits the installed image at authenticated reboot and does
not persist a trial state. `psa_fwu_accept()` therefore returns
`PSA_ERROR_NOT_SUPPORTED`. Cancel, reject, and clean disarm or reset
eligible pre-reboot state. A successful `psa_fwu_start()` sets the owner timer.
While the session remains active, any owner operation other than
`psa_fwu_query()` or `psa_fwu_start()` that reaches dispatch refreshes the timer,
even if the operation fails or is unsupported. After 30,000 scheduler ticks
without such a refresh, the next well-formed request from a different client
reclaims the session. Ownership does not expire autonomously.

## Optional virtual network

`CONFIG_VNET=y` adds `SERVICE_VNET` and a Secure virtual
Ethernet switch. Guests open a port, optionally set a MAC address, transmit a
copied frame, fetch a copied received frame, and acknowledge the virtual
receive interrupt through FF-M operations.

Port selection comes from the stamped caller identity. Secure pool tokens and
generation counters do not cross into a guest. The mediated PSA transport MTU
is 1000 bytes so a frame and receive metadata fit the copied-transfer budget.

A `SERVICE_VNET` restart clears every port and MAC assignment. The client
transport re-registers a guest's port and MAC on that guest's next TX or
RX_FETCH. Frames sent to a port before its guest re-registers are dropped, so
a receiver must keep polling RX_FETCH rather than wait only for the receive
interrupt.

## Optional TPM 2.0 and PKCS#11 interfaces

PSA is the primary application API. A product that already speaks TPM 2.0 or
PKCS#11 can select one of them instead: `CONFIG_TPM=y` runs wolfTPM's firmware
TPM in `SERVICE_TPM`, and `CONFIG_PKCS11=y` runs wolfPKCS11 in
`SERVICE_PKCS11`. Each runs as a level 3 Secure Partition over the selected
crypto engine, and the image links no PSA Crypto (`WT_SECURE_PSA=0`). See
[TPM 2.0](TPM.md), [PKCS#11](PKCS11.md) and [Interface
Profiles](Interface-Profiles.md).

Both services are instances of one port-neutral message relay
(`src/services/msg_relay.c`) and one Non-secure client
(`src/client/msg_client.c`), with one wire ABI
(`include/wolftrust/msg_relay_abi.h`). A TPM 2.0 frame fits one copied transfer,
so `SERVICE_TPM` uses the single-call `TRANSACT` operation. A PKCS#11 message
can reach 4096 bytes, so `SERVICE_PKCS11` stages it with `BEGIN`, `WRITE`,
`EXECUTE`, `READ` and `ABORT`. A build compiles only the mode its interface
uses. The two share one interface band, one partition entry, one set of
isolation probes and one set of build rules; only the provider library differs.

See [API Reference](API-Reference.md) for client signatures and [Macros](Macros.md) for service build
controls.
