/* hsm.h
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

#ifndef WOLFTRUST_SERVICES_HSM_H
#define WOLFTRUST_SERVICES_HSM_H

#include "wolftrust/types.h"
#include "psa/error.h"

/* Pull in the wolfHSM comm header for the whTransportServerCb type.
 * This is the minimal wolfHSM dependency; the wolfCrypt settings header
 * must be visible on the include path before this file is processed. */
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_common.h"

struct whNvmContext_t;

/* Initialise the wolfHSM service: wolfCrypt, the shared NVM lock and the
 * target-backed vault NVM binding. Each guest's crypto context, server and
 * relay transport are set up later by wt_hsm_guest_init_relay. Call once at
 * boot, before the per-guest relay init. Returns 0 on success, negative on
 * failure. Failure is fatal; the caller should panic. */
int wt_hsm_init(void);

/* Record the PSA lifecycle wolfBoot handed off, before wt_hsm_init. It gates
 * whether a foreign/corrupt vault may be auto-reformatted: only the unlocked
 * development states (ASSEMBLY_AND_TEST, PSA_ROT_PROVISIONING) permit it, so a
 * SECURED device never auto-wipes WRITE_ONCE storage or the sealed key. A
 * value never set (0/unknown) is treated as locked. */
void wt_hsm_set_boot_lifecycle(uint32_t lifecycle);

/* WT-FFM-0050 firmware anti-rollback, run after wt_hsm_init and before the
 * first guest dispatch: the wolfTrust image version and every pinned guest
 * version must meet the monotonic floors persisted in the vault NVM. A
 * below-floor image quarantines the affected guests (all of them when the
 * wolfTrust image itself is rolled back) before any domain is entered; an
 * accepted boot advances the floors. Returns 0 or WT_ROLLBACK_REFUSED. */
int wt_hsm_rollback_enforce(uint32_t image_version);

/* Effective image staging floor for SERVICE_FWU: the persisted monotonic
 * floor, or zero in the unlocked provisioning lifecycles. Nonzero on an
 * unreadable table so the caller can fail closed. */
int wt_hsm_rollback_image_floor(uint32_t* floor);

/* Running image version recorded at boot enforcement; SERVICE_FWU reports
 * it as the public active version. */
uint32_t wt_hsm_active_image_version(void);

/* 1 if a foreign/corrupt vault was reformatted this boot (observability). */
int wt_hsm_vault_was_reformatted(void);

/* Bind a guest's wolfHSM server to the secure relay capture transport
 * (WT-FFM-0054): the request/response buffers live in monitor RAM, filled by
 * wt_hsm_relay_submit from SERVICE_HSM's mediated psa_call path — no NS-RAM
 * window and no CSR handshake. Bind before the scheduler starts.
 *
 * This deliberately replaces the former caller-supplied-transport initializer
 * (a four-argument wt_hsm_guest_init): the relay is the sole supported
 * transport, and a caller-chosen transport left a pointer a later pump could be
 * made to follow, so there is no custom-transport path (WT-FFM-0011). */
int wt_hsm_guest_init_relay(wt_guest_id_t guest_id);

/* Bind one positive Secure-partition identity to a distinct wolfHSM key
 * namespace. The FF-M core has already enforced the caller's manifest
 * dependency before SERVICE_HSM sees the SPM-stamped partition identity. */
#if (defined(CONFIG_PKCS11) || defined(CONFIG_TPM)) && \
    defined(WT_INTERFACE_LOCAL_PROVIDER)
int wt_hsm_relay_set_secure_client(int32_t partition_id,
                                   wt_guest_id_t namespace_id);

/* Wipe and rebuild the provider namespace so a restarted interface partition
 * inherits no cached keys or DRBG state. */
int wt_hsm_provider_namespace_reset(void);
#endif

/* SERVICE_HSM's platform submit hook (matches wt_hsm_relay_submit_fn): map
 * the SPM-stamped caller to its configured server namespace, pump one relayed
 * wolfHSM packet through wh_Server_HandleRequestMessage in monitor RAM, and
 * return the response packet. May block on the shared NVM mutex, so it must
 * run from a scheduled coroutine, never the bootstrap context. */
int wt_hsm_relay_submit(void* submit_ctx, int32_t client_id,
                        const uint8_t* req, size_t req_len,
                        uint8_t* resp, size_t resp_cap, size_t* resp_len);

/* Returns true if guest_id has been successfully initialised. Used
 * by the NSC veneers to reject HSM calls from guests that don't
 * have HSM provisioned. */
bool wt_hsm_guest_ready(wt_guest_id_t guest_id);

/* For audit / instrumentation. Returns the wolfHSM client_id value
 * (key namespace) we use for guest_id. Currently this is just
 * guest_id + 1 (0 is reserved). */
uint16_t wt_hsm_guest_client_id(wt_guest_id_t guest_id);

/* The per-guest server tasklet handle registry and SPM-private stacks
 * (WT-FFM-0011) are declared in the wolfHSM-free hsm_priv.h so the privileged
 * registry can be unit-tested on the host. */
#include "wolftrust/hsm_priv.h"

/* Signal a terminal Secure-side fault for guest_id: drop held locks, invoke
 * the optional fault-notification hook, erase retained tasklet state, and
 * clear the ready bit. Safe from handler mode. */
int wt_hsm_signal_fault(wt_guest_id_t guest_id);

/* Drop every secure-side wolfHSM lock held by a faulted coroutine. Used by the
 * graceful SP fault-recovery path to release a dead partition's NVM lock
 * without the guest-keyed teardown wt_hsm_signal_fault performs. Safe from
 * handler mode; a NULL coroutine or a non-holder is a no-op. */
#if defined(WT_NVM_STORE_NATIVE)
/* The vault calls the native store directly, so no partition holds a lock. */
#define wt_hsm_release_locks(co) ((void)(co))
#else
void wt_hsm_release_locks(struct wt_co *co);

/* The shared NVM serialisation mutex, exposed so the SVC gate can run gated
 * acquire/release on behalf of the confined keystore partitions. */
struct wt_mutex;
struct wt_mutex *wt_hsm_nvm_lock_mutex(void);
#endif

/* Rebuild every ready server (per-guest and attestation) after a
 * relay-partition fault: a request may have been torn mid-flight, leaving
 * the server DRBG or handler state unusable. Fails closed — a guest whose
 * re-init fails stays down. */
int wt_hsm_relay_reinit_servers(void);

/* Wipe guest_id's wolfHSM server, key cache and crypto context and rebuild
 * them empty, for a guest restart or quarantine. A request in flight finishes
 * first. Fails closed like wt_hsm_relay_reinit_servers. */
int wt_hsm_reset_guest(wt_guest_id_t guest_id);

/* Bind the crypto partition's wolfHSM servers to nvm and rebuild them on it.
 * Boot provisions the IAK on the direct store; before the scheduler starts,
 * the servers are rebound to the crypto partition's IPC-backed NVM context
 * (wolftrust/services/nvm_client.h) so the running partition never touches
 * the vault's store memory. Privileged bootstrap only. */
int wt_hsm_bind_nvm(struct whNvmContext_t* nvm);

#ifndef WT_ATTEST_KEY_hmac
/* Provision or reopen the Initial Attestation Key in the wolfHSM keystore.
 * The private key is non-exportable and restricted to signing. */
int wt_hsm_attest_init(void);

/* Run one secure HSM tasklet during bootstrap so the Initial Attestation Key
 * is provisioned before any Non-secure guest can request attestation. */
int wt_hsm_attest_bootstrap(void);

/* Rebuild the signer in a crypto partition band that a restart reset, from
 * the public key the SPM kept at boot. A NULL key (boot provisioned no
 * signer) leaves it not ready. The private key never leaves the store. */
int wt_hsm_attest_restore(const uint8_t* publicKey, size_t publicKeySize);

/* Sign a SHA-256 digest with the protected Initial Attestation Key. Output is
 * the 64-byte COSE ECDSA form, r followed by s. */
int wt_hsm_attest_sign(const uint8_t* digest, size_t digestSize,
                       uint8_t* signature, size_t signatureCapacity,
                       size_t* signatureSize);

/* Return the IAK public point in X9.63 form, 0x04 followed by X and Y. */
int wt_hsm_attest_public_key(uint8_t* publicKey, size_t publicKeyCapacity,
                             size_t* publicKeySize);
#endif /* !WT_ATTEST_KEY_hmac */

/* Gated vault backing (WT-FFM-0047): bind the shared NVM context, then
 * install wt_hsm_vault_backend into SERVICE_VAULT. wt_hsm_init does both;
 * requires the configured store's capacity/compaction callbacks. Host tests
 * may use that backend over ramsim. Other NVM backends are rejected with -1. */
struct whNvmContext_t;
int wt_hsm_vault_init(struct whNvmContext_t* nvm);
struct wt_vault_backend;
extern const struct wt_vault_backend wt_hsm_vault_backend;

/* Vault sealer (WT-FFM-0048): AEAD confidentiality and rollback binding
 * for WT_VAULT_FLAG_SEALED objects. Operations run in the confined vault SP,
 * with the device-unique key kept in the shared keystore trust band. seal
 * writes pt_len + WT_VAULT_SEAL_TAG_LEN bytes ([ciphertext][tag]); unseal
 * takes ct_len >= tag length and writes ct_len - tag plaintext bytes. The
 * monotonic rollback counter is the AEAD nonce, so a replayed (rolled-back)
 * ciphertext fails tag authentication. */
#define WT_VAULT_SEAL_TAG_LEN 16U

/* AES-256 AEAD shared by the vault encrypt service and the sealer: GCM, or
 * CCM under WT_AEAD_CCM. 12-byte nonce, 16-byte tag. decrypt clears out
 * on failure and reports a bad tag as PSA_ERROR_INVALID_SIGNATURE. */
#define WT_HSM_AEAD_KEY_LEN   32U
#define WT_HSM_AEAD_NONCE_LEN 12U
#define WT_HSM_AEAD_TAG_LEN   16U
psa_status_t wt_hsm_aead_encrypt(const uint8_t* key, const uint8_t* nonce,
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* in, size_t len, uint8_t* out,
                                 uint8_t* tag);
psa_status_t wt_hsm_aead_decrypt(const uint8_t* key, const uint8_t* nonce,
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* in, size_t len,
                                 const uint8_t* tag, uint8_t* out);

/* Device-unique seal key + rollback counter table ids: directly above the
 * vault object window (0x0100..0x011F), never matched by vault lookups. */
#define WT_HSM_SEAL_KEY_ID        0x0120U
#define WT_HSM_VAULT_TABLE_ID     0x0121U
#define WT_HSM_ROLLBACK_TABLE_ID  0x0122U

typedef struct wt_vault_sealer {
    psa_status_t (*seal)(const uint8_t* aad, size_t aad_len, uint64_t counter,
                         const uint8_t* pt, size_t pt_len, uint8_t* ct);
    /* The vault unseals in place: pt may equal ct. On failure the caller
     * zeroizes pt. */
    psa_status_t (*unseal)(const uint8_t* aad, size_t aad_len,
                           uint64_t counter, const uint8_t* ct, size_t ct_len,
                           uint8_t* pt);
} wt_vault_sealer_t;

/* Install the sealer. NULL restores the fail-closed default: SEALED requests
 * are refused with PSA_ERROR_NOT_SUPPORTED. */
void wt_hsm_vault_set_sealer(const wt_vault_sealer_t* sealer);

/* wolfCrypt AES-256 AEAD sealer over the device-unique key at
 * WT_HSM_SEAL_KEY_ID (generated on first boot, NONEXPORTABLE and immutable).
 * Only linked into builds that carry wolfCrypt. */
int wt_hsm_seal_init(struct whNvmContext_t* nvm);
/* wt_hsm_seal_init's result for a store holding the seal key without its
 * counter table, or the reverse: the one failure a reformat may clear. */
#define WT_HSM_SEAL_UNMATCHED (-2)

#if defined(WT_NVM_STORE_NATIVE)
/* Native store: the seal key and the vault's counter table exist together or
 * not at all. seal_key_add creates both on a blank store; table_check proves
 * the table is present. Each returns WT_HSM_SEAL_UNMATCHED when they differ. */
int wt_hsm_vault_seal_key_add(struct whNvmContext_t* nvm,
                              whNvmMetadata* meta, const uint8_t* key);
int wt_hsm_vault_table_check(struct whNvmContext_t* nvm);
/* 1 when the store records provisioned rollback floors, 0 if not, -1 on an
 * unreadable table. */
int wt_hsm_vault_floors_provisioned(void);
/* Records that the rollback floors exist. */
int wt_hsm_vault_floors_mark(void);
#endif
extern const wt_vault_sealer_t wt_hsm_sealer;

/* Shared vault directory helpers (wt_hsm_vault.c) for confined backends:
 * label-addressed lookup over the vault NVM id window, and the label
 * make/flags codec. whNvmMetadata is an untagged typedef, so wh_common.h
 * must be included for the real type. */
psa_status_t wt_hsm_vault_lookup(int32_t owner, int32_t sub, uint64_t uid,
                                 whNvmId* out_id, whNvmMetadata* out_meta,
                                 whNvmId* out_free_id);
void wt_hsm_vault_make_label(uint8_t* label, int32_t owner, int32_t sub,
                             uint64_t uid, uint32_t flags);
uint32_t wt_hsm_vault_flags_of(const uint8_t* label);

/* Reserve pool space for a shared-store object add of len bytes, holding back
 * the counter-table headroom and compacting reclaimable entries first. A
 * writer must call this before wh_Nvm_AddObject so a doomed add on a full pool
 * cannot fail mid-write and poison later adds, and so key churn cannot starve
 * the seal-counter table or the rollback floor. Returns INSUFFICIENT_STORAGE
 * when even reclaim cannot make room. */
psa_status_t wt_hsm_vault_reserve_object(whNvmSize len);

/* Vault-domain RNG (WT-FFM-0054): entropy for SERVICE_VAULT's RANDOM face,
 * produced by a wolfCrypt DRBG the vault partition alone owns (wt_hsm_seal.c).
 * The DRBG is seeded by the privileged bring-up of the vault's band, at boot
 * and after a restart reset the band; the partition itself only draws from
 * it, so no wolfCrypt initialisation state is read in-thread. random fails
 * closed until init has run. Only linked into builds that carry wolfCrypt. */
int wt_hsm_vault_rng_init(void);
psa_status_t wt_hsm_vault_random(uint8_t* out, size_t len);

/* Store-parameterised twins of the directory helpers, for a backend bound to
 * a store other than the vault's own (the crypto partition's IPC-backed
 * context). */
psa_status_t wt_hsm_vault_lookup_in(struct whNvmContext_t* nvm,
                                    int32_t owner, int32_t sub, uint64_t uid,
                                    whNvmId* out_id, whNvmMetadata* out_meta,
                                    whNvmId* out_free_id);
psa_status_t wt_hsm_vault_reserve_object_in(struct whNvmContext_t* nvm,
                                            whNvmSize len);
/* Pool gate for writing fixed-id table id of len bytes, for writers outside
 * the vault such as the boot rollback floor. */
psa_status_t wt_hsm_vault_reserve_table_in(struct whNvmContext_t* nvm,
                                           whNvmId id, whNvmSize len);

/* Keystore object door (SERVICE_VAULT WT_VAULT_OP_NVM_*): the vault-side
 * policy and store access behind the crypto partition's NVM callbacks,
 * installed with wt_vault_service_set_nvm_backend. An id is reachable only
 * when its type nibble is non-zero (a wolfHSM keystore object) or it is a
 * vault-window object whose label carries the key flag; the directory
 * table, seal key, rollback table, and stage object are never reachable.
 * add reserves pool headroom before writing so a full pool can never poison
 * later adds. */
struct wt_vault_nvm_backend;
extern const struct wt_vault_nvm_backend wt_hsm_vault_nvm_backend;

/* Key face backend (native engine), installed with
 * wt_vault_service_set_keystore: key-namespace objects only. */
struct wt_vault_keystore;
extern const struct wt_vault_keystore wt_hsm_vault_keystore;

#endif /* WOLFTRUST_SERVICES_HSM_H */
