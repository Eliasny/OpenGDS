/* OpenGDS - store interface (OpenGDS plan "Store"; the whole interface from
 * T1, backed by SQLite in store_sqlite.c). Single-writer: every call comes
 * from the server thread or holds the caller's store lock.
 *
 * Ownership: inputs are borrowed. Outputs (records, requests, buffers) are
 * owned by the caller and released with the matching _clear / free.
 *
 * Backends (UASM ask A4, issue #15): every call dispatches through a
 * gds_store_backend. SQLite is built in (gds_store_open); a plugin, such as
 * a replicated store, brings its own with gds_store_open_backend.
 *
 * Errors: every write may return GDS_ENOTLEADER when a replicated backend
 * loses or lacks leadership before its commit. The write then changed
 * nothing. The core maps it to Bad_InvalidState, never retries it locally,
 * and returns nothing from the refused write to the client ("commit before
 * return"). The SQLite backend never returns it.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_STORE_H
#define OPENGDS_STORE_H

#include <open62541/types.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>
#include <stdint.h>

#include "common/buf.h"
#include "common/compiler.h"

typedef struct gds_store gds_store;

/* Open (and create or migrate) the database at path, mode 0640 (group
 * read for opengds-signer; -wal and -shm follow the same mode). */
GDS_MUST_CHECK gds_status gds_store_open(const char *path, gds_store **out);
/* Read-only connection for opengds-signer, which re-reads requests and
 * records instead of trusting opengdsd. Never creates or migrates; refuses
 * a schema other than the latest. The database must already be in WAL mode
 * with its -shm file accessible to the reader. */
GDS_MUST_CHECK gds_status gds_store_open_readonly(const char *path, gds_store **out);
void gds_store_close(gds_store *s);
/* Schema version after migration. */
int gds_store_schema_version(gds_store *s);

/* Applications. The record's applicationId identifier is the GUID `id`.
 * GDS_EEXISTS if the ApplicationUri is registered already. */
GDS_MUST_CHECK gds_status gds_store_app_insert(gds_store *s, const UA_Guid *id,
                                               const UA_ApplicationRecordDataType *rec);
GDS_MUST_CHECK gds_status gds_store_app_get(gds_store *s, const UA_Guid *id,
                                            UA_ApplicationRecordDataType *out);
/* Records with this ApplicationUri (at most max). *out is a UA array. */
GDS_MUST_CHECK gds_status gds_store_app_find_uri(gds_store *s, const UA_String *uri, size_t max,
                                                 UA_ApplicationRecordDataType **out, size_t *n);

/* Replace the record (and its searchable names). GDS_ENOTFOUND if the id
 * is unknown, GDS_EEXISTS if the new ApplicationUri belongs to another one. */
GDS_MUST_CHECK gds_status gds_store_app_update(gds_store *s, const UA_Guid *id,
                                               const UA_ApplicationRecordDataType *rec);
/* Remove the record with its requests and certificates. GDS_ENOTFOUND if
 * unknown. (Revocation of its certificates comes with REVOKE in T2.) */
GDS_MUST_CHECK gds_status gds_store_app_delete(gds_store *s, const UA_Guid *id);
/* Visit the records whose record id is greater than afterRecordId, in
 * record-id order. The record id is the QueryApplications counter (OPC
 * 10000-12 §6.5.10): every create and update gives the record a new, higher
 * one (schema 3). rec->applicationId has
 * namespace 0; the callback borrows rec and returns false to stop. */
typedef bool (*gds_store_scan_cb)(void *ctx, int64_t recordId,
                                  const UA_ApplicationRecordDataType *rec);
GDS_MUST_CHECK gds_status gds_store_app_scan(gds_store *s, int64_t afterRecordId,
                                             gds_store_scan_cb cb, void *ctx);

/* Certificate requests: [Pending ->] Received -> Issued -> Delivered, or
 * Failed. Pending waits for an administrator (gds_approvals.c); Received
 * is approved and waits for the signer; a rejected request is Failed with
 * Bad_RequestNotAllowed. */
typedef enum {
    GDS_REQ_RECEIVED = 1,
    GDS_REQ_ISSUED = 2,
    GDS_REQ_DELIVERED = 3,
    GDS_REQ_FAILED = 4,
    GDS_REQ_PENDING = 5
} gds_req_state;

#define GDS_REQ_CALLER 32 /* SHA-256 of the caller's channel certificate */

typedef struct {
    UA_Guid id, appId;
    uint32_t groupId;  /* numeric id in the GDS namespace */
    uint32_t certType; /* numeric id in namespace 0 */
    gds_req_state state;
    gds_buf csr;
    gds_buf cert;
    UA_StatusCode error;
    /* minor 10: who started the request; FinishRequest comes over the same
     * certificate (OPC 10000-12 §7.9.5) */
    bool hasCaller; /* false: made in process, or stored before schema 7 */
    uint8_t caller[GDS_REQ_CALLER];
} gds_request;

void gds_request_clear(gds_request *r);
GDS_MUST_CHECK gds_status gds_store_req_insert(gds_store *s, const gds_request *r);
GDS_MUST_CHECK gds_status gds_store_req_get(gds_store *s, const UA_Guid *id, gds_request *out);
/* Oldest request in state Received; GDS_ENOTFOUND if none. */
GDS_MUST_CHECK gds_status gds_store_req_next_received(gds_store *s, gds_request *out);
GDS_MUST_CHECK gds_status gds_store_req_set_state(gds_store *s, const UA_Guid *id,
                                                  gds_req_state state, const gds_buf *cert,
                                                  UA_StatusCode error);
/* Visit the requests in one state, oldest first. The callback borrows r
 * and returns false to stop. */
typedef bool (*gds_store_req_cb)(void *ctx, const gds_request *r);
GDS_MUST_CHECK gds_status gds_store_req_scan(gds_store *s, gds_req_state state,
                                             gds_store_req_cb cb, void *ctx);

/* Issued certificates. */
GDS_MUST_CHECK gds_status gds_store_cert_add(gds_store *s, const UA_Guid *appId, uint32_t groupId,
                                             uint32_t certType, const gds_buf *serial,
                                             const gds_buf *der, int64_t notBefore,
                                             int64_t notAfter);
/* Every issued certificate, in serial order (gdsctl verify-audit, issue
 * #19). The row's buffers are valid during the callback only; returning
 * false stops the scan. GDS_EUNSUPPORTED on a backend below minor 4. */
typedef struct {
    UA_Guid appId;
    uint32_t groupId;
    uint32_t certType;
    gds_buf serial;
    gds_buf der;
    int64_t notBefore;
    int64_t notAfter;
    bool revoked;
} gds_cert_row;
typedef bool (*gds_cert_scan_cb)(void *ctx, const gds_cert_row *row);
GDS_MUST_CHECK gds_status gds_store_cert_scan(gds_store *s, gds_cert_scan_cb cb, void *ctx);
/* An issued certificate and its request's move from Received to Issued,
 * in one transaction (UASM ask A24). Without it a replicated store can
 * lose its leader between the two writes, or after a certificate's commit
 * whose outcome was never reported: the request is still Received, the
 * next primary signs it again, and one request has two certificates.
 * GDS_ESTATE (nothing written) if the request is not Received, so a
 * request is issued once; GDS_ENOTFOUND if there is no such request;
 * GDS_EEXISTS if the serial is taken. A backend before minor 7 gets
 * cert_add then req_set_state, as before. */
GDS_MUST_CHECK gds_status gds_store_cert_issue(gds_store *s, const UA_Guid *reqId,
                                               const UA_Guid *appId, uint32_t groupId,
                                               uint32_t certType, const gds_buf *serial,
                                               const gds_buf *der, int64_t notBefore,
                                               int64_t notAfter);
/* Newest unrevoked certificate; GDS_ENOTFOUND if none. */
GDS_MUST_CHECK gds_status gds_store_cert_latest(gds_store *s, const UA_Guid *appId,
                                                uint32_t groupId, uint32_t certType, gds_buf *der,
                                                int64_t *notAfter);
/* The newest certificate, revoked or not (newest as in cert_latest): when it
 * expires and whether it is revoked. GDS_ENOTFOUND if none was issued. On a
 * backend before minor 10 the answer is cert_latest's: a revoked certificate
 * is not seen there while an older one is not revoked. */
GDS_MUST_CHECK gds_status gds_store_cert_newest(gds_store *s, const UA_Guid *appId,
                                                uint32_t groupId, uint32_t certType,
                                                int64_t *notAfter, bool *revoked);
/* Mark the certificate `der` of application appId revoked and return its
 * serial. Idempotent: revoking it again succeeds. GDS_ENOTFOUND if appId
 * holds no such certificate (OPC 10000-12 §7.9.6 Bad_InvalidArgument). */
GDS_MUST_CHECK gds_status gds_store_cert_revoke(gds_store *s, const UA_Guid *appId,
                                                const gds_buf *der, gds_buf *serial);
/* Mark every certificate of appId revoked, then visit the serial of every
 * revoked one (also those revoked before), so a caller that failed half way
 * can call it again. The callback borrows serial and returns false to stop. */
typedef bool (*gds_store_serial_cb)(void *ctx, const gds_buf *serial);
GDS_MUST_CHECK gds_status gds_store_cert_revoke_app(gds_store *s, const UA_Guid *appId,
                                                    gds_store_serial_cb cb, void *ctx);
/* *revoked is true only if a certificate with this serial exists and is
 * marked revoked; GDS_OK in both cases. */
GDS_MUST_CHECK gds_status gds_store_cert_is_revoked(gds_store *s, const gds_buf *serial,
                                                    bool *revoked);

/* ---- CertificateGroup trust lists (OPC 10000-12 §7.8.2, schema 4) ----
 * Per group: the entries an administrator wrote, as an opaque blob (the
 * server stores the binary TrustListDataType), and the list's
 * LastUpdateTime (UA_DateTime). GDS_ENOTFOUND if the group's list was never
 * written; GDS_ETOOBIG above GDS_MAX_TRUSTLIST_SIZE. GDS_EUNSUPPORTED for a
 * backend before minor 5. Put replaces the row in one transaction. */
GDS_MUST_CHECK gds_status gds_store_tl_get(gds_store *s, uint32_t groupId, gds_buf *data,
                                           int64_t *lastUpdate);
GDS_MUST_CHECK gds_status gds_store_tl_put(gds_store *s, uint32_t groupId, const gds_buf *data,
                                           int64_t lastUpdate);

/* ---- push targets (OPC 10000-12 §7.7; OpenGDS plan push_engine.c,
 * schema 1 table push_targets) ----
 * The Servers the push engine manages: one row per application, with the
 * opc.tcp endpoint the engine connects to and whether it is enabled. The
 * row goes when the application is deleted. GDS_EUNSUPPORTED for a backend
 * before minor 6. Put adds or replaces the row (GDS_ENOTFOUND: no such
 * application); delete is GDS_ENOTFOUND when there was no row. */
#define GDS_MAX_PUSH_ENDPOINT 512
typedef struct {
    UA_Guid appId;
    const char *endpoint; /* borrowed in a scan callback; NUL-terminated */
    bool enabled;
} gds_push_target_row;
typedef bool (*gds_push_target_cb)(void *ctx, const gds_push_target_row *row);
GDS_MUST_CHECK gds_status gds_store_push_target_put(gds_store *s, const UA_Guid *appId,
                                                    const char *endpoint, bool enabled);
GDS_MUST_CHECK gds_status gds_store_push_target_delete(gds_store *s, const UA_Guid *appId);
/* In application order; the callback returns false to stop. */
GDS_MUST_CHECK gds_status gds_store_push_target_scan(gds_store *s, gds_push_target_cb cb,
                                                     void *ctx);

/* ---- the audit log (issue #18) ----
 * Append-only and hash-chained: row n's hash is
 *   SHA-256(prev_hash || seq (8 bytes, big-endian) || time (8 bytes,
 *           big-endian, UA_DateTime) || body)
 * with prev_hash the hash of row n-1, or 32 zero bytes for row 1. Rows
 * are numbered 1, 2, 3 ... without gaps. The body is opaque to the store
 * (the server writes the OPC UA binary encoding of the event, see
 * src/server/gds_audit.c). Every backend computes the chain with
 * gds_audit_hash, in the same transaction as the row. */
#define GDS_AUDIT_HASH 32
#define GDS_MAX_AUDIT_BODY ((size_t)64 * 1024)

typedef struct {
    int64_t seq;
    int64_t time;     /* UA_DateTime */
    gds_buf body;     /* borrowed in a scan callback */
    uint8_t prevHash[GDS_AUDIT_HASH];
    uint8_t hash[GDS_AUDIT_HASH];
} gds_audit_row;

GDS_MUST_CHECK gds_status gds_audit_hash(const uint8_t prev[GDS_AUDIT_HASH], int64_t seq,
                                         int64_t time, const gds_buf *body,
                                         uint8_t out[GDS_AUDIT_HASH]);

/* Appends a row (one transaction); *seq gets its number. GDS_ETOOBIG above
 * GDS_MAX_AUDIT_BODY. May return GDS_ENOTLEADER like every write. */
/* Does the backend keep the audit log (minor 1)? */
bool gds_store_has_audit(const gds_store *s);
GDS_MUST_CHECK gds_status gds_store_audit_append(gds_store *s, int64_t time, const gds_buf *body,
                                                 int64_t *seq);
/* Visits rows from fromSeq in order; the callback borrows the row and
 * returns false to stop. GDS_EUNSUPPORTED for a backend without a log. */
typedef bool (*gds_audit_scan_cb)(void *ctx, const gds_audit_row *row);
GDS_MUST_CHECK gds_status gds_store_audit_scan(gds_store *s, int64_t fromSeq,
                                               gds_audit_scan_cb cb, void *ctx);
/* Walks the whole log: every hash recomputed, every seq in order.
 * GDS_OK, or GDS_ESTATE with *badSeq the first row that does not verify. */
GDS_MUST_CHECK gds_status gds_store_audit_verify(gds_store *s, int64_t *rows, int64_t *badSeq);

/* ---- KeyCredentials (OPC 10000-12 §8.5, schema 5) ----
 * A request goes Pending -> Approved -> Delivered, or ends Rejected or
 * Cancelled; an Approved one may be created directly (auto approval).
 * kc_deliver stores the credential, deletes the application's earlier
 * credential for the same service and marks the request Delivered, in one
 * transaction; GDS_ESTATE if the request is not Approved. The secret is
 * never stored, only its verifier. GDS_EUNSUPPORTED on a backend before
 * minor 6. */
#define GDS_MAX_KC_SERVICE 64   /* a KeyCredentialService name */
#define GDS_MAX_KC_ID 128       /* a CredentialId */
#define GDS_MAX_KC_POLICY 128   /* a SecurityPolicyUri */
#define GDS_MAX_KC_VERIFIER 256 /* the stored hash, as text */
#define GDS_KC_CALLER 32        /* SHA-256 of the caller's channel certificate */

typedef enum {
    GDS_KC_PENDING = 1,
    GDS_KC_APPROVED = 2,
    GDS_KC_DELIVERED = 3,
    GDS_KC_REJECTED = 4,
    GDS_KC_CANCELLED = 5
} gds_kc_state;

typedef struct {
    UA_Guid id, appId;
    char service[GDS_MAX_KC_SERVICE + 1];
    gds_kc_state state;
    gds_buf publicKey; /* DER certificate, empty: the secret goes unencrypted */
    char policy[GDS_MAX_KC_POLICY + 1];
    bool hasCaller; /* false: no channel certificate (not possible over SignAndEncrypt) */
    uint8_t caller[GDS_KC_CALLER];
    char credentialId[GDS_MAX_KC_ID + 1]; /* set once Delivered */
    int64_t created;                      /* seconds since the epoch */
} gds_kc_request;

typedef struct {
    char id[GDS_MAX_KC_ID + 1];
    UA_Guid appId;
    char service[GDS_MAX_KC_SERVICE + 1];
    char verifier[GDS_MAX_KC_VERIFIER + 1];
    int64_t created;
} gds_kc_cred;

void gds_kc_request_clear(gds_kc_request *r);
/* Does the backend have the KeyCredential calls (minor 8)? */
bool gds_store_kc_supported(gds_store *s);
GDS_MUST_CHECK gds_status gds_store_kc_req_insert(gds_store *s, const gds_kc_request *r);
GDS_MUST_CHECK gds_status gds_store_kc_req_get(gds_store *s, const UA_Guid *id,
                                               gds_kc_request *out);
/* GDS_ENOTFOUND if no such request. */
GDS_MUST_CHECK gds_status gds_store_kc_req_set_state(gds_store *s, const UA_Guid *id,
                                                     gds_kc_state state);
/* The requests in one state, oldest first; the callback borrows r. */
typedef bool (*gds_store_kc_req_cb)(void *ctx, const gds_kc_request *r);
GDS_MUST_CHECK gds_status gds_store_kc_req_scan(gds_store *s, gds_kc_state state,
                                                gds_store_kc_req_cb cb, void *ctx);
/* *replaced (may be NULL) is the CredentialId the delivery deleted, or "". */
GDS_MUST_CHECK gds_status gds_store_kc_deliver(gds_store *s, const UA_Guid *requestId,
                                               const gds_kc_cred *cred,
                                               char replaced[GDS_MAX_KC_ID + 1]);
GDS_MUST_CHECK gds_status gds_store_kc_cred_get(gds_store *s, const char *id, gds_kc_cred *out);
/* GDS_ENOTFOUND if no such credential. */
GDS_MUST_CHECK gds_status gds_store_kc_cred_delete(gds_store *s, const char *id);
typedef bool (*gds_store_kc_cred_cb)(void *ctx, const gds_kc_cred *c);
GDS_MUST_CHECK gds_status gds_store_kc_cred_scan(gds_store *s, gds_store_kc_cred_cb cb,
                                                 void *ctx);

/* ---- OPC 10000-18 role mapping rules and managed users (schema 6) ----
 * Rules: one per row, unique over every field. role is the Role's name
 * (gds_role_table names and embedder Role names). GDS_EEXISTS when an
 * equal rule is there, GDS_ENOTFOUND when removing one that is not.
 * Users: name unique; put with create inserts (GDS_EEXISTS if taken),
 * without create replaces (GDS_ENOTFOUND if unknown). GDS_EUNSUPPORTED on a
 * backend before minor 9, which leaves the Part 18 methods Bad_NotSupported. */
#define GDS_MAX_RULE_TEXT 1024
#define GDS_MAX_RULE_URI 256
#define GDS_MAX_STORE_USER_NAME 64
#define GDS_MAX_USER_CREDENTIAL 255
#define GDS_MAX_USER_DESCRIPTION 1024

typedef enum {
    GDS_RULE_IDENTITY = 1,
    GDS_RULE_APPLICATION = 2,
    GDS_RULE_ENDPOINT = 3
} gds_rule_kind;

typedef struct {
    char role[65];
    uint8_t kind;          /* gds_rule_kind */
    int32_t criteriaType;  /* IdentityCriteriaType; 0 for other kinds */
    char criteria[GDS_MAX_RULE_TEXT + 1]; /* criteria, ApplicationUri or EndpointUrl */
    int32_t securityMode;  /* endpoint rules: MessageSecurityMode, 0 = any */
    char securityPolicyUri[GDS_MAX_RULE_URI + 1];
    char transportProfileUri[GDS_MAX_RULE_URI + 1];
} gds_role_rule;

typedef struct {
    char name[GDS_MAX_STORE_USER_NAME + 1];
    char credential[GDS_MAX_USER_CREDENTIAL + 1];
    uint32_t config; /* UserConfigurationMask */
    char description[GDS_MAX_USER_DESCRIPTION + 1];
} gds_store_user;

typedef bool (*gds_rule_scan_cb)(void *ctx, const gds_role_rule *r);
typedef bool (*gds_user_scan_cb)(void *ctx, const gds_store_user *u);
GDS_MUST_CHECK gds_status gds_store_rule_add(gds_store *s, const gds_role_rule *r);
GDS_MUST_CHECK gds_status gds_store_rule_remove(gds_store *s, const gds_role_rule *r);
GDS_MUST_CHECK gds_status gds_store_rule_scan(gds_store *s, gds_rule_scan_cb cb, void *ctx);
GDS_MUST_CHECK gds_status gds_store_user_put(gds_store *s, const gds_store_user *u, bool create);
GDS_MUST_CHECK gds_status gds_store_user_delete(gds_store *s, const char *name);
GDS_MUST_CHECK gds_status gds_store_user_scan(gds_store *s, gds_user_scan_cb cb, void *ctx);

/* ---- backends (issue #15) ----
 * A backend implements every operation above with the same contract, on
 * its own context. Every function pointer is required. Each write is one
 * transaction: it commits fully or changes nothing. The core calls a
 * backend from one thread at a time (see "Single-writer" above). */
#define GDS_STORE_ABI_MAJOR 1u
#define GDS_STORE_ABI_MINOR 10u /* 1: the audit log; 2: req_scan; 3: cert_revoke, cert_revoke_app,
                                   cert_is_revoked; 4: cert_scan; 5: tl_get, tl_put;
                                   6: push_target_put, push_target_delete,
                                   push_target_scan; 7: cert_issue; 8: kc_*;
                                   9: rule_*, user_* (OPC 10000-18);
                                   10: gds_request.hasCaller and caller, cert_newest */

typedef struct {
    uint32_t abi_major;
    uint32_t abi_minor;
    size_t struct_size;
    void (*close)(void *ctx); /* takes ctx */
    int (*schema_version)(void *ctx);
    gds_status (*app_insert)(void *ctx, const UA_Guid *id, const UA_ApplicationRecordDataType *rec);
    gds_status (*app_get)(void *ctx, const UA_Guid *id, UA_ApplicationRecordDataType *out);
    gds_status (*app_find_uri)(void *ctx, const UA_String *uri, size_t max,
                               UA_ApplicationRecordDataType **out, size_t *n);
    gds_status (*app_update)(void *ctx, const UA_Guid *id, const UA_ApplicationRecordDataType *rec);
    gds_status (*app_delete)(void *ctx, const UA_Guid *id);
    gds_status (*app_scan)(void *ctx, int64_t afterRecordId, gds_store_scan_cb cb, void *cbCtx);
    gds_status (*req_insert)(void *ctx, const gds_request *r);
    gds_status (*req_get)(void *ctx, const UA_Guid *id, gds_request *out);
    gds_status (*req_next_received)(void *ctx, gds_request *out);
    gds_status (*req_set_state)(void *ctx, const UA_Guid *id, gds_req_state state,
                                const gds_buf *cert, UA_StatusCode error);
    gds_status (*cert_add)(void *ctx, const UA_Guid *appId, uint32_t groupId, uint32_t certType,
                           const gds_buf *serial, const gds_buf *der, int64_t notBefore,
                           int64_t notAfter);
    gds_status (*cert_latest)(void *ctx, const UA_Guid *appId, uint32_t groupId,
                              uint32_t certType, gds_buf *der, int64_t *notAfter);
    /* minor 1 */
    gds_status (*audit_append)(void *ctx, int64_t time, const gds_buf *body, int64_t *seq);
    gds_status (*audit_scan)(void *ctx, int64_t fromSeq, gds_audit_scan_cb cb, void *cbCtx);
    /* minor 2 */
    gds_status (*req_scan)(void *ctx, gds_req_state state, gds_store_req_cb cb, void *cbCtx);
    /* minor 3 */
    gds_status (*cert_revoke)(void *ctx, const UA_Guid *appId, const gds_buf *der,
                              gds_buf *serial);
    gds_status (*cert_revoke_app)(void *ctx, const UA_Guid *appId, gds_store_serial_cb cb,
                                  void *cbCtx);
    gds_status (*cert_is_revoked)(void *ctx, const gds_buf *serial, bool *revoked);
    /* minor 4 */
    gds_status (*cert_scan)(void *ctx, gds_cert_scan_cb cb, void *cbCtx);
    /* minor 5 */
    gds_status (*tl_get)(void *ctx, uint32_t groupId, gds_buf *data, int64_t *lastUpdate);
    gds_status (*tl_put)(void *ctx, uint32_t groupId, const gds_buf *data, int64_t lastUpdate);
    /* minor 6 */
    gds_status (*push_target_put)(void *ctx, const UA_Guid *appId, const char *endpoint,
                                  bool enabled);
    gds_status (*push_target_delete)(void *ctx, const UA_Guid *appId);
    gds_status (*push_target_scan)(void *ctx, gds_push_target_cb cb, void *cbCtx);
    /* minor 7 */
    gds_status (*cert_issue)(void *ctx, const UA_Guid *reqId, const UA_Guid *appId,
                             uint32_t groupId, uint32_t certType, const gds_buf *serial,
                             const gds_buf *der, int64_t notBefore, int64_t notAfter);
    /* minor 8 */
    gds_status (*kc_req_insert)(void *ctx, const gds_kc_request *r);
    gds_status (*kc_req_get)(void *ctx, const UA_Guid *id, gds_kc_request *out);
    gds_status (*kc_req_set_state)(void *ctx, const UA_Guid *id, gds_kc_state state);
    gds_status (*kc_req_scan)(void *ctx, gds_kc_state state, gds_store_kc_req_cb cb, void *cbCtx);
    gds_status (*kc_deliver)(void *ctx, const UA_Guid *requestId, const gds_kc_cred *cred,
                             char replaced[GDS_MAX_KC_ID + 1]);
    gds_status (*kc_cred_get)(void *ctx, const char *id, gds_kc_cred *out);
    gds_status (*kc_cred_delete)(void *ctx, const char *id);
    gds_status (*kc_cred_scan)(void *ctx, gds_store_kc_cred_cb cb, void *cbCtx);
    /* minor 9 */
    gds_status (*rule_add)(void *ctx, const gds_role_rule *r);
    gds_status (*rule_remove)(void *ctx, const gds_role_rule *r);
    gds_status (*rule_scan)(void *ctx, gds_rule_scan_cb cb, void *cbCtx);
    gds_status (*user_put)(void *ctx, const gds_store_user *u, bool create);
    gds_status (*user_delete)(void *ctx, const char *name);
    gds_status (*user_scan)(void *ctx, gds_user_scan_cb cb, void *cbCtx);
    /* minor 10 */
    gds_status (*cert_newest)(void *ctx, const UA_Guid *appId, uint32_t groupId,
                              uint32_t certType, int64_t *notAfter, bool *revoked);
} gds_store_backend;

/* A store on a plugin backend. The vtable is copied; ctx is taken, and
 * gds_store_close passes it to be->close (also when this call fails).
 * GDS_EINVAL for another ABI major, a struct_size below the minor 0
 * fields, or a missing function. A minor 0 backend (no audit log) works;
 * its audit calls return GDS_EUNSUPPORTED. Before minor 2 (or with req_scan
 * NULL) gds_store_req_scan returns GDS_EUNSUPPORTED, and the server then
 * starts only with approval policy GDS_APPROVE_ALL. Before minor 3 the
 * cert_revoke calls return GDS_EUNSUPPORTED, so RevokeCertificate and
 * UnregisterApplication answer Bad_NotSupported. Before minor 4 (or with
 * cert_scan NULL) gds_store_cert_scan returns GDS_EUNSUPPORTED. Before minor 5
 * the trust list calls return GDS_EUNSUPPORTED, so the group trust lists
 * can be read but not written (Bad_NotSupported). Before minor 6 the push
 * target calls return GDS_EUNSUPPORTED and the push engine has no targets.
 * Before minor 7 gds_store_cert_issue makes two transactions. Before minor
 * 8 (or with any kc_* NULL) the KeyCredential calls return GDS_EUNSUPPORTED
 * and the server offers no KeyCredentialService. Before minor 9 the rule and
 * user calls return GDS_EUNSUPPORTED (OPC 10000-18 methods answer
 * Bad_NotSupported; the users file still works). A backend of minor 10 keeps
 * a request's hasCaller and caller and returns them from req_get,
 * req_next_received and req_scan. Before minor 10 they are lost, and
 * FinishRequest does not check that its caller started the request (OPC
 * 10000-12 §7.9.5); with cert_newest NULL gds_store_cert_newest answers
 * from cert_latest. */
GDS_MUST_CHECK gds_status gds_store_open_backend(const gds_store_backend *be, void *ctx,
                                                 gds_store **out);

#endif
