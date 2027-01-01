/* OpenGDS Auditor server profile - the push-managed Server under test, seen
 * only through standard OPC UA (black box). The Auditor plays the
 * CertificateManager (OPC 10000-12 §7.10, Annex G.2).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_SRV_TARGET_H
#define GDSAUDIT_SRV_TARGET_H

#include <time.h>

#include <open62541/client.h>

#include "common/limits.h"
#include "harness.h"
#include "test_ca.h"
#include "uaclient.h"

/* TrustListMasks (12 §7.8.2.9) */
#define ST_MASK_ALL 15u
/* FileType Open modes (OPC 10000-5 Annex C.2.1) */
#define ST_OPEN_READ 0x01
#define ST_OPEN_WRITE_ERASE 0x06

#define ST_MAX_TARGET_TRUST 8

/* The session timeout the Auditor asks for: a Session it loses without
 * closing it, for example when ApplyChanges closes the channel, stops
 * counting against the target's limit after this time. */
#define ST_SESSION_MS 120000u
/* Decision D7: a change in use only after this many seconds is a Warn */
#define ST_SLOW_SEC 30

typedef struct {
    /* configuration */
    const char *url;
    const char *adminUser;     /* SecurityAdmin user (NULL: adminCert is the identity) */
    const char *userName;      /* the `user` fixture: authenticated, no SecurityAdmin (NULL: none) */
    const char *appUri;        /* announced when the certificate names none */
    UA_Client *client;         /* the admin session; it holds the transaction across tests */
    void (*onWait)(void *ctx); /* st_on_wait */
    void *onWaitCtx;
    gds_buf cert, key;         /* the Auditor's plain application identity (no SecurityAdmin) */
    gds_buf adminCert, adminKey; /* the application identity the target maps to SecurityAdmin */
    gds_buf pinned;            /* the target's certificate, trusted at the start of the run */
    /* --target-trust / --target-crl: the issuers of a CA-issued target
     * certificate and their CRLs, trusted wherever the pinned one is */
    gds_buf targetTrust[ST_MAX_TARGET_TRUST], targetCrl[ST_MAX_TARGET_TRUST];
    size_t targetTrustN, targetCrlN;
    testca_t ca;               /* the run's test CA ("OpenGDS Auditor TEST") */
    gds_buf caDer, caCrl;
    gds_buf peerCert, peerKey; /* peer-good: client certificate from ca */
    testca_t caInt;            /* ca-int: intermediate under ca (st_intermediate) */
    gds_buf caIntDer, caIntCrl, peerInt; /* ca-int, its CRL, peer-int (from ca-int) */
    gds_buf snapCert;          /* snapshot: the certificate the endpoint presented */
    gds_buf tGood;             /* t-good, queued by SRV-UPD-01 */
    gds_buf tExpired;          /* t-expired, pushed by SRV-UPD-08 */
    gds_buf before;            /* the certificate presented before a call to be refused */
    UA_NodeId certType;        /* the DefaultApplicationGroup CertificateType under test */
    UA_TrustListDataType snap;   /* snapshot before the first write (README, "Safety") */
    UA_TrustListDataType pushed; /* applied by SRV-TL-02 */
    UA_TrustListDataType queued; /* queued and applied by SRV-TXN-03 */
    /* state handed from test to test, in catalogue order */
    bool snapTaken;
    bool tlPushed;             /* SRV-TL-02 passed: ca is in the applied trust list */
    bool certQueued;           /* SRV-UPD-01 queued t-good in the admin session */
    bool listQueued;           /* SRV-TXN-02 queued t->queued next to t-good */
    bool applied;              /* SRV-TXN-03 passed: t-good and the queued list are in use */
    bool restored;             /* the snapshot was pushed back */
    bool keyReplaced;          /* SRV-UPD-09 put a key of the Auditor's in use */
    bool slow;                 /* --slow: run the tests flagged slow */
    long settleSec;            /* --settle-timeout (catalogue Fixtures), default 300 */
    long requestSec;           /* --request-timeout, default 30 */
    bool roleKnown;            /* asked whether the admin identity has SecurityAdmin */
    bool noRole;               /* it has not: st_admin fails */
    bool inRestore;            /* st_restore runs: its reconnects are st_admin_recover */
    const char *restartCmd;    /* --restart-cmd: restarts the target (SRV-PER-*) */
    bool restarted;            /* SRV-PER-01 restarted the target */
    bool lutKnown;             /* lutBefore/lutAfter read around that restart */
    UA_DateTime lutBefore, lutAfter; /* TrustList LastUpdateTime */
    const char *setupCmd;      /* --setup-cmd: resets the target to application setup (SRV-SET-*) */
    bool allowReset;           /* --allow-reset: SRV-SET-06 may call ResetToServerDefaults */
    bool setupPrepared;        /* st_setup_hook ran */
    bool setupPushed;          /* SRV-SET-03 applied a trust list and t-good in setup */
    bool setupEnded;           /* SRV-SET-04 ended setup with a SecurityAdmin identity */
    const char *only;          /* --only: tests that run only when selected by name check it */
    /* KeyCredential push (srv_keycred.c) */
    bool kcAbsent;             /* SRV-KC-01: CreateCredential is not offered */
    bool kcCreated;            /* kcNode is the credential SRV-KC-01 created */
    UA_NodeId kcNode;
    gds_buf kcKey;             /* PublicKey of SRV-KC-04 */
    char kcPolicy[256];        /* its RevisedSecurityPolicyUri */
    char adminPassword[256];
    char userPassword[256];
    char targetUri[GDS_MAX_APPLICATION_URI + 1]; /* learned from GetEndpoints */
} srv_target;

/* Status of the target's verdict-relevant calls is always noted with ga_note. */

/* ca-int (intermediate CA under ca, with an empty CRL) and peer-int (a leaf
 * from ca-int), made once per run in memory. */
GDS_MUST_CHECK gds_status st_intermediate(srv_target *t);

/* Who a connection acts as (catalogue fixtures admin, user, anon) */
typedef enum { ST_ADMIN, ST_USER, ST_ANON } st_role;

/* A fresh client. ST_ADMIN uses the admin application identity (unless an
 * admin user is configured), the others the plain one. It trusts the pinned
 * target certificate (only if withPinned), the test CA and its CRL. */
UA_Client *st_new_client(const srv_target *t, st_role role, bool withPinned,
                         const char *policyUri, UA_MessageSecurityMode mode);
/* Connect a client from st_new_client with the role's identity token. */
GDS_MUST_CHECK UA_StatusCode st_connect(const srv_target *t, st_role role, UA_Client *c);
/* st_new_client + st_connect; *out is NULL on error. */
GDS_MUST_CHECK UA_StatusCode st_open(const srv_target *t, st_role role, const char *policyUri,
                                     UA_MessageSecurityMode mode, UA_Client **out);
/* Connect as SecurityAdmin over SignAndEncrypt, or reuse the open session.
 * Bad_UserAccessDenied for an identity found to lack the Role. */
GDS_MUST_CHECK UA_StatusCode st_admin(srv_target *t);
/* st_admin for putting back and restoring: a new session also connects when
 * the target presents the expired certificate of this run (t->tExpired) */
GDS_MUST_CHECK UA_StatusCode st_admin_recover(srv_target *t);
/* st_admin as the first step of a test. When the session does not open, the
 * test is decided Not tested ("setup: admin session -> <status>") and false
 * is returned: a session the Auditor could not open says nothing about the
 * target. */
GDS_MUST_CHECK bool st_admin_or_not_tested(ga_ctx *ctx, srv_target *t);
/* After that gate: is r, the status of the last call on c, the target's
 * answer, or did the Auditor get none because its connection or session is
 * gone or no response came in time? A Bad code the target sent and a response
 * the client cannot decode are answers. */
GDS_MUST_CHECK bool st_no_answer(UA_Client *c, UA_StatusCode r);
/* For a call that sent something the target had to refuse: why the target
 * may have accepted r all the same, or NULL (r is Good, or a refusal). No
 * answer, one that is neither Good nor Bad, or one the Auditor cannot read:
 * Good without the expected outputs, or a response that does not decode.
 * Call it while c is still open. */
const char *st_unclear(UA_Client *c, UA_StatusCode r);
/* Then: the admin session is closed, which discards what it queued (12
 * §7.10.2), so no ApplyChanges of the Auditor puts it in use. */
void st_drop_queued(srv_target *t);
/* The same as a second gate, after the call `what` that gave r: without an
 * answer the test is decided Not tested ("<what> -> <status> (no answer:
 * ...)") and false is returned. */
GDS_MUST_CHECK bool st_answered_or_not_tested(ga_ctx *ctx, UA_Client *c, UA_StatusCode r,
                                              const char *what);
/* The status of the call `what` on a connection of the Auditor's own:
 * without an answer a test that writes gets no verdict (st_unanswered). r is
 * passed through. */
UA_StatusCode st_seen(UA_Client *c, UA_StatusCode r, const char *what);
/* How many tests of the run are Not tested because the connection was lost or
 * a call got no answer; *calls names the calls. */
size_t st_lost(const char **calls);
/* After a test: why its verdict cannot stand, or NULL. A call of the test
 * got no answer, or the admin session no longer answers. */
const char *st_unanswered(void *profile, bool writes);
/* Around calls that are expected to go unanswered, so that they do not count
 * as that: kept = st_poll_begin(); ... st_poll_end(kept); */
UA_StatusCode st_poll_begin(void);
void st_poll_end(UA_StatusCode kept);

/* A second admin session on its own connection (fresh read-back). */
GDS_MUST_CHECK UA_StatusCode st_admin_fresh(const srv_target *t, bool withPinned, UA_Client **out);
void st_close(srv_target *t);
/* Undo what a probing session got accepted by mistake (CancelChanges, if the
 * target has it), then close the session, which discards its transaction
 * (12 §7.10.2), and free the client. NULL (the session did not open) is
 * allowed, as for st_client_free. */
void st_discard(UA_Client *c);
void st_client_free(UA_Client *c);
void st_clear(srv_target *t);

/* GetEndpoints over the discovery channel. Endpoint certificates are bounded
 * by GDS_MAX_CERT_SIZE; the caller frees with UA_Array_delete. */
GDS_MUST_CHECK UA_StatusCode st_endpoints(const srv_target *t, UA_EndpointDescription **eps,
                                          size_t *n);
/* The certificate of the first SignAndEncrypt endpoint (owned by caller). */
GDS_MUST_CHECK UA_StatusCode st_presented(const srv_target *t, gds_buf *out);

/* Open(0x06) -> Write in chunks -> CloseAndUpdate on the DefaultApplicationGroup
 * TrustList. *applyRequired is the CloseAndUpdate output. */
GDS_MUST_CHECK UA_StatusCode st_write_trustlist(UA_Client *c, const UA_TrustListDataType *tl,
                                                size_t chunk, bool *applyRequired,
                                                ga_ctx *ctx);
/* As st_write_trustlist; with update false the handle is closed with Close
 * instead of CloseAndUpdate (the written data is discarded). */
GDS_MUST_CHECK UA_StatusCode st_write_trustlist_ex(UA_Client *c, const UA_TrustListDataType *tl,
                                                   size_t chunk, bool update,
                                                   bool *applyRequired, ga_ctx *ctx);
/* The two halves of st_write_trustlist_ex: Open(0x06) and Write in chunks
 * (the handle stays open), then Close or CloseAndUpdate. */
GDS_MUST_CHECK UA_StatusCode st_tl_open_write(UA_Client *c, const UA_TrustListDataType *tl,
                                              size_t chunk, UA_UInt32 *handle, ga_ctx *ctx);
GDS_MUST_CHECK UA_StatusCode st_tl_finish(UA_Client *c, UA_UInt32 handle, bool update,
                                          bool *applyRequired, ga_ctx *ctx);
/* ApplyChangesRequired as returned by every Good UpdateCertificate and
 * CloseAndUpdate of the run (SRV-TXN-01). */
typedef struct {
    size_t calls, falses;
    const char *firstFalse; /* the Method of the first FALSE */
} st_acr_log;
const st_acr_log *st_acr(void);
/* OpenWithMasks -> Read until empty -> Close: the file bytes (bounded). */
GDS_MUST_CHECK UA_StatusCode st_read_trustlist_raw(UA_Client *c, UA_UInt32 masks, gds_buf *raw);
/* OpenWithMasks -> Read until empty -> Close, decoded and bounded. */
GDS_MUST_CHECK UA_StatusCode st_read_trustlist(UA_Client *c, UA_UInt32 masks,
                                               UA_TrustListDataType *out);
GDS_MUST_CHECK UA_StatusCode st_apply(UA_Client *c);
/* CreateSigningRequest on the DefaultApplicationGroup for t->certType. */
GDS_MUST_CHECK UA_StatusCode st_csr(const srv_target *t, UA_Client *c, bool regen,
                                    const UA_ByteString *nonce, gds_buf *csr);
/* CreateSigningRequest(group, type, no subject, regen, nonce). */
GDS_MUST_CHECK UA_StatusCode st_csr_for(UA_Client *c, UA_NodeId group, UA_NodeId type, bool regen,
                                        const UA_ByteString *nonce, gds_buf *csr);
/* UpdateCertificate(DefaultApplicationGroup, t->certType, cert, issuers). */
GDS_MUST_CHECK UA_StatusCode st_update_cert(const srv_target *t, UA_Client *c,
                                            const gds_buf *cert, const gds_buf *issuers,
                                            size_t issuersN, bool *applyRequired);
/* st_update_cert with a PrivateKeyFormat and PrivateKey (NULL: none). */
GDS_MUST_CHECK UA_StatusCode st_update_cert_key(const srv_target *t, UA_Client *c,
                                                const gds_buf *cert, const gds_buf *issuers,
                                                size_t issuersN, const char *keyFormat,
                                                const gds_buf *key, bool *applyRequired);
/* UpdateCertificate(DefaultApplicationGroup, type, cert), no issuers or key. */
GDS_MUST_CHECK UA_StatusCode st_update_cert_as(UA_Client *c, UA_NodeId type, const gds_buf *cert,
                                               bool *applyRequired);
/* CancelChanges on c; what it queued is gone. */
GDS_MUST_CHECK UA_StatusCode st_cancel(UA_Client *c);

/* A change counts as applied as follows (12 §7.10.3, §7.10.9):
 * ApplyChangesRequired FALSE: it is in use when the response arrives.
 * TRUE: nothing has effect until ApplyChanges, after which the Server may
 * close the channels or restart, with no time given.
 * Has a change on c returned TRUE that no ApplyChanges or CancelChanges
 * followed? */
bool st_apply_pending(UA_Client *c);
/* Finish the changes of c: ApplyChanges if st_apply_pending, else nothing
 * (Good). After a Good ApplyChanges the admin session is closed and the
 * target is waited for. The status is that of ApplyChanges. */
GDS_MUST_CHECK UA_StatusCode st_finish(srv_target *t, ga_ctx *ctx, UA_Client *c);
/* While the Auditor waits for the target, fn(ctx) is called once per poll
 * round, for what must be serviced meanwhile. NULL clears it. */
void st_on_wait(srv_target *t, void (*fn)(void *ctx), void *ctx);
/* Wait for GetEndpoints to answer, up to --settle-timeout. */
void st_wait_server(const srv_target *t);
/* When the response of the last change arrived (now, if none did), and the
 * same for a change made without one of the st_* helpers. */
time_t st_changed_at(void);
void st_mark_changed(void);
/* The same on the monotonic clock */
UA_DateTime st_changed_mono(void);
/* Wait until the endpoint presents want, or the settle timeout. Both waits
 * count from st_changed_at(). *sec: the seconds it took. */
GDS_MUST_CHECK bool st_wait_presented(const srv_target *t, const gds_buf *want, long *sec);
/* Wait until a new admin session reads the trust list want, or the settle
 * timeout. why says what differed at the last read, or why none worked. */
GDS_MUST_CHECK bool st_wait_trustlist(srv_target *t, const UA_TrustListDataType *want,
                                      long *sec, char *why, size_t whyLen);

/* Read ServerConfiguration.SupportsTransactions; *present false if absent. */
void st_supports_transactions(UA_Client *c, bool *present, bool *value);

/* Set equality of the four lists (order ignored). On a difference, why
 * names the first list that differs. */
bool st_lists_equal(const UA_TrustListDataType *a, const UA_TrustListDataType *b, char *why,
                    size_t whyLen);
/* dst = src plus the certificate/CRL (deep copy). */
GDS_MUST_CHECK UA_StatusCode st_list_copy_add(const UA_TrustListDataType *src,
                                              const gds_buf *trustedCert,
                                              const gds_buf *trustedCrl,
                                              UA_TrustListDataType *dst);

/* Learn targetUri (GetEndpoints) and certType (DefaultApplicationGroup
 * CertificateTypes, RsaSha256 preferred). Idempotent. */
GDS_MUST_CHECK UA_StatusCode st_learn(srv_target *t, ga_ctx *ctx);

/* Read the snapshot before the first write (idempotent). */
GDS_MUST_CHECK UA_StatusCode st_snapshot(srv_target *t, ga_ctx *ctx);

/* The certificate type a SecurityPolicy uses (12 §7.8.4.8, §7.8.4.9 and the
 * ECC types of §7.8.4.10ff). NULL NodeId if the policy is unknown or None. */
UA_NodeId st_policy_cert_type(const UA_String *policyUri);

/* Push the snapshot back and apply (README, "Safety, snapshot and restore").
 * On a problem, why says what is left changed. */
GDS_MUST_CHECK UA_StatusCode st_restore(srv_target *t, char *why, size_t whyLen);

const char *st_short_policy(const UA_String *policyUri);

/* Test certificates the test CA cannot make with testca_issue. */
#define ST_MAX_CERT_PAD 12000
/* A certificate for `key` with subject O=TESTCA_ORG, CN=cn, valid from
 * now+fromSec to now+toSec, issued by `issuer` (NULL: self-signed with key),
 * with basicConstraints CA:TRUE if isCa and `pad` bytes of nsComment (0: none). */
GDS_MUST_CHECK gds_status st_make_cert(const testca_t *issuer, EVP_PKEY *key, const char *cn,
                                       long fromSec, long toSec, bool isCa, size_t pad,
                                       gds_buf *out);
/* As st_make_cert, with a subjectAltName URI (NULL: none). */
GDS_MUST_CHECK gds_status st_make_leaf(const testca_t *issuer, EVP_PKEY *key, const char *cn,
                                       const char *uri, long fromSec, long toSec, bool isCa,
                                       size_t pad, gds_buf *out);
/* An anonymous session over SignAndEncrypt (Aes256_Sha256_RsaPss) with the
 * application identity cert/key, trusting the test CA and the pinned
 * certificate. *out is NULL unless the session is activated. */
GDS_MUST_CHECK UA_StatusCode st_peer_connect(const srv_target *t, const gds_buf *cert,
                                             const gds_buf *key, UA_Client **out);
/* A refusal of the target that names the certificate or hides it (Part 4
 * §6.1.3, Part 6 §6.7.5). */
bool st_cert_refusal(UA_StatusCode r);
/* Restart the target: run --restart-cmd (sh -c), or ask the operator when
 * stdin is a terminal; then wait for GetEndpoints within the settle
 * timeout. The admin session is closed first. Bad_NotSupported: no way to
 * restart. */
GDS_MUST_CHECK UA_StatusCode st_restart(srv_target *t, ga_ctx *ctx);
/* Once per run before the setup tests: run --setup-cmd, or ask the operator
 * at a terminal to reset the target, then wait for GetEndpoints. Without
 * either the operator reset it beforehand (Good). */
GDS_MUST_CHECK UA_StatusCode st_setup_hook(srv_target *t, ga_ctx *ctx);
/* The public key of t->tGood (the key the target uses), or NULL. */
EVP_PKEY *st_tgood_key(const srv_target *t);
/* t-withkey: a certificate for the target from the test CA, with a key the
 * Auditor generated, as PEM (caller frees pem with gds_buf_free_secret). */
GDS_MUST_CHECK gds_status st_withkey(const srv_target *t, gds_buf *cert, gds_buf *pem);

#endif
