/* OpenGDS - state and helpers shared by the src/server files only.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_GDS_INTERNAL_H
#define OPENGDS_GDS_INTERNAL_H

#include <open62541/nodeids_gds.h>
#include <open62541/server.h>
#include <open62541/types_gds_generated.h>

#include <openssl/x509.h>
#include <pthread.h>
#include <stdbool.h>

#include "ca.h"
#include "common/ua_args.h"
#include "common/url_host.h"
#include "gds_access.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"

#define GDS_NS_URI "http://opcfoundation.org/UA/GDS/"
#define GDS_MAX_PRIVILEGE_PROVIDERS 8
/* Anonymous, AuthenticatedUser and every built-in and embedder Role */
#define GDS_MAX_CALLER_ROLES (2 + GDS_ROLE_BUILTIN_COUNT + GDS_MAX_EMBED_ROLES)

typedef struct gds_binding gds_binding;
typedef struct gds_job gds_job;
typedef struct gds_cond_vis gds_cond_vis;
typedef struct gds_dialog gds_dialog;
typedef struct gds_node_perms gds_node_perms;
typedef struct gds_role_bool gds_role_bool;
#define GDS_ALARM_QUEUE 64
/* A queued gds_server_set_alarm (gds_alarms.c). */
typedef struct {
    gds_alarm *a;
    bool active;
    UA_UInt16 severity;
    char *message;
} gds_alarm_op;

typedef struct gds_ptl gds_ptl;
typedef struct gds_cert_job gds_cert_job; /* gds_set_cert.c */

/* The SecurityPolicies with a certificate of their own to send, all RSA */
#define GDS_SECURE_POLICIES 3

/* The GDS's own certificate as configured: the certificate, and the DER
 * certificates of its CAs that may follow it. Both are views into ownCert.
 * GDS_EINVAL: it does not begin with a DER certificate. */
GDS_MUST_CHECK gds_status gds_own_split(const gds_buf *ownCert, gds_buf *leaf, gds_buf *extra);
/* The CA certificates to send after leaf (OPC 10000-6 §6.7.2.3), DER, issuer
 * first, from extra or else from cas (empty slots are skipped), within
 * GDS_MAX_SENT_CHAIN_BYTES; empty for a self-signed leaf. *complete: they
 * reach a self-signed certificate. Free out with gds_buf_free. GDS_EINVAL:
 * leaf is no certificate, or extra is not leaf's chain. */
GDS_MUST_CHECK gds_status gds_own_issuers(const gds_buf *leaf, const gds_buf *extra,
                                          const gds_buf *cas, size_t nCas, gds_buf *out,
                                          bool *complete);

/* A KeyCredentialService (gds_keycred.c); fixed before the server runs. */
typedef struct {
    char name[GDS_MAX_KC_SERVICE + 1];
    char *resourceUri;
    char *profileUris[GDS_MAX_KC_PROFILES];
    size_t nProfiles;
    UA_NodeId node; /* the Object under KeyCredentialManagement */
} gds_kc_service;

/* One StartNewKeyPairRequest's secrets (gds_keypair.c), never stored. */
typedef struct {
    bool used, ready; /* ready: key holds the generated key, password is gone */
    gds_ca_key_format format;
    UA_Guid id;
    UA_DateTime created; /* monotonic */
    gds_buf password;
    gds_buf key;
} gds_kp_entry;
/* An entry not collected by FinishRequest within a day is dropped. */
#define GDS_KEYPAIR_TTL ((UA_DateTime)24 * 3600 * UA_DATETIME_SEC)

/* A method of the GDS namespace that only some Roles, and perhaps an
 * application with a certificate of the GDS CA, may call (gds_bind_method). */
#define GDS_MAX_ROLE_METHODS 32
typedef struct {
    UA_NodeId id;
    unsigned roles; /* GDS_ROLE_* bits */
    bool apps;      /* GDS_CALLERS_ROLES_OR_APP */
} gds_role_method;

/* An issuing CA's CRL as the CA slot last gave it (gds_crl.c). */
typedef struct {
    X509_CRL *crl; /* NULL: none, st says why */
    gds_status st;
    UA_DateTime from;  /* the later of its thisUpdate and the CA certificate's notBefore */
    UA_DateTime ticks; /* its number, modulo the ticks of a second */
    uint64_t gen;      /* crlGen when it was asked for */
    UA_DateTime until; /* monotonic: asked for again from then on */
} gds_crl;

/* ---- failed identity checks (gds_lockout.c) ----
 * A table for known clients and one for unknown certificates, and the count
 * all unknown certificates share. Its own leaf lock; any thread. */
#define GDS_MAX_LOCKOUTS 64 /* entries of each table */
#define GDS_MARK_LEN     8  /* of the identity a failure was made with */
/* what gds_server.c lets the server have, at most */
#define GDS_MAX_CHANNELS (GDS_MAX_SESSIONS + GDS_MAX_SESSIONS / 10)
typedef struct gds_lockout gds_lockout;
typedef UA_DateTime (*gds_clock_fn)(void);
gds_lockout *gds_lockout_new(void);
void gds_lockout_free(gds_lockout *l);
/* Another monotonic clock, for tests. */
void gds_lockout_set_clock(gds_lockout *l, gds_clock_fn now);
/* Is this client locked out? */
bool gds_lockout_locked(gds_lockout *l, const uint8_t client[32], bool unknown);
/* Is the limit for unknown certificates on? Ends it, with its log line,
 * once it has been quiet long enough. */
bool gds_lockout_limiting(gds_lockout *l);
/* May an unknown certificate's identity be checked now? Takes the slot. */
bool gds_lockout_slot(gds_lockout *l);
/* A refused and a successful UserName or X.509 identity; who names the
 * client in the log line of a lock-out. */
void gds_lockout_failed(gds_lockout *l, const uint8_t client[32], bool unknown,
                        const uint8_t mark[GDS_MARK_LEN], const char *who);
void gds_lockout_succeeded(gds_lockout *l, const uint8_t client[32], bool unknown,
                           const uint8_t mark[GDS_MARK_LEN]);
/* The client certificate of each open SecureChannel, for the failures that
 * open62541 finds itself, and the Endpoint URL its Hello named (as
 * gds_endpoint_url spells it, "" for none), for the Sessions on it
 * (gds_access.c). A channel without a certificate is not kept. When the table
 * is full the oldest goes. The server thread only, so no lock; what is
 * returned is valid until the next opened or closed. For a channel that is not
 * there the certificate is NULL and the URL "". */
void gds_lockout_channel_opened(gds_lockout *l, uint32_t channel, const UA_ByteString *cert,
                                const char *endpointUrl);
void gds_lockout_channel_closed(gds_lockout *l, uint32_t channel);
const UA_ByteString *gds_lockout_channel_cert(const gds_lockout *l, uint32_t channel);
const char *gds_lockout_channel_url(const gds_lockout *l, uint32_t channel);
/* The same for a SecureChannel's client certificate; id is the user name as
 * it was sent, or the user certificate. GDS_ID_NONE, with an empty id: a
 * failure with no identity, which no success forgets. refused: do not look
 * at the identity token. These take storeLock and may ask the CA. */
typedef enum { GDS_ID_USERNAME = 1, GDS_ID_X509 = 2, GDS_ID_NONE = 3 } gds_id_kind;
bool gds_signin_refused(gds_server *s, const UA_ByteString *cert);
void gds_signin_failed(gds_server *s, const UA_ByteString *cert, gds_id_kind kind,
                       const UA_ByteString *id);
void gds_signin_succeeded(gds_server *s, const UA_ByteString *cert, gds_id_kind kind,
                          const UA_ByteString *id);
/* Is it a certificate of a registered application, or one in the GDS's own
 * trust list (gds_access.c)? appUri, if not NULL, gets the ApplicationUri of
 * an application's certificate, else an empty string. */
bool gds_access_cert_known(gds_server *s, const UA_ByteString *cert, char *appUri, size_t cap);
/* Is exactly this certificate a trusted certificate an administrator wrote
 * to the DefaultApplicationGroup TrustList (gds_trustlist.c)? */
bool gds_trustlist_holds(gds_server *s, const UA_ByteString *cert);

/* A gds_server_sign_request that waits for the worker: a refusal is then
 * its to record, with its actor. Lives on the caller's stack. */
typedef struct gds_sign_waiter {
    UA_Guid id;
    struct gds_sign_waiter *next;
} gds_sign_waiter;

struct gds_server {
    UA_Server *ua;
    gds_store *store;
    /* The store is single-writer: the server thread and the signing worker
     * take this lock around store calls only, never across a CA call. */
    pthread_mutex_t storeLock;
    gds_sign_waiter *signWaiters; /* under storeLock */
    gds_ca *ca;
    gds_buf caCert; /* the RSA issuer's certificate, read once at start */
    /* every issuer's certificate (gds_ca_issuer), empty when the CA slot
     * lacks it (docs/ca.md "ECC: one issuing CA per curve") */
    gds_buf issuerCert[GDS_CA_ISSUERS];
    gds_approval_policy approval;
    uint32_t renewBeforeDays; /* never 0 */
    size_t pendingApprovals; /* live dialogs; server thread only */
    UA_DateTime counterReset; /* QueryApplications lastCounterResetTime */
    /* node role (gds_server.c); roleLock is a leaf lock */
    pthread_mutex_t roleLock;
    gds_node_role role;
    UA_Byte serviceLevel;
    UA_UInt16 ns;
    UA_DateTime estimatedReturnTime;
    /* signing worker (decision G7) */
    pthread_t worker;
    pthread_mutex_t workLock;
    pthread_cond_t workCond;
    /* The server's threads (gds_threads_start): the timer that tries again,
     * and, under plugLock, whether they are up and whether the pool for a
     * provider's calls is wanted */
    UA_UInt64 threadsRetry;
    bool threadsUp, plugWanted;
    bool plugStop; /* plugin workers stop (plugLock); here for packing */
    bool started;  /* gds_server_run was called (__atomic); here for packing */
    bool stopping; /* gds_server_delete began (__atomic): queued callbacks
                    * that run while UA_Server_delete drains the event loop
                    * must not touch the server's nodes or namespaces */
    bool ptlBound;            /* ptlLock; here for packing */
    bool alarmDrainScheduled; /* alarmLock; here for packing */
    bool workerStarted;
    bool workPending, workStop;
    /* plugin privilege providers, fixed before the server runs */
    gds_privilege_provider privProviders[GDS_MAX_PRIVILEGE_PROVIDERS];
    size_t nPrivProviders;
    /* plugin methods (gds_embed.c): bindLock (a leaf lock) guards the
     * bindings and the RolePermissions table (gds_nodes.c); plugLock
     * guards the queue, the done list and plugStop only; plugInflight is
     * touched on the server thread only */
    pthread_mutex_t bindLock;
    gds_binding *bindings[GDS_MAX_PLUGIN_METHODS];
    size_t nBindings;
    gds_node_perms *perms;
    size_t nPerms, capPerms;
    gds_role_bool *roleBools; /* A17, also under bindLock */
    size_t nRoleBools, capRoleBools;
    /* the namespace 0 objects gds_server_add_object added (gds_nodes.c),
     * also under bindLock */
    UA_UInt32 ns0Objects[GDS_MAX_NS0_OBJECTS];
    size_t nNs0Objects;
    /* plugin trust lists (gds_plugin_tl.c, A18): ptlLock, a leaf lock,
     * guards the list and each file store; handles are server thread only */
    pthread_mutex_t ptlLock;
    gds_ptl *ptls[GDS_MAX_PLUGIN_TRUST_LISTS];
    size_t nPtls;
    pthread_mutex_t plugLock;
    pthread_cond_t plugCond;
    pthread_t plugThreads[GDS_PLUGIN_WORKERS];
    size_t plugWorkers;
    gds_job *plugQueue, *plugQueueTail, *plugDone;
    size_t plugQueued;
    gds_job *plugInflight[GDS_PLUGIN_QUEUE];
    /* plugin alarms (gds_alarms.c): alarmLock, a leaf lock, guards the
     * list and the queue that the server thread drains */
    pthread_mutex_t alarmLock;
    gds_alarm *alarms[GDS_MAX_ALARMS];
    size_t nAlarms;
    gds_alarm_op alarmOps[GDS_ALARM_QUEUE];
    size_t alarmOpHead, nAlarmOps;
    /* conditions whose events only some Roles receive (A19); visLock is a
     * leaf lock, taken under open62541's service mutex */
    pthread_mutex_t visLock;
    gds_cond_vis *vis;
    size_t nVis, capVis;
    /* plugin dialogs (gds_dialogs.c, A19); dialogLock is a leaf lock */
    pthread_mutex_t dialogLock;
    gds_dialog **dialogs;
    size_t nDialogs, capDialogs, dialogsReserved;
    /* issuance holds (gds_registrar.c, UASM ask A13), not replicated */
    pthread_mutex_t holdLock;
    UA_Guid *holds;
    size_t nHolds, capHolds;
    /* FindServers peers (gds_server.c, UASM ask A15); peerLock is a leaf
     * lock, taken under open62541's service mutex */
    pthread_mutex_t peerLock;
    UA_ApplicationDescription *peers;
    size_t nPeers;
    /* queued gds_server_set_own_cert (gds_set_cert.c); certLock is a leaf
     * lock */
    pthread_mutex_t certLock;
    gds_cert_job *certJobs;
    /* CertificateManager rights hook (UASM ask A14); fixed before run */
    gds_may_manage_fn mayManage;
    void *mayManageCtx;
    /* Registration rights hook; fixed before run */
    gds_may_register_fn mayRegister;
    void *mayRegisterCtx;
    /* Approval hook (UASM ask A22); fixed before run */
    gds_approve_fn approve;
    void *approveCtx;
    /* KeyCredentials from a source instead of the core (gds_keycred.c);
     * hasKcSource is below, next to pushSchedSet (padding) */
    gds_keycred_source kcSource;
    /* The issuing CAs' CRLs (gds_crl.c) and the LastUpdateTime of the
     * DefaultApplicationGroup TrustList made from them (gds_trustlist.c), as
     * last asked for; crlLock is a leaf lock. What this node changes in the
     * CAs or in the list raises crlGen, and nothing older is used. */
    pthread_mutex_t crlLock;
    uint64_t crlGen; /* from 1 */
    gds_crl crls[GDS_CA_ISSUERS];
    UA_DateTime crlLogged; /* monotonic */
    UA_DateTime tlTime, tlTimeUntil; /* tlTimeUntil: monotonic */
    uint64_t tlTimeGen;
    /* The stored entries of that TrustList, from loading to saving them:
     * taken before storeLock, never held across a call into open62541 */
    pthread_mutex_t tlLock;
    /* push scheduler (gds_push_slot.c, OpenGDS W3); fixed before run */
    gds_push_scheduler pushSched;
    bool pushSchedSet;
    bool hasKcSource;
    /* StartNewKeyPairRequest secrets (gds_keypair.c); kpLock is a leaf lock */
    pthread_mutex_t kpLock;
    gds_kp_entry kp[GDS_MAX_KEYPAIR_REQUESTS];
    /* KeyCredentialServices (gds_keycred.c); fixed before the server runs */
    gds_kc_service kc[GDS_MAX_KC_SERVICES];
    size_t nKc;
    /* the AuthorizationService (gds_authz.c); NULL when not configured */
    struct gds_authz *authz;
    gds_lockout *lockout;
    /* the limits and count of refused requests (gds_refused.c) */
    struct gds_refused *refused;
    /* the library's GetRejectedList, under ours (gds_own_config.c) */
    UA_MethodCallback libraryRejectedList;
    /* securityRejectedSessionCount before the ActivateSession in work, and
     * whether the access control plugin was asked in it (gds_access.c); the
     * server thread only */
    size_t signinRejections;
    /* the SecureChannel of the ActivateSession in work; 0: none known
     * (gds_access.c); the server thread only */
    uint32_t signinChannel;
    /* OPC 10000-18 (gds_roles.c, gds_users.c); fixed at gds_server_new */
    unsigned passwordMinLength;
    bool singleAdmin;
    bool signinAsked;
    /* the GDS methods that not every session may call, for the UserExecutable
     * attribute (gds_bind_method); fixed before the server runs */
    gds_role_method roleMethods[GDS_MAX_ROLE_METHODS];
    size_t nRoleMethods;
};

/* ---- caller views (gds_caller.c, issue #17) ---- */
struct gds_privilege_set {
    char *names[GDS_MAX_PRIVILEGES];
    size_t n;
};

/* A gds_caller and the memory it points to; one per plugin call. */
typedef struct {
    gds_caller view;
    UA_NodeId sessionId;
    UA_NodeId roles[GDS_MAX_CALLER_ROLES];
    size_t nRoles;
    UA_NodeId applicationId;
    char user[GDS_MAX_USER_NAME + 1];
    char *appUri;
    char *policyUri;
    gds_privilege_set priv;
} gds_caller_buf;

/* Builds the view for a session: reads the store (for the ApplicationId)
 * and runs the privilege providers, so call it on a worker thread without
 * holding storeLock. GDS_EDENIED without a session or when a provider
 * fails; *b is then cleared. */
GDS_MUST_CHECK gds_status gds_caller_build(gds_server *s, const UA_NodeId *sessionId,
                                           const void *sessionContext, gds_caller_buf *b);
void gds_caller_buf_clear(gds_caller_buf *b);

/* ---- plugin methods (gds_embed.c, issue #16) ---- */
/* Async call settings and the cancel callback; c->context becomes s. */
void gds_embed_configure(UA_ServerConfig *c, gds_server *s);
/* Joins the workers and completes what finished; before UA_Server_delete. */
void gds_embed_stop(gds_server *s);
/* Frees jobs and bindings; after UA_Server_delete. */
void gds_embed_free(gds_server *s);
/* A14: the CertificateManager method fn refused the caller for app; ask
 * the embedder's may_manage hook on a worker and, if it allows, run fn
 * again on the server thread. Good_CompletesAsynchronously, or
 * Bad_UserAccessDenied when there is no hook (or it was asked already). */
GDS_MUST_CHECK UA_StatusCode gds_embed_defer_rights(gds_server *s, UA_MethodCallback fn,
                                                    const UA_NodeId *sessionId, void *sessionContext,
                                                    const UA_NodeId *methodId,
                                                    const UA_NodeId *objectId, const UA_Guid *app,
                                                    size_t inputSize, const UA_Variant *input,
                                                    size_t outputSize, UA_Variant *output);
/* RegisterApplication, UpdateApplication or UnregisterApplication without
 * another right: ask the embedder's registration hook on a worker and, if it
 * allows and the Session is still open, run fn again on the server thread.
 * stored: NULL for REGISTER; else moved into the job when one is made (it is
 * empty then). Good_CompletesAsynchronously; Bad_UserAccessDenied without a
 * hook or a worker or when the hook has answered; Bad_ServerTooBusy when the
 * queue is full. */
GDS_MUST_CHECK UA_StatusCode gds_embed_defer_registration(
    gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId, void *sessionContext,
    const UA_NodeId *methodId, const UA_NodeId *objectId, uint32_t action,
    UA_ApplicationRecordDataType *stored, size_t inputSize, const UA_Variant *input,
    size_t outputSize, UA_Variant *output);
/* The registration hook refused the caller of fn (gds_embed.c): the event of
 * the request, if fn is one of the three Directory Methods above. */
void gds_directory_hook_refused(gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId,
                                void *sessionContext, size_t inputSize, const UA_Variant *input);
/* Binds those Methods for a server with (hook) or without a registration
 * hook, and makes or removes the Property Directory.RegisterNeedsDiscoveryAdmin.
 * Bad_NodeIdExists, and nothing changed: the program has a node of that
 * NodeId. Before the server runs. */
GDS_MUST_CHECK UA_StatusCode gds_directory_hook_changed(gds_server *s, bool hook);
/* A22: StartSigningRequest for app would wait for an administrator; ask
 * the embedder's approval hook on a worker, then run fn again on the
 * server thread with the answer on the session copy (approvalAsked).
 * Good_CompletesAsynchronously, or Bad_InternalError when there is no
 * hook or no worker (the caller then leaves the request pending). */
GDS_MUST_CHECK UA_StatusCode gds_embed_defer_approval(gds_server *s, UA_MethodCallback fn,
                                                      const UA_NodeId *sessionId,
                                                      void *sessionContext,
                                                      const UA_NodeId *methodId,
                                                      const UA_NodeId *objectId, const UA_Guid *app,
                                                      size_t inputSize, const UA_Variant *input,
                                                      size_t outputSize, UA_Variant *output);
/* The AuditUpdateMethodEvent of a GDS method (gds_registrar.c): MethodId,
 * InputArguments and the extra fields, visible to SecurityAdmin and the
 * GDS role gdsRole (a UA_GDSID_WELLKNOWNROLE_*), logged before it is raised.
 * type: a UA_GDSID_*AUDITEVENTTYPE, or 0 for the AuditUpdateMethodEventType
 * itself, when a call failed and its own type is for successful ones. */
GDS_MUST_CHECK gds_status gds_method_audit(gds_server *s, const char *actor, UA_UInt32 type,
                                           UA_UInt32 method, unsigned gdsRole,
                                           const gds_event_field *extra, size_t nExtra,
                                           const UA_Variant *args, size_t nArgs, bool ok,
                                           const char *msg);
/* gds_method_audit for gds_refused.c: Status FALSE, the InputArguments
 * shortened to argsMax bytes, and no count of refused requests before it. */
GDS_MUST_CHECK gds_status gds_method_audit_unflushed(gds_server *s, const char *actor,
                                                     UA_UInt32 type, UA_UInt32 method,
                                                     unsigned gdsRole,
                                                     const gds_event_field *extra, size_t nExtra,
                                                     const UA_Variant *args, size_t nArgs,
                                                     const char *msg, size_t argsMax);
/* gds_audit_raise without the count of refused requests; argsMax as above. */
GDS_MUST_CHECK gds_status gds_audit_write(gds_server *s, const char *user,
                                          const gds_audit_event *ev, size_t argsMax);
/* ---- refused requests (gds_refused.c) ----
 * The audit event of a request that was refused, or that failed for a caller
 * without the right to make it (OPC 10000-12 §7.9.3, §7.9.4, §8.5.9), within
 * limits per session and for the server: Status FALSE, the Message names the
 * status and the certificate of the SecureChannel. sessionContext may be a
 * job's copy of a session; sessionId only keys the limit. The other
 * parameters are gds_method_audit's. A failure is logged. */
void gds_refused_audit(gds_server *s, const UA_NodeId *sessionId, const void *sessionContext,
                       UA_UInt32 eventType, UA_UInt32 method, unsigned gdsRole,
                       const gds_event_field *extra, size_t nExtra, const UA_Variant *args,
                       size_t nArgs, UA_StatusCode status);
/* The same, with why after the status in the Message; NULL: none. */
void gds_refused_audit_why(gds_server *s, const UA_NodeId *sessionId, const void *sessionContext,
                           UA_UInt32 eventType, UA_UInt32 method, unsigned gdsRole,
                           const gds_event_field *extra, size_t nExtra, const UA_Variant *args,
                           size_t nArgs, UA_StatusCode status, const char *why);
/* "sha256:<64 hex>" of a DER certificate; false for an empty one or a buffer
 * that is too short. */
bool gds_cert_sha256_text(const UA_ByteString *der, char *out, size_t outLen);
/* The clock of the limits, for tests; NULL: the real one. */
void gds_refused_audit_clock(gds_server *s, UA_DateTime (*nowMonotonic)(void));
struct gds_refused *gds_refused_new(void);
void gds_refused_free(struct gds_refused *r);
/* Writes the count of refused requests that are not in the log, if any.
 * Not under storeLock. */
void gds_refused_flush(gds_server *s);
/* The may_manage hook refused the caller of fn (gds_embed.c): the event of
 * the request, if fn is one of those above. */
void gds_certmgr_hook_refused(gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId,
                              void *sessionContext, size_t inputSize, const UA_Variant *input);
void gds_keycred_hook_refused(gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId,
                              void *sessionContext, const UA_NodeId *objectId, size_t inputSize,
                              const UA_Variant *input);
/* The ClientUserId of a session's audit events: its user, NULL if anonymous. */
const char *gds_session_actor(const void *sessionContext);
/* Should a method call's result be audited? Not while it completes
 * asynchronously (it runs again), not on a standby, and not when the session
 * was refused (access denied, insufficient security), so that the log cannot
 * be flooded by anyone. The requests whose clause asks for an event also
 * then have one through gds_refused_audit. */
bool gds_audit_result(UA_StatusCode r);
/* The audit event of a certificate method (gds_registrar.c): type is
 * CertificateRequested or CertificateDelivered, actor the ClientUserId,
 * msg NULL or a note. */
GDS_MUST_CHECK gds_status gds_cert_audit(gds_server *s, const char *actor, UA_UInt32 type,
                                         UA_UInt32 method, UA_UInt32 certType,
                                         const UA_Variant *args, size_t nArgs, bool ok,
                                         const char *msg);
/* The CertificateGroup and CertificateType fields of a certificate event;
 * f points into the struct. */
typedef struct {
    UA_NodeId group, type;
    gds_event_field f[2];
} gds_cert_fields;
void gds_cert_event_fields(const gds_server *s, UA_UInt32 certType, gds_cert_fields *out);
/* CertificateRequested with Status FALSE for a request that was accepted
 * and ends without a certificate (gds_certmgr.c): the Message is
 * "rejected: <reason>", actor the ClientUserId or NULL. Not under storeLock. */
void gds_audit_rejected(gds_server *s, const char *actor, const gds_request *q,
                        const char *reason);
/* The same for a KeyCredential request (gds_keycred.c), with
 * KeyCredentialRequested (§8.5.9). uri is the application's ApplicationUri,
 * NULL: that of its record. Not under storeLock. */
void gds_keycred_audit_rejected(gds_server *s, const char *actor, const gds_kc_request *q,
                                const UA_String *uri, const char *reason);
/* A core method that runs part of its work on a plugin worker (A19):
 * run(ctx, caller, inputs) on a worker, then done(s, ctx, run's status,
 * output) on the server thread, whose status completes the call (also
 * when the call was cancelled: output is then NULL; done frees ctx). done
 * may fill output, the method's output arguments. Good_CompletesAsynchronously, or an
 * error and ctx stays the caller's. ctxFree frees ctx if the server stops
 * before done ran. */
typedef UA_StatusCode (*gds_defer_run_fn)(void *ctx, const gds_caller *caller, size_t nIn,
                                          const UA_Variant *in);
typedef UA_StatusCode (*gds_defer_done_fn)(gds_server *s, void *ctx, UA_StatusCode status,
                                           UA_Variant *output);
typedef void (*gds_defer_free_fn)(void *ctx);
/* Starts the plugin workers if they are not running yet; before the server
 * has its threads (gds_threads_start) it only notes that they are wanted. */
GDS_MUST_CHECK gds_status gds_embed_pool_start(gds_server *s);
GDS_MUST_CHECK UA_StatusCode gds_embed_defer(gds_server *s, const UA_NodeId *sessionId,
                                             void *sessionContext, const UA_NodeId *objectId,
                                             size_t inputSize, const UA_Variant *input,
                                             UA_Variant *output, gds_defer_run_fn run,
                                             gds_defer_done_fn done, gds_defer_free_fn ctxFree,
                                             void *ctx);
/* Is a plugin callback bound to this method node? */
bool gds_embed_bound(gds_server *s, const UA_NodeId *methodId);
/* Drop the bindings whose method node no longer exists. */
void gds_embed_prune(gds_server *s);
gds_status gds_ua_status(UA_StatusCode r);
/* RolePermissions of embedder nodes (gds_nodes.c, issue #49). */
void gds_nodes_prune(gds_server *s);
void gds_nodes_free(gds_server *s);
/* Is this a node that OpenGDS created or bound for itself (gds_nodes.c)?
 * The embedder's calls refuse it. False for a node that does not exist,
 * except in the GDS namespace. Any thread, with no lock held. */
bool gds_node_owned(gds_server *s, const UA_NodeId *nodeId);
/* The namespace 0 objects the embedder added: remember one, and is this
 * one of them? Any thread. */
GDS_MUST_CHECK gds_status gds_ns0_object_add(gds_server *s, const UA_NodeId *nodeId);
bool gds_ns0_object_added(gds_server *s, const UA_NodeId *nodeId);
/* Does the server have this namespace? */
bool gds_namespace_exists(gds_server *s, UA_UInt16 nsIndex);

/* Role NodeIds to gds_role bits, plus the implicit Anonymous and
 * AuthenticatedUser; GDS_EINVAL for a Role no session can hold. */
GDS_MUST_CHECK gds_status gds_role_bits(const gds_server *s, const UA_NodeId *roles, size_t n,
                                        unsigned *bits, bool *anonymous, bool *authenticated);

#define GDS_METHOD(name)                                                                 \
    UA_StatusCode name(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext, \
                       const UA_NodeId *methodId, void *methodContext,                     \
                       const UA_NodeId *objectId, void *objectContext, size_t inputSize,   \
                       const UA_Variant *input, size_t outputSize, UA_Variant *output)
#define GDS_METHOD_UNUSED                                                                \
    (void)server, (void)sessionId, (void)methodId, (void)objectId, (void)objectContext,   \
        (void)outputSize

/* The method's node context is the gds_server. */
static inline gds_server *gds_ctx(void *methodContext) {
    return (gds_server *)methodContext;
}

static inline void gds_lock(gds_server *s) {
    pthread_mutex_lock(&s->storeLock);
}
static inline void gds_unlock(gds_server *s) {
    pthread_mutex_unlock(&s->storeLock);
}

/* A STANDBY node refuses every state-changing GDS method with
 * Bad_InvalidState before it touches the store or a plugin
 * (docs/architecture.md, "Plugin API rules"; issue #15). */
static inline UA_StatusCode gds_refuse_on_standby(gds_server *s) {
    return gds_server_role(s) == GDS_NODE_STANDBY ? UA_STATUSCODE_BADINVALIDSTATE
                                                  : UA_STATUSCODE_GOOD;
}

/* Inputs: the count first, then each argument's type and shape. */
GDS_MUST_CHECK UA_StatusCode gds_in_nodeid(size_t inputSize, const UA_Variant *input, size_t i,
                                           const UA_NodeId **out);
/* An ApplicationId / RequestId: a GUID NodeId in the GDS namespace. */
GDS_MUST_CHECK UA_StatusCode gds_in_guid(const gds_server *s, size_t inputSize,
                                         const UA_Variant *input, size_t i, UA_Guid *out);
GDS_MUST_CHECK UA_StatusCode gds_in_record(size_t inputSize, const UA_Variant *input, size_t i,
                                           const UA_ApplicationRecordDataType **out);

/* An ApplicationUri a record may have, and FindApplications may ask for
 * (gds_validate.c). */
bool gds_uri_ok(const UA_String *uri);
/* Record checks for Register/UpdateApplication (gds_validate.c). */
GDS_MUST_CHECK UA_StatusCode gds_validate_record(const UA_ApplicationRecordDataType *rec);

/* The record from the store with its applicationId in the GDS namespace. */
GDS_MUST_CHECK UA_StatusCode gds_load_app(gds_server *s, const UA_Guid *id,
                                          UA_ApplicationRecordDataType *out);

/* Does text match the LIKE pattern (gds_like.c)? */
bool gds_like(const UA_String *pattern, const UA_String *text);

/* Method wiring, one table per file. */
GDS_MUST_CHECK UA_StatusCode gds_directory_install(gds_server *s);
GDS_MUST_CHECK UA_StatusCode gds_certmgr_install(gds_server *s);
GDS_MUST_CHECK UA_StatusCode gds_trustlist_install(gds_server *s);
/* The DefaultApplicationGroup trust list: the CA certificate and its CRL
 * and the entries an administrator wrote (OPC 10000-12 §7.8.2), the lists
 * in masks only; *out is a deep copy. Any thread; takes storeLock. */
GDS_MUST_CHECK UA_StatusCode gds_trustlist_data(gds_server *s, UA_UInt32 masks,
                                                UA_TrustListDataType *out);
/* Its LastUpdateTime; DateTime.MinValue as long as it could not be
 * determined. Any thread; takes storeLock and may ask the CA. */
UA_DateTime gds_trustlist_time(gds_server *s);
/* After a revocation: takes every revoked certificate out of the stored
 * entries and out of the plugins' trust lists (§7.9.6). before: the
 * LastUpdateTime as it was, which it moves past; 0: nothing was revoked just
 * now. A failure is logged and made good by the next call: the revocation
 * stands, and the CRL is in the list. Not on a STANDBY node. Any thread,
 * without a lock. */
void gds_trustlists_clean(gds_server *s, UA_DateTime before);
/* The same from the server thread as soon as it runs, unless the node is a
 * STANDBY by then. */
void gds_trustlists_clean_soon(gds_server *s);

/* What the issuing CAs revoked (gds_crl.c). Any thread; those that look
 * something up take storeLock and may ask the CA, so hold no lock but
 * tlLock. */
/* This node changed what the CAs or the trust list hold. */
void gds_crl_changed(gds_server *s);
/* The newest thisUpdate of the CAs' CRLs and notBefore of their
 * certificates, and the sum of the CRL numbers modulo the ticks of a second. */
GDS_MUST_CHECK gds_status gds_crl_times(gds_server *s, UA_DateTime *from, UA_DateTime *ticks);
/* Did one of the GDS's CAs issue this certificate and revoke it? */
GDS_MUST_CHECK gds_status gds_cert_revoked(gds_server *s, const UA_ByteString *der, bool *revoked);
/* Whether this serial is revoked: by the store's mark, and with an issuer
 * (a CA of the GDS) by that CA's CRL too. Takes storeLock and may ask the CA. */
GDS_MUST_CHECK gds_status gds_serial_revoked(gds_server *s, const gds_ca_issuer *issuer,
                                             const gds_buf *serial, bool *revoked);
/* Takes such certificates out of both certificate lists of t; an error can
 * leave some in. */
GDS_MUST_CHECK gds_status gds_drop_revoked(gds_server *s, UA_TrustListDataType *t,
                                           size_t *dropped);
/* The serial as the store keeps it, big-endian without leading zeros: its
 * length, 0 if there is none that fits. */
size_t gds_cert_serial(const X509 *x, uint8_t out[GDS_MAX_SERIAL_SIZE]);
/* "opengds: <what>: <st>" on stderr, not more than once in a while. */
void gds_crl_complain(gds_server *s, const char *what, gds_status st);
/* After UA_Server_delete. */
void gds_crl_free(gds_server *s);
/* Issuance holds (gds_registrar.c, UASM ask A13): is this application's
 * issuance held back? Any thread; holdLock is a leaf lock. */
bool gds_issuance_held(gds_server *s, const UA_Guid *appId);
void gds_holds_free(gds_server *s);
/* A CertificateTypeId of DefaultApplicationGroup (gds_certmgr.c): null
 * picks the default type; false if the group does not hold the type. */
bool gds_group_type(const gds_server *s, const UA_NodeId *t, UA_UInt32 *type);
/* The issuer certificate of a CertificateType (borrowed), or NULL. */
const gds_buf *gds_issuer_cert(const gds_server *s, UA_UInt32 certType);
/* Each CA's certificate at its issuer's place, NULL where there is none;
 * free with gds_cas_free. */
void gds_cas_parse(const gds_server *s, X509 *ca[GDS_CA_ISSUERS]);
void gds_cas_free(X509 *ca[GDS_CA_ISSUERS]);
/* The CA of this server whose key signed x, in *i; *i is tried first. A
 * name or a CertificateType alone does not say it: a CA can be made anew
 * under its old name, and an embedder's long name can be cut to the same. */
bool gds_signed_by(X509 *const ca[GDS_CA_ISSUERS], X509 *x, gds_ca_issuer *i);
/* The issuer to return with the certificate cert of certType: the CA that
 * signed it. NULL, with the log line of gds_ca_missing, when none here did. */
const gds_buf *gds_issuer_for(const gds_server *s, UA_UInt32 certType, const gds_buf *cert);
/* Log that the store holds certificates of a CA that is not there (issuer),
 * or, for GDS_CA_ISSUER_RSA, of none of this server's CAs. */
void gds_ca_missing(gds_ca_issuer issuer);
/* Once at start: one such line for each CA that did not sign certificates
 * the store holds of it; for a store without cert_scan, that this cannot be
 * seen. */
void gds_report_missing_cas(gds_server *s);
/* The issuer certificates, parsed: out[0..*n) (X509_free each). */
void gds_issuers_parse(const gds_server *s, X509 *out[GDS_CA_ISSUERS], size_t *n);
/* StartNewKeyPairRequest secrets (gds_keypair.c). Any thread. add: copies
 * the password (GDS_ETOOBIG when the table is full). password: a copy for
 * the CA call, free it with gds_buf_free_secret. set_key: takes the key and
 * discards the password. take_key: hands the key over and drops the entry.
 * GDS_ENOTFOUND: no such entry (a restart, a switchover or expiry). */
GDS_MUST_CHECK gds_status gds_kp_add(gds_server *s, const UA_Guid *id, gds_ca_key_format format,
                                     const UA_String *password);
GDS_MUST_CHECK gds_status gds_kp_password(gds_server *s, const UA_Guid *id,
                                          gds_ca_key_format *format, gds_buf *password);
GDS_MUST_CHECK gds_status gds_kp_set_key(gds_server *s, const UA_Guid *id, gds_buf *key);
GDS_MUST_CHECK gds_status gds_kp_take_key(gds_server *s, const UA_Guid *id, gds_buf *key);
void gds_kp_drop(gds_server *s, const UA_Guid *id);
void gds_kp_free(gds_server *s);
/* Audit log + event with ClientUserId user (gds_audit.c). */
GDS_MUST_CHECK gds_status gds_audit_raise(gds_server *s, const char *user,
                                          const gds_audit_event *ev, int64_t *seq);
/* RevokeCertificate (gds_revoke.c). */
GDS_MUST_CHECK UA_StatusCode gds_revoke_install(gds_server *s);
/* UnregisterApplication: revoke every certificate of appId (store first,
 * then the CA's CRL), then delete its record. If the CA fails, the
 * application stays registered. Once it is deleted, each request that
 * waited gets its "rejected" event and its approval dialog ends; actor: the
 * ClientUserId, or NULL.
 * Server thread; takes storeLock for the store parts only. */
GDS_MUST_CHECK UA_StatusCode gds_revoke_and_delete_app(gds_server *s, const UA_Guid *appId,
                                                       const char *actor);
/* KeyCredentials (gds_keycred.c, OPC 10000-12 §8.5). copy: the services
 * of the config (GDS_EINVAL for a bad one); install: their Objects and
 * methods, before the server runs; free: after UA_Server_delete. */
GDS_MUST_CHECK gds_status gds_keycred_copy(gds_server *s, const gds_keycred_service *svc,
                                           size_t n);
GDS_MUST_CHECK UA_StatusCode gds_keycred_install(gds_server *s);
void gds_keycred_free(gds_server *s);
/* HistoryRead of past audit events on the Server Object, from the store's
 * audit log (gds_history.c). Nothing without UA_ENABLE_HISTORIZING. Before
 * the server runs. */
GDS_MUST_CHECK UA_StatusCode gds_history_install(gds_server *s);
/* Approvals (gds_approvals.c): the source object, Respond/Respond2 and a
 * dialog for every Pending request in the store. Before the server runs. */
GDS_MUST_CHECK UA_StatusCode gds_approvals_install(gds_server *s);
/* A dialog for a request just stored as Pending. Server thread. */
GDS_MUST_CHECK UA_StatusCode gds_approvals_raise(gds_server *s, const gds_request *q,
                                                 const UA_String *appUri);
/* A dialog for a KeyCredential request just stored as Pending, and the
 * removal of one (a cancelled request). Server thread. */
GDS_MUST_CHECK UA_StatusCode gds_approvals_raise_kc(gds_server *s, const gds_kc_request *q,
                                                    const UA_String *appUri);
void gds_approvals_drop(gds_server *s, const UA_Guid *reqId);
/* The dialog of a request deleted with its application: its last event
 * (Retain false), then gone. No answer is recorded. */
void gds_approvals_withdraw(gds_server *s, const UA_Guid *reqId);
/* The node role changed: re-synchronise the dialogs with the store on the
 * server thread (none on a STANDBY). Any thread. */
void gds_approvals_role_changed(gds_server *s);
/* Plugin alarms (gds_alarms.c): the Acknowledge handler and the event
 * queue size for ConditionRefresh; before the server runs. */
GDS_MUST_CHECK UA_StatusCode gds_alarms_install(gds_server *s);
/* After UA_Server_delete. */
void gds_alarms_free(gds_server *s);
/* (Re)binds OpenGDS's Acknowledge handler: after every
 * UA_Server_createCondition, which binds open62541's. */
UA_StatusCode gds_alarms_bind_ack(gds_server *s);
/* The EventId of the alarm's last event (a copy). Server thread. */
GDS_MUST_CHECK UA_StatusCode gds_alarm_last_event_id(const gds_alarm *a, UA_ByteString *out);
/* Condition fields, scalar values only (OPC 10000-9 §5.5.2). */
GDS_MUST_CHECK UA_StatusCode gds_cond_set_field(UA_Server *ua, UA_NodeId c, const char *field,
                                                const void *v, const UA_DataType *t);
/* Sets the condition's Time and ReceiveTime to now (OPC 10000-5 §6.4.2: the time the
 * Event occurred) and raises its event. For conditions whose state hooks
 * were detached, which therefore leave Time as it was. */
GDS_MUST_CHECK UA_StatusCode gds_cond_trigger(UA_Server *ua, UA_NodeId c, UA_NodeId source);
/* Removes open62541's write hook from a condition field (field/sub), so
 * that writing it fires no event of its own. */
GDS_MUST_CHECK UA_StatusCode gds_cond_detach_hook(UA_Server *ua, UA_NodeId c, const char *field,
                                                  const char *sub);
/* An array field (UA_Server_setConditionField refuses arrays). */
GDS_MUST_CHECK UA_StatusCode gds_cond_set_array(UA_Server *ua, UA_NodeId c, const char *field,
                                                const void *v, size_t n, const UA_DataType *t);
/* Only sessions holding one of roles receive the events of cond, and the
 * events whose SourceNode is cond (A19). n == 0: everyone. */
GDS_MUST_CHECK gds_status gds_cond_restrict(gds_server *s, const UA_NodeId *cond,
                                            const UA_NodeId *roles, size_t n);
void gds_cond_unrestrict(gds_server *s, const UA_NodeId *cond);
void gds_cond_vis_free(gds_server *s);
/* Plugin dialogs (gds_dialogs.c, A19). Respond / Respond2 on one: server thread, from the
 * DialogConditionType method callbacks (gds_approvals.c). */
UA_StatusCode gds_dialog_respond(gds_server *s, const UA_NodeId *sessionId, void *sessionContext,
                                 const UA_NodeId *objectId, UA_Int32 response,
                                 const UA_LocalizedText *comment, bool respond2,
                                 UA_Variant *output);
/* A Respond2 Comment that a dialog and the audit log can hold: NULL (none),
 * or at most 1,024 bytes of text and 64 of LocaleId. Anything else is
 * Bad_InvalidArgument (OPC 10000-9 §5.6.4). */
bool gds_comment_ok(const UA_LocalizedText *comment);
#define GDS_MAX_COMMENT 1024       /* bytes; Part 9 §5.6.4: Bad_InvalidArgument beyond */
#define GDS_MAX_COMMENT_LOCALE 64  /* bytes of its LocaleId, as for names (gds_validate.c) */
/* A Comment as an audit record holds it: `c` itself when gds_comment_ok.
 * Else (a refused call) a copy in `buf`, its text and its LocaleId each cut
 * to the limit and followed by " [cut: N bytes]", N the bytes left out, so
 * that no comment makes the record too large for the store. */
#define GDS_CUT_MARK 40 /* room for that mark */
typedef struct {
    UA_LocalizedText value;
    char text[GDS_MAX_COMMENT + GDS_CUT_MARK];
    char locale[GDS_MAX_COMMENT_LOCALE + GDS_CUT_MARK];
} gds_cut_comment;
const UA_LocalizedText *gds_audit_comment(const UA_LocalizedText *c, gds_cut_comment *buf);
/* One Respond or Respond2 call on a dialog, for its audit record. */
typedef struct {
    const UA_NodeId *dialog;         /* the ConditionId */
    bool respond2;
    UA_Int32 response;               /* SelectedResponse as sent */
    const UA_LocalizedText *comment; /* Respond2's Comment as sent; NULL for Respond */
    const char *user;                /* ClientUserId; NULL if anonymous */
    UA_StatusCode result;            /* of the call */
    const char *message;             /* for Good; a Bad result is named instead */
    const UA_NodeId *visibleTo;      /* the Roles that receive the event */
    size_t visibleToSize;
} gds_respond_record;
/* AuditConditionRespondEventType (OPC 10000-9 §5.10.5) through the audit
 * log (gds_audit_raise): SourceNode the dialog and SourceName
 * "Method/Respond" or "Method/Respond2" (§5.10.2), MethodId and
 * InputArguments (OPC 10000-5 §6.4.27; the Comment is the second
 * argument) and SelectedResponse. The caller decides which calls have a
 * record. Call it while the dialog exists. */
void gds_respond_audit(gds_server *s, const gds_respond_record *rec);
/* After UA_Server_delete. */
void gds_dialogs_free(gds_server *s);
/* A TwoStateVariable field: its text and its Id. */
GDS_MUST_CHECK UA_StatusCode gds_cond_set_two_state(UA_Server *ua, UA_NodeId c, const char *field,
                                                    UA_Boolean id, const char *text);

/* The GDS's own ServerConfiguration (gds_own_config.c, OPC 10000-12
 * §7.10.4). accept_all: UA_CertificateGroup_AcceptAll with list functions,
 * for every group of the server without a certificate store. install: takes
 * the push management out; before the server runs. */
void gds_own_accept_all(UA_CertificateGroup *g);
/* The most bytes of an answer that OpenGDS cuts: four fifths of the server's
 * MaxMessageSize, at most GDS_MAX_PAGE_BYTES (gds_server.c). */
size_t gds_page_bytes(const gds_server *s);
GDS_MUST_CHECK UA_StatusCode gds_own_config_install(gds_server *s);

/* Plugin trust lists (gds_plugin_tl.c). Is this one of the FileType /
 * TrustListType methods they bind, once there is such a list? */
bool gds_ptl_bound(gds_server *s, const UA_NodeId *methodId);
/* Is name a FileType or TrustListType method of the plugin trust list with
 * this TrustList object? */
bool gds_ptl_list_method(gds_server *s, const UA_NodeId *objectId, const UA_QualifiedName *name);
/* Is this one of the plugins' CertificateGroups? Thread safe. */
bool gds_ptl_is_group(gds_server *s, const UA_NodeId *groupId);
/* The group's file store, a deep copy; *found false when no plugin list
 * has this group. Thread safe. */
GDS_MUST_CHECK gds_status gds_ptl_get(gds_server *s, const UA_NodeId *groupId,
                                      UA_TrustListDataType *out, bool *found);
/* gds_trustlists_clean for the plugins' lists; those that hold a CA of the
 * GDS get its current CRL (§7.9.6). Failures are logged. */
void gds_ptls_clean(gds_server *s);
/* After UA_Server_delete. */
void gds_ptl_free(gds_server *s);
/* Policy (gds_policy.c): Received (approved) or Pending for a request made
 * by sessionContext. Takes storeLock. */
GDS_MUST_CHECK gds_status gds_policy_initial_state(gds_server *s, const void *sessionContext,
                                                   const gds_request *q, gds_req_state *out);

/* OPC 10000-18 Roles and users (gds_roles.c, gds_users.c). install: binds
 * the RoleType methods and Properties of every Role node and the
 * UserManagement Object, then loads the rules and users; before the server
 * runs. add_role_node: the same for an embedder Role. reload: the rules and
 * users again from the store (a new PRIMARY). */
GDS_MUST_CHECK UA_StatusCode gds_roles_install(gds_server *s, const gds_users *users);
GDS_MUST_CHECK UA_StatusCode gds_roles_add_role_node(gds_server *s, const UA_NodeId *id,
                                                     unsigned bit);
void gds_roles_reload(gds_server *s);
GDS_MUST_CHECK UA_StatusCode gds_users_install(gds_server *s);
void gds_users_reload(gds_server *s);
void gds_users_reset(void);
void gds_users_set_file(const gds_users *u);
/* Shared by both: bound nodes, the SecurityAdmin check (security mode,
 * Role, standby), store errors as result codes, and the audit event. */
void gds_roles_mark_method(const UA_NodeId *id);
void gds_roles_mark_secret(const UA_NodeId *id);
/* The NodeId of a Role OpenGDS serves, built-in or an embedder's? */
bool gds_roles_is_role(gds_server *s, const UA_NodeId *nodeId);
GDS_MUST_CHECK UA_StatusCode gds_roles_check_admin(gds_server *s, const void *sessionContext);
UA_StatusCode gds_roles_store_status(gds_status st);
void gds_roles_audit(gds_server *s, const void *sessionContext, UA_UInt32 type,
                     const UA_NodeId *source, const UA_NodeId *method, const UA_Variant *args,
                     size_t nArgs, UA_StatusCode result);

/* The server's own threads (gds_server.c): the signing worker, and the
 * plugin workers when they are wanted. Does nothing for what runs already.
 * Server thread only, so no lock keeps two calls apart. */
GDS_MUST_CHECK gds_status gds_threads_start(gds_server *s);

/* Signing worker (gds_certmgr.c). */
GDS_MUST_CHECK gds_status gds_worker_start(gds_server *s);
void gds_worker_stop(gds_server *s);
void gds_worker_kick(gds_server *s);

/* Who may call a method of the GDS namespace. The UserExecutable attribute
 * answers from it (gds_method_user_executable); the method still checks
 * its caller itself. */
typedef enum {
    GDS_CALLERS_UNSTATED = 0, /* refused: every binding says who */
    /* every session may try: the arguments, the application's own
     * certificate, a hook or the node role decide */
    GDS_CALLERS_ANY,
    GDS_CALLERS_ROLES, /* only a session that holds one of the Roles */
    /* a session that holds one of the Roles, or whose SecureChannel
     * certificate the GDS CA issued to an application (ApplicationSelfAdmin;
     * whose record it is, the method checks) */
    GDS_CALLERS_ROLES_OR_APP
} gds_callers;

/* Binds cb to a method node of the GDS namespace (the node context becomes
 * s) and records its callers; roles are GDS_ROLE_* bits, with
 * GDS_CALLERS_ROLES and GDS_CALLERS_ROLES_OR_APP only. Every GDS method is
 * bound here, so none is left without an answer. Before the server runs. */
GDS_MUST_CHECK UA_StatusCode gds_bind_method(gds_server *s, const UA_NodeId *method,
                                             UA_MethodCallback cb, gds_callers callers,
                                             unsigned roles);
/* After UA_Server_delete. */
void gds_methods_free(gds_server *s);

typedef struct {
    UA_UInt32 id;
    UA_MethodCallback cb;
    gds_callers callers;
    unsigned roles;
} gds_method_entry;
/* gds_bind_method for each entry (numeric ids in the GDS namespace). */
GDS_MUST_CHECK UA_StatusCode gds_install_methods(gds_server *s, const gds_method_entry *m,
                                                 size_t n);
/* An argument of a method node: name, ns 0 DataType id, scalar or array */
typedef struct {
    const char *name;
    UA_UInt32 dataType;
    bool array;
} gds_method_arg;
/* Add an Optional method of the Directory object (12 §7.9) that the GDS
 * nodeset does not instantiate, with its MethodType's arguments. Nothing
 * happens when the node exists already. */
GDS_MUST_CHECK UA_StatusCode gds_add_directory_method(gds_server *s, UA_UInt32 id, const char *name,
                                                      const gds_method_arg *in, size_t nIn,
                                                      const gds_method_arg *out, size_t nOut);
/* AuthorizationService (gds_authz.c, OPC 10000-12 §9.6): its object,
 * methods and token tables. install: before the server runs; free: after
 * UA_Server_delete. */
GDS_MUST_CHECK UA_StatusCode gds_authz_install(gds_server *s, const gds_authz_config *cfg,
                                               const gds_buf *ownCert);
void gds_authz_free(gds_server *s);
/* Write SupportedRoles again after gds_server_add_role. */
GDS_MUST_CHECK UA_StatusCode gds_authz_roles_changed(gds_server *s);
/* For the tests: as if the hour between two fetches of the
 * ServiceCertificate were over. */
void gds_authz_retry_now(gds_server *s);
/* The GDS certificate was exchanged; takes *cert. Server thread. */
void gds_authz_set_own_cert(gds_server *s, gds_buf *cert);
/* The exchanges that never ran; after UA_Server_delete. */
void gds_own_cert_jobs_free(gds_server *s);
/* Add a method node under parent with these arguments; the
 * InputArguments and OutputArguments get inId / outId when not null. */
GDS_MUST_CHECK UA_StatusCode gds_add_method(gds_server *s, UA_NodeId node, UA_NodeId parent,
                                            const char *name, const gds_method_arg *in,
                                            size_t nIn, UA_NodeId inId,
                                            const gds_method_arg *out, size_t nOut,
                                            UA_NodeId outId);

#endif
