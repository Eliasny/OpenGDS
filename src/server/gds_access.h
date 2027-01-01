/* OpenGDS - users, roles and sessions (OPC 10000-12 §6.2, §7.2; OPC
 * 10000-3 well-known roles). Every GDS method checks the caller's session
 * here before it touches any input.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_GDS_ACCESS_H
#define OPENGDS_GDS_ACCESS_H

#include <open62541/server.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>
#include <stdint.h>

#include "common/buf.h"
#include "common/compiler.h"
#include "common/limits.h"

/* Roles a users file can grant (OPC 10000-3 well-known Roles, OPC 10000-18
 * §4.3, OPC 10000-12 §6.2 Table 1 and §7.2, OPC 10000-14 SKS Roles). The
 * GDS methods use the first three; the rest are for plugins, which see
 * them as Role NodeIds in their gds_caller (gds_plugin.h). Anonymous and
 * AuthenticatedUser are never granted by the file: every session has
 * Anonymous, and every session with user credentials AuthenticatedUser. */
typedef enum {
    GDS_ROLE_DISCOVERY_ADMIN = 1u << 0,             /* Directory changes */
    GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN = 1u << 1, /* CertificateManager for any application */
    GDS_ROLE_SECURITY_ADMIN = 1u << 2,              /* write the GDS trust lists */
    GDS_ROLE_OBSERVER = 1u << 3,
    GDS_ROLE_OPERATOR = 1u << 4,
    GDS_ROLE_ENGINEER = 1u << 5,
    GDS_ROLE_SUPERVISOR = 1u << 6,
    GDS_ROLE_CONFIGURE_ADMIN = 1u << 7,
    GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN = 1u << 8,
    GDS_ROLE_KEY_CREDENTIAL_ADMIN = 1u << 9,
    GDS_ROLE_AUTHORIZATION_SERVICE_ADMIN = 1u << 10,
    GDS_ROLE_SKS_ADMIN = 1u << 11,  /* SecurityKeyServerAdmin */
    GDS_ROLE_SKS_PUSH = 1u << 12,   /* SecurityKeyServerPush */
    GDS_ROLE_SKS_ACCESS = 1u << 13  /* SecurityKeyServerAccess */
} gds_role;

/* One grantable Role: its users-file name and its NodeId (namespace 0, or
 * the GDS namespace when gdsNamespace is set). */
typedef struct {
    const char *name;
    unsigned bit;
    bool gdsNamespace;
    UA_UInt32 id;
} gds_role_info;
/* The table of built-in grantable Roles, in bit order. */
const gds_role_info *gds_role_table(size_t *n);

/* Embedder Roles (UASM ask A10, issue #63): Roles an embedder defines with
 * gds_server_add_role before the server runs, such as the OPC 10000-21
 * RegistrarAdmin. They take the bits from GDS_ROLE_EMBED_FIRST_BIT up, in
 * the order they were added. */
#define GDS_ROLE_BUILTIN_COUNT 14u
#define GDS_ROLE_EMBED_FIRST_BIT GDS_ROLE_BUILTIN_COUNT
#define GDS_MAX_EMBED_ROLES 16u
#define GDS_MAX_ROLE_NAME 64
/* Every grantable Role, built-in first: there are gds_role_count() of
 * them. gds_role_at gives the i-th one's NodeId (gdsNs is the GDS
 * namespace index; the NodeId is shallow and valid until the server is
 * deleted), bit and users-file name. */
size_t gds_role_count(void);
void gds_role_at(size_t i, UA_UInt16 gdsNs, UA_NodeId *id, unsigned *bit, const char **name);
/* The bit of a grantable Role NodeId, 0 if it is none. */
unsigned gds_role_bit(UA_UInt16 gdsNs, const UA_NodeId *id);
/* Add an embedder Role (gds_server_add_role does the server part).
 * GDS_EEXISTS for a name or NodeId that is taken (built-in, embedder, or
 * Anonymous/AuthenticatedUser), GDS_EINVAL for a bad name or a null
 * NodeId, GDS_ETOOBIG past GDS_MAX_EMBED_ROLES. */
GDS_MUST_CHECK gds_status gds_access_add_role(const char *name, const UA_NodeId *id,
                                              UA_UInt16 gdsNs);
/* Undo the last gds_access_add_role. */
void gds_access_drop_last_role(void);
/* Every Role name in the installed users file is a Role by now:
 * GDS_EINVAL (and a line on stderr) for the first that is not. */
GDS_MUST_CHECK gds_status gds_access_check_users(void);

#define GDS_PBKDF2_SALT 16
#define GDS_PBKDF2_HASH 32
#define GDS_PBKDF2_DEFAULT_ITER 100000
#define GDS_MAX_USERS 64
#define GDS_MAX_USER_NAME 64
#define GDS_X509_THUMBPRINT 32 /* SHA-256 of the DER certificate */

typedef struct {
    char name[GDS_MAX_USER_NAME + 1];
    unsigned roles; /* the built-in Roles */
    /* Names that are not built-in Roles: embedder Roles (A10), which are
     * resolved when the user logs in. gds_server_run refuses to start if
     * one names no Role. */
    char embedRoles[GDS_MAX_EMBED_ROLES][GDS_MAX_ROLE_NAME + 1];
    size_t nEmbedRoles;
    /* x509: the user signs in with an X509IdentityToken (UASM ask A11)
     * whose certificate has this SHA-256 thumbprint, never with a
     * password. */
    bool x509;
    uint8_t thumbprint[GDS_X509_THUMBPRINT];
    uint32_t iterations;
    uint8_t salt[GDS_PBKDF2_SALT];
    uint8_t hash[GDS_PBKDF2_HASH];
} gds_user;

typedef struct {
    gds_user users[GDS_MAX_USERS];
    size_t n;
} gds_users;

/* Users file: one user per line, '#' comments:
 *   <name> <Role[,Role...]|-> pbkdf2-sha256:<iterations>:<salt hex>:<hash hex>
 *   <name> <Role[,Role...]|-> x509-sha256:<thumbprint hex>
 * The second form is a user certificate (X509IdentityToken, OPC 10000-4
 * §7.40.5), named by the SHA-256 of its DER encoding: a Thumbprint
 * identity criterion in the sense of OPC 10000-18 §4.4.4. One certificate
 * names one user.
 * Roles: the names in gds_role_table (DiscoveryAdmin, SecurityAdmin,
 * SecurityKeyServerAdmin, ...) and embedder Role names, which are checked
 * when the server starts (gds_server_add_role may come after this load).
 * Anonymous and AuthenticatedUser are refused. The file must not be
 * readable by others (mode 0600 or 0640). */
GDS_MUST_CHECK gds_status gds_users_load(const char *path, gds_users *out);
/* The users-file credential for a password (gdsadm hash-password). */
GDS_MUST_CHECK gds_status gds_password_hash(const uint8_t *pw, size_t len, uint32_t iterations,
                                            char *out, size_t outLen);
/* NULL if unknown or wrong; constant time in the password. */
const gds_user *gds_users_check(const gds_users *u, const UA_String *name, const UA_ByteString *pw);
/* The x509 user of this DER certificate; NULL if none. */
const gds_user *gds_users_check_cert(const gds_users *u, const UA_ByteString *certDer);

/* Every Role bit of a user: the built-in Roles and the embedder Roles its
 * names resolve to. */
unsigned gds_user_roles(const gds_user *u);
/* The installed users table (gds_access_install), NULL before. */
const gds_users *gds_access_users(void);
/* The user of this name, password or x509; NULL if none. */
const gds_user *gds_users_find(const gds_users *u, const char *name);
/* Are X509IdentityTokens accepted (a DefaultUserTokenGroup is set)? */
bool gds_access_x509_users(void);

/* Per-session state, the open62541 session context. */
#define GDS_SESSION_TL_HANDLES GDS_MAX_TL_HANDLES
typedef struct gds_tl_handle {
    UA_UInt32 handle; /* 0 = free */
    bool write;       /* opened Write+EraseExisting: file is what was written */
    UA_ByteString file;
    size_t pos;
    UA_DateTime active;         /* last call with this handle (ActivityTimeout) */
    struct gds_tl_handle *next; /* the open handles of every session (gds_trustlist.c) */
} gds_tl_handle;

/* The user token a session was activated with (OPC 10000-4 §7.40). */
typedef enum {
    GDS_TOKEN_ANONYMOUS = 0,
    GDS_TOKEN_USERNAME = 1,
    GDS_TOKEN_X509 = 2
} gds_token_kind;

#define GDS_MAX_SUBJECT_CRITERIA 1024 /* OPC 10000-18 §4.4.3 X509Subject form */
#define GDS_MAX_ENDPOINT_URL 1024

struct gds_server;
/* The certificate an application identity rests on, one of the GDS's RSA
 * CA. It counts only while it is neither revoked nor expired (gds_crl.c),
 * which is looked up at every use: both end the identity of open sessions
 * too (OPC 10000-4 §6.1.7). gds NULL (a session made by hand, in tests): nothing to look up. */
typedef struct {
    struct gds_server *gds;
    uint8_t serial[GDS_MAX_SERIAL_SIZE];
    size_t serialLen;
    UA_DateTime notAfter; /* of the certificate, 0 if it cannot be read */
} gds_app_cert;
/* false when it is revoked or expired, and when either cannot be told. Any thread; takes
 * storeLock and may ask the CA, so the caller holds no lock but tlLock. The
 * same goes for the functions below that say so. */
bool gds_app_cert_ok(const gds_app_cert *c);

typedef struct {
    bool anonymous;
    char user[GDS_MAX_USER_NAME + 1];
    /* fileRoles plus the Roles the OPC 10000-18 mapping rules grant
     * (gds_roles.c), re-evaluated when a rule changes. gds_session_roles
     * says which of them are in force. */
    unsigned roles;
    unsigned appRoles;  /* those of roles that need clientAppUri */
    unsigned fileRoles; /* granted by the users file */
    uint8_t token;      /* gds_token_kind */
    bool managedUser;   /* a Part 18 managed user (gds_users.c) */
    bool ruleOnly;      /* an X.509 user that only mapping rules know */
    /* X.509 user: SHA-1 and SHA-256 of the certificate and the OPC 10000-18
     * §4.4.3 X509Subject criteria of its subject and of its issuer */
    uint8_t certSha1[20];
    uint8_t certSha256[GDS_X509_THUMBPRINT];
    char subjectCriteria[GDS_MAX_SUBJECT_CRITERIA + 1];
    char issuerCriteria[GDS_MAX_SUBJECT_CRITERIA + 1];
    /* the Endpoint the session uses (OPC 10000-18 §4.4.2 EndpointType): the URL
     * that its SecureChannel's Hello named, as gds_endpoint_url spells it (""
     * for none), and the configured Endpoint's mode, policy and profile */
    char endpointUrl[GDS_MAX_ENDPOINT_URL + 1];
    char transportProfileUri[GDS_MAX_ENDPOINT_URL + 1];
    /* For an X.509 user: the certificate's notAfter. Once it passes, the
     * session keeps only the Anonymous Role (OPC 10000-4 §7.40.5). */
    UA_DateTime notAfter;
    /* SAN URI of the channel's client certificate, if the GDS CA issued it.
     * Rights come from gds_session_app_uri, not from here. */
    UA_String clientAppUri;
    gds_app_cert appCert;     /* that certificate */
    UA_ByteString clientCert; /* the channel's client certificate (DER), any issuer */
    /* Set only on a job's copy (gds_embed.c): the embedder's may_manage
     * hook (A14) allowed this ApplicationId. */
    bool managedGranted;
    UA_Guid managedApp;
    /* Set only on a job's copy: the embedder's approval hook (A22) was
     * asked about a request of approvalApp and approved it or not. */
    bool approvalAsked, approvalGranted;
    UA_Guid approvalApp;
    /* Set only on a job's copy: the embedder's registration hook allowed
     * this action (GDS_REGISTRATION_*), and for UPDATE and UNREGISTER it saw
     * regStored, which points into the job */
    bool regGranted;
    uint32_t regAction;
    const UA_ApplicationRecordDataType *regStored;
    UA_MessageSecurityMode securityMode; /* of the session's endpoint */
    UA_String securityPolicyUri;
    gds_tl_handle tl[GDS_SESSION_TL_HANDLES];
} gds_session;

/* One identity, decided the same way for ActivateSession and for the token
 * service (gds_authz.c). who is zeroed; after a failure it is not used. */

/* A user name and password: a user of the users file or a managed user. */
GDS_MUST_CHECK bool gds_identity_password(const gds_users *users, const UA_String *name,
                                          const UA_ByteString *pw, gds_session *who);
/* A user certificate that has passed the DefaultUserTokenGroup, with its
 * UserTokenSignature: a user of the users file, or one that only mapping
 * rules can know. Bad past its end. */
GDS_MUST_CHECK UA_StatusCode gds_identity_certificate(const gds_users *users,
                                                      const UA_ByteString *der, gds_session *who);
/* Give who the client application and Endpoint of session conn, which the
 * rules look at. What it points to stays conn's: who is never freed. */
void gds_identity_on(const gds_session *conn, gds_session *who);
/* Decides the Roles of who (OPC 10000-18 §4.4.1); gds_session_roles then
 * reads them. false: a certificate that neither the users file nor a rule
 * names, which is no user. */
bool gds_identity_roles(gds_session *who);

/* Replace config->accessControl: anonymous and user name tokens over
 * encrypted channels only, and X509IdentityTokens when x509Users is set
 * (config->sessionPKI then validates the user certificates); sessionContext
 * becomes a gds_session. The users table must outlive the server. caCertDer is the GDS CA: only a client
 * certificate it issued gives a session the application's own rights.
 * One GDS server per process. */
GDS_MUST_CHECK gds_status gds_access_install(UA_ServerConfig *config, const gds_users *users,
                                             const gds_buf *caCertDer, bool x509Users);
void gds_access_uninstall(void);
/* Called with every session context just before it is freed (session
 * close, re-activation with another identity); the trust list drops the
 * session's open file handles there. Server thread. */
typedef void (*gds_session_free_fn)(gds_session *s);
void gds_access_on_session_free(gds_session_free_fn fn);

static inline const gds_session *gds_session_get(const void *sessionContext) {
    return (const gds_session *)sessionContext;
}
/* The user token has expired (an X.509 user past its notAfter): the
 * session counts as anonymous. */
static inline bool gds_session_expired(const gds_session *s) {
    return s && s->notAfter != 0 && UA_DateTime_now() > s->notAfter;
}
static inline bool gds_session_anonymous(const gds_session *s) {
    return !s || s->anonymous || gds_session_expired(s);
}
/* The granted Roles that are in force now. An anonymous session can hold
 * Roles too: OPC 10000-18 §4.4.3 Application and TrustedApplication rules
 * grant them for the client application's certificate alone. This and the
 * next four: hold no lock but tlLock (gds_app_cert_ok). */
unsigned gds_session_roles(const gds_session *s);
/* Any of these Roles? */
bool gds_session_has(const void *sessionContext, unsigned roles);
/* The application the session's client certificate stands for (its
 * ApplicationUri): one that the GDS CA issued and has not revoked, not past
 * its end. NULL if there is none. */
const UA_String *gds_session_app_uri(const gds_session *s);
/* The application itself (ApplicationSelfAdmin, OPC 10000-12 §7.2): is
 * that its ApplicationUri? */
bool gds_session_is_app(const void *sessionContext, const UA_String *applicationUri);
/* The session's secure channel uses exactly this certificate (DER), which
 * the GDS CA issued, has not revoked and that has not expired: the caller
 * holds its private key. */
bool gds_session_holds_cert(const void *sessionContext, const gds_buf *der);
/* SHA-256 of the certificate of the session's secure channel (any issuer).
 * A request keeps it, so that only the same certificate finishes the
 * request (OPC 10000-12 §7.9.5, §8.5.6). False: no certificate. */
bool gds_session_cert_hash(const void *sessionContext, uint8_t out[GDS_X509_THUMBPRINT]);

/* The node context (its address) of the dialog of a waiting approval request
 * and of every node below it (gds_approvals.c): only a session with
 * SecurityAdmin or RegistrationAuthorityAdmin browses and reads them. */
extern char gds_approval_node;

/* May this session Call on the node (RolePermissions of embedder nodes,
 * gds_nodes.c)? True when the node has none. Thread safe. */
bool gds_node_call_allowed(struct gds_server *s, const void *sessionContext,
                           const UA_NodeId *nodeId);

/* A19: may this session receive an event of source / instance (plugin
 * conditions with visibleTo Roles)? Is objectId a plugin dialog, and may
 * this session call methodId on it? Any thread. */
bool gds_cond_may_receive(struct gds_server *s, const void *sessionContext,
                          const UA_NodeId *source, const UA_NodeId *instance);
bool gds_dialog_is(struct gds_server *s, const UA_NodeId *objectId);
bool gds_dialog_may_call(struct gds_server *s, const void *sessionContext,
                         const UA_NodeId *objectId, const UA_NodeId *methodId);
/* May this session Acknowledge this plugin alarm (gds_alarms.c)? One of
 * its ackRoles over SignAndEncrypt. Thread safe. */
bool gds_alarm_may_ack(struct gds_server *s, const void *sessionContext,
                       const UA_NodeId *conditionId);

/* OPC 10000-18 §4.4.1: a Role's configuration changed, so every live
 * session's Roles are evaluated again (users file + gds_roles_grant).
 * Server thread. */
void gds_access_reevaluate(void);
/* Close every session of this managed user (OPC 10000-18 §5.2.6, §5.2.7),
 * except the session `keep`. Server thread. */
void gds_access_close_user_sessions(UA_Server *ua, const char *user, const UA_NodeId *keep);
/* The bit of a grantable Role by its users-file name; 0 if none. */
unsigned gds_role_bit_by_name(const char *name);
/* PBKDF2 check of a password against a users-file credential string
 * (pbkdf2-sha256:...). Constant time in the password. */
bool gds_password_verify(const char *credential, const UA_ByteString *pw);

/* Is this session activated and open? Thread safe. */
bool gds_access_session_live(const UA_NodeId *sessionId);
/* A plugin trust list (gds_plugin_tl.c, A18): is objectId one (and, for a
 * methodId, one of its FileType or TrustListType methods), and may this
 * session call its methods? Thread safe. */
bool gds_ptl_is_list(struct gds_server *s, const UA_NodeId *objectId, const UA_NodeId *methodId);
bool gds_ptl_may_call(struct gds_server *s, const void *sessionContext,
                      const UA_NodeId *objectId);

/* The activated sessions with any of these Roles (or every session when
 * anonymous, every non-anonymous one when authenticated): their ids are
 * copied to out (at most max; the caller clears them). Thread safe; the
 * caller holds no lock but tlLock (gds_app_cert_ok). */
size_t gds_access_sessions_with(unsigned roles, bool anonymous, bool authenticated,
                                UA_NodeId *out, size_t max);

/* A session and a method: two questions, two answers.
 *
 * gds_method_executable is the session's part of the Call gate
 * (getUserExecutableOnObject, which adds the object): does the call reach
 * the method? Namespace 0: the open methods, the ServerConfiguration
 * methods of the user certificate list for SecurityAdmin, and
 * DialogConditionType Respond/Respond2 (approvals) for
 * RegistrationAuthorityAdmin.
 * The GDS namespace and the OPC 10000-18 methods: yes for every session.
 * These methods check the caller themselves, so a refusal names its cause
 * (Bad_UserAccessDenied, Bad_SecurityModeInsufficient, Bad_InvalidState)
 * and can be audited. Methods that an embedder bound (gds_plugin.h): their
 * Roles and security mode. Any other method: no.
 *
 * Both answers ask for the session's Roles in force (gds_session_has), so
 * the callers of this section hold no lock but tlLock. */
bool gds_method_executable(const struct gds_server *s, const void *sessionContext,
                           const UA_NodeId *methodId);
/* The embedder part of that answer (gds_embed.c): 1 yes, 0 no, -1 a
 * namespace 0 method that no embedder bound. */
int gds_embed_decide(const struct gds_server *s, const void *sessionContext,
                     const UA_NodeId *methodId);

/* gds_method_user_executable is the UserExecutable attribute
 * (getUserExecutable; OPC 10000-3 §5.7.1: it "indicates if the Method is
 * currently executable taking user access rights into account"). It is
 * FALSE only when every call by this session would be refused for its
 * rights. Whatever the arguments, a hook or the node role (a standby)
 * decide stays TRUE: a wrong FALSE hides a function the user has, and
 * §5.7.1 lets no Client take TRUE as a promise.
 *  - an OPC 10000-18 method: an administrator over SignAndEncrypt, and for
 *    ChangePassword every session over SignAndEncrypt (gds_roles.c);
 *  - a GDS method bound for Roles only, such as RegisterApplication: a
 *    session with one of them; one bound for Roles or applications, such as
 *    UpdateApplication: also a session with an application's certificate of
 *    the GDS CA (gds_own_user_executable);
 *  - any other method: as gds_method_executable. That answer knows no
 *    object, so a method of a plugin dialog, alarm or trust list, which
 *    the Call gate decides per object, can still read FALSE for a session
 *    that may call it.
 * The RolePermissions of the method node count as they do for a Call. */
bool gds_method_user_executable(struct gds_server *s, const void *sessionContext,
                                const UA_NodeId *methodId);
/* The part for the GDS's own methods (gds_validate.c): 1 yes, 0 no, -1 a
 * method that was bound for every session. */
int gds_own_user_executable(const struct gds_server *s, const void *sessionContext,
                            const UA_NodeId *methodId);

/* Approvals.GetCertificateRequest (gds_approvals.c), for access control. */
bool gds_approvals_is_read_method(const UA_NodeId *methodId);

#endif
