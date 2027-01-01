/* OpenGDS - the GDS server: Directory, CertificateManager and the
 * DefaultApplicationGroup trust list on the standard GDS nodes of
 * open62541 1.5 (OPC 10000-12 §6, §7).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_GDS_SERVER_H
#define OPENGDS_GDS_SERVER_H

#include <open62541/server.h>

#include <stdbool.h>

#include "ca.h"
#include "disc_mdns.h"
#include "common/buf.h"
#include "gds_access.h"
#include "gds_jwt.h"
#include "gds_plugin.h"
#include "store.h"

/* GDS_APPROVE_RENEWALS: a request from an application that holds a valid
 * certificate in that group and of that type is approved on arrival;
 * other requests wait. Zero is not a policy, so a config that forgets it
 * is refused. */
typedef enum {
    GDS_APPROVE_ALL = 1,
    GDS_APPROVE_RENEWALS = 2,
    GDS_APPROVE_MANUAL = 3
} gds_approval_policy;

/* A KeyCredentialService (OPC 10000-12 §8.5.4) that the GDS offers: an
 * Object <name> under KeyCredentialManagement. resourceUri names the
 * resource (an MQTT broker, an authorization server ...) that accepts the
 * credentials; profileUris (1 .. GDS_MAX_KC_PROFILES) its authentication
 * mechanisms (OPC 10000-7). The GDS issues each application a random
 * CredentialId and secret for it and stores only a hash of the secret
 * (gds_keycred.c). name: 1 .. 64 of [A-Za-z0-9._-]. */
#define GDS_MAX_KC_SERVICES 8
#define GDS_MAX_KC_PROFILES 8
typedef struct {
    const char *name;
    const char *resourceUri;
    const char *const *profileUris;
    size_t profileUrisSize;
} gds_keycred_service;
/* The AuthorizationService (OPC 10000-12 §9.6, gds_authz.c): a GDS
 * object under AuthorizationServices that issues JWT AccessTokens (OPC
 * 10000-6 §6.5.2). The signer is a callback, so the key may live outside
 * opengdsd. Every buffer and string is copied by gds_server_new. */
typedef struct {
    /* the ServiceUri (§9.6.4), globally unique; NULL or "": the GDS's
     * ApplicationUri followed by "/AuthorizationService" */
    const char *serviceUri;
    /* the ServiceCertificate (§9.6.4): DER certificates back to back, the
     * one whose key signs the tokens first, then its issuers. At most 8,
     * and nothing after them: else gds_server_new fails (the log names
     * Bad_CertificateInvalid). */
    gds_buf serviceCertificate;
    /* signs the JWS signing input with that key, for alg (RS256, ES256 or
     * ES384; gds_jwt.h) */
    gds_jwt_sign_fn sign;
    void *signCtx;
    const char *alg;
    /* Optional, in place of serviceCertificate: fetches the chain for the
     * ServiceUri (signCtx as ctx), at start and again when fewer than 30
     * days remain on the certificate or it is no good (at most once an
     * hour), so a renewed certificate takes over without a restart
     * (gds_ca_token_chain). The chain has the form of serviceCertificate;
     * one with more than 8 or with anything after them is not taken (at the
     * start gds_server_new fails). No token is signed while the
     * certificate, its chain or the CA of the GDS that issued it is expired
     * or not yet valid, or the certificate is revoked (§9.6.4). */
    gds_status (*chain)(void *ctx, const char *serviceUri, gds_buf *out);
    /* AccessToken and RefreshToken lifetimes in seconds; refresh 0: no
     * RefreshTokens are issued */
    uint32_t accessLifetime;
    uint32_t refreshLifetime;
} gds_authz_config;

typedef struct {
    UA_UInt16 port;
    /* Host name in the endpoint URLs; NULL lets open62541 choose. When
     * loopbackOnly is set the server listens on 127.0.0.1 only. */
    const char *hostname;
    bool loopbackOnly;
    const char *applicationUri;
    const char *productUri;
    const char *applicationName;
    /* DER application instance certificate, optionally followed by the DER
     * certificates of its CAs, issuer first; the CAs are sent after it in the
     * OpenSecureChannel answer only (OPC 10000-6 6.7.2.3) */
    gds_buf ownCert;
    gds_buf ownKey;  /* DER private key */
    /* User certificates (UASM ask A11): the PKI folder of the
     * DefaultUserTokenGroup (OPC 10000-12 §7.8.3.3; layout of Annex F.1,
     * UserTokenCerts/trusted, issuer, crl). X509IdentityTokens are offered
     * and checked against it only when set; the users file then maps each
     * certificate to a user. SecurityAdmin may change it over
     * ServerConfiguration. NULL: no X.509 user tokens. */
    const char *userPkiDir;
    gds_store *store; /* borrowed, read-write */
    gds_ca *ca;       /* borrowed: ca_ipc (signer) or in-process */
    const gds_users *users;
    /* Which certificate requests are approved on arrival; the others wait
     * for a RegistrationAuthorityAdmin (gds_approvals.c). */
    gds_approval_policy approval;
    /* KeyCredentialServices (0 .. GDS_MAX_KC_SERVICES); copied. They need
     * a store with the KeyCredential calls (store backend minor 8). The
     * approval policy applies to their requests as well. */
    const gds_keycred_service *keyCredServices;
    size_t keyCredServicesSize;
    /* NULL: no AuthorizationService (§9.6 is Optional) */
    const gds_authz_config *authz;
    /* Announce the GDS on the MulticastSubnet (OPC 10000-12 Annex C,
     * disc_mdns.h). Zeroed: off. With loopbackOnly it is refused: nothing
     * on the subnet could reach the announced DiscoveryUrl. */
    gds_mdns_config mdns;
    /* OPC 10000-18 §5.2.1 PasswordLength low for managed users; 0 = the
     * default, GDS_PASSWORD_DEFAULT_MIN_LENGTH (15). */
    unsigned passwordMinLength;
    /* Separation of duties: false (the default) refuses an identity rule
     * that would give one identity SecurityAdmin, CertificateAuthorityAdmin
     * and RegistrationAuthorityAdmin together (docs/architecture.md). */
    bool singleAdmin;
    /* Concurrent Sessions, 1 .. GDS_MAX_SESSIONS; 0: GDS_DEFAULT_SESSIONS.
     * SecureChannels get a tenth more, so that a client without an
     * activated Session can still connect; when either table is full,
     * open62541 closes the oldest channel or Session that has not
     * activated a Session first (an unauthenticated client cannot hold a
     * slot an authenticated one needs). */
    uint32_t maxSessions;
    /* GetCertificateStatus asks for a renewal (UpdateRequired, OPC 10000-12
     * §7.9.10) this many days before a certificate expires, and for a
     * short-lived one not before two thirds of its lifetime
     * (common/renew.h). 1 .. GDS_MAX_RENEW_BEFORE_DAYS; 0: the default. */
    uint32_t renewBeforeDays;
} gds_server_config;

#define GDS_DEFAULT_RENEW_BEFORE_DAYS 30u
#define GDS_MAX_RENEW_BEFORE_DAYS 3650u

#define GDS_DEFAULT_SESSIONS 500u
#define GDS_MAX_SESSIONS 1000u /* the per-session tables hold 1,024 */

typedef struct gds_server gds_server;

/* OpenSSL asks for no pass phrase at the terminal from this call on
 * (common/no_prompt.h).
 * Makes no thread. The signing worker is made by the first turn of the server's
 * loop: by gds_server_run, or by the first UA_Server_run_iterate of a program
 * that turns the loop itself. The pool for a provider's calls is made then too
 * if something wants it by then (a hook, a KeyCredential source, a bound or
 * added Method, a dialog), else by the call that first wants it, on the thread
 * that makes that call, and it takes that thread's confinement. So a program
 * that confines itself (seccomp, Landlock) does so before the loop turns, and
 * sets its providers before then or confines every thread that may make such a
 * call.
 * Before the first turn, a Method call that needs a hook or a KeyCredential
 * source is refused, and no certificate request is signed:
 * gds_server_sign_request and gds_server_sign_own_cert wait their whole
 * timeoutMs, unless the loop starts to turn meanwhile, and return GDS_EREMOTE.
 * The request of the former stays and is signed once the loop turns; the latter
 * sets its request to Failed.
 *
 * A message on a connection has at most 1,310,720 bytes in 320 chunks
 * (common/limits.h). A program that wants other limits sets tcpBufSize,
 * tcpMaxMsgSize and tcpMaxChunks of UA_Server_getConfig(gds_server_ua(s))
 * before the loop turns; a SecureChannel keeps the values it was opened with,
 * and the answers that OpenGDS cuts take four fifths of tcpMaxMsgSize, at
 * most 1 MiB. Below 1,310,720 the program must lower
 * maxNotificationsPerPublish (16) too, by one for every 65 KiB: OpenGDS does
 * not do that. */
GDS_MUST_CHECK gds_status gds_server_new(const gds_server_config *cfg, gds_server **out);
/* Runs until *running is false. */
GDS_MUST_CHECK gds_status gds_server_run(gds_server *s, volatile UA_Boolean *running);
void gds_server_delete(gds_server *s);

/* ---- node role and ServiceLevel (cluster slot, UASM ask A3, issue #14) ----
 * OPC 10000-4 §6.6.2.4.2 fixes the ServiceLevel bands; every server of a
 * redundant set must use the same algorithm inside them, which only the
 * cluster plugin knows, so the plugin sets the exact value. The core only
 * keeps it inside the band its role allows:
 *   STANDALONE (no cluster plugin; the default, level 255): 0..255
 *   PRIMARY: 0..255
 *   STANDBY: 0..199 (never Healthy: clients must prefer the primary)
 * EstimatedReturnTime (OPC 10000-5 §6.3.1) is published for Maintenance
 * (level 0) only; for every other level it must be 0 (unknown) and reads
 * as the null DateTime. Both are safe to call from any thread. */
typedef enum {
    GDS_NODE_STANDALONE = 0,
    GDS_NODE_PRIMARY = 1,
    GDS_NODE_STANDBY = 2
} gds_node_role;

#define GDS_SERVICE_LEVEL_MAINTENANCE 0
#define GDS_SERVICE_LEVEL_NO_DATA 1
#define GDS_SERVICE_LEVEL_DEGRADED_MIN 2
#define GDS_SERVICE_LEVEL_HEALTHY_MIN 200

/* Changes the role and the level together. GDS_EINVAL: unknown role, a
 * level outside the role's band, or a return time with a level above 0. */
GDS_MUST_CHECK gds_status gds_server_set_role(gds_server *s, gds_node_role role, UA_Byte level,
                                              UA_DateTime estimatedReturnTime);
/* Same, keeping the current role. */
GDS_MUST_CHECK gds_status gds_server_set_service_level(gds_server *s, UA_Byte level,
                                                       UA_DateTime estimatedReturnTime);
gds_node_role gds_server_role(gds_server *s);

/* The other servers of a non-transparent redundant server set, which
 * FindServers returns after this server, each with its own DiscoveryUrls
 * (OPC 10000-4 §6.6.2.4.5.1; the serverUris filter of §5.5.2.2 applies to
 * them; UASM ask A15). Replaces the list atomically; n == 0 clears it.
 * Each needs an ApplicationUri other than this server's, a server
 * ApplicationType and at least one DiscoveryUrl. Copied; any thread.
 * GDS_EINVAL for a bad entry or a repeated ApplicationUri, GDS_ETOOBIG
 * above GDS_MAX_PEER_SERVERS. */
#define GDS_MAX_PEER_SERVERS 16
GDS_MUST_CHECK gds_status gds_server_set_peer_servers(gds_server *s,
                                                      const UA_ApplicationDescription *peers,
                                                      size_t n);

/* ---- plugin privileges (UASM ask A6, issue #17) ----
 * Adds a privilege provider (gds_plugin.h); the struct is copied, ctx is
 * borrowed. Call before gds_server_run. GDS_EINVAL for another ABI major
 * or a missing grant; GDS_ETOOBIG above 8 providers. */
GDS_MUST_CHECK gds_status gds_server_add_privilege_provider(gds_server *s,
                                                            const gds_privilege_provider *p);

/* ---- the GDS's own certificate ----
 * Exchanges the application instance certificate and its private key (both
 * DER, the key RSA) while the server runs. cert has the form of
 * gds_server_config.ownCert: CA certificates may follow the certificate, and
 * what is sent after the new one is taken from them or else from this GDS's
 * CA. A certificate of another CA whose certificates do not follow it is sent
 * alone, with a line on stderr. Every SecurityPolicy takes the new
 * pair, and the SecureChannels that use the old one are closed (OPC 10000-12
 * §7.10.9), so each client has to connect again. The pair is copied.
 * The exchange runs on the server's thread and the caller waits up to 10 s:
 * call this from any thread except that one. A call with the pair that is in
 * place closes no SecureChannel; the CA certificates are taken all the same.
 * GDS_EINVAL: not DER, not RSA, the key is not the certificate's or what
 * follows the certificate is not its CA chain (nothing changed); GDS_ESTATE: an embedding program's user list is being changed,
 * try again; GDS_EREMOTE: the 10 s are over or the server does not run (the
 * exchange may still happen), or an earlier exchange still waits for the
 * server's thread (nothing is queued); GDS_ENOMEM; GDS_EIO: it failed, with
 * a line on stderr. Some SecurityPolicies may then hold the new pair already;
 * calling again with the same pair finishes the exchange. */
GDS_MUST_CHECK gds_status gds_server_set_own_cert(gds_server *s, const gds_buf *cert,
                                                  const gds_buf *key);

/* A certificate for the server itself from its own CA, for a caller that drops its key when
 * the call fails. rec is the server's own record as it has to be; its applicationId is
 * ignored. When no record has rec's ApplicationUri it is registered as by
 * gds_server_register_application. When one has, only its DiscoveryUrls are compared: if they
 * differ from rec's they are set to rec's (the certificate names their hosts), and an
 * ApplicationRegistrationChangedAuditEventType event is written as for UpdateApplication.
 * Then csr is signed as by gds_server_sign_request, with the DefaultApplicationGroup and its
 * RsaSha256ApplicationCertificateType, with one difference: a request that is not signed
 * within timeoutMs is set to Failed, so it is never signed later (GDS_EREMOTE). *cert: the
 * certificate; clear it with UA_ByteString_clear. Other results as gds_server_sign_request. */
GDS_MUST_CHECK gds_status gds_server_sign_own_cert(gds_server *s, const char *actor,
                                                   const UA_ApplicationRecordDataType *rec,
                                                   const UA_ByteString *csr, uint32_t timeoutMs,
                                                   UA_ByteString *cert);

/* The underlying open62541 server (tests). Two callbacks of its configuration
 * are OpenGDS's own: serviceNotificationCallback and
 * secureChannelNotificationCallback count the sign-ins that the library
 * refuses itself and give every Session the Endpoint URL of its SecureChannel
 * (gds_access.c). A program that sets one of them must call the function it
 * found there, or that counting stops and every Role with an Endpoints list is
 * granted to nobody; the library's globalNotificationCallback is free. */
UA_Server *gds_server_ua(gds_server *s);

#endif
