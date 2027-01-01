/* OpenGDS libgdsclient - secure sessions to a GDS or to a push-managed
 * Server (OpenGDS plan, push_session.c; used by the push engine and gdsadm).
 * SPDX-License-Identifier: MPL-2.0
 *
 * A session is SignAndEncrypt with the strongest non-deprecated
 * SecurityPolicy the Server offers that our certificate can use (12 §7.4:
 * push management requires an encrypted channel; §7.3 the same for pull).
 * The Server certificate is checked against an explicit trust list: no trust
 * on first use (docs/architecture.md, "Secure by default").
 *
 * Before the SecureChannel is opened, on every connect and reconnect, the
 * certificate also has to name the Server (OPC 10000-4 §6.1.3 Table 100):
 * the host of endpointUrl ("Host Name": Bad_CertificateHostNameInvalid) and
 * the ApplicationUri, serverUri or else the one of the selected endpoint
 * ("URI": Bad_CertificateUriInvalid, never suppressed). The caller says in
 * hostCheck what a wrong host name does. There is no default: a zeroed field
 * is Bad_InvalidArgument, so that a program that uses this library chooses
 * knowingly.
 *
 * Identity (12 §7.7.2, Connect step): the ApplicationInstance Certificate
 * with an Anonymous token, an X509IdentityToken of the same certificate, or
 * a user name and password (an administrator, 12 §7.4).
 *
 * Reverse Connect (OPC 10000-6 §7.1.3, Table 78): for a Server
 * behind a firewall that opens connections to the Client. The session then
 * listens on reversePort for the Server's ReverseHello and runs over the
 * connection the Server opened. Two connections are used: the first is the
 * discovery channel (GetEndpoints, SecurityPolicy None), the second the
 * SignAndEncrypt channel of the session; a Server retries its connection
 * after the first one closes. The endpoint is chosen by the Server's
 * SecurityLevel among the endpoints we accept (open62541 chooses it on the
 * reverse connection), and a policy gdsc_policy_rank refuses still fails.
 * The same checks as for a direct connection follow: the Server certificate
 * against the trust list, and serverUri, which is required here because a
 * listening socket takes any caller. No URL is used to connect, so there is
 * no host name to compare: hostCheck is GDSC_HOST_NONE.
 *
 * Every call of this library that makes a client keeps OpenSSL from asking for
 * a pass phrase at the terminal from then on (common/no_prompt.h). */
#ifndef OPENGDS_CLIENT_GDSC_SESSION_H
#define OPENGDS_CLIENT_GDSC_SESSION_H

#include <open62541/client.h>

#include "common/buf.h"
#include "common/compiler.h"

typedef enum {
    /* Anonymous UserIdentityToken: the SecureChannel's ApplicationInstance
     * Certificate carries the role (Annex G.3) */
    GDSC_IDENTITY_APP_CERT = 0,
    /* X509IdentityToken: identityCert and identityKey below, or else the
     * same certificate and key as the SecureChannel */
    GDSC_IDENTITY_X509 = 1,
    /* UserNameIdentityToken (userName, password below) */
    GDSC_IDENTITY_USERNAME = 2
} gdsc_identity;

/* What to do when the Server certificate does not name the host of the URL
 * used to connect (OPC 10000-4 §6.1.3 Table 100, "Host Name") */
typedef enum {
    GDSC_HOST_UNSET = 0, /* refused: the caller has to choose */
    GDSC_HOST_ENFORCE,   /* Bad_CertificateHostNameInvalid */
    /* Connect all the same; hostMismatch says so, and the caller has to
     * report it ("Suppressed validation errors are always reported via
     * auditing"). Only at the request of a user who may do that */
    GDSC_HOST_SUPPRESS,
    /* As ENFORCE, for a URL that came from an LDS-ME: the 'local' top level
     * domain does not count (OPC 10000-12 §5.3.5) */
    GDSC_HOST_ENFORCE_LOCAL,
    GDSC_HOST_NONE /* Reverse Connect only */
} gdsc_host_check;

typedef struct {
    const char *endpointUrl;    /* opc.tcp://host:port of the managed Server */
    const char *serverUri;      /* expected ApplicationUri of the Server; NULL = no check */
    const char *applicationUri; /* our own ApplicationUri; NULL = from cert's SAN URI */
    const gds_buf *cert;        /* our ApplicationInstance Certificate (DER) */
    const gds_buf *key;         /* its private key (DER) */
    const gds_buf *trust;       /* certificates that may vouch for the Server: CA, or its pinned certificate */
    size_t trustN;              /* at least 1: see gdsc_session_open */
    const gds_buf *crls;
    size_t crlN;
    gdsc_identity identity;
    /* GDSC_IDENTITY_X509 only, both or neither: a user certificate (DER)
     * and its private key (DER) for the X509IdentityToken (OPC 10000-4
     * §7.41.5), e.g. one an administrator maps to SecurityAdmin on the
     * managed Server, apart from the ApplicationInstance Certificate */
    const gds_buf *identityCert;
    const gds_buf *identityKey;
    const char *userName;    /* GDSC_IDENTITY_USERNAME only */
    const gds_buf *password; /* GDSC_IDENTITY_USERNAME only; no NUL bytes */
    UA_UInt32 timeoutMs; /* per request; 0 = 10 s */
    /* Reverse Connect: 0 = connect to endpointUrl. Otherwise listen on this
     * TCP port (on reverseHost, NULL = every interface) and wait up to
     * reverseWaitMs (0 = 60 s) for each connection from the Server */
    UA_UInt16 reversePort;
    const char *reverseHost;
    UA_UInt32 reverseWaitMs;
    /* Issuer (CA) certificates that only complete the Server's chain and
     * vouch for nothing (OPC 10000-12 §7.8.2.1 IssuerCertificates; chain
     * building per OPC 10000-4 §6.1.3), e.g. with a pinned Server
     * certificate issued by a CA that is not trusted itself */
    const gds_buf *issuers;
    size_t issuerN;
    gdsc_host_check hostCheck;
    /* Where a suppressed mismatch is reported: that of the open here, and one
     * on a later SecureChannel (a reconnect) as one line on the client's
     * logger, standard error, once per session.
     * NULL, or zeroed by the caller: gdsc_session_open puts the Server's
     * certificate here when it does not name the host of endpointUrl, whether
     * it was refused for that or not. The name is compared only after the
     * certificate has passed the trust checks: an untrusted certificate leaves
     * this empty. gds_buf_free it */
    gds_buf *hostMismatch;
} gdsc_session_cfg;

typedef struct gdsc_session gdsc_session;

/* The URI SubjectAltName of a DER certificate (the ApplicationUri, OPC
 * 10000-6 §6.2.2), NUL-terminated into out. */
GDS_MUST_CHECK gds_status gdsc_cert_uri(const gds_buf *certDer, char *out, size_t outLen);

/* Rank of a SecurityPolicy URI for push: higher is stronger; 0 = refused
 * (None, deprecated Basic128Rsa15 and Basic256, unknown). */
int gdsc_policy_rank(const UA_String *policyUri);

/* The CertificateType whose certificate an endpoint with this
 * SecurityPolicy presents (12 §7.8.4.8 - §7.8.4.16); NULL NodeId for None
 * and unknown policies. */
UA_NodeId gdsc_policy_cert_type(const UA_String *policyUri);

/* Pick the SignAndEncrypt endpoint with the highest-ranked policy among
 * those `usable` names (the policies our certificate supports) that offers
 * the UserTokenType the identity needs (Anonymous, Certificate or UserName, OPC
 * 10000-4 §7.41). Returns Bad_SecurityPolicyRejected if no endpoint has a
 * usable policy, Bad_IdentityTokenInvalid if none of those offers the token.
 * Pure: no I/O. */
GDS_MUST_CHECK UA_StatusCode gdsc_select_endpoint(const UA_EndpointDescription *eps, size_t n,
                                                  const UA_String *usable, size_t usableN,
                                                  gdsc_identity identity, size_t *idx);

/* The comparison of the "Host Name" step for endpointUrl and a certificate
 * (DER, the leaf first). false also for a URL without a host that can be
 * read. localDomain: the URL came from an LDS-ME (GDSC_HOST_ENFORCE_LOCAL) */
GDS_MUST_CHECK bool gdsc_cert_names_host(const gds_buf *certDer, const char *endpointUrl,
                                         bool localDomain);

/* Opens one SecureChannel to ep (an endpoint GetEndpoints gave for
 * endpointUrl) with our certificate, without a session, and returns the
 * SenderCertificate of the server's OpenSecureChannel answer: the server's
 * certificate, followed by the CA certificates it appended (OPC 10000-6
 * §6.7.2.3). Nothing is trusted by this: the caller shows and checks the
 * result. Blocks up to timeoutMs (0 = 10 s); any thread. Not Good: *out is
 * empty. */
GDS_MUST_CHECK UA_StatusCode gdsc_fetch_server_chain(const char *endpointUrl,
                                                     const UA_EndpointDescription *ep,
                                                     const gds_buf *cert, const gds_buf *key,
                                                     UA_UInt32 timeoutMs, gds_buf *out);

/* For a client that asks for the discovery services only (GetEndpoints,
 * FindServers), after UA_ClientConfig_setDefault: names the channel without
 * security. A Server need not list an endpoint without security; the
 * library's client would then choose none and give up before it sends the
 * request (docs/upstream/17-client-getendpoints-without-none.md). */
GDS_MUST_CHECK UA_StatusCode gdsc_discovery_config(UA_ClientConfig *cc);

/* GetEndpoints, select, check the Server's ApplicationUri, connect and
 * activate the session. *out is freed with gdsc_session_close. An empty trust
 * list (trustN 0) is Bad_CertificateUntrusted before any connection is made:
 * no Server can be trusted then, and issuers alone vouch for nothing. */
GDS_MUST_CHECK UA_StatusCode gdsc_session_open(const gdsc_session_cfg *cfg, gdsc_session **out);
UA_Client *gdsc_session_client(gdsc_session *s);
/* The client of an open session, for a caller that keeps only that: s is
 * freed, and the client keeps the checks until UA_Client_delete */
UA_Client *gdsc_session_release(gdsc_session *s);
/* SecurityPolicy URI of the open channel (borrowed) */
const UA_String *gdsc_session_policy(const gdsc_session *s);
/* The Server certificate the SecureChannel was opened with, as the client
 * verified it, without CA certificates that followed it (DER, a copy; free
 * with gds_buf_free). GDS_ENOTFOUND if none was seen. */
GDS_MUST_CHECK gds_status gdsc_session_server_cert(const gdsc_session *s, gds_buf *out);
/* The Server's ApplicationDescription from the selected endpoint (copied
 * into out; UA_ApplicationDescription_clear it) */
GDS_MUST_CHECK UA_StatusCode gdsc_session_server_description(gdsc_session *s,
                                                             UA_ApplicationDescription *out);
void gdsc_session_close(gdsc_session *s);
/* After the Server closed the SecureChannel (OPC 10000-12 §7.10.9): one small
 * Read, so that the library dials again and activates the same Session; then
 * gdsc_session_close sends CloseSession. The Server's endpoints are asked for
 * again, so a new Server certificate is checked as on any connect. Good when
 * the Session is activated again. One attempt, bounded by the client's
 * timeouts; the channel stays as it is when a Read over it still answers.
 * Bad_NotConnected over Reverse Connect, where only the Server can open a
 * connection. */
UA_StatusCode gdsc_session_rejoin(gdsc_session *s);

/* Every reference that d asks for, in parts of at most 1,000 so that an
 * answer stays within our message limit (common/limits.h): Browse, then
 * BrowseNext with the continuation point (OPC 10000-4 §5.9). More than 10,000
 * is Bad_EncodingLimitsExceeded; a continuation point that is not followed to
 * the end is released. The caller clears *out. */
GDS_MUST_CHECK UA_StatusCode gdsc_browse_all(UA_Client *c, const UA_BrowseDescription *d,
                                             UA_BrowseResult *out);

/* Every reference that d asks for, in parts of at most 1,000 so that an
 * answer stays within our message limit (common/limits.h): Browse, then
 * BrowseNext with the continuation point (OPC 10000-4 §5.9). More than 10,000
 * is Bad_EncodingLimitsExceeded; a continuation point that is not followed to
 * the end is released. The caller clears *out. */
GDS_MUST_CHECK UA_StatusCode gdsc_browse_all(UA_Client *c, const UA_BrowseDescription *d,
                                             UA_BrowseResult *out);

/* After ApplyChanges: the Server's SignAndEncrypt endpoints whose
 * SecurityPolicy uses `certType` present `cert` as their leaf certificate.
 * UpdateCertificate replaces only that CertificateType's certificate
 * (12 §7.8.4), so endpoints of other types keep theirs. 12 §7.7.2:
 * ApplyChanges may close the endpoints, so this uses a fresh discovery
 * connection, retried until timeoutMs passes. */
GDS_MUST_CHECK UA_StatusCode gdsc_wait_presents(const char *endpointUrl, const UA_NodeId *certType,
                                                const gds_buf *cert, UA_UInt32 timeoutMs);

#endif
