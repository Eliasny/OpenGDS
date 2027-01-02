/* OpenGDS libgdsclient - secure sessions to a GDS or a push-managed Server.
 * SPDX-License-Identifier: MPL-2.0 */
#include "gdsc_session.h"

#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/plugin/certificategroup.h>
#include <openssl/crypto.h>
#include <openssl/x509v3.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "common/der_first.h"
#include "common/limits.h"
#include "common/no_prompt.h"
#include "common/url_host.h"
#include "gdsc_log.h"
#include "common/ua_limits.h"
#include "common/banned.h"

#define DEFAULT_TIMEOUT_MS 10000u
#define DEFAULT_REVERSE_WAIT_MS 60000u
#define POLICY_PREFIX "http://opcfoundation.org/UA/SecurityPolicy#"

/* The Server certificate as the client verified it on the SecureChannel.
 * open62541 1.5 checks the chain and leaves the rest to its caller: neither
 * the host name nor the ApplicationUri is compared (OPC 10000-4 §6.1.3 Table
 * 100; docs/upstream/05-client-server-applicationuri.md). So the session
 * wraps the client's CertificateGroup. Its verifyCertificate runs before the
 * OpenSecureChannel request of every connect and reconnect, so nothing has
 * been sent to a Server that is refused there. Owned by the client config:
 * freed by its clear. */
typedef struct {
    UA_CertificateGroup inner;
    UA_ByteString seen;
    char host[GDS_MAX_HOST + 1]; /* "": no host name to compare */
    bool enforceHost, localDomain, hostMismatch;
    UA_String uri; /* expected ApplicationUri; empty: not known yet */
    bool hold;     /* Reverse Connect: see reverse_round */
    UA_StatusCode verdict;
    UA_Client *opened; /* set once gdsc_session_open has succeeded */
    bool said;
    /* gdsc_fetch_server_chain: the one certificate that is accepted
     * (borrowed), the SenderCertificate of the OpenSecureChannel answer, and
     * the policy's own comparison, which tap_compare calls */
    UA_ByteString pin, sender;
    UA_StatusCode (*compare)(const UA_SecurityPolicy *p, const void *channel,
                             const UA_ByteString *certificate);
} cert_tap;

struct gdsc_session {
    UA_Client *client;
    cert_tap *tap; /* borrowed from the client config */
    UA_String policy;
};

/* Strongest first. ECC policies need an ECC certificate; the usable list
 * from our own client configuration filters them out for an RSA one.
 * Refused: None, and the deprecated Basic128Rsa15 and Basic256 (OPC 10000-7
 * security policy facets; Auditor SRV-SEC-08). */
static const struct {
    const char *name;
    int rank;
} policyRanks[] = {
    {"ECC_nistP384", 70},
    {"ECC_brainpoolP384r1", 65},
    {"ECC_nistP256", 60},
    {"ECC_brainpoolP256r1", 55},
    {"Aes256_Sha256_RsaPss", 40},
    {"Basic256Sha256", 30},
    {"Aes128_Sha256_RsaOaep", 20},
};

int gdsc_policy_rank(const UA_String *policyUri) {
    const size_t pl = sizeof(POLICY_PREFIX) - 1;
    if(!policyUri || policyUri->length <= pl ||
       memcmp(policyUri->data, POLICY_PREFIX, pl) != 0)
        return 0;
    const UA_Byte *name = policyUri->data + pl;
    size_t nameLen = policyUri->length - pl;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(policyRanks); i++) {
        if(strlen(policyRanks[i].name) == nameLen &&
           memcmp(policyRanks[i].name, name, nameLen) == 0)
            return policyRanks[i].rank;
    }
    return 0;
}

static const struct {
    const char *name;
    UA_UInt32 type;
} policyTypes[] = {
    /* 12 §7.8.4.8 */
    {"Basic128Rsa15", UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE},
    {"Basic256", UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE},
    /* 12 §7.8.4.9, and the RSA policies of OPC 10000-7 built on it */
    {"Basic256Sha256", UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE},
    {"Aes128_Sha256_RsaOaep", UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE},
    {"Aes256_Sha256_RsaPss", UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE},
    /* 12 §7.8.4.11 - §7.8.4.16 */
    {"ECC_nistP256", UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE},
    {"ECC_nistP384", UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE},
    {"ECC_brainpoolP256r1", UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE},
    {"ECC_brainpoolP384r1", UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE},
    {"ECC_curve25519", UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE},
    {"ECC_curve448", UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE},
};

UA_NodeId gdsc_policy_cert_type(const UA_String *policyUri) {
    const size_t pl = sizeof(POLICY_PREFIX) - 1;
    if(!policyUri || policyUri->length <= pl ||
       memcmp(policyUri->data, POLICY_PREFIX, pl) != 0)
        return UA_NODEID_NULL;
    const UA_Byte *name = policyUri->data + pl;
    size_t nameLen = policyUri->length - pl;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(policyTypes); i++) {
        if(strlen(policyTypes[i].name) == nameLen &&
           memcmp(policyTypes[i].name, name, nameLen) == 0)
            return UA_NODEID_NUMERIC(0, policyTypes[i].type);
    }
    return UA_NODEID_NULL;
}

static bool is_usable(const UA_String *policy, const UA_String *usable, size_t usableN) {
    for(size_t i = 0; i < usableN; i++)
        if(UA_String_equal(policy, &usable[i]))
            return true;
    return false;
}

static bool offers_token(const UA_EndpointDescription *e, gdsc_identity identity) {
    UA_UserTokenType want = UA_USERTOKENTYPE_ANONYMOUS;
    switch(identity) {
    case GDSC_IDENTITY_APP_CERT: want = UA_USERTOKENTYPE_ANONYMOUS; break;
    case GDSC_IDENTITY_X509: want = UA_USERTOKENTYPE_CERTIFICATE; break;
    case GDSC_IDENTITY_USERNAME: want = UA_USERTOKENTYPE_USERNAME; break;
    }
    for(size_t i = 0; i < e->userIdentityTokensSize; i++)
        if(e->userIdentityTokens[i].tokenType == want)
            return true;
    return false;
}

UA_StatusCode gdsc_select_endpoint(const UA_EndpointDescription *eps, size_t n,
                                   const UA_String *usable, size_t usableN,
                                   gdsc_identity identity, size_t *idx) {
    int best = 0;
    bool anyPolicy = false;
    for(size_t i = 0; i < n; i++) {
        const UA_EndpointDescription *e = &eps[i];
        if(e->securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT ||
           e->serverCertificate.length == 0 ||
           e->serverCertificate.length > GDS_MAX_CERT_SIZE * GDS_MAX_CHAIN_LEN)
            continue;
        int rank = gdsc_policy_rank(&e->securityPolicyUri);
        if(rank == 0 || !is_usable(&e->securityPolicyUri, usable, usableN))
            continue;
        anyPolicy = true;
        if(rank > best && offers_token(e, identity)) {
            best = rank;
            *idx = i;
        }
    }
    if(best > 0)
        return UA_STATUSCODE_GOOD;
    return anyPolicy ? UA_STATUSCODE_BADIDENTITYTOKENINVALID
                     : UA_STATUSCODE_BADSECURITYPOLICYREJECTED;
}

static UA_ByteString *borrow_list(const gds_buf *items, size_t n) {
    UA_ByteString *l = calloc(n ? n : 1, sizeof(UA_ByteString));
    if(!l)
        return NULL;
    for(size_t i = 0; i < n; i++) {
        l[i].data = items[i].data;
        l[i].length = items[i].len;
    }
    return l;
}

/* open62541 takes C strings; the copy is wiped after it copied them */
static UA_StatusCode config_username(UA_ClientConfig *cfg, const char *user,
                                     const gds_buf *pw) {
    if(!user || !pw || !pw->data || pw->len == 0 || pw->len > GDS_MAX_STRING ||
       memchr(pw->data, '\0', pw->len))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    char *tmp = malloc(pw->len + 1);
    if(!tmp)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    memcpy(tmp, pw->data, pw->len);
    tmp[pw->len] = '\0';
    UA_StatusCode r = UA_ClientConfig_setAuthenticationUsername(cfg, user, tmp);
    OPENSSL_cleanse(tmp, pw->len + 1);
    free(tmp);
    return r;
}

static UA_StatusCode config_identity(UA_ClientConfig *cfg, const gdsc_session_cfg *pc) {
    if((pc->identityCert != NULL) != (pc->identityKey != NULL) ||
       (pc->identityCert && pc->identity != GDSC_IDENTITY_X509))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const gds_buf *ic = pc->identityCert ? pc->identityCert : pc->cert;
    const gds_buf *ik = pc->identityKey ? pc->identityKey : pc->key;
    UA_ByteString uc = {ic->len, ic->data}, uk = {ik->len, ik->data};
    switch(pc->identity) {
    case GDSC_IDENTITY_APP_CERT:
        return UA_STATUSCODE_GOOD; /* Anonymous token is the default */
    case GDSC_IDENTITY_X509:
        return UA_ClientConfig_setAuthenticationCert(cfg, uc, uk);
    case GDSC_IDENTITY_USERNAME:
        return config_username(cfg, pc->userName, pc->password);
    }
    return UA_STATUSCODE_BADINVALIDARGUMENT;
}

static cert_tap *tap_of(UA_CertificateGroup *cg) {
    return (cert_tap *)cg->context;
}

/* Table 100's "Host Name" and "URI" steps, after the chain */
static UA_StatusCode check_names(cert_tap *t, const UA_ByteString *cert) {
    if(t->host[0] &&
       !gds_cert_names_host(cert->data, cert->length, t->host, t->localDomain)) {
        t->hostMismatch = true;
        if(t->enforceHost)
            return UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID;
        /* a later SecureChannel: the open's caller cannot be told */
        if(t->opened && !t->said) {
            t->said = true;
            UA_LOG_ERROR(UA_Client_getConfig(t->opened)->logging, UA_LOGCATEGORY_SECURECHANNEL,
                         "The Server certificate does not name the host %s; let pass, as the "
                         "host name check is suppressed", t->host);
        }
    }
    if(t->uri.length &&
       UA_CertificateUtils_verifyApplicationUri(cert, &t->uri) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADCERTIFICATEURIINVALID;
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode tap_verify(UA_CertificateGroup *cg, const UA_ByteString *cert) {
    cert_tap *t = tap_of(cg);
    if(t->pin.length)
        return UA_ByteString_equal(cert, &t->pin) ? UA_STATUSCODE_GOOD
                                                  : UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
    UA_ByteString_clear(&t->seen);
    UA_StatusCode r = UA_ByteString_copy(cert, &t->seen);
    if(r == UA_STATUSCODE_GOOD)
        r = t->inner.verifyCertificate(&t->inner, cert);
    if(r == UA_STATUSCODE_GOOD)
        r = check_names(t, cert);
    t->verdict = r;
    return t->hold ? UA_STATUSCODE_GOOD : r;
}

static UA_StatusCode tap_get_trust(UA_CertificateGroup *cg, UA_TrustListDataType *tl) {
    cert_tap *t = tap_of(cg);
    return t->inner.getTrustList ? t->inner.getTrustList(&t->inner, tl)
                                 : UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode tap_set_trust(UA_CertificateGroup *cg, const UA_TrustListDataType *tl) {
    cert_tap *t = tap_of(cg);
    return t->inner.setTrustList ? t->inner.setTrustList(&t->inner, tl)
                                 : UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode tap_add_trust(UA_CertificateGroup *cg, const UA_TrustListDataType *tl) {
    cert_tap *t = tap_of(cg);
    return t->inner.addToTrustList ? t->inner.addToTrustList(&t->inner, tl)
                                   : UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode tap_remove_trust(UA_CertificateGroup *cg, const UA_TrustListDataType *tl) {
    cert_tap *t = tap_of(cg);
    return t->inner.removeFromTrustList ? t->inner.removeFromTrustList(&t->inner, tl)
                                        : UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode tap_rejected(UA_CertificateGroup *cg, UA_ByteString **l, size_t *n) {
    cert_tap *t = tap_of(cg);
    return t->inner.getRejectedList ? t->inner.getRejectedList(&t->inner, l, n)
                                    : UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode tap_crls(UA_CertificateGroup *cg, const UA_ByteString *cert,
                              const UA_Boolean isTrusted, UA_ByteString **crls, size_t *n) {
    cert_tap *t = tap_of(cg);
    return t->inner.getCertificateCrls
               ? t->inner.getCertificateCrls(&t->inner, cert, isTrusted, crls, n)
               : UA_STATUSCODE_BADNOTSUPPORTED;
}

static void tap_clear(UA_CertificateGroup *cg) {
    cert_tap *t = tap_of(cg);
    if(!t)
        return;
    if(t->inner.clear)
        t->inner.clear(&t->inner);
    UA_ByteString_clear(&t->seen);
    UA_ByteString_clear(&t->sender);
    UA_String_clear(&t->uri);
    free(t);
    cg->context = NULL;
}

/* Wrap cg (already set up) so that the verified certificate is recorded */
static cert_tap *tap_install(UA_CertificateGroup *cg) {
    if(!cg->verifyCertificate)
        return NULL;
    cert_tap *t = calloc(1, sizeof(*t));
    if(!t)
        return NULL;
    t->inner = *cg;
    cg->context = t;
    cg->getTrustList = tap_get_trust;
    cg->setTrustList = tap_set_trust;
    cg->addToTrustList = tap_add_trust;
    cg->removeFromTrustList = tap_remove_trust;
    cg->getRejectedList = tap_rejected;
    cg->getCertificateCrls = tap_crls;
    cg->verifyCertificate = tap_verify;
    cg->clear = tap_clear;
    return t;
}

/* Issuer certificates complete chains and vouch for nothing */
static UA_StatusCode add_issuers(UA_CertificateGroup *cg, const gds_buf *is, size_t n) {
    if(!cg->addToTrustList)
        return UA_STATUSCODE_BADNOTSUPPORTED;
    UA_ByteString *il = borrow_list(is, n);
    if(!il)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_ISSUERCERTIFICATES;
    tl.issuerCertificates = il;
    tl.issuerCertificatesSize = n;
    UA_StatusCode r = cg->addToTrustList(cg, &tl);
    free(il);
    return r;
}

/* Client with our certificate, the explicit trust list and SignAndEncrypt */
static UA_Client *client_new(const gdsc_session_cfg *pc, cert_tap **tap) {
    gds_no_prompt();
    char uriBuf[GDS_MAX_APPLICATION_URI];
    const char *appUri = pc->applicationUri;
    if(!appUri) {
        if(gdsc_cert_uri(pc->cert, uriBuf, sizeof(uriBuf)) != GDS_OK)
            return NULL;
        appUri = uriBuf;
    }
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    /* Errors only: every failure is returned as a status code, and the
     * warnings for ECC policies an RSA certificate cannot use are noise */
    cfg.logging = gdsc_log_stderr();
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_ByteString *tl = borrow_list(pc->trust, pc->trustN);
    UA_ByteString *rl = borrow_list(pc->crls, pc->crlN);
    UA_StatusCode r = UA_STATUSCODE_BADOUTOFMEMORY;
    if(tl && rl) {
        UA_ByteString uc = {pc->cert->len, pc->cert->data}, uk = {pc->key->len, pc->key->data};
        r = UA_ClientConfig_setDefaultEncryption(&cfg, uc, uk, tl, pc->trustN, rl, pc->crlN);
    }
    free(tl);
    free(rl);
    if(r == UA_STATUSCODE_GOOD && pc->issuerN)
        r = add_issuers(&cfg.certificateVerification, pc->issuers, pc->issuerN);
    if(r == UA_STATUSCODE_GOOD)
        r = config_identity(&cfg, pc);
    if(r == UA_STATUSCODE_GOOD && !(*tap = tap_install(&cfg.certificateVerification)))
        r = UA_STATUSCODE_BADOUTOFMEMORY;
    if(r == UA_STATUSCODE_GOOD) {
        cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        cfg.timeout = pc->timeoutMs ? pc->timeoutMs : DEFAULT_TIMEOUT_MS;
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(appUri);
        if(!cfg.clientDescription.applicationUri.data)
            r = UA_STATUSCODE_BADOUTOFMEMORY;
    }
    if(r != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    gds_ua_limits_client(&cfg);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

static UA_UInt64 now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (UA_UInt64)t.tv_sec * 1000u + (UA_UInt64)t.tv_nsec / 1000000u;
}

/* ---- the server's CA certificates, read before trust ---- */

/* The tap of the fetch that runs on this thread: the library calls the
 * policy's member on the calling thread and gives it no context of ours */
static _Thread_local cert_tap *fetchTap;

/* Keeps the SenderCertificate as received; its signature is checked next */
static UA_StatusCode tap_compare(const UA_SecurityPolicy *p, const void *channel,
                                 const UA_ByteString *certificate) {
    cert_tap *t = fetchTap;
    if(!t)
        return UA_STATUSCODE_BADINTERNALERROR;
    if(certificate->length > GDS_MAX_CERT_SIZE * GDS_MAX_CHAIN_LEN)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    UA_ByteString_clear(&t->sender);
    UA_StatusCode r = UA_ByteString_copy(certificate, &t->sender);
    return r == UA_STATUSCODE_GOOD ? t->compare(p, channel, certificate) : r;
}

/* The client uses ep as it is, with leaf as its certificate, and dials only url */
static UA_StatusCode fetch_config(UA_Client *c, cert_tap *t, const char *url,
                                  const UA_EndpointDescription *ep, const gds_buf *leaf) {
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    UA_EndpointDescription_clear(&cc->endpoint);
    UA_StatusCode r = UA_EndpointDescription_copy(ep, &cc->endpoint);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const UA_ByteString own = {leaf->len, leaf->data};
    const UA_String dial = UA_STRING((char *)(uintptr_t)url);
    UA_ByteString_clear(&cc->endpoint.serverCertificate);
    UA_String_clear(&cc->endpoint.endpointUrl);
    r = UA_ByteString_copy(&own, &cc->endpoint.serverCertificate);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&dial, &cc->endpoint.endpointUrl);
    cc->noReconnect = true;
    t->pin = own; /* exactly this certificate, also one of a CA we lack */
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < cc->securityPoliciesSize; i++) {
        UA_SecurityPolicy *p = &cc->securityPolicies[i];
        if(UA_String_equal(&p->policyUri, &ep->securityPolicyUri)) {
            t->compare = p->compareCertificate;
            p->compareCertificate = tap_compare;
            return UA_STATUSCODE_GOOD;
        }
    }
    return r == UA_STATUSCODE_GOOD ? UA_STATUSCODE_BADSECURITYPOLICYREJECTED : r;
}

/* Opens the SecureChannel, and no session */
static UA_StatusCode fetch_open(UA_Client *c, const char *url, UA_UInt32 timeoutMs) {
    const UA_UInt64 deadline = now_ms() + (timeoutMs ? timeoutMs : DEFAULT_TIMEOUT_MS);
    UA_StatusCode r = UA_Client_connectSecureChannelAsync(c, url);
    while(r == UA_STATUSCODE_GOOD) {
        (void)UA_Client_run_iterate(c, 50);
        UA_SecureChannelState cs;
        UA_SessionState ss;
        UA_Client_getState(c, &cs, &ss, &r);
        if(r != UA_STATUSCODE_GOOD || cs == UA_SECURECHANNELSTATE_OPEN)
            break;
        if(now_ms() >= deadline)
            r = UA_STATUSCODE_BADTIMEOUT;
    }
    return r;
}

/* The answer, if it begins with the certificate that was asked for */
static UA_StatusCode fetch_result(const cert_tap *t, gds_buf *out) {
    if(t->sender.length < t->pin.length ||
       memcmp(t->sender.data, t->pin.data, t->pin.length) != 0)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    return gds_buf_dup(t->sender.data, t->sender.length, out) == GDS_OK
               ? UA_STATUSCODE_GOOD
               : UA_STATUSCODE_BADOUTOFMEMORY;
}

UA_StatusCode gdsc_fetch_server_chain(const char *endpointUrl, const UA_EndpointDescription *ep,
                                      const gds_buf *cert, const gds_buf *key,
                                      UA_UInt32 timeoutMs, gds_buf *out) {
    if(!out)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    *out = (gds_buf){0};
    if(!endpointUrl || !ep || !cert || !cert->data || !key || !key->data ||
       ep->securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT ||
       gdsc_policy_rank(&ep->securityPolicyUri) == 0 ||
       ep->serverCertificate.length > GDS_MAX_CERT_SIZE * GDS_MAX_CHAIN_LEN)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const gds_buf leaf = {ep->serverCertificate.data,
                          gds_der_first_len(ep->serverCertificate.data,
                                            ep->serverCertificate.length)};
    if(leaf.len == 0)
        return UA_STATUSCODE_BADCERTIFICATEINVALID;
    gdsc_session_cfg pc;
    memset(&pc, 0, sizeof(pc));
    pc.endpointUrl = endpointUrl;
    pc.cert = cert;
    pc.key = key;
    pc.trust = &leaf;
    pc.trustN = 1;
    pc.identity = GDSC_IDENTITY_APP_CERT;
    pc.timeoutMs = timeoutMs;
    cert_tap *tap = NULL;
    UA_Client *c = client_new(&pc, &tap);
    if(!c)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = fetch_config(c, tap, endpointUrl, ep, &leaf);
    if(r == UA_STATUSCODE_GOOD) {
        fetchTap = tap;
        /* OPEN comes after the signature check of the whole answer, so what
         * was kept was sent by the holder of the certificate's key */
        r = fetch_open(c, endpointUrl, timeoutMs);
        if(r == UA_STATUSCODE_GOOD)
            r = fetch_result(tap, out);
        fetchTap = NULL;
    }
    UA_Client_disconnect(c);
    UA_Client_delete(c);
    return r;
}

gds_status gdsc_cert_uri(const gds_buf *certDer, char *out, size_t outLen) {
    if(!certDer || !certDer->data || certDer->len > GDS_MAX_CERT_SIZE || outLen == 0)
        return GDS_EINVAL;
    out[0] = '\0';
    const unsigned char *p = certDer->data;
    X509 *x = d2i_X509(NULL, &p, (long)certDer->len);
    if(!x)
        return GDS_ECRYPTO;
    GENERAL_NAMES *names = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
    gds_status s = GDS_ENOTFOUND;
    for(int i = 0; names && s == GDS_ENOTFOUND && i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
        if(g->type != GEN_URI)
            continue;
        const unsigned char *d = ASN1_STRING_get0_data(g->d.uniformResourceIdentifier);
        int n = ASN1_STRING_length(g->d.uniformResourceIdentifier);
        if(n <= 0 || (size_t)n >= outLen || memchr(d, '\0', (size_t)n))
            s = GDS_ETOOBIG;
        else {
            memcpy(out, d, (size_t)n);
            out[n] = '\0';
            s = GDS_OK;
        }
    }
    GENERAL_NAMES_free(names);
    X509_free(x);
    return s;
}

bool gdsc_cert_names_host(const gds_buf *certDer, const char *endpointUrl, bool localDomain) {
    if(!certDer || !certDer->data || !endpointUrl)
        return false;
    char host[GDS_MAX_HOST + 1];
    bool isIp = false;
    const UA_String url = UA_STRING((char *)(uintptr_t)endpointUrl);
    return gds_url_host(&url, host, sizeof(host), &isIp) == GDS_OK &&
           gds_cert_names_host(certDer->data, certDer->len, host, localDomain);
}

/* A URL is used to connect, or a Server calls: never a check left out by
 * accident */
static bool host_check_valid(const gdsc_session_cfg *pc) {
    if(pc->reversePort)
        return pc->hostCheck == GDSC_HOST_NONE;
    return pc->hostCheck == GDSC_HOST_ENFORCE || pc->hostCheck == GDSC_HOST_SUPPRESS ||
           pc->hostCheck == GDSC_HOST_ENFORCE_LOCAL;
}

static bool cfg_valid(const gdsc_session_cfg *pc) {
    return pc && host_check_valid(pc) && (pc->endpointUrl || pc->reversePort) && pc->cert && pc->cert->data && pc->key &&
           pc->key->data && (pc->reversePort == 0 || pc->serverUri) &&
           (pc->trustN == 0 || pc->trust) && (pc->crlN == 0 || pc->crls) && (pc->issuerN == 0 || pc->issuers) &&
           (!pc->applicationUri || strlen(pc->applicationUri) < GDS_MAX_APPLICATION_URI) &&
           (pc->identityCert != NULL) == (pc->identityKey != NULL) &&
           (!pc->identityCert ||
            (pc->identity == GDSC_IDENTITY_X509 && pc->identityCert->data &&
             pc->identityKey->data));
}

static bool server_uri_matches(const UA_EndpointDescription *e, const char *serverUri) {
    if(!serverUri)
        return true;
    size_t n = strlen(serverUri);
    return e->server.applicationUri.length == n &&
           memcmp(e->server.applicationUri.data, serverUri, n) == 0;
}

/* GetEndpoints over the discovery channel and choose one (no session) */
static UA_StatusCode choose_policy(UA_Client *c, const gdsc_session_cfg *pc, UA_String *policy,
                                   UA_String *uri) {
    size_t n = 0, idx = 0;
    UA_EndpointDescription *eps = NULL;
    UA_StatusCode r = UA_Client_getEndpoints(c, pc->endpointUrl, &n, &eps);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    UA_String *usable = calloc(cc->securityPoliciesSize ? cc->securityPoliciesSize : 1,
                               sizeof(UA_String));
    if(!usable)
        r = UA_STATUSCODE_BADOUTOFMEMORY;
    for(size_t i = 0; usable && i < cc->securityPoliciesSize; i++)
        usable[i] = cc->securityPolicies[i].policyUri; /* borrowed */
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_select_endpoint(eps, n, usable, cc->securityPoliciesSize, pc->identity, &idx);
    if(r == UA_STATUSCODE_GOOD && !server_uri_matches(&eps[idx], pc->serverUri))
        r = UA_STATUSCODE_BADSERVERURIINVALID;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&eps[idx].securityPolicyUri, policy);
    if(r == UA_STATUSCODE_GOOD && eps[idx].server.applicationUri.length == 0)
        r = UA_STATUSCODE_BADCERTIFICATEURIINVALID; /* nothing to compare with */
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&eps[idx].server.applicationUri, uri);
    free(usable);
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_disconnect(c);
    return r;
}

/* After connect: the Server describes itself with the expected ApplicationUri
 * (when one is configured), and the certificate it presented on the
 * SecureChannel names that ApplicationUri (4 §6.1.3 Table 100, "URI";
 * §5.7.2.1). Bad_ServerUriInvalid or Bad_CertificateUriInvalid otherwise. */
static UA_StatusCode check_server_identity(gdsc_session *s, const gdsc_session_cfg *pc) {
    UA_ApplicationDescription ad; /* borrowed from the client */
    UA_StatusCode r = UA_Client_getConnectionAttribute_scalar(
        s->client, UA_QUALIFIEDNAME(0, "serverDescription"),
        &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION], &ad);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(pc->serverUri) {
        UA_String want = UA_STRING((char *)(uintptr_t)pc->serverUri);
        if(!UA_String_equal(&want, &ad.applicationUri))
            return UA_STATUSCODE_BADSERVERURIINVALID;
    }
    if(s->tap->seen.length == 0)
        return UA_STATUSCODE_BADCERTIFICATEINVALID; /* SignAndEncrypt always verifies */
    if(ad.applicationUri.length == 0 ||
       UA_CertificateUtils_verifyApplicationUri(&s->tap->seen, &ad.applicationUri) !=
           UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADCERTIFICATEURIINVALID;
    return UA_STATUSCODE_GOOD;
}

/* ---- Reverse Connect (OPC 10000-6 §7.1.3) ---- */

/* Listen for one connection from the Server and drive the client on it until
 * the session is activated (Good), the channel closes after GetEndpoints
 * chose an encrypted endpoint (Bad_ConnectionClosed: listen again), or the
 * wait ends (Bad_Timeout). */
static UA_StatusCode listen_checked(UA_Client *c, cert_tap *tap, const gdsc_session_cfg *pc) {
    UA_String host = UA_STRING((char *)(uintptr_t)(pc->reverseHost ? pc->reverseHost : ""));
    /* On the second connection open62541 verifies the certificate inside
     * this call, and returns from a refusal there with its locks held. So the
     * verdict is only recorded here, and acted on before anything is sent */
    tap->verdict = UA_STATUSCODE_GOOD;
    tap->hold = true;
    UA_StatusCode r = UA_Client_startListeningForReverseConnect(
        c, pc->reverseHost ? &host : NULL, pc->reverseHost ? 1 : 0, pc->reversePort);
    tap->hold = false;
    if(r == UA_STATUSCODE_GOOD && tap->verdict != UA_STATUSCODE_GOOD) {
        UA_Client_disconnect(c);
        r = tap->verdict;
    }
    return r;
}

static UA_StatusCode reverse_round(UA_Client *c, cert_tap *tap, const gdsc_session_cfg *pc) {
    UA_StatusCode r = listen_checked(c, tap, pc);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const UA_UInt64 deadline =
        now_ms() + (pc->reverseWaitMs ? pc->reverseWaitMs : DEFAULT_REVERSE_WAIT_MS);
    bool connected = false;
    for(;;) {
        (void)UA_Client_run_iterate(c, 50);
        UA_SecureChannelState cs;
        UA_SessionState ss;
        UA_StatusCode st;
        UA_Client_getState(c, &cs, &ss, &st);
        if(ss == UA_SESSIONSTATE_ACTIVATED && st == UA_STATUSCODE_GOOD)
            return UA_STATUSCODE_GOOD;
        if(cs != UA_SECURECHANNELSTATE_CLOSED && cs != UA_SECURECHANNELSTATE_REVERSE_LISTENING)
            connected = true;
        /* noReconnect: the client does not dial the Server itself when the
         * channel closes; the Server opens the next connection */
        if(connected && cs == UA_SECURECHANNELSTATE_CLOSED)
            return (st == UA_STATUSCODE_GOOD || st == UA_STATUSCODE_BADNOTCONNECTED ||
                    st == UA_STATUSCODE_BADCONNECTIONCLOSED)
                       ? UA_STATUSCODE_BADCONNECTIONCLOSED
                       : st;
        if(st != UA_STATUSCODE_GOOD && connected)
            return st;
        if(now_ms() >= deadline) {
            UA_Client_disconnect(c);
            return UA_STATUSCODE_BADTIMEOUT;
        }
    }
}

static UA_StatusCode reverse_open(gdsc_session *s, const gdsc_session_cfg *pc) {
    UA_ClientConfig *cc = UA_Client_getConfig(s->client);
    cc->noReconnect = true;
    /* the first connection leaves the port in TIME_WAIT when we close it */
    cc->tcpReuseAddr = true;
    UA_ByteString_clear(&s->tap->seen);
    UA_String want = UA_STRING((char *)(uintptr_t)pc->serverUri);
    UA_StatusCode r = UA_String_copy(&want, &s->tap->uri);
    if(r == UA_STATUSCODE_GOOD)
        r = reverse_round(s->client, s->tap, pc);
    if(r == UA_STATUSCODE_BADCONNECTIONCLOSED) {
        /* The first connection was the discovery channel. A Server that
         * describes itself as another one gets no second one */
        UA_ApplicationDescription ad; /* borrowed from the client */
        if(UA_Client_getConnectionAttribute_scalar(
               s->client, UA_QUALIFIEDNAME(0, "serverDescription"),
               &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION], &ad) == UA_STATUSCODE_GOOD &&
           ad.applicationUri.length && !UA_String_equal(&want, &ad.applicationUri))
            return UA_STATUSCODE_BADSERVERURIINVALID;
        UA_ByteString_clear(&s->tap->seen);
        r = reverse_round(s->client, s->tap, pc);
    }
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_String policy = UA_STRING_NULL;
    UA_MessageSecurityMode mode = UA_MESSAGESECURITYMODE_INVALID;
    r = UA_Client_getConnectionAttribute_scalar(s->client, UA_QUALIFIEDNAME(0, "securityPolicyUri"),
                                                &UA_TYPES[UA_TYPES_STRING], &policy);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_getConnectionAttribute_scalar(s->client, UA_QUALIFIEDNAME(0, "securityMode"),
                                                    &UA_TYPES[UA_TYPES_MESSAGESECURITYMODE],
                                                    &mode);
    if(r == UA_STATUSCODE_GOOD && (mode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT ||
                                   gdsc_policy_rank(&policy) == 0))
        r = UA_STATUSCODE_BADSECURITYPOLICYREJECTED;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&policy, &s->policy);
    return r;
}

static UA_StatusCode direct_open(gdsc_session *s, const gdsc_session_cfg *pc) {
    UA_String uri = UA_STRING_NULL;
    UA_StatusCode r = choose_policy(s->client, pc, &s->policy, &uri);
    if(r == UA_STATUSCODE_GOOD) {
        UA_ClientConfig *cc = UA_Client_getConfig(s->client);
        UA_String_clear(&cc->securityPolicyUri);
        r = UA_String_copy(&s->policy, &cc->securityPolicyUri);
    }
    if(r == UA_STATUSCODE_GOOD) {
        /* armed only now: a Server that describes itself with another URI
         * than serverUri stays Bad_ServerUriInvalid (choose_policy) */
        s->tap->uri = uri;
        uri = UA_STRING_NULL;
        UA_ByteString_clear(&s->tap->seen);
        r = UA_Client_connect(s->client, pc->endpointUrl);
    }
    UA_String_clear(&uri);
    return r;
}

/* The session of a client that is configured for it */
static UA_StatusCode connect_checked(gdsc_session *s, const gdsc_session_cfg *pc) {
    UA_StatusCode r = pc->reversePort ? reverse_open(s, pc) : direct_open(s, pc);
    /* the name of the refusal, whatever open62541 made of it */
    if(r != UA_STATUSCODE_GOOD &&
       (s->tap->verdict == UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID ||
        s->tap->verdict == UA_STATUSCODE_BADCERTIFICATEURIINVALID))
        r = s->tap->verdict;
    if(r == UA_STATUSCODE_GOOD)
        r = check_server_identity(s, pc);
    if(s->tap->hostMismatch && pc->hostMismatch) {
        gds_buf_free(pc->hostMismatch);
        if(gds_buf_dup(s->tap->seen.data, s->tap->seen.length, pc->hostMismatch) != GDS_OK &&
           r == UA_STATUSCODE_GOOD)
            r = UA_STATUSCODE_BADOUTOFMEMORY; /* it could not be reported */
    }
    return r;
}

UA_StatusCode gdsc_session_open(const gdsc_session_cfg *pc, gdsc_session **out) {
    *out = NULL;
    if(!cfg_valid(pc))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    /* Nothing vouches for the Server. open62541 takes an empty trust list for
     * "accept every certificate", and a password would go to any Server. */
    if(pc->trustN == 0)
        return UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
    char host[GDS_MAX_HOST + 1] = "";
    bool isIp = false;
    if(pc->hostCheck != GDSC_HOST_NONE) {
        /* a URL whose host cannot be read is not dialled: no check is no option */
        const UA_String url = UA_STRING((char *)(uintptr_t)pc->endpointUrl);
        if(gds_url_host(&url, host, sizeof(host), &isIp) != GDS_OK)
            return UA_STATUSCODE_BADTCPENDPOINTURLINVALID;
    }
    gdsc_session *s = calloc(1, sizeof(*s));
    if(!s)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = UA_STATUSCODE_BADOUTOFMEMORY;
    s->client = client_new(pc, &s->tap);
    if(s->client) {
        memcpy(s->tap->host, host, sizeof(host));
        s->tap->enforceHost = pc->hostCheck != GDSC_HOST_SUPPRESS;
        s->tap->localDomain = pc->hostCheck == GDSC_HOST_ENFORCE_LOCAL;
        r = connect_checked(s, pc);
    }
    if(r != UA_STATUSCODE_GOOD) {
        gdsc_session_close(s);
        return r;
    }
    s->tap->opened = s->client;
    *out = s;
    return UA_STATUSCODE_GOOD;
}

UA_Client *gdsc_session_client(gdsc_session *s) {
    return s ? s->client : NULL;
}

UA_Client *gdsc_session_release(gdsc_session *s) {
    if(!s)
        return NULL;
    UA_Client *c = s->client;
    UA_String_clear(&s->policy);
    free(s);
    return c;
}

const UA_String *gdsc_session_policy(const gdsc_session *s) {
    return &s->policy;
}

gds_status gdsc_session_server_cert(const gdsc_session *s, gds_buf *out) {
    out->data = NULL;
    out->len = 0;
    if(!s || !s->tap)
        return GDS_ENOTFOUND;
    /* a server may have put its CA certificates after its own */
    const size_t n = gds_der_first_len(s->tap->seen.data, s->tap->seen.length);
    return n ? gds_buf_dup(s->tap->seen.data, n, out) : GDS_ENOTFOUND;
}

UA_StatusCode gdsc_session_server_description(gdsc_session *s, UA_ApplicationDescription *out) {
    UA_ApplicationDescription_init(out);
    UA_ApplicationDescription ad; /* borrowed from the client */
    UA_StatusCode r = UA_Client_getConnectionAttribute_scalar(
        s->client, UA_QUALIFIEDNAME(0, "serverDescription"),
        &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION], &ad);
    return r == UA_STATUSCODE_GOOD ? UA_ApplicationDescription_copy(&ad, out) : r;
}

void gdsc_session_close(gdsc_session *s) {
    if(!s)
        return;
    if(s->client) {
        UA_Client_disconnect(s->client);
        UA_Client_delete(s->client);
    }
    UA_String_clear(&s->policy);
    free(s);
}

static bool session_live(UA_Client *c) {
    UA_SecureChannelState channel = UA_SECURECHANNELSTATE_CLOSED;
    UA_SessionState session = UA_SESSIONSTATE_CLOSED;
    UA_Client_getState(c, &channel, &session, NULL);
    return channel == UA_SECURECHANNELSTATE_OPEN && session == UA_SESSIONSTATE_ACTIVATED;
}

static UA_StatusCode read_state(UA_Client *c) {
    UA_Variant v;
    UA_Variant_init(&v);
    const UA_StatusCode r = UA_Client_readValueAttribute(
        c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE), &v);
    UA_Variant_clear(&v);
    return r;
}

UA_StatusCode gdsc_session_rejoin(gdsc_session *s) {
    UA_Client *c = s->client;
    /* The client may not have read the Server's close yet: only a request
     * tells whether the channel is still there */
    if(session_live(c)) {
        const UA_StatusCode asked = read_state(c);
        if(session_live(c))
            return asked == UA_STATUSCODE_BADTIMEOUT ? asked : UA_STATUSCODE_GOOD;
    }
    if(UA_Client_getConfig(c)->noReconnect)
        return UA_STATUSCODE_BADNOTCONNECTED;
    /* The library keeps the endpoint, with the Server certificate of before.
     * Without it, it asks for the endpoints again and keeps the Session */
    UA_StatusCode r = UA_Client_disconnectSecureChannel(c);
    if(r == UA_STATUSCODE_GOOD)
        r = read_state(c);
    if(session_live(c))
        return UA_STATUSCODE_GOOD;
    return r != UA_STATUSCODE_GOOD ? r : UA_STATUSCODE_BADSESSIONNOTACTIVATED;
}

UA_StatusCode gdsc_discovery_config(UA_ClientConfig *cc) {
    cc->endpoint.securityMode = UA_MESSAGESECURITYMODE_NONE;
    UA_String_clear(&cc->endpoint.securityPolicyUri);
    cc->endpoint.securityPolicyUri = UA_STRING_ALLOC(POLICY_PREFIX "None");
    return cc->endpoint.securityPolicyUri.data ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADOUTOFMEMORY;
}

/* Every SignAndEncrypt endpoint of `certType`'s policies has a certificate
 * that starts with `cert` (the field may carry the chain after the leaf,
 * OPC 10000-4 §7.10) */
static UA_StatusCode endpoints_present(const char *url, const UA_NodeId *certType,
                                       const gds_buf *cert) {
    gds_no_prompt();
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = gdsc_log_stderr();
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    gds_ua_limits_client(&cfg);
    UA_Client *c =
        gdsc_discovery_config(&cfg) == UA_STATUSCODE_GOOD ? UA_Client_newWithConfig(&cfg) : NULL;
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    size_t n = 0, found = 0;
    UA_EndpointDescription *eps = NULL;
    UA_StatusCode r = UA_Client_getEndpoints(c, url, &n, &eps);
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        const UA_ByteString *sc = &eps[i].serverCertificate;
        if(eps[i].securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT)
            continue;
        UA_NodeId t = gdsc_policy_cert_type(&eps[i].securityPolicyUri);
        if(!UA_NodeId_equal(&t, certType))
            continue;
        if(sc->length < cert->len || memcmp(sc->data, cert->data, cert->len) != 0)
            r = UA_STATUSCODE_BADCERTIFICATEINVALID;
        found++;
    }
    if(r == UA_STATUSCODE_GOOD && found == 0)
        r = UA_STATUSCODE_BADNOTFOUND;
    if(eps)
        UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
    return r;
}

UA_StatusCode gdsc_wait_presents(const char *endpointUrl, const UA_NodeId *certType,
                                 const gds_buf *cert, UA_UInt32 timeoutMs) {
    if(!endpointUrl || !certType || UA_NodeId_isNull(certType) || !cert || !cert->data ||
       cert->len == 0)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const struct timespec step = {0, 200L * 1000L * 1000L};
    UA_UInt32 waited = 0;
    UA_StatusCode r;
    for(;;) {
        r = endpoints_present(endpointUrl, certType, cert);
        if(r == UA_STATUSCODE_GOOD || waited >= timeoutMs)
            return r;
        nanosleep(&step, NULL);
        waited += 200;
    }
}

#define BROWSE_PAGE 1000u
#define BROWSE_MOST 10000u

/* Takes the continuation point of r and moves its references behind those of
 * out */
static UA_StatusCode browse_take(UA_BrowseResult *r, UA_BrowseResult *out) {
    /* the point first: whatever fails below, out names what the Server holds */
    UA_ByteString_clear(&out->continuationPoint);
    out->continuationPoint = r->continuationPoint;
    UA_ByteString_init(&r->continuationPoint);
    const size_t n = out->referencesSize + r->referencesSize;
    if(n > BROWSE_MOST)
        return UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
    if(r->referencesSize) {
        UA_ReferenceDescription *a =
            UA_realloc(out->referencesSize ? out->references : NULL, n * sizeof(*a));
        if(!a)
            return UA_STATUSCODE_BADOUTOFMEMORY;
        memcpy(a + out->referencesSize, r->references, r->referencesSize * sizeof(*a));
        out->references = a;
        out->referencesSize = n;
        UA_free(r->references); /* its entries are out's now */
        r->references = NULL;
        r->referencesSize = 0;
    }
    return r->statusCode;
}

/* A Session holds few continuation points: one that is not followed to the end
 * is given back (OPC 10000-4 §5.9.3) */
static void browse_release(UA_Client *c, UA_ByteString *cp) {
    UA_BrowseNextRequest req;
    UA_BrowseNextRequest_init(&req);
    req.releaseContinuationPoints = true;
    req.continuationPoints = cp;
    req.continuationPointsSize = 1;
    UA_BrowseNextResponse res = UA_Client_Service_browseNext(c, req);
    UA_BrowseNextResponse_clear(&res); /* nothing to do if it failed */
}

UA_StatusCode gdsc_browse_all(UA_Client *c, const UA_BrowseDescription *d,
                              UA_BrowseResult *out) {
    UA_BrowseResult_init(out);
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.requestedMaxReferencesPerNode = BROWSE_PAGE;
    req.nodesToBrowse = (UA_BrowseDescription *)(uintptr_t)d;
    req.nodesToBrowseSize = 1;
    UA_BrowseResponse first = UA_Client_Service_browse(c, req);
    UA_StatusCode r = first.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD && first.resultsSize != 1)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD)
        r = browse_take(&first.results[0], out);
    UA_BrowseResponse_clear(&first);
    for(unsigned i = 0; r == UA_STATUSCODE_GOOD && out->continuationPoint.length; i++) {
        if(i == BROWSE_MOST) { /* a Server that goes on giving nothing */
            r = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
            break;
        }
        UA_BrowseNextRequest next;
        UA_BrowseNextRequest_init(&next);
        next.continuationPoints = &out->continuationPoint;
        next.continuationPointsSize = 1;
        UA_BrowseNextResponse more = UA_Client_Service_browseNext(c, next);
        r = more.responseHeader.serviceResult;
        if(r == UA_STATUSCODE_GOOD && more.resultsSize != 1)
            r = UA_STATUSCODE_BADUNEXPECTEDERROR;
        if(r == UA_STATUSCODE_GOOD)
            r = browse_take(&more.results[0], out);
        UA_BrowseNextResponse_clear(&more);
    }
    if(r != UA_STATUSCODE_GOOD && out->continuationPoint.length)
        browse_release(c, &out->continuationPoint);
    return r;
}
