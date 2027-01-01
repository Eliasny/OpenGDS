/* OpenGDS libgdsclient - the Annex G.1 pull agent (see gdsc_pull_agent.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "gdsc_pull_agent.h"

#include <open62541/client_highlevel.h>
#include <open62541/plugin/certificategroup.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <string.h>
#include <strings.h>
#include <time.h>

#include "gdsc_gds.h"
#include "gdsc_push.h"
#include "gdsc_session.h"
#include "common/ua_args.h"
#include "common/url_host.h"
#include "common/banned.h"

#define DEFAULT_FINISH_REPEAT 2u
#define DEFAULT_FINISH_DELAY_MS 1000u
#define CN_MAX 64
/* A GDS may set notBefore to the moment of signing, and the application's
 * clock may be behind: as much as OpenGDS's CA puts it back (docs/ca.md) */
#define CLOCK_BEHIND_SECONDS 300

void gdsc_pull_state_clear(gdsc_pull_state *st) {
    gds_buf_free(&st->cert);
    gds_buf_free_secret(&st->key);
    for(size_t i = 0; i < st->issuersN && i < GDS_MAX_CHAIN_LEN; i++)
        gds_buf_free(&st->issuers[i]);
    UA_NodeId_clear(&st->applicationId);
    UA_NodeId_clear(&st->pendingRequest);
    gds_buf_free_secret(&st->pendingKey);
    UA_TrustListDataType_clear(&st->trustList);
    memset(st, 0, sizeof(*st));
}

const char *gdsc_pull_step_name(gdsc_pull_step s) {
    switch(s) {
    case GDSC_PULL_STEP_NONE: return "none";
    case GDSC_PULL_STEP_CONNECT: return "connect";
    case GDSC_PULL_STEP_REGISTER: return "FindApplications/RegisterApplication";
    case GDSC_PULL_STEP_GROUPS: return "GetCertificateGroups";
    case GDSC_PULL_STEP_STATUS: return "GetCertificateStatus/GetCertificates";
    case GDSC_PULL_STEP_CSR: return "create CSR";
    case GDSC_PULL_STEP_SIGN: return "StartSigningRequest/FinishRequest";
    case GDSC_PULL_STEP_TRUSTLIST: return "GetTrustList";
    case GDSC_PULL_STEP_PERSIST: return "persist";
    }
    return "?";
}

/* ---- key pair and CSR ---- */

static EVP_PKEY *new_key(const UA_NodeId *t) {
    if(t->namespaceIndex != 0 || t->identifierType != UA_NODEIDTYPE_NUMERIC)
        return NULL;
    switch(t->identifier.numeric) {
    case UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE:
    case UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE:
    case UA_NS0ID_APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    case UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    case UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    case UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "brainpoolP256r1");
    case UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "brainpoolP384r1");
    case UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    case UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE:
        return EVP_PKEY_Q_keygen(NULL, NULL, "ED448");
    default:
        return NULL;
    }
}

static gds_status der_out(unsigned char *p, int n, gds_buf *out, bool secret) {
    if(n <= 0 || !p)
        return GDS_ECRYPTO;
    gds_status s = gds_buf_dup(p, (size_t)n, out);
    if(secret)
        OPENSSL_cleanse(p, (size_t)n);
    OPENSSL_free(p);
    return s;
}

/* The entry is there already. Host names compare without regard to case. */
static bool san_has(const GENERAL_NAMES *gens, int type, const ASN1_STRING *v) {
    const unsigned char *a = ASN1_STRING_get0_data(v);
    const int len = ASN1_STRING_length(v);
    bool has = false;
    for(int i = 0; i < sk_GENERAL_NAME_num(gens) && !has; i++) {
        int t = 0;
        const ASN1_STRING *e = GENERAL_NAME_get0_value(sk_GENERAL_NAME_value(gens, i), &t);
        if(t != type || ASN1_STRING_length(e) != len)
            continue;
        const unsigned char *b = ASN1_STRING_get0_data(e);
        has = type == GEN_DNS
                  ? strncasecmp((const char *)a, (const char *)b, (size_t)len) == 0
                  : memcmp(a, b, (size_t)len) == 0;
    }
    return has;
}

/* One more entry, unless it is there. Takes v; NULL is an error. */
static gds_status san_push(GENERAL_NAMES *gens, int type, ASN1_STRING *v) {
    if(v && san_has(gens, type, v)) {
        ASN1_STRING_free(v);
        return GDS_OK;
    }
    GENERAL_NAME *g = v ? GENERAL_NAME_new() : NULL;
    if(!g) {
        ASN1_STRING_free(v);
        return GDS_ECRYPTO;
    }
    GENERAL_NAME_set0_value(g, type, v);
    if(sk_GENERAL_NAME_push(gens, g) <= 0) {
        GENERAL_NAME_free(g);
        return GDS_ECRYPTO;
    }
    return GDS_OK;
}

static ASN1_STRING *ia5_new(const char *text) {
    ASN1_STRING *v = ASN1_IA5STRING_new();
    if(v && ASN1_STRING_set(v, text, (int)strlen(text)) != 1) {
        ASN1_STRING_free(v);
        v = NULL;
    }
    return v;
}

/* The hosts of the DiscoveryUrls (§7.9.3: "The domains shall include the
 * domain(s) in the DiscoveryUrls known to the CertificateManager"), also of
 * those with the rcp+ prefix (§6.5.5). What does not parse is skipped. */
static gds_status san_push_hosts(GENERAL_NAMES *gens, const UA_String *urls, size_t urlsN) {
    static const char rcp[] = "rcp+";
    gds_status s = GDS_OK;
    for(size_t i = 0; s == GDS_OK && i < urlsN; i++) {
        UA_String url = urls[i];
        if(url.length >= sizeof(rcp) &&
           strncasecmp((const char *)url.data, rcp, sizeof(rcp) - 1) == 0) {
            url.data += sizeof(rcp) - 1;
            url.length -= sizeof(rcp) - 1;
        }
        char host[GDS_MAX_HOST + 1];
        bool isIp = false;
        if(gds_url_host(&url, host, sizeof(host), &isIp) != GDS_OK)
            continue;
        s = isIp ? san_push(gens, GEN_IPADD, a2i_IPADDRESS(host))
                 : san_push(gens, GEN_DNS, ia5_new(host));
        if(s == GDS_OK && (size_t)sk_GENERAL_NAME_num(gens) > GDS_MAX_ARRAY_FIELD + 1)
            s = GDS_ETOOBIG; /* the ApplicationUri is the one more */
    }
    return s;
}

/* The request for this key and these names, signed with the key (DER) */
static gds_status sign_req(EVP_PKEY *pk, const char *commonName, GENERAL_NAMES *gens,
                           gds_buf *out) {
    X509_REQ *req = X509_REQ_new();
    X509_NAME *name = X509_NAME_new();
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    X509_EXTENSION *ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gens);
    gds_status s = GDS_ECRYPTO;
    /* EdDSA signs the request itself, without a digest (RFC 8410) */
    const EVP_MD *md =
        EVP_PKEY_is_a(pk, "ED25519") || EVP_PKEY_is_a(pk, "ED448") ? NULL : EVP_sha256();
    if(req && name && exts && ext && sk_X509_EXTENSION_push(exts, ext) > 0) {
        ext = NULL; /* exts owns it */
        if(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                      (const unsigned char *)commonName, -1, -1, 0) == 1 &&
           X509_REQ_set_version(req, X509_REQ_VERSION_1) == 1 &&
           X509_REQ_set_subject_name(req, name) == 1 && X509_REQ_set_pubkey(req, pk) == 1 &&
           X509_REQ_add_extensions(req, exts) == 1 &&
           X509_REQ_sign(req, pk, md) > 0) {
            /* i2d first: the order in which a call's arguments are evaluated
             * is unspecified (C11 6.5.2.2p10), and clang reads d before i2d
             * sets it */
            unsigned char *d = NULL;
            int n = i2d_X509_REQ(req, &d);
            s = der_out(d, n, out, false);
        }
    }
    X509_EXTENSION_free(ext);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_NAME_free(name);
    X509_REQ_free(req);
    return s;
}

gds_status gdsc_make_csr_hosts(const UA_NodeId *certType, const char *applicationUri,
                               const char *commonName, const UA_String *discoveryUrls,
                               size_t discoveryUrlsN, gds_buf *keyOut, gds_buf *csrOut) {
    memset(keyOut, 0, sizeof(*keyOut));
    memset(csrOut, 0, sizeof(*csrOut));
    if(!certType || !applicationUri || !commonName || (discoveryUrlsN > 0 && !discoveryUrls) ||
       strlen(applicationUri) >= GDS_MAX_APPLICATION_URI || strlen(commonName) > CN_MAX)
        return GDS_EINVAL;
    EVP_PKEY *pk = NULL;
    GENERAL_NAMES *gens = GENERAL_NAMES_new();
    gds_status s = gens ? san_push(gens, GEN_URI, ia5_new(applicationUri)) : GDS_ECRYPTO;
    if(s == GDS_OK)
        s = san_push_hosts(gens, discoveryUrls, discoveryUrlsN);
    if(s == GDS_OK) {
        pk = new_key(certType);
        s = pk ? sign_req(pk, commonName, gens, csrOut) : GDS_EUNSUPPORTED;
    }
    if(s == GDS_OK) {
        unsigned char *d = NULL;
        int n = i2d_PrivateKey(pk, &d);
        s = der_out(d, n, keyOut, true);
    }
    GENERAL_NAMES_free(gens);
    EVP_PKEY_free(pk);
    if(s != GDS_OK) {
        gds_buf_free(csrOut);
        gds_buf_free_secret(keyOut);
    }
    return s;
}

gds_status gdsc_make_csr(const UA_NodeId *certType, const char *applicationUri,
                         const char *commonName, gds_buf *keyOut, gds_buf *csrOut) {
    return gdsc_make_csr_hosts(certType, applicationUri, commonName, NULL, 0, keyOut, csrOut);
}

/* ---- certificates ---- */

/* The certificate in the DER; the first one of a chain. NULL when it is none. */
static X509 *parse_cert(const uint8_t *der, size_t len) {
    const unsigned char *p = der;
    return der && len > 0 && len <= GDS_MAX_CERT_SIZE ? d2i_X509(NULL, &p, (long)len) : NULL;
}

static gds_status cert_der(X509 *x, gds_buf *out) {
    unsigned char *d = NULL;
    int n = i2d_X509(x, &d);
    return der_out(d, n, out, false);
}

/* The certificate is for this private key (DER) */
static bool cert_has_key(X509 *x, const gds_buf *key) {
    const unsigned char *p = key->data;
    EVP_PKEY *pk = p && key->len <= GDS_MAX_KEY_SIZE
                       ? d2i_AutoPrivateKey(NULL, &p, (long)key->len)
                       : NULL;
    bool same = x && pk && EVP_PKEY_eq(X509_get0_pubkey(x), pk) == 1;
    EVP_PKEY_free(pk);
    return same;
}

bool gdsc_pull_pair_fits(const gds_buf *cert, const gds_buf *key) {
    X509 *x = parse_cert(cert->data, cert->len);
    const bool fits = cert_has_key(x, key);
    X509_free(x);
    return fits;
}

static bool list_has(const UA_ByteString *l, size_t n, const UA_ByteString *v) {
    bool has = false;
    for(size_t i = 0; i < n && !has; i++)
        has = UA_ByteString_equal(&l[i], v);
    return has;
}

/* Valid now, for a clock that may be behind */
static bool valid_now(const X509 *x) {
    time_t soon = time(NULL) + CLOCK_BEHIND_SECONDS;
    return X509_cmp_time(X509_get0_notBefore(x), &soon) < 0 &&
           X509_cmp_current_time(X509_get0_notAfter(x)) > 0;
}

/* Good: ca signed x and can be its issuer now. Bad_CertificateChainIncomplete:
 * it did not sign x. Else why it cannot be (10000-4 §6.1.3 Table 100). */
static UA_StatusCode issues(X509 *ca, X509 *x) {
    const int e = X509_check_issued(ca, x); /* its key usage, too */
    if((e != X509_V_OK && e != X509_V_ERR_KEYUSAGE_NO_CERTSIGN) ||
       X509_verify(x, X509_get0_pubkey(ca)) != 1)
        return UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE;
    if(X509_check_ca(ca) <= 0)
        return UA_STATUSCODE_BADCERTIFICATEISSUERUSENOTALLOWED;
    return valid_now(ca) ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADCERTIFICATEISSUERTIMEINVALID;
}

/* The issuer of x in the list, or NULL. *why, while Good, takes the reason of
 * one that signed x and cannot be its issuer. */
static X509 *issuer_in(X509 *x, const UA_ByteString *list, size_t n, UA_StatusCode *why) {
    X509 *found = NULL;
    for(size_t i = 0; i < n && !found; i++) {
        X509 *ca = parse_cert(list[i].data, list[i].length);
        const UA_StatusCode r = ca ? issues(ca, x) : UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE;
        if(r == UA_STATUSCODE_GOOD) {
            found = ca;
            continue;
        }
        if(r != UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE && *why == UA_STATUSCODE_GOOD)
            *why = r;
        X509_free(ca);
    }
    return found;
}

static X509 *issuer_in_trust(X509 *x, const UA_TrustListDataType *t, UA_StatusCode *why) {
    X509 *ca = issuer_in(x, t->trustedCertificates, t->trustedCertificatesSize, why);
    return ca ? ca : issuer_in(x, t->issuerCertificates, t->issuerCertificatesSize, why);
}

/* "The Certificates required to validate" cert (§7.9.5) as far as the
 * TrustList has them, its issuer first. None: *issuersN is 0. */
static gds_status chain_from_list(const gds_buf *cert, const UA_TrustListDataType *t,
                                  gds_buf *issuers, size_t *issuersN) {
    gds_status s = GDS_OK;
    size_t n = 0;
    X509 *x = parse_cert(cert->data, cert->len);
    while(x && s == GDS_OK && n < GDS_MAX_CHAIN_LEN && X509_self_signed(x, 0) != 1) {
        UA_StatusCode why = UA_STATUSCODE_GOOD; /* find_path has said why */
        X509 *ca = issuer_in_trust(x, t, &why);
        X509_free(x);
        x = ca;
        if(ca)
            s = cert_der(ca, &issuers[n]);
        if(ca && s == GDS_OK)
            n++;
    }
    X509_free(x);
    while(s != GDS_OK && n > 0)
        gds_buf_free(&issuers[--n]);
    *issuersN = n;
    return s;
}

static bool is_listed(const gds_buf *ca, const UA_TrustListDataType *t) {
    const UA_ByteString der = {ca->len, ca->data};
    return list_has(t->trustedCertificates, t->trustedCertificatesSize, &der) ||
           list_has(t->issuerCertificates, t->issuerCertificatesSize, &der);
}

/* The search for a path from the certificate to a CA of the TrustList */
typedef struct {
    const UA_TrustListDataType *t;
    const gds_buf *der;           /* the IssuerCertificates that came with it */
    X509 *ca[GDS_MAX_CHAIN_LEN];  /* the same, parsed */
    size_t n;
    /* What was reached, the certificate itself first: its place in der, and
     * the place here of the one it issued */
    size_t sent[GDS_MAX_CHAIN_LEN + 1], from[GDS_MAX_CHAIN_LEN + 1];
    size_t reached;
    bool rooted; /* one of the reached is self-signed */
} path_search;

/* Adds the sent issuers of x, the one at `head`, that were not reached yet.
 * *hasIssuer: one of them can be its issuer. *unusable, while Good, takes the
 * reason of one that signed x and cannot be. True when an added one is in the
 * TrustList: it is the last one added. */
static bool add_issuers(path_search *p, size_t head, X509 *x, bool *hasIssuer,
                        UA_StatusCode *unusable) {
    for(size_t i = 0; i < p->n; i++) {
        const UA_StatusCode r =
            p->ca[i] ? issues(p->ca[i], x) : UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE;
        if(r != UA_STATUSCODE_GOOD) {
            if(r != UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE &&
               *unusable == UA_STATUSCODE_GOOD)
                *unusable = r;
            continue;
        }
        *hasIssuer = true;
        bool there = false;
        for(size_t k = 1; k < p->reached && !there; k++)
            there = p->sent[k] == i;
        /* each is taken once, and the arrays do not hang on that */
        const size_t room = GDS_ARRAY_SIZE(p->sent);
        if(there || p->reached == room)
            continue;
        p->sent[p->reached] = i;
        p->from[p->reached] = head;
        p->reached++;
        if(is_listed(&p->der[i], p->t))
            return true;
    }
    return false;
}

/* §7.9.5 gives the IssuerCertificates no order, so they are a set: breadth
 * first from the certificate, each one taken once, so that a re-issued or
 * cross-signed CA certificate neither hides another path nor leads round. The
 * path ends at the nearest one that the TrustList vouches for: it has that one,
 * or an issuer of it. *end is its place, 0 the certificate itself. Without one,
 * a chain that ends in a self-signed certificate is complete and not trusted,
 * else an issuer is missing (10000-4 §6.1.3 Table 100). */
static UA_StatusCode find_path(path_search *p, X509 *leaf, size_t *end) {
    UA_StatusCode why = UA_STATUSCODE_GOOD;
    p->reached = 1;
    for(size_t head = 0; head < p->reached; head++) {
        X509 *x = head == 0 ? leaf : p->ca[p->sent[head]];
        p->rooted = p->rooted || X509_self_signed(x, 1) == 1;
        UA_StatusCode unusable = UA_STATUSCODE_GOOD;
        bool hasIssuer = false;
        if(add_issuers(p, head, x, &hasIssuer, &unusable)) {
            *end = p->reached - 1;
            return UA_STATUSCODE_GOOD;
        }
        X509 *anchor = issuer_in_trust(x, p->t, &unusable);
        if(anchor) {
            X509_free(anchor);
            *end = head;
            return UA_STATUSCODE_GOOD;
        }
        if(!hasIssuer && why == UA_STATUSCODE_GOOD)
            why = unusable;
    }
    if(why != UA_STATUSCODE_GOOD)
        return why;
    return p->rooted ? UA_STATUSCODE_BADCERTIFICATEUNTRUSTED
                     : UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE;
}

/* The certificate has a path to a CA of the TrustList. issuers, the
 * IssuerCertificates that came with it, keeps those of the path, in its order;
 * the rest is freed. When the path takes none of them, the chain is taken from
 * the TrustList. */
static UA_StatusCode check_chain(const gds_buf *cert, const UA_TrustListDataType *t,
                                 gds_buf *issuers, size_t *issuersN) {
    path_search p = {.t = t, .der = issuers};
    const size_t came = *issuersN; /* all of them are freed or kept */
    p.n = came < GDS_MAX_CHAIN_LEN ? came : GDS_MAX_CHAIN_LEN;
    X509 *leaf = parse_cert(cert->data, cert->len);
    for(size_t i = 0; i < p.n; i++)
        p.ca[i] = parse_cert(issuers[i].data, issuers[i].len);
    size_t end = 0;
    const UA_StatusCode r = leaf ? find_path(&p, leaf, &end) : UA_STATUSCODE_BADCERTIFICATEINVALID;
    X509_free(leaf);
    for(size_t i = 0; i < p.n; i++)
        X509_free(p.ca[i]);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    size_t len = 0;
    for(size_t k = end; k > 0; k = p.from[k])
        len++;
    gds_buf path[GDS_MAX_CHAIN_LEN];
    for(size_t k = end, at = len; k > 0; k = p.from[k]) {
        path[--at] = issuers[p.sent[k]];
        memset(&issuers[p.sent[k]], 0, sizeof(issuers[0]));
    }
    for(size_t i = 0; i < came; i++)
        gds_buf_free(&issuers[i]);
    for(size_t i = 0; i < len; i++)
        issuers[i] = path[i];
    *issuersN = len;
    if(len > 0)
        return UA_STATUSCODE_GOOD;
    const gds_status s = chain_from_list(cert, t, issuers, issuersN);
    if(s != GDS_OK)
        return gds_status_to_ua(s);
    return *issuersN > 0 ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
}

/* ---- one run ---- */

typedef struct {
    const gdsc_pull_cfg *cfg;
    gdsc_pull_state *st;
    gdsc_pull_result *res;
    UA_Client *c;
    UA_UInt16 ns;
    UA_NodeId group, type;
    bool dirty;    /* the state changed and must be persisted */
    bool listRead; /* the TrustList was checked in this run */
    bool ours;     /* GetCertificates: the GDS holds the certificate we have */
    bool noAnswer; /* a signing call got none: no further call to the GDS */
} run_ctx;

/* The first failure is the run's status: a later step does not replace it */
static UA_StatusCode failed(run_ctx *x, gdsc_pull_step step, UA_StatusCode r) {
    if(x->res->failedCode == UA_STATUSCODE_GOOD) {
        x->res->failedStep = step;
        x->res->failedCode = r;
    }
    return r;
}

static bool cfg_valid(const gdsc_pull_cfg *c, const gdsc_pull_state *st) {
    return c && st && c->gdsUrl && c->trust && c->trustN > 0 && (c->crlN == 0 || c->crls) &&
           c->record && c->record->applicationUri.length > 0 &&
           c->record->applicationUri.length < GDS_MAX_APPLICATION_URI && c->persist &&
           (!c->userName || c->password) && st->cert.data && st->key.data &&
           (c->hostCheck == GDSC_HOST_ENFORCE || c->hostCheck == GDSC_HOST_SUPPRESS ||
            c->hostCheck == GDSC_HOST_ENFORCE_LOCAL);
}

/* §7.6 Connect. User credentials only until the GDS issued us a certificate
 * (Annex G.1: afterwards the certificate is used in lieu of them). */
static UA_StatusCode connect(const gdsc_pull_cfg *cfg, const gdsc_pull_state *st,
                             gdsc_session **s) {
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = cfg->gdsUrl;
    c.serverUri = cfg->gdsUri;
    c.cert = &st->cert;
    c.key = &st->key;
    c.trust = cfg->trust;
    c.trustN = cfg->trustN;
    c.crls = cfg->crls;
    c.crlN = cfg->crlN;
    c.timeoutMs = cfg->timeoutMs;
    c.hostCheck = cfg->hostCheck;
    c.hostMismatch = cfg->hostMismatch;
    char uri[GDS_MAX_APPLICATION_URI];
    memcpy(uri, cfg->record->applicationUri.data, cfg->record->applicationUri.length);
    uri[cfg->record->applicationUri.length] = '\0';
    c.applicationUri = uri;
    if(cfg->userName && st->issuersN == 0) {
        c.identity = GDSC_IDENTITY_USERNAME;
        c.userName = cfg->userName;
        c.password = cfg->password;
    } else {
        c.identity = GDSC_IDENTITY_APP_CERT;
    }
    return gdsc_session_open(&c, s);
}

/* The signing request is over: forget it and its key */
static void drop_request(run_ctx *x) {
    UA_NodeId_clear(&x->st->pendingRequest);
    gds_buf_free_secret(&x->st->pendingKey);
    x->dirty = true;
}

/* 12 §6.4 Table 3: a record of this ApplicationUri is used. Where it does not
 * match the one we would register, it "must be verified with a
 * DiscoveryAdmin": the result says so, and we change nothing in it. */
static UA_StatusCode find_or_register(run_ctx *x) {
    UA_ApplicationRecordDataType found;
    UA_StatusCode r = gdsc_find_record(x->c, x->ns, &x->cfg->record->applicationUri, &found);
    if(r == UA_STATUSCODE_BADTOOMANYMATCHES)
        r = UA_STATUSCODE_BADDUPLICATEREFERENCENOTALLOWED; /* ambiguous */
    const bool there = found.applicationUri.length > 0;
    if(there) {
        x->res->recordDiffers = gdsc_record_differs(&found, x->cfg->record);
        if(!UA_NodeId_equal(&found.applicationId, &x->st->applicationId)) {
            UA_NodeId_clear(&x->st->applicationId);
            r = UA_NodeId_copy(&found.applicationId, &x->st->applicationId);
            x->dirty = true;
        }
    }
    UA_ApplicationRecordDataType_clear(&found);
    if(r != UA_STATUSCODE_GOOD || there)
        return r;
    UA_NodeId id;
    r = gdsc_register_application(x->c, x->ns, x->cfg->record, &id);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId_clear(&x->st->applicationId);
    x->st->applicationId = id;
    x->res->registered = true;
    drop_request(x); /* a request of an earlier registration is void */
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode check_groups(run_ctx *x) {
    UA_NodeId *groups = NULL;
    size_t n = 0;
    UA_StatusCode r = gdsc_get_certificate_groups(x->c, x->ns, &x->st->applicationId, &groups, &n);
    bool found = false;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++)
        found = found || UA_NodeId_equal(&groups[i], &x->group);
    UA_Array_delete(groups, n, &UA_TYPES[UA_TYPES_NODEID]);
    if(r == UA_STATUSCODE_GOOD && !found)
        r = UA_STATUSCODE_BADNOTFOUND;
    return r;
}

static UA_StatusCode read_child(UA_Client *c, const UA_NodeId *tl, const char *name,
                                UA_Variant *v) {
    UA_NodeId n;
    UA_StatusCode r = gdsc_find_child(c, tl, name, &n);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_readValueAttribute(c, n, v);
    UA_NodeId_clear(&n);
    return r;
}

/* The same certificates or CRLs, in any order */
static bool same_entries(const UA_ByteString *a, size_t an, const UA_ByteString *b, size_t bn) {
    bool same = an == bn;
    for(size_t i = 0; i < an && same; i++)
        same = list_has(b, bn, &a[i]) && list_has(a, an, &b[i]);
    return same;
}

static bool same_list(const UA_TrustListDataType *a, const UA_TrustListDataType *b) {
    return a->specifiedLists == b->specifiedLists &&
           same_entries(a->trustedCertificates, a->trustedCertificatesSize,
                        b->trustedCertificates, b->trustedCertificatesSize) &&
           same_entries(a->trustedCrls, a->trustedCrlsSize, b->trustedCrls, b->trustedCrlsSize) &&
           same_entries(a->issuerCertificates, a->issuerCertificatesSize, b->issuerCertificates,
                        b->issuerCertificatesSize) &&
           same_entries(a->issuerCrls, a->issuerCrlsSize, b->issuerCrls, b->issuerCrlsSize);
}

/* Take the downloaded list. The one we have already is no change: a device
 * must not write the same list to its storage in every run. */
static void take_list(run_ctx *x, UA_TrustListDataType *t, UA_DateTime updated) {
    gdsc_pull_state *st = x->st;
    if(same_list(t, &st->trustList)) {
        UA_TrustListDataType_clear(t);
    } else {
        UA_TrustListDataType_clear(&st->trustList);
        st->trustList = *t;
        x->res->trustListDownloaded = true;
        x->dirty = true;
    }
    if(st->trustListTime != updated) {
        st->trustListTime = updated;
        x->dirty = true;
    }
}

static bool has_list(const gdsc_pull_state *st) {
    return st->trustList.specifiedLists != 0;
}

/* Table 21 GetTrustList: LastUpdateTime first, the content only if it
 * changed; UpdateFrequency gives the next run. DateTime.MinValue (0) is what
 * a Server reports that cannot tell (§7.8.2.1), so it is no reason to skip
 * the download. Once in a run. */
static UA_StatusCode trust_list(run_ctx *x, bool force) {
    if(x->listRead)
        return UA_STATUSCODE_GOOD;
    UA_NodeId tl;
    UA_StatusCode r = gdsc_get_trust_list_id(x->c, x->ns, &x->st->applicationId, &x->group, &tl);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Variant v;
    UA_Variant_init(&v);
    UA_DateTime updated = 0; /* 0 = unknown */
    const void *p = NULL;
    if(read_child(x->c, &tl, "LastUpdateTime", &v) == UA_STATUSCODE_GOOD &&
       gds_arg_scalar(&v, &UA_TYPES[UA_TYPES_DATETIME], &p) == UA_STATUSCODE_GOOD &&
       *(const UA_DateTime *)p > 0)
        updated = *(const UA_DateTime *)p;
    UA_Variant_clear(&v);
    if(read_child(x->c, &tl, "UpdateFrequency", &v) == UA_STATUSCODE_GOOD &&
       gds_arg_scalar(&v, &UA_TYPES[UA_TYPES_DOUBLE], &p) == UA_STATUSCODE_GOOD &&
       *(const UA_Double *)p > 0)
        x->res->nextRunMs = *(const UA_Double *)p;
    UA_Variant_clear(&v);
    /* Download when we have no list yet, the time is unknown, or it moved */
    if(force || !has_list(x->st) || updated == 0 || updated != x->st->trustListTime) {
        UA_TrustListDataType t;
        r = gdsc_trustlist_read(x->c, &tl, &t);
        if(r == UA_STATUSCODE_GOOD)
            take_list(x, &t, updated);
    }
    UA_NodeId_clear(&tl);
    x->listRead = r == UA_STATUSCODE_GOOD;
    return r;
}

/* Take the issued certificate and the key it was requested with */
static void take(run_ctx *x, gds_buf *cert, gds_buf *issuers, size_t issuersN) {
    gdsc_pull_state *st = x->st;
    gds_buf_free(&st->cert);
    gds_buf_free_secret(&st->key);
    for(size_t i = 0; i < st->issuersN; i++)
        gds_buf_free(&st->issuers[i]);
    st->cert = *cert;
    st->key = st->pendingKey;
    memset(&st->pendingKey, 0, sizeof(st->pendingKey));
    for(size_t i = 0; i < issuersN; i++)
        st->issuers[i] = issuers[i];
    st->issuersN = issuersN;
    UA_NodeId_clear(&st->pendingRequest);
    x->res->certificateIssued = true;
    x->dirty = true;
}

/* No answer: the GDS may have issued the certificate all the same. The
 * request and its key stay for the next run, which asks again. This run ends:
 * every further call could wait for the time limit again. */
static UA_StatusCode keep_request(run_ctx *x, gdsc_pull_step step, UA_StatusCode r) {
    x->res->pending = true;
    x->noAnswer = true;
    return failed(x, step, r);
}

/* What can be wrong with an issued certificate itself (10000-4 §6.1.3 Table
 * 100). "Its public key is the CSR's" is the GDS's part of §7.9.3, the
 * ApplicationUri in the subjectAltName is 10000-6 §6.2.2. */
static UA_StatusCode check_issued_certificate(const run_ctx *x, const gds_buf *cert) {
    X509 *c = parse_cert(cert->data, cert->len);
    const UA_ByteString der = {cert->len, cert->data};
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    if(!cert_has_key(c, &x->st->pendingKey))
        r = UA_STATUSCODE_BADCERTIFICATEINVALID; /* also when it is none */
    else if(UA_CertificateUtils_verifyApplicationUri(&der, &x->cfg->record->applicationUri) !=
            UA_STATUSCODE_GOOD)
        r = UA_STATUSCODE_BADCERTIFICATEURIINVALID;
    else if(!valid_now(c))
        r = UA_STATUSCODE_BADCERTIFICATETIMEINVALID;
    X509_free(c);
    return r;
}

/* The certificate for the pending request, from FinishRequest or from
 * GetCertificates. It replaces ours only when the application can use it: a
 * bad one ends the request like a refusal. Its chain is checked against the
 * TrustList of this run, or the one we have when that cannot be read; with
 * neither vouching for it then, the request stays for the next run. Takes over
 * cert and issuers. */
static UA_StatusCode install(run_ctx *x, gds_buf *cert, gds_buf *issuers, size_t issuersN) {
    UA_StatusCode read = UA_STATUSCODE_GOOD;
    UA_StatusCode r = check_issued_certificate(x, cert);
    if(r == UA_STATUSCODE_GOOD) {
        read = trust_list(x, true);
        r = check_chain(cert, &x->st->trustList, issuers, &issuersN);
    }
    if(r == UA_STATUSCODE_GOOD) {
        take(x, cert, issuers, issuersN);
        if(read != UA_STATUSCODE_GOOD) {
            (void)failed(x, GDSC_PULL_STEP_TRUSTLIST, read);
            x->listRead = true; /* not a second time in this run */
        }
        return UA_STATUSCODE_GOOD;
    }
    gds_buf_free(cert);
    for(size_t i = 0; i < issuersN; i++)
        gds_buf_free(&issuers[i]);
    if(read != UA_STATUSCODE_GOOD)
        return keep_request(x, GDSC_PULL_STEP_TRUSTLIST, read);
    if(r == UA_STATUSCODE_BADOUTOFMEMORY)
        return keep_request(x, GDSC_PULL_STEP_SIGN, r);
    drop_request(x);
    return failed(x, GDSC_PULL_STEP_SIGN, r);
}

/* The certificates of our type that the GDS holds for us (§7.9.8), added to
 * `held`. *answered: as gdsc_get_certificates_answer has it. */
static UA_StatusCode held_certificates(run_ctx *x, STACK_OF(X509) *held, bool *answered) {
    UA_NodeId *types = NULL;
    UA_ByteString *certs = NULL;
    size_t n = 0;
    UA_StatusCode r = gdsc_get_certificates_answer(x->c, x->ns, &x->st->applicationId, &x->group,
                                                   &types, &certs, &n, answered);
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        X509 *c = UA_NodeId_equal(&types[i], &x->type)
                      ? parse_cert(certs[i].data, certs[i].length)
                      : NULL;
        if(c && sk_X509_push(held, c) <= 0) {
            X509_free(c);
            *answered = false;
            r = UA_STATUSCODE_BADOUTOFMEMORY;
        }
    }
    UA_Array_delete(types, n, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Array_delete(certs, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return r;
}

/* The certificate for the pending key, if the GDS holds it. *answered false:
 * there is no telling. */
static UA_StatusCode held_for_request(run_ctx *x, gds_buf *cert, bool *answered) {
    memset(cert, 0, sizeof(*cert));
    *answered = false;
    STACK_OF(X509) *held = sk_X509_new_null();
    if(!held)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = held_certificates(x, held, answered);
    for(int i = 0; r == UA_STATUSCODE_GOOD && !cert->data && i < sk_X509_num(held); i++) {
        if(!cert_has_key(sk_X509_value(held, i), &x->st->pendingKey))
            continue;
        r = gds_status_to_ua(cert_der(sk_X509_value(held, i), cert));
        *answered = r == UA_STATUSCODE_GOOD;
    }
    sk_X509_pop_free(held, X509_free);
    return r;
}

/* FinishRequest said Bad_InvalidArgument: the GDS does not know the RequestId
 * (any more). It may have issued the certificate in an answer that never
 * arrived; "it can retrieve the Certificate by calling GetCertificates"
 * (§7.9.5). The certificate for our pending key is installed like an answer of
 * FinishRequest, with the chain from the TrustList. */
static UA_StatusCode recover(run_ctx *x) {
    gds_buf cert, issuers[GDS_MAX_CHAIN_LEN];
    bool answered = false;
    UA_StatusCode r = held_for_request(x, &cert, &answered);
    if(!answered)
        return keep_request(x, GDSC_PULL_STEP_SIGN, r);
    if(cert.data)
        return install(x, &cert, issuers, 0);
    drop_request(x);
    return failed(x, GDSC_PULL_STEP_SIGN, UA_STATUSCODE_BADINVALIDARGUMENT);
}

/* FinishRequest up to `repeat` more times while Bad_NothingToDo */
static UA_StatusCode finish(run_ctx *x, unsigned repeat) {
    const UA_UInt32 delay = x->cfg->finishDelayMs ? x->cfg->finishDelayMs : DEFAULT_FINISH_DELAY_MS;
    const struct timespec step = {(time_t)(delay / 1000u), (long)(delay % 1000u) * 1000000L};
    for(unsigned i = 0;; i++) {
        gds_buf cert = {0}, issuers[GDS_MAX_CHAIN_LEN];
        size_t issuersN = 0;
        bool answered = false;
        UA_StatusCode r = gdsc_finish_request_answer(x->c, x->ns, &x->st->applicationId,
                                                     &x->st->pendingRequest, &cert, issuers,
                                                     &issuersN, &answered);
        if(r == UA_STATUSCODE_GOOD)
            return install(x, &cert, issuers, issuersN);
        if(!answered)
            return keep_request(x, GDSC_PULL_STEP_SIGN, r);
        if(r == UA_STATUSCODE_BADINVALIDARGUMENT)
            return recover(x);
        if(r != UA_STATUSCODE_BADNOTHINGTODO) {
            /* Table 21: any other Bad result -> a new request in the next cycle */
            drop_request(x);
            return failed(x, GDSC_PULL_STEP_SIGN, r);
        }
        if(i >= repeat) {
            x->res->pending = true; /* the RequestId stays persisted */
            return UA_STATUSCODE_GOOD;
        }
        nanosleep(&step, NULL);
    }
}

static UA_StatusCode request_certificate(run_ctx *x) {
    char uri[GDS_MAX_APPLICATION_URI], cn[CN_MAX + 1];
    const UA_ApplicationRecordDataType *rec = x->cfg->record;
    memcpy(uri, rec->applicationUri.data, rec->applicationUri.length);
    uri[rec->applicationUri.length] = '\0';
    size_t cl = 0;
    if(rec->applicationNamesSize > 0 && rec->applicationNames[0].text.length > 0) {
        const UA_String *name = &rec->applicationNames[0].text;
        cl = name->length;
        if(cl > CN_MAX) { /* cut before a character, not inside its UTF-8 bytes */
            cl = CN_MAX;
            while(cl > 0 && (name->data[cl] & 0xC0) == 0x80)
                cl--;
        }
        memcpy(cn, name->data, cl);
    }
    cn[cl] = '\0';
    /* §7.9.3: "For Servers, the list of domain names shall be specified in
     * the CSR" */
    const size_t urlsN =
        rec->applicationType == UA_APPLICATIONTYPE_CLIENT ? 0 : rec->discoveryUrlsSize;
    gds_buf key = {0}, csr = {0};
    if(gdsc_make_csr_hosts(&x->type, uri, cl ? cn : uri, rec->discoveryUrls, urlsN, &key, &csr) !=
       GDS_OK)
        return failed(x, GDSC_PULL_STEP_CSR, UA_STATUSCODE_BADINTERNALERROR);
    UA_NodeId req;
    bool answered = false;
    UA_StatusCode r = gdsc_start_signing_request_answer(x->c, x->ns, &x->st->applicationId,
                                                        &x->group, &x->type, &csr, &req,
                                                        &answered);
    gds_buf_free(&csr);
    if(r != UA_STATUSCODE_GOOD) {
        x->noAnswer = !answered; /* no RequestId: nothing is pending */
        gds_buf_free_secret(&key);
        return failed(x, GDSC_PULL_STEP_SIGN, r);
    }
    drop_request(x);
    x->st->pendingKey = key;
    x->st->pendingRequest = req;
    return finish(x, x->cfg->finishRepeat ? x->cfg->finishRepeat : DEFAULT_FINISH_REPEAT);
}

/* UpdateRequired FALSE: "the application can keep using the existing
 * Certificate" (§7.9.10). That is not ours when the answer with it was lost,
 * and Table 21 wants a new request then. *missing: the GDS holds a certificate
 * of our type, and it is not the one we have. GetCertificates is Optional
 * (§7.9.2 Table 74): a GDS that does not answer it cannot say, and we ask for
 * a certificate only when ours is self-signed, so none of a CA's. */
static UA_StatusCode certificate_missing(run_ctx *x, bool *missing) {
    *missing = false;
    STACK_OF(X509) *held = sk_X509_new_null();
    if(!held)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    bool answered = false, ours = false;
    UA_StatusCode r = held_certificates(x, held, &answered);
    X509 *mine = parse_cert(x->st->cert.data, x->st->cert.len);
    for(int i = 0; mine && !ours && i < sk_X509_num(held); i++)
        ours = X509_cmp(sk_X509_value(held, i), mine) == 0;
    x->ours = ours;
    if(r == UA_STATUSCODE_GOOD) {
        *missing = sk_X509_num(held) > 0 && !ours;
    } else if(answered) {
        *missing = x->st->issuersN == 0 && mine && X509_self_signed(mine, 0) == 1;
        r = UA_STATUSCODE_GOOD;
    }
    X509_free(mine);
    sk_X509_pop_free(held, X509_free);
    return r;
}

/* The trust list, and the chain of a certificate that was stored without one
 * (an earlier version did that): issuersN 0 would say that the GDS did not
 * issue it. Only for one that the GDS did issue, as GetCertificates shows: the
 * list may hold the CA of a certificate from elsewhere too, and with a chain
 * connect() would sign in with that certificate in place of the user
 * credentials (Annex G.1), which the GDS does not know. */
static UA_StatusCode trust_list_and_chain(run_ctx *x) {
    UA_StatusCode r = trust_list(x, false); /* read already after a new certificate */
    gdsc_pull_state *st = x->st;
    if(r == UA_STATUSCODE_GOOD && st->issuersN == 0 && x->ours) {
        r = gds_status_to_ua(
            chain_from_list(&st->cert, &st->trustList, st->issuers, &st->issuersN));
        x->dirty = x->dirty || st->issuersN > 0;
    }
    return r == UA_STATUSCODE_GOOD ? r : failed(x, GDSC_PULL_STEP_TRUSTLIST, r);
}

/* GetCertificateStatus, and the request that follows from it. `resumed`: the
 * run came with a request, finished, refused or still waiting, and "a new
 * request must be sent in the next cycle" (Table 21 FinishRequest). Good: the
 * status is known and the run goes on, however the request went. Not Good,
 * too, when a signing call got no answer. */
static UA_StatusCode check_certificate(run_ctx *x, bool resumed) {
    if(x->noAnswer)
        return x->res->failedCode;
    bool request = false;
    UA_StatusCode r = gdsc_get_certificate_status(x->c, x->ns, &x->st->applicationId, &x->group,
                                                  &x->type, &request);
    x->res->updateRequired = request;
    if(r == UA_STATUSCODE_GOOD && !request && !resumed)
        r = certificate_missing(x, &request);
    if(r != UA_STATUSCODE_GOOD)
        return failed(x, GDSC_PULL_STEP_STATUS, r);
    if(request && !resumed)
        (void)request_certificate(x); /* its failure is in the result */
    return x->noAnswer ? x->res->failedCode : UA_STATUSCODE_GOOD;
}

static UA_StatusCode run_steps(run_ctx *x) {
    UA_StatusCode r = find_or_register(x);
    if(r != UA_STATUSCODE_GOOD)
        return failed(x, GDSC_PULL_STEP_REGISTER, r);
    r = check_groups(x);
    if(r != UA_STATUSCODE_GOOD)
        return failed(x, GDSC_PULL_STEP_GROUPS, r);
    const bool resumed = !UA_NodeId_isNull(&x->st->pendingRequest);
    if(resumed)
        (void)finish(x, 0); /* Table 21 SigningRequestPending: repeat count 0 */
    /* "If all Certificates for a CertificateGroup are up-to-date, the TrustList
     * is checked for updates" (Table 21 GetCertificateStatus): that is for the
     * first list. Who has a copy checks it whatever the certificates are
     * (§7.8.2.1: "all Clients that read a copy of the TrustList should ...
     * check for updates to the TrustList within 2 times the UpdateFrequency") */
    if(check_certificate(x, resumed) == UA_STATUSCODE_GOOD &&
       (x->res->certificateIssued || !x->res->updateRequired || has_list(x->st)))
        (void)trust_list_and_chain(x);
    return x->res->failedCode;
}

/* A type whose certificate the agent cannot open a channel with yet */
static bool no_channel_type(const UA_NodeId *t) {
    if(t->namespaceIndex != 0 || t->identifierType != UA_NODEIDTYPE_NUMERIC)
        return false;
    return t->identifier.numeric == UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE ||
           t->identifier.numeric == UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE ||
           t->identifier.numeric == UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE ||
           t->identifier.numeric == UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE;
}

UA_StatusCode gdsc_pull_agent_run(const gdsc_pull_cfg *cfg, gdsc_pull_state *st,
                                  gdsc_pull_result *res) {
    memset(res, 0, sizeof(*res));
    if(!cfg_valid(cfg, st))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    run_ctx x;
    memset(&x, 0, sizeof(x));
    x.cfg = cfg;
    x.st = st;
    x.res = res;
    x.type = UA_NodeId_isNull(&cfg->certificateType)
                 ? UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE)
                 : cfg->certificateType;
    if(no_channel_type(&x.type))
        return failed(&x, GDSC_PULL_STEP_CONNECT, UA_STATUSCODE_BADNOTSUPPORTED);
    gdsc_session *s = NULL;
    UA_StatusCode r = connect(cfg, st, &s);
    if(r != UA_STATUSCODE_GOOD)
        return failed(&x, GDSC_PULL_STEP_CONNECT, r);
    x.c = gdsc_session_client(s);
    r = gdsc_gds_bind(x.c, &x.ns);
    if(r != UA_STATUSCODE_GOOD)
        failed(&x, GDSC_PULL_STEP_CONNECT, r);
    else {
        x.group = gdsc_gds_default_group(x.ns);
        r = run_steps(&x);
    }
    gdsc_session_close(s);
    /* Persist what changed, also after a later step failed (a pending
     * RequestId and its key must survive) */
    if(x.dirty) {
        gds_status ps = cfg->persist(cfg->persistCtx, st);
        if(ps != GDS_OK && r == UA_STATUSCODE_GOOD)
            r = failed(&x, GDSC_PULL_STEP_PERSIST, gds_status_to_ua(ps));
    }
    return r;
}
