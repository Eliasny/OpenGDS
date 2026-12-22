/* OpenGDS push engine - whom a trust list vouches for (push_trust.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "push_trust.h"

#include <open62541/plugin/certificategroup_default.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <stdlib.h>
#include <string.h>

#include "client/gdsc_push.h"
#include "common/limits.h"
#include "common/banned.h"

/* gdsc_session_open fails with Bad_OutOfMemory when it gets issuer
 * certificates and all lists together are larger: the limit of the
 * certificate group it adds them to (open62541, maxTrustListSize) */
#define SESSION_MAX_WITH_ISSUERS ((size_t)65535)

X509 *push_cert_parse(const UA_ByteString *der) {
    if(!der || der->length == 0 || der->length > GDS_MAX_CERT_SIZE)
        return NULL;
    const unsigned char *p = der->data;
    X509 *x = d2i_X509(NULL, &p, (long)der->length);
    if(x && p != der->data + der->length) { /* trailing bytes */
        X509_free(x);
        x = NULL;
    }
    return x;
}

static bool issued(X509 *ca, X509 *x) {
    if(!X509_check_ca(ca) || X509_check_issued(ca, x) != X509_V_OK)
        return false;
    EVP_PKEY *k = X509_get0_pubkey(ca);
    return k && X509_verify(x, k) == 1;
}

bool push_cert_issued_by(X509 *x, const UA_ByteString *cas, size_t n) {
    bool hit = false;
    for(size_t i = 0; !hit && i < n; i++) {
        X509 *ca = push_cert_parse(&cas[i]);
        hit = ca && issued(ca, x);
        X509_free(ca);
    }
    return hit;
}

static bool walked(X509 *const *walk, size_t n, const X509 *ca) {
    for(size_t i = 0; i < n; i++)
        if(X509_cmp(walk[i], ca) == 0)
            return true;
    return false;
}

bool push_trust_vouches(const UA_TrustListDataType *tl, const UA_ByteString *der, X509 *x) {
    for(size_t i = 0; i < tl->trustedCertificatesSize; i++)
        if(UA_ByteString_equal(&tl->trustedCertificates[i], der))
            return true;
    /* x, then the CAs of the issuer list above it, each once */
    X509 *walk[GDS_MAX_CHAIN_LEN] = {x};
    size_t n = 1;
    bool hit = false;
    for(size_t i = 0; !hit && i < n; i++) {
        hit = push_cert_issued_by(walk[i], tl->trustedCertificates, tl->trustedCertificatesSize);
        for(size_t k = 0; !hit && n < GDS_ARRAY_SIZE(walk) && k < tl->issuerCertificatesSize;
            k++) {
            X509 *ca = push_cert_parse(&tl->issuerCertificates[k]);
            if(ca && issued(ca, walk[i]) && !walked(walk, n, ca))
                walk[n++] = ca;
            else
                X509_free(ca);
        }
    }
    while(n > 1)
        X509_free(walk[--n]);
    return hit;
}

/* ---- the input of a session ---- */

static bool crl_parses(const UA_ByteString *der) {
    if(der->length == 0 || der->length > GDS_MAX_CRL_SIZE)
        return false;
    const unsigned char *p = der->data;
    X509_CRL *c = d2i_X509_CRL(NULL, &p, (long)der->length);
    bool ok = c && p == der->data + der->length;
    X509_CRL_free(c);
    return ok;
}

static bool crls_parse(const UA_ByteString *v, size_t n) {
    for(size_t i = 0; i < n; i++)
        if(!crl_parses(&v[i]))
            return false;
    return true;
}

/* Views of the certificates that parse; returns how many */
static size_t view_certs(gds_buf *out, const UA_ByteString *v, size_t n) {
    size_t k = 0;
    for(size_t i = 0; i < n; i++) {
        X509 *x = push_cert_parse(&v[i]);
        if(x)
            out[k++] = (gds_buf){v[i].data, v[i].length};
        X509_free(x);
    }
    return k;
}

static size_t bytes_of(const gds_buf *v, size_t n) {
    size_t sum = 0;
    for(size_t i = 0; i < n; i++)
        sum += v[i].len;
    return sum;
}

UA_StatusCode push_anchors_init(push_anchors *a, const UA_TrustListDataType *tl) {
    memset(a, 0, sizeof(*a));
    if(!crls_parse(tl->trustedCrls, tl->trustedCrlsSize) ||
       !crls_parse(tl->issuerCrls, tl->issuerCrlsSize))
        return UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN;
    size_t max = tl->trustedCertificatesSize + tl->issuerCertificatesSize + tl->trustedCrlsSize +
                 tl->issuerCrlsSize;
    a->trust = calloc(max ? max : 1, sizeof(gds_buf)); /* the three arrays in one */
    if(!a->trust)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    a->trustN = view_certs(a->trust, tl->trustedCertificates, tl->trustedCertificatesSize);
    a->issuers = a->trust + a->trustN;
    a->issuerN = view_certs(a->issuers, tl->issuerCertificates, tl->issuerCertificatesSize);
    a->crls = a->issuers + a->issuerN;
    for(size_t i = 0; i < tl->trustedCrlsSize; i++)
        a->crls[a->crlN++] = (gds_buf){tl->trustedCrls[i].data, tl->trustedCrls[i].length};
    for(size_t i = 0; i < tl->issuerCrlsSize; i++)
        a->crls[a->crlN++] = (gds_buf){tl->issuerCrls[i].data, tl->issuerCrls[i].length};
    /* Without the issuers a chain that needs one is incomplete and refused */
    if(a->issuerN && bytes_of(a->trust, a->trustN + a->issuerN + a->crlN) >
                         SESSION_MAX_WITH_ISSUERS) {
        a->issuersLeftOut = a->issuerN;
        a->issuerN = 0;
    }
    return a->trustN ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
}

void push_anchors_clear(push_anchors *a) {
    free(a->trust);
    memset(a, 0, sizeof(*a));
}

/* ---- our own certificate ---- */

UA_StatusCode push_trust_accepts(const UA_TrustListDataType *tl, const gds_buf *cert) {
    if(!(tl->specifiedLists & UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES))
        return UA_STATUSCODE_GOOD; /* §7.8.2.5: the field "is not changed" */
    if(!crls_parse(tl->trustedCrls, tl->trustedCrlsSize) ||
       !crls_parse(tl->issuerCrls, tl->issuerCrlsSize))
        return UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN;
    const unsigned char *p = cert->data;
    X509 *x = cert->len && cert->len <= GDS_MAX_CERT_SIZE ? d2i_X509(NULL, &p, (long)cert->len)
                                                          : NULL;
    if(!x)
        return UA_STATUSCODE_BADCERTIFICATEINVALID;
    X509_free(x);
    UA_ByteString leaf = {(size_t)(p - cert->data), cert->data};
    UA_CertificateGroup cg;
    memset(&cg, 0, sizeof(cg));
    UA_NodeId group = GDSC_DEFAULT_APP_GROUP;
    UA_StatusCode r = UA_CertificateGroup_Memorystore(&cg, &group, tl, NULL, NULL);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    r = cg.verifyCertificate(&cg, &leaf);
    cg.clear(&cg);
    return r;
}
