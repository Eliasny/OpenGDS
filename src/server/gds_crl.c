/* OpenGDS - what the GDS's issuing CAs revoked: asked for every right an
 * application has through its certificate (gds_access.c), for what may stay
 * in a trust list and for a trust list's LastUpdateTime (gds_trustlist.c).
 *
 * A certificate is revoked when the store marks it so, or when its serial
 * is on the current CRL of the CA that issued it. Neither is enough alone: a
 * revocation marks the store first and the CA follows (gds_revoke.c), and
 * the store forgets the certificates of an unregistered application. The
 * store is asked first, for the same reason: what it has forgotten is on
 * the CRL by then. The CRL's nextUpdate plays no part: a serial on it is
 * revoked for good, and an overdue CRL must not shut every application out.
 *
 * The CRL may come from opengds-signer, so the last one is kept for
 * CRL_KEEP. A change on this node discards it at once; one that another node
 * made to a replicated store and CA is seen within that time.
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/bn.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "common/limits.h"
#include "gds_internal.h"
#include "gds_tlcheck.h"
#include "common/banned.h"

#define CRL_KEEP ((UA_DateTime)UA_DATETIME_SEC)
#define LOG_EVERY ((UA_DateTime)10 * UA_DATETIME_SEC)

/* At most a line every LOG_EVERY: clients ask as often as they like. */
void gds_crl_complain(gds_server *s, const char *what, gds_status st) {
    UA_DateTime now = UA_DateTime_nowMonotonic();
    pthread_mutex_lock(&s->crlLock);
    bool due = s->crlLogged == 0 || now - s->crlLogged >= LOG_EVERY;
    if(due)
        s->crlLogged = now;
    pthread_mutex_unlock(&s->crlLock);
    if(due)
        fprintf(stderr, "opengds: %s: %s\n", what, gds_status_name(st));
}

/* ---- the CAs' current CRLs ---- */

static UA_DateTime datetime_of(const ASN1_TIME *t) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    return t && ASN1_TIME_to_tm(t, &tm) == 1 ? UA_DateTime_fromUnixTime((UA_Int64)timegm(&tm)) : 0;
}

/* The CRL number (RFC 5280 §5.2.3) modulo the ticks of a second. */
static UA_DateTime number_ticks(const X509_CRL *crl) {
    ASN1_INTEGER *n = X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
    BIGNUM *bn = n ? ASN1_INTEGER_to_BN(n, NULL) : NULL;
    BN_ULONG rest = bn ? BN_mod_word(bn, (BN_ULONG)UA_DATETIME_SEC) : 0;
    BN_free(bn);
    ASN1_INTEGER_free(n);
    return rest < (BN_ULONG)UA_DATETIME_SEC ? (UA_DateTime)rest : 0; /* else: an error */
}

static gds_status ask(gds_server *s, gds_ca_issuer issuer, gds_crl *out) {
    if(s->issuerCert[issuer].len == 0)
        return GDS_ENOTFOUND; /* a CA slot without this issuer */
    gds_buf der = {0};
    gds_status st = gds_ca_get_issuer_crl(s->ca, issuer, &der);
    if(st != GDS_OK)
        return st;
    const unsigned char *p = der.data, *q = s->issuerCert[issuer].data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)der.len);
    X509 *ca = d2i_X509(NULL, &q, (long)s->issuerCert[issuer].len);
    if(crl && ca && X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(ca)) == 0) {
        UA_DateTime issued = datetime_of(X509_CRL_get0_lastUpdate(crl));
        UA_DateTime made = datetime_of(X509_get0_notBefore(ca));
        out->from = issued > made ? issued : made;
        out->ticks = number_ticks(crl);
        out->crl = crl;
    } else {
        X509_CRL_free(crl); /* another CA's CRL says nothing about this one's */
        st = GDS_ECRYPTO;
    }
    X509_free(ca);
    gds_buf_free(&der);
    return st;
}

/* The issuer's CRL, never older than the last change on this node. On
 * GDS_OK the caller owns a reference to out->crl. */
static gds_status current(gds_server *s, gds_ca_issuer issuer, gds_crl *out) {
    gds_crl *kept = &s->crls[issuer];
    UA_DateTime start = UA_DateTime_nowMonotonic();
    pthread_mutex_lock(&s->crlLock);
    uint64_t gen = s->crlGen;
    bool fresh = kept->gen == gen && start < kept->until;
    *out = *kept;
    if(fresh && out->crl && X509_CRL_up_ref(out->crl) != 1) {
        out->crl = NULL;
        out->st = GDS_ECRYPTO;
    }
    pthread_mutex_unlock(&s->crlLock);
    if(fresh)
        return out->st;

    memset(out, 0, sizeof(*out));
    out->st = ask(s, issuer, out); /* no lock of ours: the signer may take its time */
    out->gen = gen;
    UA_DateTime end = UA_DateTime_nowMonotonic(), took = end - start;
    /* A CA that did not answer is left alone for as long as that took: this
     * may be the server thread. */
    out->until = out->st == GDS_OK ? start + CRL_KEEP : end + (took > CRL_KEEP ? took : CRL_KEEP);
    if(out->crl && X509_CRL_up_ref(out->crl) != 1) {
        X509_CRL_free(out->crl);
        out->crl = NULL;
        return GDS_ECRYPTO;
    }
    pthread_mutex_lock(&s->crlLock);
    X509_CRL *old = out->crl;
    if(kept->gen <= gen) { /* else another thread kept a newer one */
        old = kept->crl;
        *kept = *out;
    }
    pthread_mutex_unlock(&s->crlLock);
    X509_CRL_free(old);
    return out->st;
}

void gds_crl_changed(gds_server *s) {
    pthread_mutex_lock(&s->crlLock);
    s->crlGen++;
    pthread_mutex_unlock(&s->crlLock);
}

void gds_crl_free(gds_server *s) {
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++)
        X509_CRL_free(s->crls[i].crl);
    memset(s->crls, 0, sizeof(s->crls));
}

gds_status gds_crl_times(gds_server *s, UA_DateTime *from, UA_DateTime *ticks) {
    *from = 0;
    *ticks = 0;
    for(unsigned i = 0; i < GDS_CA_ISSUERS; i++) {
        gds_crl c;
        gds_status st = current(s, (gds_ca_issuer)i, &c); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
        if(st == GDS_ENOTFOUND && s->issuerCert[i].len == 0)
            continue;
        if(st != GDS_OK)
            return st;
        X509_CRL_free(c.crl);
        *from = c.from > *from ? c.from : *from;
        *ticks = (*ticks + c.ticks) % UA_DATETIME_SEC;
    }
    return GDS_OK;
}

/* ---- certificates ---- */

size_t gds_cert_serial(const X509 *x, uint8_t out[GDS_MAX_SERIAL_SIZE]) {
    BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(x), NULL);
    size_t len = bn ? (size_t)BN_num_bytes(bn) : 0;
    if(len > GDS_MAX_SERIAL_SIZE || (len > 0 && BN_bn2bin(bn, out) != (int)len))
        len = 0;
    BN_free(bn);
    return len;
}

static gds_status on_crl(X509_CRL *crl, const gds_buf *serial, bool *listed) {
    BIGNUM *bn = BN_bin2bn(serial->data, (int)serial->len, NULL);
    ASN1_INTEGER *n = bn ? BN_to_ASN1_INTEGER(bn, NULL) : NULL;
    X509_REVOKED *entry = NULL;
    *listed = n && X509_CRL_get0_by_serial(crl, &entry, n) == 1;
    gds_status st = n ? GDS_OK : GDS_ENOMEM;
    ASN1_INTEGER_free(n);
    BN_free(bn);
    return st;
}

/* The store's mark alone. */
static gds_status marked(gds_server *s, const gds_buf *serial, bool *revoked) {
    *revoked = false;
    if(serial->len == 0 || serial->len > GDS_MAX_SERIAL_SIZE)
        return GDS_EINVAL;
    gds_lock(s);
    gds_status st = gds_store_cert_is_revoked(s->store, serial, revoked);
    gds_unlock(s);
    if(st == GDS_EUNSUPPORTED)
        st = GDS_OK; /* a store plugin without that function: the CRL decides */
    return st;
}

static gds_status is_revoked(gds_server *s, gds_ca_issuer issuer, const gds_buf *serial,
                             bool *revoked) {
    gds_status st = marked(s, serial, revoked);
    if(st != GDS_OK || *revoked)
        return st;
    gds_crl c;
    st = current(s, issuer, &c); /* outside storeLock: the signer reads the store */
    if(st != GDS_OK)
        return st;
    st = on_crl(c.crl, serial, revoked);
    X509_CRL_free(c.crl);
    return st;
}

gds_status gds_serial_revoked(gds_server *s, const gds_ca_issuer *issuer, const gds_buf *serial,
                              bool *revoked) {
    return issuer ? is_revoked(s, *issuer, serial, revoked) : marked(s, serial, revoked);
}

bool gds_app_cert_ok(const gds_app_cert *c) {
    if(!c->gds)
        return true;
    if(c->notAfter == 0 || UA_DateTime_now() > c->notAfter)
        return false;
    gds_buf serial = {(uint8_t *)(uintptr_t)c->serial, c->serialLen};
    bool revoked = false;
    gds_status st = is_revoked(c->gds, GDS_CA_ISSUER_RSA, &serial, &revoked);
    if(st != GDS_OK)
        gds_crl_complain(c->gds,
                         "cannot tell whether an application's certificate is revoked, so it "
                         "gives no rights",
                         st);
    return st == GDS_OK && !revoked;
}

/* The issuing CAs' certificates, parsed; NULL for one the CA slot lacks. */
static void cas_parse(const gds_server *s, X509 *ca[GDS_CA_ISSUERS]) {
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++) {
        const unsigned char *p = s->issuerCert[i].data;
        ca[i] = s->issuerCert[i].len ? d2i_X509(NULL, &p, (long)s->issuerCert[i].len) : NULL;
    }
}

static void cas_free(X509 *ca[GDS_CA_ISSUERS]) {
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++)
        X509_free(ca[i]);
}

static gds_status cert_revoked(gds_server *s, X509 *const *ca, const UA_ByteString *der,
                               bool *revoked) {
    *revoked = false;
    X509 *x = gds_tl_parse_cert(der);
    unsigned i = 0;
    /* its issuer and serial name one certificate (RFC 5280 §4.1.2.2) */
    while(x && i < GDS_CA_ISSUERS &&
          !(ca[i] && X509_NAME_cmp(X509_get_issuer_name(x), X509_get_subject_name(ca[i])) == 0))
        i++;
    uint8_t sn[GDS_MAX_SERIAL_SIZE];
    gds_buf serial = {sn, x && i < GDS_CA_ISSUERS ? gds_cert_serial(x, sn) : 0};
    X509_free(x);
    if(serial.len == 0)
        return GDS_OK; /* not one of ours */
    return is_revoked(s, (gds_ca_issuer)i, &serial, revoked); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS
}

gds_status gds_cert_revoked(gds_server *s, const UA_ByteString *der, bool *revoked) {
    X509 *ca[GDS_CA_ISSUERS];
    cas_parse(s, ca);
    gds_status st = cert_revoked(s, ca, der, revoked);
    cas_free(ca);
    return st;
}

static gds_status drop_from(gds_server *s, X509 *const *ca, UA_ByteString **certs, size_t *n,
                            size_t *dropped) {
    gds_status st = GDS_OK;
    for(size_t i = *n; st == GDS_OK && i-- > 0;) {
        UA_ByteString *a = *certs;
        bool revoked = false;
        st = cert_revoked(s, ca, &a[i], &revoked);
        if(st != GDS_OK || !revoked)
            continue;
        UA_ByteString_clear(&a[i]);
        memmove(&a[i], &a[i + 1], (*n - i - 1) * sizeof(*a));
        if(--*n == 0) {
            UA_free(a);
            *certs = NULL;
        }
        (*dropped)++;
    }
    return st;
}

gds_status gds_drop_revoked(gds_server *s, UA_TrustListDataType *t, size_t *dropped) {
    X509 *ca[GDS_CA_ISSUERS];
    cas_parse(s, ca);
    *dropped = 0;
    gds_status st = drop_from(s, ca, &t->trustedCertificates, &t->trustedCertificatesSize, dropped);
    if(st == GDS_OK)
        st = drop_from(s, ca, &t->issuerCertificates, &t->issuerCertificatesSize, dropped);
    cas_free(ca);
    return st;
}
