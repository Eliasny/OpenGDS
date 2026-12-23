/* OpenGDS unit test: whom a trust list vouches for (src/push/push_trust.c).
 *
 * OPC 10000-12 §7.8.2.8: TrustedCertificates "are trusted",
 * IssuerCertificates are only "necessary to validate Certificates". The PKI:
 *   root (trusted)         -> inter (issuer list) -> byInter
 *                          -> byRoot
 *   upper (issuer list)    -> mid (trusted)       -> byMid
 *   other (issuer list)    -> byOther
 *   pinned (trusted) and foreign (in no list) are self-signed, not CAs
 *   forged (in no list) names root as its issuer, but foreign's key signed it
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "check.h"
#include "common/limits.h"
#include "push/push_trust.h"
#include "common/banned.h"

typedef struct {
    EVP_PKEY *key;
    X509 *x;
    UA_ByteString der, crl; /* crl: of a CA, empty */
} tcert;

static struct {
    tcert root, inter, upper, mid, other;
    tcert byRoot, byInter, byMid, byOther, pinned, foreign, forged, expired;
    UA_ByteString rootCrlRevoked; /* revokes byRoot */
} P;

static void tcert_clear(tcert *c) {
    EVP_PKEY_free(c->key);
    X509_free(c->x);
    UA_ByteString_clear(&c->der);
    UA_ByteString_clear(&c->crl);
    memset(c, 0, sizeof(*c));
}

static bool add_ext(X509 *x, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    bool ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

/* A CRL of ca that revokes one certificate, or none */
static bool make_crl(const tcert *ca, X509 *revoked, UA_ByteString *out) {
    X509_CRL *crl = X509_CRL_new();
    X509_REVOKED *rev = revoked ? X509_REVOKED_new() : NULL;
    ASN1_TIME *now = ASN1_TIME_set(NULL, time(NULL));
    bool ok = crl && now && X509_CRL_set_version(crl, 1) == 1 &&
              X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca->x)) == 1 &&
              X509_CRL_set1_lastUpdate(crl, now) == 1;
    if(ok && revoked) {
        ok = rev && X509_REVOKED_set_serialNumber(rev, X509_get_serialNumber(revoked)) == 1 &&
             X509_REVOKED_set_revocationDate(rev, now) == 1 && X509_CRL_add0_revoked(crl, rev) == 1;
        rev = ok ? NULL : rev;
    }
    ok = ok && X509_CRL_sign(crl, ca->key, EVP_sha256()) > 0;
    int len = ok ? i2d_X509_CRL(crl, NULL) : -1;
    ok = len > 0 && UA_ByteString_allocBuffer(out, (size_t)len) == UA_STATUSCODE_GOOD;
    if(ok) {
        unsigned char *p = out->data;
        ok = i2d_X509_CRL(crl, &p) == len;
    }
    X509_REVOKED_free(rev);
    ASN1_TIME_free(now);
    X509_CRL_free(crl);
    return ok;
}

/* Signed by issuer (its name and key; self-signed when NULL), valid until
 * toDays from now */
static bool make(tcert *c, const tcert *issuer, const char *cn, bool ca, long toDays) {
    static long serial = 1000;
    c->key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    c->x = X509_new();
    X509_NAME *name = X509_NAME_new();
    X509 *ix = issuer ? issuer->x : c->x;
    bool ok = c->key && c->x && name && X509_set_version(c->x, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(c->x), serial++) == 1 &&
              X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                                         (const unsigned char *)"OpenGDS unit test push_trust", -1,
                                         -1, 0) == 1 &&
              X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1,
                                         -1, 0) == 1 &&
              X509_set_subject_name(c->x, name) == 1 &&
              X509_set_issuer_name(c->x, X509_get_subject_name(ix)) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(c->x), -10L * 86400) &&
              X509_gmtime_adj(X509_getm_notAfter(c->x), toDays * 86400) &&
              X509_set_pubkey(c->x, c->key) == 1 &&
              add_ext(c->x, ix, NID_basic_constraints,
                      ca ? "critical,CA:TRUE" : "critical,CA:FALSE") &&
              add_ext(c->x, ix, NID_key_usage,
                      ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature") &&
              X509_sign(c->x, issuer ? issuer->key : c->key, EVP_sha256()) > 0;
    X509_NAME_free(name);
    int len = ok ? i2d_X509(c->x, NULL) : -1;
    ok = len > 0 && UA_ByteString_allocBuffer(&c->der, (size_t)len) == UA_STATUSCODE_GOOD;
    if(ok) {
        unsigned char *p = c->der.data;
        ok = i2d_X509(c->x, &p) == len;
    }
    return ok && (!ca || make_crl(c, NULL, &c->crl));
}

/* root's name with a key that is not root's */
static bool make_forged(void) {
    const tcert claim = {.key = P.foreign.key, .x = P.root.x};
    return make(&P.forged, &claim, "forged", false, 30);
}

static bool setup(void) {
    return make(&P.root, NULL, "root", true, 30) && make(&P.inter, &P.root, "inter", true, 30) &&
           make(&P.upper, NULL, "upper", true, 30) && make(&P.mid, &P.upper, "mid", true, 30) &&
           make(&P.other, NULL, "other", true, 30) &&
           make(&P.byRoot, &P.root, "by root", false, 30) &&
           make(&P.byInter, &P.inter, "by inter", false, 30) &&
           make(&P.byMid, &P.mid, "by mid", false, 30) &&
           make(&P.byOther, &P.other, "by other", false, 30) &&
           make(&P.pinned, NULL, "pinned", false, 30) &&
           make(&P.foreign, NULL, "foreign", false, 30) && make_forged() &&
           make(&P.expired, &P.root, "expired", false, -1) &&
           make_crl(&P.root, P.byRoot.x, &P.rootCrlRevoked);
}

static void teardown(void) {
    tcert *all[] = {&P.root,  &P.inter,   &P.upper,  &P.mid,     &P.other,  &P.byRoot, &P.byInter,
                    &P.byMid, &P.byOther, &P.pinned, &P.foreign, &P.forged, &P.expired};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(all); i++)
        tcert_clear(all[i]);
    UA_ByteString_clear(&P.rootCrlRevoked);
}

/* The list of the head comment, over borrowed entries */
typedef struct {
    UA_ByteString trusted[3], trustedCrls[2], issuers[3], issuerCrls[3];
    UA_TrustListDataType tl;
} tlist;

static void list_of(tlist *l) {
    l->trusted[0] = P.root.der;
    l->trusted[1] = P.mid.der;
    l->trusted[2] = P.pinned.der;
    l->trustedCrls[0] = P.root.crl;
    l->trustedCrls[1] = P.mid.crl;
    l->issuers[0] = P.other.der;
    l->issuers[1] = P.upper.der;
    l->issuers[2] = P.inter.der;
    l->issuerCrls[0] = P.other.crl;
    l->issuerCrls[1] = P.upper.crl;
    l->issuerCrls[2] = P.inter.crl;
    UA_TrustListDataType_init(&l->tl);
    l->tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    l->tl.trustedCertificates = l->trusted;
    l->tl.trustedCertificatesSize = GDS_ARRAY_SIZE(l->trusted);
    l->tl.trustedCrls = l->trustedCrls;
    l->tl.trustedCrlsSize = GDS_ARRAY_SIZE(l->trustedCrls);
    l->tl.issuerCertificates = l->issuers;
    l->tl.issuerCertificatesSize = GDS_ARRAY_SIZE(l->issuers);
    l->tl.issuerCrls = l->issuerCrls;
    l->tl.issuerCrlsSize = GDS_ARRAY_SIZE(l->issuerCrls);
}

/* ---- push_trust_vouches ---- */

static bool vouches(const UA_TrustListDataType *tl, const tcert *c) {
    return push_trust_vouches(tl, &c->der, c->x);
}

static void test_vouches(void) {
    tlist l;
    list_of(&l);
    CHECK(vouches(&l.tl, &P.byRoot));
    CHECK(vouches(&l.tl, &P.byMid));
    CHECK(vouches(&l.tl, &P.pinned));
    /* the issuer list completes the chain to a trusted CA */
    CHECK(vouches(&l.tl, &P.byInter));
    /* its CA is in the issuer list only: not trusted (§7.8.2.8) */
    CHECK(!vouches(&l.tl, &P.byOther));
    CHECK(!vouches(&l.tl, &P.foreign));
    /* it names a trusted CA as its issuer, whose key did not sign it */
    CHECK(X509_check_issued(P.root.x, P.forged.x) == X509_V_OK);
    CHECK(!vouches(&l.tl, &P.forged));
    /* an empty list vouches for nobody */
    UA_TrustListDataType none;
    UA_TrustListDataType_init(&none);
    CHECK(!vouches(&none, &P.byRoot));
}

/* root (trusted) -> cas[0] -> cas[1] ... in the issuer list: the leaf and
 * GDS_MAX_CHAIN_LEN - 1 CAs are followed, a longer chain is unknown */
static void test_vouches_bound(void) {
    tcert cas[GDS_MAX_CHAIN_LEN], last, tooFar;
    UA_ByteString issuers[GDS_MAX_CHAIN_LEN];
    memset(cas, 0, sizeof(cas));
    memset(&last, 0, sizeof(last));
    memset(&tooFar, 0, sizeof(tooFar));
    bool ok = true;
    for(size_t i = 0; ok && i < GDS_MAX_CHAIN_LEN; i++) {
        char cn[] = "chain 0";
        cn[6] = (char)('0' + (char)i);
        ok = make(&cas[i], i ? &cas[i - 1] : &P.root, cn, true, 30);
        issuers[i] = cas[i].der;
    }
    ok = ok && make(&last, &cas[GDS_MAX_CHAIN_LEN - 2], "last", false, 30) &&
         make(&tooFar, &cas[GDS_MAX_CHAIN_LEN - 1], "too far", false, 30);
    if(CHECK(ok)) {
        tlist l;
        list_of(&l);
        l.tl.issuerCertificates = issuers;
        l.tl.issuerCertificatesSize = GDS_MAX_CHAIN_LEN;
        CHECK(vouches(&l.tl, &last));
        CHECK(!vouches(&l.tl, &tooFar));
    }
    for(size_t i = 0; i < GDS_MAX_CHAIN_LEN; i++)
        tcert_clear(&cas[i]);
    tcert_clear(&last);
    tcert_clear(&tooFar);
}

/* ---- push_anchors ---- */

static bool is_view(const gds_buf *b, const UA_ByteString *of) {
    return b->data == of->data && b->len == of->length;
}

static void test_anchors(void) {
    tlist l;
    list_of(&l);
    push_anchors a;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_GOOD);
    /* every trusted certificate, also one that is not a CA, and nothing else */
    CHECK_EQ_INT(a.trustN, 3);
    CHECK(a.trustN == 3 && is_view(&a.trust[0], &P.root.der) && is_view(&a.trust[1], &P.mid.der) &&
          is_view(&a.trust[2], &P.pinned.der));
    CHECK_EQ_INT(a.issuerN, 3);
    CHECK(a.issuerN == 3 && is_view(&a.issuers[0], &P.other.der) &&
          is_view(&a.issuers[2], &P.inter.der));
    CHECK_EQ_INT(a.crlN, 5);
    CHECK_EQ_INT(a.issuersLeftOut, 0);
    push_anchors_clear(&a);
    CHECK(a.trust == NULL && a.trustN == 0);
}

/* No entry of a long list is dropped */
static void test_anchors_many(void) {
    enum { MANY = 100 };
    UA_ByteString trusted[MANY], crls[MANY];
    for(size_t i = 0; i < MANY; i++) {
        trusted[i] = i + 1 < MANY ? P.foreign.der : P.root.der;
        crls[i] = i + 1 < MANY ? P.other.crl : P.root.crl;
    }
    tlist l;
    list_of(&l);
    l.tl.trustedCertificates = trusted;
    l.tl.trustedCertificatesSize = MANY;
    l.tl.trustedCrls = crls;
    l.tl.trustedCrlsSize = MANY;
    l.tl.issuerCertificatesSize = 0;
    l.tl.issuerCrlsSize = 0;
    push_anchors a;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_GOOD);
    CHECK(a.trustN == MANY && is_view(&a.trust[MANY - 1], &P.root.der));
    CHECK(a.crlN == MANY && is_view(&a.crls[MANY - 1], &P.root.crl));
    push_anchors_clear(&a);
}

static void test_anchors_refused(void) {
    static UA_Byte junk[] = {0x30, 0x82, 0x01, 0x00, 'j', 'u', 'n', 'k'};
    const UA_ByteString bad = {sizeof(junk), junk};
    tlist l;
    push_anchors a;
    /* nobody is trusted: a session without a trust list would take anyone */
    list_of(&l);
    l.tl.trustedCertificatesSize = 0;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    push_anchors_clear(&a);
    /* a damaged certificate vouches for nobody; the others stay */
    list_of(&l);
    l.trusted[0] = bad;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_GOOD);
    CHECK(a.trustN == 2 && is_view(&a.trust[0], &P.mid.der));
    push_anchors_clear(&a);
    l.tl.trustedCertificatesSize = 1;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    push_anchors_clear(&a);
    /* a damaged CRL, in either list, is not skipped */
    list_of(&l);
    l.trustedCrls[1] = bad;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN);
    push_anchors_clear(&a);
    list_of(&l);
    l.issuerCrls[0] = bad;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN);
    push_anchors_clear(&a);
}

/* A session takes issuers only while all lists stay below 64 KiB */
static void test_issuers_left_out(void) {
    enum { MANY = 200 };
    UA_ByteString trusted[MANY];
    for(size_t i = 0; i < MANY; i++)
        trusted[i] = P.root.der;
    CHECK(MANY * P.root.der.length > 65535);
    tlist l;
    list_of(&l);
    l.tl.trustedCertificates = trusted;
    l.tl.trustedCertificatesSize = MANY;
    push_anchors a;
    CHECK_EQ_INT(push_anchors_init(&a, &l.tl), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(a.issuerN, 0);
    CHECK_EQ_INT(a.issuersLeftOut, 3);
    CHECK(a.trustN == MANY && a.crlN == 5 && is_view(&a.crls[4], &P.inter.crl));
    push_anchors_clear(&a);
}

/* ---- push_trust_accepts ---- */

static UA_StatusCode accepts(const UA_TrustListDataType *tl, const UA_ByteString *der) {
    const gds_buf cert = {der->data, der->length};
    return push_trust_accepts(tl, &cert);
}

static void test_accepts(void) {
    tlist l;
    list_of(&l);
    CHECK_EQ_INT(accepts(&l.tl, &P.byRoot.der), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(accepts(&l.tl, &P.byInter.der), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(accepts(&l.tl, &P.byMid.der), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(accepts(&l.tl, &P.pinned.der), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(accepts(&l.tl, &P.byOther.der), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    CHECK_EQ_INT(accepts(&l.tl, &P.foreign.der), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    CHECK(accepts(&l.tl, &P.forged.der) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(accepts(&l.tl, &P.expired.der), UA_STATUSCODE_BADCERTIFICATETIMEINVALID);
    const UA_ByteString none = UA_BYTESTRING_NULL;
    CHECK_EQ_INT(accepts(&l.tl, &none), UA_STATUSCODE_BADCERTIFICATEINVALID);
    l.trustedCrls[0] = P.rootCrlRevoked;
    CHECK_EQ_INT(accepts(&l.tl, &P.byRoot.der), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    /* no CRL of its CA in the list */
    l.trustedCrls[0] = P.other.crl;
    CHECK_EQ_INT(accepts(&l.tl, &P.byRoot.der), UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN);
    /* an empty TrustedCertificates is written: nobody is trusted */
    l.tl.trustedCertificatesSize = 0;
    CHECK_EQ_INT(accepts(&l.tl, &P.pinned.der), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    /* TrustedCertificates is not written: the Server keeps what it has */
    l.tl.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCRLS;
    CHECK_EQ_INT(accepts(&l.tl, &P.foreign.der), UA_STATUSCODE_GOOD);
}

/* A chain in the file does not help: a session sends the leaf alone */
static void test_accepts_leaf_only(void) {
    tlist l;
    list_of(&l);
    l.tl.issuerCertificatesSize = 2; /* without inter */
    UA_ByteString chain;
    size_t n = P.byInter.der.length;
    if(!CHECK(UA_ByteString_allocBuffer(&chain, n + P.inter.der.length) == UA_STATUSCODE_GOOD))
        return;
    memcpy(chain.data, P.byInter.der.data, n);
    memcpy(chain.data + n, P.inter.der.data, P.inter.der.length);
    CHECK_EQ_INT(accepts(&l.tl, &chain), UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE);
    l.tl.issuerCertificatesSize = 3;
    CHECK_EQ_INT(accepts(&l.tl, &chain), UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&chain);
}

int main(void) {
    if(CHECK(setup())) {
        test_vouches();
        test_vouches_bound();
        test_anchors();
        test_anchors_many();
        test_anchors_refused();
        test_issuers_left_out();
        test_accepts();
        test_accepts_leaf_only();
    }
    teardown();
    return CHECK_DONE();
}
