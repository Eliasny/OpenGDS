/* OpenGDS frontends' shared base: the parts without a display.
 * - ogui_cert: names, key, signature, SANs, CA flags, validity texts, CRL
 *   facts, a CRL that lists a serial, PEM as well as DER, garbage refused;
 * - ogui_trustdiff: the demo's GDS and device lists (same, only at one
 *   side, a newer CRL), identical lists, an empty side;
 * - CAs and CRLs made here: cA without keyCertSign, which of two CRLs is
 *   newer, who signed a CRL, delta and distribution point lists;
 * - ogui_text: every name in the table is open62541's name for its code,
 *   unknown codes, the one-line form, the Severity to priority bands;
 * - no pass phrase asked at the terminal: each entry point of the base sets
 *   OpenSSL's UI method by itself.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/types.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ui.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "check.h"
#include "demo_certs.h"
#include "ogui_alarm.h"
#include "ogui_cert.h"
#include "ogui_session.h"
#include "ogui_text.h"
#include "ogui_trustdiff.h"

#include "common/banned.h"

static const unsigned char *data(GBytes *b, size_t *len) {
    gsize l = 0;
    const unsigned char *d = g_bytes_get_data(b, &l);
    *len = l;
    return d;
}

/* ---- no pass phrase at the terminal ----
 * Each entry point of the base sets OpenSSL's UI method by itself
 * (common/no_prompt.h); what the method then does is the subject of
 * tests/unit/test_no_prompt.c. Each case is a child process of its own,
 * without a terminal, so that no earlier call has set the method. */
#define STILL_RUNNING (-1)

static demo_certs *forChild; /* what the children read */

/* The cases: 0 is success, 2 a case that could not be made */
static int read_cert(void) {
    size_t len;
    const unsigned char *der = data(forChild->plc1, &len);
    ogui_cert_info c;
    if(UI_get_default_method() != UI_OpenSSL() || !ogui_cert_parse(der, len, &c))
        return 2;
    return UI_get_default_method() != UI_OpenSSL() ? 0 : 1;
}

static int read_crl(void) {
    size_t len;
    const unsigned char *der = data(forChild->gds[1]->pdata[0], &len);
    ogui_crl_info c;
    if(UI_get_default_method() != UI_OpenSSL() || !ogui_crl_parse(der, len, &c))
        return 2;
    return UI_get_default_method() != UI_OpenSSL() ? 0 : 1;
}

static int new_session(void) {
    GBytes *none = g_bytes_new(NULL, 0);
    (void)ogui_session_new(none, none); /* goes with the process */
    return UI_get_default_method() != UI_OpenSSL() ? 0 : 1;
}

static int fetch_cert(void) {
    ogui_fetch_server_cert("", 1, NULL, NULL); /* no main loop: never reported */
    return UI_get_default_method() != UI_OpenSSL() ? 0 : 1;
}

/* The case's result, or STILL_RUNNING after `ms`: the child is then killed */
static int in_child(int (*run)(void), int ms) {
    int fd[2];
    if(!CHECK(pipe(fd) == 0))
        return 2;
    const pid_t pid = fork();
    if(pid == 0) {
        /* no terminal, a pipe as standard input: a case that waited would end by the limit */
        if(setsid() < 0 || dup2(fd[0], STDIN_FILENO) < 0 || close(fd[1]) != 0)
            _exit(2);
        _exit(run());
    }
    int result = STILL_RUNNING, status = 0;
    const struct timespec tick = {0, 10000000L}; /* 10 ms */
    for(int i = 0; CHECK(pid > 0) && i < ms / 10; i++) {
        if(waitpid(pid, &status, WNOHANG) == pid) {
            result = WIFEXITED(status) ? WEXITSTATUS(status) : 2;
            break;
        }
        (void)nanosleep(&tick, NULL);
    }
    if(result == STILL_RUNNING && pid > 0)
        CHECK(kill(pid, SIGKILL) == 0 && waitpid(pid, &status, 0) == pid);
    (void)close(fd[0]);
    (void)close(fd[1]);
    return result;
}

/* A program that embeds the base need not call gds_no_prompt(). This is the
 * parent's first call into the base. */
static void test_no_prompt(demo_certs *d) {
    size_t len;
    const unsigned char *der = data(d->plc1, &len);
    X509 *x = d2i_X509(NULL, &der, (long)len);
    BIO *b = BIO_new(BIO_s_mem());
    char *pem = NULL;
    long n = x && b && PEM_write_bio_X509(b, x) == 1 ? BIO_get_mem_data(b, &pem) : 0;
    if(CHECK(n > 0 && pem)) {
        ogui_cert_info c;
        CHECK(UI_get_default_method() == UI_OpenSSL());
        CHECK(ogui_cert_parse((const unsigned char *)pem, (size_t)n, &c));
        CHECK(UI_get_default_method() != UI_OpenSSL());
    }
    BIO_free(b);
    X509_free(x);
}

static void test_cert(demo_certs *d) {
    size_t len;
    const unsigned char *der = data(d->plc1, &len);
    ogui_cert_info c;
    CHECK(ogui_cert_parse(der, len, &c));
    CHECK(strcmp(c.subject, "CN=PLC 1, O=Plant 1") == 0);
    CHECK(strcmp(c.issuer, "CN=Plant 1 CA (RSA), O=Plant 1") == 0);
    CHECK(strcmp(c.commonName, "PLC 1") == 0);
    CHECK(strcmp(c.key, "RSA 2048") == 0 && c.keyKind == OGUI_KEY_RSA);
    CHECK(strcmp(c.signature, "SHA-256") == 0);
    CHECK(strcmp(c.applicationUri, "urn:plant1:line1:plc1") == 0);
    CHECK(c.dnsN == 1 && strcmp(c.dns[0], "plc1") == 0);
    CHECK(strcmp(c.serial, "4F 1A 9C") == 0);
    CHECK(!c.isCa && !c.selfSigned && c.digitalSignature && c.keyEncipherment && !c.keyCertSign);
    CHECK(strlen(c.sha1) == 20 * 3 - 1 && strlen(c.sha256) == 32 * 3 - 1);
}

/* validity: made 102 days ago for 365 days */
/* Brainpool and EdDSA keys: a certificate and a request of each are read
 * with the same name */
typedef struct {
    const char *alg, *curve, *name, *signature;
    ogui_key_kind kind;
    int bits; /* of the curve; 0: not compared */
} curve_key;

static void check_curve_cert(const curve_key *k, const unsigned char *der, int len) {
    ogui_cert_info c;
    if(!CHECK(len > 0 && ogui_cert_parse(der, (size_t)len, &c)))
        return;
    CHECK(strcmp(c.key, k->name) == 0);
    CHECK(strcmp(c.signature, k->signature) == 0);
    CHECK_EQ_INT(c.keyKind, k->kind);
    CHECK(k->bits == 0 || c.keyBits == k->bits);
}

static void check_curve_request(const curve_key *k, const unsigned char *der, int len) {
    char name[OGUI_SHORT_MAX] = "";
    ogui_key_kind kind = OGUI_KEY_UNKNOWN;
    int bits = 0;
    if(!CHECK(len > 0 && ogui_csr_key(der, (size_t)len, name, &kind, &bits)))
        return;
    CHECK(strcmp(name, k->name) == 0);
    CHECK_EQ_INT(kind, k->kind);
    CHECK(bits > 0 && (k->bits == 0 || bits == k->bits));
    /* half a request is none */
    CHECK(!ogui_csr_key(der, (size_t)len / 2, name, &kind, &bits));
    CHECK(!name[0] && kind == OGUI_KEY_UNKNOWN && bits == 0);
}

static void test_curve_key(const curve_key *k) {
    EVP_PKEY *key = k->curve ? EVP_PKEY_Q_keygen(NULL, NULL, k->alg, k->curve)
                             : EVP_PKEY_Q_keygen(NULL, NULL, k->alg);
    const EVP_MD *md = !k->curve ? NULL : k->bits == 256 ? EVP_sha256() : EVP_sha384();
    X509 *x = X509_new();
    X509_REQ *req = X509_REQ_new();
    unsigned char *cd = NULL, *rd = NULL;
    CHECK(key && x && req && X509_gmtime_adj(X509_getm_notBefore(x), -3600) &&
          X509_gmtime_adj(X509_getm_notAfter(x), 3600) && X509_set_pubkey(x, key) == 1 &&
          X509_sign(x, key, md) > 0 && X509_REQ_set_pubkey(req, key) == 1 &&
          X509_REQ_sign(req, key, md) > 0);
    int cl = i2d_X509(x, &cd), rl = i2d_X509_REQ(req, &rd);
    check_curve_cert(k, cd, cl);
    check_curve_request(k, rd, rl);
    /* a certificate is no request */
    char name[OGUI_SHORT_MAX] = "";
    ogui_key_kind kind = OGUI_KEY_UNKNOWN;
    int bits = 0;
    CHECK(cl > 0 && !ogui_csr_key(cd, (size_t)cl, name, &kind, &bits));
    OPENSSL_free(cd);
    OPENSSL_free(rd);
    X509_free(x);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
}

static void test_curve_keys(void) {
    static const curve_key k[] = {
        {"EC", "brainpoolP256r1", "Brainpool 256", "SHA-256", OGUI_KEY_EC, 256},
        {"EC", "brainpoolP384r1", "Brainpool 384", "SHA-384", OGUI_KEY_EC, 384},
        {"ED25519", NULL, "Ed25519", "Ed25519", OGUI_KEY_EDDSA, 0},
        {"ED448", NULL, "Ed448", "Ed448", OGUI_KEY_EDDSA, 0},
    };
    for(size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++)
        test_curve_key(&k[i]);
}

static void test_validity(demo_certs *d) {
    size_t len;
    const unsigned char *der = data(d->plc1, &len);
    ogui_cert_info c;
    if(!CHECK(ogui_cert_parse(der, len, &c)))
        return;
    char t[64];
    time_t now = time(NULL);
    ogui_validity_text(&c, now, 30, t, sizeof(t));
    CHECK(strcmp(t, "Valid") == 0);
    ogui_validity_text(&c, c.notAfter - (time_t)6 * 86400 - 100, 30, t, sizeof(t));
    CHECK(strcmp(t, "Expires in 6 days") == 0);
    ogui_validity_text(&c, c.notAfter + (time_t)3 * 86400 + 100, 30, t, sizeof(t));
    CHECK(strcmp(t, "Expired 3 days ago") == 0);
    ogui_validity_text(&c, c.notBefore - 10, 30, t, sizeof(t));
    CHECK(strcmp(t, "Not valid yet") == 0);
}

/* the CA, the same certificate as PEM, and what is no certificate */
static void test_other_certs(demo_certs *d) {
    size_t len;
    const unsigned char *der = data(d->plc1, &len);
    ogui_cert_info c;
    if(!CHECK(ogui_cert_parse(der, len, &c)))
        return;

    /* the CA: self-signed authority */
    size_t caLen;
    const unsigned char *ca = data(d->plantCa, &caLen);
    ogui_cert_info a;
    CHECK(ogui_cert_parse(ca, caLen, &a));
    CHECK(a.isCa && a.selfSigned && a.keyCertSign && a.crlSign);

    /* PEM of the same certificate */
    char *b64 = g_base64_encode(der, g_bytes_get_size(d->plc1));
    char *pem = g_strdup_printf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", b64);
    ogui_cert_info p;
    CHECK(ogui_cert_parse((const unsigned char *)pem, strlen(pem), &p));
    CHECK(strcmp(p.sha256, c.sha256) == 0);
    g_free(pem);
    g_free(b64);

    /* garbage, a truncated certificate, nothing */
    static const unsigned char junk[] = "not a certificate";
    CHECK(!ogui_cert_parse(junk, sizeof(junk), &p) && p.subject[0] == '\0');
    CHECK(!ogui_cert_parse(der, len / 2, &p));
    CHECK(!ogui_cert_parse(NULL, 0, &p));
}

static void test_crl(demo_certs *d) {
    /* the GDS's newer RSA CRL (number 2, serial 3B 07 E1 revoked) */
    GBytes *crl = d->gds[1]->pdata[0];
    size_t len, clen;
    const unsigned char *der = data(crl, &len);
    ogui_crl_info c;
    CHECK(ogui_crl_parse(der, len, &c));
    CHECK(c.hasCrlNumber && c.crlNumber == 2 && c.entries == 1);
    CHECK(strcmp(c.issuerCommonName, "Plant 1 CA (RSA)") == 0);
    CHECK(c.nextUpdate > c.thisUpdate);
    const unsigned char *ca = data(d->plantCa, &clen);
    CHECK(ogui_crl_signed_by(der, len, ca, clen));
    size_t plen;
    const unsigned char *plc = data(d->plc1, &plen);
    CHECK(!ogui_crl_lists(der, len, plc, plen)); /* PLC 1 is not revoked */
    CHECK(!ogui_crl_parse(ca, clen, &c));        /* a certificate is no CRL */
}

/* ---- CAs and CRLs made here ---- */

#define KEY_BITS 2048

static X509 *make_ca(const char *cn, EVP_PKEY *key, const char *usage) {
    X509 *x = X509_new();
    if(!x)
        return NULL;
    X509_NAME *n = X509_get_subject_name(x);
    bool ok = X509_set_version(x, X509_VERSION_3) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(x), 1) == 1 &&
              X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1,
                                         0) == 1 &&
              X509_set_issuer_name(x, n) == 1 && X509_gmtime_adj(X509_getm_notBefore(x), -60) &&
              X509_gmtime_adj(X509_getm_notAfter(x), 86400) && X509_set_pubkey(x, key) == 1;
    X509_EXTENSION *bc = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
    X509_EXTENSION *ku = X509V3_EXT_conf_nid(NULL, NULL, NID_key_usage, usage);
    ok = ok && bc && ku && X509_add_ext(x, bc, -1) == 1 && X509_add_ext(x, ku, -1) == 1 &&
         X509_sign(x, key, EVP_sha256()) > 0;
    X509_EXTENSION_free(bc);
    X509_EXTENSION_free(ku);
    CHECK(ok);
    return x;
}

static GBytes *cert_der(X509 *x) {
    unsigned char *der = NULL;
    int n = i2d_X509(x, &der);
    GBytes *b = g_bytes_new(der, n > 0 ? (gsize)n : 0);
    OPENSSL_free(der);
    X509_free(x);
    return b;
}

/* number < 0: no CRLNumber; extension 0, NID_delta_crl or
 * NID_issuing_distribution_point; thisUpdate `age` seconds ago */
static GBytes *make_crl(const char *issuer, EVP_PKEY *key, long number, long age, int extension) {
    X509_CRL *c = X509_CRL_new();
    X509_NAME *n = X509_NAME_new();
    ASN1_TIME *last = X509_gmtime_adj(NULL, -age), *next = X509_gmtime_adj(NULL, 86400);
    ASN1_INTEGER *num = ASN1_INTEGER_new();
    bool ok = c && n && last && next && num &&
              X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)issuer, -1,
                                         -1, 0) == 1 &&
              X509_CRL_set_version(c, X509_CRL_VERSION_2) == 1 &&
              X509_CRL_set_issuer_name(c, n) == 1 && X509_CRL_set1_lastUpdate(c, last) == 1 &&
              X509_CRL_set1_nextUpdate(c, next) == 1;
    if(ok && number >= 0)
        ok = ASN1_INTEGER_set(num, number) == 1 &&
             X509_CRL_add1_ext_i2d(c, NID_crl_number, num, 0, 0) == 1;
    if(ok && extension == NID_delta_crl)
        ok = ASN1_INTEGER_set(num, 1) == 1 && X509_CRL_add1_ext_i2d(c, NID_delta_crl, num, 1, 0) == 1;
    if(ok && extension == NID_issuing_distribution_point) {
        ISSUING_DIST_POINT *idp = ISSUING_DIST_POINT_new();
        ok = idp != NULL;
        if(ok) {
            idp->onlyuser = 0xFF;
            ok = X509_CRL_add1_ext_i2d(c, NID_issuing_distribution_point, idp, 1, 0) == 1;
        }
        ISSUING_DIST_POINT_free(idp);
    }
    ok = ok && X509_CRL_sign(c, key, EVP_sha256()) > 0;
    CHECK(ok);
    unsigned char *der = NULL;
    int len = ok ? i2d_X509_CRL(c, &der) : 0;
    GBytes *b = g_bytes_new(der, len > 0 ? (gsize)len : 0);
    OPENSSL_free(der);
    ASN1_INTEGER_free(num);
    ASN1_TIME_free(last);
    ASN1_TIME_free(next);
    X509_NAME_free(n);
    X509_CRL_free(c);
    return b;
}

static ogui_crl_info crl_info(GBytes *b) {
    size_t len;
    const unsigned char *d = data(b, &len);
    ogui_crl_info ci;
    CHECK(ogui_crl_parse(d, len, &ci));
    g_bytes_unref(b);
    return ci;
}

static bool signed_by(GBytes *crl, GBytes *ca) {
    size_t len, clen;
    const unsigned char *d = data(crl, &len), *c = data(ca, &clen);
    return ogui_crl_signed_by(d, len, c, clen);
}

static void test_authority(void) {
    EVP_PKEY *k1 = EVP_RSA_gen(KEY_BITS), *k2 = EVP_RSA_gen(KEY_BITS);
    if(!CHECK(k1 && k2))
        return;
    /* cA without keyCertSign is a CA too */
    GBytes *odd = cert_der(make_ca("Odd CA", k1, "critical,digitalSignature"));
    size_t len;
    const unsigned char *d = data(odd, &len);
    ogui_cert_info ci;
    CHECK(ogui_cert_parse(d, len, &ci));
    CHECK(ci.isCa);

    const char *usage = "critical,keyCertSign,cRLSign";
    GBytes *ca = cert_der(make_ca("CA 1", k1, usage));
    GBytes *sameName = cert_der(make_ca("CA 1", k2, usage));
    GBytes *sameKey = cert_der(make_ca("CA 2", k1, usage));
    GBytes *crl = make_crl("CA 1", k1, 1, 0, 0);
    CHECK(signed_by(crl, ca));
    CHECK(!signed_by(crl, sameName));
    CHECK(!signed_by(crl, sameKey));
    CHECK(!signed_by(ca, ca)); /* a certificate is no CRL */

    /* by CRLNumber, although number 2 says it is older */
    ogui_crl_info one = crl_info(make_crl("CA 1", k1, 1, 10, 0));
    ogui_crl_info two = crl_info(make_crl("CA 1", k1, 2, 1000, 0));
    CHECK(ogui_crl_newer(&two, &one) && !ogui_crl_newer(&one, &two));
    ogui_crl_info old = crl_info(make_crl("CA 1", k1, -1, 1000, 0));
    ogui_crl_info fresh = crl_info(make_crl("CA 1", k1, -1, 10, 0));
    CHECK(ogui_crl_newer(&fresh, &old) && !ogui_crl_newer(&old, &fresh));

    CHECK(!one.partial);
    CHECK(crl_info(make_crl("CA 1", k1, 3, 0, NID_delta_crl)).partial);
    CHECK(crl_info(make_crl("CA 1", k1, 4, 0, NID_issuing_distribution_point)).partial);

    g_bytes_unref(odd);
    g_bytes_unref(ca);
    g_bytes_unref(sameName);
    g_bytes_unref(sameKey);
    g_bytes_unref(crl);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
}

static ogui_blob *blobs(GPtrArray *a) {
    ogui_blob *b = g_new0(ogui_blob, a->len + 1);
    for(guint i = 0; i < a->len; i++) {
        gsize l = 0;
        b[i].data = g_bytes_get_data(a->pdata[i], &l);
        b[i].len = l;
    }
    return b;
}

/* What differs between the GDS's list and the device's */
static void check_rows(const ogui_trust_diff *diff) {
    size_t newer = 0, onlyA = 0, onlyB = 0;
    for(size_t i = 0; i < diff->n; i++) {
        const ogui_diff_row *r = &diff->rows[i];
        if(r->state == OGUI_DIFF_A_NEWER) {
            newer++;
            CHECK(r->isCrl && r->crl.crlNumber == 2 && r->crlB.crlNumber == 1);
        }
        if(r->state == OGUI_DIFF_ONLY_A) {
            onlyA++;
            CHECK(!r->isCrl && strcmp(r->cert.commonName, "Test bench laptop") == 0);
        }
        if(r->state == OGUI_DIFF_ONLY_B) {
            onlyB++;
            CHECK(!r->isCrl && strcmp(r->cert.commonName, "Old engineering laptop") == 0);
        }
    }
    CHECK(newer == 1 && onlyA == 1 && onlyB == 1);
}

/* a certificate trusted at one side and issuer-only at the other */
static void test_moved(demo_certs *d) {
    ogui_blob *ca = blobs(d->gds[0]);
    ogui_trust_list t1 = {ca, 1, NULL, 0, NULL, 0, NULL, 0};
    ogui_trust_list t2 = {NULL, 0, NULL, 0, ca, 1, NULL, 0};
    ogui_trust_diff diff;
    CHECK(ogui_trust_diff_compute(&t1, &t2, &diff));
    CHECK(diff.n == 1 && diff.rows[0].state == OGUI_DIFF_MOVED && diff.changed == 1);
    ogui_trust_diff_clear(&diff);
    g_free(ca);
}

static void test_diff(demo_certs *d) {
    ogui_trust_list a, b;
    ogui_blob *pa[4], *pb[4];
    demo_certs_list(d, FALSE, &a, pa);
    demo_certs_list(d, TRUE, &b, pb);
    ogui_trust_diff diff;
    CHECK(ogui_trust_diff_compute(&a, &b, &diff));
    /* GDS: Plant RSA, Plant P-256, Vendor CA, laptop; CRLs RSA#2, P-256, Vendor; issuer root.
     * Device: the same CAs, an old laptop; CRLs RSA#1, P-256, Vendor; issuer root. */
    CHECK(diff.n == 9);
    CHECK(diff.same == 6 && diff.onlyA == 1 && diff.onlyB == 1 && diff.changed == 1);
    check_rows(&diff);
    /* order: trusted certificates, trusted CRLs, then issuers */
    CHECK(!diff.rows[0].isCrl && diff.rows[0].part == OGUI_TL_TRUSTED);
    CHECK(diff.rows[diff.n - 1].part == OGUI_TL_ISSUER);
    char t[96];
    CHECK(strcmp(ogui_diff_state_text(OGUI_DIFF_A_NEWER, "GDS", "PLC 5", t, sizeof(t)),
                 "Newer at GDS") == 0);
    ogui_trust_diff_clear(&diff);

    /* the same list on both sides */
    CHECK(ogui_trust_diff_compute(&a, &a, &diff));
    CHECK(diff.n == 8 && diff.same == 8 && diff.onlyA == 0 && diff.onlyB == 0 && diff.changed == 0);
    ogui_trust_diff_clear(&diff);

    /* an empty side: everything is only at the other */
    ogui_trust_list empty;
    memset(&empty, 0, sizeof(empty));
    CHECK(ogui_trust_diff_compute(&empty, &b, &diff));
    CHECK(diff.n == 8 && diff.onlyB == 8);
    ogui_trust_diff_clear(&diff);
    for(int i = 0; i < 4; i++) {
        g_free(pa[i]);
        g_free(pb[i]);
    }
}

static void test_text(void) {
    /* every named code matches open62541's name */
    static const uint32_t codes[] = {
        0x80830000u, 0x80AC0000u, 0x80AE0000u, 0x80AD0000u, 0x80860000u, 0x808A0000u, 0x800D0000u,
        0x800A0000u, 0x80050000u, 0x80820000u, 0x80550000u, 0x80E60000u, 0x801A0000u, 0x80120000u,
        0x80140000u, 0x801D0000u, 0x801B0000u, 0x80170000u, 0x80160000u, 0x80180000u, 0x810D0000u,
        0x80130000u, 0x80200000u, 0x80210000u, 0x801F0000u, 0x80250000u, 0x80260000u, 0x80560000u,
        0x80AB0000u, 0x80AF0000u, 0x80E40000u, 0x800F0000u, 0x81130000u, 0x803E0000u, 0x80340000u,
        0x803D0000u, 0x80750000u, 0x81150000u, 0x80CD0000u, 0x80CF0000u, 0x80990000u, 0x809A0000u,
        0x80E80000u, 0x80B80000u, 0x80B90000u, 0x80080000u, 0x80100000u, 0x80EE0000u, 0x80040000u,
        0x800E0000u, 0x800C0000u, 0x80030000u, 0x80020000u, 0x809F0000u, 0x803C0000u,
        0x803B0000u, 0x803A0000u, 0x80150000u, 0x806D0000u,
    };
    for(size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        ogui_status_text t = ogui_status_describe(codes[i]);
        const char *ua = UA_StatusCode_name(codes[i]);
        if(!t.name || strcmp(t.name, ua) != 0)
            printf("0x%08X: table %s, open62541 %s\n", codes[i], t.name ? t.name : "-", ua);
        CHECK(t.name && strcmp(t.name, ua) == 0);
        CHECK(t.what && *t.what && t.todo);
    }
}

static void test_lines(void) {
    /* info bits are ignored */
    CHECK(strcmp(ogui_status_describe(0x801F0400u).name, "BadUserAccessDenied") == 0);
    ogui_status_text unknown = ogui_status_describe(0x80FF0000u);
    CHECK(unknown.name == NULL && strstr(unknown.what, "refused"));
    char line[256];
    ogui_status_line(0x801F0000u, "Approve the request", line, sizeof(line));
    CHECK(strcmp(line, "Approve the request failed: Your user may not do this. Ask a SecurityAdmin "
                       "for the role that allows it. (BadUserAccessDenied)") == 0);
    ogui_status_line(0x80FF0000u, NULL, line, sizeof(line));
    CHECK(strstr(line, "(0x80FF0000)") != NULL);
    /* priority bands */
    CHECK(ogui_priority_from_severity(1000) == 1 && ogui_priority_from_severity(801) == 1);
    CHECK(ogui_priority_from_severity(800) == 2 && ogui_priority_from_severity(601) == 2);
    CHECK(ogui_priority_from_severity(600) == 3 && ogui_priority_from_severity(500) == 3);
    CHECK(ogui_priority_from_severity(401) == 3 && ogui_priority_from_severity(400) == 0);
    CHECK(ogui_priority_from_severity(1) == 0);
}

static void test_audit_types(void) {
    /* audit events of both namings get no marker */
    CHECK(ogui_event_is_audit("AuditSecurityEventType"));
    CHECK(ogui_event_is_audit("CertificateRevokedAuditEventType"));
    CHECK(!ogui_event_is_audit("CertificateExpirationAlarmType") && !ogui_event_is_audit(NULL));
    OguiEvent revoked = {.eventType = "CertificateRevokedAuditEventType", .severity = 500};
    CHECK_EQ_INT(ogui_event_priority(&revoked), 0);
}

int main(void) {
    demo_certs *d = demo_certs_new();
    forChild = d;
    CHECK_EQ_INT(in_child(read_cert, 5000), 0);
    CHECK_EQ_INT(in_child(read_crl, 5000), 0);
    CHECK_EQ_INT(in_child(new_session, 5000), 0);
    CHECK_EQ_INT(in_child(fetch_cert, 5000), 0);
    test_no_prompt(d);
    test_cert(d);
    test_curve_keys();
    test_validity(d);
    test_other_certs(d);
    test_crl(d);
    test_diff(d);
    test_moved(d);
    test_authority();
    test_text();
    test_lines();
    test_audit_types();
    demo_certs_free(d);
    return CHECK_DONE();
}
