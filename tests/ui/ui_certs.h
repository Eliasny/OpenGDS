/* OpenGDS UI tests - certificates made at run time, and the program's
 * certificate store of a test run (XDG_CONFIG_HOME).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_TEST_UI_CERTS_H
#define OPENGDS_TEST_UI_CERTS_H

#include <glib.h>
#include <glib/gstdio.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <string.h>

typedef struct {
    X509 *x;
    EVP_PKEY *key;
    GBytes *der;
} test_cert;

static inline void test_cert_free(test_cert *c) {
    X509_free(c->x);
    EVP_PKEY_free(c->key);
    if(c->der)
        g_bytes_unref(c->der);
    memset(c, 0, sizeof(*c));
}

static inline gboolean test_cert_ext(X509 *x, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    const gboolean ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

/* Self-signed for issuer NULL; uri NULL: a CA. Valid from `from` seconds from
 * now; comment: the length of an extension that only makes it big */
static inline gboolean test_cert_make(test_cert *c, const char *cn, const test_cert *issuer,
                                      const char *uri, long from, size_t comment) {
    static long serial = 1;
    c->key = EVP_RSA_gen(2048);
    c->x = X509_new();
    if(!c->key || !c->x)
        return FALSE;
    X509 *up = issuer ? issuer->x : c->x;
    X509_NAME *name = X509_get_subject_name(c->x);
    gboolean ok = X509_set_version(c->x, 2) == 1 &&
                  ASN1_INTEGER_set(X509_get_serialNumber(c->x), serial++) == 1 &&
                  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn,
                                             -1, -1, 0) == 1 &&
                  X509_set_issuer_name(c->x, X509_get_subject_name(up)) == 1 &&
                  X509_gmtime_adj(X509_getm_notBefore(c->x), from) &&
                  X509_gmtime_adj(X509_getm_notAfter(c->x), 86400L * 30) &&
                  X509_set_pubkey(c->x, c->key) == 1 &&
                  test_cert_ext(c->x, up, NID_basic_constraints,
                                uri ? "CA:FALSE" : "critical,CA:TRUE") &&
                  test_cert_ext(c->x, up, NID_subject_key_identifier, "hash");
    if(uri) {
        char *san = g_strdup_printf("URI:%s,IP:127.0.0.1", uri);
        ok = ok && test_cert_ext(c->x, up, NID_subject_alt_name, san);
        g_free(san);
    }
    if(comment) {
        char *text = g_strnfill(comment, 'x');
        ok = ok && test_cert_ext(c->x, up, NID_netscape_comment, text);
        g_free(text);
    }
    ok = ok && X509_sign(c->x, issuer ? issuer->key : c->key, EVP_sha256()) > 0;
    unsigned char *der = NULL;
    const int n = ok ? i2d_X509(c->x, &der) : -1;
    if(n > 0)
        c->der = g_bytes_new(der, (gsize)n);
    OPENSSL_free(der);
    return n > 0;
}

/* Adds a keyUsage and signs the certificate, a self-signed one, again */
static inline gboolean test_cert_add_usage(test_cert *c, const char *usage) {
    unsigned char *der = NULL;
    const int n = test_cert_ext(c->x, c->x, NID_key_usage, usage) &&
                          X509_sign(c->x, c->key, EVP_sha256()) > 0
                      ? i2d_X509(c->x, &der)
                      : -1;
    if(n > 0) {
        g_bytes_unref(c->der);
        c->der = g_bytes_new(der, (gsize)n);
    }
    OPENSSL_free(der);
    return n > 0;
}

/* An empty revocation list of ca */
static inline GBytes *test_crl_make(const test_cert *ca) {
    X509_CRL *crl = X509_CRL_new();
    ASN1_TIME *now = X509_gmtime_adj(NULL, -3600), *next = X509_gmtime_adj(NULL, 86400L);
    unsigned char *der = NULL;
    int n = -1;
    if(crl && now && next && X509_CRL_set_version(crl, 1) == 1 &&
       X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca->x)) == 1 &&
       X509_CRL_set1_lastUpdate(crl, now) == 1 && X509_CRL_set1_nextUpdate(crl, next) == 1 &&
       X509_CRL_sign(crl, ca->key, EVP_sha256()) > 0)
        n = i2d_X509_CRL(crl, &der);
    GBytes *b = n > 0 ? g_bytes_new(der, (gsize)n) : NULL;
    OPENSSL_free(der);
    ASN1_TIME_free(now);
    ASN1_TIME_free(next);
    X509_CRL_free(crl);
    return b;
}

/* a followed by b, which may be NULL */
static inline GBytes *test_join(GBytes *a, GBytes *b) {
    GByteArray *all = g_byte_array_new();
    gsize al = 0, bl = 0;
    const guint8 *ad = g_bytes_get_data(a, &al), *bd = b ? g_bytes_get_data(b, &bl) : NULL;
    g_byte_array_append(all, ad, (guint)al);
    if(bd)
        g_byte_array_append(all, bd, (guint)bl);
    return g_byte_array_free_to_bytes(all);
}

/* The files of pki/trusted or pki/issuers: counted, and removed if asked. Only
 * in a settings folder a test has chosen */
static inline guint test_pki(const char *sub, gboolean del) {
    if(!g_getenv("XDG_CONFIG_HOME"))
        return G_MAXUINT;
    char *dir = g_build_filename(g_get_user_config_dir(), "opengds", "pki", sub, NULL);
    GDir *d = g_dir_open(dir, 0, NULL);
    const char *n;
    guint count = 0;
    while(d && (n = g_dir_read_name(d))) {
        count++;
        if(del) {
            char *p = g_build_filename(dir, n, NULL);
            (void)g_remove(p);
            g_free(p);
        }
    }
    if(d)
        g_dir_close(d);
    g_free(dir);
    return count;
}

static inline void test_pki_empty(void) {
    (void)test_pki("trusted", TRUE);
    (void)test_pki("issuers", TRUE);
}

#endif
