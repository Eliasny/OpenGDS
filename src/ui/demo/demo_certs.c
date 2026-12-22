/* OpenGDS frontends demo - sample certificates and CRLs made at start, so
 * the certificate viewer and the trust list comparison show real data
 * without files. Sample data only: never used to connect.
 * SPDX-License-Identifier: MPL-2.0 */
#include "demo_certs.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <string.h>

#include "common/banned.h"

typedef struct {
    X509 *x;
    EVP_PKEY *k;
} pair;

static GBytes *der_cert(X509 *x) {
    unsigned char *d = NULL;
    int l = i2d_X509(x, &d);
    GBytes *b = l > 0 ? g_bytes_new(d, (gsize)l) : NULL;
    OPENSSL_free(d);
    return b;
}

static void ext(X509 *x, X509 *issuer, int nid, const char *v) {
    X509V3_CTX c;
    X509V3_set_ctx_nodb(&c);
    X509V3_set_ctx(&c, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &c, nid, v);
    if(e)
        X509_add_ext(x, e, -1);
    X509_EXTENSION_free(e);
}

static pair make(const char *cn, const char *org, const pair *issuer, gboolean ca, gboolean ec,
                 long fromDays, long days, long serial, const char *uri, const char *dns) {
    pair p = {X509_new(), ec ? EVP_EC_gen("P-256") : EVP_RSA_gen(2048)};
    ASN1_INTEGER_set(X509_get_serialNumber(p.x), serial);
    X509_set_version(p.x, 2);
    X509_NAME *n = X509_get_subject_name(p.x);
    if(org)
        X509_NAME_add_entry_by_txt(n, "O", MBSTRING_UTF8, (const unsigned char *)org, -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_UTF8, (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(p.x, issuer ? X509_get_subject_name(issuer->x) : n);
    X509_gmtime_adj(X509_getm_notBefore(p.x), fromDays * 86400);
    X509_gmtime_adj(X509_getm_notAfter(p.x), (fromDays + days) * 86400);
    X509_set_pubkey(p.x, p.k);
    X509 *ix = issuer ? issuer->x : p.x;
    if(ca) {
        ext(p.x, ix, NID_basic_constraints, "critical,CA:TRUE");
        ext(p.x, ix, NID_key_usage, "critical,keyCertSign,cRLSign");
    } else {
        ext(p.x, ix, NID_basic_constraints, "critical,CA:FALSE");
        ext(p.x, ix, NID_key_usage,
            "critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment");
        ext(p.x, ix, NID_ext_key_usage, "serverAuth,clientAuth");
    }
    ext(p.x, ix, NID_subject_key_identifier, "hash");
    if(uri) {
        char *san = dns ? g_strdup_printf("URI:%s,DNS:%s", uri, dns) : g_strdup_printf("URI:%s", uri);
        ext(p.x, ix, NID_subject_alt_name, san);
        g_free(san);
    }
    X509_sign(p.x, issuer ? issuer->k : p.k, EVP_sha256());
    return p;
}

static GBytes *make_crl(const pair *ca, long number, const long *revoked, size_t n, long ageDays) {
    X509_CRL *c = X509_CRL_new();
    X509_CRL_set_version(c, 1);
    X509_CRL_set_issuer_name(c, X509_get_subject_name(ca->x));
    ASN1_TIME *t = X509_gmtime_adj(NULL, -ageDays * 86400);
    ASN1_TIME *nx = X509_gmtime_adj(NULL, (7 - ageDays) * 86400);
    X509_CRL_set1_lastUpdate(c, t);
    X509_CRL_set1_nextUpdate(c, nx);
    for(size_t i = 0; i < n; i++) {
        X509_REVOKED *r = X509_REVOKED_new();
        ASN1_INTEGER *s = ASN1_INTEGER_new();
        ASN1_INTEGER_set(s, revoked[i]);
        X509_REVOKED_set_serialNumber(r, s);
        X509_REVOKED_set_revocationDate(r, t);
        X509_CRL_add0_revoked(c, r);
        ASN1_INTEGER_free(s);
    }
    ASN1_INTEGER *num = ASN1_INTEGER_new();
    ASN1_INTEGER_set(num, number);
    X509_CRL_add1_ext_i2d(c, NID_crl_number, num, 0, 0);
    ASN1_INTEGER_free(num);
    X509_CRL_sort(c);
    X509_CRL_sign(c, ca->k, EVP_sha256());
    unsigned char *d = NULL;
    int l = i2d_X509_CRL(c, &d);
    GBytes *b = l > 0 ? g_bytes_new(d, (gsize)l) : NULL;
    OPENSSL_free(d);
    ASN1_TIME_free(t);
    ASN1_TIME_free(nx);
    X509_CRL_free(c);
    return b;
}

static void pair_free(pair *p) {
    X509_free(p->x);
    EVP_PKEY_free(p->k);
}

static void add(GPtrArray *a, GBytes *b) {
    if(b)
        g_ptr_array_add(a, b);
}

demo_certs *demo_certs_new(void) {
    demo_certs *d = g_new0(demo_certs, 1);
    for(int i = 0; i < 4; i++) {
        d->gds[i] = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
        d->device[i] = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    }
    pair plant = make("Plant 1 CA (RSA)", "Plant 1", NULL, TRUE, FALSE, -46, 3652, 1, NULL, NULL);
    pair plantEc = make("Plant 1 CA (P-256)", "Plant 1", NULL, TRUE, TRUE, -46, 3652, 2, NULL, NULL);
    pair vroot = make("Vendor root CA", "Vendor", NULL, TRUE, FALSE, -400, 4800, 3, NULL, NULL);
    pair vca = make("Vendor remote access CA", "Vendor", &vroot, TRUE, FALSE, -300, 1200, 4, NULL, NULL);
    pair laptop = make("Test bench laptop", "Plant 1", NULL, FALSE, FALSE, -280, 365 + 80, 5,
                       "urn:plant1:bench:laptop", "bench-laptop");
    pair old = make("Old engineering laptop", "Plant 1", NULL, FALSE, FALSE, -900, 1000, 6,
                    "urn:plant1:eng:old", "eng-old");
    pair plc = make("PLC 1", "Plant 1", &plant, FALSE, FALSE, -102, 365, 0x4f1a9c, "urn:plant1:line1:plc1",
                    "plc1");
    d->plc1 = der_cert(plc.x);
    d->plantCa = der_cert(plant.x);
    long revoked[] = {0x3b07e1};
    GBytes *crlNew = make_crl(&plant, 2, revoked, 1, 0);
    GBytes *crlOld = make_crl(&plant, 1, NULL, 0, 6);
    GBytes *crlEc = make_crl(&plantEc, 1, NULL, 0, 0);
    GBytes *crlV = make_crl(&vca, 12, NULL, 0, 1);
    /* at the GDS */
    add(d->gds[0], der_cert(plant.x));
    add(d->gds[0], der_cert(plantEc.x));
    add(d->gds[0], der_cert(vca.x));
    add(d->gds[0], der_cert(laptop.x));
    add(d->gds[1], g_bytes_ref(crlNew));
    add(d->gds[1], g_bytes_ref(crlEc));
    add(d->gds[1], g_bytes_ref(crlV));
    add(d->gds[2], der_cert(vroot.x));
    /* on the device: one change behind, an old laptop left over */
    add(d->device[0], der_cert(plant.x));
    add(d->device[0], der_cert(plantEc.x));
    add(d->device[0], der_cert(vca.x));
    add(d->device[0], der_cert(old.x));
    add(d->device[1], g_bytes_ref(crlOld));
    add(d->device[1], g_bytes_ref(crlEc));
    add(d->device[1], g_bytes_ref(crlV));
    add(d->device[2], der_cert(vroot.x));
    g_bytes_unref(crlNew);
    g_bytes_unref(crlOld);
    g_bytes_unref(crlEc);
    g_bytes_unref(crlV);
    pair_free(&plant);
    pair_free(&plantEc);
    pair_free(&vroot);
    pair_free(&vca);
    pair_free(&laptop);
    pair_free(&old);
    pair_free(&plc);
    return d;
}

static ogui_blob *blobs(GPtrArray *a) {
    ogui_blob *b = g_new0(ogui_blob, a->len ? a->len : 1);
    for(guint i = 0; i < a->len; i++) {
        gsize len = 0;
        b[i].data = g_bytes_get_data(a->pdata[i], &len);
        b[i].len = len;
    }
    return b;
}

void demo_certs_list(demo_certs *d, gboolean device, ogui_trust_list *out, ogui_blob **parts) {
    GPtrArray **src = device ? d->device : d->gds;
    for(int i = 0; i < 4; i++)
        parts[i] = blobs(src[i]);
    *out = (ogui_trust_list){parts[0], src[0]->len, parts[1], src[1]->len,
                             parts[2], src[2]->len, parts[3], src[3]->len};
}

void demo_certs_free(demo_certs *d) {
    for(int i = 0; i < 4; i++) {
        g_ptr_array_unref(d->gds[i]);
        g_ptr_array_unref(d->device[i]);
    }
    g_bytes_unref(d->plc1);
    g_bytes_unref(d->plantCa);
    g_free(d);
}
