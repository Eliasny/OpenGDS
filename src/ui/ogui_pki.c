/* OpenGDS frontends, shared base - the program's certificate store
 * (ogui_pki.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_pki.h"

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <string.h>
#include <time.h>

#include <glib/gstdio.h>

#include "common/der_first.h"
#include "common/banned.h"

#define OWN_DAYS 730
#define RENEW_DAYS 30

static char *pki_dir(const char *sub) {
    return g_build_filename(g_get_user_config_dir(), "opengds", "pki", sub, NULL);
}

static GQuark pki_error(void) {
    return g_quark_from_static_string("ogui-pki");
}

GBytes *ogui_pki_load_der(const char *path, GError **error) {
    char *data = NULL;
    gsize len = 0;
    if(!g_file_get_contents(path, &data, &len, error))
        return NULL;
    if(len > 11 && memcmp(data, "-----BEGIN ", 11) == 0) {
        if(strstr(data, "ENCRYPTED")) {
            g_set_error(error, pki_error(), 1, "%s is protected by a password; use a key file "
                        "without one, kept where only you can read it", path);
            g_free(data);
            return NULL;
        }
        const char *body = strchr(data, '\n');
        const char *end = body ? strstr(body, "-----END ") : NULL;
        if(!body || !end) {
            g_set_error(error, pki_error(), 1, "%s is not a valid PEM file", path);
            g_free(data);
            return NULL;
        }
        char *b64 = g_strndup(body + 1, (gsize)(end - body - 1));
        gsize dl = 0;
        guchar *der = g_base64_decode(b64, &dl);
        g_free(b64);
        g_free(data);
        return g_bytes_new_take(der, dl);
    }
    return g_bytes_new_take(data, len);
}

static gboolean write_file(const char *path, GBytes *b, int mode, GError **error) {
    gsize len = 0;
    const char *d = g_bytes_get_data(b, &len);
    if(!g_file_set_contents_full(path, d, (gssize)len, G_FILE_SET_CONTENTS_CONSISTENT, mode, error))
        return FALSE;
    return TRUE;
}

static gboolean own_valid(GBytes *cert) {
    ogui_cert_info c;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(cert, &len);
    return ogui_cert_parse(d, len, &c) && ogui_cert_validity(&c, time(NULL), RENEW_DAYS) == OGUI_VALIDITY_OK;
}

static gboolean add_ext(X509 *x, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    gboolean ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

/* A self-signed ApplicationInstance certificate as OPC 10000-6 §6.2.2
 * describes it: the ApplicationUri as the URI SubjectAltName, the host
 * name as DNS name, keyCertSign because it signs itself. */
static gboolean make_own(const char *program, GBytes **certOut, GBytes **keyOut, GError **error) {
    const char *host = g_get_host_name();
    char *uri = g_strdup_printf("urn:%s:opengds:%s", host, program);
    char *cn = g_strdup_printf("OpenGDS %s", program);
    EVP_PKEY *pk = EVP_RSA_gen(2048);
    X509 *x = X509_new();
    gboolean ok = pk && x;
    unsigned char serial[16] = {0};
    if(ok)
        ok = RAND_bytes(serial, sizeof(serial)) == 1;
    serial[0] &= 0x7f;
    BIGNUM *bn = ok ? BN_bin2bn(serial, sizeof(serial), NULL) : NULL;
    ok = ok && bn && BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) && X509_set_version(x, 2) == 1;
    BN_free(bn);
    X509_NAME *name = ok ? X509_get_subject_name(x) : NULL;
    ok = ok && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, (const unsigned char *)cn, -1, -1, 0) == 1 &&
         X509_NAME_add_entry_by_txt(name, "DC", MBSTRING_UTF8, (const unsigned char *)host, -1, -1, 0) == 1 &&
         X509_set_issuer_name(x, name) == 1 && X509_gmtime_adj(X509_getm_notBefore(x), -3600) &&
         X509_gmtime_adj(X509_getm_notAfter(x), (long)OWN_DAYS * 86400) &&
         X509_set_pubkey(x, pk) == 1;
    char *san = g_strdup_printf("URI:%s,DNS:%s", uri, host);
    ok = ok && add_ext(x, NID_basic_constraints, "critical,CA:FALSE") &&
         add_ext(x, NID_key_usage,
                 "critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign") &&
         add_ext(x, NID_ext_key_usage, "serverAuth,clientAuth") &&
         add_ext(x, NID_subject_key_identifier, "hash") && add_ext(x, NID_subject_alt_name, san) &&
         X509_sign(x, pk, EVP_sha256()) > 0;
    g_free(san);
    if(ok) {
        unsigned char *cd = NULL, *kd = NULL;
        int cl = i2d_X509(x, &cd);
        int kl = i2d_PrivateKey(pk, &kd);
        if(cl > 0 && kl > 0) {
            *certOut = g_bytes_new(cd, (gsize)cl);
            *keyOut = g_bytes_new(kd, (gsize)kl);
            OPENSSL_cleanse(kd, (size_t)kl);
        } else {
            ok = FALSE;
        }
        OPENSSL_free(cd);
        OPENSSL_free(kd);
    }
    if(!ok)
        g_set_error(error, pki_error(), 2, "could not make this program's certificate");
    X509_free(x);
    EVP_PKEY_free(pk);
    g_free(uri);
    g_free(cn);
    return ok;
}

gboolean ogui_pki_own(const char *program, GBytes **cert, GBytes **key, GError **error) {
    *cert = *key = NULL;
    char *dir = pki_dir("own");
    char *cp = g_build_filename(dir, "cert.der", NULL), *kp = g_build_filename(dir, "key.der", NULL);
    gboolean ok = FALSE;
    GBytes *c = g_file_test(cp, G_FILE_TEST_EXISTS) ? ogui_pki_load_der(cp, NULL) : NULL;
    GBytes *k = g_file_test(kp, G_FILE_TEST_EXISTS) ? ogui_pki_load_der(kp, NULL) : NULL;
    if(c && k && own_valid(c)) {
        *cert = c;
        *key = k;
        ok = TRUE;
    } else {
        if(c)
            g_bytes_unref(c);
        if(k)
            g_bytes_unref(k);
        if(g_mkdir_with_parents(dir, 0700) != 0) {
            g_set_error(error, pki_error(), 3, "cannot create %s: %s", dir, g_strerror(errno));
        } else if(make_own(program, cert, key, error) && write_file(kp, *key, 0600, error) &&
                  write_file(cp, *cert, 0644, error)) {
            ok = TRUE;
        } else {
            g_clear_pointer(cert, g_bytes_unref);
            g_clear_pointer(key, g_bytes_unref);
        }
    }
    g_free(cp);
    g_free(kp);
    g_free(dir);
    return ok;
}

/* The certificate of the file path goes into a. A CA certificate is not one
 * server's: trusted, it would vouch for all it issued. An older version could
 * store one among the trusted; with noCa it stays where it is, unused */
static void take_file(GPtrArray *a, const char *path, gboolean noCa, gboolean say) {
    GBytes *b = ogui_pki_load_der(path, NULL);
    if(!b)
        return;
    if(!noCa || !ogui_cert_is_ca(b)) {
        g_ptr_array_add(a, b);
        return;
    }
    if(say)
        g_printerr("%s: not used: a CA certificate in the folder of trusted server "
                   "certificates\n", path);
    g_bytes_unref(b);
}

static GPtrArray *load_dir(const char *sub, gboolean noCa, gboolean say) {
    GPtrArray *a = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    char *dir = pki_dir(sub);
    GDir *d = g_dir_open(dir, 0, NULL);
    const char *n;
    while(d && (n = g_dir_read_name(d))) {
        if(!g_str_has_suffix(n, ".der"))
            continue;
        char *p = g_build_filename(dir, n, NULL);
        take_file(a, p, noCa, say);
        g_free(p);
    }
    if(d)
        g_dir_close(d);
    g_free(dir);
    return a;
}

GPtrArray *ogui_pki_trusted(void) {
    return load_dir("trusted", TRUE, TRUE);
}

GPtrArray *ogui_pki_issuers(void) {
    return load_dir("issuers", FALSE, FALSE);
}

GPtrArray *ogui_pki_split_chain(GBytes *chain) {
    GPtrArray *a = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    gsize len = 0, off = 0;
    const unsigned char *d = g_bytes_get_data(chain, &len);
    while(d && off < len && a->len < GDS_MAX_CHAIN_LEN) {
        const size_t n = gds_der_first_len(d + off, len - off);
        const unsigned char *p = d + off;
        X509 *x = n ? d2i_X509(NULL, &p, (long)n) : NULL;
        if(!x)
            break;
        X509_free(x);
        g_ptr_array_add(a, g_bytes_new(d + off, n));
        off += n;
    }
    return a;
}

/* A certificate of split_chain, or a file of the store */
static X509 *x509_of(GBytes *der) {
    gsize len = 0;
    const unsigned char *p = g_bytes_get_data(der, &len);
    return p && len <= GDS_MAX_CERT_SIZE ? d2i_X509(NULL, &p, (long)len) : NULL;
}

static char *thumb_name(GBytes *der) {
    ogui_cert_info c;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(der, &len);
    if(!ogui_cert_parse(d, len, &c))
        return NULL;
    GString *s = g_string_new(NULL);
    for(const char *p = c.sha1; *p; p++)
        if(*p != ' ')
            g_string_append_c(s, *p);
    g_string_append(s, ".der");
    return g_string_free(s, FALSE);
}

static gboolean store(const char *sub, GBytes *der, GError **error) {
    char *name = thumb_name(der);
    if(!name) {
        g_set_error(error, pki_error(), 4, "not a certificate");
        return FALSE;
    }
    char *dir = pki_dir(sub);
    char *p = g_build_filename(dir, name, NULL);
    gboolean ok = g_mkdir_with_parents(dir, 0700) == 0 && write_file(p, der, 0644, error);
    g_free(p);
    g_free(dir);
    g_free(name);
    return ok;
}

static gboolean signed_by(X509 *x, X509 *ca) {
    EVP_PKEY *k = X509_get0_pubkey(ca);
    const gboolean ok = k && X509_verify(x, k) == 1;
    ERR_clear_error();
    return ok;
}

static gboolean holds(const GPtrArray *a, GBytes *b) {
    for(guint i = 0; i < a->len; i++)
        if(g_bytes_equal(a->pdata[i], b))
            return TRUE;
    return FALSE;
}

/* The issuers of the chain `a` that are not stored yet */
static gboolean store_issuers(const GPtrArray *a, guint *stored, GError **error) {
    GPtrArray *have = ogui_pki_issuers();
    X509 *below = a->len ? x509_of(a->pdata[0]) : NULL;
    gboolean ok = TRUE;
    for(guint i = 1; ok && below && i < a->len; i++) {
        X509 *ca = x509_of(a->pdata[i]);
        const gboolean issuer = ca && X509_check_ca(ca) != 0 && signed_by(below, ca);
        X509_free(below);
        below = issuer ? ca : NULL;
        if(!issuer) {
            X509_free(ca);
        } else if(!holds(have, a->pdata[i])) {
            ok = store("issuers", a->pdata[i], error);
            *stored += ok ? 1u : 0u;
        }
    }
    X509_free(below);
    g_ptr_array_unref(have);
    return ok;
}

guint ogui_pki_add_issuers(GBytes *chain, GError **error) {
    GPtrArray *a = ogui_pki_split_chain(chain);
    guint stored = 0;
    (void)store_issuers(a, &stored, error); /* a failure is in `error` */
    g_ptr_array_unref(a);
    return stored;
}

/* The bytes of the first URI SubjectAltName, or NULL */
static GBytes *application_uri(X509 *x) {
    GENERAL_NAMES *names = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
    GBytes *uri = NULL;
    for(int i = 0; names && !uri && i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
        if(g->type == GEN_URI && ASN1_STRING_length(g->d.uniformResourceIdentifier) > 0)
            uri = g_bytes_new(ASN1_STRING_get0_data(g->d.uniformResourceIdentifier),
                              (gsize)ASN1_STRING_length(g->d.uniformResourceIdentifier));
    }
    GENERAL_NAMES_free(names);
    return uri;
}

/* x has the ApplicationUri uri */
static gboolean is_of(X509 *x, GBytes *uri) {
    GBytes *other = x ? application_uri(x) : NULL;
    const gboolean same = other && g_bytes_equal(other, uri);
    if(other)
        g_bytes_unref(other);
    return same;
}

/* The file p holds a trusted certificate of uri that is older than x */
static gboolean is_older(const char *p, GBytes *uri, const X509 *x) {
    GBytes *b = ogui_pki_load_der(p, NULL);
    X509 *old = b && !ogui_cert_is_ca(b) ? x509_of(b) : NULL;
    const gboolean older =
        is_of(old, uri) && ASN1_TIME_compare(X509_get0_notBefore(old), X509_get0_notBefore(x)) == -1;
    X509_free(old);
    if(b)
        g_bytes_unref(b);
    return older;
}

/* The path of the file n in dir when it is one that trusting x removes, else
 * NULL */
static char *older_file(const char *dir, const char *n, GBytes *uri, const X509 *x) {
    if(!g_str_has_suffix(n, ".der"))
        return NULL;
    char *p = g_build_filename(dir, n, NULL);
    if(is_older(p, uri, x))
        return p;
    g_free(p);
    return NULL;
}

/* The files of the trusted certificates that trusting leaf removes: the other
 * ones of its application that are older */
static GPtrArray *retired_by(GBytes *leaf) {
    GPtrArray *files = g_ptr_array_new_with_free_func(g_free);
    X509 *x = ogui_cert_is_ca(leaf) ? NULL : x509_of(leaf);
    GBytes *uri = x ? application_uri(x) : NULL;
    char *dir = pki_dir("trusted");
    GDir *d = uri ? g_dir_open(dir, 0, NULL) : NULL;
    const char *n;
    while(d && (n = g_dir_read_name(d))) {
        char *p = older_file(dir, n, uri, x);
        if(p)
            g_ptr_array_add(files, p);
    }
    if(d)
        g_dir_close(d);
    g_free(dir);
    if(uri)
        g_bytes_unref(uri);
    X509_free(x);
    return files;
}

static gboolean retire(GBytes *leaf, GError **error) {
    GPtrArray *files = retired_by(leaf);
    gboolean ok = TRUE;
    for(guint i = 0; ok && i < files->len; i++) {
        const char *p = files->pdata[i];
        if(g_remove(p) != 0) {
            g_set_error(error, pki_error(), 3, "cannot remove %s: %s", p, g_strerror(errno));
            ok = FALSE;
        }
    }
    g_ptr_array_unref(files);
    return ok;
}

guint ogui_pki_would_remove(GBytes *chain) {
    GPtrArray *a = ogui_pki_split_chain(chain);
    guint n = 0;
    if(a->len) {
        GPtrArray *files = retired_by(a->pdata[0]);
        n = files->len;
        g_ptr_array_unref(files);
    }
    g_ptr_array_unref(a);
    return n;
}

/* A signature that verifies does not identify the key that made it. The key
 * of the CA certificate a server sends is therefore tied to what a certificate
 * says about its issuer: its authority key identifier has to be the SHA-1 of
 * that key, computed from the key (the digest is a name for the key, which has
 * to match a fixed value). For the trusted certificate, which is stored here
 * and which a person trusted, the sender cannot change that value. */

/* The second certificate of the chain a, when it is a CA certificate
 * (ogui_cert_is_ca) that issued itself, else NULL; X509_free it */
static X509 *chain_ca(const GPtrArray *a) {
    X509 *ca = a->len > 1 && ogui_cert_is_ca(a->pdata[1]) ? x509_of(a->pdata[1]) : NULL;
    if(ca && X509_NAME_cmp(X509_get_issuer_name(ca), X509_get_subject_name(ca)) == 0 &&
       signed_by(ca, ca))
        return ca;
    X509_free(ca);
    return NULL;
}

/* x names the key of ca as its issuer's, and that key verifies x */
static gboolean issued_by(X509 *x, X509 *ca) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    const ASN1_OCTET_STRING *id = X509_get0_authority_key_id(x);
    const gboolean named = id && X509_pubkey_digest(ca, EVP_sha1(), md, &n) == 1 &&
                           ASN1_STRING_length(id) == (int)n &&
                           memcmp(ASN1_STRING_get0_data(id), md, n) == 0;
    ERR_clear_error();
    return named && signed_by(x, ca);
}

/* What the second certificate of the chain a tells about the two. "Other" only
 * when it issued one of them and its key does not verify the other one */
static ogui_same_ca who_issued(const GPtrArray *a, X509 *newOne, X509 *old) {
    X509 *ca = chain_ca(a);
    if(!ca)
        return OGUI_CA_UNKNOWN;
    const gboolean ofNew = issued_by(newOne, ca), ofOld = issued_by(old, ca);
    ogui_same_ca r = OGUI_CA_UNKNOWN;
    if(ofNew && ofOld)
        r = OGUI_CA_SAME;
    else if((ofNew && !signed_by(old, ca)) || (ofOld && !signed_by(newOne, ca)))
        r = OGUI_CA_OTHER;
    X509_free(ca);
    return r;
}

gboolean ogui_pki_known_application(GBytes *chain, ogui_cert_info *old, ogui_same_ca *ca,
                                    gboolean *newer) {
    *ca = OGUI_CA_UNKNOWN;
    *newer = FALSE;
    GPtrArray *a = ogui_pki_split_chain(chain), *pins = load_dir("trusted", TRUE, FALSE);
    X509 *leaf = a->len ? x509_of(a->pdata[0]) : NULL, *best = NULL;
    GBytes *uri = leaf ? application_uri(leaf) : NULL, *bestDer = NULL;
    for(guint i = 0; uri && i < pins->len; i++) {
        X509 *x = g_bytes_equal(pins->pdata[i], a->pdata[0]) ? NULL : x509_of(pins->pdata[i]);
        if(is_of(x, uri) &&
           (!best || ASN1_TIME_compare(X509_get0_notBefore(x), X509_get0_notBefore(best)) == 1)) {
            X509_free(best);
            best = x;
            bestDer = pins->pdata[i];
        } else {
            X509_free(x);
        }
    }
    gsize len = 0;
    const unsigned char *d = bestDer ? g_bytes_get_data(bestDer, &len) : NULL;
    const gboolean found = d && ogui_cert_parse(d, len, old);
    if(found) {
        *ca = who_issued(a, leaf, best);
        *newer = ASN1_TIME_compare(X509_get0_notBefore(leaf), X509_get0_notBefore(best)) == 1;
    }
    if(uri)
        g_bytes_unref(uri);
    X509_free(best);
    X509_free(leaf);
    g_ptr_array_unref(a);
    g_ptr_array_unref(pins);
    return found;
}

static gboolean valid_now(GBytes *der) {
    ogui_cert_info c;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(der, &len);
    return ogui_cert_parse(d, len, &c) && ogui_cert_validity(&c, time(NULL), 0) == OGUI_VALIDITY_OK;
}

/* Every trusted certificate that trusting leaf removes was issued by ca */
static gboolean retires_only_of(GBytes *leaf, X509 *ca) {
    GPtrArray *files = retired_by(leaf);
    gboolean ok = TRUE;
    for(guint i = 0; ok && i < files->len; i++) {
        GBytes *b = ogui_pki_load_der(files->pdata[i], NULL);
        X509 *x = b ? x509_of(b) : NULL;
        ok = x && issued_by(x, ca);
        X509_free(x);
        if(b)
            g_bytes_unref(b);
    }
    g_ptr_array_unref(files);
    return ok;
}

gboolean ogui_pki_is_renewal(GBytes *chain, ogui_cert_info *old) {
    ogui_same_ca same = OGUI_CA_UNKNOWN;
    gboolean newer = FALSE;
    if(!ogui_pki_known_application(chain, old, &same, &newer) || same != OGUI_CA_SAME || !newer)
        return FALSE;
    GPtrArray *a = ogui_pki_split_chain(chain);
    X509 *ca = chain_ca(a);
    const gboolean ok = ca && !ogui_cert_is_ca(a->pdata[0]) && valid_now(a->pdata[0]) &&
                        valid_now(a->pdata[1]) && retires_only_of(a->pdata[0], ca);
    X509_free(ca);
    g_ptr_array_unref(a);
    return ok;
}

gboolean ogui_pki_can_renew(GBytes *chain) {
    GPtrArray *a = ogui_pki_split_chain(chain);
    X509 *ca = chain_ca(a), *leaf = ca ? x509_of(a->pdata[0]) : NULL;
    const gboolean ok = leaf && issued_by(leaf, ca);
    X509_free(leaf);
    X509_free(ca);
    g_ptr_array_unref(a);
    return ok;
}

gboolean ogui_pki_trust(GBytes *chain, GError **error) {
    GPtrArray *a = ogui_pki_split_chain(chain);
    gboolean ok = a->len > 0;
    guint stored = 0;
    if(!ok) {
        g_set_error(error, pki_error(), 4, "not a certificate");
    } else if(ogui_cert_is_ca(a->pdata[0])) {
        g_set_error(error, pki_error(), 5, "a CA certificate is not trusted as a server's");
        ok = FALSE;
    }
    ok = ok && store("trusted", a->pdata[0], error) && store_issuers(a, &stored, error) &&
         retire(a->pdata[0], error);
    g_ptr_array_unref(a);
    return ok;
}

gboolean ogui_pki_is_trusted(GBytes *chain) {
    GPtrArray *leaf = ogui_pki_split_chain(chain);
    GPtrArray *a = load_dir("trusted", TRUE, FALSE);
    gboolean hit = FALSE;
    for(guint i = 0; leaf->len && i < a->len && !hit; i++)
        hit = g_bytes_equal(a->pdata[i], leaf->pdata[0]);
    g_ptr_array_unref(leaf);
    g_ptr_array_unref(a);
    return hit;
}
