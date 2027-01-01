/* OpenGDS frontends, shared base - certificate and CRL facts (ogui_cert.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_cert.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <string.h>

#include "common/no_prompt.h"
#include "common/banned.h"

/* ---- small text helpers ---- */

static void put(char *out, size_t outLen, const char *s) {
    if(!outLen)
        return;
    size_t n = strlen(s);
    if(n >= outLen)
        n = outLen - 1;
    memcpy(out, s, n);
    out[n] = '\0';
}

/* Hex bytes separated by spaces, upper case: "4F 1A 9C". */
static void hex_spaced(const unsigned char *d, size_t n, char *out, size_t outLen) {
    static const char hx[] = "0123456789ABCDEF";
    size_t o = 0;
    for(size_t i = 0; i < n && o + 3 < outLen; i++) {
        if(i)
            out[o++] = ' ';
        out[o++] = hx[d[i] >> 4];
        out[o++] = hx[d[i] & 15];
    }
    if(outLen)
        out[o < outLen ? o : outLen - 1] = '\0';
}

/* Printable text only: a name from a device must not carry terminal or
 * layout control into the UI. Valid UTF-8 above 0x7f is kept. */
static void sanitize(char *s) {
    for(unsigned char *p = (unsigned char *)s; *p; p++)
        if(*p < 0x20 || *p == 0x7f)
            *p = '?';
}

static void name_text(const X509_NAME *n, char *out, size_t outLen) {
    put(out, outLen, "");
    BIO *b = BIO_new(BIO_s_mem());
    if(!b)
        return;
    /* RFC 2253 order (most specific first), ", " separators, UTF-8 kept */
    unsigned long flags = (XN_FLAG_RFC2253 & ~(unsigned long)ASN1_STRFLGS_ESC_MSB &
                           ~(unsigned long)XN_FLAG_SEP_MASK) | XN_FLAG_SEP_CPLUS_SPC;
    if(X509_NAME_print_ex(b, n, 0, flags) >= 0) {
        char *d = NULL;
        long len = BIO_get_mem_data(b, &d);
        if(len > 0 && d) {
            size_t l = (size_t)len < outLen ? (size_t)len : outLen - 1;
            memcpy(out, d, l);
            out[l] = '\0';
        }
    }
    BIO_free(b);
    sanitize(out);
}

static void common_name(const X509_NAME *n, char *out, size_t outLen) {
    put(out, outLen, "");
    int cn = X509_NAME_get_index_by_NID(n, NID_commonName, -1);
    if(cn < 0)
        return;
    const ASN1_STRING *s = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(n, cn));
    unsigned char *u = NULL;
    int ul = ASN1_STRING_to_UTF8(&u, s);
    if(ul > 0) {
        size_t l = (size_t)ul < outLen ? (size_t)ul : outLen - 1;
        memcpy(out, u, l);
        out[l] = '\0';
        sanitize(out);
    }
    OPENSSL_free(u);
}

static time_t asn1_time(const ASN1_TIME *t) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if(!t || ASN1_TIME_to_tm(t, &tm) != 1)
        return 0;
#if defined(_WIN32)
    return _mkgmtime(&tm);
#else
    return timegm(&tm);
#endif
}

static void key_text(EVP_PKEY *pk, char key[OGUI_SHORT_MAX], ogui_key_kind *kind, int *bits) {
    int id = pk ? EVP_PKEY_get_base_id(pk) : NID_undef;
    *bits = pk ? EVP_PKEY_get_bits(pk) : 0;
    if(id == EVP_PKEY_RSA || id == EVP_PKEY_RSA_PSS) {
        *kind = OGUI_KEY_RSA;
        (void)snprintf(key, OGUI_SHORT_MAX, "RSA %d", *bits);
    } else if(id == EVP_PKEY_ED25519 || id == EVP_PKEY_ED448) {
        *kind = OGUI_KEY_EDDSA;
        put(key, OGUI_SHORT_MAX, id == EVP_PKEY_ED25519 ? "Ed25519" : "Ed448");
    } else if(id == EVP_PKEY_EC) {
        *kind = OGUI_KEY_EC;
        char group[64] = "";
        size_t gl = 0;
        if(EVP_PKEY_get_utf8_string_param(pk, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group),
                                          &gl) != 1)
            group[0] = '\0';
        if(strcmp(group, "prime256v1") == 0 || strcmp(group, "P-256") == 0)
            put(key, OGUI_SHORT_MAX, "P-256");
        else if(strcmp(group, "secp384r1") == 0 || strcmp(group, "P-384") == 0)
            put(key, OGUI_SHORT_MAX, "P-384");
        else if(strcmp(group, "secp521r1") == 0)
            put(key, OGUI_SHORT_MAX, "P-521");
        else if(strncmp(group, "brainpool", 9) == 0)
            (void)snprintf(key, OGUI_SHORT_MAX, "Brainpool %d", *bits);
        else
            (void)snprintf(key, OGUI_SHORT_MAX, "EC %d", *bits);
    } else {
        *kind = OGUI_KEY_UNKNOWN;
        put(key, OGUI_SHORT_MAX, id == NID_undef ? "" : OBJ_nid2sn(id));
    }
}

static void signature_text(const X509 *x, ogui_cert_info *c) {
    int mdnid = NID_undef, pknid = NID_undef;
    int sig = X509_get_signature_nid(x);
    if(sig == NID_ED25519 || sig == NID_ED448) {
        put(c->signature, sizeof(c->signature), sig == NID_ED25519 ? "Ed25519" : "Ed448");
        return;
    }
    if(!OBJ_find_sigid_algs(X509_get_signature_nid(x), &mdnid, &pknid) || mdnid == NID_undef) {
        put(c->signature, sizeof(c->signature), OBJ_nid2ln(X509_get_signature_nid(x)));
        return;
    }
    switch(mdnid) {
    case NID_sha1: put(c->signature, sizeof(c->signature), "SHA-1"); break;
    case NID_sha256: put(c->signature, sizeof(c->signature), "SHA-256"); break;
    case NID_sha384: put(c->signature, sizeof(c->signature), "SHA-384"); break;
    case NID_sha512: put(c->signature, sizeof(c->signature), "SHA-512"); break;
    default: put(c->signature, sizeof(c->signature), OBJ_nid2sn(mdnid)); break;
    }
}

static void san_text(X509 *x, ogui_cert_info *c) {
    GENERAL_NAMES *gn = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
    if(!gn)
        return;
    for(int i = 0; i < sk_GENERAL_NAME_num(gn); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(gn, i);
        if(g->type == GEN_URI && !c->applicationUri[0]) {
            const ASN1_IA5STRING *s = g->d.uniformResourceIdentifier;
            size_t l = (size_t)ASN1_STRING_length(s);
            if(l >= sizeof(c->applicationUri))
                l = sizeof(c->applicationUri) - 1;
            memcpy(c->applicationUri, ASN1_STRING_get0_data(s), l);
            c->applicationUri[l] = '\0';
            sanitize(c->applicationUri);
        } else if(g->type == GEN_DNS && c->dnsN < OGUI_MAX_SAN) {
            const ASN1_IA5STRING *s = g->d.dNSName;
            size_t l = (size_t)ASN1_STRING_length(s);
            char *d = c->dns[c->dnsN++];
            if(l >= sizeof(c->dns[0]))
                l = sizeof(c->dns[0]) - 1;
            memcpy(d, ASN1_STRING_get0_data(s), l);
            d[l] = '\0';
            sanitize(d);
        } else if(g->type == GEN_IPADD && c->ipN < OGUI_MAX_SAN) {
            const ASN1_OCTET_STRING *s = g->d.iPAddress;
            const unsigned char *p = ASN1_STRING_get0_data(s);
            char *d = c->ip[c->ipN];
            if(ASN1_STRING_length(s) == 4) {
                (void)snprintf(d, sizeof(c->ip[0]), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
                c->ipN++;
            } else if(ASN1_STRING_length(s) == 16) {
                size_t o = 0;
                for(int k = 0; k < 16 && o + 5 < sizeof(c->ip[0]); k += 2) {
                    int w = snprintf(d + o, sizeof(c->ip[0]) - o, k ? ":%x" : "%x",
                                     (unsigned)(p[k] << 8 | p[k + 1]));
                    if(w > 0)
                        o += (size_t)w;
                }
                c->ipN++;
            }
        }
    }
    GENERAL_NAMES_free(gn);
}

static X509 *load_cert(const unsigned char *data, size_t len) {
    gds_no_prompt(); /* the PEM reader below has no callback */
    if(!data || !len || len > 1024 * 1024)
        return NULL;
    const unsigned char *p = data;
    X509 *x = d2i_X509(NULL, &p, (long)len);
    if(x && p == data + len)
        return x;
    X509_free(x);
    BIO *b = BIO_new_mem_buf(data, (int)len);
    x = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    return x;
}

static X509_CRL *load_crl(const unsigned char *data, size_t len) {
    gds_no_prompt();
    if(!data || !len || len > 64 * 1024 * 1024)
        return NULL;
    const unsigned char *p = data;
    X509_CRL *x = d2i_X509_CRL(NULL, &p, (long)len);
    if(x && p == data + len)
        return x;
    X509_CRL_free(x);
    BIO *b = BIO_new_mem_buf(data, (int)len);
    x = b ? PEM_read_bio_X509_CRL(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    return x;
}

bool ogui_csr_key(const unsigned char *der, size_t len, char key[OGUI_SHORT_MAX],
                  ogui_key_kind *kind, int *bits) {
    put(key, OGUI_SHORT_MAX, "");
    *kind = OGUI_KEY_UNKNOWN;
    *bits = 0;
    if(!der || !len || len > 1024 * 1024)
        return false;
    const unsigned char *p = der;
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)len);
    if(!req)
        return false;
    key_text(X509_REQ_get0_pubkey(req), key, kind, bits);
    X509_REQ_free(req);
    return true;
}

gboolean ogui_cert_is_ca(GBytes *der) {
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(der, &len);
    X509 *x = load_cert(d, len);
    const gboolean ca = x && (X509_get_extension_flags(x) & EXFLAG_CA) != 0 &&
                        (X509_get_extension_flags(x) & EXFLAG_KUSAGE) != 0 &&
                        (X509_get_key_usage(x) & KU_KEY_CERT_SIGN) != 0 &&
                        (X509_get_key_usage(x) & KU_CRL_SIGN) != 0;
    X509_free(x);
    return ca;
}

bool ogui_cert_parse(const unsigned char *data, size_t len, ogui_cert_info *c) {
    memset(c, 0, sizeof(*c));
    X509 *x = load_cert(data, len);
    if(!x)
        return false;
    name_text(X509_get_subject_name(x), c->subject, sizeof(c->subject));
    name_text(X509_get_issuer_name(x), c->issuer, sizeof(c->issuer));
    common_name(X509_get_subject_name(x), c->commonName, sizeof(c->commonName));
    const ASN1_INTEGER *sn = X509_get0_serialNumber(x);
    hex_spaced(ASN1_STRING_get0_data(sn), (size_t)ASN1_STRING_length(sn), c->serial,
               sizeof(c->serial));
    c->notBefore = asn1_time(X509_get0_notBefore(x));
    c->notAfter = asn1_time(X509_get0_notAfter(x));
    EVP_PKEY *pk = X509_get0_pubkey(x);
    key_text(pk, c->key, &c->keyKind, &c->keyBits);
    signature_text(x, c);
    san_text(x, c);
    /* basicConstraints cA alone, as opengdsd decides what a CA is */
    c->isCa = (X509_get_extension_flags(x) & EXFLAG_CA) != 0;
    c->selfSigned = (X509_get_extension_flags(x) & EXFLAG_SS) != 0;
    uint32_t ku = X509_get_key_usage(x);
    if(ku != UINT32_MAX) {
        c->digitalSignature = ku & KU_DIGITAL_SIGNATURE;
        c->nonRepudiation = ku & KU_NON_REPUDIATION;
        c->keyEncipherment = ku & KU_KEY_ENCIPHERMENT;
        c->dataEncipherment = ku & KU_DATA_ENCIPHERMENT;
        c->keyCertSign = ku & KU_KEY_CERT_SIGN;
        c->crlSign = ku & KU_CRL_SIGN;
    }
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdl = 0;
    if(X509_digest(x, EVP_sha1(), md, &mdl) == 1)
        hex_spaced(md, mdl, c->sha1, sizeof(c->sha1));
    if(X509_digest(x, EVP_sha256(), md, &mdl) == 1)
        hex_spaced(md, mdl, c->sha256, sizeof(c->sha256));
    X509_free(x);
    return true;
}

bool ogui_crl_parse(const unsigned char *data, size_t len, ogui_crl_info *out) {
    memset(out, 0, sizeof(*out));
    X509_CRL *x = load_crl(data, len);
    if(!x)
        return false;
    name_text(X509_CRL_get_issuer(x), out->issuer, sizeof(out->issuer));
    common_name(X509_CRL_get_issuer(x), out->issuerCommonName, sizeof(out->issuerCommonName));
    out->thisUpdate = asn1_time(X509_CRL_get0_lastUpdate(x));
    out->nextUpdate = asn1_time(X509_CRL_get0_nextUpdate(x));
    ASN1_INTEGER *num = X509_CRL_get_ext_d2i(x, NID_crl_number, NULL, NULL);
    if(num) {
        uint64_t v = 0;
        if(ASN1_INTEGER_get_uint64(&v, num) == 1) {
            out->crlNumber = v;
            out->hasCrlNumber = true;
        }
        ASN1_INTEGER_free(num);
    }
    out->partial = X509_CRL_get_ext_by_NID(x, NID_delta_crl, -1) >= 0 ||
                   X509_CRL_get_ext_by_NID(x, NID_issuing_distribution_point, -1) >= 0;
    STACK_OF(X509_REVOKED) *r = X509_CRL_get_REVOKED(x);
    out->entries = r ? (size_t)sk_X509_REVOKED_num(r) : 0;
    X509_CRL_free(x);
    return true;
}

bool ogui_crl_lists(const unsigned char *crl, size_t crlLen, const unsigned char *cert,
                    size_t certLen) {
    X509_CRL *c = load_crl(crl, crlLen);
    X509 *x = load_cert(cert, certLen);
    X509_REVOKED *rev = NULL;
    bool listed = c && x && X509_CRL_get0_by_serial(c, &rev, X509_get0_serialNumber(x)) == 1;
    X509_CRL_free(c);
    X509_free(x);
    return listed;
}

bool ogui_crl_newer(const ogui_crl_info *a, const ogui_crl_info *b) {
    return a->hasCrlNumber && b->hasCrlNumber ? a->crlNumber > b->crlNumber
                                              : a->thisUpdate > b->thisUpdate;
}

bool ogui_crl_signed_by(const unsigned char *crl, size_t crlLen, const unsigned char *ca,
                        size_t caLen) {
    X509_CRL *c = load_crl(crl, crlLen);
    X509 *x = load_cert(ca, caLen);
    bool signedBy = false;
    if(c && x && X509_NAME_cmp(X509_CRL_get_issuer(c), X509_get_subject_name(x)) == 0) {
        EVP_PKEY *key = X509_get0_pubkey(x);
        (void)ERR_set_mark(); /* a signature of another key is no error here */
        signedBy = key && X509_CRL_verify(c, key) == 1;
        (void)ERR_pop_to_mark();
    }
    X509_CRL_free(c);
    X509_free(x);
    return signedBy;
}

ogui_validity ogui_cert_validity(const ogui_cert_info *c, time_t now, int warnDays) {
    if(c->notBefore && now < c->notBefore)
        return OGUI_VALIDITY_NOT_YET;
    if(c->notAfter && now >= c->notAfter)
        return OGUI_VALIDITY_EXPIRED;
    if(c->notAfter && warnDays > 0 && c->notAfter - now < (time_t)warnDays * 86400)
        return OGUI_VALIDITY_EXPIRING;
    return OGUI_VALIDITY_OK;
}

void ogui_format_date(time_t t, bool withTime, char *out, size_t outLen) {
    put(out, outLen, "");
    if(!t)
        return;
    struct tm tm;
#if defined(_WIN32)
    if(localtime_s(&tm, &t) != 0)
        return;
#else
    if(!localtime_r(&t, &tm))
        return;
#endif
    if(strftime(out, outLen, withTime ? "%d.%m.%Y %H:%M" : "%d.%m.%Y", &tm) == 0)
        put(out, outLen, "");
}

void ogui_validity_text(const ogui_cert_info *c, time_t now, int warnDays, char *out,
                        size_t outLen) {
    switch(ogui_cert_validity(c, now, warnDays)) {
    case OGUI_VALIDITY_NOT_YET:
        put(out, outLen, "Not valid yet");
        return;
    case OGUI_VALIDITY_EXPIRED: {
        long d = (long)((now - c->notAfter) / 86400);
        if(d == 0)
            put(out, outLen, "Expired today");
        else
            (void)snprintf(out, outLen, "Expired %ld day%s ago", d, d == 1 ? "" : "s");
        return;
    }
    case OGUI_VALIDITY_EXPIRING: {
        long d = (long)((c->notAfter - now) / 86400);
        if(d == 0)
            put(out, outLen, "Expires today");
        else
            (void)snprintf(out, outLen, "Expires in %ld day%s", d, d == 1 ? "" : "s");
        return;
    }
    case OGUI_VALIDITY_OK:
        put(out, outLen, "Valid");
        return;
    }
    put(out, outLen, "");
}
