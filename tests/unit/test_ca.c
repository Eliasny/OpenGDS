/* OpenGDS unit test: the CA slot and the built-in OpenSSL backend (src/ca).
 * Checks decision G5: everything in an issued certificate comes from the
 * record; the CSR's subject and SAN are ignored.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509v3.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "ca_x509.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "common/limits.h"
#include "csr.h"
#include "common/banned.h"

#define APP_URI "urn:opengds:test:server"

/* Entries on a CRL (an empty CRL has no list at all). */
static int crl_count(X509_CRL *crl) {
    STACK_OF(X509_REVOKED) *l = X509_CRL_get_REVOKED(crl);
    return l ? sk_X509_REVOKED_num(l) : 0;
}

static UA_Guid reqId;

/* A CSR that tries to choose its own subject and ApplicationUri. */
static gds_status make_csr(EVP_PKEY *key, gds_buf *out) {
    X509_REQ *req = X509_REQ_new();
    X509_NAME *n = X509_NAME_new();
    GENERAL_NAMES *gens = sk_GENERAL_NAME_new_null();
    GENERAL_NAME *g = GENERAL_NAME_new();
    ASN1_IA5STRING *uri = ASN1_IA5STRING_new();
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    gds_status r = GDS_ECRYPTO;
    if(!req || !n || !gens || !g || !uri || !exts)
        goto done;
    X509_NAME_add_entry_by_NID(n, NID_commonName, MBSTRING_UTF8, (const unsigned char *)"evil", -1,
                               -1, 0);
    ASN1_STRING_set(uri, "urn:evil:other", -1);
    GENERAL_NAME_set0_value(g, GEN_URI, uri);
    uri = NULL;
    sk_GENERAL_NAME_push(gens, g);
    g = NULL;
    X509_EXTENSION *ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gens);
    sk_X509_EXTENSION_push(exts, ext);
    if(X509_REQ_set_subject_name(req, n) == 1 && X509_REQ_set_pubkey(req, key) == 1 &&
       X509_REQ_add_extensions(req, exts) == 1 && X509_REQ_sign(req, key, EVP_sha256()) > 0) {
        int len = i2d_X509_REQ(req, NULL);
        out->data = malloc((size_t)len);
        unsigned char *p = out->data;
        out->len = (size_t)len;
        r = (out->data && i2d_X509_REQ(req, &p) == len) ? GDS_OK : GDS_ECRYPTO;
    }
done:
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    GENERAL_NAMES_free(gens);
    GENERAL_NAME_free(g);
    ASN1_IA5STRING_free(uri);
    X509_NAME_free(n);
    X509_REQ_free(req);
    return r;
}

static void make_record(UA_ApplicationRecordDataType *rec, UA_LocalizedText *name,
                        UA_String urls[4]) {
    UA_ApplicationRecordDataType_init(rec);
    rec->applicationUri = UA_STRING(APP_URI);
    rec->applicationType = UA_APPLICATIONTYPE_SERVER;
    *name = UA_LOCALIZEDTEXT("en", "Unit Test Server");
    rec->applicationNames = name;
    rec->applicationNamesSize = 1;
    urls[0] = UA_STRING("opc.tcp://host1.example:4840/ua");
    urls[1] = UA_STRING("opc.tcp://HOST1.example:4841");
    urls[2] = UA_STRING("opc.tcp://192.0.2.7:4840");
    urls[3] = UA_STRING("opc.https://[2001:db8::1]:443/");
    rec->discoveryUrls = urls;
    rec->discoveryUrlsSize = 4;
}

static X509 *parse_cert(const gds_buf *der) {
    const unsigned char *p = der->data;
    return d2i_X509(NULL, &p, (long)der->len);
}

static int count_san(X509 *x, int type, const char *want) {
    GENERAL_NAMES *gens = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
    int hits = 0;
    for(int i = 0; gens && i < sk_GENERAL_NAME_num(gens); i++) {
        GENERAL_NAME *g = sk_GENERAL_NAME_value(gens, i);
        if(g->type != type)
            continue;
        if(type == GEN_IPADD) {
            ASN1_OCTET_STRING *ip = a2i_IPADDRESS(want);
            hits += ip && ASN1_OCTET_STRING_cmp(ip, g->d.iPAddress) == 0;
            ASN1_OCTET_STRING_free(ip);
        } else {
            const ASN1_IA5STRING *s = g->d.ia5;
            hits += (size_t)s->length == strlen(want) && memcmp(s->data, want, strlen(want)) == 0;
        }
    }
    GENERAL_NAMES_free(gens);
    return hits;
}

static void check_subject(X509 *x) {
    char cn[128] = {0};
    X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, cn, sizeof(cn));
    CHECK(strcmp(cn, "Unit Test Server") == 0);
    char o[128] = {0};
    X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_organizationName, o, sizeof(o));
    CHECK(strcmp(o, "OpenGDS Test") == 0);
    CHECK_EQ_INT(count_san(x, GEN_URI, APP_URI), 1);
    CHECK_EQ_INT(count_san(x, GEN_URI, "urn:evil:other"), 0);
    CHECK_EQ_INT(count_san(x, GEN_DNS, "host1.example"), 1); /* deduplicated */
    CHECK_EQ_INT(count_san(x, GEN_IPADD, "192.0.2.7"), 1);
    CHECK_EQ_INT(count_san(x, GEN_IPADD, "2001:db8::1"), 1);
}

static void check_profile(X509 *x) {
    CHECK_EQ_INT(X509_get_version(x), X509_VERSION_3);
    CHECK(X509_check_ca(x) == 0);
    uint32_t ku = X509_get_key_usage(x);
    CHECK((ku & (KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION | KU_KEY_ENCIPHERMENT |
                 KU_DATA_ENCIPHERMENT)) == (KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION |
                                            KU_KEY_ENCIPHERMENT | KU_DATA_ENCIPHERMENT));
    CHECK((ku & (KU_KEY_CERT_SIGN | KU_CRL_SIGN)) == 0);
    uint32_t xku = X509_get_extended_key_usage(x);
    CHECK((xku & (XKU_SSL_SERVER | XKU_SSL_CLIENT)) == (XKU_SSL_SERVER | XKU_SSL_CLIENT));
    CHECK(X509_get0_subject_key_id(x) != NULL && X509_get0_authority_key_id(x) != NULL);
}

/* Verify leaf against the CA and its current CRL: the X509_V_ error, or
 * -1 if the CA's certificate or CRL could not be read. */
static int verify_with_crl(X509 *leaf, gds_ca *ca, long *crlNumber, int *entries) {
    gds_buf caDer = {0}, crlDer = {0};
    CHECK(gds_ca_get_ca_cert(ca, &caDer) == GDS_OK);
    CHECK(gds_ca_get_crl(ca, &crlDer) == GDS_OK);
    X509 *caCert = parse_cert(&caDer);
    const unsigned char *p = crlDer.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)crlDer.len);
    X509_STORE *st = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int err = -1;
    CHECK(caCert && crl && st && ctx);
    if(caCert && crl && st && ctx) {
        CHECK(X509_check_ca(caCert) == 1);
        CHECK(X509_CRL_verify(crl, X509_get0_pubkey(caCert)) == 1);
        if(crlNumber) {
            ASN1_INTEGER *n = X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
            *crlNumber = n ? ASN1_INTEGER_get(n) : -1;
            ASN1_INTEGER_free(n);
        }
        if(entries)
            *entries = crl_count(crl);
        X509_STORE_add_cert(st, caCert);
        X509_STORE_add_crl(st, crl);
        X509_STORE_set_flags(st, X509_V_FLAG_CRL_CHECK);
        X509_STORE_CTX_init(ctx, st, leaf, NULL);
        err = X509_verify_cert(ctx) == 1 ? X509_V_OK : X509_STORE_CTX_get_error(ctx);
        CHECK(ASN1_TIME_compare(X509_get0_notAfter(leaf), X509_get0_notAfter(caCert)) <= 0);
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(st);
    X509_CRL_free(crl);
    X509_free(caCert);
    gds_buf_free(&caDer);
    gds_buf_free(&crlDer);
    return err;
}

/* The issued certificate chains to the CA and passes a CRL check. */
static void check_chain(X509 *leaf, gds_ca *ca) {
    int err = verify_with_crl(leaf, ca, NULL, NULL);
    if(err != X509_V_OK)
        fprintf(stderr, "verify: %s\n", err < 0 ? "no CA" : X509_verify_cert_error_string(err));
    CHECK(err == X509_V_OK);
}

static void test_issue(gds_ca *ca, const gds_ca_subject *subj, const gds_buf *csr) {
    gds_ca_issued out;
    CHECK(gds_ca_sign_csr(ca, subj, csr, &out) == GDS_OK);
    CHECK_EQ_INT(out.serial.len, 20);
    CHECK(out.notAfter > out.notBefore);
    X509 *x = parse_cert(&out.der);
    CHECK(x != NULL);
    if(x) {
        check_subject(x);
        check_profile(x);
        check_chain(x, ca);
    }
    X509_free(x);
    gds_ca_issued_clear(&out);
}

static void test_refusals(gds_ca *ca, const gds_ca_subject *subj, const gds_buf *csr) {
    gds_ca_issued out;
    /* tampered signature: no proof of possession */
    gds_buf bad = {0};
    CHECK(gds_buf_dup(csr->data, csr->len, &bad) == GDS_OK);
    bad.data[bad.len - 3] ^= 0x55u;
    CHECK(gds_ca_sign_csr(ca, subj, &bad, &out) == GDS_EINVAL);
    gds_buf_free(&bad);
    /* trailing bytes */
    CHECK(gds_buf_dup(csr->data, csr->len, &bad) == GDS_OK);
    CHECK(gds_buf_append(&bad, "x", 1, csr->len + 1) == GDS_OK);
    CHECK(gds_ca_sign_csr(ca, subj, &bad, &out) == GDS_EINVAL);
    gds_buf_free(&bad);
    /* not a CSR */
    uint8_t junk[] = {0x30, 0x03, 0x02, 0x01, 0x00};
    gds_buf j = {junk, sizeof(junk)};
    CHECK(gds_ca_sign_csr(ca, subj, &j, &out) == GDS_EINVAL);
    /* RsaMin is not issued */
    gds_ca_subject s2 = *subj;
    s2.certificateType = UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE;
    CHECK(gds_ca_sign_csr(ca, &s2, csr, &out) == GDS_EUNSUPPORTED);
    CHECK(out.der.data == NULL);
}

static gds_status sign_key(gds_ca *ca, const gds_ca_subject *subj, EVP_PKEY *k) {
    gds_buf csr = {0};
    if(!CHECK(k && csr_make(k, NULL, &csr) == GDS_OK))
        return GDS_ECRYPTO;
    gds_ca_issued out;
    memset(&out, 0, sizeof(out));
    gds_status r = gds_ca_sign_csr(ca, subj, &csr, &out);
    CHECK((r == GDS_OK) == (out.der.len > 0));
    gds_ca_issued_clear(&out);
    gds_buf_free(&csr);
    return r;
}

/* RsaSha256ApplicationCertificateType: 2048, 3072 or 4096 bits (OPC
 * 10000-12 §7.8.4.9), and RSA; anything else is not supported. */
static void test_rsa_keys(gds_ca *ca, const gds_ca_subject *subj) {
    static const struct {
        size_t bits;
        gds_status want;
    } sizes[] = {{1024, GDS_EUNSUPPORTED}, {2560, GDS_EUNSUPPORTED}, {3072, GDS_OK}, {4096, GDS_OK}};
    for(size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", sizes[i].bits);
        CHECK_EQ_INT(sign_key(ca, subj, k), sizes[i].want);
        EVP_PKEY_free(k);
    }
    EVP_PKEY *ed = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    CHECK_EQ_INT(sign_key(ca, subj, ed), GDS_EUNSUPPORTED);
    EVP_PKEY_free(ed);
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    CHECK_EQ_INT(sign_key(ca, subj, ec), GDS_EUNSUPPORTED);
    EVP_PKEY_free(ec);
}

/* A signature algorithm nobody knows is not supported; that is not the
 * same as a signature that does not verify. */
static void test_unknown_signature_algorithm(gds_ca *ca, const gds_ca_subject *subj,
                                             const gds_buf *csr) {
    /* sha256WithRSAEncryption, 1.2.840.113549.1.1.11 */
    static const uint8_t oid[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
    gds_buf c = {0};
    CHECK(gds_buf_dup(csr->data, csr->len, &c) == GDS_OK);
    size_t hits = 0;
    for(size_t i = 0; i + sizeof(oid) <= c.len; i++)
        if(memcmp(c.data + i, oid, sizeof(oid)) == 0) {
            c.data[i + sizeof(oid) - 1] = 0x7F;
            hits++;
        }
    CHECK_EQ_INT(hits, 1);
    gds_ca_issued out;
    CHECK_EQ_INT(gds_ca_sign_csr(ca, subj, &c, &out), GDS_EUNSUPPORTED);
    gds_buf_free(&c);
}

/* A backend whose pre_sign refuses: sign_csr is never reached (issue #13). */
static int signCalls = 0;
static gds_status refuse_pre_sign(void *ctx, gds_ca_op op, const gds_ca_subject *s) {
    (void)ctx;
    CHECK(op == GDS_CA_OP_SIGN_CSR && s->requestId && UA_Guid_equal(s->requestId, &reqId));
    return GDS_ESTATE;
}
static gds_status count_sign(void *ctx, const gds_ca_subject *s, const gds_buf *c,
                             gds_ca_issued *o) {
    (void)ctx, (void)s, (void)c, (void)o;
    signCalls++;
    return GDS_OK;
}
static gds_status no_buf(void *ctx, gds_buf *out) {
    (void)ctx, (void)out;
    return GDS_ENOTFOUND;
}
static void no_destroy(void *ctx) {
    (void)ctx;
}

static void test_pre_sign(const gds_ca_subject *subj, const gds_buf *csr) {
    const gds_ca_backend b = {GDS_CA_ABI_VERSION, refuse_pre_sign, count_sign, no_buf, no_buf,
                              no_destroy, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL};
    gds_ca *ca = NULL;
    CHECK(gds_ca_wrap(&b, NULL, &ca) == GDS_OK);
    gds_ca_issued out;
    CHECK(ca && gds_ca_sign_csr(ca, subj, csr, &out) == GDS_ESTATE);
    CHECK_EQ_INT(signCalls, 0);
    uint8_t one = 1;
    gds_buf serial = {&one, 1};
    CHECK(ca && gds_ca_revoke(ca, &serial) == GDS_EUNSUPPORTED); /* revoke is optional */
    gds_ca_close(ca);
    gds_ca_backend wrong = b;
    wrong.abiVersion = 99;
    CHECK(gds_ca_wrap(&wrong, NULL, &ca) == GDS_EINVAL && ca == NULL);
}

/* Revoke a, then b after a reopen: each serial goes on a new CRL
 * (number + 1), once, and stays on every later CRL. */
static void check_revoke(const gds_ca_config *cfg, gds_ca **ca, const gds_ca_issued *a,
                         const gds_ca_issued *b, X509 *xa, X509 *xb) {
    long n0 = 0, n1 = 0, n2 = 0;
    int entries = -1;
    CHECK(verify_with_crl(xa, *ca, &n0, &entries) == X509_V_OK && entries == 0);
    CHECK(gds_ca_revoke(*ca, &a->serial) == GDS_OK);
    CHECK(verify_with_crl(xa, *ca, &n1, &entries) == X509_V_ERR_CERT_REVOKED);
    CHECK(n1 == n0 + 1 && entries == 1);
    CHECK(verify_with_crl(xb, *ca, NULL, NULL) == X509_V_OK);
    CHECK(gds_ca_revoke(*ca, &a->serial) == GDS_OK); /* again: no new CRL */
    CHECK(verify_with_crl(xa, *ca, &n2, &entries) == X509_V_ERR_CERT_REVOKED);
    CHECK(n2 == n1 && entries == 1);
    gds_buf empty = {0};
    CHECK(gds_ca_revoke(*ca, &empty) == GDS_EINVAL);
    gds_ca_close(*ca);
    *ca = NULL;
    /* the CRL file keeps the entry; the next revocation adds to it */
    if(!CHECK(gds_ca_openssl_open(cfg, ca) == GDS_OK) || !*ca)
        return;
    CHECK(gds_ca_revoke(*ca, &b->serial) == GDS_OK);
    CHECK(verify_with_crl(xa, *ca, &n2, &entries) == X509_V_ERR_CERT_REVOKED);
    CHECK(verify_with_crl(xb, *ca, NULL, NULL) == X509_V_ERR_CERT_REVOKED);
    CHECK(n2 == n1 + 1 && entries == 2);
}

static void test_revoke(const gds_ca_config *cfg, const gds_ca_subject *subj,
                        const gds_buf *csr) {
    gds_ca *ca = NULL;
    if(!CHECK(gds_ca_openssl_open(cfg, &ca) == GDS_OK) || !ca)
        return;
    gds_ca_issued a, b;
    CHECK(gds_ca_sign_csr(ca, subj, csr, &a) == GDS_OK);
    CHECK(gds_ca_sign_csr(ca, subj, csr, &b) == GDS_OK);
    X509 *xa = parse_cert(&a.der), *xb = parse_cert(&b.der);
    if(CHECK(xa && xb))
        check_revoke(cfg, &ca, &a, &b, xa, xb);
    X509_free(xa);
    X509_free(xb);
    gds_ca_issued_clear(&a);
    gds_ca_issued_clear(&b);
    gds_ca_close(ca);
}

static void test_reopen(const gds_ca_config *cfg, const gds_buf *firstCa) {
    gds_ca *ca = NULL;
    CHECK(gds_ca_openssl_open(cfg, &ca) == GDS_OK);
    gds_buf again = {0};
    CHECK(ca && gds_ca_get_ca_cert(ca, &again) == GDS_OK);
    CHECK(again.data && firstCa->data && again.len == firstCa->len &&
          memcmp(again.data, firstCa->data, again.len) == 0);
    gds_buf_free(&again);
    gds_ca_close(ca);
    /* the key file is encrypted: a wrong passphrase cannot load it */
    gds_ca_config wrong = *cfg;
    uint8_t bad[] = "wrong";
    gds_buf badPass = {bad, sizeof(bad) - 1};
    wrong.keyPassphrase = &badPass;
    CHECK(gds_ca_openssl_open(&wrong, &ca) == GDS_ECRYPTO && ca == NULL);
    /* a certificate without its key is refused, never replaced */
    char key[1024];
    CHECK(gds_path(key, sizeof(key), "%s/ca.key.pem", cfg->dir) == GDS_OK);
    CHECK(unlink(key) == 0);
    CHECK(gds_ca_openssl_open(cfg, &ca) == GDS_ESTATE && ca == NULL);
}

/* The number of the CA's CRL; -1 unless the CA's certificate (*caDer) is its
 * issuer, verifies it, and it has one entry. */
static long number_of_crl(gds_ca *ca, gds_buf *caDer) {
    gds_buf der = {0};
    CHECK(gds_ca_get_ca_cert(ca, caDer) == GDS_OK && gds_ca_get_crl(ca, &der) == GDS_OK);
    const unsigned char *p = der.data;
    X509 *x = parse_cert(caDer);
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)der.len);
    long number = -1;
    if(CHECK(x && crl) && X509_CRL_verify(crl, X509_get0_pubkey(x)) == 1 &&
       X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(x)) == 0 &&
       crl_count(crl) == 1) {
        ASN1_INTEGER *n = X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
        number = n ? ASN1_INTEGER_get(n) : -1;
        ASN1_INTEGER_free(n);
    }
    X509_CRL_free(crl);
    X509_free(x);
    gds_buf_free(&der);
    return number;
}

/* Without ca.der a start makes another certificate for the CA's key. With it
 * comes a new CRL: it carries the certificate's subject, and a trust list
 * that has both shows by its LastUpdateTime that it changed. Any other start
 * leaves the CRL as it is. */
static void test_new_ca_cert(const gds_ca_config *cfg, const char *base) {
    static const struct {
        const char *org;
        bool newCert;
        long number;
    } starts[] = {{"OpenGDS Test", true, 2}, /* CRL 1, then the revocation */
                  {"OpenGDS Test", false, 2},
                  {"OpenGDS Test", true, 3},
                  {"OpenGDS Renamed", true, 4},
                  {"OpenGDS Renamed", false, 4}};
    static const char *const files[] = {"ca.key.pem", "ca.crl", "ca.der"};
    char dir[1024], der[1100] = {0};
    CHECK(gds_path(dir, sizeof(dir), "%s/ca-renewed", base) == GDS_OK);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(files); i++) {
        CHECK(gds_path(der, sizeof(der), "%s/%s", dir, files[i]) == GDS_OK);
        (void)unlink(der);
    }
    gds_ca_config c = *cfg;
    c.dir = dir;
    uint8_t sn[] = {0x12, 0x34};
    gds_buf serial = {sn, sizeof(sn)}, last = {0};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(starts); i++) {
        gds_ca *ca = NULL;
        gds_buf cert = {0};
        c.organization = starts[i].org;
        if(starts[i].newCert)
            (void)unlink(der);
        if(!CHECK(gds_ca_openssl_open(&c, &ca) == GDS_OK) || !ca)
            break;
        CHECK(i > 0 || gds_ca_revoke(ca, &serial) == GDS_OK);
        CHECK_EQ_INT(number_of_crl(ca, &cert), starts[i].number);
        bool same = cert.len == last.len && cert.data && last.data &&
                    memcmp(cert.data, last.data, last.len) == 0;
        CHECK(same == !starts[i].newCert);
        gds_buf_free(&last);
        last = cert;
        gds_ca_close(ca);
    }
    gds_buf_free(&last);
}

/* The number of the CA's current CRL, -1 if there is none. */
static long current_crl_number(gds_ca *ca) {
    gds_buf der = {0};
    CHECK(gds_ca_get_crl(ca, &der) == GDS_OK);
    const unsigned char *p = der.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)der.len);
    ASN1_INTEGER *n = crl ? X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL) : NULL;
    long number = n ? ASN1_INTEGER_get(n) : -1;
    ASN1_INTEGER_free(n);
    X509_CRL_free(crl);
    gds_buf_free(&der);
    return number;
}

/* The CA is closed: dates its CRL from ago seconds in the past, for a
 * lifetime of one day. */
static bool age_crl(const gds_ca_config *cfg, const char *dir, long ago) {
    char path[1100];
    gds_buf pem = {0}, old = {0};
    EVP_PKEY *key = NULL;
    if(gds_path(path, sizeof(path), "%s/ca.key.pem", dir) == GDS_OK &&
       gds_file_read(path, 65536, &pem) == GDS_OK) {
        BIO *b = BIO_new_mem_buf(pem.data, (int)pem.len);
        key = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, cfg->keyPassphrase->data) : NULL;
        BIO_free(b);
    }
    CHECK(gds_path(path, sizeof(path), "%s/ca.crl", dir) == GDS_OK);
    CHECK(gds_file_read(path, GDS_MAX_CRL_SIZE, &old) == GDS_OK);
    const unsigned char *p = old.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)old.len);
    ASN1_TIME *from = ASN1_TIME_set(NULL, time(NULL) - ago);
    ASN1_TIME *to = ASN1_TIME_set(NULL, time(NULL) - ago + 86400);
    unsigned char *der = NULL;
    int len = crl && key && from && to && X509_CRL_set1_lastUpdate(crl, from) == 1 &&
                      X509_CRL_set1_nextUpdate(crl, to) == 1 &&
                      X509_CRL_sign(crl, key, EVP_sha256()) > 0
                  ? i2d_X509_CRL(crl, &der)
                  : -1;
    bool ok = len > 0 && gds_file_write_atomic(path, der, (size_t)len, 0644) == GDS_OK;
    OPENSSL_free(der);
    ASN1_TIME_free(from);
    ASN1_TIME_free(to);
    X509_CRL_free(crl);
    EVP_PKEY_free(key);
    gds_buf_free_secret(&pem);
    gds_buf_free(&old);
    return ok;
}

/* A CRL that lives for one day is replaced when half of that day is over,
 * not at every read. */
static void test_one_day_crl(const gds_ca_config *cfg, const char *base) {
    static const struct {
        long ago; /* 0: as the CA left it */
        long number;
    } starts[] = {{0, 1}, {11 * 3600L, 1}, {13 * 3600L, 2}, {0, 2}};
    static const char *const files[] = {"ca.key.pem", "ca.crl", "ca.der"};
    char dir[1024], path[1100];
    CHECK(gds_path(dir, sizeof(dir), "%s/ca-one-day", base) == GDS_OK);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(files); i++) {
        CHECK(gds_path(path, sizeof(path), "%s/%s", dir, files[i]) == GDS_OK);
        (void)unlink(path);
    }
    gds_ca_config c = *cfg;
    c.dir = dir;
    c.crlLifetimeDays = 1;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(starts); i++) {
        gds_ca *ca = NULL;
        if(starts[i].ago)
            CHECK(age_crl(&c, dir, starts[i].ago));
        if(!CHECK(gds_ca_openssl_open(&c, &ca) == GDS_OK) || !ca)
            break;
        CHECK_EQ_INT(current_crl_number(ca), starts[i].number);
        CHECK_EQ_INT(current_crl_number(ca), starts[i].number); /* a second read */
        gds_ca_close(ca);
    }
}

/* The ECC types (docs/ca.md "One issuing CA per key algorithm"): each has
 * a CA on its own curve that signs the certificate, itself and its CRL. */
typedef struct {
    UA_UInt32 type;
    gds_ca_issuer issuer;
    const char *kind, *group; /* EVP_PKEY_is_a, and the group of "EC" */
    int sigNid;
    const char *suffix; /* of the CA's commonName */
} ecc_type;

static const ecc_type ECC[] = {
    {UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, GDS_CA_ISSUER_P256, "EC", "prime256v1",
     NID_ecdsa_with_SHA256, " P-256"},
    {UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE, GDS_CA_ISSUER_P384, "EC", "secp384r1",
     NID_ecdsa_with_SHA384, " P-384"},
    {UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE, GDS_CA_ISSUER_BP256, "EC",
     "brainpoolP256r1", NID_ecdsa_with_SHA256, " brainpoolP256r1"},
    {UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE, GDS_CA_ISSUER_BP384, "EC",
     "brainpoolP384r1", NID_ecdsa_with_SHA384, " brainpoolP384r1"},
    {UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE, GDS_CA_ISSUER_ED25519, "ED25519", NULL,
     NID_ED25519, " curve25519"},
    {UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE, GDS_CA_ISSUER_ED448, "ED448", NULL,
     NID_ED448, " curve448"},
};
#define N_ECC (sizeof(ECC) / sizeof(ECC[0]))

static EVP_PKEY *key_of(const ecc_type *t) {
    return t->group ? EVP_PKEY_Q_keygen(NULL, NULL, t->kind, t->group)
                    : EVP_PKEY_Q_keygen(NULL, NULL, t->kind);
}

static bool is_key_of(EVP_PKEY *k, const ecc_type *t) {
    char group[32] = {0};
    size_t len = 0;
    return k && EVP_PKEY_is_a(k, t->kind) &&
           (!t->group || (EVP_PKEY_get_group_name(k, group, sizeof(group), &len) == 1 &&
                          strcmp(group, t->group) == 0));
}

static X509_CRL *issuer_crl(gds_ca *ca, gds_ca_issuer issuer) {
    gds_buf der = {0};
    CHECK(gds_ca_get_issuer_crl(ca, issuer, &der) == GDS_OK);
    const unsigned char *p = der.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)der.len);
    gds_buf_free(&der);
    return crl;
}

static X509 *issuer_cert(gds_ca *ca, gds_ca_issuer issuer) {
    gds_buf der = {0};
    CHECK(gds_ca_get_issuer_cert(ca, issuer, &der) == GDS_OK);
    X509 *x = parse_cert(&der);
    gds_buf_free(&der);
    return x;
}

static void check_ecc_leaf(const ecc_type *t, X509 *leaf, X509 *issuerCert, X509_CRL *crl) {
    CHECK_EQ_INT(X509_get_signature_nid(leaf), t->sigNid);
    CHECK_EQ_INT(X509_get_signature_nid(issuerCert), t->sigNid);
    CHECK_EQ_INT(X509_CRL_get_signature_nid(crl), t->sigNid);
    EVP_PKEY *ip = X509_get0_pubkey(issuerCert);
    CHECK(is_key_of(ip, t) && is_key_of(X509_get0_pubkey(leaf), t));
    CHECK(ip && X509_verify(leaf, ip) == 1 && X509_CRL_verify(crl, ip) == 1);
    CHECK_EQ_INT(X509_get_key_usage(leaf), KU_DIGITAL_SIGNATURE);
    CHECK(X509_check_issued(issuerCert, leaf) == X509_V_OK);
    check_subject(leaf);
    char cn[128] = {0};
    X509_NAME_get_text_by_NID(X509_get_subject_name(issuerCert), NID_commonName, cn, sizeof(cn));
    size_t n = strlen(cn), m = strlen(t->suffix);
    CHECK(n > m && strcmp(cn + n - m, t->suffix) == 0);
}

static bool listed(X509_CRL *crl, const gds_buf *serial) {
    BIGNUM *bn = BN_bin2bn(serial->data, (int)serial->len, NULL);
    ASN1_INTEGER *n = bn ? BN_to_ASN1_INTEGER(bn, NULL) : NULL;
    X509_REVOKED *entry = NULL;
    bool yes = crl && n && X509_CRL_get0_by_serial(crl, &entry, n) == 1;
    ASN1_INTEGER_free(n);
    BN_free(bn);
    return yes;
}

/* Revocation lands on this issuer's CRL only. */
static void check_ecc_revoke(gds_ca *ca, gds_ca_issuer issuer, const gds_buf *serial) {
    CHECK(gds_ca_revoke_issuer(ca, issuer, serial) == GDS_OK);
    for(unsigned i = 0; i < GDS_CA_ISSUERS; i++) {
        X509_CRL *crl = issuer_crl(ca, (gds_ca_issuer)i);
        CHECK(crl && listed(crl, serial) == (i == (unsigned)issuer));
        X509_CRL_free(crl);
    }
}

/* A key of another algorithm or curve is refused. */
static void check_wrong_keys(gds_ca *ca, const gds_ca_subject *subj, const ecc_type *t) {
    static const size_t rsaBits = 2048;
    for(size_t i = 0; i <= N_ECC; i++) {
        if(i < N_ECC && ECC[i].issuer == t->issuer)
            continue;
        EVP_PKEY *k = i < N_ECC ? key_of(&ECC[i]) : EVP_PKEY_Q_keygen(NULL, NULL, "RSA", rsaBits);
        CHECK_EQ_INT(sign_key(ca, subj, k), GDS_EUNSUPPORTED);
        EVP_PKEY_free(k);
    }
}

static void check_ecc(gds_ca *ca, const UA_ApplicationRecordDataType *rec, const ecc_type *t) {
    gds_ca_subject subj = {&reqId, rec, 615, t->type};
    EVP_PKEY *k = key_of(t);
    gds_buf csr = {0};
    CHECK(k && csr_make(k, NULL, &csr) == GDS_OK);
    gds_ca_issued out;
    memset(&out, 0, sizeof(out));
    check_wrong_keys(ca, &subj, t);
    CHECK(gds_ca_sign_csr(ca, &subj, &csr, &out) == GDS_OK);
    X509 *leaf = parse_cert(&out.der), *issuerCert = issuer_cert(ca, t->issuer);
    X509_CRL *crl = issuer_crl(ca, t->issuer);
    CHECK(leaf && issuerCert && crl);
    if(leaf && issuerCert && crl)
        check_ecc_leaf(t, leaf, issuerCert, crl);
    check_ecc_revoke(ca, t->issuer, &out.serial);
    X509_CRL_free(crl);
    X509_free(issuerCert);
    X509_free(leaf);
    gds_ca_issued_clear(&out);
    /* a signature that does not verify is not the same as an unknown key */
    if(csr.data) {
        csr.data[csr.len - 3] ^= 0x55u;
        CHECK_EQ_INT(gds_ca_sign_csr(ca, &subj, &csr, &out), GDS_EINVAL);
    }
    gds_buf_free(&csr);
    EVP_PKEY_free(k);
}

static EVP_PKEY *read_pem(const gds_buf *pem, const char *pw) {
    BIO *b = pem->data ? BIO_new_mem_buf(pem->data, (int)pem->len) : NULL;
    EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, (void *)(uintptr_t)pw) : NULL;
    BIO_free(b);
    return k;
}

static EVP_PKEY *read_pfx(const gds_buf *pfx, const char *pw) {
    const unsigned char *p = pfx->data;
    PKCS12 *p12 = d2i_PKCS12(NULL, &p, (long)pfx->len);
    EVP_PKEY *k = NULL;
    X509 *x = NULL;
    if(!p12 || PKCS12_parse(p12, pw, &k, &x, NULL) != 1)
        k = NULL;
    X509_free(x);
    PKCS12_free(p12);
    return k;
}

/* StartNewKeyPairRequest for an ECC type: a key of the type, which the
 * certificate holds, as PEM and PFX, with and without a password. */
static void check_ecc_key_pair(gds_ca *ca, const UA_ApplicationRecordDataType *rec,
                               const ecc_type *t) {
    gds_ca_subject subj = {&reqId, rec, 615, t->type};
    static uint8_t word[] = "pair-password";
    gds_buf pw = {word, sizeof(word) - 1};
    for(int i = 0; i < 4; i++) {
        gds_ca_keyreq kr = {i < 2 ? GDS_CA_KEY_PEM : GDS_CA_KEY_PFX, i % 2 ? &pw : NULL};
        const char *text = i % 2 ? "pair-password" : "";
        gds_ca_issued out;
        memset(&out, 0, sizeof(out));
        gds_buf key = {0};
        CHECK_EQ_INT(gds_ca_new_key_pair(ca, &subj, &kr, &out, &key), GDS_OK);
        EVP_PKEY *k = i < 2 ? read_pem(&key, text) : read_pfx(&key, text);
        X509 *leaf = parse_cert(&out.der);
        CHECK(is_key_of(k, t) && leaf && X509_check_private_key(leaf, k) == 1);
        X509_free(leaf);
        EVP_PKEY_free(k);
        gds_buf_free_secret(&key);
        gds_ca_issued_clear(&out);
    }
}

/* Remove an issuer's directory, so that a run starts without it. */
static void remove_dir(const char *ca, const char *sub) {
    static const char *const files[] = {"ca.key.pem", "ca.der", "ca.crl"};
    char dir[1100], f[1200];
    CHECK(gds_path(dir, sizeof(dir), "%s/%s", ca, sub) == GDS_OK);
    for(size_t i = 0; i < 3; i++) {
        CHECK(gds_path(f, sizeof(f), "%s/%s", dir, files[i]) == GDS_OK);
        (void)unlink(f);
    }
    (void)unlink(dir); /* a link or a file of an earlier run */
    (void)rmdir(dir);
}

static void base_certs(gds_ca *ca, gds_buf out[GDS_CA_ISSUERS_BASE]) {
    for(unsigned i = 0; i < GDS_CA_ISSUERS_BASE; i++)
        CHECK(gds_ca_get_issuer_cert(ca, (gds_ca_issuer)i, &out[i]) == GDS_OK);
}

/* Without its directory a CA after P-384 is not there. */
static void check_absent(gds_ca *ca, const UA_ApplicationRecordDataType *rec) {
    for(size_t i = 0; i < N_ECC; i++) {
        if(ECC[i].issuer <= GDS_CA_ISSUER_P384)
            continue;
        gds_ca_subject subj = {&reqId, rec, 615, ECC[i].type};
        gds_ca_keyreq kr = {GDS_CA_KEY_PEM, NULL};
        gds_buf der = {0}, key = {0};
        gds_ca_issued out;
        memset(&out, 0, sizeof(out));
        CHECK_EQ_INT(gds_ca_get_issuer_cert(ca, ECC[i].issuer, &der), GDS_ENOTFOUND);
        EVP_PKEY *k = key_of(&ECC[i]);
        CHECK_EQ_INT(sign_key(ca, &subj, k), GDS_EUNSUPPORTED);
        EVP_PKEY_free(k);
        CHECK_EQ_INT(gds_ca_new_key_pair(ca, &subj, &kr, &out, &key), GDS_EUNSUPPORTED);
    }
}

/* A link or a file with one of the four names stops the CA; so does a name
 * too long to take the suffix, and another CA's key. */
static void check_refused_dirs(const gds_ca_config *cfg, const char *base) {
    gds_ca *ca = NULL;
    char path[1200], target[1200];
    CHECK(gds_path(path, sizeof(path), "%s/curve448", cfg->dir) == GDS_OK);
    CHECK(gds_path(target, sizeof(target), "%s/elsewhere", base) == GDS_OK);
    CHECK(gds_mkdirs(target, 0700) == GDS_OK);
    CHECK(symlink(target, path) == 0);
    CHECK_EQ_INT(gds_ca_openssl_open(cfg, &ca), GDS_ESTATE);
    CHECK(ca == NULL);
    CHECK(unlink(path) == 0);
    CHECK(gds_file_write_atomic(path, "x", 1, 0600) == GDS_OK);
    CHECK_EQ_INT(gds_ca_openssl_open(cfg, &ca), GDS_ESTATE);
    CHECK(ca == NULL);
    CHECK(unlink(path) == 0);

    CHECK(gds_mkdirs(path, 0700) == GDS_OK);
    gds_ca_config lng = *cfg;
    lng.caSubjectCN = "A CA name of sixty bytes, too long to take the curve's name.";
    CHECK_EQ_INT(strlen(lng.caSubjectCN), 60);
    CHECK_EQ_INT(gds_ca_openssl_open(&lng, &ca), GDS_EINVAL);
    CHECK(ca == NULL);
    CHECK(rmdir(path) == 0); /* nothing was written into it */

    gds_buf key = {0};
    CHECK(gds_path(path, sizeof(path), "%s/brainpoolP256r1", cfg->dir) == GDS_OK);
    CHECK(gds_mkdirs(path, 0700) == GDS_OK);
    CHECK(gds_path(path, sizeof(path), "%s/nistP256/ca.key.pem", cfg->dir) == GDS_OK);
    CHECK(gds_file_read(path, GDS_MAX_KEY_SIZE, &key) == GDS_OK);
    CHECK(gds_path(path, sizeof(path), "%s/brainpoolP256r1/ca.key.pem", cfg->dir) == GDS_OK);
    CHECK(gds_file_write_atomic(path, key.data, key.len, 0600) == GDS_OK);
    CHECK_EQ_INT(gds_ca_openssl_open(cfg, &ca), GDS_ESTATE);
    CHECK(ca == NULL);
    gds_buf_free_secret(&key);
    remove_dir(cfg->dir, "brainpoolP256r1");
}

static void test_more_curves(const gds_ca_config *cfg, const char *base,
                             const UA_ApplicationRecordDataType *rec) {
    char dir[1100];
    CHECK(gds_path(dir, sizeof(dir), "%s/more", base) == GDS_OK);
    gds_ca_config c = *cfg;
    c.dir = dir;
    for(size_t i = 0; i < N_ECC; i++)
        if(ECC[i].issuer > GDS_CA_ISSUER_P384)
            remove_dir(dir, gds_ca_issuer_dir(ECC[i].issuer));
    gds_ca *ca = NULL;
    if(!CHECK(gds_ca_openssl_open(&c, &ca) == GDS_OK) || !ca)
        return;
    check_absent(ca, rec);
    gds_buf before[GDS_CA_ISSUERS_BASE] = {0}, after[GDS_CA_ISSUERS_BASE] = {0};
    base_certs(ca, before);
    gds_ca_close(ca);
    check_refused_dirs(&c, base);
    for(size_t i = 0; i < N_ECC; i++) {
        char sub[1200];
        const char *name = gds_ca_issuer_dir(ECC[i].issuer);
        CHECK(gds_path(sub, sizeof(sub), "%s/%s", dir, name) == GDS_OK);
        CHECK(gds_mkdirs(sub, 0700) == GDS_OK);
    }
    if(!CHECK(gds_ca_openssl_open(&c, &ca) == GDS_OK) || !ca)
        return;
    base_certs(ca, after);
    for(size_t i = 0; i < GDS_CA_ISSUERS_BASE; i++) {
        CHECK(before[i].len == after[i].len &&
              memcmp(before[i].data, after[i].data, after[i].len) == 0);
        gds_buf_free(&before[i]);
        gds_buf_free(&after[i]);
    }
    for(size_t i = 0; i < N_ECC; i++) {
        check_ecc(ca, rec, &ECC[i]);
        check_ecc_key_pair(ca, rec, &ECC[i]);
    }
    /* RsaMin stays unsupported */
    gds_ca_subject subj = {&reqId, rec, 615, UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE};
    gds_ca_keyreq kr = {GDS_CA_KEY_PEM, NULL};
    gds_ca_issued out;
    gds_buf key = {0};
    CHECK_EQ_INT(gds_ca_new_key_pair(ca, &subj, &kr, &out, &key), GDS_EUNSUPPORTED);
    gds_ca_close(ca);
}

/* A certificate that names what rec does, with clientAuth and perhaps
 * serverAuth, such as one an earlier version issued to a Client */
static gds_status hand_made(EVP_PKEY *key, const UA_ApplicationRecordDataType *rec,
                            bool serverAuth, gds_buf *out) {
    X509 *x = X509_new();
    X509_NAME *n = NULL;
    int64_t now = (int64_t)time(NULL);
    gds_status r = x ? cax_make_name(&rec->applicationNames[0].text, NULL, &n) : GDS_ENOMEM;
    if(r == GDS_OK && (X509_set_subject_name(x, n) != 1 || X509_set_issuer_name(x, n) != 1 ||
                       X509_set_pubkey(x, key) != 1))
        r = GDS_ECRYPTO;
    if(r == GDS_OK)
        r = cax_set_validity(x, now - 60, now + 3600);
    if(r == GDS_OK)
        r = cax_add_san(x, rec);
    if(r == GDS_OK)
        r = cax_add_ext_key_usage(x, serverAuth, true);
    if(r == GDS_OK && X509_sign(x, key, EVP_sha256()) <= 0)
        r = GDS_ECRYPTO;
    if(r == GDS_OK)
        r = cax_cert_der(x, out);
    X509_NAME_free(n);
    X509_free(x);
    return r;
}

/* A certificate that may not be used as a server does not cover a record
 * that is one's, whatever names it has (policy "renewals", gds_policy.c) */
static void test_server_usage(EVP_PKEY *key, const UA_ApplicationRecordDataType *rec) {
    for(int serverAuth = 0; serverAuth <= 1; serverAuth++) {
        gds_buf der = {0};
        bool covered = !serverAuth;
        if(CHECK(hand_made(key, rec, serverAuth, &der) == GDS_OK)) {
            CHECK(cax_names_in_cert(rec, &der, &covered) == GDS_OK);
            CHECK_EQ_INT(covered, serverAuth);
            UA_ApplicationRecordDataType client = *rec; /* borrows everything */
            client.applicationType = UA_APPLICATIONTYPE_CLIENT;
            CHECK(cax_names_in_cert(&client, &der, &covered) == GDS_OK && covered);
        }
        gds_buf_free(&der);
    }
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char dir[1024];
    CHECK(gds_path(dir, sizeof(dir), "%s/ca", argv[1]) == GDS_OK);
    char f[1100];
    CHECK(gds_path(f, sizeof(f), "%s/ca.key.pem", dir) == GDS_OK);
    (void)unlink(f);
    CHECK(gds_path(f, sizeof(f), "%s/ca.der", dir) == GDS_OK);
    (void)unlink(f);
    CHECK(gds_path(f, sizeof(f), "%s/ca.crl", dir) == GDS_OK);
    (void)unlink(f);

    gds_ca_config cfg;
    gds_ca_config_init(&cfg);
    cfg.dir = dir;
    cfg.organization = "OpenGDS Test";
    cfg.caKeyBits = 2048; /* fast test; the default is 3072 */
    gds_ca *ca = NULL;
    CHECK(gds_ca_openssl_open(&cfg, &ca) == GDS_EINVAL && ca == NULL); /* no passphrase */
    uint8_t pw[] = "unit-test-passphrase";
    gds_buf pass = {pw, sizeof(pw) - 1};
    cfg.keyPassphrase = &pass;
    if(!CHECK(gds_ca_openssl_open(&cfg, &ca) == GDS_OK) || !ca)
        return CHECK_DONE();

    CHECK(gds_guid_random(&reqId) == GDS_OK);
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String urls[4];
    make_record(&rec, &name, urls);
    gds_ca_subject subj = {&reqId, &rec, 615, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE};
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    gds_buf csr = {0};
    CHECK(key && make_csr(key, &csr) == GDS_OK);

    test_issue(ca, &subj, &csr);
    test_server_usage(key, &rec);
    test_refusals(ca, &subj, &csr);
    test_rsa_keys(ca, &subj);
    test_unknown_signature_algorithm(ca, &subj, &csr);
    test_pre_sign(&subj, &csr);
    gds_buf first = {0};
    CHECK(gds_ca_get_ca_cert(ca, &first) == GDS_OK);
    gds_ca_close(ca);
    test_revoke(&cfg, &subj, &csr);
    test_reopen(&cfg, &first);
    test_new_ca_cert(&cfg, argv[1]);
    test_one_day_crl(&cfg, argv[1]);
    test_more_curves(&cfg, argv[1], &rec);

    gds_buf_free(&first);
    gds_buf_free(&csr);
    EVP_PKEY_free(key);
    return CHECK_DONE();
}
