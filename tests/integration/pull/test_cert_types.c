/* OpenGDS integration test: the Brainpool, Ed25519 and Ed448 certificate
 * types against a running opengdsd with opengds-signer, OPC 10000-12
 * v1.05.07 §7.8.4.13 to §7.8.4.16 and §7.9. run_types_vs_opengdsd.sh says
 * which mode runs when.
 *
 * Usage: test_cert_types <mode> <url> <ca.der> <ca.crl> <user>
 *                        <password-file> <ca-dir> <work-dir>
 *   without   the CA directories of the four types are not made
 *   types     they are
 *   restored  after gdsctl restore
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "client/gdsc_connect.h"
#include "client/gdsc_gds.h"
#include "client/gdsc_pull_agent.h"
#include "client/gdsc_push.h"
#include "common/buf.h"
#include "common/limits.h"
#include "common/banned.h"

#define APP_URI "urn:opengds:test:cert-types"
#define KEY_PASSWORD "types-key-password"

static int failures;

static bool expect(const char *what, UA_StatusCode got, UA_StatusCode want) {
    printf("%s %s: %s", got == want ? "ok" : "not ok", what, UA_StatusCode_name(got));
    if(got != want) {
        failures++;
        printf(", expected %s", UA_StatusCode_name(want));
    }
    printf("\n");
    fflush(stdout);
    return got == want;
}

static bool check(const char *what, bool ok) {
    printf("%s %s\n", ok ? "ok" : "not ok", what);
    fflush(stdout);
    if(!ok)
        failures++;
    return ok;
}

/* The four types as Table 3.1 of the work order has them; `dir` is the CA's
 * directory below ca_dir. */
typedef struct {
    const char *dir, *alg;
    UA_UInt32 type;
    int signature;
} curve_type;

static const curve_type TYPES[] = {
    {"brainpoolP256r1", "EC", UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE,
     NID_ecdsa_with_SHA256},
    {"brainpoolP384r1", "EC", UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE,
     NID_ecdsa_with_SHA384},
    {"curve25519", "ED25519", UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE, NID_ED25519},
    {"curve448", "ED448", UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE, NID_ED448},
};
#define N_TYPES (sizeof(TYPES) / sizeof(TYPES[0]))
#define CURVE448 3

typedef struct {
    UA_Client *c;
    UA_UInt16 ns;
    UA_NodeId app, group;
    const char *caDir, *work;
} rig;

static X509 *parse_cert(const unsigned char *d, size_t len) {
    return len ? d2i_X509(NULL, &d, (long)len) : NULL;
}

static X509 *read_cert(const char *dir, const char *sub) {
    char path[1100];
    gds_buf der = {0};
    X509 *x = NULL;
    if(gds_path(path, sizeof(path), "%s/%s/ca.der", dir, sub) == GDS_OK &&
       gds_file_read(path, GDS_MAX_CERT_SIZE, &der) == GDS_OK)
        x = parse_cert(der.data, der.len);
    gds_buf_free(&der);
    return x;
}

static bool register_app(rig *g) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Certificate types");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(APP_URI);
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    return expect("RegisterApplication", gdsc_register_application(g->c, g->ns, &rec, &g->app),
                  UA_STATUSCODE_GOOD);
}

static size_t offered_types(const rig *g, UA_UInt32 *out, size_t cap) {
    UA_Variant v;
    UA_Variant_init(&v);
    size_t n = 0;
    UA_NodeId id = UA_NODEID_NUMERIC(
        g->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_CERTIFICATETYPES);
    if(expect("read CertificateTypes", UA_Client_readValueAttribute(g->c, id, &v),
              UA_STATUSCODE_GOOD) &&
       UA_Variant_hasArrayType(&v, &UA_TYPES[UA_TYPES_NODEID])) {
        const UA_NodeId *t = v.data;
        for(n = 0; n < v.arrayLength && n < cap; n++)
            out[n] = t[n].identifier.numeric;
    }
    UA_Variant_clear(&v);
    return n;
}

static bool make_request(UA_UInt32 keyType, gds_buf *key, gds_buf *csr) {
    UA_NodeId t = UA_NODEID_NUMERIC(0, keyType);
    return check("make a key and a request",
                 gdsc_make_csr(&t, APP_URI, "Certificate types", key, csr) == GDS_OK);
}

/* StartSigningRequest for certType with a request for a key of keyType */
static UA_StatusCode start(const rig *g, UA_UInt32 certType, UA_UInt32 keyType) {
    gds_buf key = {0}, csr = {0};
    UA_NodeId t = UA_NODEID_NUMERIC(0, certType), req = UA_NODEID_NULL;
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    if(make_request(keyType, &key, &csr))
        r = gdsc_start_signing_request(g->c, g->ns, &g->app, &g->group, &t, &csr, &req);
    UA_NodeId_clear(&req);
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    return r;
}

/* A signing request with an own key: the certificate in *cert. The issuer
 * that came with it is the type's CA. */
static bool sign_one(const rig *g, const curve_type *k, gds_buf *cert) {
    gds_buf key = {0}, csr = {0}, issuers[GDS_MAX_CHAIN_LEN] = {{0}};
    size_t issuersN = 0;
    UA_NodeId t = UA_NODEID_NUMERIC(0, k->type);
    bool ok = make_request(k->type, &key, &csr) &&
              expect("StartSigningRequest and FinishRequest",
                     gdsc_sign_csr(g->c, g->ns, &g->app, &g->group, &t, &csr, 20, cert, issuers,
                                   &issuersN),
                     UA_STATUSCODE_GOOD);
    X509 *x = ok ? parse_cert(cert->data, cert->len) : NULL;
    const unsigned char *p = key.data;
    EVP_PKEY *own = ok ? d2i_AutoPrivateKey(NULL, &p, (long)key.len) : NULL;
    X509 *ca = read_cert(g->caDir, k->dir);
    X509 *issuer = issuersN > 0 ? parse_cert(issuers[0].data, issuers[0].len) : NULL;
    if(ok) {
        check("  the certificate has the request's key",
              x && own && X509_check_private_key(x, own) == 1);
        check("  signed as the type's CA signs",
              x && X509_get_signature_nid(x) == k->signature);
        check("  keyUsage is digitalSignature only",
              x && X509_get_key_usage(x) == KU_DIGITAL_SIGNATURE);
        check("  IssuerCertificates[0] is ca_dir's CA of the type",
              ca && issuer && X509_cmp(ca, issuer) == 0);
        check("  which signed it", x && ca && X509_verify(x, X509_get0_pubkey(ca)) == 1);
    }
    X509_free(issuer);
    X509_free(ca);
    EVP_PKEY_free(own);
    X509_free(x);
    for(size_t i = 0; i < issuersN; i++)
        gds_buf_free(&issuers[i]);
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    return ok;
}

static UA_StatusCode start_key_pair(const rig *g, UA_UInt32 certType, const char *format,
                                    const char *password, UA_NodeId *req) {
    UA_NodeId type = UA_NODEID_NUMERIC(0, certType);
    UA_String subject = UA_STRING_NULL, f = UA_STRING((char *)(uintptr_t)format);
    UA_String pw = password ? UA_STRING((char *)(uintptr_t)password) : UA_STRING_NULL;
    UA_Variant in[7], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)&g->app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)&g->group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[4], NULL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[5], &f, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[6], &pw, &UA_TYPES[UA_TYPES_STRING]);
    UA_NodeId_init(req);
    UA_StatusCode r =
        UA_Client_call(g->c, UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY),
                       UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST), 7, in,
                       &outN, &out);
    if(r == UA_STATUSCODE_GOOD)
        r = outN == 1 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_NODEID])
                ? UA_NodeId_copy(out[0].data, req)
                : UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* The key FinishRequest returned, in the format asked for */
static EVP_PKEY *returned_key(const UA_ByteString *bytes, bool pfx, const char *password) {
    EVP_PKEY *key = NULL;
    if(pfx) {
        const unsigned char *p = bytes->data;
        PKCS12 *p12 = d2i_PKCS12(NULL, &p, (long)bytes->length);
        X509 *cert = NULL;
        if(!p12 || PKCS12_parse(p12, password ? password : "", &key, &cert, NULL) != 1)
            key = NULL;
        X509_free(cert);
        PKCS12_free(p12);
    } else {
        BIO *b = BIO_new_mem_buf(bytes->data, (int)bytes->length);
        key = b ? PEM_read_bio_PrivateKey(b, NULL, NULL,
                                          (void *)(uintptr_t)(password ? password : ""))
                : NULL;
        BIO_free(b);
    }
    return key;
}

/* A key the GDS made and its certificate: of the type, signed and used as a
 * certificate for an own key is */
static void check_key_pair(const rig *g, const curve_type *k, X509 *x, EVP_PKEY *key,
                           const UA_Variant *issuers) {
    check("  the key is of the type's algorithm", key && EVP_PKEY_is_a(key, k->alg));
    if(strcmp(k->alg, "EC") == 0) {
        char group[64] = "";
        check("  and on the type's curve",
              key && EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) == 1 &&
                  strcmp(group, k->dir) == 0);
    }
    check("  and fits the certificate", x && key && X509_check_private_key(x, key) == 1);
    check("  signed as the type's CA signs", x && X509_get_signature_nid(x) == k->signature);
    check("  keyUsage is digitalSignature only",
          x && X509_get_key_usage(x) == KU_DIGITAL_SIGNATURE);
    const UA_ByteString *i = UA_Variant_hasArrayType(issuers, &UA_TYPES[UA_TYPES_BYTESTRING]) &&
                                     issuers->arrayLength == 1
                                 ? issuers->data
                                 : NULL;
    X509 *ca = read_cert(g->caDir, k->dir);
    X509 *issuer = i ? parse_cert(i->data, i->length) : NULL;
    check("  IssuerCertificates[0] is ca_dir's CA of the type",
          ca && issuer && X509_cmp(ca, issuer) == 0);
    check("  which signed it", x && ca && X509_verify(x, X509_get0_pubkey(ca)) == 1);
    X509_free(issuer);
    X509_free(ca);
}

static void key_pair(const rig *g, const curve_type *k, const char *format, const char *password) {
    const struct timespec step = {0, 100L * 1000L * 1000L};
    UA_NodeId req;
    if(!expect("StartNewKeyPairRequest",
               start_key_pair(g, k->type, format, password, &req), UA_STATUSCODE_GOOD))
        return;
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)&g->app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &req, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = UA_STATUSCODE_BADNOTHINGTODO;
    for(int i = 0; i < 200 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        r = UA_Client_call(g->c, UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY),
                           UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY_FINISHREQUEST), 2, in,
                           &outN, &out);
        if(r == UA_STATUSCODE_BADNOTHINGTODO)
            nanosleep(&step, NULL);
    }
    if(expect("FinishRequest for the key pair", r, UA_STATUSCODE_GOOD) &&
       check("  a certificate and a key",
             outN == 3 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_BYTESTRING]) &&
                 UA_Variant_hasScalarType(&out[1], &UA_TYPES[UA_TYPES_BYTESTRING]))) {
        const UA_ByteString *c = out[0].data;
        X509 *x = parse_cert(c->data, c->length);
        EVP_PKEY *key = returned_key(out[1].data, strcmp(format, "PFX") == 0, password);
        check_key_pair(g, k, x, key, &out[2]);
        EVP_PKEY_free(key);
        X509_free(x);
    }
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_NodeId_clear(&req);
}

/* CheckRevocationStatus (§7.9.11): its CertificateStatus */
static UA_StatusCode revocation_status(const rig *g, const gds_buf *cert) {
    UA_ByteString b = {cert->len, cert->data};
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, &b, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_StatusCode r = UA_Client_call(
        g->c, UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY),
        UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY_CHECKREVOCATIONSTATUS), 1, &in, &outN, &out);
    if(r == UA_STATUSCODE_GOOD)
        r = outN == 2 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_STATUSCODE])
                ? *(const UA_StatusCode *)out[0].data
                : UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* The TrustList holds the CA and, signed by it, a CRL with the revoked
 * certificate's serial and without the kept one's. */
static void check_trust_list(const rig *g, X509 *ca, X509 *revoked, X509 *kept) {
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    if(!expect("GetTrustList and read",
               gdsc_get_trust_list(g->c, g->ns, &g->app, &g->group, &tl), UA_STATUSCODE_GOOD))
        return;
    bool hasCa = false, listed = false;
    for(size_t i = 0; i < tl.trustedCertificatesSize; i++) {
        X509 *x = parse_cert(tl.trustedCertificates[i].data, tl.trustedCertificates[i].length);
        hasCa = hasCa || (x && ca && X509_cmp(x, ca) == 0);
        X509_free(x);
    }
    for(size_t i = 0; i < tl.trustedCrlsSize; i++) {
        const unsigned char *p = tl.trustedCrls[i].data;
        X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)tl.trustedCrls[i].length);
        X509_REVOKED *e = NULL, *e2 = NULL;
        if(crl && ca && X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(ca)) == 0)
            listed = X509_CRL_verify(crl, X509_get0_pubkey(ca)) == 1 && revoked && kept &&
                     X509_CRL_get0_by_cert(crl, &e, revoked) == 1 &&
                     X509_CRL_get0_by_cert(crl, &e2, kept) != 1;
        X509_CRL_free(crl);
    }
    check("  the TrustList holds the type's CA", hasCa);
    check("  and its CRL, with the revoked serial only", listed);
    UA_TrustListDataType_clear(&tl);
}

/* GetCertificates (§7.9.8): the type's certificate is `want` */
static void check_current(const rig *g, UA_UInt32 type, const gds_buf *want) {
    UA_NodeId *types = NULL;
    UA_ByteString *certs = NULL;
    size_t n = 0, found = 0;
    if(expect("GetCertificates",
              gdsc_get_certificates(g->c, g->ns, &g->app, &g->group, &types, &certs, &n),
              UA_STATUSCODE_GOOD))
        for(size_t i = 0; i < n; i++)
            if(types[i].identifier.numeric == type && certs[i].length == want->len &&
               memcmp(certs[i].data, want->data, want->len) == 0)
                found++;
    check("  gives the second certificate for the type", found == 1);
    UA_Array_delete(types, n, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Array_delete(certs, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
}

static void one_type(const rig *g, size_t i) {
    const curve_type *k = &TYPES[i];
    printf("-- %s\n", k->dir);
    expect("a request with another type's key", start(g, k->type, TYPES[(i + 1) % N_TYPES].type),
           UA_STATUSCODE_BADNOTSUPPORTED);
    key_pair(g, k, "PEM", KEY_PASSWORD);
    key_pair(g, k, "PFX", KEY_PASSWORD);
    key_pair(g, k, "PEM", NULL);
    gds_buf first = {0}, second = {0};
    UA_NodeId type = UA_NODEID_NUMERIC(0, k->type);
    if(sign_one(g, k, &first) && sign_one(g, k, &second)) {
        check_current(g, k->type, &second);
        bool update = true;
        if(expect("GetCertificateStatus",
                  gdsc_get_certificate_status(g->c, g->ns, &g->app, &g->group, &type, &update),
                  UA_STATUSCODE_GOOD))
            check("  UpdateRequired is FALSE", !update);
        expect("RevokeCertificate of the first",
               gdsc_revoke_certificate(g->c, g->ns, &g->app, &first), UA_STATUSCODE_GOOD);
        X509 *ca = read_cert(g->caDir, k->dir);
        X509 *x1 = parse_cert(first.data, first.len), *x2 = parse_cert(second.data, second.len);
        check_trust_list(g, ca, x1, x2);
        expect("CheckRevocationStatus of the first", revocation_status(g, &first),
               UA_STATUSCODE_BADCERTIFICATEREVOKED);
        expect("CheckRevocationStatus of the second", revocation_status(g, &second),
               UA_STATUSCODE_GOOD);
        X509_free(x1);
        X509_free(x2);
        X509_free(ca);
    }
    if(i == CURVE448 && first.len) {
        char path[1100];
        check("keep the revoked certificate",
              gds_path(path, sizeof(path), "%s/revoked.der", g->work) == GDS_OK &&
                  gds_file_write_atomic(path, first.data, first.len, 0600) == GDS_OK);
    }
    gds_buf_free(&first);
    gds_buf_free(&second);
}

static void mode_without(rig *g) {
    UA_UInt32 types[16];
    check("CertificateTypes: RsaSha256, EccNistP256, EccNistP384",
          offered_types(g, types, 16) == 3);
    if(!register_app(g))
        return;
    for(size_t i = 0; i < N_TYPES; i++)
        expect(TYPES[i].dir, start(g, TYPES[i].type, TYPES[i].type),
               UA_STATUSCODE_BADINVALIDARGUMENT);
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    if(expect("GetTrustList and read",
              gdsc_get_trust_list(g->c, g->ns, &g->app, &g->group, &tl), UA_STATUSCODE_GOOD))
        check("  three CA certificates", tl.trustedCertificatesSize == 3);
    UA_TrustListDataType_clear(&tl);
    expect("UnregisterApplication", gdsc_unregister_application(g->c, g->ns, &g->app),
           UA_STATUSCODE_GOOD);
}

static void mode_types(rig *g) {
    static const UA_UInt32 want[] = {UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE};
    UA_UInt32 types[16] = {0};
    check("CertificateTypes: seven, in order",
          offered_types(g, types, 16) == 7 && memcmp(types, want, sizeof(want)) == 0);
    if(!register_app(g))
        return;
    for(size_t i = 0; i < N_TYPES; i++)
        one_type(g, i);
}

static void mode_restored(rig *g) {
    UA_ApplicationRecordDataType *recs = NULL;
    size_t n = 0;
    if(!expect("FindApplications", gdsc_find_applications(g->c, g->ns, APP_URI, &recs, &n),
               UA_STATUSCODE_GOOD) ||
       !check("  the application is there", n == 1 && UA_NodeId_copy(&recs[0].applicationId,
                                                                     &g->app) ==
                                                           UA_STATUSCODE_GOOD)) {
        UA_Array_delete(recs, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
        return;
    }
    UA_Array_delete(recs, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    char path[1100];
    gds_buf revoked = {0}, cert = {0};
    if(check("read the revoked certificate",
             gds_path(path, sizeof(path), "%s/revoked.der", g->work) == GDS_OK &&
                 gds_file_read(path, GDS_MAX_CERT_SIZE, &revoked) == GDS_OK))
        expect("CheckRevocationStatus of it", revocation_status(g, &revoked),
               UA_STATUSCODE_BADCERTIFICATEREVOKED);
    (void)sign_one(g, &TYPES[CURVE448], &cert);
    gds_buf_free(&revoked);
    gds_buf_free(&cert);
}

int main(int argc, char **argv) {
    if(argc != 9) {
        fprintf(stderr,
                "usage: %s <mode> <url> <ca.der> <ca.crl> <user> <password-file> <ca-dir> "
                "<work-dir>\n",
                argv[0]);
        return 2;
    }
    gds_buf ca = {0}, crl = {0}, password = {0};
    rig g;
    memset(&g, 0, sizeof(g));
    g.caDir = argv[7];
    g.work = argv[8];
    if(gds_file_read(argv[3], GDS_MAX_CERT_SIZE, &ca) != GDS_OK ||
       gds_file_read(argv[4], GDS_MAX_CRL_SIZE, &crl) != GDS_OK ||
       gds_file_read(argv[6], GDS_MAX_CERT_SIZE, &password) != GDS_OK) {
        fprintf(stderr, "cannot read the CA, its CRL or the password\n");
        return 1;
    }
    while(password.len > 0 && password.data[password.len - 1] == '\n')
        password.len--;
    gdsc_admin_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.url = argv[2];
    cfg.hostCheck = GDSC_HOST_ENFORCE;
    cfg.user = argv[5];
    cfg.password = &password;
    cfg.trust = &ca;
    cfg.trustN = 1;
    cfg.crls = &crl;
    cfg.crlN = 1;
    if(expect("connect", gdsc_admin_connect(&cfg, &g.c), UA_STATUSCODE_GOOD) &&
       expect("GDS namespace", gdsc_gds_bind(g.c, &g.ns), UA_STATUSCODE_GOOD)) {
        g.group = gdsc_gds_default_group(g.ns);
        if(strcmp(argv[1], "without") == 0)
            mode_without(&g);
        else if(strcmp(argv[1], "types") == 0)
            mode_types(&g);
        else if(strcmp(argv[1], "restored") == 0)
            mode_restored(&g);
        else
            check("a known mode", false);
    }
    gdsc_admin_close(g.c);
    UA_NodeId_clear(&g.app);
    gds_buf_free(&ca);
    gds_buf_free(&crl);
    gds_buf_free_secret(&password);
    if(failures) {
        printf("%d CHECK(S) FAILED\n", failures);
        return 1;
    }
    printf("CERTIFICATE TYPES %s PASSED\n", argv[1]);
    return 0;
}
