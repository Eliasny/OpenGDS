/* OpenGDS unit test: RevokeCertificate (OPC 10000-12 §7.9.6) and the
 * revocation done by UnregisterApplication (§6.5.8).
 *
 * Only a CertificateAuthorityAdmin revokes; an unknown application is
 * Bad_NotFound; a certificate this GDS did not issue to that application is
 * Bad_InvalidArgument. A revoked certificate is on the CA's CRL (which every
 * trust list carries) and GetCertificateStatus then asks for an update.
 * Revoking again succeeds and adds nothing. Unregistering an application
 * puts all of its certificates on the CRL. A STANDBY refuses.
 * GetCertificates (§7.9.8) returns the valid certificate and no revoked
 * one; CheckRevocationStatus (§7.9.11) tells Good, revoked, a broken
 * signature, garbage and a certificate of another issuer apart.
 * ECC certificates (P-256, P-384) come from, are checked against and are
 * revoked on the CRL of their own curve's issuing CA.
 * gds_server_revoke_serial (UASM ask A23) puts a serial the store marks
 * revoked on the issuer's CRL by certificate, by type, or on all of them.
 * The CA of a certificate is the one whose key signed it: a CA that is gone
 * or was made anew gets no serial, CAs whose names are cut to the same get
 * their own, and a store without cert_scan puts a serial on all the CAs there
 * are.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/certificategroup.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdlib.h>
#include <sys/stat.h>
#include <string.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "store_backend.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:revoke"

/* Entries on a CRL (an empty CRL has no list at all). */
static int crl_count(X509_CRL *crl) {
    STACK_OF(X509_REVOKED) *l = X509_CRL_get_REVOKED(crl);
    return l ? sk_X509_REVOKED_num(l) : 0;
}

static gds_session admin, registrar;

/* ---- helpers ---- */

static UA_CallMethodResult call_as(gds_server *s, gds_session *as, UA_UInt32 method,
                                   UA_Variant *in, size_t n) {
    UA_Server_setAdminSessionContext(gds_server_ua(s), as);
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY);
    req.methodId = UA_NODEID_NUMERIC(s->ns, method);
    req.inputArguments = in;
    req.inputArgumentsSize = n;
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(s), &req);
    UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
    return res;
}

static UA_StatusCode call_status(gds_server *s, gds_session *as, UA_UInt32 method, UA_Variant *in,
                                 size_t n) {
    UA_CallMethodResult res = call_as(s, as, method, in, n);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* A CSR of the registered application for certType: RSA 2048, or a key of
 * the type's curve. */
static gds_status make_csr_of(gds_server *s, const UA_NodeId *appId, UA_UInt32 certType,
                              gds_buf *out) {
    UA_ApplicationRecordDataType rec;
    char san[256] = "";
    if(gds_load_app(s, &appId->identifier.guid, &rec) == UA_STATUSCODE_GOOD)
        (void)snprintf(san, sizeof(san), "URI:%.*s", (int)rec.applicationUri.length,
                       (const char *)rec.applicationUri.data);
    UA_ApplicationRecordDataType_clear(&rec);
    EVP_PKEY *key = NULL;
    if(certType == UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    else if(certType == UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    else if(certType == UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "ED448");
    else
        key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    gds_status r = csr_make(key, san, out);
    EVP_PKEY_free(key);
    return r;
}

static bool register_app(gds_server *s, const char *uri, UA_NodeId *appId) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Revoke app");
    UA_String disc = UA_STRING("opc.tcp://localhost:4840");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    UA_CallMethodResult res = call_as(s, &admin, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1);
    bool ok = CHECK(res.statusCode == UA_STATUSCODE_GOOD) && res.outputArgumentsSize == 1 &&
              UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_NODEID]) &&
              UA_NodeId_copy(res.outputArguments[0].data, appId) == UA_STATUSCODE_GOOD;
    UA_CallMethodResult_clear(&res);
    return ok;
}

/* The issuer FinishRequest returned is the one for certType. */
static void check_issuers(gds_server *s, UA_UInt32 certType, const UA_Variant *v) {
    const gds_buf *want = gds_issuer_cert(s, certType);
    const UA_ByteString *got = v->data;
    if(CHECK(want != NULL) && want && CHECK(v->arrayLength == 1) &&
       CHECK(UA_Variant_hasArrayType(v, &UA_TYPES[UA_TYPES_BYTESTRING])))
        CHECK(got[0].length == want->len && memcmp(got[0].data, want->data, want->len) == 0);
}

static UA_NodeId lastRequest; /* the newest one issue_type fetched */

/* StartSigningRequest for certType, then FinishRequest until the worker
 * has signed: the issued certificate in *cert. */
static bool issue_type(gds_server *s, const UA_NodeId *appId, UA_UInt32 certType,
                       UA_ByteString *cert) {
    gds_buf csr = {0};
    if(!CHECK(make_csr_of(s, appId, certType, &csr) == GDS_OK))
        return false;
    UA_NodeId group = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId type = UA_NODEID_NUMERIC(0, certType);
    UA_ByteString csrBs = {csr.len, csr.data};
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csrBs, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_CallMethodResult res = call_as(s, &admin, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4);
    gds_buf_free(&csr);
    UA_NodeId reqId = UA_NODEID_NULL;
    bool ok = CHECK(res.statusCode == UA_STATUSCODE_GOOD) && res.outputArgumentsSize == 1 &&
              UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_NODEID]) &&
              UA_NodeId_copy(res.outputArguments[0].data, &reqId) == UA_STATUSCODE_GOOD;
    UA_CallMethodResult_clear(&res);
    UA_StatusCode r = UA_STATUSCODE_BADNOTHINGTODO;
    for(int i = 0; ok && i < 500 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        UA_Variant fin[2];
        UA_Variant_setScalar(&fin[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&fin[1], &reqId, &UA_TYPES[UA_TYPES_NODEID]);
        res = call_as(s, &admin, UA_GDSID_DIRECTORY_FINISHREQUEST, fin, 2);
        r = res.statusCode;
        if(r == UA_STATUSCODE_GOOD && res.outputArgumentsSize == 3 &&
           UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_BYTESTRING])) {
            check_issuers(s, certType, &res.outputArguments[2]);
            r = UA_ByteString_copy(res.outputArguments[0].data, cert);
        }
        UA_CallMethodResult_clear(&res);
        if(r == UA_STATUSCODE_BADNOTHINGTODO)
            usleep(20000);
    }
    UA_NodeId_clear(&lastRequest);
    lastRequest = reqId;
    return ok && CHECK_EQ_INT(r, UA_STATUSCODE_GOOD) && cert->length > 0;
}

static bool issue(gds_server *s, const UA_NodeId *appId, UA_ByteString *cert) {
    return issue_type(s, appId, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, cert);
}

static UA_StatusCode revoke_cert(gds_server *s, gds_session *as, const UA_NodeId *appId,
                                 const UA_ByteString *cert) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return call_status(s, as, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, in, 2);
}

/* Is cert on the issuer's current CRL? *entries: the CRL's entry count. */
static bool on_issuer_crl(gds_ca *ca, gds_ca_issuer issuer, const UA_ByteString *cert,
                          int *entries) {
    gds_buf der = {0};
    CHECK(gds_ca_get_issuer_crl(ca, issuer, &der) == GDS_OK);
    const unsigned char *p = der.data;
    X509_CRL *crl = der.data ? d2i_X509_CRL(NULL, &p, (long)der.len) : NULL;
    p = cert->data;
    X509 *x = cert->length ? d2i_X509(NULL, &p, (long)cert->length) : NULL;
    X509_REVOKED *e = NULL;
    bool found = crl && x && X509_CRL_get0_by_cert(crl, &e, x) == 1;
    if(entries)
        *entries = crl ? crl_count(crl) : -1;
    X509_free(x);
    X509_CRL_free(crl);
    gds_buf_free(&der);
    return found;
}

static bool on_crl(gds_ca *ca, const UA_ByteString *cert, int *entries) {
    return on_issuer_crl(ca, GDS_CA_ISSUER_RSA, cert, entries);
}

static bool update_required(gds_server *s, const UA_NodeId *appId) {
    UA_Variant in[3];
    UA_NodeId none = UA_NODEID_NULL;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &none, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call_as(s, &admin, UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, in, 3);
    bool req = CHECK(res.statusCode == UA_STATUSCODE_GOOD) && res.outputArgumentsSize == 1 &&
               UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
               *(UA_Boolean *)res.outputArguments[0].data;
    UA_CallMethodResult_clear(&res);
    return req;
}

/* ---- tests ---- */

static void test_revoke(gds_server *s, gds_ca *ca, const UA_NodeId *a, const UA_NodeId *b) {
    UA_ByteString certA = UA_BYTESTRING_NULL;
    if(!issue(s, a, &certA))
        return;
    int before = 0, after = 0;
    CHECK(!on_crl(ca, &certA, &before));
    CHECK(!update_required(s, a));
    /* only a CertificateAuthorityAdmin */
    CHECK_EQ_INT(revoke_cert(s, &registrar, a, &certA), UA_STATUSCODE_BADUSERACCESSDENIED);
    /* an application that is not registered */
    UA_Guid g;
    CHECK(gds_guid_random(&g) == GDS_OK);
    UA_NodeId unknown = UA_NODEID_GUID(s->ns, g);
    CHECK_EQ_INT(revoke_cert(s, &admin, &unknown, &certA), UA_STATUSCODE_BADNOTFOUND);
    /* a certificate not issued to that application, or not by this GDS */
    CHECK_EQ_INT(revoke_cert(s, &admin, b, &certA), UA_STATUSCODE_BADINVALIDARGUMENT);
    UA_ByteString junk = UA_BYTESTRING("not a certificate");
    CHECK_EQ_INT(revoke_cert(s, &admin, a, &junk), UA_STATUSCODE_BADINVALIDARGUMENT);
    UA_ByteString empty = UA_BYTESTRING_NULL;
    CHECK_EQ_INT(revoke_cert(s, &admin, a, &empty), UA_STATUSCODE_BADINVALIDARGUMENT);
    UA_Variant one;
    UA_Variant_setScalar(&one, (void *)(uintptr_t)a, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK_EQ_INT(call_status(s, &admin, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, &one, 1),
                 UA_STATUSCODE_BADARGUMENTSMISSING);
    CHECK(!on_crl(ca, &certA, &after) && after == before);

    CHECK_EQ_INT(revoke_cert(s, &admin, a, &certA), UA_STATUSCODE_GOOD);
    CHECK(on_crl(ca, &certA, &after) && after == before + 1);
    CHECK(update_required(s, a)); /* its only certificate is revoked */
    CHECK_EQ_INT(revoke_cert(s, &admin, a, &certA), UA_STATUSCODE_GOOD); /* again: no change */
    CHECK(on_crl(ca, &certA, &after) && after == before + 1);

    /* a STANDBY changes nothing */
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 100, 0) == GDS_OK);
    CHECK_EQ_INT(revoke_cert(s, &admin, a, &certA), UA_STATUSCODE_BADINVALIDSTATE);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDALONE, 255, 0) == GDS_OK);
    UA_ByteString_clear(&certA);
}

/* CheckRevocationStatus (§7.9.11): status and ValidityTime */
static UA_StatusCode check(gds_server *s, const UA_ByteString *cert, UA_DateTime *validity) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_CallMethodResult res = call_as(s, &registrar, UA_GDSID_DIRECTORY_CHECKREVOCATIONSTATUS,
                                      &in, 1);
    UA_StatusCode st = UA_STATUSCODE_BADINTERNALERROR;
    if(CHECK(res.statusCode == UA_STATUSCODE_GOOD) && CHECK(res.outputArgumentsSize == 2) &&
       CHECK(UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_STATUSCODE])) &&
       CHECK(UA_Variant_hasScalarType(&res.outputArguments[1], &UA_TYPES[UA_TYPES_DATETIME]))) {
        st = *(UA_StatusCode *)res.outputArguments[0].data;
        *validity = *(UA_DateTime *)res.outputArguments[1].data;
    }
    UA_CallMethodResult_clear(&res);
    return st;
}

/* GetCertificates (§7.9.8): the number of certificates, or -1 on refusal */
static int get_certs(gds_server *s, gds_session *as, const UA_NodeId *app,
                     const UA_ByteString *want, UA_StatusCode *code) {
    UA_NodeId nullGroup = UA_NODEID_NULL;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &nullGroup, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call_as(s, as, UA_GDSID_DIRECTORY_GETCERTIFICATES, in, 2);
    *code = res.statusCode;
    int n = -1;
    if(res.statusCode == UA_STATUSCODE_GOOD && CHECK(res.outputArgumentsSize == 2)) {
        n = (int)res.outputArguments[1].arrayLength;
        CHECK_EQ_INT(res.outputArguments[0].arrayLength, (size_t)n);
        if(n == 1) {
            UA_NodeId rsa = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
            CHECK(UA_NodeId_equal(res.outputArguments[0].data, &rsa));
            CHECK(UA_ByteString_equal(res.outputArguments[1].data, want));
        }
    }
    UA_CallMethodResult_clear(&res);
    return n;
}

static void test_get_and_check(gds_server *s, const UA_NodeId *app, const UA_ByteString *own) {
    UA_ByteString cert = UA_BYTESTRING_NULL;
    if(!issue(s, app, &cert))
        return;
    UA_StatusCode code = UA_STATUSCODE_GOOD;
    CHECK_EQ_INT(get_certs(s, &admin, app, &cert, &code), 1);
    CHECK_EQ_INT(get_certs(s, &registrar, app, &cert, &code), -1); /* neither CA admin nor it */
    CHECK_EQ_INT(code, UA_STATUSCODE_BADUSERACCESSDENIED);

    UA_DateTime v = 0;
    CHECK_EQ_INT(check(s, &cert, &v), UA_STATUSCODE_GOOD);
    CHECK(v > UA_DateTime_now()); /* the CRL's nextUpdate */
    v = 1;
    CHECK_EQ_INT(check(s, own, &v), UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN); /* not ours */
    CHECK_EQ_INT(v, 0);
    UA_ByteString junk = UA_BYTESTRING("not a certificate");
    CHECK_EQ_INT(check(s, &junk, &v), UA_STATUSCODE_BADCERTIFICATEINVALID);
    UA_ByteString broken;
    if(CHECK(UA_ByteString_copy(&cert, &broken) == UA_STATUSCODE_GOOD)) {
        broken.data[broken.length - 8] ^= 0x5a; /* in the signature */
        CHECK_EQ_INT(check(s, &broken, &v), UA_STATUSCODE_BADCERTIFICATEINVALID);
        UA_ByteString_clear(&broken);
    }
    CHECK_EQ_INT(revoke_cert(s, &admin, app, &cert), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(check(s, &cert, &v), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    CHECK_EQ_INT(get_certs(s, &admin, app, &cert, &code), 0); /* only valid ones */
    UA_ByteString_clear(&cert);
}

/* One certificate per curve: each from its own CA, checked and revoked
 * against that CA's CRL only; unregistering revokes on every curve. */
/* open62541 loads the ECC CRLs, which are below 256 bytes when empty
 * (docs/upstream/09-short-der-crl.md, patch 0007). */
static void check_crls_load(gds_ca *ca) {
    for(unsigned i = GDS_CA_ISSUER_P256; i < GDS_CA_ISSUERS_BASE; i++) {
        gds_buf der = {0};
        if(!CHECK(gds_ca_get_issuer_crl(ca, (gds_ca_issuer)i, &der) == GDS_OK)) // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): i < GDS_CA_ISSUERS_BASE
            continue;
        CHECK(der.len < 256); /* empty: the short DER form 0x30 0x81 */
        UA_ByteString b = {der.len, der.data};
        UA_String name = UA_STRING_NULL;
        CHECK_EQ_INT(UA_CertificateUtils_getSubjectName(&b, &name), UA_STATUSCODE_GOOD);
        CHECK(name.length > 0);
        UA_String_clear(&name);
        gds_buf_free(&der);
    }
}

static void test_ecc(gds_server *s, gds_ca *ca, const UA_NodeId *app) {
    check_crls_load(ca);
    UA_ByteString p256 = UA_BYTESTRING_NULL, p384 = UA_BYTESTRING_NULL;
    if(!issue_type(s, app, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, &p256) ||
       !issue_type(s, app, UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE, &p384)) {
        UA_ByteString_clear(&p256);
        return;
    }
    UA_DateTime v = 0;
    CHECK_EQ_INT(check(s, &p256, &v), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(check(s, &p384, &v), UA_STATUSCODE_GOOD);
    /* the CA directory outlives a run: count entries, not absolutes */
    int rsaBefore = 0, rsaAfter = 0, n256 = 0, n384 = 0, n = 0;
    CHECK(!on_crl(ca, &p256, &rsaBefore));
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P256, &p256, &n256));
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p384, &n384));
    CHECK_EQ_INT(revoke_cert(s, &admin, app, &p256), UA_STATUSCODE_GOOD);
    CHECK(on_issuer_crl(ca, GDS_CA_ISSUER_P256, &p256, &n) && n == n256 + 1);
    CHECK(!on_crl(ca, &p256, &rsaAfter) && rsaAfter == rsaBefore);
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p256, NULL));
    CHECK_EQ_INT(check(s, &p256, &v), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    CHECK_EQ_INT(check(s, &p384, &v), UA_STATUSCODE_GOOD);
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK_EQ_INT(call_status(s, &admin, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, 1),
                 UA_STATUSCODE_GOOD);
    CHECK(on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p384, &n) && n == n384 + 1);
    CHECK(on_issuer_crl(ca, GDS_CA_ISSUER_P256, &p256, &n) && n == n256 + 1); /* not twice */
    CHECK(!on_crl(ca, &p384, &rsaAfter) && rsaAfter == rsaBefore);
    UA_ByteString_clear(&p256);
    UA_ByteString_clear(&p384);
}

/* ---- the Part 12 audit events of the methods ---- */

typedef struct {
    int64_t rows;
    bool secret; /* the needle was found in a body */
    const char *needle;
} audit_scan;

static bool scan_cb(void *ctx, const gds_audit_row *row) {
    audit_scan *c = ctx;
    c->rows++;
    size_t n = c->needle ? strlen(c->needle) : 0;
    for(size_t i = 0; n && i + n <= row->body.len && !c->secret; i++)
        c->secret = memcmp(row->body.data + i, c->needle, n) == 0;
    return true;
}

static audit_scan audit_log(gds_server *s, const char *needle) {
    audit_scan c = {0, false, needle};
    gds_lock(s);
    CHECK(gds_store_audit_scan(s->store, 0, scan_cb, &c) == GDS_OK);
    gds_unlock(s);
    return c;
}

#define KEY_PASSWORD "audit-must-never-see-this-password"

/* One record per allowed call, success or failure; none for a refused
 * session; never the key password. Server.Auditing reads TRUE. */
static void test_method_audit(gds_server *s, const UA_NodeId *app) {
    UA_Variant v;
    UA_Variant_init(&v);
    if(CHECK(UA_Server_readValue(gds_server_ua(s), UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_AUDITING),
                                 &v) == UA_STATUSCODE_GOOD) &&
       CHECK(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN])))
        CHECK(*(UA_Boolean *)v.data);
    UA_Variant_clear(&v);

    int64_t n0 = audit_log(s, NULL).rows;
    UA_NodeId other = UA_NODEID_NULL;
    if(CHECK(register_app(s, TEST_URI ":audit", &other))) /* ApplicationRegistrationChanged */
        CHECK_EQ_INT(audit_log(s, NULL).rows, n0 + 1);
    UA_ByteString junk = UA_BYTESTRING("not a certificate");
    CHECK_EQ_INT(revoke_cert(s, &registrar, app, &junk), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(audit_log(s, NULL).rows, n0 + 1); /* refused session: no record */
    CHECK_EQ_INT(revoke_cert(s, &admin, app, &junk), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(audit_log(s, NULL).rows, n0 + 2); /* the failed call (see test_cert_requests.c) */

    /* StartNewKeyPairRequest: CertificateRequested without the password */
    UA_NodeId group = UA_NODEID_NULL, type = UA_NODEID_NULL;
    UA_String subject = UA_STRING_NULL, fmt = UA_STRING("PEM"), pw = UA_STRING(KEY_PASSWORD);
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[4], NULL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[5], &fmt, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[6], &pw, &UA_TYPES[UA_TYPES_STRING]);
    CHECK_EQ_INT(call_status(s, &admin, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, in, 7),
                 UA_STATUSCODE_GOOD);
    audit_scan after = audit_log(s, KEY_PASSWORD);
    CHECK_EQ_INT(after.rows, n0 + 3);
    CHECK(!after.secret);
    UA_NodeId_clear(&other);
}

/* gds_server_export_ca_keys: only through a signer, which picks the
 * recipients; this server's CA is in process. */
static void test_export_in_process(gds_server *s) {
    UA_ByteString out = UA_BYTESTRING_NULL;
    CHECK_EQ_INT(gds_server_export_ca_keys(NULL, &out), GDS_EINVAL);
    CHECK_EQ_INT(gds_server_export_ca_keys(s, NULL), GDS_EINVAL);
    CHECK_EQ_INT(gds_server_export_ca_keys(s, &out), GDS_EUNSUPPORTED);
    CHECK(out.data == NULL && out.length == 0);
}

/* A23: the store marks the serial revoked, then gds_server_revoke_serial
 * puts it on the issuing CA's CRL: by the certificate's issuer, by the
 * certificate type, or, with neither, on every issuer's CRL. */
static UA_ByteString store_revoke(gds_server *s, const UA_NodeId *app, const UA_ByteString *cert) {
    gds_buf der = {cert->data, cert->length}, serial = {0};
    CHECK(gds_store_cert_revoke(s->store, &app->identifier.guid, &der, &serial) == GDS_OK);
    UA_ByteString r = {serial.len, serial.data};
    return r;
}

static void test_revoke_serial(gds_server *s, gds_ca *ca, const UA_NodeId *app) {
    UA_ByteString rsa = UA_BYTESTRING_NULL, p256 = UA_BYTESTRING_NULL, p384 = UA_BYTESTRING_NULL;
    if(!issue(s, app, &rsa) ||
       !issue_type(s, app, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, &p256) ||
       !issue_type(s, app, UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE, &p384)) {
        UA_ByteString_clear(&rsa);
        UA_ByteString_clear(&p256);
        return;
    }
    int nr = 0, n2 = 0, n3 = 0, n = 0;
    CHECK(!on_crl(ca, &rsa, &nr));
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P256, &p256, &n2));
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p384, &n3));

    UA_ByteString empty = UA_BYTESTRING_NULL;
    UA_NodeId notType = UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATATYPE);
    UA_NodeId t256 = UA_NODEID_NUMERIC(0, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE);
    UA_ByteString srsa = store_revoke(s, app, &rsa);
    CHECK_EQ_INT(gds_server_revoke_serial(NULL, &srsa, NULL, NULL), GDS_EINVAL);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &empty, NULL, NULL), GDS_EINVAL);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &srsa, NULL, &notType), GDS_EINVAL);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 100, 0) == GDS_OK);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &srsa, &rsa, NULL), GDS_ESTATE);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDALONE, 255, 0) == GDS_OK);
    CHECK(!on_crl(ca, &rsa, NULL));

    /* Neither certificate nor type: on every issuer's CRL, once. */
    CHECK_EQ_INT(gds_server_revoke_serial(s, &srsa, NULL, NULL), GDS_OK);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &srsa, NULL, NULL), GDS_OK);
    CHECK(on_crl(ca, &rsa, &n) && n == nr + 1);
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P256, &p256, &n) && n == n2 + 1);
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p384, &n) && n == n3 + 1);

    /* By type: only that curve's CRL. */
    UA_ByteString s256 = store_revoke(s, app, &p256);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &s256, NULL, &t256), GDS_OK);
    CHECK(on_issuer_crl(ca, GDS_CA_ISSUER_P256, &p256, &n) && n == n2 + 2);
    CHECK(!on_crl(ca, &p256, &n) && n == nr + 1);
    CHECK(!on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p256, &n) && n == n3 + 1);

    /* By the certificate's issuer name. */
    UA_ByteString s384 = store_revoke(s, app, &p384);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &s384, &p384, NULL), GDS_OK);
    CHECK(on_issuer_crl(ca, GDS_CA_ISSUER_P384, &p384, &n) && n == n3 + 2);
    CHECK(!on_crl(ca, &p384, &n) && n == nr + 1);

    UA_ByteString_clear(&srsa);
    UA_ByteString_clear(&s256);
    UA_ByteString_clear(&s384);
    UA_ByteString_clear(&rsa);
    UA_ByteString_clear(&p256);
    UA_ByteString_clear(&p384);
}

static void test_unregister(gds_server *s, gds_ca *ca, const UA_NodeId *b) {
    UA_ByteString c1 = UA_BYTESTRING_NULL, c2 = UA_BYTESTRING_NULL;
    if(!issue(s, b, &c1) || !issue(s, b, &c2)) {
        UA_ByteString_clear(&c1);
        return;
    }
    int before = 0, after = 0;
    CHECK(!on_crl(ca, &c1, &before) && !on_crl(ca, &c2, NULL));
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)b, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK_EQ_INT(call_status(s, &admin, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, 1),
                 UA_STATUSCODE_GOOD);
    CHECK(on_crl(ca, &c1, &after) && on_crl(ca, &c2, NULL) && after == before + 2);
    CHECK_EQ_INT(call_status(s, &admin, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, 1),
                 UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(revoke_cert(s, &admin, b, &c1), UA_STATUSCODE_BADNOTFOUND);
    UA_ByteString_clear(&c1);
    UA_ByteString_clear(&c2);
}

/* What an issuer's directory holds */
static void empty_ca_dir(const char *dir) {
    static const char *const file[] = {"ca.der", "ca.crl", "ca.key.pem"};
    char path[1300];
    for(size_t j = 0; j < GDS_ARRAY_SIZE(file); j++)
        if(gds_path(path, sizeof(path), "%s/%s", dir, file[j]) == GDS_OK)
            (void)unlink(path);
}

/* The directories of the four CAs that are made where one is */
static const char *const MORE_CAS[] = {"brainpoolP256r1", "brainpoolP384r1", "curve25519",
                                       "curve448"};

/* Remove the CA of an earlier run. */
static void fresh_ca(const char *caDir) {
    static const char *const sub[] = {"nistP256", "nistP384", "curve448.away"};
    char path[1200];
    for(size_t i = 0; i < GDS_ARRAY_SIZE(sub); i++)
        if(gds_path(path, sizeof(path), "%s/%s", caDir, sub[i]) == GDS_OK) {
            empty_ca_dir(path);
            (void)rmdir(path);
        }
    for(size_t i = 0; i < GDS_ARRAY_SIZE(MORE_CAS); i++)
        if(gds_path(path, sizeof(path), "%s/%s", caDir, MORE_CAS[i]) == GDS_OK) {
            empty_ca_dir(path);
            (void)rmdir(path);
        }
    empty_ca_dir(caDir);
}

/* ---- a CA whose directory is gone ---- */

static gds_server *server_up(const gds_server_config *cfg) {
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return NULL;
    UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
    CHECK(gds_threads_start(s) == GDS_OK);
    return s;
}

static void server_down(gds_server *s) {
    if(s)
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    gds_server_delete(s);
}

/* stderr goes to a file in dir; returns what said_end needs */
static int said_begin(const char *dir) {
    char err[1200];
    if(!CHECK(gds_path(err, sizeof(err), "%s/stderr", dir) == GDS_OK))
        return -1;
    int fd = open(err, O_WRONLY | O_CREAT | O_TRUNC, 0600), was = dup(2);
    CHECK(fd >= 0 && was >= 0 && dup2(fd, 2) == 2);
    if(fd >= 0)
        (void)close(fd);
    return was;
}

/* said: what went to stderr since said_begin, a string */
static void said_end(const char *dir, int was, gds_buf *said) {
    char err[1200];
    gds_buf_free(said);
    if(was >= 0) {
        CHECK(dup2(was, 2) == 2);
        (void)close(was);
    }
    if(CHECK(gds_path(err, sizeof(err), "%s/stderr", dir) == GDS_OK &&
             gds_file_read(err, 65536, said) == GDS_OK &&
             gds_buf_append(said, "", 1, 65537) == GDS_OK))
        fputs((const char *)said->data, stderr);
}

static bool said_has(const gds_buf *said, const char *what) {
    return said->data && strstr((const char *)said->data, what);
}

static gds_server *server_up_said(const char *dir, const gds_server_config *cfg, gds_buf *said) {
    int was = said_begin(dir);
    gds_server *s = server_up(cfg);
    said_end(dir, was, said);
    return s;
}

static UA_StatusCode unregister(gds_server *s, const UA_NodeId *appId) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    return call_status(s, &admin, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, 1);
}

static UA_StatusCode finish_again(gds_server *s, const UA_NodeId *appId, const UA_NodeId *reqId) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)reqId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call_as(s, &admin, UA_GDSID_DIRECTORY_FINISHREQUEST, in, 2);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* What the checks of a server without the Curve448 CA look at */
typedef struct {
    const char *dir;
    gds_ca *ca;
    UA_NodeId x, y, xReq;
    UA_ByteString rsa, cx, cy; /* x's RSA and Curve448 certificates, y's */
} gone;

/* Nothing of the CA that is gone can be revoked, and no other CA gets it. */
static void check_without_ca(gds_server *s, const gone *g) {
    int before = 0, n = 0;
    CHECK(!on_crl(g->ca, &g->cx, &before));
    CHECK_EQ_INT(finish_again(s, &g->x, &g->xReq), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(revoke_cert(s, &admin, &g->x, &g->cx), UA_STATUSCODE_BADINTERNALERROR);
    CHECK(!on_crl(g->ca, &g->cx, &n) && n == before);
    /* the serial for the library's own revocation, both ways to name its CA */
    UA_ByteString serial = store_revoke(s, &g->x, &g->cx);
    UA_NodeId t = UA_NODEID_NUMERIC(0, UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE);
    gds_buf said = {0};
    int was = said_begin(g->dir);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &serial, &g->cx, NULL), GDS_ENOTFOUND);
    said_end(g->dir, was, &said);
    CHECK(said_has(&said, "gds_server_revoke_serial: this server has no CA for the certificate"));
    CHECK(!said_has(&said, "in the store"));
    was = said_begin(g->dir);
    CHECK_EQ_INT(gds_server_revoke_serial(s, &serial, NULL, &t), GDS_ENOTFOUND);
    said_end(g->dir, was, &said);
    CHECK(said_has(&said, "this server has no CA for ca_dir/curve448"));
    CHECK(!said_has(&said, "in the store"));
    gds_buf_free(&said);
    UA_ByteString_clear(&serial);
    CHECK(!on_crl(g->ca, &g->cx, &n) && n == before);
    /* nothing of y's can be revoked; x's RSA one is, and both stay */
    CHECK_EQ_INT(unregister(s, &g->y), UA_STATUSCODE_BADINTERNALERROR);
    CHECK(!on_crl(g->ca, &g->cy, &n) && n == before);
    CHECK_EQ_INT(unregister(s, &g->x), UA_STATUSCODE_BADINTERNALERROR);
    CHECK(on_crl(g->ca, &g->rsa, &n) && n == before + 1);
    CHECK(!on_crl(g->ca, &g->cx, NULL));
    UA_ApplicationRecordDataType rec;
    CHECK_EQ_INT(gds_load_app(s, &g->y.identifier.guid, &rec), UA_STATUSCODE_GOOD);
    UA_ApplicationRecordDataType_clear(&rec);
}

/* Two applications with certificates, x's and y's Curve448 ones among them */
static bool issue_for_two(const gds_server_config *cfg, gone *g) {
    gds_server *s = server_up(cfg);
    bool ok = s && register_app(s, TEST_URI ":x", &g->x) && register_app(s, TEST_URI ":y", &g->y) &&
              issue(s, &g->x, &g->rsa) &&
              issue_type(s, &g->x, UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE, &g->cx) &&
              UA_NodeId_copy(&lastRequest, &g->xReq) == UA_STATUSCODE_GOOD &&
              issue_type(s, &g->y, UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE, &g->cy);
    server_down(s);
    return ok;
}

/* The directory taken away: the start says so, and the calls fail. */
static void without_ca(const char *d, const gds_ca_config *cc, gds_server_config *cfg, gone *g) {
    if(!CHECK(gds_ca_openssl_open(cc, &g->ca) == GDS_OK))
        return;
    cfg->ca = g->ca;
    gds_buf said = {0};
    gds_server *s = server_up_said(d, cfg, &said);
    CHECK(said_has(&said, "no CA for ca_dir/curve448, which") &&
          said_has(&said, "restore it from the backup"));
    if(s)
        check_without_ca(s, g);
    server_down(s);
    gds_buf_free(&said);
    gds_ca_close(g->ca);
    g->ca = NULL;
}

/* Entries on the RSA CRL and on the Curve448 one */
static void count_crls(gds_ca *ca, const UA_ByteString *any, int *rsa, int *ed448) {
    (void)on_issuer_crl(ca, GDS_CA_ISSUER_RSA, any, rsa);
    (void)on_issuer_crl(ca, GDS_CA_ISSUER_ED448, any, ed448);
}

/* The directory emptied and made again: a CA of the same name with another
 * key. It takes nothing of the old one's. */
static void with_ca_anew(const char *d, const gds_ca_config *cc, gds_server_config *cfg, gone *g) {
    if(!CHECK(gds_ca_openssl_open(cc, &g->ca) == GDS_OK))
        return;
    cfg->ca = g->ca;
    gds_buf der = {0};
    CHECK(gds_ca_get_issuer_cert(g->ca, GDS_CA_ISSUER_ED448, &der) == GDS_OK);
    const unsigned char *p = der.data, *q = g->cy.data;
    X509 *ca = der.len ? d2i_X509(NULL, &p, (long)der.len) : NULL;
    X509 *cy = d2i_X509(NULL, &q, (long)g->cy.length);
    CHECK(ca && cy && /* what makes this a test: the name is the old one */
          X509_NAME_cmp(X509_get_issuer_name(cy), X509_get_subject_name(ca)) == 0 &&
          X509_verify(cy, X509_get0_pubkey(ca)) != 1);
    X509_free(cy);
    X509_free(ca);
    gds_buf_free(&der);

    gds_buf said = {0};
    gds_server *s = server_up_said(d, cfg, &said);
    CHECK(said_has(&said, "no CA for ca_dir/curve448, which"));
    if(s) {
        int rsa = 0, ed448 = 0, nr = 0, ne = 0;
        count_crls(g->ca, &g->cy, &rsa, &ed448);
        CHECK_EQ_INT(ed448, 0);
        CHECK_EQ_INT(finish_again(s, &g->x, &g->xReq), UA_STATUSCODE_BADUNEXPECTEDERROR);
        CHECK_EQ_INT(revoke_cert(s, &admin, &g->x, &g->cx), UA_STATUSCODE_BADINTERNALERROR);
        UA_ByteString serial = store_revoke(s, &g->x, &g->cx);
        UA_NodeId t = UA_NODEID_NUMERIC(0, UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE);
        CHECK_EQ_INT(gds_server_revoke_serial(s, &serial, &g->cx, NULL), GDS_ENOTFOUND);
        CHECK_EQ_INT(gds_server_revoke_serial(s, &serial, NULL, &t), GDS_ENOTFOUND);
        UA_ByteString_clear(&serial);
        CHECK_EQ_INT(unregister(s, &g->y), UA_STATUSCODE_BADINTERNALERROR);
        count_crls(g->ca, &g->cy, &nr, &ne);
        CHECK_EQ_INT(nr, rsa);
        CHECK_EQ_INT(ne, 0);
    }
    server_down(s);
    gds_buf_free(&said);
    gds_ca_close(g->ca);
    g->ca = NULL;
}

/* With it back, all works again. */
static void with_ca_back(const char *d, const gds_ca_config *cc, gds_server_config *cfg, gone *g) {
    if(!CHECK(gds_ca_openssl_open(cc, &g->ca) == GDS_OK))
        return;
    cfg->ca = g->ca;
    gds_buf said = {0};
    gds_server *s = server_up_said(d, cfg, &said);
    CHECK(said.data && !strstr((const char *)said.data, "no CA "));
    if(s) {
        CHECK_EQ_INT(unregister(s, &g->y), UA_STATUSCODE_GOOD);
        CHECK(on_issuer_crl(g->ca, GDS_CA_ISSUER_ED448, &g->cy, NULL));
    }
    server_down(s);
    gds_buf_free(&said);
    gds_ca_close(g->ca);
    g->ca = NULL;
}

/* The Curve448 CA's directory is taken away after it issued certificates: no
 * other CA gets their serials or stands in for theirs, revoking them fails,
 * the start says which directory is gone, also when a new CA stands in its
 * place, and with it back all works. */
static void test_missing_ca(const char *dir, const gds_server_config *base,
                            const gds_ca_config *baseCa) {
    char d[1024], db[1100], caDir[1100], sub[1200], away[1200];
    if(!CHECK(gds_path(d, sizeof(d), "%s/gone", dir) == GDS_OK &&
              gds_path(db, sizeof(db), "%s/store.db", d) == GDS_OK &&
              gds_path(caDir, sizeof(caDir), "%s/ca", d) == GDS_OK &&
              gds_path(sub, sizeof(sub), "%s/curve448", caDir) == GDS_OK &&
              gds_path(away, sizeof(away), "%s.away", sub) == GDS_OK))
        return;
    (void)unlink(db);
    fresh_ca(caDir);
    CHECK(gds_mkdirs(sub, 0700) == GDS_OK);
    gds_ca_config cc = *baseCa;
    cc.dir = caDir;
    gds_server_config cfg = *base;
    gone g;
    memset(&g, 0, sizeof(g));
    g.dir = d;
    gds_store *st = NULL;
    if(!CHECK(gds_ca_openssl_open(&cc, &g.ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &st) == GDS_OK)) {
        gds_ca_close(g.ca);
        return;
    }
    cfg.ca = g.ca;
    cfg.store = st;
    bool ok = issue_for_two(&cfg, &g);
    gds_ca_close(g.ca);
    g.ca = NULL;
    if(ok && CHECK(rename(sub, away) == 0)) {
        without_ca(d, &cc, &cfg, &g);
        if(CHECK(mkdir(sub, 0700) == 0)) {
            with_ca_anew(d, &cc, &cfg, &g);
            empty_ca_dir(sub);
            CHECK(rmdir(sub) == 0);
        }
        if(CHECK(rename(away, sub) == 0))
            with_ca_back(d, &cc, &cfg, &g);
    }
    gds_store_close(st);
    UA_NodeId_clear(&g.x);
    UA_NodeId_clear(&g.y);
    UA_NodeId_clear(&g.xReq);
    UA_ByteString_clear(&g.rsa);
    UA_ByteString_clear(&g.cx);
    UA_ByteString_clear(&g.cy);
}

/* A server on its own store and CA directory in dir/name, which open fills
 * as cc says; false when that fails */
typedef struct {
    char dir[1024], caDir[1100], db[1100];
    gds_ca_config cc;
    gds_server_config cfg;
    gds_ca *ca;
    gds_store *st;
    gds_server *s;
} own_gds;

static bool own_paths(own_gds *o, const char *dir, const char *name, const gds_server_config *base,
                      const gds_ca_config *baseCa) {
    memset(o, 0, sizeof(*o));
    if(!CHECK(gds_path(o->dir, sizeof(o->dir), "%s/%s", dir, name) == GDS_OK &&
              gds_path(o->caDir, sizeof(o->caDir), "%s/ca", o->dir) == GDS_OK &&
              gds_path(o->db, sizeof(o->db), "%s/store.db", o->dir) == GDS_OK &&
              gds_mkdirs(o->dir, 0700) == GDS_OK))
        return false;
    (void)unlink(o->db);
    fresh_ca(o->caDir);
    o->cc = *baseCa;
    o->cc.dir = o->caDir;
    o->cfg = *base;
    return true;
}

static bool own_up(own_gds *o) {
    if(!CHECK(gds_ca_openssl_open(&o->cc, &o->ca) == GDS_OK))
        return false;
    o->cfg.ca = o->ca;
    o->cfg.store = o->st;
    o->s = server_up(&o->cfg);
    return o->s != NULL;
}

static void own_down(own_gds *o) {
    server_down(o->s);
    o->s = NULL;
    gds_ca_close(o->ca);
    o->ca = NULL;
}

/* The RSA, P-256 and P-384 CAs have one subject name: what makes the test */
static void check_one_name(gds_ca *ca) {
    static const gds_ca_issuer issuer[] = {GDS_CA_ISSUER_RSA, GDS_CA_ISSUER_P256,
                                           GDS_CA_ISSUER_P384};
    X509_NAME *first = NULL;
    for(size_t i = 0; i < 3; i++) {
        gds_buf der = {0};
        CHECK(gds_ca_get_issuer_cert(ca, issuer[i], &der) == GDS_OK);
        const unsigned char *p = der.data;
        X509 *x = der.len ? d2i_X509(NULL, &p, (long)der.len) : NULL;
        if(CHECK(x != NULL) && x && !first)
            first = X509_NAME_dup(X509_get_subject_name(x));
        else if(x && first)
            CHECK(X509_NAME_cmp(first, X509_get_subject_name(x)) == 0);
        X509_free(x);
        gds_buf_free(&der);
    }
    X509_NAME_free(first);
}

/* An embedder's CA name of 64 bytes leaves no room for " P-256": the three
 * CAs are called the same, and each still gets its own certificates, also in
 * CheckRevocationStatus. */
static void test_cut_names(const char *dir, const gds_server_config *base,
                           const gds_ca_config *baseCa) {
    static const UA_UInt32 type[] = {UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE,
                                     UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE};
    static const gds_ca_issuer issuer[] = {GDS_CA_ISSUER_RSA, GDS_CA_ISSUER_P256,
                                           GDS_CA_ISSUER_P384};
    own_gds o;
    if(!own_paths(&o, dir, "cut", base, baseCa))
        return;
    o.cc.caSubjectCN = "An embedder's certificate authority with a name of sixty-four b.";
    CHECK_EQ_INT(strlen(o.cc.caSubjectCN), 64);
    if(!CHECK(gds_store_open(o.db, &o.st) == GDS_OK) || !own_up(&o)) {
        own_down(&o);
        gds_store_close(o.st);
        return;
    }
    check_one_name(o.ca);
    UA_NodeId app = UA_NODEID_NULL;
    UA_ByteString cert[3] = {{0, NULL}, {0, NULL}, {0, NULL}};
    bool ok = register_app(o.s, TEST_URI ":cut", &app);
    for(size_t i = 0; ok && i < 3; i++)
        ok = issue_type(o.s, &app, type[i], &cert[i]); /* checks FinishRequest's issuer */
    for(size_t i = 0; ok && i < 3; i++) {
        UA_DateTime v = 0;
        CHECK_EQ_INT(check(o.s, &cert[i], &v), UA_STATUSCODE_GOOD);
        CHECK(v > UA_DateTime_now());
    }
    for(size_t i = 0; ok && i < 3; i++)
        CHECK_EQ_INT(revoke_cert(o.s, &admin, &app, &cert[i]), UA_STATUSCODE_GOOD);
    for(size_t i = 0; ok && i < 3; i++) {
        UA_DateTime v = 0;
        CHECK_EQ_INT(check(o.s, &cert[i], &v), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    }
    for(size_t i = 0; ok && i < 3; i++) {
        int n = 0;
        CHECK(on_issuer_crl(o.ca, issuer[i], &cert[i], &n)); /* its own, and alone */
        CHECK_EQ_INT(n, 1);
    }
    for(size_t i = 0; i < 3; i++)
        UA_ByteString_clear(&cert[i]);
    UA_NodeId_clear(&app);
    own_down(&o);
    gds_store_close(o.st);
}

/* Is cert's serial on that CA's list, whoever issued cert? (on_issuer_crl
 * also compares the issuer names.) */
static bool serial_on(gds_ca *ca, gds_ca_issuer issuer, const UA_ByteString *cert) {
    gds_buf der = {0};
    CHECK(gds_ca_get_issuer_crl(ca, issuer, &der) == GDS_OK);
    const unsigned char *p = der.data, *q = cert->data;
    X509_CRL *crl = der.data ? d2i_X509_CRL(NULL, &p, (long)der.len) : NULL;
    X509 *x = cert->length ? d2i_X509(NULL, &q, (long)cert->length) : NULL;
    X509_REVOKED *e = NULL;
    bool found = crl && x && X509_CRL_get0_by_serial(crl, &e, X509_get_serialNumber(x)) == 1;
    X509_free(x);
    X509_CRL_free(crl);
    gds_buf_free(&der);
    return found;
}

static bool said_once(const gds_buf *said, const char *what) {
    const char *p = said->data ? strstr((const char *)said->data, what) : NULL;
    return p && !strstr(p + 1, what);
}

/* A CA that is here and does not take the serial (a directory stands where
 * its list is written): the unregistration fails and the record stays. */
static void refusing_ca(own_gds *o, const UA_NodeId *app) {
    char crl[1200], kept[1300];
    if(!CHECK(gds_path(crl, sizeof(crl), "%s/nistP384/ca.crl", o->caDir) == GDS_OK &&
              gds_path(kept, sizeof(kept), "%s.kept", crl) == GDS_OK && rename(crl, kept) == 0))
        return;
    if(CHECK(mkdir(crl, 0700) == 0)) {
        CHECK_EQ_INT(unregister(o->s, app), UA_STATUSCODE_BADINTERNALERROR);
        UA_ApplicationRecordDataType rec;
        CHECK_EQ_INT(gds_load_app(o->s, &app->identifier.guid, &rec), UA_STATUSCODE_GOOD);
        UA_ApplicationRecordDataType_clear(&rec);
        CHECK(rmdir(crl) == 0);
    }
    CHECK(rename(kept, crl) == 0);
}

/* An installation with RSA, P-256 and P-384 only: the application goes, and
 * each of its serials is on all three lists. */
static void unregister_unscanned(own_gds *o, const UA_NodeId *app, const UA_ByteString *rsa,
                                 const UA_ByteString *p256) {
    static const gds_ca_issuer here[] = {GDS_CA_ISSUER_RSA, GDS_CA_ISSUER_P256,
                                         GDS_CA_ISSUER_P384};
    gds_buf said = {0};
    int was = said_begin(o->dir);
    CHECK_EQ_INT(unregister(o->s, app), UA_STATUSCODE_GOOD);
    said_end(o->dir, was, &said);
    CHECK(said.data && !strstr((const char *)said.data, "cert_scan")); /* not per call */
    UA_ApplicationRecordDataType rec;
    CHECK_EQ_INT(gds_load_app(o->s, &app->identifier.guid, &rec), UA_STATUSCODE_BADNOTFOUND);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(here); i++) {
        CHECK(serial_on(o->ca, here[i], rsa));
        CHECK(serial_on(o->ca, here[i], p256));
    }
    gds_buf_free(&said);
}

/* A store plugin without cert_scan: it cannot say which CA issued what, so
 * each serial goes to every CA here. The start says what that cannot see. */
static void test_no_scan(const char *dir, const gds_server_config *base,
                         const gds_ca_config *baseCa) {
    static gds_store_backend old;
    old = gds_store_sqlite_backend;
    old.cert_scan = NULL;
    own_gds o;
    void *ctx = NULL;
    if(!own_paths(&o, dir, "noscan", base, baseCa) ||
       !CHECK(gds_store_sqlite_open(o.db, false, &ctx) == GDS_OK) ||
       !CHECK(gds_store_open_backend(&old, ctx, &o.st) == GDS_OK))
        return;
    gds_buf said = {0};
    int was = said_begin(o.dir);
    bool up = own_up(&o);
    said_end(o.dir, was, &said);
    CHECK(said_once(&said, "the store (no cert_scan) cannot say which CA issued"));
    UA_NodeId app = UA_NODEID_NULL, other = UA_NODEID_NULL;
    UA_ByteString rsa = UA_BYTESTRING_NULL, p256 = UA_BYTESTRING_NULL, more = UA_BYTESTRING_NULL;
    if(up && register_app(o.s, TEST_URI ":noscan", &app) && issue(o.s, &app, &rsa) &&
       issue_type(o.s, &app, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, &p256) &&
       register_app(o.s, TEST_URI ":refused", &other) && issue(o.s, &other, &more)) {
        refusing_ca(&o, &other);
        unregister_unscanned(&o, &app, &rsa, &p256);
    }
    gds_buf_free(&said);
    UA_ByteString_clear(&rsa);
    UA_ByteString_clear(&p256);
    UA_ByteString_clear(&more);
    UA_NodeId_clear(&app);
    UA_NodeId_clear(&other);
    own_down(&o);
    gds_store_close(o.st);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);
    fresh_ca(caDir); /* empty CRLs for check_crls_load */

    static uint8_t pw[] = "revoke-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) || !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD))
        return CHECK_DONE();

    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(admin.user, "caadmin", sizeof("caadmin"));
    registrar.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN;
    registrar.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(registrar.user, "registrar", sizeof("registrar"));

    static gds_users users;
    gds_server_config cfg = {0};
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS revoke test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;

    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s) {
        UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
        /* no loop here, and the signing worker comes with its first turn */
        CHECK(gds_threads_start(s) == GDS_OK);
        UA_NodeId a = UA_NODEID_NULL, b = UA_NODEID_NULL, c = UA_NODEID_NULL,
                  d = UA_NODEID_NULL, e = UA_NODEID_NULL;
        if(register_app(s, TEST_URI ":a", &a) && register_app(s, TEST_URI ":b", &b) &&
           register_app(s, TEST_URI ":c", &c) && register_app(s, TEST_URI ":d", &d) &&
           register_app(s, TEST_URI ":e", &e)) {
            test_revoke(s, ca, &a, &b);
            test_get_and_check(s, &c, &cert);
            test_unregister(s, ca, &b);
            test_ecc(s, ca, &d);
            test_method_audit(s, &c);
            test_revoke_serial(s, ca, &e);
            test_export_in_process(s);
        }
        UA_NodeId_clear(&e);
        UA_NodeId_clear(&d);
        UA_NodeId_clear(&c);
        UA_NodeId_clear(&a);
        UA_NodeId_clear(&b);
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    }
    gds_server_delete(s);
    gds_store_close(st);
    gds_ca_close(ca);
    test_missing_ca(argv[1], &cfg, &cc);
    test_cut_names(argv[1], &cfg, &cc);
    test_no_scan(argv[1], &cfg, &cc);
    UA_NodeId_clear(&lastRequest);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    return CHECK_DONE();
}
