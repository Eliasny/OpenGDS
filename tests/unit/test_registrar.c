/* OpenGDS unit test: the Directory and the CertificateManager for
 * embedders (UASM ask A13, issue #81), as a Part 21 Registrar uses them.
 * Registration is idempotent per ApplicationUri; a held application gets
 * no certificate, neither from gds_server_sign_request nor from
 * StartSigningRequest, until it is released; a signed CSR comes back with
 * the issuer chain; the trust list starts with the certificate and CRL of
 * every issuing CA (RSA, P-256, P-384), which are also the group's
 * CertificateTypes;
 * the server's own certificate (gds_server_sign_own_cert), also with a
 * signer that answers too late;
 * every change is in the audit log with the actor as ClientUserId; a
 * STANDBY node refuses with GDS_ENOTLEADER.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "common/url_host.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:registrar"
#define DEVICE_URI "urn:opengds:test:registrar:device"
#define ACTOR "uasm-registrar"
#define TIMEOUT_MS 20000u

static gds_session admin;

/* The CA behind one that can keep a signature back, as a signer that does not
 * answer */
static struct {
    gds_ca *real;
    bool hold;
    bool refuse; /* the next signature, once */
    gds_ca *other; /* signs in real's place when set */
} front;

static gds_status front_sign(void *ctx, const gds_ca_subject *subj, const gds_buf *csr,
                             gds_ca_issued *out) {
    (void)ctx;
    while(__atomic_load_n(&front.hold, __ATOMIC_ACQUIRE))
        (void)usleep(10000);
    if(__atomic_exchange_n(&front.refuse, false, __ATOMIC_ACQ_REL))
        return GDS_EINVAL;
    return gds_ca_sign_csr(front.other ? front.other : front.real, subj, csr, out);
}

static gds_status front_cert(void *ctx, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_ca_cert(front.real, out);
}

static gds_status front_crl(void *ctx, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_crl(front.real, out);
}

static gds_status front_issuer_cert(void *ctx, gds_ca_issuer issuer, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_issuer_cert(front.real, issuer, out);
}

static gds_status front_issuer_crl(void *ctx, gds_ca_issuer issuer, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_issuer_crl(front.real, issuer, out);
}

static gds_status front_revoke_issuer(void *ctx, gds_ca_issuer issuer, const gds_buf *serial) {
    (void)ctx;
    return gds_ca_revoke_issuer(front.real, issuer, serial);
}

static gds_status front_revoke(void *ctx, const gds_buf *serial) {
    (void)ctx;
    return gds_ca_revoke(front.real, serial);
}

static void front_destroy(void *ctx) {
    (void)ctx;
    gds_ca_close(front.real);
}

static const gds_ca_backend front_backend = {.abiVersion = GDS_CA_ABI_VERSION,
                                             .sign_csr = front_sign,
                                             .get_ca_cert = front_cert,
                                             .get_crl = front_crl,
                                             .destroy = front_destroy,
                                             .revoke = front_revoke,
                                             .get_issuer_cert = front_issuer_cert,
                                             .get_issuer_crl = front_issuer_crl,
                                             .revoke_issuer = front_revoke_issuer};

static void hold_signer(bool hold) {
    __atomic_store_n(&front.hold, hold, __ATOMIC_RELEASE);
}

/* A request that names no ApplicationUri: gds_server_sign_request does not
 * look at its names, StartSigningRequest does. */
static gds_status make_csr(UA_ByteString *out) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509_REQ *req = X509_REQ_new();
    gds_status r = GDS_ECRYPTO;
    *out = UA_BYTESTRING_NULL;
    if(key && req && X509_REQ_set_pubkey(req, key) == 1 &&
       X509_REQ_sign(req, key, EVP_sha256()) > 0) {
        int len = i2d_X509_REQ(req, NULL);
        if(len > 0 && UA_ByteString_allocBuffer(out, (size_t)len) == UA_STATUSCODE_GOOD) {
            unsigned char *p = out->data;
            r = i2d_X509_REQ(req, &p) == len ? GDS_OK : GDS_ECRYPTO;
        }
    }
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return r;
}

static void record(UA_ApplicationRecordDataType *rec, const char *uri, UA_LocalizedText *name,
                   UA_String *disc) {
    UA_ApplicationRecordDataType_init(rec);
    rec->applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec->applicationType = UA_APPLICATIONTYPE_SERVER;
    rec->productUri = UA_STRING("urn:opengds:test:product");
    rec->applicationNames = name;
    rec->applicationNamesSize = 1;
    rec->discoveryUrls = disc;
    rec->discoveryUrlsSize = 1;
}

/* ---- the audit log ---- */

typedef struct {
    int64_t rows;
    int withActor;
} audit_count;

static bool count_cb(void *ctx, const gds_audit_row *row) {
    audit_count *c = ctx;
    c->rows++;
    static const char actor[] = ACTOR;
    for(size_t i = 0; i + sizeof(actor) - 1 <= row->body.len; i++)
        if(memcmp(row->body.data + i, actor, sizeof(actor) - 1) == 0) {
            c->withActor++;
            break;
        }
    return true;
}

static audit_count audit_rows(gds_server *s) {
    audit_count c = {0, 0};
    gds_lock(s);
    CHECK(gds_store_audit_scan(s->store, 0, count_cb, &c) == GDS_OK);
    gds_unlock(s);
    return c;
}

/* ---- the tests ---- */

static void test_register(gds_server *s, UA_NodeId *appId) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Onboarded device");
    UA_String disc = UA_STRING("opc.tcp://device:4840");
    UA_ApplicationRecordDataType rec;
    record(&rec, DEVICE_URI, &name, &disc);
    audit_count before = audit_rows(s);
    bool created = false;
    CHECK(gds_server_register_application(s, ACTOR, &rec, appId, &created) == GDS_OK);
    CHECK(created);
    CHECK(appId->namespaceIndex == s->ns && appId->identifierType == UA_NODEIDTYPE_GUID);
    audit_count after = audit_rows(s);
    CHECK_EQ_INT(after.rows, before.rows + 1);
    CHECK_EQ_INT(after.withActor, before.withActor + 1);

    /* again, e.g. after a failover: the same ApplicationId, nothing new */
    UA_NodeId again = UA_NODEID_NULL;
    CHECK(gds_server_register_application(s, ACTOR, &rec, &again, &created) == GDS_OK);
    CHECK(!created && UA_NodeId_equal(&again, appId));
    CHECK_EQ_INT(audit_rows(s).rows, after.rows);
    UA_NodeId_clear(&again);

    /* the checks of RegisterApplication, and a named actor */
    UA_ApplicationRecordDataType bad = rec;
    bad.applicationUri = UA_STRING_NULL;
    CHECK(gds_server_register_application(s, ACTOR, &bad, &again, &created) == GDS_EINVAL);
    CHECK(gds_server_register_application(s, "", &rec, &again, &created) == GDS_EINVAL);
    CHECK(gds_server_register_application(s, NULL, &rec, &again, &created) == GDS_EINVAL);
}

static void test_trust_list(gds_server *s) {
    UA_TrustListDataType tl;
    if(CHECK(gds_server_get_trust_list(s, NULL, &tl) == GDS_OK)) {
        CHECK_EQ_INT(tl.specifiedLists, UA_TRUSTLISTMASKS_ALL);
        CHECK(tl.trustedCertificatesSize == GDS_CA_ISSUERS_BASE &&
              tl.trustedCertificates[0].length == s->caCert.len &&
              memcmp(tl.trustedCertificates[0].data, s->caCert.data, s->caCert.len) == 0);
        for(size_t i = 0; i < tl.trustedCertificatesSize && i < GDS_CA_ISSUERS_BASE; i++)
            CHECK(tl.trustedCertificates[i].length == s->issuerCert[i].len &&
                  memcmp(tl.trustedCertificates[i].data, s->issuerCert[i].data,
                         s->issuerCert[i].len) == 0);
        CHECK_EQ_INT(tl.trustedCrlsSize, GDS_CA_ISSUERS_BASE);
    }
    /* DefaultApplicationGroup.CertificateTypes: RSA first, then the curves */
    UA_Variant v;
    UA_Variant_init(&v);
    UA_NodeId types = UA_NODEID_NUMERIC(
        s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_CERTIFICATETYPES);
    if(CHECK(UA_Server_readValue(gds_server_ua(s), types, &v) == UA_STATUSCODE_GOOD) &&
       CHECK(UA_Variant_hasArrayType(&v, &UA_TYPES[UA_TYPES_NODEID])) &&
       CHECK_EQ_INT(v.arrayLength, 3)) {
        const UA_NodeId *t = v.data;
        CHECK(t[0].identifier.numeric == UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE &&
              t[1].identifier.numeric == UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE &&
              t[2].identifier.numeric == UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE);
    }
    UA_Variant_clear(&v);
    UA_TrustListDataType_clear(&tl);
    UA_NodeId def =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    CHECK(gds_server_get_trust_list(s, &def, &tl) == GDS_OK);
    UA_TrustListDataType_clear(&tl);
    UA_NodeId other = UA_NODEID_NUMERIC(s->ns, 999999);
    CHECK(gds_server_get_trust_list(s, &other, &tl) == GDS_ENOTFOUND);
}

static gds_status sign(gds_server *s, const UA_NodeId *appId, UA_ByteString *cert) {
    UA_ByteString csr;
    if(make_csr(&csr) != GDS_OK)
        return GDS_ECRYPTO;
    UA_ByteString *issuers = NULL;
    size_t n = 0;
    gds_status st =
        gds_server_sign_request(s, ACTOR, appId, NULL, NULL, &csr, TIMEOUT_MS, cert, &issuers, &n);
    if(st == GDS_OK)
        CHECK(n == 1 && issuers[0].length == s->caCert.len &&
              memcmp(issuers[0].data, s->caCert.data, s->caCert.len) == 0);
    else
        CHECK(n == 0 && !issuers && cert->length == 0);
    UA_Array_delete(issuers, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_ByteString_clear(&csr);
    return st;
}

/* StartSigningRequest as a CertificateAuthorityAdmin session */
static UA_StatusCode start_signing(gds_server *s, const UA_NodeId *appId, const char *uri) {
    gds_buf b = {0};
    if(csr_rsa(uri, &b) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_ByteString csr = {b.len, b.data};
    UA_NodeId group = UA_NODEID_NULL, type = UA_NODEID_NULL;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY);
    req.methodId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST);
    req.inputArguments = in;
    req.inputArgumentsSize = 4;
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(s), &req);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    gds_buf_free(&b);
    return r;
}

static void test_sign(gds_server *s, const UA_NodeId *appId) {
    /* held until the software is updated */
    CHECK(gds_server_set_issuance_allowed(s, appId, false) == GDS_OK);
    CHECK(gds_server_set_issuance_allowed(s, appId, false) == GDS_OK); /* twice is fine */
    UA_ByteString cert = UA_BYTESTRING_NULL;
    CHECK(sign(s, appId, &cert) == GDS_EDENIED);
    CHECK_EQ_INT(start_signing(s, appId, DEVICE_URI), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(start_signing(s, appId, DEVICE_URI ":x"), UA_STATUSCODE_BADCERTIFICATEURIINVALID);

    /* released: signed through the worker and the CA, delivered */
    CHECK(gds_server_set_issuance_allowed(s, appId, true) == GDS_OK);
    audit_count before = audit_rows(s);
    if(CHECK(sign(s, appId, &cert) == GDS_OK)) {
        const unsigned char *p = cert.data;
        X509 *x = d2i_X509(NULL, &p, (long)cert.length);
        CHECK(x != NULL);
        X509_free(x);
    }
    UA_ByteString_clear(&cert);
    audit_count after = audit_rows(s);
    CHECK_EQ_INT(after.rows, before.rows + 2); /* requested, delivered */
    CHECK_EQ_INT(after.withActor, before.withActor + 2);
    /* the certificate is in the directory */
    gds_buf der = {0};
    int64_t notAfter = 0;
    gds_lock(s);
    CHECK(gds_store_cert_latest(s->store, &appId->identifier.guid,
                                UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
                                UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, &der,
                                &notAfter) == GDS_OK);
    gds_unlock(s);
    gds_buf_free(&der);

    /* bad input */
    UA_ByteString junk = UA_BYTESTRING("not a CSR"), *iss = NULL;
    size_t n = 0;
    CHECK(gds_server_sign_request(s, ACTOR, appId, NULL, NULL, &junk, TIMEOUT_MS, &cert, &iss,
                                  &n) == GDS_EINVAL);
    UA_NodeId otherGroup = UA_NODEID_NUMERIC(s->ns, 999999);
    UA_ByteString csr;
    if(CHECK(make_csr(&csr) == GDS_OK)) {
        CHECK(gds_server_sign_request(s, ACTOR, appId, &otherGroup, NULL, &csr, TIMEOUT_MS, &cert,
                                      &iss, &n) == GDS_EINVAL);
        UA_NodeId unknown = UA_NODEID_GUID(s->ns, UA_GUID("00000000-0000-0000-0000-00000000abcd"));
        CHECK(gds_server_sign_request(s, ACTOR, &unknown, NULL, NULL, &csr, TIMEOUT_MS, &cert,
                                      &iss, &n) == GDS_ENOTFOUND);
        CHECK(gds_server_set_issuance_allowed(s, &unknown, false) == GDS_ENOTFOUND);
        CHECK(gds_server_set_issuance_allowed(s, &unknown, true) == GDS_OK);
        UA_NodeId wrongNs = UA_NODEID_GUID(0, appId->identifier.guid);
        CHECK(gds_server_sign_request(s, ACTOR, &wrongNs, NULL, NULL, &csr, TIMEOUT_MS, &cert,
                                      &iss, &n) == GDS_EINVAL);
    }
    UA_ByteString_clear(&csr);
}

static void test_standby(gds_server *s, const UA_NodeId *appId) {
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 150, 0) == GDS_OK);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Another device");
    UA_String disc = UA_STRING("opc.tcp://other:4840");
    UA_ApplicationRecordDataType rec;
    record(&rec, DEVICE_URI ":2", &name, &disc);
    UA_NodeId id = UA_NODEID_NULL;
    bool created = true;
    CHECK(gds_server_register_application(s, ACTOR, &rec, &id, &created) == GDS_ENOTLEADER);
    CHECK(!created);
    UA_ByteString cert = UA_BYTESTRING_NULL;
    CHECK(sign(s, appId, &cert) == GDS_ENOTLEADER);
    /* reading the trust list is not a change */
    UA_TrustListDataType tl;
    CHECK(gds_server_get_trust_list(s, NULL, &tl) == GDS_OK);
    UA_TrustListDataType_clear(&tl);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDALONE, 255, 0) == GDS_OK);
}

/* ---- the server's own certificate ---- */

#define OWN_URI "urn:opengds:test:registrar:own"
#define OWN_HOST "own.example"
#define OWN_ADDRESS "192.0.2.7"

static bool holds(const gds_buf *body, const void *what, size_t n) {
    for(size_t i = 0; n > 0 && i + n <= body->len; i++)
        if(memcmp(body->data + i, what, n) == 0)
            return true;
    return false;
}

/* The records of an update, and those of them that name the application as
 * a Method call would: its ApplicationId in the namespace of the GDS */
typedef struct {
    UA_ByteString appId; /* a NodeId as the record's body encodes it */
    int updates, named;
} update_count;

static bool updated_cb(void *ctx, const gds_audit_row *row) {
    static const char words[] = "application updated";
    update_count *c = ctx;
    if(holds(&row->body, words, sizeof(words) - 1)) {
        c->updates++;
        if(holds(&row->body, c->appId.data, c->appId.length))
            c->named++;
    }
    return true;
}

static update_count updates_of(gds_server *s, const UA_Guid *app) {
    update_count c = {UA_BYTESTRING_NULL, 0, 0};
    UA_NodeId id = UA_NODEID_GUID(s->ns, *app);
    if(!CHECK(UA_encodeBinary(&id, &UA_TYPES[UA_TYPES_NODEID], &c.appId, NULL) ==
              UA_STATUSCODE_GOOD))
        return c;
    gds_lock(s);
    CHECK(gds_store_audit_scan(s->store, 0, updated_cb, &c) == GDS_OK);
    gds_unlock(s);
    UA_ByteString_clear(&c.appId);
    return c;
}

static int updates(gds_server *s) {
    UA_Guid none = UA_GUID_NULL;
    return updates_of(s, &none).updates;
}

typedef struct {
    UA_Guid app;
    int n;
} of_app;

static bool cert_of(void *ctx, const gds_cert_row *row) {
    of_app *c = ctx;
    if(UA_Guid_equal(&row->appId, &c->app))
        c->n++;
    return true;
}

static int certificates(gds_server *s, const UA_Guid *app) {
    of_app c = {*app, 0};
    gds_lock(s);
    CHECK(gds_store_cert_scan(s->store, cert_of, &c) == GDS_OK);
    gds_unlock(s);
    return c.n;
}

static bool request_of(void *ctx, const gds_request *q) {
    of_app *c = ctx;
    if(UA_Guid_equal(&q->appId, &c->app))
        c->n++;
    return true;
}

static int requests(gds_server *s, const UA_Guid *app, gds_req_state state) {
    of_app c = {*app, 0};
    gds_lock(s);
    CHECK(gds_store_req_scan(s->store, state, request_of, &c) == GDS_OK);
    gds_unlock(s);
    return c.n;
}

/* The record with uri: its id and, if out, the record */
static bool record_of(gds_server *s, const char *uri, UA_Guid *id,
                      UA_ApplicationRecordDataType *out) {
    UA_String u = UA_STRING((char *)(uintptr_t)uri);
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    gds_lock(s);
    bool ok = gds_store_app_find_uri(s->store, &u, 1, &found, &n) == GDS_OK && n == 1;
    gds_unlock(s);
    if(ok) {
        *id = found[0].applicationId.identifier.guid;
        if(out)
            ok = UA_copy(found, out, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]) ==
                 UA_STATUSCODE_GOOD;
    }
    UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    return ok;
}

static gds_status sign_own(gds_server *s, const UA_ApplicationRecordDataType *rec,
                           uint32_t timeoutMs, UA_ByteString *cert) {
    UA_ByteString csr;
    if(make_csr(&csr) != GDS_OK)
        return GDS_ECRYPTO;
    gds_status st = gds_server_sign_own_cert(s, ACTOR, rec, &csr, timeoutMs, cert);
    CHECK((st == GDS_OK) == (cert->length > 0));
    UA_ByteString_clear(&csr);
    return st;
}

static bool names_both(const UA_ByteString *cert) {
    return gds_cert_names_host(cert->data, cert->length, OWN_HOST, false) &&
           gds_cert_names_host(cert->data, cert->length, OWN_ADDRESS, false);
}

static bool has_urls(const UA_ApplicationRecordDataType *a,
                     const UA_ApplicationRecordDataType *b) {
    return a->discoveryUrlsSize == b->discoveryUrlsSize && a->discoveryUrlsSize == 2 &&
           UA_String_equal(&a->discoveryUrls[0], &b->discoveryUrls[0]) &&
           UA_String_equal(&a->discoveryUrls[1], &b->discoveryUrls[1]);
}

static bool refusal_cb(void *ctx, const gds_audit_row *row) {
    UA_ByteString b = {row->body.len, row->body.data};
    UA_Variant v;
    if(!CHECK(UA_decodeBinary(&b, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) == UA_STATUSCODE_GOOD))
        return true;
    const UA_Variant *it = v.data; /* gds_audit.c: [0] EventType, [4] Status */
    if(((const UA_ExpandedNodeId *)it[0].data)->nodeId.identifier.numeric ==
           UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE &&
       !*(const UA_Boolean *)it[4].data)
        (*(int *)ctx)++;
    UA_Variant_clear(&v);
    return true;
}

/* CertificateRequested events with Status FALSE */
static int refusals(gds_server *s) {
    int n = 0;
    gds_lock(s);
    CHECK(gds_store_audit_scan(s->store, 0, refusal_cb, &n) == GDS_OK);
    gds_unlock(s);
    return n;
}

/* The signature held back comes: a certificate, or a refusal */
static void answer_late(gds_server *s, const UA_NodeId *device, bool refuse) {
    __atomic_store_n(&front.refuse, refuse, __ATOMIC_RELEASE);
    hold_signer(false);
    /* the worker signs in turn: after this one it is done with the late one */
    UA_ByteString cert = UA_BYTESTRING_NULL;
    CHECK(sign(s, device, &cert) == GDS_OK);
    UA_ByteString_clear(&cert);
}

/* gds_server_sign_own_cert: Failed, one event, and never signed */
static void late_for_own_cert(gds_server *s, const UA_NodeId *device, const UA_Guid *id,
                              const UA_ApplicationRecordDataType *rec, bool refuse) {
    int certs = certificates(s, id), failed = requests(s, id, GDS_REQ_FAILED);
    int events = refusals(s);
    int64_t rows = audit_rows(s).rows;
    UA_ByteString cert = UA_BYTESTRING_NULL;
    hold_signer(true);
    CHECK_EQ_INT(sign_own(s, rec, 500, &cert), GDS_EREMOTE);
    CHECK_EQ_INT(requests(s, id, GDS_REQ_RECEIVED), 0);
    CHECK_EQ_INT(requests(s, id, GDS_REQ_FAILED), failed + 1);
    CHECK_EQ_INT(audit_rows(s).rows, rows + 2); /* requested, refused */
    CHECK_EQ_INT(refusals(s), events + 1);
    answer_late(s, device, refuse);
    CHECK_EQ_INT(certificates(s, id), certs);
    CHECK_EQ_INT(requests(s, id, GDS_REQ_FAILED), failed + 1);
    CHECK_EQ_INT(refusals(s), events + 1);
    CHECK_EQ_INT(audit_rows(s).rows, rows + 4); /* and the device's two */
}

/* gds_server_sign_request leaves such a request (gds_plugin.h): the worker
 * signs it, or refuses it and records that */
static void late_for_sign_request(gds_server *s, const UA_NodeId *device, const UA_Guid *id,
                                  bool refuse) {
    int certs = certificates(s, id), failed = requests(s, id, GDS_REQ_FAILED);
    int issued = requests(s, id, GDS_REQ_ISSUED), events = refusals(s);
    UA_NodeId app = UA_NODEID_GUID(s->ns, *id);
    UA_ByteString csr, cert = UA_BYTESTRING_NULL, *issuers = NULL;
    size_t n = 0;
    if(CHECK(make_csr(&csr) == GDS_OK)) {
        hold_signer(true);
        CHECK_EQ_INT(gds_server_sign_request(s, ACTOR, &app, NULL, NULL, &csr, 500, &cert,
                                             &issuers, &n),
                     GDS_EREMOTE);
        CHECK_EQ_INT(requests(s, id, GDS_REQ_RECEIVED), 1);
        CHECK_EQ_INT(refusals(s), events);
        answer_late(s, device, refuse);
        CHECK_EQ_INT(requests(s, id, GDS_REQ_RECEIVED), 0);
        CHECK_EQ_INT(requests(s, id, GDS_REQ_ISSUED), issued + !refuse);
        CHECK_EQ_INT(requests(s, id, GDS_REQ_FAILED), failed + refuse);
        CHECK_EQ_INT(certificates(s, id), certs + !refuse);
        CHECK_EQ_INT(refusals(s), events + refuse);
    }
    UA_ByteString_clear(&csr);
}

static void test_late_signer(gds_server *s, const UA_NodeId *device, const UA_Guid *id,
                             const UA_ApplicationRecordDataType *rec) {
    for(int refuse = 0; refuse <= 1; refuse++) {
        late_for_own_cert(s, device, id, rec, refuse);
        late_for_sign_request(s, device, id, refuse);
    }
}

static void test_own_cert(gds_server *s, const UA_NodeId *device) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "The GDS");
    UA_String urls[2] = {UA_STRING_STATIC("opc.tcp://" OWN_HOST ":4840"),
                         UA_STRING_STATIC("opc.tcp://" OWN_ADDRESS ":4840")};
    UA_ApplicationRecordDataType rec, stored;
    record(&rec, OWN_URI, &name, urls);
    rec.discoveryUrlsSize = 2;
    UA_ByteString cert = UA_BYTESTRING_NULL;
    UA_Guid id;

    /* no record: it is registered */
    int64_t rows = audit_rows(s).rows;
    if(!CHECK(sign_own(s, &rec, TIMEOUT_MS, &cert) == GDS_OK) ||
       !CHECK(record_of(s, OWN_URI, &id, NULL)))
        return;
    CHECK(names_both(&cert));
    CHECK_EQ_INT(audit_rows(s).rows, rows + 3); /* registered, requested, delivered */
    UA_ByteString_clear(&cert);

    /* the same DiscoveryUrls: the record is left alone */
    rows = audit_rows(s).rows;
    CHECK(sign_own(s, &rec, TIMEOUT_MS, &cert) == GDS_OK);
    CHECK_EQ_INT(audit_rows(s).rows, rows + 2);
    CHECK_EQ_INT(updates(s), 0);
    UA_ByteString_clear(&cert);

    /* someone changed them: rec's again, and the certificate names rec's hosts */
    UA_ApplicationRecordDataType_init(&stored);
    UA_String other = UA_STRING("opc.tcp://elsewhere.example:4840");
    if(CHECK(record_of(s, OWN_URI, &id, &stored))) {
        UA_ApplicationRecordDataType changed = stored; /* borrowed */
        changed.discoveryUrls = &other;
        changed.discoveryUrlsSize = 1;
        gds_lock(s);
        CHECK(gds_store_app_update(s->store, &id, &changed) == GDS_OK);
        gds_unlock(s);
    }
    UA_ApplicationRecordDataType_clear(&stored);
    rows = audit_rows(s).rows;
    CHECK(sign_own(s, &rec, TIMEOUT_MS, &cert) == GDS_OK);
    CHECK_EQ_INT(audit_rows(s).rows, rows + 3);
    CHECK_EQ_INT(updates(s), 1);
    CHECK_EQ_INT(updates_of(s, &id).named, 1); /* with the GDS's namespace */
    CHECK(cert.length > 0 && names_both(&cert));
    if(CHECK(record_of(s, OWN_URI, &id, &stored)))
        CHECK(has_urls(&stored, &rec));
    UA_ApplicationRecordDataType_clear(&stored);
    UA_ByteString_clear(&cert);

    /* a record that RegisterApplication would not take, as a first start of
     * opengdsd can leave it */
    UA_ApplicationRecordDataType bare = rec;
    bare.applicationUri = UA_STRING("nocolon");
    UA_Guid bareId;
    gds_lock(s);
    CHECK(gds_guid_random(&bareId) == GDS_OK &&
          gds_store_app_insert(s->store, &bareId, &bare) == GDS_OK);
    gds_unlock(s);
    CHECK_EQ_INT(sign_own(s, &bare, TIMEOUT_MS, &cert), GDS_OK);
    UA_ByteString_clear(&cert);

    test_late_signer(s, device, &id, &rec);

    /* refused as the other calls are, before the record is touched */
    UA_ApplicationRecordDataType moved = rec; /* borrowed */
    moved.discoveryUrls = &other;
    moved.discoveryUrlsSize = 1;
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 150, 0) == GDS_OK);
    rows = audit_rows(s).rows;
    CHECK_EQ_INT(sign_own(s, &moved, TIMEOUT_MS, &cert), GDS_ENOTLEADER);
    CHECK_EQ_INT(audit_rows(s).rows, rows);
    UA_ApplicationRecordDataType_init(&stored);
    if(CHECK(record_of(s, OWN_URI, &id, &stored)))
        CHECK(has_urls(&stored, &rec));
    UA_ApplicationRecordDataType_clear(&stored);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDALONE, 255, 0) == GDS_OK);
}

/* The signature comes from a CA of the same name that this server does not
 * have, as from a signer whose ca_dir was made anew: no issuer is named. */
static void test_other_ca(gds_server *s, const UA_NodeId *appId, const gds_ca_config *cc,
                          const char *dir) {
    char otherDir[1100];
    gds_ca_config other = *cc;
    if(!CHECK(gds_path(otherDir, sizeof(otherDir), "%s/other-ca", dir) == GDS_OK))
        return;
    other.dir = otherDir;
    UA_ByteString csr = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL, *issuers = NULL;
    size_t n = 0;
    if(CHECK(gds_ca_openssl_open(&other, &front.other) == GDS_OK) &&
       CHECK(make_csr(&csr) == GDS_OK)) {
        CHECK_EQ_INT(gds_server_sign_request(s, ACTOR, appId, NULL, NULL, &csr, TIMEOUT_MS, &cert,
                                             &issuers, &n),
                     GDS_EREMOTE);
        CHECK(cert.length == 0 && !issuers && n == 0);
    }
    gds_ca_close(front.other);
    front.other = NULL;
    UA_ByteString_clear(&csr);
    UA_ByteString_clear(&cert);
    UA_Array_delete(issuers, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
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

    static uint8_t pw[] = "registrar-test-passphrase";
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
    if(!CHECK(gds_ca_openssl_open(&cc, &front.real) == GDS_OK) ||
       !CHECK(gds_ca_wrap(&front_backend, &front, &ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD))
        return CHECK_DONE();

    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(admin.user, "admin", sizeof("admin"));

    static gds_users users;
    gds_server_config cfg = {0};
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS registrar test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_MANUAL; /* the embedder is the approver: no dialog */

    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s) {
        UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
        /* no loop here, and the signing worker comes with its first turn */
        CHECK(gds_threads_start(s) == GDS_OK);
        UA_NodeId appId = UA_NODEID_NULL;
        test_register(s, &appId);
        test_trust_list(s);
        if(!UA_NodeId_isNull(&appId)) {
            test_sign(s, &appId);
            test_standby(s, &appId);
            test_own_cert(s, &appId);
            test_other_ca(s, &appId, &cc, argv[1]);
        }
        UA_NodeId_clear(&appId);
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    }
    gds_server_delete(s);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_store_close(st);
    gds_ca_close(ca);
    return CHECK_DONE();
}
