/* OpenGDS unit test: CertificateManager rights for embedders (UASM ask
 * A14, issue #87). A device signs in over SignAndEncrypt with a
 * certificate the GDS CA did not issue (an OPC 10000-21 DeviceIdentity
 * certificate) and no user. The caller view carries that certificate, so a
 * privilege provider can see it; the embedder's may_manage hook lets the
 * device act for its own ApplicationId only: GetCertificateStatus,
 * GetCertificateGroups, GetTrustList, StartSigningRequest and
 * FinishRequest succeed for it, another application and another
 * certificate are refused, and the hook is never asked when the core's
 * own checks already decide.
 *
 * The same server and clients show when GetCertificateStatus asks for a
 * renewal (UpdateRequired, §7.9.10; common/renew.h, renewBeforeDays), and
 * that the pull agent (gdsc_pull_agent.c) then renews without an
 * administrator under approval "renewals".
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client/gdsc_pull_agent.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:dca"
#define DEVICE_URI "urn:opengds:test:dca:device"
#define OTHER_URI "urn:opengds:test:dca:other"
#define STRANGER_URI "urn:opengds:test:dca:stranger"
#define RENEW_URI "urn:opengds:test:dca:renew"
#define AGENT_URI "urn:opengds:test:dca:agent"
#define HOUR 3600L
#define DAY 86400L

typedef struct {
    UA_ByteString cert, key;
} pair;

static pair own, device, stranger, renewer;
static UA_NodeId deviceApp, otherApp, renewApp, agentApp;
static int hookCalls, sawCert, approveCalls;
static bool approveAnswer = true; /* atomic */
static UA_Boolean running = true;

/* ---- the embedder ---- */

static bool may_manage(void *ctx, const gds_caller *c, const UA_NodeId *app) {
    (void)ctx;
    __atomic_add_fetch(&hookCalls, 1, __ATOMIC_SEQ_CST);
    if(c->struct_size < offsetof(gds_caller, clientCertificateSize) + sizeof(size_t) ||
       !c->clientCertificate)
        return false;
    bool isDevice = c->clientCertificateSize == device.cert.length &&
                    memcmp(c->clientCertificate, device.cert.data, device.cert.length) == 0;
    return isDevice && UA_NodeId_equal(app, &deviceApp);
}

/* A22: the device's own requests skip the administrator (OPC 10000-21
 * §4.3.3) while approveAnswer says so. */
static bool approve(void *ctx, const gds_caller *c, const UA_NodeId *app) {
    (void)ctx;
    __atomic_add_fetch(&approveCalls, 1, __ATOMIC_SEQ_CST);
    bool isDevice = c->clientCertificate && c->clientCertificateSize == device.cert.length &&
                    memcmp(c->clientCertificate, device.cert.data, device.cert.length) == 0;
    return isDevice && UA_NodeId_equal(app, &deviceApp) &&
           __atomic_load_n(&approveAnswer, __ATOMIC_SEQ_CST);
}

static gds_status grant(void *ctx, const gds_caller *c, gds_privilege_set *set) {
    (void)ctx, (void)set;
    if(c->clientCertificate && c->clientCertificateSize > 0)
        __atomic_store_n(&sawCert, 1, __ATOMIC_SEQ_CST);
    return GDS_OK;
}

static void *loop_main(void *arg) {
    CHECK(gds_server_run(arg, &running) == GDS_OK);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

/* ---- clients ---- */

static bool make_named_cert(const char *cn, const char *dns, const char *uri, pair *p) {
    char sanUri[128];
    (void)snprintf(sanUri, sizeof(sanUri), "URI:%s", uri);
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING(sanUri), UA_STRING((char *)(uintptr_t)dns),
                       UA_STRING_STATIC("IP:127.0.0.1")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 3, UA_CERTIFICATEFORMAT_DER,
                                NULL, &p->key, &p->cert) == UA_STATUSCODE_GOOD;
}

static bool make_cert(const char *uri, pair *p) {
    return make_named_cert("CN=device", "DNS:localhost", uri, p);
}

static UA_Client *connect_as(const pair *p, const char *uri, const char *url) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, p->cert, p->key, NULL, 0, NULL, 0) !=
           UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri =
        UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(uri);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_StatusCode r = UA_STATUSCODE_BADCONNECTIONREJECTED;
    for(int i = 0; i < 100 && r != UA_STATUSCODE_GOOD; i++) {
        r = UA_Client_connect(c, url);
        if(r != UA_STATUSCODE_GOOD)
            usleep(50000); /* the server thread may still be starting */
    }
    if(r != UA_STATUSCODE_GOOD) {
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

static UA_StatusCode call(UA_Client *c, UA_UInt16 ns, UA_UInt32 method, UA_Variant *in,
                          size_t nIn, UA_Variant **out, size_t *nOut) {
    *out = NULL;
    *nOut = 0;
    return UA_Client_call(c, UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY),
                          UA_NODEID_NUMERIC(ns, method), nIn, in, nOut, out);
}

static UA_StatusCode status_of(UA_Client *c, UA_UInt16 ns, const UA_NodeId *app) {
    UA_NodeId null = UA_NODEID_NULL;
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant *out;
    size_t n;
    UA_StatusCode r = call(c, ns, UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, in, 3, &out, &n);
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode app_call(UA_Client *c, UA_UInt16 ns, UA_UInt32 method, const UA_NodeId *app,
                              size_t nNull) {
    UA_NodeId null = UA_NODEID_NULL;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant *out;
    size_t n;
    UA_StatusCode r = call(c, ns, method, in, 1 + nNull, &out, &n);
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* The device's request; out is freed with UA_ByteString_clear. */
static gds_status make_csr(UA_ByteString *out) {
    gds_buf b = {0};
    gds_status r = csr_rsa(DEVICE_URI, &b);
    out->data = b.data;
    out->length = b.len;
    return r;
}

/* StartSigningRequest, then FinishRequest until the worker has signed;
 * with pending, FinishRequest once (its answer). */
static UA_StatusCode sign_flow(UA_Client *c, UA_UInt16 ns, const UA_NodeId *app, bool pending) {
    UA_ByteString csr;
    if(make_csr(&csr) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_NodeId null = UA_NODEID_NULL;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant *out;
    size_t n;
    UA_StatusCode r = call(c, ns, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4, &out, &n);
    UA_NodeId req = UA_NODEID_NULL;
    if(r == UA_STATUSCODE_GOOD &&
       !(n == 1 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_NODEID]) &&
         UA_NodeId_copy(out[0].data, &req) == UA_STATUSCODE_GOOD))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_ByteString_clear(&csr);
    UA_Variant fin[2];
    UA_Variant_setScalar(&fin[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&fin[1], &req, &UA_TYPES[UA_TYPES_NODEID]);
    bool signed_ = false;
    for(int i = 0; i < 200 && r == UA_STATUSCODE_GOOD; i++) {
        r = call(c, ns, UA_GDSID_DIRECTORY_FINISHREQUEST, fin, 2, &out, &n);
        signed_ = r == UA_STATUSCODE_GOOD && n == 3 &&
                       UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_BYTESTRING]) &&
                       ((UA_ByteString *)out[0].data)->length > 0;
        UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
        if(signed_ || pending)
            break;
        if(r == UA_STATUSCODE_BADNOTHINGTODO) {
            r = UA_STATUSCODE_GOOD;
            usleep(50000);
        }
    }
    UA_NodeId_clear(&req);
    return r == UA_STATUSCODE_GOOD && !signed_ && !pending ? UA_STATUSCODE_BADTIMEOUT : r;
}

static bool count_req(void *ctx, const gds_request *r) {
    (void)r;
    (*(int *)ctx)++;
    return true;
}

/* Requests waiting for an administrator, read under the store lock. */
static int pending_requests(gds_server *s) {
    int n = 0;
    gds_lock(s);
    gds_status st = gds_store_req_scan(s->store, GDS_REQ_PENDING, count_req, &n);
    gds_unlock(s);
    return st == GDS_OK ? n : -1;
}

/* CertificateRequested records (§7.9.12) with Status TRUE, and those whose
 * message names the approval hook */
typedef struct {
    int accepted, byHook;
} requested;

static bool requested_cb(void *ctx, const gds_audit_row *row) {
    requested *n = ctx;
    UA_Variant v;
    UA_ByteString b = {row->body.len, row->body.data};
    if(UA_decodeBinary(&b, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) != UA_STATUSCODE_GOOD)
        return true;
    const UA_Variant *it = v.data; /* see gds_audit.c: type, message, status */
    static const char hook[] = "approved by the embedder's approval hook";
    const UA_String *msg = it[3].data;
    if(((const UA_ExpandedNodeId *)it[0].data)->nodeId.identifier.numeric ==
           UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE &&
       *(const UA_Boolean *)it[4].data) {
        n->accepted++;
        for(size_t i = 0; i + sizeof(hook) - 1 <= msg->length; i++)
            n->byHook += memcmp(msg->data + i, hook, sizeof(hook) - 1) == 0;
    }
    UA_Variant_clear(&v);
    return true;
}

static requested requested_records(gds_server *s) {
    requested n = {0, 0};
    gds_lock(s);
    gds_status st = gds_store_audit_scan(s->store, 0, requested_cb, &n);
    gds_unlock(s);
    CHECK(st == GDS_OK);
    return n;
}

/* ---- the tests ---- */

static void test_device(gds_server *s, const char *url) {
    UA_Client *c = connect_as(&device, DEVICE_URI, url);
    if(!CHECK(c != NULL))
        return;
    UA_UInt16 ns = s->ns;
    /* its own ApplicationId: the hook allows every CertificateManager call */
    CHECK_EQ_INT(status_of(c, ns, &deviceApp), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(app_call(c, ns, UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, &deviceApp, 0),
                 UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(app_call(c, ns, UA_GDSID_DIRECTORY_GETTRUSTLIST, &deviceApp, 1),
                 UA_STATUSCODE_GOOD);
    /* policy "renewals" would hold this first request: the approval hook
     * (A22, asked after may_manage) lets it through */
    CHECK_EQ_INT(sign_flow(c, ns, &deviceApp, false), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(__atomic_load_n(&approveCalls, __ATOMIC_SEQ_CST), 1);
    CHECK(__atomic_load_n(&sawCert, __ATOMIC_SEQ_CST) == 1);
    /* one event for the call, and it says who approved */
    requested n = requested_records(s);
    CHECK_EQ_INT(n.accepted, 1);
    CHECK_EQ_INT(n.byHook, 1);
    /* the hook says no: the request waits for an administrator */
    __atomic_store_n(&approveAnswer, false, __ATOMIC_SEQ_CST);
    CHECK_EQ_INT(sign_flow(c, ns, &deviceApp, true), UA_STATUSCODE_BADNOTHINGTODO);
    CHECK_EQ_INT(__atomic_load_n(&approveCalls, __ATOMIC_SEQ_CST), 2);
    CHECK_EQ_INT(pending_requests(s), 1);
    n = requested_records(s);
    CHECK_EQ_INT(n.accepted, 2);
    CHECK_EQ_INT(n.byHook, 1);
    /* another application: refused */
    CHECK_EQ_INT(status_of(c, ns, &otherApp), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(app_call(c, ns, UA_GDSID_DIRECTORY_GETTRUSTLIST, &otherApp, 1),
                 UA_STATUSCODE_BADUSERACCESSDENIED);
    /* an unknown application: the core answers, the hook is not asked */
    int before = __atomic_load_n(&hookCalls, __ATOMIC_SEQ_CST);
    UA_NodeId unknown = UA_NODEID_GUID(ns, UA_GUID("00000000-0000-0000-0000-00000000abcd"));
    CHECK(status_of(c, ns, &unknown) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(__atomic_load_n(&hookCalls, __ATOMIC_SEQ_CST), before);
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

static void test_stranger(gds_server *s, const char *url) {
    UA_Client *c = connect_as(&stranger, STRANGER_URI, url);
    if(!CHECK(c != NULL))
        return;
    CHECK_EQ_INT(status_of(c, s->ns, &deviceApp), UA_STATUSCODE_BADUSERACCESSDENIED);
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

/* ---- renewal ---- */

static X509 *caCert; /* the test CA's, to issue certificates of any validity */
static EVP_PKEY *caKey;

static bool load_ca(gds_ca *ca, const char *caDir, const uint8_t *pass) {
    gds_buf der = {0};
    char path[1100];
    if(gds_ca_get_ca_cert(ca, &der) == GDS_OK) {
        const unsigned char *p = der.data;
        caCert = d2i_X509(NULL, &p, (long)der.len);
    }
    gds_buf_free(&der);
    BIO *b = gds_path(path, sizeof(path), "%s/ca.key.pem", caDir) == GDS_OK
                 ? BIO_new_file(path, "r")
                 : NULL;
    caKey = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, (void *)(uintptr_t)pass) : NULL;
    BIO_free(b);
    return caCert && caKey;
}

/* The self-made certificate of make_cert, issued by the test CA instead and
 * valid from now + from to now + to (seconds). Only such a certificate makes
 * a Session the application itself (ApplicationSelfAdmin). */
static bool issue(const UA_ByteString *self, long from, long to, UA_ByteString *out) {
    *out = UA_BYTESTRING_NULL;
    const unsigned char *pc = self->data;
    X509 *x = d2i_X509(NULL, &pc, (long)self->length);
    bool ok = false;
    if(x) {
        /* it names the certificate itself as its issuer */
        int aki = X509_get_ext_by_NID(x, NID_authority_key_identifier, -1);
        if(aki >= 0)
            X509_EXTENSION_free(X509_delete_ext(x, aki));
    }
    if(x && X509_set_issuer_name(x, X509_get_subject_name(caCert)) == 1 &&
       X509_gmtime_adj(X509_getm_notBefore(x), from) &&
       X509_gmtime_adj(X509_getm_notAfter(x), to) && X509_sign(x, caKey, EVP_sha256()) > 0) {
        int n = i2d_X509(x, NULL);
        if(n > 0 && UA_ByteString_allocBuffer(out, (size_t)n) == UA_STATUSCODE_GOOD) {
            unsigned char *d = out->data;
            ok = i2d_X509(x, &d) == n;
        }
    }
    X509_free(x);
    return ok;
}

/* Make der the application's newest certificate in the store, valid from
 * now + from to now + to (seconds). */
static bool store_cert(gds_server *s, const UA_NodeId *app, const UA_ByteString *der, long from,
                       long to) {
    static uint8_t n = 0;
    uint8_t num[2] = {0x71, ++n};
    gds_buf serial = {num, sizeof(num)}, d = {der->data, der->length};
    int64_t now = (int64_t)time(NULL);
    gds_lock(s);
    gds_status st = gds_store_cert_add(s->store, &app->identifier.guid,
                                       UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
                                       UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, &serial, &d,
                                       now + from, now + to);
    gds_unlock(s);
    return CHECK(st == GDS_OK);
}

/* GetCertificateStatus' UpdateRequired; -1 when the call fails */
static int update_required(UA_Client *c, UA_UInt16 ns, const UA_NodeId *app) {
    UA_NodeId null = UA_NODEID_NULL;
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant *out;
    size_t n;
    int r = -1;
    if(call(c, ns, UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, in, 3, &out, &n) ==
           UA_STATUSCODE_GOOD &&
       n == 1 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_BOOLEAN]))
        r = *(UA_Boolean *)out[0].data ? 1 : 0;
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* What UpdateRequired says while der, valid as given, is the application's
 * newest certificate. The record is made anew afterwards, without the
 * certificate, so the next case stands alone. */
static int status_with_der(gds_server *s, UA_Client *c, const UA_ByteString *der, long from,
                           long to) {
    if(!store_cert(s, &renewApp, der, from, to))
        return -1;
    int r = update_required(c, s->ns, &renewApp);
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    const UA_Guid *id = &renewApp.identifier.guid;
    gds_lock(s);
    gds_status st = gds_store_app_get(s->store, id, &rec);
    if(st == GDS_OK)
        st = gds_store_app_delete(s->store, id); /* and its certificates */
    if(st == GDS_OK)
        st = gds_store_app_insert(s->store, id, &rec);
    gds_unlock(s);
    UA_ApplicationRecordDataType_clear(&rec);
    return CHECK(st == GDS_OK) ? r : -1;
}

static int status_with(gds_server *s, UA_Client *c, long from, long to) {
    UA_ByteString der;
    int r = CHECK(issue(&renewer.cert, from, to, &der)) ? status_with_der(s, c, &der, from, to) : -1;
    UA_ByteString_clear(&der);
    return r;
}

/* a Session that is the renewing application */
static UA_Client *connect_renewer(const char *url) {
    pair p = {UA_BYTESTRING_NULL, renewer.key};
    UA_Client *c =
        issue(&renewer.cert, -60, 365 * DAY, &p.cert) ? connect_as(&p, RENEW_URI, url) : NULL;
    UA_ByteString_clear(&p.cert);
    return c;
}

/* renewBeforeDays 0, that is 30 */
static void test_status(gds_server *s, const char *url) {
    UA_Client *c = connect_renewer(url);
    if(!CHECK(c != NULL))
        return;
    CHECK_EQ_INT(update_required(c, s->ns, &renewApp), 1); /* none yet */
    CHECK_EQ_INT(status_with(s, c, -60, 365 * DAY), 0);
    CHECK_EQ_INT(status_with(s, c, -334 * DAY, 31 * DAY), 0);
    CHECK_EQ_INT(status_with(s, c, -336 * DAY, 29 * DAY), 1);
    /* 20 days of life: due after two thirds, not from the first day */
    CHECK_EQ_INT(status_with(s, c, -HOUR, 20 * DAY - HOUR), 0);
    CHECK_EQ_INT(status_with(s, c, -13 * DAY, 7 * DAY), 0);
    CHECK_EQ_INT(status_with(s, c, -14 * DAY, 6 * DAY), 1);
    CHECK_EQ_INT(status_with(s, c, -100 * DAY, -DAY), 1); /* expired */
    UA_ByteString junk = UA_BYTESTRING("not a certificate");
    CHECK_EQ_INT(status_with_der(s, c, &junk, -60, 365 * DAY), 1);
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

/* renewBeforeDays 60 */
static void test_status_60(gds_server *s, const char *url) {
    UA_Client *c = connect_renewer(url);
    if(!CHECK(c != NULL))
        return;
    CHECK_EQ_INT(status_with(s, c, -304 * DAY, 61 * DAY), 0);
    CHECK_EQ_INT(status_with(s, c, -306 * DAY, 59 * DAY), 1);
    CHECK_EQ_INT(status_with(s, c, -334 * DAY, 31 * DAY), 1);
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

static gds_status persist(void *ctx, const gdsc_pull_state *st) {
    (void)ctx, (void)st;
    return GDS_OK;
}

static void app_record(const char *uri, UA_ApplicationRecordDataType *rec,
                       UA_LocalizedText *name, UA_String *disc) {
    UA_ApplicationRecordDataType_init(rec);
    *name = UA_LOCALIZEDTEXT("en", "Device");
    *disc = UA_STRING("opc.tcp://device:4840");
    rec->applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec->applicationType = UA_APPLICATIONTYPE_SERVER;
    rec->productUri = UA_STRING("urn:opengds:test:product");
    rec->applicationNames = name;
    rec->applicationNamesSize = 1;
    rec->discoveryUrls = disc;
    rec->discoveryUrlsSize = 1;
}

/* An application whose certificate has 29 days left: one run of the pull
 * agent gets it a new one, with no administrator; the next run asks for
 * nothing. */
static void test_agent(gds_server *s, const char *url) {
    pair agent = {UA_BYTESTRING_NULL, UA_BYTESTRING_NULL};
    UA_ByteString old = UA_BYTESTRING_NULL;
    gdsc_pull_state st;
    memset(&st, 0, sizeof(st));
    /* the names app_record gives: a renewal that adds one waits */
    if(!CHECK(make_named_cert("CN=Device", "DNS:device", AGENT_URI, &agent)) ||
       !CHECK(issue(&agent.cert, -336 * DAY, 29 * DAY, &old)) ||
       !store_cert(s, &agentApp, &old, -336 * DAY, 29 * DAY) ||
       !CHECK(gds_buf_dup(old.data, old.length, &st.cert) == GDS_OK) ||
       !CHECK(gds_buf_dup(agent.key.data, agent.key.length, &st.key) == GDS_OK)) {
        gdsc_pull_state_clear(&st);
        UA_ByteString_clear(&old);
        UA_ByteString_clear(&agent.cert);
        UA_ByteString_clear(&agent.key);
        return;
    }
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String disc;
    app_record(AGENT_URI, &rec, &name, &disc);
    gds_buf trust = {own.cert.data, own.cert.length};
    gdsc_pull_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.gdsUrl = url;
    cfg.trust = &trust;
    cfg.trustN = 1;
    cfg.record = &rec;
    cfg.finishDelayMs = 100;
    cfg.finishRepeat = 100;
    cfg.persist = persist;
    cfg.hostCheck = GDSC_HOST_ENFORCE;
    int waiting = pending_requests(s);
    gdsc_pull_result res;
    CHECK_EQ_INT(gdsc_pull_agent_run(&cfg, &st, &res), UA_STATUSCODE_GOOD);
    CHECK(res.updateRequired);
    CHECK(res.certificateIssued && !res.pending);
    CHECK(st.cert.len != old.length || memcmp(st.cert.data, old.data, old.length) != 0);
    CHECK_EQ_INT(pending_requests(s), waiting);
    CHECK_EQ_INT(gdsc_pull_agent_run(&cfg, &st, &res), UA_STATUSCODE_GOOD);
    CHECK(!res.updateRequired && !res.certificateIssued && !res.pending);
    gdsc_pull_state_clear(&st);
    UA_ByteString_clear(&old);
    UA_ByteString_clear(&agent.cert);
    UA_ByteString_clear(&agent.key);
}

static bool register_apps(gds_server *s) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Device");
    UA_String disc = UA_STRING("opc.tcp://device:4840");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(DEVICE_URI);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    bool created = false;
    if(!CHECK(gds_server_register_application(s, "test", &rec, &deviceApp, &created) == GDS_OK))
        return false;
    rec.applicationUri = UA_STRING(OTHER_URI);
    if(!CHECK(gds_server_register_application(s, "test", &rec, &otherApp, &created) == GDS_OK))
        return false;
    rec.applicationUri = UA_STRING(RENEW_URI);
    if(!CHECK(gds_server_register_application(s, "test", &rec, &renewApp, &created) == GDS_OK))
        return false;
    rec.applicationUri = UA_STRING(AGENT_URI);
    return CHECK(gds_server_register_application(s, "test", &rec, &agentApp, &created) == GDS_OK);
}

static bool start_loop(gds_server *s, pthread_t *loop) {
    __atomic_store_n(&running, true, __ATOMIC_SEQ_CST);
    return CHECK(pthread_create(loop, NULL, loop_main, s) == 0);
}

static void stop_loop(gds_server *s, pthread_t loop) {
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
}

static void serve(gds_server *s, UA_UInt16 port) {
    static gds_privilege_provider pp = {GDS_PLUGIN_ABI_MAJOR, GDS_PLUGIN_ABI_MINOR,
                                        sizeof(gds_privilege_provider), NULL, grant};
    CHECK(gds_server_add_privilege_provider(s, &pp) == GDS_OK);
    CHECK(gds_server_set_application_rights_hook(s, may_manage, NULL) == GDS_OK);
    CHECK(gds_server_set_approval_hook(s, approve, NULL) == GDS_OK);
    if(!register_apps(s))
        return;
    pthread_t loop;
    if(!start_loop(s, &loop))
        return;
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    test_device(s, url);
    test_stranger(s, url);
    test_status(s, url);
    test_agent(s, url);
    /* fixed once the server runs */
    CHECK(gds_server_set_application_rights_hook(s, NULL, NULL) == GDS_ESTATE);
    CHECK(gds_server_set_approval_hook(s, NULL, NULL) == GDS_ESTATE);
    stop_loop(s, loop);
}

/* Another renewBeforeDays moves the limit. */
static void serve_60(const gds_server_config *cfg) {
    gds_server *s = NULL;
    gds_server_config c = *cfg;
    c.renewBeforeDays = GDS_MAX_RENEW_BEFORE_DAYS + 1;
    CHECK(gds_server_new(&c, &s) == GDS_EINVAL);
    c.renewBeforeDays = 60;
    pthread_t loop;
    if(CHECK(gds_server_new(&c, &s) == GDS_OK) && s && start_loop(s, &loop)) {
        char url[64];
        (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)c.port);
        test_status_60(s, url);
        stop_loop(s, loop);
    }
    gds_server_delete(s);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    /* clients and server share this process (see test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "dca-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) || !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(make_cert(TEST_URI, &own)) || !CHECK(make_cert(DEVICE_URI, &device)) ||
       !CHECK(make_cert(STRANGER_URI, &stranger)) || !CHECK(make_cert(RENEW_URI, &renewer)) ||
       !CHECK(load_ca(ca, caDir, pw)))
        return CHECK_DONE();

    static gds_users users;
    UA_UInt16 port = (UA_UInt16)(22000 + getpid() % 1000);
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS DCA rights test";
    cfg.ownCert = (gds_buf){own.cert.data, own.cert.length};
    cfg.ownKey = (gds_buf){own.key.data, own.key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_RENEWALS; /* first requests wait (A22) */
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s)
        serve(s, port);
    gds_server_delete(s);
    serve_60(&cfg);
    UA_ByteString_clear(&own.cert);
    UA_ByteString_clear(&own.key);
    UA_ByteString_clear(&device.cert);
    UA_ByteString_clear(&device.key);
    UA_ByteString_clear(&stranger.cert);
    UA_ByteString_clear(&stranger.key);
    UA_ByteString_clear(&renewer.cert);
    UA_ByteString_clear(&renewer.key);
    UA_NodeId_clear(&deviceApp);
    UA_NodeId_clear(&otherApp);
    UA_NodeId_clear(&renewApp);
    UA_NodeId_clear(&agentApp);
    X509_free(caCert);
    EVP_PKEY_free(caKey);
    gds_store_close(st);
    gds_ca_close(ca);
    return CHECK_DONE();
}
