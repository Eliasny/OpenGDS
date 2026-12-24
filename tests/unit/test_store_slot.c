/* OpenGDS unit test: the store slot and a store that loses leadership
 * (UASM ask A4, issue #15).
 *
 * A test backend wraps the SQLite store and refuses every write with
 * GDS_ENOTLEADER on demand, as a replicated store does when it is not (or
 * stops being) the primary. The GDS methods then answer Bad_InvalidState,
 * nothing changes, and no certificate leaves the server; a STANDBY node
 * refuses the state-changing methods before it touches the store.
 *
 * A second backend keeps an audit log and takes its records while it refuses
 * every other write: what was refused leaves no record, and the same call
 * refused for another reason leaves one.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:slot"
#define APP_URI "urn:opengds:test:slot:app"

/* ---- the refusing backend ---- */

typedef struct {
    gds_store *inner;
    bool refuse;      /* every write */
    bool refuseIssue; /* the signing worker's writes only */
    bool refuseDelivery; /* the commit that marks a request delivered */
    bool stopAtIssue;    /* from the worker's commit on, every write */
    bool keepFromWorker; /* the worker finds nothing to sign */
    bool inserted;       /* a request was stored */
    int refused, closed;
} refusing;

static refusing *R(void *ctx) {
    return ctx;
}

/* The test thread flips the flags while the signing worker reads them. */
static bool flag(const bool *f) {
    return __atomic_load_n(f, __ATOMIC_SEQ_CST);
}
static void set_flag(bool *f, bool v) {
    __atomic_store_n(f, v, __ATOMIC_SEQ_CST);
}
static int refused(const refusing *r) {
    return __atomic_load_n(&r->refused, __ATOMIC_SEQ_CST);
}

static gds_status no(refusing *r) {
    __atomic_add_fetch(&r->refused, 1, __ATOMIC_SEQ_CST);
    return GDS_ENOTLEADER;
}

static void rf_close(void *ctx) {
    R(ctx)->closed++;
}
static int rf_version(void *ctx) {
    return gds_store_schema_version(R(ctx)->inner);
}
static gds_status rf_app_insert(void *ctx, const UA_Guid *id, const UA_ApplicationRecordDataType *rec) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_app_insert(R(ctx)->inner, id, rec);
}
static gds_status rf_app_get(void *ctx, const UA_Guid *id, UA_ApplicationRecordDataType *out) {
    return gds_store_app_get(R(ctx)->inner, id, out);
}
static gds_status rf_app_find_uri(void *ctx, const UA_String *uri, size_t max,
                                  UA_ApplicationRecordDataType **out, size_t *n) {
    return gds_store_app_find_uri(R(ctx)->inner, uri, max, out, n);
}
static gds_status rf_app_update(void *ctx, const UA_Guid *id, const UA_ApplicationRecordDataType *rec) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_app_update(R(ctx)->inner, id, rec);
}
static gds_status rf_app_delete(void *ctx, const UA_Guid *id) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_app_delete(R(ctx)->inner, id);
}
static gds_status rf_app_scan(void *ctx, int64_t from, gds_store_scan_cb cb, void *cbCtx) {
    return gds_store_app_scan(R(ctx)->inner, from, cb, cbCtx);
}
static gds_status rf_req_insert(void *ctx, const gds_request *q) {
    if(flag(&R(ctx)->refuse))
        return no(R(ctx));
    gds_status st = gds_store_req_insert(R(ctx)->inner, q);
    if(st == GDS_OK)
        set_flag(&R(ctx)->inserted, true);
    return st;
}
static gds_status rf_req_get(void *ctx, const UA_Guid *id, gds_request *out) {
    return gds_store_req_get(R(ctx)->inner, id, out);
}
static gds_status rf_req_next(void *ctx, gds_request *out) {
    return flag(&R(ctx)->keepFromWorker) ? GDS_ENOTFOUND
                                         : gds_store_req_next_received(R(ctx)->inner, out);
}
/* The store stops taking writes when the signing worker comes to commit. */
static void stop_if_issuing(refusing *r) {
    if(flag(&r->stopAtIssue))
        set_flag(&r->refuse, true);
}
static gds_status rf_req_set_state(void *ctx, const UA_Guid *id, gds_req_state st,
                                   const gds_buf *cert, UA_StatusCode err) {
    if(st == GDS_REQ_ISSUED)
        stop_if_issuing(R(ctx));
    return flag(&R(ctx)->refuse) || flag(&R(ctx)->refuseIssue) ||
                   (st == GDS_REQ_DELIVERED && flag(&R(ctx)->refuseDelivery))
               ? no(R(ctx))
               : gds_store_req_set_state(R(ctx)->inner, id, st, cert, err);
}
static gds_status rf_cert_add(void *ctx, const UA_Guid *appId, uint32_t g, uint32_t t,
                              const gds_buf *serial, const gds_buf *der, int64_t nb, int64_t na) {
    stop_if_issuing(R(ctx));
    return flag(&R(ctx)->refuse) || flag(&R(ctx)->refuseIssue)
               ? no(R(ctx))
               : gds_store_cert_add(R(ctx)->inner, appId, g, t, serial, der, nb, na);
}
static gds_status rf_cert_latest(void *ctx, const UA_Guid *appId, uint32_t g, uint32_t t,
                                 gds_buf *der, int64_t *na) {
    return gds_store_cert_latest(R(ctx)->inner, appId, g, t, der, na);
}

static gds_status rf_req_scan(void *ctx, gds_req_state st, gds_store_req_cb cb, void *cbCtx) {
    return gds_store_req_scan(R(ctx)->inner, st, cb, cbCtx);
}

static gds_status rf_cert_revoke(void *ctx, const UA_Guid *appId, const gds_buf *der,
                                 gds_buf *serial) {
    return flag(&R(ctx)->refuse) ? no(R(ctx))
                                 : gds_store_cert_revoke(R(ctx)->inner, appId, der, serial);
}
static gds_status rf_cert_revoke_app(void *ctx, const UA_Guid *appId, gds_store_serial_cb cb,
                                     void *cbCtx) {
    return flag(&R(ctx)->refuse) ? no(R(ctx))
                                 : gds_store_cert_revoke_app(R(ctx)->inner, appId, cb, cbCtx);
}
static gds_status rf_cert_is_revoked(void *ctx, const gds_buf *serial, bool *revoked) {
    return gds_store_cert_is_revoked(R(ctx)->inner, serial, revoked);
}

static const gds_store_backend refusingBackend = {
    GDS_STORE_ABI_MAJOR, GDS_STORE_ABI_MINOR, sizeof(gds_store_backend),
    rf_close, rf_version, rf_app_insert, rf_app_get, rf_app_find_uri, rf_app_update,
    rf_app_delete, rf_app_scan, rf_req_insert, rf_req_get, rf_req_next, rf_req_set_state,
    rf_cert_add, rf_cert_latest,
    NULL, NULL, /* no audit log */
    rf_req_scan,
    rf_cert_revoke, rf_cert_revoke_app, rf_cert_is_revoked,
    NULL, /* no cert_scan */
    NULL, NULL, /* no trust lists */
    NULL, NULL, NULL, /* no push targets */
    NULL,             /* no cert_issue */
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, /* no KeyCredentials */
    NULL, NULL, NULL, NULL, NULL, NULL, /* no OPC 10000-18 rules and users */
};

/* What refusingBackend leaves out: an audit log, whose records it always
 * takes, the trust lists, and the OPC 10000-18 rules and users. */
/* Takes records while the other writes are refused, so that one the core
 * should not have written shows up; not once the whole store has stopped. */
static gds_status rf_audit_append(void *ctx, int64_t time, const gds_buf *body, int64_t *seq) {
    return flag(&R(ctx)->stopAtIssue) && flag(&R(ctx)->refuse)
               ? no(R(ctx))
               : gds_store_audit_append(R(ctx)->inner, time, body, seq);
}
static gds_status rf_audit_scan(void *ctx, int64_t from, gds_audit_scan_cb cb, void *cbCtx) {
    return gds_store_audit_scan(R(ctx)->inner, from, cb, cbCtx);
}
static gds_status rf_tl_get(void *ctx, uint32_t g, gds_buf *data, int64_t *lastUpdate) {
    return gds_store_tl_get(R(ctx)->inner, g, data, lastUpdate);
}
static gds_status rf_tl_put(void *ctx, uint32_t g, const gds_buf *data, int64_t lastUpdate) {
    return flag(&R(ctx)->refuse) ? no(R(ctx))
                                 : gds_store_tl_put(R(ctx)->inner, g, data, lastUpdate);
}
static gds_status rf_rule_add(void *ctx, const gds_role_rule *rule) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_rule_add(R(ctx)->inner, rule);
}
static gds_status rf_rule_remove(void *ctx, const gds_role_rule *rule) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_rule_remove(R(ctx)->inner, rule);
}
static gds_status rf_rule_scan(void *ctx, gds_rule_scan_cb cb, void *cbCtx) {
    return gds_store_rule_scan(R(ctx)->inner, cb, cbCtx);
}
static gds_status rf_user_put(void *ctx, const gds_store_user *u, bool create) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_user_put(R(ctx)->inner, u, create);
}
static gds_status rf_user_delete(void *ctx, const char *name) {
    return flag(&R(ctx)->refuse) ? no(R(ctx)) : gds_store_user_delete(R(ctx)->inner, name);
}
static gds_status rf_user_scan(void *ctx, gds_user_scan_cb cb, void *cbCtx) {
    return gds_store_user_scan(R(ctx)->inner, cb, cbCtx);
}

static void test_open_backend(void) {
    refusing r = {0};
    gds_store *s = (gds_store *)&r; /* overwritten on every path */
    gds_store_backend be = refusingBackend;
    be.abi_major = GDS_STORE_ABI_MAJOR + 1;
    CHECK(gds_store_open_backend(&be, &r, &s) == GDS_EINVAL && s == NULL);
    CHECK_EQ_INT(r.closed, 0); /* another ABI: its close is not called */
    be = refusingBackend;
    be.struct_size = offsetof(gds_store_backend, cert_latest);
    CHECK(gds_store_open_backend(&be, &r, &s) == GDS_EINVAL && s == NULL);
    CHECK_EQ_INT(r.closed, 1); /* ctx is taken also on failure */
    be = refusingBackend;
    be.req_set_state = NULL;
    CHECK(gds_store_open_backend(&be, &r, &s) == GDS_EINVAL && s == NULL);
    CHECK_EQ_INT(r.closed, 2);
    CHECK(gds_store_open_backend(&refusingBackend, &r, &s) == GDS_OK && s != NULL);
    gds_store_close(s);
    CHECK_EQ_INT(r.closed, 3);
    /* a minor 1 backend opens; it cannot list requests */
    be = refusingBackend;
    be.abi_minor = 1;
    be.struct_size = offsetof(gds_store_backend, req_scan);
    if(CHECK(gds_store_open_backend(&be, &r, &s) == GDS_OK && s != NULL))
        CHECK(gds_store_req_scan(s, GDS_REQ_PENDING, NULL, NULL) == GDS_EUNSUPPORTED);
    gds_store_close(s);
    CHECK_EQ_INT(r.closed, 4);
    /* a backend without trust lists: they cannot be read back or written */
    if(CHECK(gds_store_open_backend(&refusingBackend, &r, &s) == GDS_OK && s != NULL)) {
        gds_buf b = {(uint8_t *)"x", 1};
        int64_t lu = 0;
        CHECK(gds_store_tl_get(s, 615, &b, &lu) == GDS_EUNSUPPORTED && b.len == 0);
        b = (gds_buf){(uint8_t *)"x", 1};
        CHECK(gds_store_tl_put(s, 615, &b, 1) == GDS_EUNSUPPORTED);
        /* nor role rules and managed users (minor 6) */
        gds_role_rule rule;
        memset(&rule, 0, sizeof(rule));
        memcpy(rule.role, "SecurityAdmin", sizeof("SecurityAdmin"));
        rule.kind = GDS_RULE_APPLICATION;
        memcpy(rule.criteria, "urn:x", sizeof("urn:x"));
        CHECK(gds_store_rule_add(s, &rule) == GDS_EUNSUPPORTED);
        CHECK(gds_store_user_delete(s, "u") == GDS_EUNSUPPORTED);
    }
    gds_store_close(s);
    CHECK_EQ_INT(r.closed, 5);
}

/* ---- calls ---- */

static UA_CallMethodResult call(gds_server *s, UA_UInt32 method, UA_Variant *in, size_t n) {
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY);
    req.methodId = UA_NODEID_NUMERIC(s->ns, method);
    req.inputArguments = in;
    req.inputArgumentsSize = n;
    return UA_Server_call(gds_server_ua(s), &req);
}

static UA_StatusCode call_status(gds_server *s, UA_UInt32 method, UA_Variant *in, size_t n) {
    UA_CallMethodResult res = call(s, method, in, n);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

static void make_record(UA_ApplicationRecordDataType *rec) {
    static UA_LocalizedText name;
    static UA_String disc;
    name = UA_LOCALIZEDTEXT("en", "Slot app");
    disc = UA_STRING("opc.tcp://localhost:4840");
    UA_ApplicationRecordDataType_init(rec);
    rec->applicationUri = UA_STRING(APP_URI);
    rec->applicationType = UA_APPLICATIONTYPE_SERVER;
    rec->productUri = UA_STRING("urn:opengds:test:product");
    rec->applicationNames = &name;
    rec->applicationNamesSize = 1;
    rec->discoveryUrls = &disc;
    rec->discoveryUrlsSize = 1;
}

static size_t count_apps(gds_store *st) {
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    UA_String uri = UA_STRING(APP_URI);
    if(gds_store_app_find_uri(st, &uri, 4, &found, &n) != GDS_OK)
        return 99;
    UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    return n;
}

static gds_status make_csr_bits(gds_buf *out, size_t bits) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", bits);
    X509_REQ *req = X509_REQ_new();
    gds_status r = GDS_ECRYPTO;
    if(key && req && X509_REQ_set_pubkey(req, key) == 1 &&
       X509_REQ_sign(req, key, EVP_sha256()) > 0) {
        int len = i2d_X509_REQ(req, NULL);
        out->data = len > 0 ? malloc((size_t)len) : NULL;
        unsigned char *p = out->data;
        out->len = len > 0 ? (size_t)len : 0;
        r = (out->data && i2d_X509_REQ(req, &p) == len) ? GDS_OK : GDS_ECRYPTO;
    }
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return r;
}

static gds_status make_csr(gds_buf *out) {
    return make_csr_bits(out, 2048);
}

/* Register: refused while not the primary, then accepted. */
static bool register_app(gds_server *s, refusing *rf, UA_NodeId *appId) {
    UA_ApplicationRecordDataType rec;
    make_record(&rec);
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    set_flag(&rf->refuse, true);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1),
                 UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(count_apps(rf->inner), 0);
    set_flag(&rf->refuse, false);
    UA_CallMethodResult res = call(s, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1);
    bool ok = CHECK(res.statusCode == UA_STATUSCODE_GOOD) && res.outputArgumentsSize == 1 &&
              UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_NODEID]) &&
              UA_NodeId_copy(res.outputArguments[0].data, appId) == UA_STATUSCODE_GOOD;
    UA_CallMethodResult_clear(&res);
    CHECK_EQ_INT(count_apps(rf->inner), 1);

    /* Update and Unregister change nothing while refused */
    rec.productUri = UA_STRING("urn:opengds:test:changed");
    rec.applicationId = *appId;
    set_flag(&rf->refuse, true);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, &in, 1),
                 UA_STATUSCODE_BADINVALIDSTATE);
    UA_Variant idv;
    UA_Variant_setScalar(&idv, appId, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &idv, 1),
                 UA_STATUSCODE_BADINVALIDSTATE);
    set_flag(&rf->refuse, false);
    CHECK_EQ_INT(count_apps(rf->inner), 1);
    return ok;
}

static UA_StatusCode finish(gds_server *s, const UA_NodeId *appId, const UA_NodeId *reqId,
                            bool *gotCert) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)reqId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call(s, UA_GDSID_DIRECTORY_FINISHREQUEST, in, 2);
    *gotCert = res.outputArgumentsSize >= 1 &&
               UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_BYTESTRING]) &&
               ((UA_ByteString *)res.outputArguments[0].data)->length > 0;
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* Wait for the signing worker to leave the request in `want`. */
static bool wait_state(refusing *rf, const UA_Guid *id, gds_req_state want) {
    for(int i = 0; i < 300; i++) {
        gds_request q;
        memset(&q, 0, sizeof(q));
        gds_status st = gds_store_req_get(rf->inner, id, &q);
        gds_req_state got = q.state;
        gds_request_clear(&q);
        if(st == GDS_OK && got == want)
            return true;
        usleep(20000);
    }
    return false;
}

static void test_signing(gds_server *s, refusing *rf, const UA_NodeId *appId) {
    gds_buf csr = {0};
    if(!CHECK(make_csr(&csr) == GDS_OK))
        return;
    UA_NodeId nullId = UA_NODEID_NULL;
    UA_ByteString csrBs = {csr.len, csr.data};
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &nullId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &nullId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csrBs, &UA_TYPES[UA_TYPES_BYTESTRING]);

    /* the request itself is refused: nothing stored */
    set_flag(&rf->refuse, true);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4),
                 UA_STATUSCODE_BADINVALIDSTATE);
    set_flag(&rf->refuse, false);

    /* accepted while the store refuses the worker's commit: the request
     * stays Received, FinishRequest has nothing to return */
    int before = refused(rf);
    set_flag(&rf->refuseIssue, true);
    UA_CallMethodResult res = call(s, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4);
    UA_NodeId reqId = UA_NODEID_NULL;
    if(CHECK(res.statusCode == UA_STATUSCODE_GOOD) && res.outputArgumentsSize == 1)
        (void)UA_NodeId_copy(res.outputArguments[0].data, &reqId);
    UA_CallMethodResult_clear(&res);
    for(int i = 0; i < 300 && refused(rf) == before; i++)
        usleep(20000);
    CHECK(refused(rf) > before); /* the worker's commit was refused */
    CHECK(wait_state(rf, &reqId.identifier.guid, GDS_REQ_RECEIVED));
    bool cert = false;
    set_flag(&rf->refuseIssue, false);
    CHECK_EQ_INT(finish(s, appId, &reqId, &cert), UA_STATUSCODE_BADNOTHINGTODO);
    CHECK(!cert);

    /* the primary again: the worker signs on its next kick */
    gds_worker_kick(s);
    CHECK(wait_state(rf, &reqId.identifier.guid, GDS_REQ_ISSUED));
    /* FinishRequest's Delivered commit refused: no certificate leaves */
    set_flag(&rf->refuse, true);
    CHECK_EQ_INT(finish(s, appId, &reqId, &cert), UA_STATUSCODE_BADINVALIDSTATE);
    CHECK(!cert);
    set_flag(&rf->refuse, false);

    /* a standby refuses before it reads anything */
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 150, 0) == GDS_OK);
    before = refused(rf);
    CHECK_EQ_INT(finish(s, appId, &reqId, &cert), UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4),
                 UA_STATUSCODE_BADINVALIDSTATE);
    CHECK(!cert);
    CHECK_EQ_INT(refused(rf), before); /* refused before the store */
    CHECK(gds_server_set_role(s, GDS_NODE_PRIMARY, 255, 0) == GDS_OK);
    CHECK_EQ_INT(finish(s, appId, &reqId, &cert), UA_STATUSCODE_GOOD);
    CHECK(cert);
    CHECK(wait_state(rf, &reqId.identifier.guid, GDS_REQ_DELIVERED));
    UA_NodeId_clear(&reqId);
    gds_buf_free(&csr);
}

static void test_standby_directory(gds_server *s, refusing *rf, const UA_NodeId *appId) {
    UA_ApplicationRecordDataType rec;
    make_record(&rec);
    rec.applicationUri = UA_STRING("urn:opengds:test:slot:other");
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    UA_Variant idv;
    UA_Variant_setScalar(&idv, (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 150, 0) == GDS_OK);
    int before = refused(rf);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1),
                 UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &idv, 1),
                 UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(refused(rf), before); /* refused before the store */
    /* reads still work on a standby */
    CHECK_EQ_INT(call_status(s, UA_GDSID_DIRECTORY_GETAPPLICATION, &idv, 1), UA_STATUSCODE_GOOD);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDALONE, 255, 0) == GDS_OK);
    CHECK_EQ_INT(count_apps(rf->inner), 1);
}

/* ---- the audit log and a refused commit ---- */

#define TL(m) UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##m
#define GROUP 615 /* the DefaultApplicationGroup in the store */
#define ACTOR "slot-embedder"
#define USER_PW "a-long-enough-password"

/* The last row's event type (its number) and Status, and those of the row
 * before it. */
typedef struct {
    int rows;
    UA_UInt32 type, prevType;
    bool status, prevStatus;
} audit_tail;

static bool tail_cb(void *ctx, const gds_audit_row *row) {
    audit_tail *t = ctx;
    UA_ByteString body = {row->body.len, row->body.data};
    UA_Variant v;
    UA_Variant_init(&v);
    t->rows++;
    t->prevType = t->type;
    t->prevStatus = t->status;
    t->type = 0;
    if(CHECK(UA_decodeBinary(&body, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) == UA_STATUSCODE_GOOD) &&
       CHECK(v.type == &UA_TYPES[UA_TYPES_VARIANT] && v.arrayLength > 4)) {
        const UA_Variant *item = v.data;
        if(CHECK(UA_Variant_hasScalarType(&item[0], &UA_TYPES[UA_TYPES_EXPANDEDNODEID]) &&
                 UA_Variant_hasScalarType(&item[4], &UA_TYPES[UA_TYPES_BOOLEAN]))) {
            t->type = ((const UA_ExpandedNodeId *)item[0].data)->nodeId.identifier.numeric;
            t->status = *(const UA_Boolean *)item[4].data;
        }
    }
    UA_Variant_clear(&v);
    return true;
}

static audit_tail audit_log(const refusing *rf) {
    audit_tail t = {0, 0, 0, false, false};
    CHECK(gds_store_audit_scan(rf->inner, 0, tail_cb, &t) == GDS_OK);
    return t;
}

/* A method call with any object and method; the session is the one set. */
static UA_CallMethodResult call_node(gds_server *s, UA_NodeId object, UA_NodeId method,
                                     UA_Variant *in, size_t n) {
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = object;
    req.methodId = method;
    req.inputArguments = in;
    req.inputArgumentsSize = n;
    return UA_Server_call(gds_server_ua(s), &req);
}

typedef struct {
    UA_NodeId object, method;
} node_method;

static node_method directory(const gds_server *s, UA_UInt32 method) {
    node_method m = {UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY),
                     UA_NODEID_NUMERIC(s->ns, method)};
    return m;
}
static node_method trust_list(const gds_server *s, UA_UInt32 method) {
    node_method m = {
        UA_NODEID_NUMERIC(s->ns,
                          UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST),
        UA_NODEID_NUMERIC(s->ns, method)};
    return m;
}
static node_method ns0(UA_UInt32 object, UA_UInt32 method) {
    node_method m = {UA_NODEID_NUMERIC(0, object), UA_NODEID_NUMERIC(0, method)};
    return m;
}

static UA_StatusCode status_of(gds_server *s, node_method m, UA_Variant *in, size_t n) {
    UA_CallMethodResult res = call_node(s, m.object, m.method, in, n);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* The call while the store refuses: Bad_InvalidState, nothing returned and
 * no record. */
static void refused_commit(gds_server *s, refusing *rf, const char *what, node_method m,
                           UA_Variant *in, size_t n) {
    int before = check_failures;
    int rows = audit_log(rf).rows, no0 = refused(rf);
    set_flag(&rf->refuse, true);
    UA_CallMethodResult res = call_node(s, m.object, m.method, in, n);
    set_flag(&rf->refuse, false);
    CHECK_EQ_INT(res.statusCode, UA_STATUSCODE_BADINVALIDSTATE);
    for(size_t i = 0; i < res.outputArgumentsSize; i++)
        CHECK(UA_Variant_isEmpty(&res.outputArguments[i]));
    UA_CallMethodResult_clear(&res);
    CHECK(refused(rf) > no0); /* it was the store that refused */
    CHECK_EQ_INT(audit_log(rf).rows, rows);
    if(check_failures != before)
        fprintf(stderr, "  ... on %s\n", what);
}

/* A call that answers want and writes one record. */
static void recorded(gds_server *s, refusing *rf, const char *what, node_method m, UA_Variant *in,
                     size_t n, UA_StatusCode want) {
    int before = check_failures;
    int rows = audit_log(rf).rows;
    CHECK_EQ_INT(status_of(s, m, in, n), want);
    audit_tail t = audit_log(rf);
    CHECK_EQ_INT(t.rows, rows + 1);
    CHECK(t.status == (want == UA_STATUSCODE_GOOD));
    if(check_failures != before)
        fprintf(stderr, "  ... on %s\n", what);
}

static UA_Variant scalar(const void *v, size_t type) {
    UA_Variant var;
    UA_Variant_setScalar(&var, (void *)(uintptr_t)v, &UA_TYPES[type]);
    return var;
}

static void audit_directory(gds_server *s, refusing *rf, UA_NodeId *appId) {
    UA_ApplicationRecordDataType rec, bad;
    make_record(&rec);
    make_record(&bad);
    bad.applicationUri = UA_STRING_NULL;
    UA_Variant in, inBad;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    UA_Variant_setScalar(&inBad, &bad, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    node_method reg = directory(s, UA_GDSID_DIRECTORY_REGISTERAPPLICATION);
    node_method upd = directory(s, UA_GDSID_DIRECTORY_UPDATEAPPLICATION);
    node_method unreg = directory(s, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION);

    refused_commit(s, rf, "RegisterApplication", reg, &in, 1);
    CHECK_EQ_INT(count_apps(rf->inner), 0);
    recorded(s, rf, "a bad record", reg, &inBad, 1, UA_STATUSCODE_BADINVALIDARGUMENT);
    UA_CallMethodResult res = call_node(s, reg.object, reg.method, &in, 1);
    CHECK(res.statusCode == UA_STATUSCODE_GOOD && res.outputArgumentsSize == 1 &&
          UA_NodeId_copy(res.outputArguments[0].data, appId) == UA_STATUSCODE_GOOD);
    UA_CallMethodResult_clear(&res);

    UA_NodeId unknown = UA_NODEID_GUID(s->ns, UA_Guid_random());
    UA_Variant idv = scalar(appId, UA_TYPES_NODEID), idBad = scalar(&unknown, UA_TYPES_NODEID);
    rec.applicationId = *appId;
    rec.productUri = UA_STRING("urn:opengds:test:changed");
    refused_commit(s, rf, "UpdateApplication", upd, &in, 1);
    rec.applicationId = unknown;
    recorded(s, rf, "an unknown application", upd, &in, 1, UA_STATUSCODE_BADNOTFOUND);
    refused_commit(s, rf, "UnregisterApplication", unreg, &idv, 1);
    recorded(s, rf, "an unknown application", unreg, &idBad, 1, UA_STATUSCODE_BADNOTFOUND);

    UA_ApplicationRecordDataType got;
    UA_ApplicationRecordDataType_init(&got);
    UA_String product = UA_STRING("urn:opengds:test:product");
    CHECK(gds_store_app_get(rf->inner, &appId->identifier.guid, &got) == GDS_OK &&
          UA_String_equal(&got.productUri, &product));
    UA_ApplicationRecordDataType_clear(&got);
}

static void audit_requests(gds_server *s, refusing *rf, const UA_NodeId *appId) {
    gds_buf csr = {0};
    if(!CHECK(make_csr(&csr) == GDS_OK))
        return;
    UA_NodeId nullId = UA_NODEID_NULL;
    UA_ByteString csrBs = {csr.len, csr.data}, junk = UA_BYTESTRING("not a request");
    UA_Variant in[4] = {scalar(appId, UA_TYPES_NODEID), scalar(&nullId, UA_TYPES_NODEID),
                        scalar(&nullId, UA_TYPES_NODEID), scalar(&csrBs, UA_TYPES_BYTESTRING)};
    node_method start = directory(s, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST);
    node_method fin = directory(s, UA_GDSID_DIRECTORY_FINISHREQUEST);

    refused_commit(s, rf, "StartSigningRequest", start, in, 4);
    UA_Variant inBad[4] = {in[0], in[1], in[2], scalar(&junk, UA_TYPES_BYTESTRING)};
    recorded(s, rf, "a bad CSR", start, inBad, 4, UA_STATUSCODE_BADINVALIDARGUMENT);
    int rows = audit_log(rf).rows;
    UA_CallMethodResult res = call_node(s, start.object, start.method, in, 4);
    UA_NodeId reqId = UA_NODEID_NULL;
    if(CHECK(res.statusCode == UA_STATUSCODE_GOOD && res.outputArgumentsSize == 1))
        (void)UA_NodeId_copy(res.outputArguments[0].data, &reqId);
    UA_CallMethodResult_clear(&res);
    CHECK_EQ_INT(audit_log(rf).rows, rows + 1);
    CHECK(wait_state(rf, &reqId.identifier.guid, GDS_REQ_ISSUED));

    /* FinishRequest records only the delivery (§7.9.13) */
    UA_Variant finIn[2] = {in[0], scalar(&reqId, UA_TYPES_NODEID)};
    refused_commit(s, rf, "FinishRequest", fin, finIn, 2);
    CHECK(wait_state(rf, &reqId.identifier.guid, GDS_REQ_ISSUED));
    recorded(s, rf, "the delivery", fin, finIn, 2, UA_STATUSCODE_GOOD);

    gds_request q;
    memset(&q, 0, sizeof(q));
    if(CHECK(gds_store_req_get(rf->inner, &reqId.identifier.guid, &q) == GDS_OK)) {
        node_method revoke = directory(s, UA_GDSID_DIRECTORY_REVOKECERTIFICATE);
        UA_ByteString der = {q.cert.len, q.cert.data};
        UA_Variant rv[2] = {in[0], scalar(&der, UA_TYPES_BYTESTRING)};
        refused_commit(s, rf, "RevokeCertificate", revoke, rv, 2);
        UA_Variant rvBad[2] = {in[0], scalar(&junk, UA_TYPES_BYTESTRING)};
        int before = audit_log(rf).rows;
        CHECK(status_of(s, revoke, rvBad, 2) != UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(audit_log(rf).rows, before + 1);
    }
    gds_request_clear(&q);
    UA_NodeId_clear(&reqId);
    gds_buf_free(&csr);
}

typedef struct {
    gds_server *s;
    refusing *rf;
    const UA_NodeId *appId;
} hold_job;

/* Holds the application's issuance once its request is stored, before the
 * worker sees it. */
static void *hold_stored(void *arg) {
    hold_job *j = arg;
    for(int i = 0; i < 1000 && !flag(&j->rf->inserted); i++)
        usleep(10000);
    CHECK(gds_server_set_issuance_allowed(j->s, j->appId, false) == GDS_OK);
    set_flag(&j->rf->keepFromWorker, false);
    return NULL;
}

/* A hold refuses a request: before the call, and between the call and the
 * signing. StartSigningRequest records such a refusal too (§7.9.12). */
static void audit_held_request(gds_server *s, refusing *rf, const UA_NodeId *appId,
                               const gds_buf *csr) {
    UA_ByteString req = {csr->len, csr->data}, cert = UA_BYTESTRING_NULL, *issuers = NULL;
    size_t n = 0;
    CHECK(gds_server_set_issuance_allowed(s, appId, false) == GDS_OK);
    int rows = audit_log(rf).rows;
    set_flag(&rf->inserted, false);
    CHECK_EQ_INT(gds_server_sign_request(s, ACTOR, appId, NULL, NULL, &req, 30000, &cert,
                                         &issuers, &n),
                 GDS_EDENIED);
    audit_tail t = audit_log(rf);
    CHECK_EQ_INT(t.rows, rows + 1);
    CHECK(t.type == UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE && !t.status);
    CHECK(!flag(&rf->inserted));
    CHECK(gds_server_set_issuance_allowed(s, appId, true) == GDS_OK);

    hold_job j = {s, rf, appId};
    pthread_t th;
    rows = t.rows;
    set_flag(&rf->keepFromWorker, true);
    if(!CHECK(pthread_create(&th, NULL, hold_stored, &j) == 0))
        return;
    CHECK_EQ_INT(gds_server_sign_request(s, ACTOR, appId, NULL, NULL, &req, 30000, &cert,
                                         &issuers, &n),
                 GDS_EDENIED);
    CHECK(pthread_join(th, NULL) == 0);
    t = audit_log(rf);
    CHECK_EQ_INT(t.rows, rows + 2);
    CHECK(t.prevType == UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE && t.prevStatus);
    CHECK(t.type == UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE && !t.status);
    CHECK(cert.length == 0 && !issuers);
    CHECK(gds_server_set_issuance_allowed(s, appId, true) == GDS_OK);
}

/* gds_server_sign_request: CertificateRequested when the request is
 * accepted, a second one when it is refused afterwards, and
 * CertificateDelivered only for a certificate that went out. */
static void audit_sign_request(gds_server *s, refusing *rf, const UA_NodeId *appId) {
    gds_buf csr = {0}, weak = {0};
    if(!CHECK(make_csr(&csr) == GDS_OK) || !CHECK(make_csr_bits(&weak, 1024) == GDS_OK))
        return;
    audit_held_request(s, rf, appId, &csr);
    UA_ByteString cert = UA_BYTESTRING_NULL, *issuers = NULL;
    size_t n = 0;
    const struct {
        const char *what;
        const gds_buf *csr;
        bool *refuse;
        gds_status want;
        int rows;
        UA_UInt32 type; /* of the last row */
        bool status;
        uint32_t timeoutMs;
    } c[] = {
        {"the request's commit refused", &csr, &rf->refuse, GDS_ENOTLEADER, 0, 0, false, 30000},
        {"the signer refuses", &weak, NULL, GDS_EDENIED, 2,
         UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE, false, 30000},
        /* accepted, and that is all there is to record */
        {"the delivery's commit refused", &csr, &rf->refuseDelivery, GDS_ENOTLEADER, 1,
         UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE, true, 30000},
        {"delivered", &csr, NULL, GDS_OK, 2, UA_GDSID_CERTIFICATEDELIVEREDAUDITEVENTTYPE, true,
         30000},
        /* last: its request stays Received for a later pass of the worker */
        {"the store stops during the wait", &csr, &rf->stopAtIssue, GDS_EREMOTE, 1,
         UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE, true, 2000},
    };
    for(size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        int before = check_failures;
        int rows = audit_log(rf).rows;
        UA_ByteString req = {c[i].csr->len, c[i].csr->data};
        if(c[i].refuse)
            set_flag(c[i].refuse, true);
        CHECK_EQ_INT(gds_server_sign_request(s, ACTOR, appId, NULL, NULL, &req, c[i].timeoutMs,
                                             &cert, &issuers, &n),
                     c[i].want);
        if(c[i].refuse)
            set_flag(c[i].refuse, false);
        if(c[i].refuse == &rf->stopAtIssue) {
            CHECK(flag(&rf->refuse)); /* it did stop */
            set_flag(&rf->refuse, false);
        }
        CHECK((cert.length > 0) == (c[i].want == GDS_OK));
        audit_tail t = audit_log(rf);
        CHECK_EQ_INT(t.rows, rows + c[i].rows);
        if(c[i].rows)
            CHECK(t.type == c[i].type && t.status == c[i].status);
        /* what came before a second record: the request as accepted */
        if(c[i].rows == 2)
            CHECK(t.prevType == UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE && t.prevStatus);
        if(check_failures != before)
            fprintf(stderr, "  ... on %s\n", c[i].what);
        UA_ByteString_clear(&cert);
        UA_Array_delete(issuers, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
        issuers = NULL;
        n = 0;
    }
    gds_buf_free(&csr);
    gds_buf_free(&weak);
}

/* The stored entries of the DefaultApplicationGroup, or nothing. */
static void stored_list(const refusing *rf, gds_buf *data, int64_t *when) {
    gds_status st = gds_store_tl_get(rf->inner, GROUP, data, when);
    CHECK(st == GDS_OK || st == GDS_ENOTFOUND);
}

static bool same_list(const refusing *rf, const gds_buf *was, int64_t whenWas) {
    gds_buf now = {0};
    int64_t when = 0;
    stored_list(rf, &now, &when);
    bool same = when == whenWas && now.len == was->len &&
                (now.len == 0 || memcmp(now.data, was->data, now.len) == 0);
    gds_buf_free(&now);
    return same;
}

/* Open(Write+EraseExisting) and Write the list; its handle. */
static UA_UInt32 open_written(gds_server *s, const UA_ByteString *list) {
    UA_Byte mode = 0x06;
    UA_UInt32 h = 0;
    UA_Variant m = scalar(&mode, UA_TYPES_BYTE);
    node_method open = trust_list(s, TL(OPEN));
    UA_CallMethodResult res = call_node(s, open.object, open.method, &m, 1);
    if(CHECK(res.statusCode == UA_STATUSCODE_GOOD && res.outputArgumentsSize == 1))
        h = *(const UA_UInt32 *)res.outputArguments[0].data;
    UA_CallMethodResult_clear(&res);
    UA_Variant in[2] = {scalar(&h, UA_TYPES_UINT32), scalar(list, UA_TYPES_BYTESTRING)};
    CHECK_EQ_INT(status_of(s, trust_list(s, TL(WRITE)), in, 2), UA_STATUSCODE_GOOD);
    return h;
}

typedef struct {
    gds_server *s;
    bool stop;
} loop;

static void *iterate(void *arg) {
    loop *l = arg;
    while(!flag(&l->stop)) {
        (void)UA_Server_run_iterate(gds_server_ua(l->s), false);
        usleep(10000);
    }
    return NULL;
}

/* gds_server_trust_certificate runs on the server thread. */
static void audit_trust_certificate(gds_server *s, refusing *rf, const UA_ByteString *der) {
    if(!CHECK(UA_Server_run_startup(gds_server_ua(s)) == UA_STATUSCODE_GOOD))
        return;
    loop l = {s, false};
    pthread_t t;
    if(CHECK(pthread_create(&t, NULL, iterate, &l) == 0)) {
        int rows = audit_log(rf).rows, no0 = refused(rf);
        set_flag(&rf->refuse, true);
        CHECK_EQ_INT(gds_server_trust_certificate(s, ACTOR, der, 30000), GDS_ENOTLEADER);
        set_flag(&rf->refuse, false);
        CHECK(refused(rf) > no0);
        CHECK_EQ_INT(audit_log(rf).rows, rows);
        UA_ByteString junk = UA_BYTESTRING("not a certificate");
        CHECK(gds_server_trust_certificate(s, ACTOR, &junk, 30000) == GDS_EINVAL);
        CHECK_EQ_INT(audit_log(rf).rows, rows + 1);
        set_flag(&l.stop, true);
        CHECK(pthread_join(t, NULL) == 0);
    }
    CHECK(UA_Server_run_shutdown(gds_server_ua(s)) == UA_STATUSCODE_GOOD);
}

static void audit_trust_list(gds_server *s, refusing *rf, const UA_ByteString *der) {
    UA_Boolean trusted = true;
    UA_ByteString junk = UA_BYTESTRING("not a certificate");
    UA_Variant add[2] = {scalar(der, UA_TYPES_BYTESTRING), scalar(&trusted, UA_TYPES_BOOLEAN)};
    UA_Variant addBad[2] = {scalar(&junk, UA_TYPES_BYTESTRING), add[1]};
    node_method addCert = trust_list(s, TL(ADDCERTIFICATE));
    gds_buf was = {0};
    int64_t when = 0;

    stored_list(rf, &was, &when);
    refused_commit(s, rf, "AddCertificate", addCert, add, 2);
    CHECK(same_list(rf, &was, when));
    gds_buf_free(&was);
    recorded(s, rf, "not a certificate", addCert, addBad, 2, UA_STATUSCODE_BADCERTIFICATEINVALID);
    recorded(s, rf, "AddCertificate", addCert, add, 2, UA_STATUSCODE_GOOD);

    uint8_t sha[20];
    unsigned int len = 0;
    char hex[41];
    CHECK(EVP_Digest(der->data, der->length, sha, &len, EVP_sha1(), NULL) == 1 && len == 20);
    CHECK(gds_hex(sha, sizeof(sha), hex, sizeof(hex)) == GDS_OK);
    UA_String thumb = UA_STRING(hex), other = UA_STRING("00");
    UA_Variant rem[2] = {scalar(&thumb, UA_TYPES_STRING), add[1]};
    UA_Variant remBad[2] = {scalar(&other, UA_TYPES_STRING), add[1]};
    node_method remCert = trust_list(s, TL(REMOVECERTIFICATE));
    stored_list(rf, &was, &when);
    refused_commit(s, rf, "RemoveCertificate", remCert, rem, 2);
    CHECK(same_list(rf, &was, when));
    recorded(s, rf, "no thumbprint", remCert, remBad, 2, UA_STATUSCODE_BADINVALIDARGUMENT);

    /* Bad_InvalidState that is no refusal of the store keeps its record:
     * the list is open for writing (§7.8.2.6, §7.8.2.7) */
    UA_ByteString none = UA_BYTESTRING_NULL;
    UA_UInt32 writing = open_written(s, &none);
    UA_Variant wv = scalar(&writing, UA_TYPES_UINT32);
    recorded(s, rf, "AddCertificate while open", addCert, add, 2, UA_STATUSCODE_BADINVALIDSTATE);
    recorded(s, rf, "RemoveCertificate while open", remCert, rem, 2,
             UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(status_of(s, trust_list(s, TL(CLOSE)), &wv, 1), UA_STATUSCODE_GOOD);

    UA_TrustListDataType empty;
    UA_TrustListDataType_init(&empty);
    empty.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    UA_ByteString enc = UA_BYTESTRING_NULL;
    CHECK(UA_encodeBinary(&empty, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &enc, NULL) ==
          UA_STATUSCODE_GOOD);
    node_method update = trust_list(s, TL(CLOSEANDUPDATE));
    UA_UInt32 h = open_written(s, &enc);
    UA_Variant hv = scalar(&h, UA_TYPES_UINT32);
    refused_commit(s, rf, "CloseAndUpdate", update, &hv, 1);
    CHECK(same_list(rf, &was, when));
    h = open_written(s, &junk);
    recorded(s, rf, "not a list", update, &hv, 1, UA_STATUSCODE_BADINVALIDARGUMENT);
    UA_ByteString_clear(&enc);
    gds_buf_free(&was);
}

static bool count_rule(void *ctx, const gds_role_rule *r) {
    (void)r;
    ++*(int *)ctx;
    return true;
}

typedef struct {
    int n;
    gds_store_user last;
} stored_users;

static bool copy_user(void *ctx, const gds_store_user *u) {
    stored_users *l = ctx;
    l->n++;
    l->last = *u;
    return true;
}

static void audit_rules(gds_server *s, refusing *rf) {
    UA_IdentityMappingRuleType rule, other;
    UA_IdentityMappingRuleType_init(&rule);
    rule.criteriaType = UA_IDENTITYCRITERIATYPE_USERNAME;
    rule.criteria = UA_STRING("someone");
    other = rule;
    other.criteria = UA_STRING("nobody");
    UA_Variant v = scalar(&rule, UA_TYPES_IDENTITYMAPPINGRULETYPE);
    UA_Variant vo = scalar(&other, UA_TYPES_IDENTITYMAPPINGRULETYPE);
    node_method add = ns0(UA_NS0ID_WELLKNOWNROLE_OPERATOR,
                          UA_NS0ID_WELLKNOWNROLE_OPERATOR_ADDIDENTITY);
    node_method rem = ns0(UA_NS0ID_WELLKNOWNROLE_OPERATOR,
                          UA_NS0ID_WELLKNOWNROLE_OPERATOR_REMOVEIDENTITY);
    int rules = 0;
    refused_commit(s, rf, "AddIdentity", add, &v, 1);
    CHECK(gds_store_rule_scan(rf->inner, count_rule, &rules) == GDS_OK && rules == 0);
    recorded(s, rf, "AddIdentity", add, &v, 1, UA_STATUSCODE_GOOD);
    recorded(s, rf, "the same rule", add, &v, 1, UA_STATUSCODE_BADALREADYEXISTS);
    refused_commit(s, rf, "RemoveIdentity", rem, &v, 1);
    CHECK(gds_store_rule_scan(rf->inner, count_rule, &rules) == GDS_OK && rules == 1);
    recorded(s, rf, "no such rule", rem, &vo, 1, UA_STATUSCODE_BADNOTFOUND);
}

static void audit_users(gds_server *s, refusing *rf, gds_session *admin) {
    UA_String name = UA_STRING("bob"), ghost = UA_STRING("ghost"), pw = UA_STRING(USER_PW),
              pw2 = UA_STRING(USER_PW "-2"), shortPw = UA_STRING("x"), desc = UA_STRING("changed");
    UA_UInt32 config = 0;
    UA_Boolean no = false, yes = true;
    node_method add = ns0(UA_NS0ID_USERMANAGEMENT, UA_NS0ID_USERMANAGEMENT_ADDUSER);
    node_method mod = ns0(UA_NS0ID_USERMANAGEMENT, UA_NS0ID_USERMANAGEMENT_MODIFYUSER);
    node_method rem = ns0(UA_NS0ID_USERMANAGEMENT, UA_NS0ID_USERMANAGEMENT_REMOVEUSER);
    node_method chg = ns0(UA_NS0ID_USERMANAGEMENT, UA_NS0ID_USERMANAGEMENT_CHANGEPASSWORD);
    UA_Variant a[4] = {scalar(&name, UA_TYPES_STRING), scalar(&pw, UA_TYPES_STRING),
                       scalar(&config, UA_TYPES_UINT32), scalar(&desc, UA_TYPES_STRING)};
    UA_Variant aShort[4] = {scalar(&ghost, UA_TYPES_STRING), scalar(&shortPw, UA_TYPES_STRING),
                            a[2], a[3]};
    stored_users u;
    memset(&u, 0, sizeof(u));
    refused_commit(s, rf, "AddUser", add, a, 4);
    CHECK(gds_store_user_scan(rf->inner, copy_user, &u) == GDS_OK && u.n == 0);
    recorded(s, rf, "a short password", add, aShort, 4, UA_STATUSCODE_BADOUTOFRANGE);
    recorded(s, rf, "AddUser", add, a, 4, UA_STATUSCODE_GOOD);
    CHECK(gds_store_user_scan(rf->inner, copy_user, &u) == GDS_OK && u.n == 1);
    const gds_store_user was = u.last;

    UA_Variant m[7] = {a[0], scalar(&no, UA_TYPES_BOOLEAN), a[1], scalar(&no, UA_TYPES_BOOLEAN),
                       a[2], scalar(&yes, UA_TYPES_BOOLEAN), scalar(&pw, UA_TYPES_STRING)};
    refused_commit(s, rf, "ModifyUser", mod, m, 7);
    m[0] = aShort[0];
    recorded(s, rf, "no such user", mod, m, 7, UA_STATUSCODE_BADNOTFOUND);

    /* bob changes his own password */
    static gds_session bob;
    bob.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    bob.token = GDS_TOKEN_USERNAME;
    bob.managedUser = true;
    memcpy(bob.user, "bob", sizeof("bob"));
    UA_Server_setAdminSessionContext(gds_server_ua(s), &bob);
    UA_Variant p[2] = {a[1], scalar(&pw2, UA_TYPES_STRING)};
    UA_Variant pWrong[2] = {p[1], p[0]};
    refused_commit(s, rf, "ChangePassword", chg, p, 2);
    recorded(s, rf, "a wrong password", chg, pWrong, 2, UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    UA_Server_setAdminSessionContext(gds_server_ua(s), admin);

    refused_commit(s, rf, "RemoveUser", rem, a, 1);
    recorded(s, rf, "no such user", rem, aShort, 1, UA_STATUSCODE_BADNOTFOUND);
    u.n = 0;
    CHECK(gds_store_user_scan(rf->inner, copy_user, &u) == GDS_OK && u.n == 1);
    CHECK(strcmp(u.last.credential, was.credential) == 0 &&
          strcmp(u.last.description, was.description) == 0 && u.last.config == was.config);
}

static void test_audit_log(const char *dir, const gds_server_config *base) {
    char db[1024];
    CHECK(gds_path(db, sizeof(db), "%s/audit.db", dir) == GDS_OK);
    (void)unlink(db);
    static refusing rf;
    gds_store_backend be = refusingBackend;
    be.audit_append = rf_audit_append;
    be.audit_scan = rf_audit_scan;
    be.tl_get = rf_tl_get;
    be.tl_put = rf_tl_put;
    be.rule_add = rf_rule_add;
    be.rule_remove = rf_rule_remove;
    be.rule_scan = rf_rule_scan;
    be.user_put = rf_user_put;
    be.user_delete = rf_user_delete;
    be.user_scan = rf_user_scan;
    gds_store *st = NULL;
    if(!CHECK(gds_store_open(db, &rf.inner) == GDS_OK) ||
       !CHECK(gds_store_open_backend(&be, &rf, &st) == GDS_OK))
        return;
    gds_server_config cfg = *base;
    cfg.store = st;
    static gds_session admin;
    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN |
                  GDS_ROLE_SECURITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(admin.user, "admin", sizeof("admin"));
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s) {
        UA_ByteString der = {cfg.ownCert.len, cfg.ownCert.data};
        UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
        UA_NodeId appId = UA_NODEID_NULL;
        audit_directory(s, &rf, &appId);
        audit_requests(s, &rf, &appId);
        audit_sign_request(s, &rf, &appId);
        audit_trust_list(s, &rf, &der);
        audit_rules(s, &rf);
        audit_users(s, &rf, &admin);
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
        audit_trust_certificate(s, &rf, &der);
        UA_NodeId_clear(&appId);
    }
    gds_server_delete(s);
    gds_store_close(st);
    gds_store_close(rf.inner);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    test_open_backend();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "slot-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    static refusing rf;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &rf.inner) == GDS_OK) ||
       !CHECK(gds_store_open_backend(&refusingBackend, &rf, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD))
        return CHECK_DONE();

    static gds_users users;
    gds_server_config cfg = {0};
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS store slot test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    static gds_session admin;
    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s) {
        UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
        UA_NodeId appId = UA_NODEID_NULL;
        if(register_app(s, &rf, &appId)) {
            test_signing(s, &rf, &appId);
            test_standby_directory(s, &rf, &appId);
        }
        UA_NodeId_clear(&appId);
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    }
    gds_server_delete(s);
    gds_store_close(st);
    gds_store_close(rf.inner);
    test_audit_log(argv[1], &cfg);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_ca_close(ca);
    return CHECK_DONE();
}
