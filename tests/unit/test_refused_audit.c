/* OpenGDS unit test: the audit events of refused requests (gds_refused.c).
 *
 * Over real sessions: a session without rights calls StartSigningRequest,
 * StartNewKeyPairRequest and StartRequest (OPC 10000-12 §7.9.3, §7.9.4,
 * §8.5.9) and each call leaves its event, live, in the audit log and in
 * HistoryRead; the limits per session and for the server, on a clock of the
 * test; callers with the right, who are recorded as before; long arguments;
 * a refusal by the embedder's may_manage hook; the count at the stop.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "common/ids.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:refused-audit"
#define APP_URI TEST_URI ":app"
#define CLIENT_URI TEST_URI ":client"
#define SERVICE "broker"
#define SERVICE_URI TEST_URI ":broker"
#define PASSWORD "refused-audit-pw-for-the-test"
#define KEY_PASSWORD "the-private-key-password"

#define CERT_EVENT UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE
#define KC_EVENT UA_GDSID_KEYCREDENTIALREQUESTEDAUDITEVENTTYPE
#define COUNT_EVENT UA_NS0ID_AUDITEVENTTYPE

#define MINUTE (60 * UA_DATETIME_SEC)
#define LONG_LEN 60000u
#define ROW_LIMIT 6144u /* what one refused call may add to the log */

static int64_t fakeNow = 1000 * MINUTE;

static UA_DateTime fake_clock(void) {
    return __atomic_load_n(&fakeNow, __ATOMIC_SEQ_CST);
}

static void pass_minutes(int64_t n) {
    (void)__atomic_add_fetch(&fakeNow, n * MINUTE, __ATOMIC_SEQ_CST);
}

static UA_UInt16 NS;
static UA_ByteString serverCert, clientCert, clientKey;
static char url[64];
static char certText[80]; /* "sha256:<64 hex>" of clientCert, made here */
static UA_Guid app;

/* ---- the audit log ---- */

#define MAX_ROWS 256
#define MSG_MAX 256

typedef struct {
    UA_UInt32 type;
    bool status, password; /* password: the key password is in the body */
    size_t len;
    char message[MSG_MAX], user[80];
    size_t nArgs, notes; /* InputArguments, and those that are a note */
} row;

static row rows[MAX_ROWS];
static size_t nRows;
static int64_t mark; /* the last row seen */

static void text_of(const UA_Variant *v, char *out, size_t len) {
    out[0] = '\0';
    if(!UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING]))
        return;
    const UA_String *s = v->data;
    size_t n = s->length < len - 1 ? s->length : len - 1;
    if(n)
        memcpy(out, s->data, n);
    out[n] = '\0';
}

static bool holds(const UA_ByteString *body, const char *text) {
    size_t n = strlen(text);
    for(size_t i = 0; i + n <= body->length; i++)
        if(memcmp(body->data + i, text, n) == 0)
            return true;
    return false;
}

static void args_of(const UA_Variant *v, row *r) {
    if(v->type != &UA_TYPES[UA_TYPES_VARIANT])
        return;
    r->nArgs = v->arrayLength;
    const UA_Variant *a = v->data;
    for(size_t i = 0; i < v->arrayLength; i++) {
        char t[16];
        text_of(&a[i], t, sizeof(t));
        r->notes += strncmp(t, "[shortened: ", 12) == 0;
    }
}

/* The record's body (gds_audit.c): type, source, severity, message, status,
 * ServerId, ClientUserId, field names, field values. */
static bool take_row(void *ctx, const gds_audit_row *g) {
    (void)ctx;
    mark = g->seq;
    UA_ByteString body = {g->body.len, g->body.data};
    UA_Variant v;
    if(!CHECK(UA_decodeBinary(&body, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) ==
              UA_STATUSCODE_GOOD))
        return false;
    const UA_Variant *item = v.data;
    if(CHECK(v.arrayLength == 9) &&
       CHECK(UA_Variant_hasScalarType(&item[0], &UA_TYPES[UA_TYPES_EXPANDEDNODEID]))) {
        UA_UInt32 type = ((const UA_ExpandedNodeId *)item[0].data)->nodeId.identifier.numeric;
        if((type == CERT_EVENT || type == KC_EVENT || type == COUNT_EVENT) &&
           CHECK(nRows < MAX_ROWS)) {
            row *r = &rows[nRows++];
            memset(r, 0, sizeof(*r));
            r->type = type;
            r->len = body.length;
            r->password = holds(&body, KEY_PASSWORD);
            r->status = UA_Variant_hasScalarType(&item[4], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
                        *(const UA_Boolean *)item[4].data;
            text_of(&item[3], r->message, sizeof(r->message));
            text_of(&item[6], r->user, sizeof(r->user));
            const UA_String *names = item[7].data;
            const UA_Variant *values = item[8].data;
            for(size_t i = 0; i < item[7].arrayLength; i++) {
                const char *want = "#InputArguments";
                size_t n = strlen(want);
                if(names[i].length >= n &&
                   memcmp(names[i].data + names[i].length - n, want, n) == 0)
                    args_of(&values[i], r);
            }
        }
    }
    UA_Variant_clear(&v);
    return true;
}

/* The rows since the last call. s is NULL when no server has the store. */
static size_t new_rows(gds_server *s, gds_store *st) {
    nRows = 0;
    if(s)
        gds_lock(s);
    CHECK(gds_store_audit_scan(st, mark + 1, take_row, NULL) == GDS_OK);
    if(s)
        gds_unlock(s);
    return nRows;
}

static size_t rows_of(UA_UInt32 type) {
    size_t n = 0;
    for(size_t i = 0; i < nRows; i++)
        n += rows[i].type == type;
    return n;
}

static bool has(const row *r, const char *text) {
    bool ok = strstr(r->message, text) != NULL;
    if(!ok)
        fprintf(stderr, "Message \"%s\" lacks \"%s\"\n", r->message, text);
    return ok;
}

/* ---- the watcher ---- */

#define MAX_SEEN 64

static struct {
    size_t n;
    UA_UInt32 type[MAX_SEEN];
    bool failed[MAX_SEEN];
} seen;

static const struct {
    const char *name;
    UA_UInt32 type;
} FIELDS[] = {{"EventType", UA_NS0ID_BASEEVENTTYPE}, {"Status", UA_NS0ID_AUDITEVENTTYPE}};
#define N_FIELDS 2

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap fields) {
    (void)c, (void)subId, (void)subCtx, (void)monId, (void)monCtx;
    const UA_Variant *t = &fields.map[0].value, *st = &fields.map[1].value;
    if(seen.n == MAX_SEEN || fields.mapSize != N_FIELDS ||
       !UA_Variant_hasScalarType(t, &UA_TYPES[UA_TYPES_NODEID]))
        return;
    UA_UInt32 type = ((const UA_NodeId *)t->data)->identifier.numeric;
    if(type != CERT_EVENT && type != KC_EVENT)
        return;
    seen.type[seen.n] = type;
    seen.failed[seen.n] = UA_Variant_hasScalarType(st, &UA_TYPES[UA_TYPES_BOOLEAN]) &&
                          !*(const UA_Boolean *)st->data;
    seen.n++;
}

static void filter_of(UA_SimpleAttributeOperand *sel, UA_QualifiedName *names,
                      UA_EventFilter *filter) {
    for(size_t i = 0; i < N_FIELDS; i++) {
        names[i] = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)FIELDS[i].name);
        UA_SimpleAttributeOperand_init(&sel[i]);
        sel[i].typeDefinitionId = UA_NODEID_NUMERIC(0, FIELDS[i].type);
        sel[i].browsePath = &names[i];
        sel[i].browsePathSize = 1;
        sel[i].attributeId = UA_ATTRIBUTEID_VALUE;
    }
    UA_EventFilter_init(filter);
    filter->selectClauses = sel;
    filter->selectClausesSize = N_FIELDS;
}

static UA_StatusCode subscribe(UA_Client *c) {
    UA_CreateSubscriptionRequest req = UA_CreateSubscriptionRequest_default();
    req.requestedPublishingInterval = 20.0;
    UA_CreateSubscriptionResponse sr = UA_Client_Subscriptions_create(c, req, NULL, NULL, NULL);
    UA_StatusCode r = sr.responseHeader.serviceResult;
    UA_UInt32 sub = sr.subscriptionId;
    UA_CreateSubscriptionResponse_clear(&sr);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_SimpleAttributeOperand sel[N_FIELDS];
    UA_QualifiedName names[N_FIELDS];
    UA_EventFilter filter;
    filter_of(sel, names, &filter);
    UA_MonitoredItemCreateRequest item =
        UA_MonitoredItemCreateRequest_default(UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER));
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    item.requestedParameters.queueSize = MAX_SEEN;
    UA_ExtensionObject_setValue(&item.requestedParameters.filter, &filter,
                                &UA_TYPES[UA_TYPES_EVENTFILTER]);
    UA_MonitoredItemCreateResult mr = UA_Client_MonitoredItems_createEvent(
        c, sub, UA_TIMESTAMPSTORETURN_BOTH, item, NULL, on_event, NULL);
    r = mr.statusCode;
    UA_MonitoredItemCreateResult_clear(&mr);
    return r;
}

/* Until there are `want` events, then long enough for anything more. */
static void wait_seen(UA_Client *c, size_t want) {
    for(int i = 0; i < 300 && seen.n < want; i++)
        (void)UA_Client_run_iterate(c, 10);
    for(int i = 0; i < 20; i++)
        (void)UA_Client_run_iterate(c, 10);
}

#ifdef UA_ENABLE_HISTORIZING
/* The refused requests in HistoryRead: how many of each type, all failed. */
static void check_history(UA_Client *c, size_t certs, size_t kcs) {
    UA_SimpleAttributeOperand sel[N_FIELDS];
    UA_QualifiedName names[N_FIELDS];
    UA_ReadEventDetails det;
    UA_ReadEventDetails_init(&det);
    filter_of(sel, names, &det.filter);
    det.startTime = UA_DateTime_now() - 3600 * UA_DATETIME_SEC;
    det.endTime = UA_DateTime_now() + 3600 * UA_DATETIME_SEC;
    UA_HistoryReadValueId id;
    UA_HistoryReadValueId_init(&id);
    id.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    UA_HistoryReadRequest req;
    UA_HistoryReadRequest_init(&req);
    UA_ExtensionObject_setValue(&req.historyReadDetails, &det,
                                &UA_TYPES[UA_TYPES_READEVENTDETAILS]);
    req.timestampsToReturn = UA_TIMESTAMPSTORETURN_NEITHER;
    req.nodesToRead = &id;
    req.nodesToReadSize = 1;
    UA_HistoryReadResponse res = UA_Client_Service_historyRead(c, req);
    size_t nc = 0, nk = 0;
    if(CHECK(res.responseHeader.serviceResult == UA_STATUSCODE_GOOD && res.resultsSize == 1 &&
             res.results[0].historyData.content.decoded.type == &UA_TYPES[UA_TYPES_HISTORYEVENT])) {
        const UA_HistoryEvent *he = res.results[0].historyData.content.decoded.data;
        for(size_t i = 0; i < he->eventsSize; i++) {
            const UA_Variant *f = he->events[i].eventFields;
            if(he->events[i].eventFieldsSize != N_FIELDS ||
               !UA_Variant_hasScalarType(&f[0], &UA_TYPES[UA_TYPES_NODEID]))
                continue;
            UA_UInt32 type = ((const UA_NodeId *)f[0].data)->identifier.numeric;
            if(type != CERT_EVENT && type != KC_EVENT)
                continue;
            nc += type == CERT_EVENT;
            nk += type == KC_EVENT;
            CHECK(UA_Variant_hasScalarType(&f[1], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
                  !*(const UA_Boolean *)f[1].data);
        }
    }
    CHECK_EQ_INT(nc, certs);
    CHECK_EQ_INT(nk, kcs);
    UA_HistoryReadResponse_clear(&res);
}
#endif

/* ---- clients ---- */

static UA_Client *connect_as(const char *user) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    UA_Client *c = NULL;
    if(UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, clientCert, clientKey, &serverCert, 1, NULL,
                                            0) == UA_STATUSCODE_GOOD) {
        cfg.timeout = CLIENT_TIMEOUT_MS;
        cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri =
            UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
        c = UA_Client_newWithConfig(&cfg);
    }
    if(!c)
        UA_ClientConfig_clear(&cfg);
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    for(int i = 0; c && i < 50 && r != UA_STATUSCODE_GOOD; i++) {
        r = user ? UA_Client_connectUsername(c, url, user, PASSWORD) : UA_Client_connect(c, url);
        if(r != UA_STATUSCODE_GOOD)
            usleep(100000);
    }
    if(c && !CHECK_EQ_INT(r, UA_STATUSCODE_GOOD)) {
        UA_Client_delete(c);
        c = NULL;
    }
    return c;
}

static void disconnect(UA_Client *c) {
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

static UA_StatusCode call(UA_Client *c, UA_NodeId obj, UA_UInt32 method, UA_Variant *in,
                          size_t n) {
    size_t nOut = 0;
    UA_Variant *o = NULL;
    UA_StatusCode r = UA_Client_call(c, obj, UA_NODEID_NUMERIC(NS, method), n, in, &nOut, &o);
    UA_Array_delete(o, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static gds_buf csr;

static UA_StatusCode signing_with(UA_Client *c, UA_NodeId appId, UA_ByteString request) {
    UA_NodeId group = UA_NODEID_NUMERIC(
        NS, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId type = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &request, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return call(c, UA_NODEID_NUMERIC(NS, UA_GDSID_DIRECTORY),
                UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4);
}

static UA_StatusCode signing(UA_Client *c) {
    UA_ByteString request = {csr.len, csr.data};
    return signing_with(c, UA_NODEID_GUID(NS, app), request);
}

static UA_StatusCode keypair_with(UA_Client *c, UA_NodeId appId, UA_NodeId group,
                                  UA_String subject, UA_String format) {
    UA_NodeId type = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_String domain = UA_STRING("localhost"), password = UA_STRING(KEY_PASSWORD);
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], &appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[4], &domain, 1, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[5], &format, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[6], &password, &UA_TYPES[UA_TYPES_STRING]);
    return call(c, UA_NODEID_NUMERIC(NS, UA_GDSID_DIRECTORY),
                UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, in, 7);
}

static UA_StatusCode keypair(UA_Client *c) {
    return keypair_with(c, UA_NODEID_GUID(NS, app),
                        UA_NODEID_NUMERIC(
                            NS, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP),
                        UA_STRING("CN=refused"), UA_STRING("PEM"));
}

static UA_StatusCode keycred_with(UA_Client *c, UA_String uri, UA_ByteString key,
                                  UA_String policy) {
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &uri, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &key, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[2], &policy, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[3], NULL, 0, &UA_TYPES[UA_TYPES_NODEID]);
    return call(c, UA_NODEID_STRING(NS, "KeyCredentialManagement/" SERVICE),
                UA_GDSID_KEYCREDENTIALSERVICETYPE_STARTREQUEST, in, 4);
}

static UA_StatusCode keycred(UA_Client *c) {
    return keycred_with(c, UA_STRING(APP_URI), UA_BYTESTRING_NULL, UA_STRING_NULL);
}

/* n refused StartSigningRequests: every one gets the same answer. */
static void refuse(UA_Client *c, size_t n) {
    size_t denied = 0;
    for(size_t i = 0; i < n; i++)
        denied += signing(c) == UA_STATUSCODE_BADUSERACCESSDENIED;
    CHECK_EQ_INT(denied, n);
}

/* ---- the cases ---- */

static bool is_refusal(const row *r, const char *user, const char *status) {
    bool ok = CHECK(!r->status);
    ok &= CHECK(strcmp(r->user, user) == 0);
    ok &= CHECK(strncmp(r->message, status, strlen(status)) == 0);
    ok &= CHECK(has(r, "; certificate "));
    ok &= CHECK(has(r, certText));
    return ok;
}

/* One event and one row for each refused call. */
static void test_each(gds_server *s, gds_store *st, UA_Client *watch, UA_Client *anon,
                      UA_Client *obs) {
    (void)new_rows(s, st);
    seen.n = 0;
    UA_StatusCode denied = UA_STATUSCODE_BADUSERACCESSDENIED;
    CHECK_EQ_INT(signing(anon), denied);
    CHECK_EQ_INT(keypair(anon), denied);
    CHECK_EQ_INT(keycred(anon), denied);
    CHECK_EQ_INT(signing(obs), denied);
    CHECK_EQ_INT(keypair(obs), denied);
    CHECK_EQ_INT(keycred(obs), denied);
    if(CHECK_EQ_INT(new_rows(s, st), 6)) {
        static const UA_UInt32 type[] = {CERT_EVENT, CERT_EVENT, KC_EVENT};
        static const size_t args[] = {4, 6, 4};
        for(size_t i = 0; i < 6; i++) {
            CHECK_EQ_INT(rows[i].type, type[i % 3]);
            CHECK_EQ_INT(rows[i].nArgs, args[i % 3]);
            CHECK_EQ_INT(rows[i].notes, 0);
            CHECK(!rows[i].password);
            is_refusal(&rows[i], i < 3 ? "" : "obs", "BadUserAccessDenied");
        }
    }
    wait_seen(watch, 6);
    if(CHECK_EQ_INT(seen.n, 6))
        for(size_t i = 0; i < 6; i++)
            CHECK(seen.failed[i]);
#ifdef UA_ENABLE_HISTORIZING
    check_history(watch, 4, 2);
#endif
}

/* 10 in a session, one more a minute; the count of the others. */
static void test_session_limit(gds_server *s, gds_store *st, UA_Client *ca) {
    pass_minutes(60);
    UA_Client *c = connect_as("obs");
    if(!c)
        return;
    (void)new_rows(s, st);
    refuse(c, 200);
    CHECK_EQ_INT(new_rows(s, st), 10);
    CHECK_EQ_INT(rows_of(CERT_EVENT), 10);

    pass_minutes(1);
    refuse(c, 2);
    if(CHECK_EQ_INT(new_rows(s, st), 1))
        CHECK(has(&rows[0], "; 190 refused requests before this one were not recorded"));

    /* a caller with the right is recorded as before, with the limit used up,
     * after the count of what was left out; also when the call fails */
    CHECK_EQ_INT(signing(ca), UA_STATUSCODE_GOOD);
    if(CHECK_EQ_INT(new_rows(s, st), 2)) {
        CHECK_EQ_INT(rows[0].type, COUNT_EVENT);
        CHECK(!rows[0].status);
        CHECK(strcmp(rows[0].message, "1 refused request was not recorded") == 0);
        CHECK_EQ_INT(rows[1].type, CERT_EVENT);
        CHECK(rows[1].status);
    }
    UA_Guid unknown = app;
    unknown.data1 ^= 1u;
    UA_ByteString request = {csr.len, csr.data};
    for(int i = 0; i < 12; i++)
        CHECK_EQ_INT(signing_with(ca, UA_NODEID_GUID(NS, unknown), request),
                     UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(new_rows(s, st), 12);

    /* failures of a caller without the right are under the limit too */
    CHECK_EQ_INT(signing_with(c, UA_NODEID_GUID(NS, unknown), request),
                 UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(keycred_with(c, UA_STRING(APP_URI), UA_BYTESTRING_NULL,
                              UA_STRING("urn:policy-without-a-key")),
                 UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(new_rows(s, st), 0);
    pass_minutes(2);
    CHECK_EQ_INT(signing_with(c, UA_NODEID_GUID(NS, unknown), request),
                 UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(keycred_with(c, UA_STRING(APP_URI), UA_BYTESTRING_NULL,
                              UA_STRING("urn:policy-without-a-key")),
                 UA_STATUSCODE_BADINVALIDARGUMENT);
    if(CHECK_EQ_INT(new_rows(s, st), 2)) {
        is_refusal(&rows[0], "obs", "BadNotFound");
        CHECK(has(&rows[0], "; 2 refused requests before this one were not recorded"));
        is_refusal(&rows[1], "obs", "BadInvalidArgument");
    }
    disconnect(c);
}

/* 100 for all sessions together, ten more a minute. */
#define N_SESSIONS 30

static void test_server_limit(gds_server *s, gds_store *st) {
    pass_minutes(60);
    UA_Client *c[N_SESSIONS];
    bool ok = true;
    for(size_t i = 0; i < N_SESSIONS; i++) {
        c[i] = connect_as(NULL);
        ok = ok && c[i];
    }
    (void)new_rows(s, st);
    if(CHECK(ok)) {
        for(size_t i = 0; i < N_SESSIONS; i++)
            refuse(c[i], 10);
        CHECK_EQ_INT(new_rows(s, st), 100);
        pass_minutes(1);
        for(size_t i = 10; i < N_SESSIONS; i++)
            refuse(c[i], 1);
        if(CHECK_EQ_INT(new_rows(s, st), 10))
            CHECK(has(&rows[0], "; 200 refused requests before this one were not recorded"));
    }
    for(size_t i = 0; i < N_SESSIONS; i++)
        disconnect(c[i]);
}

/* A refused call adds no more than about 6 KiB, whatever the caller sends. */
static void test_long_arguments(gds_server *s, gds_store *st, UA_Client *anon) {
    static char text[LONG_LEN + 1];
    static UA_Byte bytes[LONG_LEN];
    memset(text, 'x', LONG_LEN);
    memset(bytes, 'y', sizeof(bytes));
    pass_minutes(60);
    UA_String longText = UA_STRING(text);
    UA_ByteString longBytes = {sizeof(bytes), bytes}, request = {csr.len, csr.data};
    UA_NodeId longId = UA_NODEID_STRING(NS, text);
    (void)new_rows(s, st); /* and the count that test_server_limit left */

    CHECK(signing_with(anon, UA_NODEID_GUID(NS, app), longBytes) != UA_STATUSCODE_GOOD);
    CHECK(signing_with(anon, longId, request) != UA_STATUSCODE_GOOD);
    CHECK(keypair_with(anon, longId, longId, longText, longText) != UA_STATUSCODE_GOOD);
    CHECK(keycred_with(anon, longText, longBytes, longText) != UA_STATUSCODE_GOOD);
    static const size_t notes[] = {1, 1, 4, 3};
    size_t n = new_rows(s, st), first = n && rows[0].type == COUNT_EVENT ? 1 : 0;
    if(CHECK_EQ_INT(n - first, 4))
        for(size_t i = 0; i < 4; i++) {
            const row *r = &rows[first + i];
            CHECK_EQ_INT(r->notes, notes[i]);
            CHECK(!r->password);
            CHECK(has(r, certText));
            if(!CHECK(r->len <= ROW_LIMIT))
                fprintf(stderr, "row of %zu bytes\n", r->len);
        }

    /* up to 4 KiB in all they are kept as sent, and the row is still small */
    UA_ByteString under = {3900, bytes}, over = {4200, bytes};
    CHECK(signing_with(anon, UA_NODEID_GUID(NS, app), under) != UA_STATUSCODE_GOOD);
    CHECK(signing_with(anon, UA_NODEID_GUID(NS, app), over) != UA_STATUSCODE_GOOD);
    if(CHECK_EQ_INT(new_rows(s, st), 2)) {
        CHECK_EQ_INT(rows[0].notes, 0);
        CHECK(rows[0].len > 4096 && rows[0].len <= ROW_LIMIT);
        CHECK_EQ_INT(rows[1].notes, 1);
    }

    /* arguments that are each too short to be shortened stay as sent */
    static char some[301];
    memset(some, 'z', sizeof(some) - 1);
    UA_NodeId someId = UA_NODEID_STRING(NS, some);
    CHECK(keypair_with(anon, someId, someId, UA_STRING(some), UA_STRING(some)) !=
          UA_STATUSCODE_GOOD);
    if(CHECK_EQ_INT(new_rows(s, st), 1)) {
        CHECK_EQ_INT(rows[0].notes, 0);
        CHECK(rows[0].len <= ROW_LIMIT);
    }
}

/* The embedder's may_manage hook refuses: the method does not run again,
 * and the call has its event all the same. */
static bool no_rights(void *ctx, const gds_caller *c, const UA_NodeId *a) {
    (void)ctx, (void)c, (void)a;
    return false;
}

static void test_hook(gds_server *s, gds_store *st, UA_Client *anon) {
    (void)new_rows(s, st);
    CHECK_EQ_INT(signing(anon), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(keypair(anon), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(keycred(anon), UA_STATUSCODE_BADUSERACCESSDENIED);
    if(CHECK_EQ_INT(new_rows(s, st), 3)) {
        CHECK_EQ_INT(rows[0].type, CERT_EVENT);
        CHECK_EQ_INT(rows[1].type, CERT_EVENT);
        CHECK_EQ_INT(rows[2].type, KC_EVENT);
        for(size_t i = 0; i < 3; i++)
            is_refusal(&rows[i], "", "BadUserAccessDenied");
        CHECK_EQ_INT(rows[1].nArgs, 6);
        CHECK(!rows[1].password);
    }
}

/* ---- the server ---- */

static UA_Boolean running = true;
static gds_status runResult = GDS_EIO;

static void *loop_main(void *arg) {
    runResult = gds_server_run(arg, &running);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

/* phase 0: the library's answers and the limits; 1: the may_manage hook */
static void run_phase(const gds_server_config *cfg, gds_store *st, int phase) {
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return;
    NS = s->ns;
    gds_refused_audit_clock(s, fake_clock);
    if(phase == 1)
        CHECK(gds_server_set_application_rights_hook(s, no_rights, NULL) == GDS_OK);
    running = true;
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, s) == 0))
        return;
    UA_Client *anon = connect_as(NULL);
    if(anon && phase == 0) {
        UA_Client *watch = connect_as("secadm");
        UA_Client *obs = connect_as("obs");
        UA_Client *ca = connect_as("ca");
        if(watch && obs && ca && CHECK_EQ_INT(subscribe(watch), UA_STATUSCODE_GOOD)) {
            test_each(s, st, watch, anon, obs);
            test_session_limit(s, st, ca);
            test_server_limit(s, st);
            test_long_arguments(s, st, anon);
            /* left out, and nothing comes after them: the stop writes it */
            pass_minutes(60);
            refuse(anon, 13);
            (void)new_rows(s, st);
        }
        disconnect(watch);
        disconnect(obs);
        disconnect(ca);
    } else if(anon) {
        test_hook(s, st, anon);
    }
    disconnect(anon);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
    CHECK_EQ_INT(runResult, GDS_OK);
    gds_server_delete(s);
    if(phase == 0 && CHECK_EQ_INT(new_rows(NULL, st), 1)) {
        CHECK_EQ_INT(rows[0].type, COUNT_EVENT);
        CHECK(strcmp(rows[0].message, "3 refused requests were not recorded") == 0);
    }
    int64_t total = 0, bad = 0;
    CHECK(gds_store_audit_verify(st, &total, &bad) == GDS_OK);
    CHECK(total > 0);
}

static bool write_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], text[1024];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(text, sizeof(text),
                     "secadm SecurityAdmin %s\nobs Observer %s\n"
                     "ca CertificateAuthorityAdmin %s\n",
                     cred, cred, cred);
    return CHECK(n > 0 && (size_t)n < sizeof(text)) &&
           CHECK(gds_file_write_atomic(path, text, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

/* One application, registered by a server that serves nobody. */
static bool prepare(const gds_server_config *cfg) {
    static gds_session admin;
    admin.roles = GDS_ROLE_DISCOVERY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return false;
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Refused audit app");
    UA_String disc = UA_STRING("opc.tcp://localhost:4840");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(APP_URI);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY);
    req.methodId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION);
    req.inputArguments = &in;
    req.inputArgumentsSize = 1;
    UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(s), &req);
    bool ok = CHECK(res.statusCode == UA_STATUSCODE_GOOD && res.outputArgumentsSize == 1 &&
                    UA_Variant_hasScalarType(&res.outputArguments[0],
                                             &UA_TYPES[UA_TYPES_NODEID]));
    if(ok)
        app = ((const UA_NodeId *)res.outputArguments[0].data)->identifier.guid;
    UA_CallMethodResult_clear(&res);
    UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    gds_server_delete(s);
    return ok;
}

/* "sha256:<hex>" of a certificate, not with the code under test */
static bool fingerprint(const UA_ByteString *der, char *out, size_t len) {
    unsigned char h[32];
    unsigned int n = 0;
    if(EVP_Digest(der->data, der->length, h, &n, EVP_sha256(), NULL) != 1 || n != 32 || len < 72)
        return false;
    memcpy(out, "sha256:", 8);
    for(size_t i = 0; i < 32; i++)
        (void)snprintf(out + 7 + 2 * i, len - 7 - 2 * i, "%02X", h[i]);
    return true;
}

static bool make_cert(const char *cn, const char *uri, UA_ByteString *cert, UA_ByteString *key) {
    char sanUri[128];
    (void)snprintf(sanUri, sizeof(sanUri), "URI:%s", uri);
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn)};
    UA_String san[] = {UA_STRING(sanUri), UA_STRING_STATIC("DNS:localhost")};
    return CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                      NULL, key, cert) == UA_STATUSCODE_GOOD);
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

    static uint8_t pw[] = "refused-audit-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString key = UA_BYTESTRING_NULL;
    static gds_users users;
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) || !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !make_cert("CN=OpenGDS refused audit test", TEST_URI, &serverCert, &key) ||
       !make_cert("CN=a client of its own making", CLIENT_URI, &clientCert, &clientKey) ||
       !CHECK(fingerprint(&clientCert, certText, sizeof(certText))) ||
       !CHECK(csr_rsa(APP_URI, &csr) == GDS_OK) || !write_users(argv[1], &users))
        return CHECK_DONE();

    UA_UInt16 port = (UA_UInt16)(4500 + getpid() % 100);
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    static const char *const prof[] = {"http://opcfoundation.org/UA-Profile/Transport/mqtt"};
    static const gds_keycred_service svc[] = {{SERVICE, SERVICE_URI, prof, 1}};
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS refused audit test";
    cfg.ownCert = (gds_buf){serverCert.data, serverCert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_MANUAL;
    cfg.keyCredServices = svc;
    cfg.keyCredServicesSize = 1;

    if(prepare(&cfg)) {
        run_phase(&cfg, st, 0);
        run_phase(&cfg, st, 1);
    }

    gds_buf_free(&csr);
    gds_store_close(st);
    UA_ByteString_clear(&serverCert);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&clientCert);
    UA_ByteString_clear(&clientKey);
    gds_ca_close(ca);
    return CHECK_DONE();
}
