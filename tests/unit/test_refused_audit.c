/* OpenGDS unit test: the audit events of refused requests (gds_refused.c).
 *
 * Over real sessions: a session without rights calls StartSigningRequest,
 * StartNewKeyPairRequest and StartRequest (OPC 10000-12 §7.9.3, §7.9.4,
 * §8.5.9) and each call leaves its event, live, in the audit log and in
 * HistoryRead; the limits per session and for the server, on a clock of the
 * test; callers with the right, who are recorded as before; long arguments;
 * every field of a refused request's event and who receives it; a refusal by
 * the embedder's may_manage hook, also of a call that was cancelled; a Sign
 * channel; the count at the stop, also on a standby.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>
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
#define METHOD_EVENT UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE

#define MINUTE (60 * UA_DATETIME_SEC)
#define LONG_LEN 60000u
#define ROW_LIMIT 6144u /* what one refused call may add to the log */
#define GDS_NS_URI "http://opcfoundation.org/UA/GDS/"
#define POLICY "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

static int64_t fakeNow = 1000 * MINUTE;

static UA_DateTime fake_clock(void) {
    return __atomic_load_n(&fakeNow, __ATOMIC_SEQ_CST);
}

static void pass_minutes(int64_t n) {
    (void)__atomic_add_fetch(&fakeNow, n * MINUTE, __ATOMIC_SEQ_CST);
}

static UA_UInt16 NS;
static UA_ByteString serverCert, clientCert, clientKey;
static UA_ByteString appCert, appKey; /* of APP_URI, issued by the GDS CA */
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
    UA_Variant body;     /* the whole record, decoded */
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
        bool kept = false;
        if((type == CERT_EVENT || type == KC_EVENT || type == COUNT_EVENT ||
            type == METHOD_EVENT) &&
           CHECK(nRows < MAX_ROWS)) {
            kept = true;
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
            r->body = v; /* moved */
        }
        if(kept)
            return true;
    }
    UA_Variant_clear(&v);
    return true;
}

static void rows_clear(void) {
    for(size_t i = 0; i < nRows; i++)
        UA_Variant_clear(&rows[i].body);
    nRows = 0;
}

/* The record's field of this BrowseName, whatever its namespace */
static const UA_Variant *field_of(const row *r, const char *name) {
    const UA_Variant *item = r->body.data;
    const UA_String *names = item[7].data;
    const UA_Variant *values = item[8].data;
    size_t n = strlen(name);
    for(size_t i = 0; i < item[7].arrayLength; i++)
        if(names[i].length > n && names[i].data[names[i].length - n - 1] == '#' &&
           memcmp(names[i].data + names[i].length - n, name, n) == 0)
            return &values[i];
    return NULL;
}

/* The rows since the last call. s is NULL when no server has the store. */
static size_t new_rows(gds_server *s, gds_store *st) {
    rows_clear();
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

/* ---- watchers ---- */

#define MAX_SEEN 64

enum {
    F_TYPE,
    F_STATUS,
    F_USER,
    F_MESSAGE,
    F_METHOD,
    F_ARGS,
    F_GROUP,
    F_CERT_TYPE,
    F_RESOURCE,
    N_FIELDS
};
#define N_HISTORY (F_STATUS + 1)

/* The events of the three Methods that a session received, in order */
typedef struct {
    size_t n;
    UA_Variant f[MAX_SEEN][N_FIELDS];
} watcher;

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap fields) {
    (void)c, (void)subId, (void)subCtx, (void)monId;
    watcher *w = monCtx;
    const UA_Variant *t = &fields.map[F_TYPE].value;
    if(w->n == MAX_SEEN || fields.mapSize != N_FIELDS ||
       !UA_Variant_hasScalarType(t, &UA_TYPES[UA_TYPES_NODEID]))
        return;
    UA_UInt32 type = ((const UA_NodeId *)t->data)->identifier.numeric;
    if(type != CERT_EVENT && type != KC_EVENT && type != METHOD_EVENT)
        return;
    for(size_t i = 0; i < N_FIELDS; i++)
        CHECK(UA_Variant_copy(&fields.map[i].value, &w->f[w->n][i]) == UA_STATUSCODE_GOOD);
    w->n++;
}

static void watcher_clear(watcher *w) {
    for(size_t e = 0; e < w->n; e++)
        for(size_t i = 0; i < N_FIELDS; i++)
            UA_Variant_clear(&w->f[e][i]);
    w->n = 0;
}

/* The first n of the fields of the events */
static void filter_of(UA_SimpleAttributeOperand *sel, UA_QualifiedName *names,
                      UA_EventFilter *filter, size_t n) {
    /* a field: its BrowseName and the type that declares it */
    const struct {
        const char *name;
        UA_UInt32 type;
        UA_UInt16 nameNs, typeNs;
    } fields[N_FIELDS] = {
        {"EventType", UA_NS0ID_BASEEVENTTYPE, 0, 0},
        {"Status", UA_NS0ID_AUDITEVENTTYPE, 0, 0},
        {"ClientUserId", UA_NS0ID_AUDITEVENTTYPE, 0, 0},
        {"Message", UA_NS0ID_BASEEVENTTYPE, 0, 0},
        {"MethodId", UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE, 0, 0},
        {"InputArguments", UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE, 0, 0},
        {"CertificateGroup", CERT_EVENT, NS, NS},
        {"CertificateType", CERT_EVENT, NS, NS},
        {"ResourceUri", UA_NS0ID_KEYCREDENTIALAUDITEVENTTYPE, 0, 0},
    };
    for(size_t i = 0; i < n; i++) {
        names[i] = UA_QUALIFIEDNAME(fields[i].nameNs, (char *)(uintptr_t)fields[i].name);
        UA_SimpleAttributeOperand_init(&sel[i]);
        sel[i].typeDefinitionId = UA_NODEID_NUMERIC(fields[i].typeNs, fields[i].type);
        sel[i].browsePath = &names[i];
        sel[i].browsePathSize = 1;
        sel[i].attributeId = UA_ATTRIBUTEID_VALUE;
    }
    UA_EventFilter_init(filter);
    filter->selectClauses = sel;
    filter->selectClausesSize = n;
}

static UA_StatusCode subscribe(UA_Client *c, watcher *w) {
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
    filter_of(sel, names, &filter, N_FIELDS);
    UA_MonitoredItemCreateRequest item =
        UA_MonitoredItemCreateRequest_default(UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER));
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    item.requestedParameters.queueSize = MAX_SEEN;
    UA_ExtensionObject_setValue(&item.requestedParameters.filter, &filter,
                                &UA_TYPES[UA_TYPES_EVENTFILTER]);
    UA_MonitoredItemCreateResult mr = UA_Client_MonitoredItems_createEvent(
        c, sub, UA_TIMESTAMPSTORETURN_BOTH, item, w, on_event, NULL);
    r = mr.statusCode;
    UA_MonitoredItemCreateResult_clear(&mr);
    return r;
}

/* Until w has `want` events, then long enough for anything more, at every
 * one of the n clients. */
static void pump(UA_Client *const *c, size_t n, const watcher *w, size_t want) {
    for(int i = 0; i < 300 && w->n < want; i++)
        for(size_t j = 0; j < n; j++)
            (void)UA_Client_run_iterate(c[j], 10);
    for(int i = 0; i < 20; i++)
        for(size_t j = 0; j < n; j++)
            (void)UA_Client_run_iterate(c[j], 10);
}

#ifdef UA_ENABLE_HISTORIZING
/* The refused requests in HistoryRead: how many of each type, all failed. */
static void check_history(UA_Client *c, size_t certs, size_t kcs) {
    UA_SimpleAttributeOperand sel[N_HISTORY];
    UA_QualifiedName names[N_HISTORY];
    UA_ReadEventDetails det;
    UA_ReadEventDetails_init(&det);
    filter_of(sel, names, &det.filter, N_HISTORY);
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
            if(he->events[i].eventFieldsSize != N_HISTORY ||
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

static UA_Client *connect_with(UA_ByteString cert, UA_ByteString key, const char *appUri,
                               UA_MessageSecurityMode mode, const char *user) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    UA_Client *c = NULL;
    if(UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, cert, key, &serverCert, 1, NULL, 0) ==
           UA_STATUSCODE_GOOD) {
        cfg.timeout = CLIENT_TIMEOUT_MS;
        cfg.securityMode = mode;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri = UA_STRING_ALLOC(POLICY);
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(appUri);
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

/* A client with the certificate of its own making */
static UA_Client *connect_as(const char *user) {
    return connect_with(clientCert, clientKey, CLIENT_URI, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT,
                        user);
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
static void test_each(gds_server *s, gds_store *st, UA_Client *watch, watcher *seen,
                      UA_Client *anon, UA_Client *obs) {
    (void)new_rows(s, st);
    watcher_clear(seen);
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
    pump(&watch, 1, seen, 6);
    if(CHECK_EQ_INT(seen->n, 6))
        for(size_t i = 0; i < 6; i++)
            CHECK(UA_Variant_hasScalarType(&seen->f[i][F_STATUS], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
                  !*(const UA_Boolean *)seen->f[i][F_STATUS].data);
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

/* A refused call of each Method, as its record and its live event have it,
 * and who receives the event: SecurityAdmin and the Method's Role. */
#define LONG_ARG 5000u

typedef struct {
    UA_UInt32 type, method;
    UA_NodeId object;
    UA_Variant in[7];
    size_t nIn;
    size_t nAudited; /* not the key password */
    size_t longAt;   /* the argument that is a note in the event */
    const char *note;
} refused_call;

static bool same(const UA_Variant *a, const void *value, const UA_DataType *type) {
    return a && UA_Variant_hasScalarType(a, type) &&
           UA_order(a->data, value, type) == UA_ORDER_EQ;
}

static bool same_text(const UA_Variant *a, const char *text) {
    UA_String t = UA_STRING((char *)(uintptr_t)text);
    return same(a, &t, &UA_TYPES[UA_TYPES_STRING]);
}

static bool same_args(const UA_Variant *v, const refused_call *c) {
    if(!v || v->type != &UA_TYPES[UA_TYPES_VARIANT] || v->arrayLength != c->nAudited)
        return false;
    const UA_Variant *a = v->data;
    bool ok = true;
    for(size_t i = 0; i < c->nAudited; i++) {
        if(i != c->longAt) {
            ok &= CHECK(UA_order(&a[i], &c->in[i], &UA_TYPES[UA_TYPES_VARIANT]) == UA_ORDER_EQ);
            continue;
        }
        char t[64];
        text_of(&a[i], t, sizeof(t));
        ok &= CHECK(strncmp(t, c->note, strlen(c->note)) == 0);
    }
    return ok;
}

/* The fields of a record or of a live event */
static void check_fields(const refused_call *c, const UA_Variant *method, const UA_Variant *args,
                         const UA_Variant *group, const UA_Variant *certType,
                         const UA_Variant *resource) {
    UA_NodeId m = UA_NODEID_NUMERIC(NS, c->method);
    CHECK(same(method, &m, &UA_TYPES[UA_TYPES_NODEID]));
    CHECK(same_args(args, c));
    if(c->type == CERT_EVENT) {
        UA_NodeId g = UA_NODEID_NUMERIC(
            NS, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
        UA_NodeId t = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
        CHECK(same(group, &g, &UA_TYPES[UA_TYPES_NODEID]));
        CHECK(same(certType, &t, &UA_TYPES[UA_TYPES_NODEID]));
    } else {
        CHECK(same_text(resource, SERVICE_URI));
    }
}

static void check_record(const refused_call *c, const row *r, const char *message) {
    CHECK_EQ_INT(r->type, c->type);
    const UA_Variant *item = r->body.data;
    const UA_ExpandedNodeId *type = item[0].data;
    UA_String ns = UA_STRING(GDS_NS_URI);
    CHECK(UA_String_equal(&type->namespaceUri, &ns));
    CHECK(!r->status);
    CHECK(strcmp(r->user, "obs") == 0);
    CHECK(strcmp(r->message, message) == 0);
    check_fields(c, field_of(r, "MethodId"), field_of(r, "InputArguments"),
                 field_of(r, "CertificateGroup"), field_of(r, "CertificateType"),
                 field_of(r, "ResourceUri"));
}

static void check_event(const refused_call *c, const UA_Variant *f, const char *message) {
    UA_NodeId type = UA_NODEID_NUMERIC(NS, c->type);
    UA_Boolean no = false;
    CHECK(same(&f[F_TYPE], &type, &UA_TYPES[UA_TYPES_NODEID]));
    CHECK(same(&f[F_STATUS], &no, &UA_TYPES[UA_TYPES_BOOLEAN]));
    CHECK(same_text(&f[F_USER], "obs"));
    UA_String want = UA_STRING((char *)(uintptr_t)message);
    CHECK(UA_Variant_hasScalarType(&f[F_MESSAGE], &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]) &&
          UA_String_equal(&((const UA_LocalizedText *)f[F_MESSAGE].data)->text, &want));
    check_fields(c, &f[F_METHOD], &f[F_ARGS], &f[F_GROUP], &f[F_CERT_TYPE], &f[F_RESOURCE]);
}

static void test_fields(gds_server *s, gds_store *st, UA_Client *obs) {
    static UA_Byte bytes[LONG_ARG];
    static char text[LONG_ARG + 1];
    memset(bytes, 'y', sizeof(bytes));
    memset(text, 'x', LONG_ARG);
    UA_NodeId appId = UA_NODEID_GUID(NS, app);
    UA_NodeId group =
        UA_NODEID_NUMERIC(NS, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId type = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_ByteString longBytes = {sizeof(bytes), bytes};
    UA_String subject = UA_STRING(text), domain = UA_STRING("localhost"), format = UA_STRING("PEM"),
              password = UA_STRING(KEY_PASSWORD), uri = UA_STRING(APP_URI),
              policy = UA_STRING(POLICY);

    static refused_call call_of[3];
    refused_call *c = &call_of[0];
    *c = (refused_call){CERT_EVENT, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST,
                        UA_NODEID_NUMERIC(NS, UA_GDSID_DIRECTORY), {{0}}, 4, 4, 3,
                        "[shortened: ByteString, 5000 bytes]"};
    UA_Variant_setScalar(&c->in[0], &appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&c->in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&c->in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&c->in[3], &longBytes, &UA_TYPES[UA_TYPES_BYTESTRING]);
    c = &call_of[1];
    *c = (refused_call){CERT_EVENT, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST,
                        UA_NODEID_NUMERIC(NS, UA_GDSID_DIRECTORY), {{0}}, 7, 6, 3,
                        "[shortened: String, 5000 bytes] xxx"};
    UA_Variant_setScalar(&c->in[0], &appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&c->in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&c->in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&c->in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&c->in[4], &domain, 1, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&c->in[5], &format, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&c->in[6], &password, &UA_TYPES[UA_TYPES_STRING]);
    c = &call_of[2];
    *c = (refused_call){KC_EVENT, UA_GDSID_KEYCREDENTIALSERVICETYPE_STARTREQUEST,
                        UA_NODEID_STRING(NS, "KeyCredentialManagement/" SERVICE), {{0}}, 4, 4, 1,
                        "[shortened: ByteString, 5000 bytes]"};
    UA_Variant_setScalar(&c->in[0], &uri, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&c->in[1], &longBytes, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&c->in[2], &policy, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&c->in[3], NULL, 0, &UA_TYPES[UA_TYPES_NODEID]);

    /* SecurityAdmin, the Roles of the two kinds, and a Role without */
    static const char *const users[] = {"secadm", "ca", "kc", "obs"};
    static const bool receives[4][3] = {{true, true, true},
                                    {true, true, false},
                                    {false, false, true},
                                    {false, false, false}};
    static watcher w[4];
    UA_Client *watch[4] = {0};
    bool ok = true;
    for(size_t i = 0; i < 4; i++) {
        watch[i] = connect_as(users[i]);
        ok = ok && watch[i] && CHECK_EQ_INT(subscribe(watch[i], &w[i]), UA_STATUSCODE_GOOD);
    }
    pass_minutes(60);
    (void)new_rows(s, st);
    if(CHECK(ok)) {
        char message[3][MSG_MAX];
        for(size_t i = 0; i < 3; i++) {
            c = &call_of[i];
            CHECK_EQ_INT(call(obs, c->object, c->method, c->in, c->nIn),
                         UA_STATUSCODE_BADUSERACCESSDENIED);
            CHECK(gds_path(message[i], MSG_MAX, "BadUserAccessDenied; certificate %s",
                           certText) == GDS_OK);
        }
        if(CHECK_EQ_INT(new_rows(s, st), 3))
            for(size_t i = 0; i < 3; i++)
                check_record(&call_of[i], &rows[i], message[i]);
        pump(watch, 4, &w[0], 3);
        for(size_t u = 0; u < 4; u++) {
            size_t e = 0;
            for(size_t i = 0; i < 3; i++)
                if(receives[u][i] && e < w[u].n) {
                    check_event(&call_of[i], w[u].f[e], message[i]);
                    e++;
                }
            size_t want = (size_t)receives[u][0] + receives[u][1] + receives[u][2];
            if(!CHECK_EQ_INT(w[u].n, want))
                fprintf(stderr, "events of %s\n", users[u]);
        }
    }
    for(size_t i = 0; i < 4; i++) {
        disconnect(watch[i]);
        watcher_clear(&w[i]);
    }
}

/* Failures of callers with the right are recorded as before, however many:
 * none is limited, so none is left out. */
static void test_right(gds_server *s, gds_store *st) {
    pass_minutes(60);
    UA_Client *kc = connect_as("kc");
    UA_Client *own = connect_with(appCert, appKey, APP_URI,
                                  UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, NULL);
    (void)new_rows(s, st);
    if(kc && own) {
        for(int i = 0; i < 12; i++)
            CHECK_EQ_INT(keycred_with(kc, UA_STRING(APP_URI), UA_BYTESTRING_NULL,
                                      UA_STRING("urn:policy-without-a-key")),
                         UA_STATUSCODE_BADINVALIDARGUMENT);
        CHECK_EQ_INT(new_rows(s, st), 12);
        CHECK_EQ_INT(rows_of(KC_EVENT), 12);

        /* the application itself, with a request that is none */
        UA_ByteString none = UA_BYTESTRING("no request");
        for(int i = 0; i < 12; i++) {
            UA_StatusCode r = signing_with(own, UA_NODEID_GUID(NS, app), none);
            CHECK(r != UA_STATUSCODE_GOOD && r != UA_STATUSCODE_BADUSERACCESSDENIED);
        }
        CHECK_EQ_INT(new_rows(s, st), 12);
        CHECK_EQ_INT(rows_of(CERT_EVENT), 12);
        /* nothing was counted: the next record has no count before it */
        CHECK_EQ_INT(signing(own), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(new_rows(s, st), 1);
        CHECK_EQ_INT(rows_of(COUNT_EVENT), 0);
    }
    disconnect(kc);
    disconnect(own);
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
    (void)new_rows(s, st);

    CHECK(signing_with(anon, UA_NODEID_GUID(NS, app), longBytes) != UA_STATUSCODE_GOOD);
    CHECK(signing_with(anon, longId, request) != UA_STATUSCODE_GOOD);
    CHECK(keypair_with(anon, longId, longId, longText, longText) != UA_STATUSCODE_GOOD);
    CHECK(keycred_with(anon, longText, longBytes, longText) != UA_STATUSCODE_GOOD);
    static const size_t notes[] = {1, 1, 4, 3};
    if(CHECK_EQ_INT(new_rows(s, st), 4)) {
        /* the first of these events says what test_server_limit left out */
        CHECK(has(&rows[0], "; 10 refused requests before this one were not recorded"));
        for(size_t i = 0; i < 4; i++) {
            const row *r = &rows[i];
            CHECK_EQ_INT(r->notes, notes[i]);
            CHECK(!r->password);
            CHECK(has(r, certText));
            if(!CHECK(r->len <= ROW_LIMIT))
                fprintf(stderr, "row of %zu bytes\n", r->len);
        }
    }

}

/* Up to 4 KiB in all, arguments are kept as sent, and the row is still small. */
static void test_short_arguments(gds_server *s, gds_store *st, UA_Client *anon) {
    static UA_Byte bytes[4200];
    memset(bytes, 'y', sizeof(bytes));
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
static int hookHeld, hookEntered; /* the hook waits while hookHeld */

static bool no_rights(void *ctx, const gds_caller *c, const UA_NodeId *a) {
    (void)ctx, (void)c, (void)a;
    (void)__atomic_add_fetch(&hookEntered, 1, __ATOMIC_SEQ_CST);
    for(int i = 0; i < 2000 && __atomic_load_n(&hookHeld, __ATOMIC_SEQ_CST); i++)
        usleep(10000);
    return false;
}

static void answered(UA_Client *c, void *ctx, UA_UInt32 requestId, UA_CallResponse *r) {
    (void)c, (void)requestId;
    UA_StatusCode *got = ctx;
    *got = r->responseHeader.serviceResult;
    if(*got == UA_STATUSCODE_GOOD && r->resultsSize == 1)
        *got = r->results[0].statusCode;
}

/* A call that is cancelled while may_manage still runs (OPC 10000-4 §5.7.5):
 * the hook's refusal is recorded all the same. */
static void cancelled_call(gds_server *s, gds_store *st, UA_Client *c, UA_NodeId obj,
                           UA_UInt32 method, UA_UInt32 type, UA_Variant *in, size_t n) {
    UA_StatusCode got = UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY; /* no answer yet */
    UA_UInt32 id = 0, cancelled = 0;
    int entered = __atomic_load_n(&hookEntered, __ATOMIC_SEQ_CST);
    (void)new_rows(s, st);
    __atomic_store_n(&hookHeld, 1, __ATOMIC_SEQ_CST);
    CHECK_EQ_INT(UA_Client_call_async(c, obj, UA_NODEID_NUMERIC(NS, method), n, in, answered,
                                      &got, &id),
                 UA_STATUSCODE_GOOD);
    for(int i = 0; i < 500 && __atomic_load_n(&hookEntered, __ATOMIC_SEQ_CST) == entered; i++)
        (void)UA_Client_run_iterate(c, 10);
    CHECK(__atomic_load_n(&hookEntered, __ATOMIC_SEQ_CST) > entered);
    CHECK_EQ_INT(UA_Client_cancelByRequestId(c, id, &cancelled), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(cancelled, 1);
    for(int i = 0; i < 500 && got == UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY; i++)
        (void)UA_Client_run_iterate(c, 10);
    CHECK(got != UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY && got != UA_STATUSCODE_GOOD);
    __atomic_store_n(&hookHeld, 0, __ATOMIC_SEQ_CST);
    size_t rowsNow = 0;
    for(int i = 0; i < 300 && rowsNow == 0; i++) {
        usleep(10000);
        rowsNow = new_rows(s, st);
    }
    if(CHECK_EQ_INT(rowsNow, 1)) {
        CHECK_EQ_INT(rows[0].type, type);
        is_refusal(&rows[0], "", "BadUserAccessDenied");
    }
}

static void test_cancel(gds_server *s, gds_store *st, UA_Client *anon) {
    UA_NodeId appId = UA_NODEID_GUID(NS, app), null = UA_NODEID_NULL;
    UA_ByteString request = {csr.len, csr.data};
    UA_String empty = UA_STRING(""), uri = UA_STRING(APP_URI);
    UA_ByteString noKey = UA_BYTESTRING_NULL;
    UA_NodeId directory = UA_NODEID_NUMERIC(NS, UA_GDSID_DIRECTORY);
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], &appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &request, &UA_TYPES[UA_TYPES_BYTESTRING]);
    cancelled_call(s, st, anon, directory, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, CERT_EVENT, in,
                   4);
    UA_String format = UA_STRING("PEM");
    UA_Variant_setScalar(&in[3], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[4], NULL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[5], &format, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[6], &empty, &UA_TYPES[UA_TYPES_STRING]);
    cancelled_call(s, st, anon, directory, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, CERT_EVENT,
                   in, 7);
    UA_Variant_setScalar(&in[0], &uri, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &noKey, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[2], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[3], NULL, 0, &UA_TYPES[UA_TYPES_NODEID]);
    cancelled_call(s, st, anon, UA_NODEID_STRING(NS, "KeyCredentialManagement/" SERVICE),
                   UA_GDSID_KEYCREDENTIALSERVICETYPE_STARTREQUEST, KC_EVENT, in, 4);
}

/* Over a Sign channel the key and the password would be readable: the two
 * Methods that carry them refuse every caller, and record it. */
static void test_sign(gds_server *s, gds_store *st) {
    static const char *const users[] = {"ca", "obs"};
    for(size_t i = 0; i < 2; i++) {
        UA_Client *c = connect_with(clientCert, clientKey, CLIENT_URI, UA_MESSAGESECURITYMODE_SIGN,
                                    users[i]);
        if(!c)
            continue;
        (void)new_rows(s, st);
        CHECK_EQ_INT(keypair(c), UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT);
        CHECK_EQ_INT(keycred(c), UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT);
        if(CHECK_EQ_INT(new_rows(s, st), 2)) {
            CHECK_EQ_INT(rows[0].type, CERT_EVENT);
            CHECK_EQ_INT(rows[1].type, KC_EVENT);
            is_refusal(&rows[0], users[i], "BadSecurityModeInsufficient");
            is_refusal(&rows[1], users[i], "BadSecurityModeInsufficient");
        }
        disconnect(c);
    }
}

/* The server's end on a standby: its store takes no record, so the count of
 * what was left out goes to the log, on stderr. */
static void delete_standby(gds_server *s, gds_store *st) {
    static char out[65536];
    FILE *f = tmpfile();
    int saved = dup(STDERR_FILENO);
    bool redirected = f && saved >= 0 && fflush(stderr) == 0 &&
                      dup2(fileno(f), STDERR_FILENO) == STDERR_FILENO;
    gds_server_delete(s);
    (void)fflush(stderr);
    if(redirected)
        redirected = dup2(saved, STDERR_FILENO) == STDERR_FILENO;
    size_t n = 0;
    if(f && fseek(f, 0, SEEK_SET) == 0)
        n = fread(out, 1, sizeof(out) - 1, f);
    out[n] = '\0';
    if(CHECK(redirected))
        CHECK(strstr(out, "refused requests that are not in the audit log: 3\n") != NULL);
    (void)fputs(out, stderr);
    if(saved >= 0)
        (void)close(saved);
    if(f)
        (void)fclose(f);
    CHECK_EQ_INT(new_rows(NULL, st), 0);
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

/* A KeyCredential request of the application that waits for an
 * administrator. Returns its dialog; *reqId, if given, the RequestId. */
static UA_NodeId start_waiting(UA_Client *c, UA_NodeId *reqId) {
    UA_String uri = UA_STRING(APP_URI), none = UA_STRING_NULL;
    UA_ByteString noKey = UA_BYTESTRING_NULL;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &uri, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &noKey, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[3], NULL, 0, &UA_TYPES[UA_TYPES_NODEID]);
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_NodeId dialog = UA_NODEID_NULL;
    CHECK_EQ_INT(UA_Client_call(
                     c, UA_NODEID_STRING(NS, "KeyCredentialManagement/" SERVICE),
                     UA_NODEID_NUMERIC(NS, UA_GDSID_KEYCREDENTIALSERVICETYPE_STARTREQUEST), 4, in,
                     &nOut, &out),
                 UA_STATUSCODE_GOOD);
    if(CHECK(nOut == 1 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_NODEID]))) {
        const UA_NodeId *id = out[0].data;
        dialog = UA_NODEID_GUID(1, id->identifier.guid);
        if(reqId)
            *reqId = *id; /* a GUID: nothing to free */
    }
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return dialog;
}

static void answer_dialog(UA_Client *ra, UA_NodeId dialog, UA_Int32 resp) {
    UA_Variant answer;
    UA_Variant_setScalar(&answer, &resp, &UA_TYPES[UA_TYPES_INT32]);
    size_t nOut = 0;
    UA_Variant *out = NULL;
    CHECK_EQ_INT(UA_Client_call(ra, dialog, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND), 1, &answer,
                                &nOut, &out),
                 UA_STATUSCODE_GOOD);
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
}

static void start_and_reject(UA_Client *kc, UA_Client *ra) {
    answer_dialog(ra, start_waiting(kc, NULL), 1);
}

#define KC_REJECTED "rejected: an administrator rejected the request"

static void check_rejected_row(const row *r) {
    CHECK_EQ_INT(r->type, KC_EVENT);
    CHECK(!r->status);
    CHECK(strcmp(r->message, KC_REJECTED) == 0);
    CHECK(strcmp(r->user, "ra") == 0);
    CHECK_EQ_INT(r->nArgs, 3);
    const UA_Variant *res = field_of(r, "ResourceUri");
    CHECK(res && same_text(res, SERVICE_URI));
}

static void check_rejected_event(const UA_Variant *f) {
    UA_LocalizedText message = UA_LOCALIZEDTEXT("", KC_REJECTED);
    CHECK(UA_Variant_hasScalarType(&f[F_STATUS], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
          !*(const UA_Boolean *)f[F_STATUS].data);
    CHECK(same_text(&f[F_USER], "ra"));
    CHECK(UA_Variant_hasScalarType(&f[F_MESSAGE], &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]) &&
          UA_String_equal(&((const UA_LocalizedText *)f[F_MESSAGE].data)->text, &message.text));
    CHECK(same_text(&f[F_RESOURCE], SERVICE_URI));
    CHECK(f[F_ARGS].type == &UA_TYPES[UA_TYPES_VARIANT] && f[F_ARGS].arrayLength == 3 &&
          same_text(f[F_ARGS].data, APP_URI));
}

/* An administrator's rejection of a KeyCredential request: the request's
 * event with Status FALSE (§8.5.9), live and in the log. */
static void test_kc_rejected(gds_server *s, gds_store *st) {
    static watcher seen;
    UA_Client *watch = connect_as("secadm");
    UA_Client *kc = connect_as("kc");
    UA_Client *ra = connect_as("ra");
    if(watch && kc && ra && CHECK_EQ_INT(subscribe(watch, &seen), UA_STATUSCODE_GOOD)) {
        (void)new_rows(s, st);
        start_and_reject(kc, ra);
        if(CHECK_EQ_INT(new_rows(s, st), 2)) /* accepted, then rejected */
            check_rejected_row(&rows[1]);
        pump(&watch, 1, &seen, 2);
        if(CHECK_EQ_INT(seen.n, 2))
            check_rejected_event(seen.f[1]);
    }
    watcher_clear(&seen);
    disconnect(watch);
    disconnect(kc);
    disconnect(ra);
}

static UA_StatusCode kc_cancel(UA_Client *c, const UA_NodeId *reqId) {
    UA_Boolean yes = true;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)reqId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return call(c, UA_NODEID_STRING(NS, "KeyCredentialManagement/" SERVICE),
                UA_GDSID_KEYCREDENTIALSERVICETYPE_FINISHREQUEST, in, 2);
}

/* InputArguments of a cancel: ApplicationId, RequestId, CancelRequest */
static void check_cancel_args(const UA_Variant *v, const UA_NodeId *reqId) {
    /* exactly what FinishRequest takes (OPC 10000-12 8.5.6) */
    if(!CHECK(v && v->type == &UA_TYPES[UA_TYPES_VARIANT] && v->arrayLength == 2))
        return;
    const UA_Variant *a = v->data;
    CHECK(same(&a[0], reqId, &UA_TYPES[UA_TYPES_NODEID]));
    CHECK(UA_Variant_hasScalarType(&a[1], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
          *(const UA_Boolean *)a[1].data);
}

static void check_cancel_row(const row *r, const UA_NodeId *reqId, const char *user,
                             const char *message) {
    CHECK_EQ_INT(r->type, METHOD_EVENT);
    CHECK(r->status);
    CHECK(strcmp(r->message, message) == 0);
    CHECK(strcmp(r->user, user) == 0);
    UA_NodeId m = UA_NODEID_NUMERIC(NS, UA_GDSID_KEYCREDENTIALSERVICETYPE_FINISHREQUEST);
    const UA_Variant *method = field_of(r, "MethodId");
    CHECK(method && same(method, &m, &UA_TYPES[UA_TYPES_NODEID]));
    check_cancel_args(field_of(r, "InputArguments"), reqId);
}

static void check_cancel_event(const UA_Variant *f, const UA_NodeId *reqId) {
    UA_LocalizedText message = UA_LOCALIZEDTEXT("", "cancelled by the application " APP_URI);
    UA_NodeId type = UA_NODEID_NUMERIC(0, METHOD_EVENT);
    UA_NodeId m = UA_NODEID_NUMERIC(NS, UA_GDSID_KEYCREDENTIALSERVICETYPE_FINISHREQUEST);
    CHECK(same(&f[F_TYPE], &type, &UA_TYPES[UA_TYPES_NODEID]));
    CHECK(UA_Variant_hasScalarType(&f[F_STATUS], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
          *(const UA_Boolean *)f[F_STATUS].data);
    CHECK(UA_Variant_hasScalarType(&f[F_MESSAGE], &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]) &&
          UA_String_equal(&((const UA_LocalizedText *)f[F_MESSAGE].data)->text, &message.text));
    CHECK(same(&f[F_METHOD], &m, &UA_TYPES[UA_TYPES_NODEID]));
    check_cancel_args(&f[F_ARGS], reqId);
}

/* A request that waits for an administrator and an approved one, each
 * cancelled by its application: one record each, live and in the log. A
 * cancel that ends nothing, or is refused, leaves none. */
static void test_kc_cancelled(gds_server *s, gds_store *st) {
    static watcher seen;
    UA_Client *watch = connect_as("secadm");
    UA_Client *own = connect_with(appCert, appKey, APP_URI,
                                  UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, NULL);
    UA_Client *obs = connect_as("obs");
    UA_Client *kc = connect_as("kc");
    UA_Client *ra = connect_as("ra");
    if(watch && own && obs && kc && ra &&
       CHECK_EQ_INT(subscribe(watch, &seen), UA_STATUSCODE_GOOD)) {
        UA_NodeId pending = UA_NODEID_NULL, approved = UA_NODEID_NULL, theirs = UA_NODEID_NULL;
        (void)new_rows(s, st);
        (void)start_waiting(own, &pending);
        answer_dialog(ra, start_waiting(own, &approved), 0);
        (void)new_rows(s, st);
        CHECK_EQ_INT(kc_cancel(obs, &pending), UA_STATUSCODE_BADUSERACCESSDENIED);
        UA_NodeId unknown = UA_NODEID_GUID(NS, app); /* no request's id */
        CHECK_EQ_INT(kc_cancel(own, &unknown), UA_STATUSCODE_BADINVALIDARGUMENT);
        CHECK_EQ_INT(new_rows(s, st), 0);

        CHECK_EQ_INT(kc_cancel(own, &pending), UA_STATUSCODE_GOOD);
        if(CHECK_EQ_INT(new_rows(s, st), 1))
            check_cancel_row(&rows[0], &pending, "", "cancelled by the application " APP_URI);
        CHECK_EQ_INT(kc_cancel(own, &approved), UA_STATUSCODE_GOOD);
        if(CHECK_EQ_INT(new_rows(s, st), 1))
            check_cancel_row(&rows[0], &approved, "", "cancelled by the application " APP_URI);
        CHECK_EQ_INT(kc_cancel(own, &approved), UA_STATUSCODE_BADINVALIDARGUMENT);
        CHECK_EQ_INT(new_rows(s, st), 0);

        /* the two StartRequests, then the two cancels */
        pump(&watch, 1, &seen, 4);
        if(CHECK_EQ_INT(seen.n, 4)) {
            check_cancel_event(seen.f[2], &pending);
            check_cancel_event(seen.f[3], &approved);
        }

        /* an administrator's own request is not cancelled by the application */
        (void)start_waiting(kc, &theirs);
        (void)new_rows(s, st);
        CHECK_EQ_INT(kc_cancel(kc, &theirs), UA_STATUSCODE_GOOD);
        if(CHECK_EQ_INT(new_rows(s, st), 1))
            check_cancel_row(&rows[0], &theirs, "kc", "cancelled, for the application " APP_URI);
    }
    watcher_clear(&seen);
    disconnect(watch);
    disconnect(own);
    disconnect(obs);
    disconnect(kc);
    disconnect(ra);
}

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

typedef enum {
    PHASE_LIMITS, /* the library's answers and the limits */
    PHASE_HOOK,   /* the may_manage hook */
    PHASE_SIGN,   /* a program that added a Sign endpoint */
    PHASE_REJECT, /* KeyCredential requests are rejected and cancelled */
    PHASE_STANDBY /* the node becomes a standby and stops */
} phase_id;

static void run_limits(gds_server *s, gds_store *st, UA_Client *anon) {
    static watcher seen;
    UA_Client *watch = connect_as("secadm");
    UA_Client *obs = connect_as("obs");
    UA_Client *ca = connect_as("ca");
    if(watch && obs && ca && CHECK_EQ_INT(subscribe(watch, &seen), UA_STATUSCODE_GOOD)) {
        test_each(s, st, watch, &seen, anon, obs);
        disconnect(watch); /* it reads no more events */
        watch = NULL;
        test_fields(s, st, obs);
        test_right(s, st);
        test_session_limit(s, st, ca);
        test_server_limit(s, st);
        test_long_arguments(s, st, anon);
        test_short_arguments(s, st, anon);
        /* left out, and nothing comes after them: the stop writes it */
        pass_minutes(60);
        refuse(anon, 13);
        (void)new_rows(s, st);
    }
    watcher_clear(&seen);
    disconnect(watch);
    disconnect(obs);
    disconnect(ca);
}

static void run_cases(gds_server *s, gds_store *st, UA_Client *anon, phase_id phase) {
    switch(phase) {
    case PHASE_LIMITS: run_limits(s, st, anon); break;
    case PHASE_HOOK:
        test_hook(s, st, anon);
        test_cancel(s, st, anon);
        break;
    case PHASE_SIGN: test_sign(s, st); break;
    case PHASE_REJECT:
        test_kc_rejected(s, st);
        test_kc_cancelled(s, st);
        break;
    case PHASE_STANDBY:
        pass_minutes(60);
        refuse(anon, 13);
        CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 150, 0) == GDS_OK);
        (void)new_rows(s, st);
        break;
    default: break;
    }
}

static void run_phase(const gds_server_config *cfg, gds_store *st, phase_id phase) {
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return;
    NS = s->ns;
    gds_refused_audit_clock(s, fake_clock);
    if(phase == PHASE_HOOK)
        CHECK(gds_server_set_application_rights_hook(s, no_rights, NULL) == GDS_OK);
    if(phase == PHASE_SIGN)
        CHECK(UA_ServerConfig_addEndpoint(UA_Server_getConfig(gds_server_ua(s)), UA_STRING(POLICY),
                                          UA_MESSAGESECURITYMODE_SIGN) == UA_STATUSCODE_GOOD);
    running = true;
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, s) == 0))
        return;
    UA_Client *anon = connect_as(NULL);
    if(anon)
        run_cases(s, st, anon, phase);
    disconnect(anon);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
    CHECK_EQ_INT(runResult, GDS_OK);
    if(phase == PHASE_STANDBY)
        delete_standby(s, st);
    else
        gds_server_delete(s);
    if(phase == PHASE_LIMITS && CHECK_EQ_INT(new_rows(NULL, st), 1)) {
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
                     "ca CertificateAuthorityAdmin %s\nkc KeyCredentialAdmin %s\n"
                     "ra RegistrationAuthorityAdmin %s\n",
                     cred, cred, cred, cred, cred);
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

/* A certificate of the application APP_URI from the GDS CA, which makes a
 * session with it the application's own. */
static bool make_app_cert(gds_ca *ca) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    gds_buf request = {0};
    UA_Guid rid = {1, 2, 3, {4}};
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Refused audit app");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(APP_URI);
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    gds_ca_subject subject = {&rid, &rec,
                              UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
                              UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE};
    gds_ca_issued issued = {0};
    int len = key ? i2d_PrivateKey(key, NULL) : 0;
    bool ok = CHECK(len > 0) && CHECK(csr_make(key, "URI:" APP_URI, &request) == GDS_OK) &&
              CHECK(gds_ca_sign_csr(ca, &subject, &request, &issued) == GDS_OK) &&
              CHECK(UA_ByteString_allocBuffer(&appKey, (size_t)len) == UA_STATUSCODE_GOOD);
    unsigned char *p = appKey.data;
    ok = ok && CHECK(i2d_PrivateKey(key, &p) == len);
    if(ok) {
        UA_ByteString der = {issued.der.len, issued.der.data};
        ok = CHECK(UA_ByteString_copy(&der, &appCert) == UA_STATUSCODE_GOOD);
    }
    gds_ca_issued_clear(&issued);
    gds_buf_free(&request);
    EVP_PKEY_free(key);
    return ok;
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
       !CHECK(csr_rsa(APP_URI, &csr) == GDS_OK) || !write_users(argv[1], &users) ||
       !make_app_cert(ca))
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
        for(phase_id p = PHASE_LIMITS; p <= PHASE_STANDBY; p++)
            run_phase(&cfg, st, p);
    }

    rows_clear();
    gds_buf_free(&csr);
    gds_store_close(st);
    UA_ByteString_clear(&appCert);
    UA_ByteString_clear(&appKey);
    UA_ByteString_clear(&serverCert);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&clientCert);
    UA_ByteString_clear(&clientKey);
    gds_ca_close(ca);
    return CHECK_DONE();
}
