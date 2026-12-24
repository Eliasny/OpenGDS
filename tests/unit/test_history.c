/* OpenGDS unit test: past audit events by HistoryRead (gds_history.c,
 * OPC 10000-11 §6.5.3 ReadEventDetails on the Server Object). Five audit
 * events go to the store's log; a SecurityAdmin over SignAndEncrypt reads
 * them back forward and backward in pages, with an OfType where clause,
 * with bad arguments and a forged continuation point. A DiscoveryAdmin is
 * refused. Skipped (77) when open62541 was built without historizing.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>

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
#include "gds_access.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#ifndef UA_ENABLE_HISTORIZING
int main(void) {
    printf("open62541 without UA_ENABLE_HISTORIZING: HistoryRead is not offered, skipped\n");
    return 77;
}
#else

#define TEST_URI "urn:opengds:test:history"
#define CLIENT_URI "urn:opengds:test:history:client"
#define HIST_NS "urn:opengds:test:history:types"
#define TYPE_ID 100
#define DETAIL_ID 101
#define PASSWORD "history-pw-for-the-test"
#define EVENTS 5
#define F_N 7 /* Detail, ClientUserId, EventType, Time, Message, SourceName, Severity */

static volatile int running = 1;

static void *loop_main(void *arg) {
    UA_Server *ua = arg;
    while(__atomic_load_n(&running, __ATOMIC_SEQ_CST))
        (void)UA_Server_run_iterate(ua, true);
    return NULL;
}

static bool make_cert(const char *cn, const char *uri, UA_ByteString *cert, UA_ByteString *key) {
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING((char *)(uintptr_t)uri), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER,
                                NULL, key, cert) == UA_STATUSCODE_GOOD;
}

static UA_Client *new_client(const UA_ByteString *cert, const UA_ByteString *key,
                             UA_ByteString *serverCert) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, *cert, *key, serverCert, 1, NULL, 0) !=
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
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

static UA_UInt16 add_types(gds_server *s) {
    UA_UInt16 ns = 0;
    CHECK(gds_server_add_namespace(s, HIST_NS, &ns) == GDS_OK);
    UA_Server *ua = gds_server_ua(s);
    UA_ObjectTypeAttributes ta = UA_ObjectTypeAttributes_default;
    ta.displayName = UA_LOCALIZEDTEXT("", "TestAuditEventType");
    ta.isAbstract = true;
    CHECK(UA_Server_addObjectTypeNode(ua, UA_NODEID_NUMERIC(ns, TYPE_ID),
                                      UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE),
                                      UA_NODEID_NUMERIC(0, UA_NS0ID_HASSUBTYPE),
                                      UA_QUALIFIEDNAME(ns, "TestAuditEventType"), ta, NULL,
                                      NULL) == UA_STATUSCODE_GOOD);
    UA_VariableAttributes va = UA_VariableAttributes_default;
    va.displayName = UA_LOCALIZEDTEXT("", "Detail");
    va.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    CHECK(UA_Server_addVariableNode(ua, UA_NODEID_NUMERIC(ns, DETAIL_ID),
                                    UA_NODEID_NUMERIC(ns, TYPE_ID),
                                    UA_NODEID_NUMERIC(0, UA_NS0ID_HASPROPERTY),
                                    UA_QUALIFIEDNAME(ns, "Detail"),
                                    UA_NODEID_NUMERIC(0, UA_NS0ID_PROPERTYTYPE), va, NULL,
                                    NULL) == UA_STATUSCODE_GOOD);
    return ns;
}

/* Five events "event 1" .. "event 5", 2 ms apart, by user "sec" */
static void raise_events(gds_server *s, UA_UInt16 ns) {
    UA_NodeId sec = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    gds_caller caller;
    memset(&caller, 0, sizeof(caller));
    caller.userName = "sec";
    for(int i = 1; i <= EVENTS; i++) {
        char text[32];
        (void)snprintf(text, sizeof(text), "event %d", i);
        UA_String detail = UA_STRING(text);
        gds_event_field f = {ns, "Detail", {0}};
        UA_Variant_setScalar(&f.value, &detail, &UA_TYPES[UA_TYPES_STRING]);
        gds_audit_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.abi_major = GDS_PLUGIN_ABI_MAJOR;
        ev.abi_minor = GDS_PLUGIN_ABI_MINOR;
        ev.struct_size = sizeof(ev);
        ev.eventType = UA_NODEID_NUMERIC(ns, TYPE_ID);
        ev.severity = (UA_UInt16)(100 * i);
        ev.message = "a test record";
        ev.status = true;
        ev.fields = &f;
        ev.fieldsSize = 1;
        ev.visibleTo = &sec;
        ev.visibleToSize = 1;
        int64_t seq = 0;
        CHECK(gds_server_raise_audit_event(s, &caller, &ev, &seq) == GDS_OK);
        CHECK_EQ_INT(seq, i);
        struct timespec ts = {0, 2000000};
        nanosleep(&ts, NULL);
    }
}

/* ---- reading ---- */

typedef struct {
    UA_UInt16 ns;
    UA_DateTime start, end;
    UA_UInt32 perCall;
    UA_NodeId node;
    const UA_NodeId *ofType;
} read_args;

typedef struct {
    UA_StatusCode service, status;
    int details[16]; /* the N of "event N", in the order received */
    size_t n;
    UA_ByteString cp;
    bool fieldsOk;
} page;

static void page_clear(page *p) {
    UA_ByteString_clear(&p->cp);
}

static int detail_n(const UA_Variant *v) {
    if(!UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING]))
        return -1;
    const UA_String *s = v->data;
    if(s->length < 7 || memcmp(s->data, "event ", 6) != 0)
        return -1;
    return s->data[6] - '0';
}

static bool fields_ok(const UA_Variant *f, UA_UInt16 ns, int n) {
    UA_NodeId type = UA_NODEID_NUMERIC(ns, TYPE_ID);
    UA_String user = UA_STRING_STATIC("sec"), source = UA_STRING_STATIC("Server");
    UA_String msg = UA_STRING_STATIC("a test record");
    UA_DateTime now = UA_DateTime_now();
    return UA_Variant_hasScalarType(&f[1], &UA_TYPES[UA_TYPES_STRING]) &&
           UA_String_equal(f[1].data, &user) &&
           UA_Variant_hasScalarType(&f[2], &UA_TYPES[UA_TYPES_NODEID]) &&
           UA_NodeId_equal(f[2].data, &type) &&
           UA_Variant_hasScalarType(&f[3], &UA_TYPES[UA_TYPES_DATETIME]) &&
           *(UA_DateTime *)f[3].data <= now &&
           now - *(UA_DateTime *)f[3].data < 60 * UA_DATETIME_SEC &&
           UA_Variant_hasScalarType(&f[4], &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]) &&
           UA_String_equal(&((UA_LocalizedText *)f[4].data)->text, &msg) &&
           UA_Variant_hasScalarType(&f[5], &UA_TYPES[UA_TYPES_STRING]) &&
           UA_String_equal(f[5].data, &source) &&
           UA_Variant_hasScalarType(&f[6], &UA_TYPES[UA_TYPES_UINT16]) &&
           *(UA_UInt16 *)f[6].data == 100 * n;
}

static page read_page(UA_Client *c, const read_args *a, const UA_ByteString *cp, bool release) {
    UA_QualifiedName names[F_N] = {UA_QUALIFIEDNAME(a->ns, "Detail"),
                                   UA_QUALIFIEDNAME(0, "ClientUserId"),
                                   UA_QUALIFIEDNAME(0, "EventType"),
                                   UA_QUALIFIEDNAME(0, "Time"),
                                   UA_QUALIFIEDNAME(0, "Message"),
                                   UA_QUALIFIEDNAME(0, "SourceName"),
                                   UA_QUALIFIEDNAME(0, "Severity")};
    UA_SimpleAttributeOperand sel[F_N];
    for(size_t i = 0; i < F_N; i++) {
        UA_SimpleAttributeOperand_init(&sel[i]);
        sel[i].typeDefinitionId = UA_NODEID_NUMERIC(0, UA_NS0ID_BASEEVENTTYPE);
        sel[i].browsePathSize = 1;
        sel[i].browsePath = &names[i];
        sel[i].attributeId = UA_ATTRIBUTEID_VALUE;
    }
    UA_ReadEventDetails det;
    UA_ReadEventDetails_init(&det);
    det.startTime = a->start;
    det.endTime = a->end;
    det.numValuesPerNode = a->perCall;
    det.filter.selectClauses = sel;
    det.filter.selectClausesSize = F_N;
    UA_ContentFilterElement el;
    UA_LiteralOperand lit;
    if(a->ofType) {
        UA_ContentFilterElement_init(&el);
        UA_LiteralOperand_init(&lit);
        UA_Variant_setScalar(&lit.value, (UA_NodeId *)(uintptr_t)a->ofType,
                             &UA_TYPES[UA_TYPES_NODEID]);
        el.filterOperator = UA_FILTEROPERATOR_OFTYPE;
        el.filterOperands = UA_ExtensionObject_new();
        el.filterOperandsSize = 1;
        UA_ExtensionObject_setValueNoDelete(el.filterOperands, &lit,
                                            &UA_TYPES[UA_TYPES_LITERALOPERAND]);
        det.filter.whereClause.elements = &el;
        det.filter.whereClause.elementsSize = 1;
    }
    UA_HistoryReadValueId id;
    UA_HistoryReadValueId_init(&id);
    id.nodeId = a->node;
    if(cp)
        id.continuationPoint = *cp;
    UA_HistoryReadRequest req;
    UA_HistoryReadRequest_init(&req);
    UA_ExtensionObject_setValue(&req.historyReadDetails, &det, &UA_TYPES[UA_TYPES_READEVENTDETAILS]);
    req.timestampsToReturn = UA_TIMESTAMPSTORETURN_NEITHER;
    req.releaseContinuationPoints = release;
    req.nodesToRead = &id;
    req.nodesToReadSize = 1;
    UA_HistoryReadResponse res = UA_Client_Service_historyRead(c, req);
    if(a->ofType)
        UA_free(el.filterOperands);
    page p;
    memset(&p, 0, sizeof(p));
    p.fieldsOk = true;
    p.service = res.responseHeader.serviceResult;
    p.status = res.resultsSize == 1 ? res.results[0].statusCode : UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(p.service == UA_STATUSCODE_GOOD && res.resultsSize == 1) {
        (void)UA_ByteString_copy(&res.results[0].continuationPoint, &p.cp);
        const UA_ExtensionObject *d = &res.results[0].historyData;
        if(d->encoding == UA_EXTENSIONOBJECT_DECODED &&
           d->content.decoded.type == &UA_TYPES[UA_TYPES_HISTORYEVENT]) {
            const UA_HistoryEvent *he = d->content.decoded.data;
            for(size_t i = 0; i < he->eventsSize && p.n < 16; i++) {
                const UA_HistoryEventFieldList *fl = &he->events[i];
                int n = fl->eventFieldsSize == F_N ? detail_n(&fl->eventFields[0]) : -1;
                p.details[p.n++] = n;
                if(n < 1 || !fields_ok(fl->eventFields, a->ns, n))
                    p.fieldsOk = false;
            }
        }
    }
    UA_HistoryReadResponse_clear(&res);
    return p;
}

static bool seq_is(const page *p, const int *want, size_t n) {
    if(p->n != n)
        return false;
    for(size_t i = 0; i < n; i++)
        if(p->details[i] != want[i])
            return false;
    return true;
}

static void test_reads(UA_Client *sec, UA_Client *reg, UA_UInt16 ns) {
    UA_DateTime now = UA_DateTime_now(), hour = 3600 * UA_DATETIME_SEC;
    read_args a = {ns, now - hour, now + hour, 2, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER), NULL};

    /* forward in pages of 2: 1 2 | 3 4 | 5 */
    page p1 = read_page(sec, &a, NULL, false);
    CHECK(p1.service == UA_STATUSCODE_GOOD && p1.status == UA_STATUSCODE_GOOD);
    CHECK(seq_is(&p1, (int[]){1, 2}, 2) && p1.fieldsOk && p1.cp.length > 0);
    page p2 = read_page(sec, &a, &p1.cp, false);
    CHECK(seq_is(&p2, (int[]){3, 4}, 2) && p2.fieldsOk && p2.cp.length > 0);
    page p3 = read_page(sec, &a, &p2.cp, false);
    CHECK(seq_is(&p3, (int[]){5}, 1) && p3.fieldsOk && p3.cp.length == 0);

    /* releasing a continuation point: Good, nothing returned */
    page rel = read_page(sec, &a, &p1.cp, true);
    CHECK(rel.status == UA_STATUSCODE_GOOD && rel.n == 0);

    /* a forged continuation point */
    UA_ByteString forged = UA_STRING_STATIC("not ours");
    page bad = read_page(sec, &a, &forged, false);
    CHECK(bad.status == UA_STATUSCODE_BADCONTINUATIONPOINTINVALID);

    /* backward (StartTime > EndTime): newest first, 5 4 | 3 2 | 1 */
    read_args b = a;
    b.start = a.end;
    b.end = a.start;
    page q1 = read_page(sec, &b, NULL, false);
    CHECK(seq_is(&q1, (int[]){5, 4}, 2) && q1.fieldsOk && q1.cp.length > 0);
    page q2 = read_page(sec, &b, &q1.cp, false);
    CHECK(seq_is(&q2, (int[]){3, 2}, 2) && q2.cp.length > 0);
    page q3 = read_page(sec, &b, &q2.cp, false);
    CHECK(seq_is(&q3, (int[]){1}, 1) && q3.cp.length == 0);
    /* a forward continuation point does not continue a backward read */
    page mixed = read_page(sec, &b, &p1.cp, false);
    CHECK(mixed.status == UA_STATUSCODE_BADCONTINUATIONPOINTINVALID);

    /* EndTime only, 3 records: the newest three */
    read_args e = a;
    e.start = 0;
    e.end = now + hour;
    e.perCall = 3;
    page r1 = read_page(sec, &e, NULL, false);
    CHECK(seq_is(&r1, (int[]){5, 4, 3}, 3));
    /* all of them at once (NumValuesPerNode 0 = no limit) */
    read_args all = a;
    all.perCall = 0;
    page r2 = read_page(sec, &all, NULL, false);
    CHECK(seq_is(&r2, (int[]){1, 2, 3, 4, 5}, 5) && r2.cp.length == 0);
    /* a window before the records */
    read_args before = a;
    before.end = a.start + 1;
    page r3 = read_page(sec, &before, NULL, false);
    CHECK(r3.status == UA_STATUSCODE_GOODNODATA && r3.n == 0);

    /* §6.5.3.2 arguments */
    read_args none = a;
    none.start = none.end = 0;
    page r4 = read_page(sec, &none, NULL, false);
    CHECK(r4.status == UA_STATUSCODE_BADINVALIDTIMESTAMPARGUMENT);
    read_args open = a;
    open.end = 0;
    open.perCall = 0;
    page r5 = read_page(sec, &open, NULL, false);
    CHECK(r5.status == UA_STATUSCODE_BADARGUMENTSMISSING);

    /* where clause: OfType a supertype, OfType an unrelated type */
    UA_NodeId super = UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE);
    UA_NodeId other = UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITSECURITYEVENTTYPE);
    read_args w = all;
    w.ofType = &super;
    page r6 = read_page(sec, &w, NULL, false);
    CHECK(seq_is(&r6, (int[]){1, 2, 3, 4, 5}, 5));
    w.ofType = &other;
    page r7 = read_page(sec, &w, NULL, false);
    CHECK(r7.status == UA_STATUSCODE_GOODNODATA && r7.n == 0);

    /* only the Server Object has event history */
    read_args objs = all;
    objs.node = UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER);
    page r8 = read_page(sec, &objs, NULL, false);
    CHECK(r8.status == UA_STATUSCODE_BADHISTORYOPERATIONUNSUPPORTED);

    /* a DiscoveryAdmin may not read the audit history */
    page r9 = read_page(reg, &all, NULL, false);
    CHECK(r9.status == UA_STATUSCODE_BADUSERACCESSDENIED && r9.n == 0);

    page *pages[] = {&p1, &p2, &p3, &rel, &bad, &q1, &q2, &q3, &mixed,
                     &r1, &r2, &r3, &r4, &r5, &r6, &r7, &r8, &r9};
    for(size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++)
        page_clear(pages[i]);
}

/* The Server Object announces its event history (§5.2.2, Part 5 §6.3.11) */
static void test_capabilities(UA_Client *c) {
    UA_Byte notifier = 0;
    CHECK(UA_Client_readEventNotifierAttribute(c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER),
                                               &notifier) == UA_STATUSCODE_GOOD);
    CHECK((notifier & UA_EVENTNOTIFIER_HISTORY_READ) != 0);
    CHECK((notifier & UA_EVENTNOTIFIER_SUBSCRIBE_TO_EVENT) != 0);
    UA_Variant v;
    UA_Variant_init(&v);
    CHECK(UA_Client_readValueAttribute(
              c, UA_NODEID_NUMERIC(0, UA_NS0ID_HISTORYSERVERCAPABILITIES_ACCESSHISTORYEVENTSCAPABILITY),
              &v) == UA_STATUSCODE_GOOD);
    CHECK(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN]) && *(UA_Boolean *)v.data);
    UA_Variant_clear(&v);
    CHECK(UA_Client_readValueAttribute(
              c, UA_NODEID_NUMERIC(0, UA_NS0ID_HISTORYSERVERCAPABILITIES_MAXRETURNEVENTVALUES),
              &v) == UA_STATUSCODE_GOOD);
    CHECK(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_UINT32]) &&
          *(UA_UInt32 *)v.data == 1000);
    UA_Variant_clear(&v);
}

static void run_clients(UA_UInt16 ns, UA_ByteString *serverCert, const char *url) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    if(!CHECK(make_cert("CN=OpenGDS history client", "URI:" CLIENT_URI, &cert, &key)))
        return;
    UA_Client *sec = new_client(&cert, &key, serverCert);
    UA_Client *reg = new_client(&cert, &key, serverCert);
    if(CHECK(sec && reg) &&
       CHECK(UA_Client_connectUsername(sec, url, "sec", PASSWORD) == UA_STATUSCODE_GOOD) &&
       CHECK(UA_Client_connectUsername(reg, url, "reg", PASSWORD) == UA_STATUSCODE_GOOD)) {
        test_capabilities(sec);
        test_reads(sec, reg, ns);
    }
    if(sec)
        (void)UA_Client_disconnect(sec);
    if(reg)
        (void)UA_Client_disconnect(reg);
    UA_Client_delete(sec);
    UA_Client_delete(reg);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
}

static bool load_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], line[1024];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(line, sizeof(line), "sec SecurityAdmin %s\nreg DiscoveryAdmin %s\n", cred,
                     cred);
    return CHECK(n > 0 && (size_t)n < sizeof(line)) &&
           CHECK(gds_file_write_atomic(path, line, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

static void serve(gds_server *s, UA_ByteString *cert, UA_UInt16 port) {
    UA_UInt16 ns = add_types(s);
    raise_events(s, ns);
    UA_Server *ua = gds_server_ua(s);
    if(!CHECK(UA_Server_run_startup(ua) == UA_STATUSCODE_GOOD))
        return;
    pthread_t loop;
    if(CHECK(pthread_create(&loop, NULL, loop_main, ua) == 0)) {
        char url[64];
        (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
        run_clients(ns, cert, url);
        __atomic_store_n(&running, 0, __ATOMIC_SEQ_CST);
        (void)pthread_join(loop, NULL);
    }
    (void)UA_Server_run_shutdown(ua);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    CHECK(setenv("TZ", "UTC", 1) == 0); /* see test_audit.c */
    tzset();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "history-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    static gds_users users;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(make_cert("CN=OpenGDS history test", "URI:" TEST_URI, &cert, &key)) ||
       !load_users(argv[1], &users))
        return CHECK_DONE();

    gds_server_config cfg = {0};
    cfg.port = (UA_UInt16)(16000 + getpid() % 1000);
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS history test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s)
        serve(s, &cert, cfg.port);
    gds_server_delete(s);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_store_close(st);
    gds_ca_close(ca);
    return CHECK_DONE();
}

#endif /* UA_ENABLE_HISTORIZING */
