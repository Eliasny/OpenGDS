/* OpenGDS unit test: the embedder's registration hook
 * (gds_server_set_registration_rights_hook, gds_plugin.h), over the wire.
 *
 * A hook that gives the ApplicationAdmin Privilege (OPC 10000-12 §6.2
 * Table 2) for two zones of a plant: zone A to the user "zonea", zone B to
 * the holder of one channel certificate, without a user. Servers one after
 * the other: none and a removed hook (nothing changes); the hook with
 * approval "renewals" (who registers, updates and unregisters what, which
 * audit records, the refused requests and their limits, calls that are
 * closed, cancelled, queued or overtaken, a standby); with an approval hook
 * besides (names); calls that wait while the server is deleted.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <openssl/evp.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "common/ids.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "client/gdsc_gds.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:registration-rights"
#define PASSWORD "registration-rights-pw-for-the-test"
#define B256 "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
#define PRIVILEGE "urn:opengds:test#zone"
#define PROPERTY "Directory.RegisterNeedsDiscoveryAdmin"
#define EVENT UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE
#define ALLOWED "; allowed by the embedder's registration hook; certificate "
#define MINUTE (60 * UA_DATETIME_SEC)

#define MAX_LIST 4

typedef struct {
    UA_ByteString cert, key;
    char sha[80]; /* "sha256:<64 hex>" of cert */
    char uri[256]; /* the ApplicationUri in cert */
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    gds_server *s;
    gds_server_config cfg;
    pair own, adminPair, certB, zoneaPair, plainPair, secadmPair, caonlyPair;
    UA_Client *admin;
    UA_UInt16 ns;
    char url[64];
} fixture;

static fixture F;

static int64_t fakeNow = 1000 * MINUTE;

static UA_DateTime fake_clock(void) {
    return __atomic_load_n(&fakeNow, __ATOMIC_SEQ_CST);
}

static void pass_seconds(int64_t n) {
    (void)__atomic_add_fetch(&fakeNow, n * UA_DATETIME_SEC, __ATOMIC_SEQ_CST);
}

/* Both limits of the refused requests are full again */
static void limits_full(void) {
    pass_seconds((int64_t)20 * 60);
}

static const UA_DataType *record_type(void) {
    return &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE];
}

/* ---- the hook ---- */

static int hookCount, gate1, gate2, entered1, entered2, providerFails;

/* the last call, under lastLock */
typedef struct {
    uint32_t action;
    char proposed[256], stored[256], user[80], appUri[256];
    UA_Guid storedId;
    size_t urls;
    bool hasStored, hasProposed, hasUser, hasAppUri, privilege, abi;
    UA_NodeId session;
    UA_ByteString cert;
} seen_call;

static pthread_mutex_t lastLock = PTHREAD_MUTEX_INITIALIZER;
static seen_call last;

static void copy_text(const UA_String *s, char *out, size_t len) {
    size_t n = s->length < len - 1 ? s->length : len - 1;
    if(n)
        memcpy(out, s->data, n);
    out[n] = '\0';
}

static bool starts(const UA_String *s, const char *prefix) {
    size_t n = strlen(prefix);
    return s->length >= n && memcmp(s->data, prefix, n) == 0;
}

static bool host_char(UA_Byte c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '-';
}

/* opc.tcp://<host>[:<digits>][/...], perhaps behind "rcp+", with a host of
 * the zone. Everything else is refused. */
static bool url_in_zone(const UA_String *url, const char *domain) {
    UA_String u = *url;
    if(starts(&u, "rcp+")) {
        u.data += 4;
        u.length -= 4;
    }
    static const char scheme[] = "opc.tcp://";
    if(!starts(&u, scheme))
        return false;
    size_t from = sizeof(scheme) - 1, i = from;
    while(i < u.length && host_char(u.data[i]))
        i++;
    size_t host = i - from, n = strlen(domain);
    if(host <= n || memcmp(u.data + i - n, domain, n) != 0)
        return false;
    if(i < u.length && u.data[i] == ':')
        for(i++; i < u.length && u.data[i] >= '0' && u.data[i] <= '9'; i++)
            ;
    return i == u.length || u.data[i] == '/';
}

typedef struct {
    const char *uri, *name, *domain;
} zone;

static const zone zoneA = {"urn:zone-a:", "Zone A", ".zone-a.example"};
static const zone zoneB = {"urn:zone-b:", "Zone B", ".zone-b.example"};

/* Every name that a certificate is built from (gds_plugin.h) */
static bool record_in_zone(const UA_ApplicationRecordDataType *r, const zone *z) {
    if(!starts(&r->applicationUri, z->uri) ||
       (r->applicationType != UA_APPLICATIONTYPE_SERVER &&
        r->applicationType != UA_APPLICATIONTYPE_CLIENT))
        return false;
    for(size_t i = 0; i < r->applicationNamesSize; i++)
        if(!starts(&r->applicationNames[i].text, z->name))
            return false;
    for(size_t i = 0; i < r->discoveryUrlsSize; i++)
        if(!url_in_zone(&r->discoveryUrls[i], z->domain))
            return false;
    return true;
}

static const zone *zone_of(const gds_caller *c) {
    if(c->userName && strcmp(c->userName, "zonea") == 0)
        return &zoneA;
    if(c->clientCertificateSize == F.certB.cert.length &&
       memcmp(c->clientCertificate, F.certB.cert.data, F.certB.cert.length) == 0)
        return &zoneB;
    return NULL;
}

static void remember(const gds_caller *c, const gds_registration_change *ch) {
    pthread_mutex_lock(&lastLock);
    UA_NodeId_clear(&last.session);
    UA_ByteString_clear(&last.cert);
    memset(&last, 0, sizeof(last));
    last.action = ch->action;
    last.abi = ch->abi_major == GDS_PLUGIN_ABI_MAJOR && ch->abi_minor == GDS_PLUGIN_ABI_MINOR &&
               ch->struct_size == sizeof(*ch);
    if(ch->stored) {
        last.hasStored = true;
        copy_text(&ch->stored->applicationUri, last.stored, sizeof(last.stored));
        last.storedId = ch->stored->applicationId.identifier.guid;
    }
    if(ch->proposed) {
        last.hasProposed = true;
        copy_text(&ch->proposed->applicationUri, last.proposed, sizeof(last.proposed));
        last.urls = ch->proposed->discoveryUrlsSize;
    }
    if(c->userName) {
        last.hasUser = true;
        (void)snprintf(last.user, sizeof(last.user), "%s", c->userName);
    }
    if(c->applicationUri) {
        last.hasAppUri = true;
        (void)snprintf(last.appUri, sizeof(last.appUri), "%s", c->applicationUri);
    }
    CHECK(UA_NodeId_copy(c->sessionId, &last.session) == UA_STATUSCODE_GOOD);
    UA_ByteString cert = {c->clientCertificateSize,
                          (UA_Byte *)(uintptr_t)c->clientCertificate};
    CHECK(UA_ByteString_copy(&cert, &last.cert) == UA_STATUSCODE_GOOD);
    last.privilege = gds_caller_has_privilege(c, PRIVILEGE);
    pthread_mutex_unlock(&lastLock);
}

static void hold(const gds_registration_change *ch, const char *mark, const int *gate,
                 int *entered) {
    const UA_ApplicationRecordDataType *r = ch->proposed ? ch->proposed : ch->stored;
    char uri[256];
    copy_text(&r->applicationUri, uri, sizeof(uri));
    if(!strstr(uri, mark) || !__atomic_load_n(gate, __ATOMIC_SEQ_CST))
        return;
    (void)__atomic_add_fetch(entered, 1, __ATOMIC_SEQ_CST);
    for(int i = 0; i < 6000 && __atomic_load_n(gate, __ATOMIC_SEQ_CST); i++)
        (void)usleep(10000);
}

static bool zone_hook(void *ctx, const gds_caller *c, const gds_registration_change *ch) {
    (void)ctx;
    (void)__atomic_add_fetch(&hookCount, 1, __ATOMIC_SEQ_CST);
    remember(c, ch);
    hold(ch, ":hold1", &gate1, &entered1);
    hold(ch, ":hold2", &gate2, &entered2);
    const zone *z = zone_of(c);
    return z && (!ch->stored || record_in_zone(ch->stored, z)) &&
           (!ch->proposed || record_in_zone(ch->proposed, z));
}

static bool deny_all(void *ctx, const gds_caller *c, const gds_registration_change *ch) {
    (void)ctx, (void)c, (void)ch;
    (void)__atomic_add_fetch(&hookCount, 1, __ATOMIC_SEQ_CST);
    return false;
}

static int hooks(void) {
    return __atomic_load_n(&hookCount, __ATOMIC_SEQ_CST);
}

static void set_gate(int *gate, int v) {
    __atomic_store_n(gate, v, __ATOMIC_SEQ_CST);
}

static bool reaches(const int *v, int want) {
    for(int i = 0; i < 1000 && __atomic_load_n(v, __ATOMIC_SEQ_CST) < want; i++)
        (void)usleep(10000);
    return CHECK(__atomic_load_n(v, __ATOMIC_SEQ_CST) >= want);
}

static gds_status grant(void *ctx, const gds_caller *c, gds_privilege_set *set) {
    (void)ctx, (void)c;
    if(__atomic_load_n(&providerFails, __ATOMIC_SEQ_CST))
        return GDS_EIO;
    return gds_privilege_set_add(set, PRIVILEGE);
}

static bool approve(void *ctx, const gds_caller *caller, const UA_NodeId *app) {
    (void)ctx, (void)caller, (void)app;
    return true;
}

/* ---- records ---- */

typedef struct {
    UA_ApplicationRecordDataType rec; /* borrows the arrays below */
    UA_LocalizedText names[MAX_LIST];
    UA_String urls[MAX_LIST], caps[MAX_LIST];
    char uri[256], name[128], url[MAX_LIST][160];
} record;

static void set_url(record *r, size_t i, const char *url) {
    (void)snprintf(r->url[i], sizeof(r->url[i]), "%s", url);
    r->urls[i] = UA_STRING(r->url[i]);
    if(r->rec.discoveryUrlsSize <= i)
        r->rec.discoveryUrlsSize = i + 1;
}

/* A Server of zone a or b (z), one DiscoveryUrl, every name in the zone; id
 * is also the host's first label */
static void zrec(record *r, const zone *z, const char *id) {
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->uri, sizeof(r->uri), "%s%s", z->uri, id);
    (void)snprintf(r->name, sizeof(r->name), "%s %s", z->name, id);
    char url[160];
    (void)snprintf(url, sizeof(url), "opc.tcp://%s%s:4840", id, z->domain);
    r->rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    r->rec.applicationUri = UA_STRING(r->uri);
    r->rec.productUri = UA_STRING("urn:opengds:test:product");
    r->names[0] = UA_LOCALIZEDTEXT("en", r->name);
    r->rec.applicationNames = r->names;
    r->rec.applicationNamesSize = 1;
    r->rec.discoveryUrls = r->urls;
    set_url(r, 0, url);
    r->caps[0] = UA_STRING("DA");
    r->rec.serverCapabilities = r->caps;
    r->rec.serverCapabilitiesSize = 1;
}

/* A copy that points to its own arrays */
static void copy_record(record *to, const record *from) {
    *to = *from;
    to->rec.applicationUri = UA_STRING(to->uri);
    to->rec.applicationNames = to->names;
    to->names[0] = UA_LOCALIZEDTEXT("en", to->name);
    to->rec.discoveryUrls = to->urls;
    for(size_t i = 0; i < to->rec.discoveryUrlsSize; i++)
        to->urls[i] = UA_STRING(to->url[i]);
    to->rec.serverCapabilities = to->caps;
}

/* ---- clients ---- */

static bool make_cert(const char *cn, const char *uri, pair *p) {
    char san[256];
    (void)snprintf(san, sizeof(san), "URI:%s", uri);
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String alt[] = {UA_STRING(san), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, alt, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                                &p->key, &p->cert) == UA_STATUSCODE_GOOD;
}

static bool fingerprint(pair *p) {
    unsigned char h[32];
    unsigned int n = 0;
    if(EVP_Digest(p->cert.data, p->cert.length, h, &n, EVP_sha256(), NULL) != 1 || n != 32)
        return false;
    memcpy(p->sha, "sha256:", sizeof("sha256:"));
    for(size_t i = 0; i < 32; i++)
        (void)snprintf(p->sha + 7 + 2 * i, 3, "%02X", h[i]);
    return true;
}

static void pair_clear(pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_clear(&p->key);
}

/* A SignAndEncrypt session with the certificate of app; user NULL: none. */
static UA_Client *connect_as(const pair *app, const char *user) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, app->cert, app->key, &F.own.cert, 1, NULL, 0) !=
           UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri = UA_STRING_ALLOC(B256);
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(app->uri);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_StatusCode r = user ? UA_Client_connectUsername(c, F.url, user, PASSWORD)
                           : UA_Client_connect(c, F.url);
    UA_UInt16 ns = 0; /* lets the client decode the GDS DataTypes */
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_gds_bind(c, &ns);
    if(r == UA_STATUSCODE_GOOD) {
        F.ns = ns;
        return c;
    }
    fprintf(stderr, "connect: %s\n", UA_StatusCode_name(r));
    UA_Client_delete(c);
    return NULL;
}

static void drop(UA_Client *c) {
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

/* A Directory method; moves its first output to *out (when wanted). */
static UA_StatusCode directory(UA_Client *c, UA_UInt32 method, size_t n, UA_Variant *in,
                               UA_Variant *out) {
    size_t nOut = 0;
    UA_Variant *o = NULL;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_NUMERIC(F.ns, UA_GDSID_DIRECTORY),
                                     UA_NODEID_NUMERIC(F.ns, method), n, in, &nOut, &o);
    if(out) {
        UA_Variant_init(out);
        if(r == UA_STATUSCODE_GOOD && nOut > 0) {
            *out = o[0];
            UA_Variant_init(&o[0]);
        }
    }
    UA_Array_delete(o, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode register_app(UA_Client *c, record *r) {
    UA_Variant in, out;
    UA_Variant_setScalar(&in, &r->rec, record_type());
    UA_StatusCode st = directory(c, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, &out);
    if(st == UA_STATUSCODE_GOOD && CHECK(UA_Variant_hasScalarType(&out, &UA_TYPES[UA_TYPES_NODEID])) && out.data)
        r->rec.applicationId = *(const UA_NodeId *)out.data; /* a GUID: no memory */
    UA_Variant_clear(&out);
    return st;
}

static UA_StatusCode update_app(UA_Client *c, record *r) {
    UA_Variant in;
    UA_Variant_setScalar(&in, &r->rec, record_type());
    return directory(c, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, 1, &in, NULL);
}

static UA_StatusCode unregister_app(UA_Client *c, const UA_NodeId *id) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)id, &UA_TYPES[UA_TYPES_NODEID]);
    return directory(c, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, NULL);
}

static UA_NodeId unknown_id(void) {
    return UA_NODEID_GUID(F.ns, UA_GUID("01020304-0506-0708-090a-0b0c0d0e0f10"));
}

/* ---- calls that are sent and answered later ---- */

#define PENDING UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY

static void answered(UA_Client *c, void *ctx, UA_UInt32 requestId, UA_CallResponse *r) {
    (void)c, (void)requestId;
    UA_StatusCode *got = ctx;
    *got = r->responseHeader.serviceResult;
    if(*got == UA_STATUSCODE_GOOD && r->resultsSize == 1)
        *got = r->results[0].statusCode;
}

static UA_UInt32 send_call(UA_Client *c, UA_UInt32 method, UA_Variant *in, UA_StatusCode *got) {
    UA_UInt32 id = 0;
    *got = PENDING;
    CHECK_EQ_INT(UA_Client_call_async(c, UA_NODEID_NUMERIC(F.ns, UA_GDSID_DIRECTORY),
                                      UA_NODEID_NUMERIC(F.ns, method), 1, in, answered, got, &id),
                 UA_STATUSCODE_GOOD);
    (void)UA_Client_run_iterate(c, 0);
    return id;
}

static UA_UInt32 send_register(UA_Client *c, record *r, UA_StatusCode *got) {
    UA_Variant in;
    UA_Variant_setScalar(&in, &r->rec, record_type());
    return send_call(c, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, got);
}

static void await(UA_Client *c, const UA_StatusCode *got) {
    for(int i = 0; i < 2000 && *got == PENDING; i++)
        (void)UA_Client_run_iterate(c, 10);
}

/* ---- the store and the audit log ---- */

/* The records with this ApplicationUri; the first one's copy in out */
static size_t stored(const char *uri, UA_ApplicationRecordDataType *out) {
    UA_String u = UA_STRING((char *)(uintptr_t)uri);
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    gds_lock(F.s);
    CHECK(gds_store_app_find_uri(F.store, &u, MAX_LIST, &found, &n) == GDS_OK);
    gds_unlock(F.s);
    if(out) {
        UA_ApplicationRecordDataType_init(out);
        if(n > 0)
            CHECK(UA_copy(found, out, record_type()) == UA_STATUSCODE_GOOD);
    }
    UA_Array_delete(found, n, record_type());
    return n;
}

static bool stored_url(const record *r, const char *url) {
    UA_ApplicationRecordDataType a;
    UA_String u = UA_STRING((char *)(uintptr_t)url);
    bool ok = CHECK_EQ_INT(stored(r->uri, &a), 1) && CHECK(a.discoveryUrlsSize >= 1) &&
              CHECK(UA_String_equal(&a.discoveryUrls[0], &u));
    UA_ApplicationRecordDataType_clear(&a);
    return ok;
}

#define MAX_ROWS 600
#define MSG_MAX 256

typedef struct {
    bool status;
    size_t len;
    char message[MSG_MAX], user[80];
} row;

static row rows[MAX_ROWS];
static size_t nRows;
static int64_t mark;

static void text_of(const UA_Variant *v, char *out, size_t len) {
    out[0] = '\0';
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING]))
        copy_text(v->data, out, len);
}

/* The record's body (gds_audit.c): type, source, severity, message, status,
 * ServerId, ClientUserId, field names, field values. Only those of
 * ApplicationRegistrationChanged are kept. */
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
       CHECK(UA_Variant_hasScalarType(&item[0], &UA_TYPES[UA_TYPES_EXPANDEDNODEID])) &&
       ((const UA_ExpandedNodeId *)item[0].data)->nodeId.identifier.numeric == EVENT &&
       CHECK(nRows < MAX_ROWS)) {
        row *r = &rows[nRows++];
        memset(r, 0, sizeof(*r));
        r->len = body.length;
        r->status = UA_Variant_hasScalarType(&item[4], &UA_TYPES[UA_TYPES_BOOLEAN]) &&
                    *(const UA_Boolean *)item[4].data;
        text_of(&item[3], r->message, sizeof(r->message));
        text_of(&item[6], r->user, sizeof(r->user));
    }
    UA_Variant_clear(&v);
    return true;
}

static size_t new_rows(void) {
    nRows = 0;
    if(F.s)
        gds_lock(F.s);
    CHECK(gds_store_audit_scan(F.store, mark + 1, take_row, NULL) == GDS_OK);
    if(F.s)
        gds_unlock(F.s);
    return nRows;
}

static bool row_is(const row *r, bool status, const char *user, const char *message) {
    bool ok = CHECK(r->status == status) && CHECK(strcmp(r->user, user) == 0) &&
              CHECK(strcmp(r->message, message) == 0);
    if(!ok)
        fprintf(stderr, "row: %d '%s' '%s', expected '%s' '%s'\n", (int)r->status, r->user,
                r->message, user, message);
    return ok;
}

/* one new row: allowed by the hook */
static bool row_hook(bool status, const char *user, const char *text, const pair *p) {
    char m[MSG_MAX];
    (void)snprintf(m, sizeof(m), "%s" ALLOWED "%s", text, p->sha);
    return CHECK_EQ_INT(new_rows(), 1) && row_is(&rows[0], status, user, m);
}

/* one new row: a refused request */
static bool row_refused(const char *user, const char *why, const pair *p) {
    char m[MSG_MAX];
    (void)snprintf(m, sizeof(m), "BadUserAccessDenied%s%s; certificate %s", why ? "; " : "",
                   why ? why : "", p->sha);
    return CHECK_EQ_INT(new_rows(), 1) && row_is(&rows[0], false, user, m);
}

#define CHANGED "the record changed while the hook was asked"

/* ---- the events ---- */

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap fields) {
    (void)c, (void)subId, (void)subCtx, (void)monId;
    const UA_Variant *t = &fields.map[0].value;
    if(fields.mapSize == 1 && UA_Variant_hasScalarType(t, &UA_TYPES[UA_TYPES_NODEID]) &&
       ((const UA_NodeId *)t->data)->identifier.numeric == EVENT)
        (*(size_t *)monCtx)++;
}

static UA_StatusCode subscribe(UA_Client *c, size_t *seen) {
    UA_CreateSubscriptionRequest req = UA_CreateSubscriptionRequest_default();
    req.requestedPublishingInterval = 20.0;
    UA_CreateSubscriptionResponse sr = UA_Client_Subscriptions_create(c, req, NULL, NULL, NULL);
    UA_StatusCode r = sr.responseHeader.serviceResult;
    UA_UInt32 sub = sr.subscriptionId;
    UA_CreateSubscriptionResponse_clear(&sr);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_QualifiedName name = UA_QUALIFIEDNAME(0, "EventType");
    UA_SimpleAttributeOperand sel;
    UA_SimpleAttributeOperand_init(&sel);
    sel.typeDefinitionId = UA_NODEID_NUMERIC(0, UA_NS0ID_BASEEVENTTYPE);
    sel.browsePath = &name;
    sel.browsePathSize = 1;
    sel.attributeId = UA_ATTRIBUTEID_VALUE;
    UA_EventFilter filter;
    UA_EventFilter_init(&filter);
    filter.selectClauses = &sel;
    filter.selectClausesSize = 1;
    UA_MonitoredItemCreateRequest item =
        UA_MonitoredItemCreateRequest_default(UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER));
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    item.requestedParameters.queueSize = 16;
    UA_ExtensionObject_setValue(&item.requestedParameters.filter, &filter,
                                &UA_TYPES[UA_TYPES_EVENTFILTER]);
    UA_MonitoredItemCreateResult mr = UA_Client_MonitoredItems_createEvent(
        c, sub, UA_TIMESTAMPSTORETURN_BOTH, item, seen, on_event, NULL);
    r = mr.statusCode;
    UA_MonitoredItemCreateResult_clear(&mr);
    return r;
}

/* ---- UserExecutable and the Property ---- */

static void executable(UA_Client *c, bool reg, bool upd, bool unreg) {
    const struct {
        UA_UInt32 id;
        bool want;
    } m[] = {{UA_GDSID_DIRECTORY_REGISTERAPPLICATION, reg},
             {UA_GDSID_DIRECTORY_UPDATEAPPLICATION, upd},
             {UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, unreg}};
    for(size_t i = 0; i < 3; i++) {
        UA_Boolean got = !m[i].want;
        CHECK_EQ_INT(UA_Client_readUserExecutableAttribute(
                         c, UA_NODEID_NUMERIC(F.ns, m[i].id), &got),
                     UA_STATUSCODE_GOOD);
        CHECK(got == m[i].want);
    }
}

static UA_StatusCode read_property(UA_Client *c, bool *value) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = UA_Client_readValueAttribute(c, UA_NODEID_STRING(1, PROPERTY), &v);
    if(r == UA_STATUSCODE_GOOD &&
       CHECK(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN])))
        *value = *(const UA_Boolean *)v.data;
    UA_Variant_clear(&v);
    return r;
}

/* ---- certificates of the GDS ---- */

static bool to_bytes(const unsigned char *d, int len, UA_ByteString *out) {
    if(len <= 0 || UA_ByteString_allocBuffer(out, (size_t)len) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, d, (size_t)len);
    return true;
}

static bool make_csr(const char *uri, UA_ByteString *keyDer, UA_ByteString *csr) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    char san[512];
    int n = snprintf(san, sizeof(san), "URI:%s", uri);
    gds_buf der = {0};
    bool ok = key && n > 0 && (size_t)n < sizeof(san) && csr_make(key, san, &der) == GDS_OK;
    unsigned char *k = NULL;
    int kl = ok ? i2d_PrivateKey(key, &k) : -1;
    ok = ok && to_bytes(k, kl, keyDer) && to_bytes(der.data, (int)der.len, csr);
    OPENSSL_free(k);
    gds_buf_free(&der);
    EVP_PKEY_free(key);
    return ok;
}

static bool issue(const UA_NodeId *app, pair *out) {
    UA_ByteString csr = UA_BYTESTRING_NULL, *issuers = NULL;
    size_t n = 0;
    bool ok = CHECK(make_csr("urn:opengds:test:any", &out->key, &csr)) &&
              CHECK_EQ_INT(gds_server_sign_request(F.s, "rights-test", app, NULL, NULL, &csr,
                                                   20000, &out->cert, &issuers, &n),
                           GDS_OK) &&
              CHECK(fingerprint(out));
    UA_Array_delete(issuers, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_ByteString_clear(&csr);
    return ok;
}

/* A record of zone A that the administrator registered, with a certificate */
typedef struct {
    record r;
    pair p;
} application;

static bool enrol(application *a, const char *id) {
    memset(a, 0, sizeof(*a));
    zrec(&a->r, &zoneA, id);
    return CHECK_EQ_INT(register_app(F.admin, &a->r), UA_STATUSCODE_GOOD) &&
           issue(&a->r.rec.applicationId, &a->p) &&
           snprintf(a->p.uri, sizeof(a->p.uri), "%s", a->r.uri) > 0;
}

/* ---- case 1: nothing changes without a hook ---- */

static void nothing_changes(void) {
    static int run; /* both servers share the store */
    run++;
    char id[32], idOther[32], idApp[32];
    (void)snprintf(id, sizeof(id), "no-hook%d", run);
    (void)snprintf(idOther, sizeof(idOther), "no-hook-x%d", run);
    (void)snprintf(idApp, sizeof(idApp), "no-hook-app%d", run);
    record r, other;
    zrec(&r, &zoneA, id);
    zrec(&other, &zoneA, idOther);
    CHECK_EQ_INT(register_app(F.admin, &other), UA_STATUSCODE_GOOD);
    application a;
    if(!enrol(&a, idApp)) {
        pair_clear(&a.p);
        return;
    }
    UA_Client *plain = connect_as(&F.plainPair, "plain");
    UA_Client *stranger = connect_as(&F.certB, NULL);
    UA_Client *app = connect_as(&a.p, NULL);
    if(CHECK(plain && stranger && app)) {
        int c0 = hooks();
        (void)new_rows();
        UA_Client *who[] = {plain, stranger, app};
        for(size_t i = 0; i < 3; i++) {
            CHECK_EQ_INT(register_app(who[i], &r), UA_STATUSCODE_BADUSERACCESSDENIED);
            CHECK_EQ_INT(update_app(who[i], &other), UA_STATUSCODE_BADUSERACCESSDENIED);
            CHECK_EQ_INT(unregister_app(who[i], &other.rec.applicationId),
                         UA_STATUSCODE_BADUSERACCESSDENIED);
            record u;
            copy_record(&u, &other);
            u.rec.applicationId = unknown_id();
            CHECK_EQ_INT(update_app(who[i], &u), UA_STATUSCODE_BADUSERACCESSDENIED);
            CHECK_EQ_INT(unregister_app(who[i], &u.rec.applicationId),
                         UA_STATUSCODE_BADUSERACCESSDENIED);
        }
        CHECK_EQ_INT(new_rows(), 0);
        CHECK_EQ_INT(hooks(), c0);
        CHECK_EQ_INT(stored(r.uri, NULL), 0);
        CHECK_EQ_INT(stored(other.uri, NULL), 1);
        executable(plain, false, false, false);
        executable(app, false, true, true);
        executable(F.admin, true, true, true);
        bool v = true;
        CHECK_EQ_INT(read_property(plain, &v), UA_STATUSCODE_BADNODEIDUNKNOWN);
    }
    drop(plain);
    drop(stranger);
    drop(app);
    pair_clear(&a.p);
}

/* ---- the server with the hook ---- */

typedef struct {
    UA_Client *zonea, *b, *plain;
} sessions;

static void attribute(const sessions *s) {
    CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL), GDS_ESTATE);
    CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, NULL, NULL), GDS_ESTATE);
    CHECK_EQ_INT(gds_server_set_registration_rights_hook(NULL, zone_hook, NULL), GDS_EINVAL);
    executable(s->plain, true, true, true);
    bool v = true;
    CHECK_EQ_INT(read_property(s->plain, &v), UA_STATUSCODE_GOOD);
    CHECK(!v);
    UA_NodeId p = UA_NODEID_STRING(1, PROPERTY);
    CHECK_EQ_INT(gds_server_remove_node(F.s, &p), GDS_EDENIED);
}

static void registered(const sessions *s, record *ra, record *rb) {
    zrec(ra, &zoneA, "a1");
    zrec(rb, &zoneB, "b1");
    const struct {
        UA_Client *c;
        record *r;
        const char *user;
        const pair *p;
    } t[] = {{s->zonea, ra, "zonea", &F.zoneaPair}, {s->b, rb, "", &F.certB}};
    for(size_t i = 0; i < 2; i++) {
        int c0 = hooks();
        (void)new_rows();
        CHECK_EQ_INT(register_app(t[i].c, t[i].r), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(hooks(), c0 + 1);
        CHECK_EQ_INT(stored(t[i].r->uri, NULL), 1);
        row_hook(true, t[i].user, "application registered", t[i].p);
        pthread_mutex_lock(&lastLock);
        CHECK(last.action == GDS_REGISTRATION_REGISTER && last.abi && !last.hasStored &&
              last.hasProposed && strcmp(last.proposed, t[i].r->uri) == 0 &&
              UA_ByteString_equal(&last.cert, &t[i].p->cert));
        pthread_mutex_unlock(&lastLock);
    }
    /* found only at the write */
    int c0 = hooks();
    CHECK_EQ_INT(register_app(s->zonea, ra), UA_STATUSCODE_BADENTRYEXISTS);
    CHECK_EQ_INT(hooks(), c0 + 1);
    row_hook(false, "zonea", "BadEntryExists", &F.zoneaPair);
}

static void refused_by_hook(const sessions *s) {
    UA_Client *admin = F.admin;
    UA_Client *secadm = connect_as(&F.secadmPair, "secadm");
    UA_Client *caonly = connect_as(&F.caonlyPair, "caonly");
    static size_t nAdmin, nSec, nCa; /* the subscriptions outlive this */
    if(CHECK(secadm && caonly) && CHECK_EQ_INT(subscribe(admin, &nAdmin), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(subscribe(secadm, &nSec), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(subscribe(caonly, &nCa), UA_STATUSCODE_GOOD)) {
        limits_full();
        record r;
        zrec(&r, &zoneB, "x");
        int c0 = hooks();
        (void)new_rows();
        CHECK_EQ_INT(register_app(s->zonea, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(hooks(), c0 + 1);
        CHECK_EQ_INT(stored(r.uri, NULL), 0);
        row_refused("zonea", NULL, &F.zoneaPair);
        for(int i = 0; i < 100; i++) {
            (void)UA_Client_run_iterate(admin, 10);
            (void)UA_Client_run_iterate(secadm, 10);
            (void)UA_Client_run_iterate(caonly, 10);
        }
        CHECK_EQ_INT(nAdmin, 1);
        CHECK_EQ_INT(nSec, 1);
        CHECK_EQ_INT(nCa, 0);
        /* A9: a name of another zone */
        zrec(&r, &zoneA, "foreign-host");
        set_url(&r, 1, "opc.tcp://bank.example:4840");
        CHECK_EQ_INT(register_app(s->zonea, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(stored(r.uri, NULL), 0);
        CHECK_EQ_INT(hooks(), c0 + 2);
        row_refused("zonea", NULL, &F.zoneaPair);
    }
    drop(secadm);
    drop(caonly);
}

static void updates(const sessions *s, record *ra, record *rb) {
    limits_full();
    set_url(ra, 0, "opc.tcp://a1.zone-a.example:4841");
    int c0 = hooks();
    (void)new_rows();
    CHECK_EQ_INT(update_app(s->zonea, ra), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(hooks(), c0 + 1);
    CHECK(stored_url(ra, "opc.tcp://a1.zone-a.example:4841"));
    row_hook(true, "zonea", "application updated", &F.zoneaPair);
    pthread_mutex_lock(&lastLock);
    CHECK(last.action == GDS_REGISTRATION_UPDATE && last.hasStored && last.hasProposed &&
          strcmp(last.stored, ra->uri) == 0 && last.urls == 1 &&
          UA_Guid_equal(&last.storedId, &ra->rec.applicationId.identifier.guid));
    pthread_mutex_unlock(&lastLock);

    /* another's record, with that record's ApplicationUri */
    record x;
    copy_record(&x, rb);
    set_url(&x, 0, "opc.tcp://b1.zone-b.example:4842");
    CHECK_EQ_INT(update_app(s->zonea, &x), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0 + 2);
    CHECK(stored_url(rb, "opc.tcp://b1.zone-b.example:4840"));
    row_refused("zonea", NULL, &F.zoneaPair);

    /* checks of the core: the hook is not asked */
    record y;
    copy_record(&y, ra);
    y.rec.applicationUri = UA_STRING("urn:zone-a:changed");
    CHECK_EQ_INT(update_app(s->zonea, &y), UA_STATUSCODE_BADUSERACCESSDENIED);
    row_refused("zonea", NULL, &F.zoneaPair);
    y.rec.applicationUri = UA_STRING(y.uri);
    y.rec.applicationId = unknown_id();
    CHECK_EQ_INT(update_app(s->zonea, &y), UA_STATUSCODE_BADUSERACCESSDENIED);
    row_refused("zonea", NULL, &F.zoneaPair);
    y.rec.applicationId = ra->rec.applicationId;
    y.rec.applicationNamesSize = 0;
    CHECK_EQ_INT(update_app(s->zonea, &y), UA_STATUSCODE_BADUSERACCESSDENIED);
    row_refused("zonea", NULL, &F.zoneaPair);
    CHECK_EQ_INT(hooks(), c0 + 2);
}

static void unregisters(const sessions *s, record *rb) {
    limits_full();
    record r;
    zrec(&r, &zoneA, "gone");
    CHECK_EQ_INT(register_app(s->zonea, &r), UA_STATUSCODE_GOOD);
    int c0 = hooks();
    (void)new_rows();
    CHECK_EQ_INT(unregister_app(s->zonea, &r.rec.applicationId), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(hooks(), c0 + 1);
    CHECK_EQ_INT(stored(r.uri, NULL), 0);
    row_hook(true, "zonea", "application unregistered", &F.zoneaPair);
    pthread_mutex_lock(&lastLock);
    CHECK(last.action == GDS_REGISTRATION_UNREGISTER && last.hasStored && !last.hasProposed);
    pthread_mutex_unlock(&lastLock);
    CHECK_EQ_INT(unregister_app(s->zonea, &rb->rec.applicationId),
                 UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0 + 2);
    CHECK_EQ_INT(stored(rb->uri, NULL), 1);
    row_refused("zonea", NULL, &F.zoneaPair);
    UA_NodeId unknown = unknown_id();
    CHECK_EQ_INT(unregister_app(s->zonea, &unknown), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0 + 2);
    row_refused("zonea", NULL, &F.zoneaPair);
}

static void never_asked(const sessions *s) {
    (void)s;
    limits_full();
    int c0 = hooks();
    (void)new_rows();
    record r;
    zrec(&r, &zoneA, "by-admin");
    CHECK_EQ_INT(register_app(F.admin, &r), UA_STATUSCODE_GOOD);
    CHECK(CHECK_EQ_INT(new_rows(), 1) && row_is(&rows[0], true, "admin", "application registered"));
    record u;
    copy_record(&u, &r);
    u.rec.applicationId = unknown_id();
    CHECK_EQ_INT(update_app(F.admin, &u), UA_STATUSCODE_BADNOTFOUND);
    CHECK(CHECK_EQ_INT(new_rows(), 1) && row_is(&rows[0], false, "admin", "BadNotFound"));
    u.rec.applicationId = r.rec.applicationId;
    u.rec.applicationNamesSize = 0;
    CHECK_EQ_INT(update_app(F.admin, &u), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK(CHECK_EQ_INT(new_rows(), 1) && row_is(&rows[0], false, "admin", "BadInvalidArgument"));

    application a;
    if(enrol(&a, "self")) {
        UA_Client *app = connect_as(&a.p, NULL);
        a.r.rec.productUri = UA_STRING("urn:opengds:test:product2");
        (void)new_rows();
        if(CHECK(app != NULL))
            CHECK_EQ_INT(update_app(app, &a.r), UA_STATUSCODE_GOOD);
        CHECK(CHECK_EQ_INT(new_rows(), 1) &&
              row_is(&rows[0], true, "", "application updated"));
        drop(app);
    }
    pair_clear(&a.p);
    CHECK_EQ_INT(hooks(), c0);
}

static void others_and_revoked(void) {
    limits_full();
    application a, b;
    if(!enrol(&a, "mine") || !enrol(&b, "theirs")) {
        pair_clear(&a.p);
        pair_clear(&b.p);
        return;
    }
    UA_Client *app = connect_as(&a.p, NULL);
    if(CHECK(app != NULL)) {
        int c0 = hooks();
        (void)new_rows();
        CHECK_EQ_INT(update_app(app, &b.r), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(hooks(), c0 + 1);
        row_refused("", NULL, &a.p);
        pthread_mutex_lock(&lastLock);
        CHECK(last.hasAppUri && strcmp(last.appUri, a.r.uri) == 0);
        pthread_mutex_unlock(&lastLock);
        UA_Variant in[2];
        UA_Variant_setScalar(&in[0], &a.r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &a.p.cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
        CHECK_EQ_INT(directory(F.admin, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, 2, in, NULL),
                     UA_STATUSCODE_GOOD);
        (void)new_rows();
        CHECK_EQ_INT(update_app(app, &a.r), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(hooks(), c0 + 2);
        row_refused("", NULL, &a.p);
        pthread_mutex_lock(&lastLock);
        CHECK(!last.hasAppUri && UA_ByteString_equal(&last.cert, &a.p.cert));
        pthread_mutex_unlock(&lastLock);
    }
    drop(app);
    pair_clear(&a.p);
    pair_clear(&b.p);
}

/* one new row whose Message ends with what */
static void row_ends(const char *what) {
    if(!CHECK_EQ_INT(new_rows(), 1))
        return;
    size_t n = strlen(rows[0].message), w = strlen(what);
    if(!CHECK(n >= w && strcmp(rows[0].message + n - w, what) == 0))
        fprintf(stderr, "Message '%s' does not end '%s'\n", rows[0].message, what);
}

static void floods(void) {
    limits_full();
    UA_Client *anon = connect_as(&F.plainPair, NULL);
    UA_Client *zonea = connect_as(&F.zoneaPair, "zonea");
    if(CHECK(anon && zonea)) {
        record bad, unknown, theirs;
        zrec(&bad, &zoneA, "flood");
        bad.rec.applicationNamesSize = 0;
        zrec(&unknown, &zoneA, "flood2");
        unknown.rec.applicationId = unknown_id();
        int c0 = hooks();
        (void)new_rows();
        for(int i = 0; i < 100; i++) {
            CHECK_EQ_INT(register_app(anon, &bad), UA_STATUSCODE_BADUSERACCESSDENIED);
            CHECK_EQ_INT(update_app(anon, &unknown), UA_STATUSCODE_BADUSERACCESSDENIED);
        }
        CHECK_EQ_INT(hooks(), c0);
        CHECK_EQ_INT(new_rows(), 10);
        pass_seconds(61);
        CHECK_EQ_INT(register_app(anon, &bad), UA_STATUSCODE_BADUSERACCESSDENIED);
        row_ends("; 190 refused requests before this one were not recorded");

        /* refused by the hook: recorded by the deferral */
        limits_full();
        zrec(&theirs, &zoneB, "flood3");
        for(int i = 0; i < 50; i++)
            CHECK_EQ_INT(register_app(zonea, &theirs), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(hooks(), c0 + 50);
        CHECK_EQ_INT(new_rows(), 10);
        pass_seconds(61);
        CHECK_EQ_INT(register_app(zonea, &theirs), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(hooks(), c0 + 51);
        row_ends("; 40 refused requests before this one were not recorded");
    }
    drop(anon);
    drop(zonea);
}

static void large_input(const sessions *s) {
    limits_full();
    static char uri[] = "urn:zone-a:large", names[32][4097], urls[32][4097];
    static UA_LocalizedText n[32];
    static UA_String u[32];
    UA_ApplicationRecordDataType big;
    UA_ApplicationRecordDataType_init(&big);
    big.applicationType = UA_APPLICATIONTYPE_SERVER;
    big.applicationUri = UA_STRING(uri);
    big.productUri = UA_STRING("urn:opengds:test:product");
    for(size_t i = 0; i < 32; i++) {
        memset(names[i], 'n', 4096);
        memcpy(names[i], "Zone A ", 7);
        int len = snprintf(urls[i], sizeof(urls[i]), "opc.tcp://h%zu.zone-a.example:4840/", i);
        memset(urls[i] + len, 'p', 4096 - (size_t)len);
        n[i] = UA_LOCALIZEDTEXT("en", names[i]);
        u[i] = UA_STRING(urls[i]);
    }
    big.applicationNames = n;
    big.applicationNamesSize = 32;
    big.discoveryUrls = u;
    big.discoveryUrlsSize = 32;
    static UA_String da = UA_STRING_STATIC("DA");
    big.serverCapabilities = &da;
    big.serverCapabilitiesSize = 1;
    CHECK(UA_calcSizeBinary(&big, record_type(), NULL) > GDS_MAX_RECORD_SIZE);

    record small;
    zrec(&small, &zoneA, "large-id");
    static char id[300001];
    memset(id, 'i', sizeof(id) - 1);
    small.rec.applicationId = UA_NODEID_STRING(1, id);

    UA_ApplicationRecordDataType *t[] = {&big, &small.rec};
    for(size_t i = 0; i < 2; i++) {
        int c0 = hooks();
        (void)new_rows();
        UA_Variant in;
        UA_Variant_setScalar(&in, t[i], record_type());
        CHECK_EQ_INT(directory(s->zonea, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, NULL),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(hooks(), c0);
        CHECK_EQ_INT(stored(i == 0 ? uri : small.uri, NULL), 0);
        if(row_refused("zonea", NULL, &F.zoneaPair))
            CHECK(rows[0].len < 6144);
    }
}

/* The record changes while the hook is asked (case 13) */
static void overtaken(const sessions *s, uint32_t action) {
    limits_full();
    record r;
    zrec(&r, &zoneA, action == GDS_REGISTRATION_UPDATE ? "hold1-swap" : "hold1-deleted");
    CHECK_EQ_INT(register_app(F.admin, &r), UA_STATUSCODE_GOOD);
    record mine;
    copy_record(&mine, &r);
    set_url(&mine, 0, "opc.tcp://mine.zone-a.example:4840");
    int c0 = hooks(), e0 = __atomic_load_n(&entered1, __ATOMIC_SEQ_CST);
    set_gate(&gate1, 1);
    UA_StatusCode got;
    UA_Variant in;
    if(action == GDS_REGISTRATION_UPDATE) {
        UA_Variant_setScalar(&in, &mine.rec, record_type());
        (void)send_call(s->zonea, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, &in, &got);
    } else {
        UA_Variant_setScalar(&in, &r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        (void)send_call(s->zonea, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, &got);
    }
    (void)reaches(&entered1, e0 + 1);
    if(action == GDS_REGISTRATION_UPDATE) {
        set_url(&r, 0, "opc.tcp://admin.zone-a.example:4840");
        CHECK_EQ_INT(update_app(F.admin, &r), UA_STATUSCODE_GOOD);
    } else {
        CHECK_EQ_INT(unregister_app(F.admin, &r.rec.applicationId), UA_STATUSCODE_GOOD);
    }
    (void)new_rows();
    set_gate(&gate1, 0);
    await(s->zonea, &got);
    CHECK_EQ_INT(got, UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0 + 1);
    if(action == GDS_REGISTRATION_UPDATE)
        CHECK(stored_url(&r, "opc.tcp://admin.zone-a.example:4840"));
    else
        CHECK_EQ_INT(stored(r.uri, NULL), 0);
    row_refused("zonea", CHANGED, &F.zoneaPair);
}

/* (a) the Session is closed while the hook is asked */
static void session_closed(const sessions *s) {
    static record closed, after;
    static UA_StatusCode got, afterGot;
    zrec(&closed, &zoneA, "hold1-closed");
    zrec(&after, &zoneA, "after1");
    UA_Client *q = connect_as(&F.zoneaPair, "zonea");
    if(!CHECK(q != NULL))
        return;
    int e1 = __atomic_load_n(&entered1, __ATOMIC_SEQ_CST);
    set_gate(&gate1, 1);
    (void)send_register(q, &closed, &got);
    (void)reaches(&entered1, e1 + 1);
    UA_NodeId sid;
    pthread_mutex_lock(&lastLock);
    CHECK(UA_NodeId_copy(&last.session, &sid) == UA_STATUSCODE_GOOD);
    pthread_mutex_unlock(&lastLock);
    drop(q);
    for(int i = 0; i < 500 && gds_access_session_live(&sid); i++)
        (void)usleep(10000);
    CHECK(!gds_access_session_live(&sid));
    UA_NodeId_clear(&sid);
    (void)new_rows();
    (void)send_register(s->zonea, &after, &afterGot);
    set_gate(&gate1, 0);
    await(s->zonea, &afterGot);
    CHECK_EQ_INT(afterGot, UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(stored(closed.uri, NULL), 0);
    row_hook(true, "zonea", "application registered", &F.zoneaPair);
}

/* (b) and (c): cancelled, with a yes and with a no */
static void cancelled_calls(const sessions *s) {
    static record cancel, deny, after[2];
    static UA_StatusCode got, afterGot;
    zrec(&cancel, &zoneA, "hold1-cancel");
    zrec(&deny, &zoneB, "hold1-refused");
    zrec(&after[0], &zoneA, "after2");
    zrec(&after[1], &zoneA, "after3");
    record *cancels[] = {&cancel, &deny};
    for(size_t i = 0; i < 2; i++) {
        int e1 = __atomic_load_n(&entered1, __ATOMIC_SEQ_CST);
        set_gate(&gate1, 1);
        UA_UInt32 id = send_register(s->zonea, cancels[i], &got), n = 0;
        (void)reaches(&entered1, e1 + 1);
        CHECK_EQ_INT(UA_Client_cancelByRequestId(s->zonea, id, &n), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(n, 1);
        await(s->zonea, &got);
        CHECK_EQ_INT(got, UA_STATUSCODE_BADREQUESTCANCELLEDBYCLIENT);
        (void)new_rows();
        (void)send_register(s->zonea, &after[i], &afterGot);
        set_gate(&gate1, 0);
        await(s->zonea, &afterGot);
        CHECK_EQ_INT(afterGot, UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(stored(cancels[i]->uri, NULL), 0);
        if(i == 0) {
            row_hook(true, "zonea", "application registered", &F.zoneaPair);
        } else if(CHECK_EQ_INT(new_rows(), 2)) {
            char m[MSG_MAX];
            (void)snprintf(m, sizeof(m), "BadUserAccessDenied; certificate %s", F.zoneaPair.sha);
            /* the two jobs may be drained together, in either order */
            size_t no = rows[0].status ? 1 : 0;
            CHECK(row_is(&rows[no], false, "zonea", m));
            CHECK(rows[1 - no].status);
        }
    }
}

/* Closed and cancelled calls (case 14). Three workers are held, one is free:
 * each answer to a later call shows that the job before it was handled. */
static void closed_and_cancelled(const sessions *s) {
    limits_full();
    static record p[3];
    static UA_StatusCode pGot[3];
    UA_Client *cp = connect_as(&F.zoneaPair, "zonea");
    if(!CHECK(cp != NULL))
        return;
    int e2 = __atomic_load_n(&entered2, __ATOMIC_SEQ_CST);
    set_gate(&gate2, 1);
    for(size_t i = 0; i < 3; i++) {
        char id[32];
        (void)snprintf(id, sizeof(id), "hold2-%zu", i);
        zrec(&p[i], &zoneA, id);
        (void)send_register(cp, &p[i], &pGot[i]);
    }
    (void)reaches(&entered2, e2 + 3);
    session_closed(s);
    cancelled_calls(s);
    set_gate(&gate2, 0);
    for(size_t i = 0; i < 3; i++) {
        await(cp, &pGot[i]);
        CHECK_EQ_INT(pGot[i], UA_STATUSCODE_GOOD);
    }
    drop(cp);
}

static void queue_full(const sessions *s) {
    limits_full();
    static record r[GDS_PLUGIN_QUEUE + 1];
    static UA_StatusCode got[GDS_PLUGIN_QUEUE + 1];
    int c0 = hooks();
    set_gate(&gate1, 1);
    (void)new_rows();
    for(size_t i = 0; i <= GDS_PLUGIN_QUEUE; i++) {
        char id[32];
        (void)snprintf(id, sizeof(id), "hold1-q%zu", i);
        zrec(&r[i], &zoneA, id);
        (void)send_register(s->zonea, &r[i], &got[i]);
    }
    await(s->zonea, &got[GDS_PLUGIN_QUEUE]);
    CHECK_EQ_INT(got[GDS_PLUGIN_QUEUE], UA_STATUSCODE_BADSERVERTOOBUSY);
    char m[MSG_MAX];
    (void)snprintf(m, sizeof(m), "BadServerTooBusy; certificate %s", F.zoneaPair.sha);
    if(CHECK_EQ_INT(new_rows(), 1))
        CHECK(row_is(&rows[0], false, "zonea", m));
    set_gate(&gate1, 0);
    size_t good = 0;
    for(size_t i = 0; i < GDS_PLUGIN_QUEUE; i++) {
        await(s->zonea, &got[i]);
        good += got[i] == UA_STATUSCODE_GOOD;
    }
    CHECK_EQ_INT(good, GDS_PLUGIN_QUEUE);
    CHECK_EQ_INT(hooks(), c0 + GDS_PLUGIN_QUEUE);
    CHECK_EQ_INT(new_rows(), GDS_PLUGIN_QUEUE);
}

static void providers(const sessions *s) {
    limits_full();
    record r;
    zrec(&r, &zoneA, "provider");
    __atomic_store_n(&providerFails, 1, __ATOMIC_SEQ_CST);
    int c0 = hooks();
    (void)new_rows();
    CHECK_EQ_INT(register_app(s->zonea, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0);
    row_refused("zonea", NULL, &F.zoneaPair);
    __atomic_store_n(&providerFails, 0, __ATOMIC_SEQ_CST);
    CHECK_EQ_INT(register_app(s->zonea, &r), UA_STATUSCODE_GOOD);
    pthread_mutex_lock(&lastLock);
    CHECK(last.privilege);
    pthread_mutex_unlock(&lastLock);
}

static bool renewal_waits(application *a) {
    UA_ByteString key = UA_BYTESTRING_NULL, csr = UA_BYTESTRING_NULL;
    UA_Client *c = connect_as(&a->p, NULL);
    bool ok = CHECK(c != NULL) && CHECK(make_csr(a->r.uri, &key, &csr));
    if(ok) {
        UA_NodeId none = UA_NODEID_NULL;
        UA_Variant in[4];
        UA_Variant_setScalar(&in[0], &a->r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &none, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
        ok = CHECK_EQ_INT(directory(c, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, NULL),
                          UA_STATUSCODE_GOOD);
    }
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&csr);
    drop(c);
    return ok;
}

/* While a renewal is Received: no new name, whoever looked at it, except
 * under approval "auto" (cases 6 and A9) */
static void open_request(const sessions *s) {
    limits_full();
    application a;
    if(!enrol(&a, "open")) {
        pair_clear(&a.p);
        return;
    }
    gds_worker_stop(F.s); /* approved on arrival, not signed */
    if(renewal_waits(&a)) {
        int c0 = hooks();
        set_url(&a.r, 1, "opc.tcp://more.zone-a.example:4840");
        (void)new_rows();
        CHECK_EQ_INT(update_app(s->zonea, &a.r), UA_STATUSCODE_BADINVALIDSTATE);
        CHECK_EQ_INT(hooks(), c0 + 1);
        UA_ApplicationRecordDataType now;
        CHECK_EQ_INT(stored(a.r.uri, &now), 1);
        CHECK_EQ_INT(now.discoveryUrlsSize, 1);
        UA_ApplicationRecordDataType_clear(&now);
        CHECK_EQ_INT(new_rows(), 0);
        a.r.rec.discoveryUrlsSize = 1;
        a.r.rec.productUri = UA_STRING("urn:opengds:test:product2");
        CHECK_EQ_INT(update_app(s->zonea, &a.r), UA_STATUSCODE_GOOD);
        F.s->approval = GDS_APPROVE_ALL;
        set_url(&a.r, 1, "opc.tcp://more.zone-a.example:4840");
        CHECK_EQ_INT(update_app(s->zonea, &a.r), UA_STATUSCODE_GOOD);
        F.s->approval = GDS_APPROVE_RENEWALS;
    }
    F.s->workStop = false;
    CHECK(gds_worker_start(F.s) == GDS_OK);
    pair_clear(&a.p);
}

static void standby(const sessions *s) {
    limits_full();
    CHECK(gds_server_set_role(F.s, GDS_NODE_STANDBY, 150, 0) == GDS_OK);
    record r;
    zrec(&r, &zoneA, "standby");
    int c0 = hooks();
    (void)new_rows();
    CHECK_EQ_INT(register_app(s->zonea, &r), UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(hooks(), c0);
    CHECK_EQ_INT(new_rows(), 0);
}

static void hook_cases(void) {
    sessions s = {connect_as(&F.zoneaPair, "zonea"), connect_as(&F.certB, NULL),
                  connect_as(&F.plainPair, "plain")};
    if(CHECK(s.zonea && s.b && s.plain)) {
        record ra, rb;
        attribute(&s);
        registered(&s, &ra, &rb);
        refused_by_hook(&s);
        updates(&s, &ra, &rb);
        unregisters(&s, &rb);
        never_asked(&s);
        others_and_revoked();
        floods();
        large_input(&s);
        overtaken(&s, GDS_REGISTRATION_UPDATE);
        overtaken(&s, GDS_REGISTRATION_UNREGISTER);
        closed_and_cancelled(&s);
        queue_full(&s);
        providers(&s);
        open_request(&s);
        standby(&s);
    }
    drop(s.zonea);
    drop(s.b);
    drop(s.plain);
}

/* Names, where an approval hook and a push target leave nobody looking */
static void name_cases(void) {
    application a;
    UA_Client *zonea = connect_as(&F.zoneaPair, "zonea");
    if(!enrol(&a, "names") || !CHECK(zonea != NULL)) {
        pair_clear(&a.p);
        drop(zonea);
        return;
    }
    UA_Client *app = connect_as(&a.p, NULL);
    set_url(&a.r, 1, "opc.tcp://one.zone-a.example:4840");
    int c0 = hooks();
    if(CHECK(app != NULL))
        CHECK_EQ_INT(update_app(app, &a.r), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0);
    CHECK_EQ_INT(update_app(zonea, &a.r), UA_STATUSCODE_GOOD);
    const UA_Guid *id = &a.r.rec.applicationId.identifier.guid;
    gds_lock(F.s);
    CHECK(gds_store_push_target_put(F.store, id, "opc.tcp://p.example:4840", true) == GDS_OK);
    gds_unlock(F.s);
    set_url(&a.r, 2, "opc.tcp://two.zone-a.example:4840");
    CHECK_EQ_INT(update_app(zonea, &a.r), UA_STATUSCODE_GOOD);
    gds_lock(F.s);
    CHECK(gds_store_push_target_delete(F.store, id) == GDS_OK);
    gds_unlock(F.s);
    drop(app);
    drop(zonea);
    pair_clear(&a.p);
}

/* ---- the server ---- */

static UA_Boolean running = true;

static void *loop_main(void *arg) {
    CHECK(gds_server_run(arg, &running) == GDS_OK);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

static bool wait_listening(UA_UInt16 port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for(int i = 0; i < 200; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        bool up = fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0;
        if(fd >= 0)
            (void)close(fd);
        if(up)
            return true;
        (void)usleep(50000);
    }
    return false;
}

static pthread_t loopThread;

static bool start_loop(void) {
    running = true;
    if(!CHECK(pthread_create(&loopThread, NULL, loop_main, F.s) == 0))
        return false;
    return CHECK(wait_listening(F.cfg.port));
}

static void stop_loop(void) {
    (void)UA_Server_addTimedCallback(gds_server_ua(F.s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loopThread, NULL);
}

static void delete_server(void) {
    gds_server_delete(F.s);
    F.s = NULL;
}

/* Runs F.s, with a session of the administrator, around cases */
static void serve(void (*cases)(void)) {
    if(start_loop()) {
        F.admin = connect_as(&F.adminPair, "admin");
        if(CHECK(F.admin != NULL))
            cases();
        drop(F.admin);
        F.admin = NULL;
        stop_loop();
    }
    delete_server();
}

static bool new_server(void) {
    if(!CHECK(gds_server_new(&F.cfg, &F.s) == GDS_OK))
        return false;
    gds_refused_audit_clock(F.s, fake_clock);
    return true;
}

/* Opens gate1 once gds_server_delete of the server has told the plugin
 * workers to stop. The gate holds them, so the server is there until then. */
static void *open_at_stop(void *arg) {
    gds_server *s = arg;
    bool stop = false;
    for(int i = 0; i < 3000 && !stop; i++) {
        pthread_mutex_lock(&s->plugLock);
        stop = s->plugStop;
        pthread_mutex_unlock(&s->plugLock);
        if(!stop)
            (void)usleep(10000);
    }
    if(!stop)
        (void)fprintf(stderr, "gds_server_delete: no stop for the workers within 30 s\n");
    CHECK(stop);
    set_gate(&gate1, 0);
    return NULL;
}

/* A9: calls that wait for the hook at gds_server_delete are still asked, and
 * carried out or refused */
static void delete_cases(void) {
    if(!new_server() ||
       !CHECK(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL) == GDS_OK) ||
       !start_loop()) {
        delete_server();
        return;
    }
    UA_Client *zonea = connect_as(&F.zoneaPair, "zonea");
    static record r[GDS_PLUGIN_WORKERS + 2];
    static UA_StatusCode got[GDS_PLUGIN_WORKERS + 2];
    int c0 = hooks(), e0 = __atomic_load_n(&entered1, __ATOMIC_SEQ_CST);
    bool held = false;
    set_gate(&gate1, 1);
    (void)new_rows();
    if(CHECK(zonea != NULL)) {
        for(size_t i = 0; i < GDS_PLUGIN_WORKERS + 2; i++) {
            char id[32];
            (void)snprintf(id, sizeof(id), "hold1-end%zu", i);
            zrec(&r[i], i == GDS_PLUGIN_WORKERS + 1 ? &zoneB : &zoneA, id);
            (void)send_register(zonea, &r[i], &got[i]);
        }
        held = reaches(&entered1, e0 + GDS_PLUGIN_WORKERS);
        /* the two that no worker has reached yet are on the server */
        bool v = false;
        CHECK_EQ_INT(read_property(zonea, &v), UA_STATUSCODE_GOOD);
    }
    stop_loop();
    CHECK_EQ_INT(hooks(), c0 + GDS_PLUGIN_WORKERS);
    pthread_t opener;
    /* with no worker held, the server can be gone before the opener looks */
    bool opening = held && CHECK(pthread_create(&opener, NULL, open_at_stop, F.s) == 0);
    if(!opening)
        set_gate(&gate1, 0);
    delete_server();
    if(opening)
        (void)pthread_join(opener, NULL);
    CHECK_EQ_INT(hooks(), c0 + GDS_PLUGIN_WORKERS + 2);
    for(size_t i = 0; i < GDS_PLUGIN_WORKERS + 2; i++) {
        UA_String u = UA_STRING(r[i].uri);
        UA_ApplicationRecordDataType *found = NULL;
        size_t n = 0;
        CHECK(gds_store_app_find_uri(F.store, &u, MAX_LIST, &found, &n) == GDS_OK);
        CHECK_EQ_INT(n, i == GDS_PLUGIN_WORKERS + 1 ? 0 : 1);
        UA_Array_delete(found, n, record_type());
    }
    CHECK_EQ_INT(new_rows(), GDS_PLUGIN_WORKERS + 2);
    if(zonea)
        UA_Client_delete(zonea);
}

/* The setter for a program that turns the loop itself */
static void own_loop(void) {
    if(!new_server())
        return;
    CHECK(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL) == GDS_OK);
    UA_Server *ua = gds_server_ua(F.s);
    if(CHECK_EQ_INT(UA_Server_run_startup(ua), UA_STATUSCODE_GOOD)) {
        CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, NULL, NULL), GDS_OK);
        (void)UA_Server_run_iterate(ua, false);
        (void)UA_Server_run_iterate(ua, false);
        CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL), GDS_ESTATE);
        CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, NULL, NULL), GDS_ESTATE);
        CHECK_EQ_INT(UA_Server_run_shutdown(ua), UA_STATUSCODE_GOOD);
    }
    delete_server();
}

static bool property_there(void) {
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    return UA_Server_readNodeClass(gds_server_ua(F.s), UA_NODEID_STRING(1, PROPERTY), &nc) ==
           UA_STATUSCODE_GOOD;
}

/* The program's own node of the Property's NodeId */
static void own_node_cases(void) {
    UA_Client *plain = connect_as(&F.plainPair, "plain");
    if(!CHECK(plain != NULL))
        return;
    record r;
    zrec(&r, &zoneA, "own-node");
    int c0 = hooks();
    CHECK_EQ_INT(register_app(plain, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hooks(), c0);
    executable(plain, false, false, false);
    bool v = false;
    CHECK_EQ_INT(read_property(plain, &v), UA_STATUSCODE_GOOD);
    CHECK(v);
    drop(plain);
}

static void own_node(void) {
    if(!new_server())
        return;
    UA_Boolean yes = true;
    UA_VariableAttributes va = UA_VariableAttributes_default;
    UA_Variant_setScalar(&va.value, &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    va.dataType = UA_TYPES[UA_TYPES_BOOLEAN].typeId;
    CHECK_EQ_INT(UA_Server_addVariableNode(
                     gds_server_ua(F.s), UA_NODEID_STRING(1, PROPERTY),
                     UA_NS0ID(OBJECTSFOLDER), UA_NS0ID(ORGANIZES),
                     UA_QUALIFIEDNAME(1, "Mine"), UA_NS0ID(BASEDATAVARIABLETYPE), va, NULL, NULL),
                 UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL), GDS_EEXISTS);
    CHECK_EQ_INT(gds_server_set_registration_rights_hook(F.s, NULL, NULL), GDS_OK);
    CHECK(property_there());
    serve(own_node_cases);
}

static bool load_users(const char *dir, gds_users *users) {
    char path[1200], hash[256], text[2048];
    if(!CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK))
        return false;
    (void)snprintf(text, sizeof(text),
                   "admin DiscoveryAdmin,CertificateAuthorityAdmin %s\n"
                   "secadm SecurityAdmin %s\ncaonly CertificateAuthorityAdmin %s\n"
                   "zonea - %s\nplain - %s\n",
                   hash, hash, hash, hash, hash);
    return CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) &&
           CHECK(gds_file_write_atomic(path, text, strlen(text), 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, users) == GDS_OK);
}

static void test_served(const char *dir) {
    static gds_users users;
    if(!load_users(dir, &users))
        return;
    gds_server_config *cfg = &F.cfg;
    cfg->port = (UA_UInt16)(6500 + getpid() % 100);
    cfg->loopbackOnly = true;
    cfg->applicationUri = TEST_URI;
    cfg->productUri = "urn:opengds:test";
    cfg->applicationName = "OpenGDS registration rights test";
    cfg->ownCert = (gds_buf){F.own.cert.data, F.own.cert.length};
    cfg->ownKey = (gds_buf){F.own.key.data, F.own.key.length};
    cfg->store = F.store;
    cfg->ca = F.ca;
    cfg->users = &users;
    cfg->approval = GDS_APPROVE_RENEWALS;
    (void)snprintf(F.url, sizeof(F.url), "opc.tcp://127.0.0.1:%u", (unsigned)cfg->port);

    /* case 1: no hook, and a removed one */
    if(new_server())
        serve(nothing_changes);
    if(new_server()) {
        CHECK(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL) == GDS_OK);
        CHECK(property_there());
        CHECK(gds_server_set_registration_rights_hook(F.s, deny_all, NULL) == GDS_OK);
        CHECK(gds_server_set_registration_rights_hook(F.s, NULL, NULL) == GDS_OK);
        CHECK(!property_there());
        serve(nothing_changes);
    }
    static const gds_privilege_provider provider = {GDS_PLUGIN_ABI_MAJOR, GDS_PLUGIN_ABI_MINOR,
                                                    sizeof(gds_privilege_provider), NULL, grant};
    if(new_server()) {
        CHECK(gds_server_add_privilege_provider(F.s, &provider) == GDS_OK);
        CHECK(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL) == GDS_OK);
        serve(hook_cases);
    }
    if(new_server()) {
        CHECK(gds_server_set_approval_hook(F.s, approve, NULL) == GDS_OK);
        CHECK(gds_server_set_registration_rights_hook(F.s, zone_hook, NULL) == GDS_OK);
        serve(name_cases);
    }
    delete_cases();
    own_loop();
    own_node();
}

static bool make_pair(pair *p, const char *cn, const char *uri) {
    (void)snprintf(p->uri, sizeof(p->uri), "%s", uri);
    return CHECK(make_cert(cn, uri, p)) && CHECK(fingerprint(p));
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1100], caDir[1100];
    static uint8_t pw[] = "rights-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    if(!CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK) ||
       !CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK))
        return CHECK_DONE();
    (void)unlink(db);
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    struct {
        pair *p;
        const char *cn, *uri;
    } const certs[] = {{&F.own, "CN=OpenGDS rights test", TEST_URI},
                       {&F.adminPair, "CN=Administrator", TEST_URI ":admin"},
                       {&F.certB, "CN=Zone B administrator", TEST_URI ":b"},
                       {&F.zoneaPair, "CN=Zone A administrator", TEST_URI ":a"},
                       {&F.plainPair, "CN=Somebody", TEST_URI ":plain"},
                       {&F.secadmPair, "CN=Security", TEST_URI ":secadm"},
                       {&F.caonlyPair, "CN=CA", TEST_URI ":caonly"}};
    bool ok = CHECK(gds_ca_openssl_open(&cc, &F.ca) == GDS_OK) &&
              CHECK(gds_store_open(db, &F.store) == GDS_OK);
    for(size_t i = 0; ok && i < sizeof(certs) / sizeof(certs[0]); i++)
        ok = make_pair(certs[i].p, certs[i].cn, certs[i].uri);
    if(ok)
        test_served(argv[1]);
    for(size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++)
        pair_clear(certs[i].p);
    UA_NodeId_clear(&last.session);
    UA_ByteString_clear(&last.cert);
    gds_store_close(F.store);
    gds_ca_close(F.ca);
    return CHECK_DONE();
}
