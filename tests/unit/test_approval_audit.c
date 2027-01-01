/* OpenGDS unit test: who receives the approval dialogs, and the audit
 * record of their answers (gds_approvals.c).
 *
 * Over real clients: a SecurityAdmin and a RegistrationAuthorityAdmin get
 * the dialog of a waiting request, live and by ConditionRefresh
 * (OPC 10000-9 §5.5.7); a DiscoveryAdmin, an Observer and an anonymous
 * session get nothing. Every answer a RegistrationAuthorityAdmin gives,
 * refused ones too, is an AuditConditionRespondEventType (§5.10.5): in the
 * audit log, in one event for each of the two Roles, and in HistoryRead.
 * The dialog's last event says what was decided, for a certificate and for
 * a KeyCredential request.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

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

#define TEST_URI "urn:opengds:test:approval-audit"
#define APP_URI TEST_URI ":app"
#define CLIENT_URI TEST_URI ":client"
#define SERVICE "urn:opengds:test:approval-audit:broker"
#define PASSWORD "approval-audit-pw-for-the-test"
#define RESPOND_TYPE UA_NS0ID_AUDITCONDITIONRESPONDEVENTTYPE
#define DIALOG_TYPE UA_NS0ID_DIALOGCONDITIONTYPE

/* ---- what a client received ---- */

enum {
    F_TYPE,
    F_SOURCE_NODE,
    F_SOURCE_NAME,
    F_MESSAGE,
    F_RETAIN,
    F_USER,
    F_STATUS,
    F_METHOD,
    F_ARGS,
    F_RESPONSE,
    F_N
};

static const struct {
    const char *name;
    UA_UInt32 type;
} FIELDS[F_N] = {{"EventType", UA_NS0ID_BASEEVENTTYPE},
                 {"SourceNode", UA_NS0ID_BASEEVENTTYPE},
                 {"SourceName", UA_NS0ID_BASEEVENTTYPE},
                 {"Message", UA_NS0ID_BASEEVENTTYPE},
                 {"Retain", UA_NS0ID_CONDITIONTYPE},
                 {"ClientUserId", UA_NS0ID_AUDITEVENTTYPE},
                 {"Status", UA_NS0ID_AUDITEVENTTYPE},
                 {"MethodId", UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE},
                 {"InputArguments", UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE},
                 {"SelectedResponse", UA_NS0ID_AUDITCONDITIONRESPONDEVENTTYPE}};

#define MAX_SEEN 32

typedef struct {
    UA_UInt32 type;
    UA_Variant f[F_N];
} seen_event;

typedef struct {
    const char *user; /* NULL: anonymous */
    UA_Client *c;
    size_t n;
    seen_event ev[MAX_SEEN];
    UA_UInt32 subId;
    bool sees; /* receives dialogs and their audit events */
} watcher;

/* The two who see come first. */
static watcher W[5] = {{.user = "secadm", .sees = true},
                       {.user = "ra", .sees = true},
                       {.user = "disc"},
                       {.user = "obs"},
                       {.user = NULL}};
#define N_WATCHERS (sizeof(W) / sizeof(W[0]))

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap fields) {
    (void)c, (void)subId, (void)subCtx, (void)monId;
    watcher *w = monCtx;
    if(w->n == MAX_SEEN || fields.mapSize != F_N)
        return;
    const UA_Variant *t = &fields.map[F_TYPE].value;
    if(!UA_Variant_hasScalarType(t, &UA_TYPES[UA_TYPES_NODEID]))
        return;
    UA_UInt32 type = ((const UA_NodeId *)t->data)->identifier.numeric;
    if(type != RESPOND_TYPE && type != DIALOG_TYPE)
        return; /* RefreshStart and End, other audit events */
    seen_event *e = &w->ev[w->n];
    e->type = type;
    for(size_t i = 0; i < F_N; i++)
        if(UA_Variant_copy(&fields.map[i].value, &e->f[i]) != UA_STATUSCODE_GOOD)
            return;
    w->n++;
}

static void seen_reset(void) {
    for(size_t i = 0; i < N_WATCHERS; i++) {
        for(size_t k = 0; k < W[i].n; k++)
            for(size_t f = 0; f < F_N; f++)
                UA_Variant_clear(&W[i].ev[k].f[f]);
        W[i].n = 0;
    }
}

static void iterate_all(int rounds) {
    for(int i = 0; i < rounds; i++)
        for(size_t k = 0; k < N_WATCHERS; k++)
            (void)UA_Client_run_iterate(W[k].c, 10);
}

/* Until both who see have `want` events, then long enough for anything
 * more, to them or to the others. */
static bool wait_seen(size_t want) {
    for(int i = 0; i < 300 && (W[0].n < want || W[1].n < want); i++)
        iterate_all(1);
    iterate_all(20);
    bool ok = true;
    for(size_t k = 0; k < N_WATCHERS; k++) {
        size_t w = W[k].sees ? want : 0;
        if(W[k].n != w) {
            fprintf(stderr, "%s: %zu events, want %zu\n", W[k].user ? W[k].user : "anonymous",
                    W[k].n, w);
            ok = false;
        }
    }
    return ok;
}

static bool str_is(const UA_Variant *v, const char *want) {
    const UA_String *s = NULL;
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING]))
        s = v->data;
    else if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]))
        s = &((const UA_LocalizedText *)v->data)->text;
    UA_String w = UA_STRING((char *)(uintptr_t)want);
    bool ok = s && UA_String_equal(s, &w);
    if(!ok && s)
        fprintf(stderr, "got \"%.*s\", want \"%s\"\n", (int)s->length, (const char *)s->data,
                want);
    return ok;
}

static bool bool_is(const UA_Variant *v, bool want) {
    return UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_BOOLEAN]) &&
           *(const UA_Boolean *)v->data == want;
}

static bool node_is(const UA_Variant *v, const UA_NodeId *want) {
    return UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_NODEID]) &&
           UA_NodeId_equal(v->data, want);
}

/* ---- clients ---- */

static UA_SimpleAttributeOperand select_of(UA_UInt32 type, UA_QualifiedName *path) {
    UA_SimpleAttributeOperand o;
    UA_SimpleAttributeOperand_init(&o);
    o.typeDefinitionId = UA_NODEID_NUMERIC(0, type);
    o.browsePath = path;
    o.browsePathSize = 1;
    o.attributeId = UA_ATTRIBUTEID_VALUE;
    return o;
}

static void filter_of(UA_SimpleAttributeOperand *sel, UA_QualifiedName *names,
                      UA_EventFilter *filter) {
    for(size_t i = 0; i < F_N; i++) {
        names[i] = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)FIELDS[i].name);
        sel[i] = select_of(FIELDS[i].type, &names[i]);
    }
    UA_EventFilter_init(filter);
    filter->selectClauses = sel;
    filter->selectClausesSize = F_N;
}

static UA_StatusCode subscribe(watcher *w) {
    UA_CreateSubscriptionRequest req = UA_CreateSubscriptionRequest_default();
    req.requestedPublishingInterval = 20.0;
    UA_CreateSubscriptionResponse sr =
        UA_Client_Subscriptions_create(w->c, req, NULL, NULL, NULL);
    UA_StatusCode r = sr.responseHeader.serviceResult;
    w->subId = sr.subscriptionId;
    UA_CreateSubscriptionResponse_clear(&sr);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_SimpleAttributeOperand sel[F_N];
    UA_QualifiedName names[F_N];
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
        w->c, w->subId, UA_TIMESTAMPSTORETURN_BOTH, item, w, on_event, NULL);
    r = mr.statusCode;
    UA_MonitoredItemCreateResult_clear(&mr);
    return r;
}

static UA_Client *connect_as(const char *user, const char *url, UA_ByteString *serverCert) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=approval audit client")};
    UA_String san[] = {UA_STRING_STATIC("URI:" CLIENT_URI), UA_STRING_STATIC("DNS:localhost")};
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    UA_Client *c = NULL;
    if(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                            &key, &cert) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, cert, key, serverCert, 1, NULL, 0) ==
           UA_STATUSCODE_GOOD) {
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
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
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

static UA_StatusCode call(UA_Client *c, UA_NodeId obj, UA_NodeId method, UA_Variant *in, size_t n,
                          UA_NodeId *out) {
    size_t nOut = 0;
    UA_Variant *o = NULL;
    UA_StatusCode r = UA_Client_call(c, obj, method, n, in, &nOut, &o);
    if(r == UA_STATUSCODE_GOOD && out &&
       !(nOut == 1 && UA_Variant_hasScalarType(&o[0], &UA_TYPES[UA_TYPES_NODEID]) &&
         UA_NodeId_copy(o[0].data, out) == UA_STATUSCODE_GOOD))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_Array_delete(o, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode refresh(watcher *w) {
    UA_Variant in;
    UA_Variant_setScalar(&in, &w->subId, &UA_TYPES[UA_TYPES_UINT32]);
    return call(w->c, UA_NODEID_NUMERIC(0, UA_NS0ID_CONDITIONTYPE),
                UA_NODEID_NUMERIC(0, UA_NS0ID_CONDITIONTYPE_CONDITIONREFRESH), &in, 1, NULL);
}

/* Respond2 with locale and comment, or Respond when comment is NULL. */
static UA_StatusCode respond(UA_Client *c, const UA_NodeId *d, UA_Int32 resp, const char *locale,
                             const char *comment) {
    UA_Variant in[2];
    UA_LocalizedText lt = UA_LOCALIZEDTEXT((char *)(uintptr_t)locale,
                                           (char *)(uintptr_t)(comment ? comment : ""));
    UA_Variant_setScalar(&in[0], &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&in[1], &lt, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    UA_UInt32 m = comment ? UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2
                          : UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND;
    return call(c, *d, UA_NODEID_NUMERIC(0, m), in, comment ? 2 : 1, NULL);
}

/* StartSigningRequest; *dialog is the NodeId of the request's dialog. */
static UA_StatusCode start(UA_Client *c, UA_UInt16 ns, const UA_Guid *app, UA_NodeId *dialog) {
    gds_buf csr = {0};
    if(csr_rsa(APP_URI, &csr) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_NodeId appId = UA_NODEID_GUID(ns, *app);
    UA_NodeId group = UA_NODEID_NUMERIC(
        ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId type = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_ByteString csrBs = {csr.len, csr.data};
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csrBs, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_NodeId req = UA_NODEID_NULL;
    UA_StatusCode r = call(c, UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY),
                           UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST), in, 4,
                           &req);
    if(r == UA_STATUSCODE_GOOD)
        *dialog = UA_NODEID_GUID(1, req.identifier.guid);
    gds_buf_free(&csr);
    return r;
}

/* "Certificate request <id> from <uri> <what>", or the KeyCredential one. */
static const char *text_of(const UA_NodeId *d, bool kc, const char *what, char *out, size_t len) {
    UA_String id = UA_STRING_NULL;
    if(UA_Guid_print(&d->identifier.guid, &id) != UA_STATUSCODE_GOOD)
        return "";
    int n = kc ? snprintf(out, len, "KeyCredential request %.*s from " APP_URI " for " SERVICE
                                    " %s",
                          (int)id.length, (const char *)id.data, what)
               : snprintf(out, len, "Certificate request %.*s from " APP_URI " %s",
                          (int)id.length, (const char *)id.data, what);
    UA_String_clear(&id);
    return n > 0 && (size_t)n < len ? out : "";
}

/* ---- the checks of one answer ---- */

typedef struct {
    const UA_NodeId *dialog;
    bool respond2, status;
    UA_UInt32 response;
    const char *message, *comment;
} answer;

static bool is_audit(const seen_event *e, const answer *a) {
    UA_NodeId method = a->respond2 ? UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND2)
                                   : UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND);
    if(!CHECK_EQ_INT(e->type, RESPOND_TYPE))
        return false;
    bool ok = CHECK(node_is(&e->f[F_SOURCE_NODE], a->dialog));
    ok &= CHECK(str_is(&e->f[F_SOURCE_NAME], a->respond2 ? "Method/Respond2" : "Method/Respond"));
    ok &= CHECK(str_is(&e->f[F_MESSAGE], a->message));
    ok &= CHECK(str_is(&e->f[F_USER], "ra"));
    ok &= CHECK(bool_is(&e->f[F_STATUS], a->status));
    ok &= CHECK(node_is(&e->f[F_METHOD], &method));
    const UA_Variant *resp = &e->f[F_RESPONSE];
    ok &= CHECK(UA_Variant_hasScalarType(resp, &UA_TYPES[UA_TYPES_UINT32]) &&
                *(const UA_UInt32 *)resp->data == a->response);
    const UA_Variant *args = &e->f[F_ARGS];
    size_t n = a->respond2 ? 2 : 1;
    if(!CHECK(args->type == &UA_TYPES[UA_TYPES_VARIANT] && args->arrayLength == n))
        return false;
    const UA_Variant *av = args->data;
    ok &= CHECK(UA_Variant_hasScalarType(&av[0], &UA_TYPES[UA_TYPES_INT32]) &&
                *(const UA_Int32 *)av[0].data == (UA_Int32)a->response);
    if(a->comment)
        ok &= CHECK(str_is(&av[1], a->comment));
    return ok;
}

/* Each of the two who see has the audit event and, for a Good answer, then
 * the dialog's last event with the same Message. */
static void check_answer(const answer *a) {
    if(!CHECK(wait_seen(a->status ? 2 : 1)))
        return;
    for(size_t k = 0; k < 2; k++) {
        CHECK(is_audit(&W[k].ev[0], a));
        if(!a->status)
            continue;
        const seen_event *d = &W[k].ev[1];
        CHECK_EQ_INT(d->type, DIALOG_TYPE);
        CHECK(bool_is(&d->f[F_RETAIN], false));
        CHECK(str_is(&d->f[F_MESSAGE], a->message));
    }
}

/* Both who see have the dialog, waiting. */
static void check_dialog(const UA_NodeId *dialog, bool kc) {
    char text[512];
    if(!CHECK(wait_seen(1)))
        return;
    for(size_t k = 0; k < 2; k++) {
        CHECK_EQ_INT(W[k].ev[0].type, DIALOG_TYPE);
        CHECK(bool_is(&W[k].ev[0].f[F_RETAIN], true));
        CHECK(str_is(&W[k].ev[0].f[F_MESSAGE],
                     text_of(dialog, kc, "awaits approval", text, sizeof(text))));
    }
}

/* A refused answer whose Comment and LocaleId are over what the store takes
 * in one record: it holds both cut, at a whole UTF-8 sequence, and says so. */
#define CUT_MARK " [cut: 68976 bytes]"
static char cutComment[1023 + sizeof(CUT_MARK)];

static void check_cut(UA_Client *ra, const UA_NodeId *d) {
    static char text[70000], locale[70000];
    memset(text, 'x', sizeof(text) - 1);
    text[1023] = (char)0xc3; /* "é", over the limit's 1,024th byte */
    text[1024] = (char)0xa9;
    memset(locale, 'l', sizeof(locale) - 1);
    memset(cutComment, 'x', 1023);
    memcpy(cutComment + 1023, CUT_MARK, sizeof(CUT_MARK));
    seen_reset();
    CHECK_EQ_INT(respond(ra, d, 0, locale, text), UA_STATUSCODE_BADINVALIDARGUMENT);
    answer refused = {d, true, false, 0, "BadInvalidArgument", cutComment};
    check_answer(&refused);
    const UA_Variant *args = &W[0].ev[0].f[F_ARGS];
    if(W[0].n && args->arrayLength == 2) {
        const UA_LocalizedText *lt = ((const UA_Variant *)args->data)[1].data;
        CHECK_EQ_INT(lt->locale.length, 64 + strlen(" [cut: 69935 bytes]"));
    }
}

/* ---- the address space ---- */

#define MAX_NODES 128

typedef struct {
    size_t n;
    UA_NodeId id[MAX_NODES];
    UA_NodeClass cls[MAX_NODES];
} node_list;

static UA_StatusCode browse(UA_Client *c, const UA_NodeId *node, node_list *l) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *node;
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    bd.includeSubtypes = true;
    bd.resultMask = UA_BROWSERESULTMASK_NODECLASS;
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.nodesToBrowse = &bd;
    req.nodesToBrowseSize = 1;
    UA_BrowseResponse res = UA_Client_Service_browse(c, req);
    UA_StatusCode r = res.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD)
        r = res.resultsSize == 1 ? res.results[0].statusCode : UA_STATUSCODE_BADUNEXPECTEDERROR;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < res.results[0].referencesSize; i++) {
        const UA_ReferenceDescription *d = &res.results[0].references[i];
        if(CHECK(l->n < MAX_NODES) &&
           CHECK(UA_NodeId_copy(&d->nodeId.nodeId, &l->id[l->n]) == UA_STATUSCODE_GOOD))
            l->cls[l->n++] = d->nodeClass;
    }
    UA_BrowseResponse_clear(&res);
    return r;
}

static void node_list_clear(node_list *l) {
    for(size_t i = 0; i < l->n; i++)
        UA_NodeId_clear(&l->id[i]);
    l->n = 0;
}

/* The BrowseName, and the Value of a Variable: both as `want`. */
static void check_read(UA_Client *c, const UA_NodeId *node, UA_NodeClass cls, UA_StatusCode want) {
    UA_QualifiedName name;
    UA_QualifiedName_init(&name);
    CHECK_EQ_INT(UA_Client_readBrowseNameAttribute(c, *node, &name), want);
    UA_QualifiedName_clear(&name);
    if(cls != UA_NODECLASS_VARIABLE)
        return;
    UA_Variant v;
    UA_Variant_init(&v);
    CHECK_EQ_INT(UA_Client_readValueAttribute(c, *node, &v), want);
    UA_Variant_clear(&v);
}

/* How many of the nodes that Browse lists under Approvals are dialogs. */
static size_t dialogs_listed(UA_Client *c) {
    UA_NodeId approvals = UA_NODEID_STRING(1, "Approvals");
    static node_list l;
    CHECK_EQ_INT(browse(c, &approvals, &l), UA_STATUSCODE_GOOD);
    size_t n = 0, methods = 0;
    for(size_t i = 0; i < l.n; i++) {
        n += l.id[i].namespaceIndex == 1 && l.id[i].identifierType == UA_NODEIDTYPE_GUID;
        methods += l.cls[i] == UA_NODECLASS_METHOD;
    }
    CHECK_EQ_INT(methods, 1); /* GetCertificateRequest is listed to all */
    check_read(c, &approvals, UA_NODECLASS_OBJECT, UA_STATUSCODE_GOOD);
    node_list_clear(&l);
    return n;
}

/* A path from the dialog to its Message, and the list of the type's
 * instances: both find it only for a session that `sees`. */
static void check_listed(UA_Client *c, const UA_NodeId *dialog, bool sees) {
    UA_BrowsePath bp;
    UA_BrowsePath_init(&bp);
    UA_RelativePathElement el;
    UA_RelativePathElement_init(&el);
    el.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    el.includeSubtypes = true;
    el.targetName = UA_QUALIFIEDNAME(0, "Message");
    bp.startingNode = *dialog;
    bp.relativePath.elements = &el;
    bp.relativePath.elementsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePaths = &bp;
    req.browsePathsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsResponse res =
        UA_Client_Service_translateBrowsePathsToNodeIds(c, req);
    CHECK(res.resultsSize == 1 && res.results[0].targetsSize == (sees ? 1u : 0u));
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&res);
    /* the type's instances do not list it either */
    UA_NodeId type = UA_NODEID_NUMERIC(0, DIALOG_TYPE);
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = type;
    bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
    bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASTYPEDEFINITION);
    UA_BrowseRequest br;
    UA_BrowseRequest_init(&br);
    br.nodesToBrowse = &bd;
    br.nodesToBrowseSize = 1;
    UA_BrowseResponse bres = UA_Client_Service_browse(c, br);
    size_t found = 0;
    for(size_t i = 0; bres.resultsSize == 1 && i < bres.results[0].referencesSize; i++)
        found += UA_NodeId_equal(&bres.results[0].references[i].nodeId.nodeId, dialog);
    CHECK_EQ_INT(found, sees ? 1 : 0);
    UA_BrowseResponse_clear(&bres);
}

/* `waiting` dialogs: the two Roles browse and read this one, its children and
 * their Properties; the others find nothing and may read none of them. */
static void check_nodes(const UA_NodeId *dialog, size_t waiting) {
    static node_list l;
    CHECK_EQ_INT(browse(W[1].c, dialog, &l), UA_STATUSCODE_GOOD);
    for(size_t i = 0, end = l.n; i < end; i++) /* EnabledState/Id and the like */
        if(l.cls[i] == UA_NODECLASS_VARIABLE)
            CHECK_EQ_INT(browse(W[1].c, &l.id[i], &l), UA_STATUSCODE_GOOD);
    CHECK(l.n > 20);
    for(size_t k = 0; k < N_WATCHERS; k++) {
        UA_Client *c = W[k].c;
        bool sees = W[k].sees;
        CHECK_EQ_INT(dialogs_listed(c), sees ? waiting : 0);
        static node_list mine;
        UA_StatusCode want = sees ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADUSERACCESSDENIED;
        CHECK_EQ_INT(browse(c, dialog, &mine), want);
        node_list_clear(&mine);
        check_read(c, dialog, UA_NODECLASS_OBJECT, want);
        size_t nodes = 0;
        for(size_t i = 0; i < l.n; i++) {
            if(l.id[i].namespaceIndex != 1)
                continue; /* the type's Methods */
            nodes++;
            check_read(c, &l.id[i], l.cls[i], want);
        }
        CHECK(nodes > 20);
        check_listed(c, dialog, sees);
    }
    node_list_clear(&l);
}

/* Every node of a dialog's tree, but the type's own Methods (namespace 0),
 * has a GUID NodeId. */
static void check_ids(const UA_NodeId *dialog) {
    static node_list l;
    CHECK_EQ_INT(browse(W[0].c, dialog, &l), UA_STATUSCODE_GOOD);
    for(size_t i = 0; i < l.n; i++) {
        if(l.id[i].namespaceIndex == 0)
            continue;
        CHECK_EQ_INT(l.id[i].namespaceIndex, 1);
        CHECK_EQ_INT(l.id[i].identifierType, UA_NODEIDTYPE_GUID);
        if(l.cls[i] != UA_NODECLASS_METHOD)
            CHECK_EQ_INT(browse(W[0].c, &l.id[i], &l), UA_STATUSCODE_GOOD);
    }
    CHECK(l.n > 20);
    node_list_clear(&l);
}

/* An anonymous session that tries the numbers the library would give to a
 * dialog's nodes learns of none that it may not read. */
#define SCAN_FIRST 50000u
#define SCAN_STEP 1024u
#define SCAN_STEPS 8u
static void check_scan(void) {
    static UA_ReadValueId ids[SCAN_STEP];
    size_t answered = 0, denied = 0;
    for(UA_UInt32 step = 0; step < SCAN_STEPS; step++) {
        for(UA_UInt32 i = 0; i < SCAN_STEP; i++) {
            UA_ReadValueId_init(&ids[i]);
            ids[i].nodeId = UA_NODEID_NUMERIC(1, SCAN_FIRST + step * SCAN_STEP + i);
            ids[i].attributeId = UA_ATTRIBUTEID_BROWSENAME;
        }
        UA_ReadRequest req;
        UA_ReadRequest_init(&req);
        req.nodesToRead = ids;
        req.nodesToReadSize = SCAN_STEP;
        UA_ReadResponse res = UA_Client_Service_read(W[4].c, req);
        for(size_t i = 0; i < res.resultsSize; i++)
            denied += res.results[i].hasStatus &&
                      res.results[i].status == UA_STATUSCODE_BADUSERACCESSDENIED;
        answered += res.resultsSize;
        UA_ReadResponse_clear(&res);
    }
    CHECK_EQ_INT(answered, SCAN_STEPS * SCAN_STEP);
    CHECK_EQ_INT(denied, 0);
}

/* Nothing waits: Approvals is as before for everybody. */
static void check_no_nodes(void) {
    for(size_t k = 0; k < N_WATCHERS; k++)
        CHECK_EQ_INT(dialogs_listed(W[k].c), 0);
}

/* ---- the audit log ---- */

typedef struct {
    size_t n, good, rejected;
    char comments[2048];
    char responses[64]; /* the SelectedResponse of each row, "7;0;" */
} log_rows;

static bool field_named(const UA_String *name, const char *want) {
    size_t n = strlen(want);
    return name->length > n && name->data[name->length - n - 1] == '#' &&
           memcmp(name->data + name->length - n, want, n) == 0;
}

static bool add_response(log_rows *l, const UA_Variant *v) {
    if(!CHECK(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_UINT32])))
        return false;
    size_t used = strlen(l->responses);
    (void)snprintf(l->responses + used, sizeof(l->responses) - used, "%u;",
                   (unsigned)*(const UA_UInt32 *)v->data);
    return true;
}

/* The rejected certificate request (§7.9.12), with the administrator */
static void check_rejection(log_rows *l, const UA_Variant *body) {
    const UA_Variant *item = body->data;
    if(body->arrayLength == 9 &&
       UA_Variant_hasScalarType(&item[0], &UA_TYPES[UA_TYPES_EXPANDEDNODEID]) &&
       ((const UA_ExpandedNodeId *)item[0].data)->nodeId.identifier.numeric ==
           UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE &&
       bool_is(&item[4], false)) {
        l->rejected++;
        CHECK(str_is(&item[6], "ra"));
        CHECK(str_is(&item[3], "rejected: an administrator rejected the request"));
    }
}

/* The record's body (gds_audit.c): type, source, severity, message, status,
 * ServerId, ClientUserId, field names, field values. */
static bool count_row(void *ctx, const gds_audit_row *row) {
    log_rows *l = ctx;
    UA_ByteString body = {row->body.len, row->body.data};
    UA_Variant v;
    if(!CHECK(UA_decodeBinary(&body, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) ==
              UA_STATUSCODE_GOOD))
        return false;
    const UA_Variant *item = v.data;
    check_rejection(l, &v);
    if(v.arrayLength == 9 &&
       UA_Variant_hasScalarType(&item[0], &UA_TYPES[UA_TYPES_EXPANDEDNODEID]) &&
       ((const UA_ExpandedNodeId *)item[0].data)->nodeId.identifier.numeric == RESPOND_TYPE) {
        l->n++;
        CHECK(str_is(&item[6], "ra"));
        l->good += bool_is(&item[4], true) ? 1 : 0;
        const UA_String *names = item[7].data;
        const UA_Variant *values = item[8].data;
        bool response = false;
        for(size_t i = 0; i < item[7].arrayLength; i++) {
            if(field_named(&names[i], "SelectedResponse"))
                response = add_response(l, &values[i]);
            if(!field_named(&names[i], "InputArguments") || values[i].arrayLength != 2)
                continue;
            const UA_Variant *c = &((const UA_Variant *)values[i].data)[1];
            if(UA_Variant_hasScalarType(c, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT])) {
                const UA_String *t = &((const UA_LocalizedText *)c->data)->text;
                size_t used = strlen(l->comments);
                (void)snprintf(l->comments + used, sizeof(l->comments) - used, "%.*s;",
                               (int)t->length, (const char *)t->data);
            }
        }
        CHECK(response);
    }
    UA_Variant_clear(&v);
    return true;
}

static void check_log(gds_server *s) {
    static log_rows l;
    int64_t rows = 0, bad = -1;
    /* the server runs: one thread at a time in the store */
    gds_lock(s);
    CHECK(gds_store_audit_scan(s->store, 1, count_row, &l) == GDS_OK);
    CHECK(gds_store_audit_verify(s->store, &rows, &bad) == GDS_OK);
    gds_unlock(s);
    /* three refused answers and three decisions */
    CHECK_EQ_INT(l.n, 6);
    CHECK_EQ_INT(l.good, 3);
    CHECK_EQ_INT(l.rejected, 1);
    char want[sizeof(l.comments)];
    (void)snprintf(want, sizeof(want), "seven;long locale;%s;known device;unknown device;",
                   cutComment);
    CHECK(strcmp(l.comments, want) == 0);
    CHECK(rows >= 6);
    /* refused 7, then two refused approvals, approve, reject, approve */
    CHECK(strcmp(l.responses, "7;0;0;0;1;0;") == 0);
}

#ifdef UA_ENABLE_HISTORIZING
/* HistoryRead of the Server Object (OPC 10000-11 §6.5.3): the answers, as
 * the live events had them. */
static void check_history(UA_Client *c) {
    UA_SimpleAttributeOperand sel[F_N];
    UA_QualifiedName names[F_N];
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
    size_t found = 0, named = 0;
    if(CHECK(res.responseHeader.serviceResult == UA_STATUSCODE_GOOD && res.resultsSize == 1 &&
             res.results[0].historyData.content.decoded.type == &UA_TYPES[UA_TYPES_HISTORYEVENT])) {
        const UA_HistoryEvent *he = res.results[0].historyData.content.decoded.data;
        for(size_t i = 0; i < he->eventsSize; i++) {
            const UA_Variant *f = he->events[i].eventFields;
            UA_NodeId respondType = UA_NODEID_NUMERIC(0, RESPOND_TYPE);
            if(he->events[i].eventFieldsSize != F_N || !node_is(&f[F_TYPE], &respondType))
                continue;
            found++;
            CHECK(UA_Variant_hasScalarType(&f[F_RESPONSE], &UA_TYPES[UA_TYPES_UINT32]));
            if(UA_Variant_hasScalarType(&f[F_SOURCE_NAME], &UA_TYPES[UA_TYPES_STRING])) {
                const UA_String *s = f[F_SOURCE_NAME].data;
                named += s->length > 7 && memcmp(s->data, "Method/", 7) == 0;
            }
        }
    }
    CHECK_EQ_INT(found, 6);
    CHECK_EQ_INT(named, 6);
    UA_HistoryReadResponse_clear(&res);
}
#endif

/* ---- the cases ---- */

static void test_answers(UA_Client *ca, UA_UInt16 ns, const UA_Guid *app,
                         const UA_NodeId *kcDialog) {
    char text[512];
    UA_Client *ra = W[1].c, *sec = W[0].c;
    /* the KeyCredential request that waited at the start */
    seen_reset();
    for(size_t k = 0; k < N_WATCHERS; k++)
        CHECK_EQ_INT(refresh(&W[k]), UA_STATUSCODE_GOOD);
    check_dialog(kcDialog, true);
    check_nodes(kcDialog, 1); /* raised when the server started */

    UA_NodeId a = UA_NODEID_NULL, b = UA_NODEID_NULL;
    seen_reset();
    if(!CHECK_EQ_INT(start(ca, ns, app, &a), UA_STATUSCODE_GOOD))
        return;
    check_dialog(&a, false);
    seen_reset();
    if(!CHECK_EQ_INT(start(ca, ns, app, &b), UA_STATUSCODE_GOOD))
        return;
    check_dialog(&b, false);
    check_nodes(&a, 3);
    check_ids(kcDialog);
    check_ids(&a);
    check_ids(&b);
    check_scan();

    /* a call the session may not make leaves no record */
    seen_reset();
    CHECK_EQ_INT(respond(sec, &a, 0, "en", "self"), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK(wait_seen(0));

    answer refused = {&a, true, false, 7, "BadDialogResponseInvalid", "seven"};
    CHECK_EQ_INT(respond(ra, &a, 7, "en", "seven"), UA_STATUSCODE_BADDIALOGRESPONSEINVALID);
    check_answer(&refused);
    seen_reset();
    static const char locale[] =
        "en-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    CHECK_EQ_INT(strlen(locale), 64);
    char over[66];
    (void)snprintf(over, sizeof(over), "%sy", locale);
    refused.response = 0;
    refused.message = "BadInvalidArgument";
    refused.comment = "long locale";
    CHECK_EQ_INT(respond(ra, &a, 0, over, "long locale"), UA_STATUSCODE_BADINVALIDARGUMENT);
    check_answer(&refused);
    check_cut(ra, &a);

    seen_reset();
    answer approved = {&a, true, true, 0,
                       text_of(&a, false, "approved", text, sizeof(text)), "known device"};
    CHECK_EQ_INT(respond(ra, &a, 0, locale, "known device"), UA_STATUSCODE_GOOD);
    check_answer(&approved);

    seen_reset();
    answer rejected = {&b, true, true, 1,
                       text_of(&b, false, "rejected", text, sizeof(text)), "unknown device"};
    CHECK_EQ_INT(respond(ra, &b, 1, "en", "unknown device"), UA_STATUSCODE_GOOD);
    check_answer(&rejected);

    seen_reset();
    answer kc = {kcDialog, false, true, 0,
                 text_of(kcDialog, true, "approved", text, sizeof(text)), NULL};
    CHECK_EQ_INT(respond(ra, kcDialog, 0, "", NULL), UA_STATUSCODE_GOOD);
    check_answer(&kc);
    check_no_nodes();
}

/* Unregistering ends the dialog of the request it deletes: those who see it
 * get one last event with Retain FALSE, and no answer is on record. */
static void test_withdrawn(UA_Client *ca, UA_UInt16 ns, const UA_Guid *app) {
    UA_NodeId d = UA_NODEID_NULL;
    seen_reset();
    if(!CHECK_EQ_INT(start(ca, ns, app, &d), UA_STATUSCODE_GOOD))
        return;
    CHECK(wait_seen(1));
    seen_reset();
    UA_NodeId appId = UA_NODEID_GUID(ns, *app);
    UA_Variant in;
    UA_Variant_setScalar(&in, &appId, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK_EQ_INT(call(W[2].c, UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY),
                      UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION), &in, 1,
                      NULL),
                 UA_STATUSCODE_GOOD);
    if(CHECK(wait_seen(1))) {
        for(size_t k = 0; k < 2; k++) {
            const seen_event *e = &W[k].ev[0];
            CHECK_EQ_INT(e->type, DIALOG_TYPE);
            CHECK(bool_is(&e->f[F_RETAIN], false));
            UA_LocalizedText want = UA_LOCALIZEDTEXT(
                "", "Request withdrawn: the application was unregistered");
            CHECK(UA_Variant_hasScalarType(&e->f[F_MESSAGE],
                                           &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]) &&
                  UA_String_equal(&((const UA_LocalizedText *)e->f[F_MESSAGE].data)->text,
                                  &want.text));
        }
    }
    CHECK_EQ_INT(respond(W[1].c, &d, 0, "", NULL), UA_STATUSCODE_BADNODEIDUNKNOWN);
    seen_reset();
    CHECK_EQ_INT(refresh(&W[1]), UA_STATUSCODE_GOOD);
    CHECK(wait_seen(0));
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

static void served(gds_server *s, UA_ByteString *serverCert, UA_UInt16 port,
                   const UA_Guid *app, const UA_NodeId *kcDialog) {
    UA_UInt16 ns = s->ns;
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, s) == 0))
        return;
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    bool ok = true;
    for(size_t k = 0; ok && k < N_WATCHERS; k++) {
        W[k].c = connect_as(W[k].user, url, serverCert);
        ok = CHECK(W[k].c != NULL) && CHECK_EQ_INT(subscribe(&W[k]), UA_STATUSCODE_GOOD);
    }
    UA_Client *ca = connect_as("ca", url, serverCert);
    if(CHECK(ok && ca)) {
        test_answers(ca, ns, app, kcDialog);
        check_log(s);
#ifdef UA_ENABLE_HISTORIZING
        check_history(W[0].c);
#endif
        test_withdrawn(ca, ns, app);
    }
    seen_reset();
    disconnect(ca);
    for(size_t k = 0; k < N_WATCHERS; k++)
        disconnect(W[k].c);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
    CHECK_EQ_INT(runResult, GDS_OK);
}

static bool write_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], text[2048];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(text, sizeof(text),
                     "secadm SecurityAdmin %s\nra RegistrationAuthorityAdmin %s\n"
                     "disc DiscoveryAdmin %s\nobs Observer %s\n"
                     "ca CertificateAuthorityAdmin %s\n",
                     cred, cred, cred, cred, cred);
    return CHECK(n > 0 && (size_t)n < sizeof(text)) &&
           CHECK(gds_file_write_atomic(path, text, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

/* One application, registered by a server that serves nobody, and a
 * KeyCredential request of it that waits. */
static bool prepare(const gds_server_config *cfg, gds_store *st, UA_Guid *app, UA_NodeId *kc) {
    static gds_session admin;
    admin.roles = GDS_ROLE_DISCOVERY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return false;
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Approval audit app");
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
        *app = ((const UA_NodeId *)res.outputArguments[0].data)->identifier.guid;
    UA_CallMethodResult_clear(&res);
    UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    gds_server_delete(s);

    gds_kc_request q;
    memset(&q, 0, sizeof(q));
    ok = ok && CHECK(gds_guid_random(&q.id) == GDS_OK);
    q.appId = *app;
    memcpy(q.service, SERVICE, sizeof(SERVICE));
    q.state = GDS_KC_PENDING;
    ok = ok && CHECK(gds_store_kc_req_insert(st, &q) == GDS_OK);
    *kc = UA_NODEID_GUID(1, q.id);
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

    static uint8_t pw[] = "approval-audit-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS approval audit test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    static gds_users users;
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) || !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD) ||
       !write_users(argv[1], &users))
        return CHECK_DONE();

    UA_UInt16 port = (UA_UInt16)(3000 + getpid() % 1000);
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS approval audit test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_MANUAL;

    UA_Guid app;
    UA_NodeId kc = UA_NODEID_NULL;
    gds_server *s = NULL;
    if(prepare(&cfg, st, &app, &kc) && CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s)
        served(s, &cert, port, &app, &kc);
    gds_server_delete(s);

    gds_store_close(st);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_ca_close(ca);
    return CHECK_DONE();
}
