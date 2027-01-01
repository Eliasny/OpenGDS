/* OpenGDS frontends, shared base - the connection to a server
 * (ogui_session.h).
 *
 * One worker thread per session owns the UA_Client: it takes commands
 * from a queue, runs the client's event loop between them, and posts every
 * result to the main context. open62541 clients are not thread-safe, so
 * nothing else touches the client.
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_session.h"

#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>

#include <openssl/crypto.h>

#include <stdint.h>
#include <string.h>

#include "client/gdsc_log.h"
#include "client/gdsc_session.h"
#include "ogui_cert.h"

#include "common/der_first.h"
#include "common/no_prompt.h"
#include "common/url_host.h"
#include "common/ua_limits.h"
#include "common/banned.h"

#define DEFAULT_TIMEOUT_MS 10000u
#define ITERATE_MS 50
#define PUBLISH_MS 500.0
#define EVENT_QUEUE_MAX 1000u
#define TYPE_CACHE 64
#define QUIT_CALL_MS 1000u /* CloseSession when the worker ends */

/* ---- params ---- */

OguiConnectParams *ogui_connect_params_new(void) {
    OguiConnectParams *p = g_new0(OguiConnectParams, 1);
    p->trust = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    p->crls = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    p->issuers = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    p->events = TRUE;
    return p;
}

/* Secrets (password, key) arrive in GBytes this module owns or that the
 * caller handed over for good (ogui_connect_params_free): wipe the bytes
 * before releasing them. They must be heap memory, never static. */
static void wipe_bytes(GBytes *b) {
    if(!b)
        return;
    gsize len = 0;
    const void *d = g_bytes_get_data(b, &len);
    if(d && len)
        OPENSSL_cleanse((void *)(uintptr_t)d, len);
    g_bytes_unref(b);
}

void ogui_connect_params_free(OguiConnectParams *p) {
    if(!p)
        return;
    g_free(p->url);
    g_free(p->user);
    wipe_bytes(p->password);
    if(p->userCert)
        g_bytes_unref(p->userCert);
    wipe_bytes(p->userKey);
    g_ptr_array_unref(p->trust);
    g_ptr_array_unref(p->crls);
    g_ptr_array_unref(p->issuers);
    g_free(p);
}

static GBytes *bytes_copy(GBytes *b) {
    if(!b)
        return NULL;
    gsize len = 0;
    const void *d = g_bytes_get_data(b, &len);
    return g_bytes_new(d, len);
}

static OguiConnectParams *params_copy(const OguiConnectParams *in) {
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(in->url);
    p->kind = in->kind;
    p->user = g_strdup(in->user);
    p->password = bytes_copy(in->password);
    p->userCert = bytes_copy(in->userCert);
    p->userKey = bytes_copy(in->userKey);
    for(guint i = 0; in->trust && i < in->trust->len; i++)
        g_ptr_array_add(p->trust, g_bytes_ref(in->trust->pdata[i]));
    for(guint i = 0; in->crls && i < in->crls->len; i++)
        g_ptr_array_add(p->crls, g_bytes_ref(in->crls->pdata[i]));
    for(guint i = 0; in->issuers && i < in->issuers->len; i++)
        g_ptr_array_add(p->issuers, g_bytes_ref(in->issuers->pdata[i]));
    p->timeoutMs = in->timeoutMs;
    p->events = in->events;
    p->suppressHostNameInvalid = in->suppressHostNameInvalid;
    return p;
}

/* ---- the object ---- */

typedef enum { CMD_CONNECT, CMD_DISCONNECT, CMD_RUN, CMD_QUIT } cmd_kind;

typedef struct {
    cmd_kind kind;
    OguiSession *s; /* a reference */
    guint generation;
    OguiConnectParams *params;
    OguiJobFunc job;
    gpointer jobData;
    GDestroyNotify freeData;
    OguiDoneFunc done;
    gpointer data;
    guint32 status;
    /* CMD_CONNECT results, handed to the main thread */
    char *policy, *serverName, *hostNames;
    GBytes *serverCert;
} cmd;

/* Event fields, in select-clause order (as gdsadm watch). */
enum {
    F_EVENT_ID, F_EVENT_TYPE, F_SOURCE_NAME, F_TIME, F_MESSAGE, F_SEVERITY, F_CONDITION_ID,
    F_CONDITION_NAME, F_RETAIN, F_ENABLED, F_ACKED, F_ACTIVE, F_CLIENT_USER, F_STATUS, F_N
};

typedef struct {
    UA_Variant f[F_N];
} raw_event;

struct _OguiSession {
    GObject parent;
    GBytes *appCert, *appKey;
    GMainContext *main;
    GThread *thread;
    GAsyncQueue *queue;
    GMutex endLock;
    GCond ended;
    gboolean workerEnded; /* under endLock */
    /* main thread */
    gboolean connected;
    guint generation; /* bumps on every connect and disconnect */
    char *url, *user, *policy, *serverName, *hostNames;
    GBytes *serverCert;
    /* worker thread */
    gdsc_session *gs;
    UA_Client *client;
    guint workerGeneration;
    gboolean inRefresh;
    UA_UInt32 subId; /* the events' Subscription; 0: none (worker) */
    GQueue raw; /* raw_event *, filled by the subscription callback */
    UA_NodeId typeId[TYPE_CACHE];
    char *typeName[TYPE_CACHE];
    size_t nTypes;
};

enum { SIG_EVENT, SIG_LOST, SIG_REPLACED, N_SIGS };
static guint sigs[N_SIGS];

G_DEFINE_FINAL_TYPE(OguiSession, ogui_session, G_TYPE_OBJECT)

static gpointer worker(gpointer data);

static void cmd_free(cmd *c) {
    if(c->params)
        ogui_connect_params_free(c->params);
    if(c->freeData && c->jobData)
        c->freeData(c->jobData);
    g_free(c->policy);
    g_free(c->serverName);
    g_free(c->hostNames);
    if(c->serverCert)
        g_bytes_unref(c->serverCert);
    if(c->s)
        g_object_unref(c->s);
    g_free(c);
}

/* Attached for the main loop, never run from here: g_main_context_invoke
 * runs `f` on the calling thread while nobody runs the context, so on the
 * worker once the program's main loop has ended. */
static void post(OguiSession *s, GSourceFunc f, gpointer data) {
    GSource *src = g_idle_source_new();
    g_source_set_priority(src, G_PRIORITY_DEFAULT);
    g_source_set_callback(src, f, data, NULL);
    (void)g_source_attach(src, s->main);
    g_source_unref(src);
}

static void ogui_session_dispose(GObject *o) {
    OguiSession *s = OGUI_SESSION(o);
    if(s->thread) {
        cmd *q = g_new0(cmd, 1);
        q->kind = CMD_QUIT;
        g_async_queue_push(s->queue, q);
        g_thread_join(s->thread);
        s->thread = NULL;
    }
    G_OBJECT_CLASS(ogui_session_parent_class)->dispose(o);
}

static void ogui_session_finalize(GObject *o) {
    OguiSession *s = OGUI_SESSION(o);
    g_async_queue_unref(s->queue);
    g_mutex_clear(&s->endLock);
    g_cond_clear(&s->ended);
    if(s->appCert)
        g_bytes_unref(s->appCert);
    wipe_bytes(s->appKey);
    g_free(s->url);
    g_free(s->user);
    g_free(s->policy);
    g_free(s->serverName);
    g_free(s->hostNames);
    if(s->serverCert)
        g_bytes_unref(s->serverCert);
    for(size_t i = 0; i < s->nTypes; i++) {
        UA_NodeId_clear(&s->typeId[i]);
        g_free(s->typeName[i]);
    }
    if(s->main)
        g_main_context_unref(s->main);
    G_OBJECT_CLASS(ogui_session_parent_class)->finalize(o);
}

static void ogui_session_class_init(OguiSessionClass *k) {
    G_OBJECT_CLASS(k)->dispose = ogui_session_dispose;
    G_OBJECT_CLASS(k)->finalize = ogui_session_finalize;
    sigs[SIG_EVENT] = g_signal_new("event", G_TYPE_FROM_CLASS(k), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                                   NULL, G_TYPE_NONE, 1, OGUI_TYPE_EVENT);
    sigs[SIG_LOST] = g_signal_new("connection-lost", G_TYPE_FROM_CLASS(k), G_SIGNAL_RUN_LAST, 0,
                                  NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_UINT);
    sigs[SIG_REPLACED] = g_signal_new("connection-replaced", G_TYPE_FROM_CLASS(k), G_SIGNAL_RUN_LAST,
                                      0, NULL, NULL, NULL, G_TYPE_NONE, 0);
}

static void ogui_session_init(OguiSession *s) {
    s->queue = g_async_queue_new();
    g_mutex_init(&s->endLock);
    g_cond_init(&s->ended);
    g_queue_init(&s->raw);
}

OguiSession *ogui_session_new(GBytes *appCert, GBytes *appKey) {
    gds_no_prompt();
    OguiSession *s = g_object_new(OGUI_TYPE_SESSION, NULL);
    s->appCert = g_bytes_ref(appCert);
    s->appKey = bytes_copy(appKey);
    s->main = g_main_context_ref_thread_default();
    /* the worker holds no reference: dispose stops it before finalize */
    s->thread = g_thread_new("ogui-session", worker, s);
    return s;
}

static void push(OguiSession *s, cmd *c) {
    c->s = g_object_ref(s);
    g_async_queue_push(s->queue, c);
}

/* ---- worker: connect ---- */

static gds_buf *bufs(GPtrArray *a) {
    gds_buf *b = g_new0(gds_buf, a && a->len ? a->len : 1);
    for(guint i = 0; a && i < a->len; i++) {
        gsize len = 0;
        const void *d = g_bytes_get_data(a->pdata[i], &len);
        b[i].data = (uint8_t *)(uintptr_t)d; /* borrowed; libgdsclient only reads */
        b[i].len = len;
    }
    return b;
}

static gds_buf buf_of(GBytes *b) {
    gds_buf out = {NULL, 0};
    if(b) {
        gsize len = 0;
        out.data = (uint8_t *)(uintptr_t)g_bytes_get_data(b, &len);
        out.len = len;
    }
    return out;
}

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap fields) {
    (void)c, (void)subId, (void)subCtx, (void)monId;
    OguiSession *s = monCtx;
    if(fields.mapSize != F_N || s->raw.length >= EVENT_QUEUE_MAX)
        return; /* the list shows the newest; a flood is cut */
    raw_event *e = g_new0(raw_event, 1);
    for(size_t i = 0; i < F_N; i++)
        if(UA_Variant_copy(&fields.map[i].value, &e->f[i]) != UA_STATUSCODE_GOOD)
            UA_Variant_init(&e->f[i]);
    g_queue_push_tail(&s->raw, e);
}

static void select_clause(UA_SimpleAttributeOperand *s, UA_QualifiedName *path, UA_UInt32 type,
                          const char *a, const char *b, UA_UInt32 attr) {
    UA_SimpleAttributeOperand_init(s);
    s->typeDefinitionId = UA_NODEID_NUMERIC(0, type);
    s->attributeId = attr;
    s->browsePath = path;
    s->browsePathSize = 0;
    if(a)
        path[s->browsePathSize++] = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)a);
    if(b)
        path[s->browsePathSize++] = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)b);
    if(!s->browsePathSize)
        s->browsePath = NULL;
}

/* ConditionRefresh (OPC 10000-9 §5.5.7). */
static UA_StatusCode condition_refresh(UA_Client *c, UA_UInt32 subId) {
    UA_Variant in;
    UA_Variant_setScalar(&in, &subId, &UA_TYPES[UA_TYPES_UINT32]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_NUMERIC(0, UA_NS0ID_CONDITIONTYPE),
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_CONDITIONTYPE_CONDITIONREFRESH),
                                     1, &in, &outN, &out);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode subscribe(OguiSession *s, UA_UInt32 *subIdOut) {
    UA_CreateSubscriptionRequest sreq = UA_CreateSubscriptionRequest_default();
    sreq.requestedPublishingInterval = PUBLISH_MS;
    UA_CreateSubscriptionResponse sres = UA_Client_Subscriptions_create(s->client, sreq, NULL, NULL, NULL);
    UA_StatusCode r = sres.responseHeader.serviceResult;
    UA_UInt32 subId = sres.subscriptionId;
    UA_CreateSubscriptionResponse_clear(&sres);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    static const struct {
        const char *a, *b;
        UA_UInt32 type, attr;
    } defs[F_N] = {
        [F_EVENT_ID] = {"EventId", NULL, UA_NS0ID_BASEEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_EVENT_TYPE] = {"EventType", NULL, UA_NS0ID_BASEEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_SOURCE_NAME] = {"SourceName", NULL, UA_NS0ID_BASEEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_TIME] = {"Time", NULL, UA_NS0ID_BASEEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_MESSAGE] = {"Message", NULL, UA_NS0ID_BASEEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_SEVERITY] = {"Severity", NULL, UA_NS0ID_BASEEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_CONDITION_ID] = {NULL, NULL, UA_NS0ID_CONDITIONTYPE, UA_ATTRIBUTEID_NODEID},
        [F_CONDITION_NAME] = {"ConditionName", NULL, UA_NS0ID_CONDITIONTYPE, UA_ATTRIBUTEID_VALUE},
        [F_RETAIN] = {"Retain", NULL, UA_NS0ID_CONDITIONTYPE, UA_ATTRIBUTEID_VALUE},
        [F_ENABLED] = {"EnabledState", "Id", UA_NS0ID_CONDITIONTYPE, UA_ATTRIBUTEID_VALUE},
        [F_ACKED] = {"AckedState", "Id", UA_NS0ID_ACKNOWLEDGEABLECONDITIONTYPE, UA_ATTRIBUTEID_VALUE},
        [F_ACTIVE] = {"ActiveState", "Id", UA_NS0ID_ALARMCONDITIONTYPE, UA_ATTRIBUTEID_VALUE},
        [F_CLIENT_USER] = {"ClientUserId", NULL, UA_NS0ID_AUDITEVENTTYPE, UA_ATTRIBUTEID_VALUE},
        [F_STATUS] = {"Status", NULL, UA_NS0ID_AUDITEVENTTYPE, UA_ATTRIBUTEID_VALUE},
    };
    UA_SimpleAttributeOperand sel[F_N];
    UA_QualifiedName paths[F_N][2];
    for(size_t i = 0; i < F_N; i++)
        select_clause(&sel[i], paths[i], defs[i].type, defs[i].a, defs[i].b, defs[i].attr);
    UA_EventFilter filter;
    UA_EventFilter_init(&filter);
    filter.selectClauses = sel;
    filter.selectClausesSize = F_N;
    UA_MonitoredItemCreateRequest item;
    UA_MonitoredItemCreateRequest_init(&item);
    item.itemToMonitor.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    UA_ExtensionObject_setValue(&item.requestedParameters.filter, &filter,
                                &UA_TYPES[UA_TYPES_EVENTFILTER]);
    item.requestedParameters.queueSize = 100;
    item.requestedParameters.discardOldest = true;
    UA_MonitoredItemCreateResult mr = UA_Client_MonitoredItems_createEvent(
        s->client, subId, UA_TIMESTAMPSTORETURN_NEITHER, item, s, on_event, NULL);
    r = mr.statusCode;
    UA_MonitoredItemCreateResult_clear(&mr);
    if(r == UA_STATUSCODE_GOOD) {
        /* Conditions active before we came (OPC 10000-9 §5.5.7). A server
         * without any Condition may refuse; the live events still come. */
        (void)condition_refresh(s->client, subId);
    }
    s->subId = r == UA_STATUSCODE_GOOD ? subId : 0;
    *subIdOut = subId;
    return r;
}

static void close_client(OguiSession *s) {
    if(s->gs)
        gdsc_session_close(s->gs);
    s->gs = NULL;
    s->client = NULL;
    s->inRefresh = FALSE;
    s->subId = 0;
    raw_event *e;
    while((e = g_queue_pop_head(&s->raw))) {
        for(size_t i = 0; i < F_N; i++)
            UA_Variant_clear(&e->f[i]);
        g_free(e);
    }
}

static char *policy_short(const UA_String *uri) {
    if(!uri || !uri->length)
        return g_strdup("");
    const char *d = (const char *)uri->data;
    size_t i = uri->length;
    while(i > 0 && d[i - 1] != '#')
        i--;
    return g_strndup(d + i, uri->length - i);
}

static gboolean connect_done(gpointer data) {
    cmd *c = data;
    OguiSession *s = c->s;
    if(c->generation == s->generation) {
        g_free(s->hostNames);
        s->hostNames = c->hostNames;
        c->hostNames = NULL;
        s->connected = c->status == UA_STATUSCODE_GOOD;
        if(s->connected) {
            g_free(s->url);
            g_free(s->user);
            g_free(s->policy);
            g_free(s->serverName);
            if(s->serverCert)
                g_bytes_unref(s->serverCert);
            s->url = g_strdup(c->params->url);
            if(c->params->kind == OGUI_SIGNIN_USERNAME) {
                s->user = g_strdup(c->params->user);
            } else {
                ogui_cert_info ci;
                gsize len = 0;
                const unsigned char *d =
                    c->params->userCert ? g_bytes_get_data(c->params->userCert, &len) : NULL;
                s->user = g_strdup(d && ogui_cert_parse(d, len, &ci) && ci.commonName[0]
                                       ? ci.commonName : "certificate");
            }
            s->policy = g_steal_pointer(&c->policy);
            s->serverName = g_steal_pointer(&c->serverName);
            s->serverCert = g_steal_pointer(&c->serverCert);
        }
    }
    if(c->done)
        c->done(s, c->status, c->data);
    cmd_free(c);
    return G_SOURCE_REMOVE;
}

static gdsc_host_check host_check(const OguiConnectParams *p) {
    return p->suppressHostNameInvalid ? GDSC_HOST_SUPPRESS : GDSC_HOST_ENFORCE;
}

/* The names in a certificate that did not name the host; NULL: none did so */
static char *host_names(const gds_buf *other) {
    if(!other->len)
        return NULL;
    char names[512];
    gds_cert_host_list(other->data, other->len, names, sizeof(names));
    return g_strdup(names);
}

static void do_connect(OguiSession *s, cmd *c) {
    close_client(s);
    s->workerGeneration = c->generation;
    const OguiConnectParams *p = c->params;
    gds_buf cert = buf_of(s->appCert), key = buf_of(s->appKey);
    gds_buf *trust = bufs(p->trust), *crls = bufs(p->crls), *issuers = bufs(p->issuers);
    gds_buf pw = buf_of(p->password), ucert = buf_of(p->userCert), ukey = buf_of(p->userKey);
    gdsc_session_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.endpointUrl = p->url;
    cfg.cert = &cert;
    cfg.key = &key;
    cfg.trust = trust;
    cfg.trustN = p->trust ? p->trust->len : 0;
    cfg.crls = crls;
    cfg.crlN = p->crls ? p->crls->len : 0;
    cfg.issuers = issuers;
    cfg.issuerN = p->issuers ? p->issuers->len : 0;
    cfg.timeoutMs = p->timeoutMs ? p->timeoutMs : DEFAULT_TIMEOUT_MS;
    cfg.hostCheck = host_check(p);
    gds_buf other = {NULL, 0}; /* a certificate that does not name the host */
    cfg.hostMismatch = &other;
    if(p->kind == OGUI_SIGNIN_USERNAME) {
        cfg.identity = GDSC_IDENTITY_USERNAME;
        cfg.userName = p->user;
        cfg.password = &pw;
    } else {
        cfg.identity = GDSC_IDENTITY_X509;
        cfg.identityCert = &ucert;
        cfg.identityKey = &ukey;
    }
    UA_StatusCode r = UA_STATUSCODE_BADINVALIDARGUMENT;
    if(!p->url || !*p->url)
        r = UA_STATUSCODE_BADTCPENDPOINTURLINVALID;
    else if(cfg.trustN == 0)
        r = UA_STATUSCODE_BADCERTIFICATEUNTRUSTED; /* nothing vouches for any server */
    else if((p->kind == OGUI_SIGNIN_USERNAME && (!p->user || !*p->user || !pw.len)) ||
            (p->kind == OGUI_SIGNIN_CERTIFICATE && (!ucert.len || !ukey.len)))
        r = UA_STATUSCODE_BADIDENTITYTOKENINVALID;
    else
        r = gdsc_session_open(&cfg, &s->gs);
    c->hostNames = host_names(&other);
    gds_buf_free(&other);
    g_free(trust);
    g_free(crls);
    g_free(issuers);
    if(r == UA_STATUSCODE_GOOD) {
        s->client = gdsc_session_client(s->gs);
        c->policy = policy_short(gdsc_session_policy(s->gs));
        gds_buf sc = {NULL, 0};
        if(gdsc_session_server_cert(s->gs, &sc) == GDS_OK) {
            c->serverCert = g_bytes_new(sc.data, sc.len);
            gds_buf_free(&sc);
        }
        UA_ApplicationDescription ad;
        UA_ApplicationDescription_init(&ad);
        if(gdsc_session_server_description(s->gs, &ad) == UA_STATUSCODE_GOOD)
            c->serverName = g_strndup((const char *)ad.applicationName.text.data,
                                      ad.applicationName.text.length);
        UA_ApplicationDescription_clear(&ad);
        if(p->events) {
            UA_UInt32 subId = 0;
            r = subscribe(s, &subId);
            if(r != UA_STATUSCODE_GOOD)
                close_client(s);
        }
    } else {
        s->gs = NULL;
    }
    c->status = r;
    post(s, connect_done, c);
}

/* ---- worker: events ---- */

static const char *type_name(OguiSession *s, const UA_Variant *v) {
    if(!UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_NODEID]))
        return NULL;
    const UA_NodeId *id = v->data;
    for(size_t i = 0; i < s->nTypes; i++)
        if(UA_NodeId_equal(&s->typeId[i], id))
            return s->typeName[i];
    if(s->nTypes == TYPE_CACHE)
        return NULL;
    UA_QualifiedName qn;
    UA_QualifiedName_init(&qn);
    if(UA_Client_readBrowseNameAttribute(s->client, *id, &qn) != UA_STATUSCODE_GOOD)
        return NULL;
    size_t i = s->nTypes++;
    (void)UA_NodeId_copy(id, &s->typeId[i]);
    s->typeName[i] = g_strndup((const char *)qn.name.data, qn.name.length);
    UA_QualifiedName_clear(&qn);
    return s->typeName[i];
}

static char *str_of(const UA_Variant *v) {
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING])) {
        const UA_String *s = v->data;
        if(!s->data)
            return g_strdup("");
        return g_utf8_make_valid((const char *)s->data, (gssize)s->length);
    }
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT])) {
        const UA_LocalizedText *t = v->data;
        if(!t->text.data)
            return g_strdup("");
        return g_utf8_make_valid((const char *)t->text.data, (gssize)t->text.length);
    }
    return NULL;
}

static gboolean bool_of(const UA_Variant *v, gboolean *out) {
    if(!UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_BOOLEAN]))
        return FALSE;
    *out = *(const UA_Boolean *)v->data;
    return TRUE;
}

/* Text shown in the UI comes from the server: keep it printable. */
static void printable(char *s) {
    for(unsigned char *p = (unsigned char *)s; s && *p; p++)
        if(*p < 0x20 || *p == 0x7f)
            *p = ' ';
}

typedef struct {
    OguiSession *s;
    guint generation;
    OguiEvent *e;
} event_post;

static gboolean event_done(gpointer data) {
    event_post *p = data;
    if(p->generation == p->s->generation && p->s->connected)
        g_signal_emit(p->s, sigs[SIG_EVENT], 0, p->e);
    ogui_event_free(p->e);
    g_object_unref(p->s);
    g_free(p);
    return G_SOURCE_REMOVE;
}

static void drain_events(OguiSession *s) {
    raw_event *r;
    while(s->client && (r = g_queue_pop_head(&s->raw))) {
        UA_Variant *f = r->f;
        gboolean skip = FALSE;
        if(UA_Variant_hasScalarType(&f[F_EVENT_TYPE], &UA_TYPES[UA_TYPES_NODEID])) {
            const UA_NodeId *t = f[F_EVENT_TYPE].data;
            if(t->namespaceIndex == 0 && t->identifierType == UA_NODEIDTYPE_NUMERIC) {
                if(t->identifier.numeric == UA_NS0ID_REFRESHSTARTEVENTTYPE) {
                    s->inRefresh = TRUE;
                    skip = TRUE;
                } else if(t->identifier.numeric == UA_NS0ID_REFRESHENDEVENTTYPE) {
                    s->inRefresh = FALSE;
                    skip = TRUE;
                }
            }
        }
        if(!skip) {
            OguiEvent *e = ogui_event_new();
            const char *tn = type_name(s, &f[F_EVENT_TYPE]);
            e->eventType = g_strdup(tn ? tn : "BaseEventType");
            e->sourceName = str_of(&f[F_SOURCE_NAME]);
            e->message = str_of(&f[F_MESSAGE]);
            printable(e->sourceName);
            printable(e->message);
            if(UA_Variant_hasScalarType(&f[F_TIME], &UA_TYPES[UA_TYPES_DATETIME]) ||
               UA_Variant_hasScalarType(&f[F_TIME], &UA_TYPES[UA_TYPES_UTCTIME]))
                e->time = (*(const UA_DateTime *)f[F_TIME].data - UA_DATETIME_UNIX_EPOCH) / UA_DATETIME_USEC;
            if(UA_Variant_hasScalarType(&f[F_SEVERITY], &UA_TYPES[UA_TYPES_UINT16]))
                e->severity = *(const UA_UInt16 *)f[F_SEVERITY].data;
            if(UA_Variant_hasScalarType(&f[F_CONDITION_ID], &UA_TYPES[UA_TYPES_NODEID])) {
                UA_String txt = UA_STRING_NULL;
                if(UA_NodeId_print(f[F_CONDITION_ID].data, &txt) == UA_STATUSCODE_GOOD)
                    e->conditionId = g_strndup((const char *)txt.data, txt.length);
                UA_String_clear(&txt);
            }
            e->conditionName = str_of(&f[F_CONDITION_NAME]);
            (void)bool_of(&f[F_RETAIN], &e->retain);
            (void)bool_of(&f[F_ENABLED], &e->enabled);
            e->hasAcked = bool_of(&f[F_ACKED], &e->acked);
            e->hasActive = bool_of(&f[F_ACTIVE], &e->active);
            e->clientUserId = str_of(&f[F_CLIENT_USER]);
            printable(e->clientUserId);
            e->statusKnown = bool_of(&f[F_STATUS], &e->status);
            if(UA_Variant_hasScalarType(&f[F_EVENT_ID], &UA_TYPES[UA_TYPES_BYTESTRING])) {
                const UA_ByteString *id = f[F_EVENT_ID].data;
                e->eventId = g_bytes_new(id->data, id->length);
            }
            e->refresh = s->inRefresh;
            event_post *p = g_new0(event_post, 1);
            p->s = g_object_ref(s);
            p->generation = s->workerGeneration;
            p->e = e;
            post(s, event_done, p);
        }
        for(size_t i = 0; i < F_N; i++)
            UA_Variant_clear(&f[i]);
        g_free(r);
    }
}

typedef struct {
    OguiSession *s;
    guint generation;
    guint32 status;
} lost_post;

static gboolean lost_done(gpointer data) {
    lost_post *p = data;
    if(p->generation == p->s->generation && p->s->connected) {
        p->s->connected = FALSE;
        g_signal_emit(p->s, sigs[SIG_LOST], 0, (guint)p->status);
    }
    g_object_unref(p->s);
    g_free(p);
    return G_SOURCE_REMOVE;
}

static gboolean run_done(gpointer data) {
    cmd *c = data;
    if(c->done)
        c->done(c->s, c->status, c->data);
    cmd_free(c);
    return G_SOURCE_REMOVE;
}

/* The worker's last act: close the connection and say so. */
static void end_worker(OguiSession *s) {
    if(s->client) /* a server that is gone must not hold the end up */
        UA_Client_getConfig(s->client)->timeout = QUIT_CALL_MS;
    close_client(s);
    g_mutex_lock(&s->endLock);
    s->workerEnded = TRUE;
    g_cond_signal(&s->ended);
    g_mutex_unlock(&s->endLock);
}

static gpointer worker(gpointer data) {
    OguiSession *s = data;
    for(;;) {
        cmd *c = s->client ? g_async_queue_try_pop(s->queue)
                           : g_async_queue_timeout_pop(s->queue, 250000);
        if(c) {
            switch(c->kind) {
            case CMD_QUIT:
                g_free(c);
                end_worker(s);
                return NULL;
            case CMD_CONNECT:
                do_connect(s, c);
                break;
            case CMD_DISCONNECT:
                close_client(s);
                cmd_free(c); /* holds no reference, see ogui_session_disconnect */
                break;
            case CMD_RUN:
                c->status = s->client ? c->job(s->client, c->jobData) : UA_STATUSCODE_BADNOTCONNECTED;
                post(s, run_done, c);
                break;
            }
            continue;
        }
        if(!s->client)
            continue;
        UA_StatusCode r = UA_Client_run_iterate(s->client, ITERATE_MS);
        drain_events(s);
        UA_SecureChannelState ch;
        UA_SessionState ss;
        UA_StatusCode conn = UA_STATUSCODE_GOOD;
        UA_Client_getState(s->client, &ch, &ss, &conn);
        if(r != UA_STATUSCODE_GOOD || conn != UA_STATUSCODE_GOOD || ss != UA_SESSIONSTATE_ACTIVATED) {
            lost_post *p = g_new0(lost_post, 1);
            p->s = g_object_ref(s);
            p->generation = s->workerGeneration;
            p->status = r != UA_STATUSCODE_GOOD ? r : conn != UA_STATUSCODE_GOOD ? conn
                                                                                 : UA_STATUSCODE_BADSESSIONCLOSED;
            close_client(s);
            post(s, lost_done, p);
        }
    }
}

/* ---- main thread API ---- */

void ogui_session_connect(OguiSession *s, const OguiConnectParams *params, OguiDoneFunc done,
                          gpointer data) {
    gboolean replaced = s->connected;
    s->connected = FALSE;
    g_clear_pointer(&s->hostNames, g_free); /* of an earlier connect */
    cmd *c = g_new0(cmd, 1);
    c->kind = CMD_CONNECT;
    c->generation = ++s->generation;
    c->params = params_copy(params);
    c->done = done;
    c->data = data;
    push(s, c);
    if(replaced)
        g_signal_emit(s, sigs[SIG_REPLACED], 0);
}

void ogui_session_disconnect(OguiSession *s) {
    s->connected = FALSE;
    s->generation++;
    g_clear_pointer(&s->hostNames, g_free);
    cmd *c = g_new0(cmd, 1);
    c->kind = CMD_DISCONNECT;
    /* no reference: the worker frees the command, and dropping the last
     * reference there would join the worker from itself. Dispose queues
     * its quit behind this command, so the session outlives it. */
    g_async_queue_push(s->queue, c);
}

/* Threads of ogui_fetch_server_cert that still use the library (atomic).
 * They belong to no session. */
static gint fetching;

gboolean ogui_session_shutdown(OguiSession *s, guint timeoutMs) {
    s->connected = FALSE;
    s->generation++;
    if(!s->thread)
        return !g_atomic_int_get(&fetching);
    cmd *q = g_new0(cmd, 1);
    q->kind = CMD_QUIT;
    g_async_queue_push_front(s->queue, q); /* what still waits is not run */
    gint64 end = g_get_monotonic_time() + (gint64)timeoutMs * G_TIME_SPAN_MILLISECOND;
    g_mutex_lock(&s->endLock);
    while(!s->workerEnded && g_cond_wait_until(&s->ended, &s->endLock, end)) {
    }
    gboolean ended = s->workerEnded;
    g_mutex_unlock(&s->endLock);
    if(!ended)
        return FALSE;
    g_thread_join(s->thread);
    s->thread = NULL;
    cmd *c;
    while((c = g_async_queue_try_pop(s->queue)))
        cmd_free(c);
    return !g_atomic_int_get(&fetching);
}

gboolean ogui_session_is_connected(OguiSession *s) {
    return s->connected;
}

guint ogui_session_connection(OguiSession *s) {
    return s->generation;
}

const char *ogui_session_url(OguiSession *s) {
    return s->connected ? s->url : NULL;
}

const char *ogui_session_user(OguiSession *s) {
    return s->connected ? s->user : NULL;
}

const char *ogui_session_policy(OguiSession *s) {
    return s->connected ? s->policy : NULL;
}

GBytes *ogui_session_server_cert(OguiSession *s) {
    return s->connected ? s->serverCert : NULL;
}

const char *ogui_session_server_name(OguiSession *s) {
    return s->connected ? s->serverName : NULL;
}

const char *ogui_session_host_names(OguiSession *s) {
    return s->hostNames;
}

void ogui_session_run(OguiSession *s, OguiJobFunc job, gpointer job_data, GDestroyNotify free_data,
                      OguiDoneFunc done, gpointer data) {
    cmd *c = g_new0(cmd, 1);
    c->kind = CMD_RUN;
    c->job = job;
    c->jobData = job_data;
    c->freeData = free_data;
    c->done = done;
    c->data = data;
    if(!s->connected) {
        c->s = g_object_ref(s);
        c->job = NULL;
        c->status = UA_STATUSCODE_BADNOTCONNECTED;
        g_idle_add(run_done, c);
        return;
    }
    push(s, c);
}

static UA_StatusCode refresh_job(UA_Client *c, gpointer data) {
    const OguiSession *s = data;
    return s->subId ? condition_refresh(c, s->subId) : UA_STATUSCODE_GOOD;
}

static void refresh_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)status, (void)data; /* the live events still come */
}

void ogui_session_condition_refresh(OguiSession *s) {
    ogui_session_run(s, refresh_job, s, NULL, refresh_done, NULL);
}

/* ---- server certificate before trust ---- */

typedef struct {
    char *url;
    guint timeoutMs;
    OguiCertFunc done;
    gpointer data;
    GBytes *der;
    guint32 status;
    /* NULL: the endpoint's field alone is asked for */
    GBytes *appCert, *appKey;
} fetch_job;

static int policy_rank(const UA_String *uri) {
    return gdsc_policy_rank(uri);
}

/* The certificate with the CA certificates the server sends after it in its
 * OpenSecureChannel answer; anything that goes wrong leaves j->der as it is */
static void fetch_chain(fetch_job *j, const UA_EndpointDescription *ep, gsize leafLen) {
    gsize cl = 0, kl = 0;
    const void *cd = g_bytes_get_data(j->appCert, &cl), *kd = g_bytes_get_data(j->appKey, &kl);
    const gds_buf cert = {(uint8_t *)(uintptr_t)cd, cl}, key = {(uint8_t *)(uintptr_t)kd, kl};
    gds_buf chain = {0};
    if(gdsc_fetch_server_chain(j->url, ep, &cert, &key, j->timeoutMs, &chain) ==
           UA_STATUSCODE_GOOD &&
       chain.len > leafLen) {
        g_bytes_unref(j->der);
        j->der = g_bytes_new(chain.data, chain.len);
    }
    gds_buf_free(&chain);
}

static void fetch_thread(GTask *t, gpointer src, gpointer data, GCancellable *cancel) {
    (void)src, (void)cancel;
    fetch_job *j = data;
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = gdsc_log_stderr();
    UA_StatusCode r = UA_ClientConfig_setDefault(&cfg);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_discovery_config(&cfg);
    UA_Client *c = NULL;
    if(r == UA_STATUSCODE_GOOD) {
        cfg.timeout = j->timeoutMs ? j->timeoutMs : DEFAULT_TIMEOUT_MS;
        gds_ua_limits_client(&cfg);
        c = UA_Client_newWithConfig(&cfg);
        if(!c)
            r = UA_STATUSCODE_BADOUTOFMEMORY;
    } else {
        UA_ClientConfig_clear(&cfg);
    }
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_getEndpoints(c, j->url, &n, &eps);
    const UA_EndpointDescription *best = NULL;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        const UA_ByteString *sc = &eps[i].serverCertificate;
        if(eps[i].securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT ||
           sc->length > GDS_MAX_CERT_SIZE * GDS_MAX_CHAIN_LEN ||
           !gds_der_first_len(sc->data, sc->length))
            continue;
        if(!best || policy_rank(&eps[i].securityPolicyUri) > policy_rank(&best->securityPolicyUri))
            best = &eps[i];
    }
    if(r == UA_STATUSCODE_GOOD && !best)
        r = UA_STATUSCODE_BADSECURITYPOLICYREJECTED;
    /* The first certificate alone: nothing vouches for what the field holds
     * after it. CA certificates come from fetch_chain only */
    if(best) {
        const size_t len = gds_der_first_len(best->serverCertificate.data,
                                             best->serverCertificate.length);
        j->der = g_bytes_new(best->serverCertificate.data, len);
        if(j->appCert)
            fetch_chain(j, best, len);
    }
    j->status = r;
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    if(c)
        UA_Client_delete(c);
    (void)g_atomic_int_dec_and_test(&fetching);
    g_task_return_boolean(t, TRUE);
}

static void fetch_ready(GObject *src, GAsyncResult *res, gpointer data) {
    (void)src, (void)data;
    fetch_job *j = g_task_get_task_data(G_TASK(res));
    if(j->done)
        j->done(j->der, j->status, j->data);
}

static void fetch_free(gpointer p) {
    fetch_job *j = p;
    g_free(j->url);
    if(j->der)
        g_bytes_unref(j->der);
    if(j->appCert)
        g_bytes_unref(j->appCert);
    wipe_bytes(j->appKey);
    g_free(j);
}

static void fetch_start(const char *url, guint timeoutMs, GBytes *appCert, GBytes *appKey,
                        OguiCertFunc done, gpointer data) {
    gds_no_prompt();
    fetch_job *j = g_new0(fetch_job, 1);
    j->url = g_strdup(url);
    j->timeoutMs = timeoutMs;
    j->done = done;
    j->data = data;
    if(appCert && appKey) {
        j->appCert = g_bytes_ref(appCert);
        j->appKey = bytes_copy(appKey);
    }
    GTask *t = g_task_new(NULL, NULL, fetch_ready, NULL);
    g_task_set_task_data(t, j, fetch_free);
    g_atomic_int_inc(&fetching);
    g_task_run_in_thread(t, fetch_thread);
    g_object_unref(t);
}

void ogui_fetch_server_cert(const char *url, guint timeoutMs, OguiCertFunc done, gpointer data) {
    fetch_start(url, timeoutMs, NULL, NULL, done, data);
}

void ogui_session_fetch_server_cert(OguiSession *s, const char *url, guint timeoutMs,
                                    OguiCertFunc done, gpointer data) {
    fetch_start(url, timeoutMs, s->appCert, s->appKey, done, data);
}

/* ---- trust list ---- */

typedef struct {
    UA_NodeId node;
    UA_TrustListDataType *tl;
    OguiTrustListFunc done;
    gpointer data;
} tl_job;

static UA_StatusCode method_id(UA_Client *c, const UA_NodeId *obj, const char *name, UA_NodeId *out) {
    UA_RelativePathElement el;
    UA_RelativePathElement_init(&el);
    el.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    el.includeSubtypes = true;
    el.targetName = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)name);
    UA_BrowsePath bp;
    UA_BrowsePath_init(&bp);
    bp.startingNode = *obj;
    bp.relativePath.elements = &el;
    bp.relativePath.elementsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePaths = &bp;
    req.browsePathsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsResponse res = UA_Client_Service_translateBrowsePathsToNodeIds(c, req);
    UA_StatusCode r = res.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD)
        r = res.resultsSize == 1 ? res.results[0].statusCode : UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD && res.results[0].targetsSize < 1)
        r = UA_STATUSCODE_BADNOMATCH;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_NodeId_copy(&res.results[0].targets[0].targetId.nodeId, out);
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&res);
    return r;
}

static UA_StatusCode call1(UA_Client *c, const UA_NodeId *obj, const char *name, size_t inN,
                           UA_Variant *in, size_t *outN, UA_Variant **out) {
    UA_NodeId m;
    UA_StatusCode r = method_id(c, obj, name, &m);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_call(c, *obj, m, inN, in, outN, out);
    UA_NodeId_clear(&m);
    return r;
}

#define TL_CHUNK 65536
#define TL_MAX ((size_t)64 * 1024 * 1024)
/* Reads of one list: TL_MAX in blocks of at least 1 KiB, so that a server that
 * hands out a byte at a time cannot hold the session for ever */
#define TL_MAX_READS (TL_MAX / 1024)

/* One Read of at most TL_CHUNK bytes, added to `all`. *end: it was empty. A
 * shorter one than asked for is not the end of the file (OPC 10000-20
 * §4.2.4), a longer one is an error. */
static UA_StatusCode tl_read_chunk(UA_Client *c, const UA_NodeId *tl, UA_UInt32 handle,
                                   GByteArray *all, gboolean *end) {
    UA_Int32 len = TL_CHUNK;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], &len, &UA_TYPES[UA_TYPES_INT32]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = call1(c, tl, "Read", 2, in, &outN, &out);
    const UA_ByteString *b = NULL;
    if(r == UA_STATUSCODE_GOOD && outN >= 1 &&
       UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_BYTESTRING]))
        b = out[0].data;
    else if(r == UA_STATUSCODE_GOOD && outN >= 1 && UA_Variant_isEmpty(&out[0]))
        b = &UA_BYTESTRING_NULL; /* a null ByteString, encoded as a Null Variant */
    if(r == UA_STATUSCODE_GOOD && (!b || b->length > TL_CHUNK))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    else if(r == UA_STATUSCODE_GOOD && all->len + b->length > TL_MAX)
        r = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
    if(r == UA_STATUSCODE_GOOD) {
        *end = b->length == 0;
        if(b->length > 0)
            g_byte_array_append(all, b->data, (guint)b->length);
    }
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode tl_read(UA_Client *c, gpointer data) {
    tl_job *j = data;
    UA_Byte mode = 0x01; /* Read */
    UA_Variant in[1];
    UA_Variant_setScalar(&in[0], &mode, &UA_TYPES[UA_TYPES_BYTE]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = call1(c, &j->node, "Open", 1, in, &outN, &out);
    if(r == UA_STATUSCODE_GOOD && (outN < 1 || !UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_UINT32])))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_UInt32 handle = r == UA_STATUSCODE_GOOD ? *(UA_UInt32 *)out[0].data : 0;
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    GByteArray *all = g_byte_array_new();
    gboolean end = FALSE;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && !end && i <= TL_MAX_READS; i++)
        r = tl_read_chunk(c, &j->node, handle, all, &end);
    if(r == UA_STATUSCODE_GOOD && !end)
        r = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
    UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
    out = NULL;
    outN = 0;
    (void)call1(c, &j->node, "Close", 1, in, &outN, &out);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    if(r == UA_STATUSCODE_GOOD) {
        UA_ByteString bs = {all->len, all->data};
        j->tl = UA_TrustListDataType_new();
        r = j->tl ? UA_decodeBinary(&bs, j->tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], NULL)
                  : UA_STATUSCODE_BADOUTOFMEMORY;
    }
    g_byte_array_unref(all);
    return r;
}

static void tl_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s;
    tl_job *j = data;
    UA_TrustListDataType *tl = status == UA_STATUSCODE_GOOD ? j->tl : NULL;
    if(tl)
        j->tl = NULL;
    if(j->done)
        j->done(tl, status, j->data);
}

static void tl_free(gpointer p) {
    tl_job *j = p;
    UA_NodeId_clear(&j->node);
    if(j->tl)
        UA_TrustListDataType_delete(j->tl);
    g_free(j);
}

void ogui_session_read_trust_list(OguiSession *s, UA_NodeId trustList, OguiTrustListFunc done,
                                  gpointer data) {
    tl_job *j = g_new0(tl_job, 1);
    (void)UA_NodeId_copy(&trustList, &j->node);
    j->done = done;
    j->data = data;
    ogui_session_run(s, tl_read, j, tl_free, tl_done, j);
}
