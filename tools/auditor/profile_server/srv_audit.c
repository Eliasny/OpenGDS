/* OpenGDS Auditor server profile: audit events (srv_audit.c).
 * ConformanceUnit: Push Model for Global Certificate and TrustList Management.
 * Catalogue: docs/auditor/server-profile.md, "Audit events".
 *
 * A second admin session subscribes to the events of the Server Object
 * while the test makes the changes itself (the same calls as the tests the
 * catalogue names) and counts the audit events each change raises.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>
#include <time.h>

#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>

#include <openssl/err.h>
#include <openssl/evp.h>

#include "srv_target.h"
#include "srv_tests.h"
#include "x509util.h"
#include "common/banned.h"

#define TLOBJ UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST
#define TLM(x) UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##x
#define SETTLE_MS 1500  /* a second event of a change arrives within this */
/* Events of earlier changes that a server raises late are let pass first.
 * This alone bounds what is let pass: an event that comes later than this for
 * a change of an earlier test is counted for the first step here. From step
 * to step, each waits for its own event before the next change is made. */
#define EARLIER_MS 5000

static UA_NodeId ns0(UA_UInt32 id) {
    return UA_NODEID_NUMERIC(0, id);
}

static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

/* ---------------- The event watcher ---------------- */

#define MAX_EVENTS 128 /* events of other kinds are dropped as they are classified */
#define MAX_LOOKUPS 64 /* event types looked up in one test, each remembered */
#define MORE_EVENTS "more events arrived than the Auditor holds: the counts may be wrong"
#define TOO_MANY_TYPES "too many event types could not be looked up"

/* The fields selected, in this order. The last ones are those every event of
 * an AuditUpdateMethodEventType carries (OPC 10000-5). */
enum {
    F_TYPE,
    F_SOURCE,
    F_TRUSTLIST,
    F_GROUP,
    F_CERTTYPE,
    F_METHOD,
    F_INPUT,
    F_ACTIONTIME,
    F_STATUS,
    F_SERVER,
    F_AUDITENTRY,
    F_USER,
    F_COUNT
};
static const char *const fieldNames[F_COUNT] = {
    "EventType",       "SourceNode",     "TrustListId",     "CertificateGroup",
    "CertificateType", "MethodId",       "InputArguments",  "ActionTimeStamp",
    "Status",          "ServerId",       "ClientAuditEntryId", "ClientUserId"};

/* KIND_LOST: the server says that its queue dropped events */
typedef enum { KIND_UNKNOWN, KIND_TRUSTLIST, KIND_CERTIFICATE, KIND_LOST, KIND_OTHER } event_kind;

typedef struct {
    UA_NodeId type;
    event_kind kind;
    UA_DateTime at; /* when it arrived, monotonic */
    unsigned have; /* bit k: field k came with a value */
    bool sourceIsConfig, tlIsDefault;
} event;

typedef struct {
    UA_Client *c;
    event ev[MAX_EVENTS];
    size_t n;
    /* an event of this step did not fit here or in the server's queue: one of
     * the two types may be lost */
    bool overflow;
    struct {
        UA_NodeId type;
        event_kind kind;
    } known[MAX_LOOKUPS]; /* one lookup for a type, not one for each event */
    size_t knownN;
    size_t lookups; /* of the whole test */
    bool tooMany;   /* more than MAX_LOOKUPS were needed */
    UA_UInt32 subId;
    /* counted from ev by tally() */
    size_t tl, cert, certWrongSource;
    unsigned tlMissing, certMissing; /* fields an event lacked */
    bool tlWrongList;
    long lateSec; /* the longest wait for an event that came */
    long waitSec; /* how long after its change an event is waited for */
} watcher;

static void on_event(UA_Client *client, UA_UInt32 subId, void *subContext, UA_UInt32 monId,
                     void *monContext, const UA_KeyValueMap fields) {
    (void)client, (void)subId, (void)subContext, (void)monId;
    watcher *w = monContext;
    if(fields.mapSize < F_COUNT ||
       !UA_Variant_hasScalarType(&fields.map[F_TYPE].value, &UA_TYPES[UA_TYPES_NODEID]))
        return;
    if(w->n >= MAX_EVENTS) {
        w->overflow = true;
        return;
    }
    event *e = &w->ev[w->n];
    memset(e, 0, sizeof(*e));
    e->at = UA_DateTime_nowMonotonic();
    if(UA_NodeId_copy(fields.map[F_TYPE].value.data, &e->type) != UA_STATUSCODE_GOOD)
        return;
    for(size_t k = 0; k < F_COUNT; k++)
        if(fields.map[k].value.type)
            e->have |= 1u << k;
    UA_NodeId sc = ns0(UA_NS0ID_SERVERCONFIGURATION);
    UA_NodeId tl =
        ns0(UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
    const UA_Variant *v = &fields.map[F_SOURCE].value;
    e->sourceIsConfig = UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_NODEID]) &&
                        UA_NodeId_equal(v->data, &sc);
    v = &fields.map[F_TRUSTLIST].value;
    e->tlIsDefault = UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_NODEID]) &&
                     UA_NodeId_equal(v->data, &tl);
    w->n++;
}

/* Which of the two event types is `type` or a subtype of (OfType)? Both are
 * abstract, so a Server raises a subtype or, as some do, the type itself.
 * Unknown: the supertypes could not be browsed. */
static event_kind kind_of(UA_Client *c, const UA_NodeId *type) {
    UA_NodeId cur, tl = ns0(UA_NS0ID_TRUSTLISTUPDATEDAUDITEVENTTYPE),
                   cert = ns0(UA_NS0ID_CERTIFICATEUPDATEDAUDITEVENTTYPE),
                   lost = ns0(UA_NS0ID_EVENTQUEUEOVERFLOWEVENTTYPE),
                   base = ns0(UA_NS0ID_BASEEVENTTYPE);
    if(UA_NodeId_copy(type, &cur) != UA_STATUSCODE_GOOD)
        return KIND_UNKNOWN;
    event_kind kind = KIND_UNKNOWN;
    for(int depth = 0; depth < 8; depth++) {
        if(UA_NodeId_equal(&cur, &tl) || UA_NodeId_equal(&cur, &cert)) {
            kind = UA_NodeId_equal(&cur, &tl) ? KIND_TRUSTLIST : KIND_CERTIFICATE;
            break;
        }
        if(UA_NodeId_equal(&cur, &lost)) {
            kind = KIND_LOST;
            break;
        }
        if(UA_NodeId_equal(&cur, &base)) {
            kind = KIND_OTHER;
            break;
        }
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = cur;
        bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
        bd.referenceTypeId = ns0(UA_NS0ID_HASSUBTYPE);
        UA_BrowseRequest req;
        UA_BrowseRequest_init(&req);
        req.nodesToBrowse = &bd;
        req.nodesToBrowseSize = 1;
        UA_BrowseResponse resp = UA_Client_Service_browse(c, req);
        UA_NodeId parent;
        bool up = resp.responseHeader.serviceResult == UA_STATUSCODE_GOOD && resp.resultsSize == 1 &&
                  resp.results[0].referencesSize == 1 &&
                  UA_NodeId_copy(&resp.results[0].references[0].nodeId.nodeId, &parent) ==
                      UA_STATUSCODE_GOOD;
        UA_BrowseResponse_clear(&resp);
        if(!up)
            break;
        UA_NodeId_clear(&cur);
        cur = parent;
    }
    UA_NodeId_clear(&cur);
    return kind;
}

/* kind_of, MAX_LOOKUPS times at most in a test */
static event_kind look_up(watcher *w, const UA_NodeId *type) {
    if(w->lookups >= MAX_LOOKUPS) {
        w->tooMany = true;
        return KIND_UNKNOWN;
    }
    w->lookups++;
    return kind_of(w->c, type);
}

/* look_up, remembered, also when the type could not be browsed: pump comes
 * here for each such event on every turn. retry_unknown tries again. */
static event_kind classify(watcher *w, const UA_NodeId *type) {
    for(size_t i = 0; i < w->knownN; i++)
        if(UA_NodeId_equal(&w->known[i].type, type))
            return w->known[i].kind;
    event_kind kind = look_up(w, type);
    if(w->knownN < MAX_LOOKUPS &&
       UA_NodeId_copy(type, &w->known[w->knownN].type) == UA_STATUSCODE_GOOD)
        w->known[w->knownN++].kind = kind;
    return kind;
}

/* Once more for each type that could not be browsed and that an event held
 * here is of. tally counts them then. */
static void retry_unknown(watcher *w) {
    UA_StatusCode kept = st_poll_begin(); /* as in tally */
    for(size_t i = 0; i < w->knownN; i++) {
        bool held = false;
        for(size_t j = 0; j < w->n && !held; j++)
            held = UA_NodeId_equal(&w->ev[j].type, &w->known[i].type);
        if(held && w->known[i].kind == KIND_UNKNOWN)
            w->known[i].kind = look_up(w, &w->known[i].type);
    }
    st_poll_end(kept);
}

/* Start a step: what the step before it counted or lost is gone */
static void counts_reset(watcher *w) {
    for(size_t i = 0; i < w->n; i++)
        UA_NodeId_clear(&w->ev[i].type);
    w->n = w->tl = w->cert = w->certWrongSource = 0;
    w->overflow = false;
}

/* What was let pass before the first step decides nothing: also not what
 * tally keeps over the steps */
static void forget_earlier(watcher *w) {
    counts_reset(w);
    w->tlMissing = w->certMissing = 0;
    w->tlWrongList = false;
}

#define INHERITED ((1u << F_COUNT) - (1u << F_METHOD))

/* Count the events received so far, by type, and drop the others */
static void tally(watcher *w) {
    w->tl = w->cert = w->certWrongSource = 0;
    /* a Browse that fails here is no lost call: the type stays unknown */
    UA_StatusCode kept = st_poll_begin();
    size_t keep = 0;
    for(size_t i = 0; i < w->n; i++) {
        event *e = &w->ev[i];
        if(e->kind == KIND_UNKNOWN)
            e->kind = classify(w, &e->type);
        w->overflow = w->overflow || e->kind == KIND_LOST;
        if(e->kind == KIND_OTHER || e->kind == KIND_LOST) {
            UA_NodeId_clear(&e->type);
            continue;
        }
        if(e->kind == KIND_TRUSTLIST) {
            w->tl++;
            w->tlMissing |= ~e->have & (INHERITED | 1u << F_TRUSTLIST);
            w->tlWrongList = w->tlWrongList || ((e->have & 1u << F_TRUSTLIST) && !e->tlIsDefault);
        } else if(e->kind == KIND_CERTIFICATE) {
            w->cert++;
            w->certWrongSource += !e->sourceIsConfig;
            w->certMissing |= ~e->have & (INHERITED | 1u << F_GROUP | 1u << F_CERTTYPE);
        }
        if(keep != i) {
            w->ev[keep] = *e;
            UA_NodeId_init(&e->type);
        }
        keep++;
    }
    w->n = keep;
    st_poll_end(kept);
}

/* An event whose kind is not known may be the one looked for */
static bool unclassified(const watcher *w) {
    for(size_t i = 0; i < w->n; i++)
        if(w->ev[i].kind == KIND_UNKNOWN)
            return true;
    return false;
}

/* The names of the fields in `missing`, for the evidence */
static const char *field_list(unsigned missing) {
    static char list[200];
    list[0] = '\0';
    for(size_t k = 0; k < F_COUNT; k++) {
        size_t used = strlen(list);
        if((missing & 1u << k) &&
           gds_path(list + used, sizeof(list) - used, "%s%s", used ? ", " : "", fieldNames[k]) !=
               GDS_OK)
            list[used] = '\0';
    }
    return list;
}

/* Pump the watcher's connection for ms (it reconnects after a certificate
 * change; the subscription stays on the server). Events of other kinds are
 * dropped as they come: a Server raises them for each poll of the Auditor's
 * own, and over a long wait they would fill the buffer. */
static void pump(watcher *w, long ms) {
    for(long waited = 0; waited < ms; waited += 50) {
        if(UA_Client_run_iterate(w->c, 50) != UA_STATUSCODE_GOOD)
            nap_ms(50);
        if(w->n)
            tally(w); /* here, not in on_event: no call from inside a callback */
    }
}

/* Seconds from the response of the last change to `at` */
static long since_change(UA_DateTime at) {
    return (long)((at - st_changed_mono()) / UA_DATETIME_SEC);
}

/* Pump until an event of the kind looked for is there, up to w->waitSec from
 * the response of the change (a Server that works asynchronously raises it
 * late, §7.8.2.13), then for SETTLE_MS in case there is another. The admin
 * session is closed: it would idle through the wait and time out. */
static void await_events(srv_target *t, watcher *w, bool cert) {
    st_close(t);
    for(;;) {
        tally(w);
        if((cert ? w->cert : w->tl) || since_change(UA_DateTime_nowMonotonic()) > w->waitSec)
            break;
        pump(w, 200);
    }
    pump(w, SETTLE_MS);
    retry_unknown(w);
    tally(w);
    for(size_t i = 0; i < w->n; i++) /* how late the first one arrived */
        if(w->ev[i].kind == (cert ? KIND_CERTIFICATE : KIND_TRUSTLIST)) {
            long late = since_change(w->ev[i].at);
            w->lateSec = late > w->lateSec ? late : w->lateSec;
            break;
        }
}

/* After a certificate change the server closed the watcher's channel and
 * presents another certificate: open a new channel (GetEndpoints again) and
 * activate the same Session, so its subscription delivers what it queued. */
static UA_StatusCode rechannel(watcher *w, const char *url) {
    (void)UA_Client_disconnectSecureChannel(w->c);
    return UA_Client_connect(w->c, url);
}

typedef struct {
    bool done;
    UA_StatusCode r;
} apply_wait;

static void applied(UA_Client *client, void *userdata, UA_UInt32 requestId, UA_CallResponse *cr) {
    (void)client, (void)requestId;
    apply_wait *a = userdata;
    a->done = true;
    a->r = cr->responseHeader.serviceResult;
    if(a->r == UA_STATUSCODE_GOOD)
        a->r = cr->resultsSize == 1 ? cr->results[0].statusCode : UA_STATUSCODE_BADUNEXPECTEDERROR;
}

/* ApplyChanges on c while the watcher keeps reading, so it gets the events
 * the change raises before the server closes the channels (§7.10.9). */
static UA_StatusCode apply_watching(UA_Client *c, watcher *w) {
    /* static: the callback of a call that got no answer may run later */
    static apply_wait a;
    a = (apply_wait){false, UA_STATUSCODE_GOOD};
    /* the client ends the call after its request limit */
    UA_DateTime end = UA_DateTime_nowMonotonic() +
                      (UA_DateTime)(UA_Client_getConfig(c)->timeout + 1000u) * UA_DATETIME_MSEC;
    UA_UInt32 id = 0;
    UA_StatusCode r = UA_Client_call_async(c, ns0(UA_NS0ID_SERVERCONFIGURATION),
                                           ns0(UA_NS0ID_SERVERCONFIGURATION_APPLYCHANGES), 0, NULL,
                                           applied, &a, &id);
    while(r == UA_STATUSCODE_GOOD && !a.done && UA_DateTime_nowMonotonic() < end) {
        if(UA_Client_run_iterate(c, 20) != UA_STATUSCODE_GOOD && !a.done)
            r = UA_STATUSCODE_BADCONNECTIONCLOSED;
        pump(w, 20);
    }
    if(r == UA_STATUSCODE_GOOD)
        r = a.done ? a.r : UA_STATUSCODE_BADTIMEOUT;
    if(r == UA_STATUSCODE_GOOD)
        st_mark_changed();
    pump(w, 300);
    return r;
}

/* The watcher's Session, while the Auditor waits for the target */
static void keep_watching(void *ctx) {
    pump(ctx, 200);
}

static UA_StatusCode watch(srv_target *t, watcher *w) {
    memset(w, 0, sizeof(*w));
    w->waitSec = t->settleSec;
    st_close(t); /* it would idle from here to the first change */
    UA_StatusCode r = st_admin_fresh(t, true, &w->c);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    st_on_wait(t, keep_watching, w);
    UA_CreateSubscriptionRequest sreq = UA_CreateSubscriptionRequest_default();
    sreq.requestedPublishingInterval = 100.0;
    UA_CreateSubscriptionResponse sres = UA_Client_Subscriptions_create(w->c, sreq, NULL, NULL, NULL);
    r = sres.responseHeader.serviceResult;
    UA_UInt32 subId = w->subId = sres.subscriptionId;
    UA_CreateSubscriptionResponse_clear(&sres);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_SimpleAttributeOperand sel[F_COUNT];
    UA_QualifiedName names[F_COUNT];
    for(size_t i = 0; i < F_COUNT; i++) {
        names[i] = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)fieldNames[i]);
        UA_SimpleAttributeOperand_init(&sel[i]);
        sel[i].typeDefinitionId = ns0(UA_NS0ID_BASEEVENTTYPE);
        sel[i].browsePathSize = 1;
        sel[i].browsePath = &names[i];
        sel[i].attributeId = UA_ATTRIBUTEID_VALUE;
    }
    UA_EventFilter filter;
    UA_EventFilter_init(&filter);
    filter.selectClauses = sel;
    filter.selectClausesSize = F_COUNT;
    UA_MonitoredItemCreateRequest item;
    UA_MonitoredItemCreateRequest_init(&item);
    item.itemToMonitor.nodeId = ns0(UA_NS0ID_SERVER);
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    item.requestedParameters.samplingInterval = 0.0;
    item.requestedParameters.queueSize = 100;
    item.requestedParameters.discardOldest = false;
    UA_ExtensionObject_setValue(&item.requestedParameters.filter, &filter,
                                &UA_TYPES[UA_TYPES_EVENTFILTER]);
    UA_MonitoredItemCreateResult res =
        UA_Client_MonitoredItems_createEvent(w->c, subId, UA_TIMESTAMPSTORETURN_NEITHER, item, w,
                                             on_event, NULL);
    r = res.statusCode;
    UA_MonitoredItemCreateResult_clear(&res);
    return r;
}

static void unwatch(srv_target *t, watcher *w) {
    st_on_wait(t, NULL, NULL);
    st_client_free(w->c);
    w->c = NULL;
    for(size_t i = 0; i < w->n; i++)
        UA_NodeId_clear(&w->ev[i].type);
    for(size_t i = 0; i < w->knownN; i++)
        UA_NodeId_clear(&w->known[i].type);
    w->n = w->knownN = 0; /* the flags and counts stay */
}

/* Server.Auditing (OPC 10000-5): the group is Not supported without it. */
static bool auditing(ga_ctx *ctx, srv_target *t) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = st_admin(t);
    if(r == UA_STATUSCODE_GOOD)
        r = st_seen(t->client, UA_Client_readValueAttribute(t->client, ns0(UA_NS0ID_SERVER_AUDITING), &v), "Read AUDITING");
    bool on = r == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN]) &&
              *(const UA_Boolean *)v.data;
    UA_Variant_clear(&v);
    if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: read Server.Auditing as admin -> %s", UA_StatusCode_name(r));
    else if(!on)
        ga_not_supported(ctx, "Server.Auditing is FALSE");
    return r == UA_STATUSCODE_GOOD && on;
}

static const char *how_many(size_t n) {
    return n == 0 ? "no" : "more than one";
}

/* ---------------- Tests ---------------- */

/* A self-signed certificate to add as trusted and remove again. */
static gds_status aud_peer(gds_buf *cert) {
    EVP_PKEY *k = EVP_RSA_gen(2048);
    gds_status gs = k ? st_make_leaf(NULL, k, "aud-peer", "urn:opengds:auditor:aud-peer", -3600,
                                     86400L, false, 0, cert)
                      : GDS_ECRYPTO;
    EVP_PKEY_free(k);
    ERR_clear_error();
    return gs;
}

static UA_StatusCode call2(UA_Client *c, UA_UInt32 method, const UA_Variant *in) {
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = st_seen(c, UA_Client_call(c, ns0(TLOBJ), ns0(method), 2, in, &outN, &out),
                              method == TLM(ADDCERTIFICATE) ? "AddCertificate"
                                                            : "RemoveCertificate");
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* Does the watcher's Session still hold its subscription? */
static bool subscribed(watcher *w) {
    UA_ModifySubscriptionRequest req;
    UA_ModifySubscriptionRequest_init(&req);
    req.subscriptionId = w->subId;
    req.requestedPublishingInterval = 100.0;
    req.requestedLifetimeCount = 1000;
    req.requestedMaxKeepAliveCount = 10;
    UA_ModifySubscriptionResponse res = UA_Client_Subscriptions_modify(w->c, req);
    bool ok = res.responseHeader.serviceResult == UA_STATUSCODE_GOOD;
    UA_ModifySubscriptionResponse_clear(&res);
    return ok;
}

/* Why the Auditor's own trouble may be the reason that a step got no
 * TrustListUpdated event. channel: the status of its new channel, if it
 * needed one. */
static void may_be_lost(watcher *w, UA_StatusCode channel, const char **why) {
    if(unclassified(w))
        *why = "an event arrived whose type the Auditor could not browse";
    else if(channel != UA_STATUSCODE_GOOD || !subscribed(w))
        *why = "the event session or its subscription did not survive a change";
}

/* The change to `want` is waited for before its event is */
static void in_use(srv_target *t, ga_ctx *ctx, const UA_TrustListDataType *want,
                   const char **why) {
    long sec = 0;
    char diff[160] = "";
    if(!st_wait_trustlist(t, want, &sec, diff, sizeof(diff))) {
        ga_note(ctx, "not in use after %ld s: %s", sec, diff);
        *why = "a change was not in use within the settle timeout";
    }
}

/* SRV-AUD-01's steps so far. The first one without an event decides what
 * that means; the ones after it only add to the evidence. */
typedef struct {
    bool noEvent;     /* a step got none */
    const char *lost; /* why that one may be no fault of the target */
    bool overflow;    /* a step had more events than the buffer holds */
    bool twice;       /* a step got more than one, no step before it none */
    bool unsure;      /* more than one after a step with none: one may be that
                       * step's, come late */
} aud_steps;

/* The events of one step, whose change puts `want` in use */
static size_t step_events(srv_target *t, ga_ctx *ctx, watcher *w, const UA_TrustListDataType *want,
                          UA_StatusCode channel, aud_steps *s) {
    const char *why = NULL;
    in_use(t, ctx, want, &why);
    await_events(t, w, false);
    s->overflow = s->overflow || w->overflow;
    if(w->tl > 1 && s->noEvent)
        s->unsure = true;
    else if(w->tl > 1)
        s->twice = true;
    if(!w->tl && !s->noEvent) {
        s->noEvent = true;
        may_be_lost(w, channel, &why);
        s->lost = why;
        /* a later event would be a Warn anyway: a Server that raises none
         * is not waited for in full four times */
        if(w->waitSec > ST_SLOW_SEC) {
            w->waitSec = ST_SLOW_SEC;
            ga_note(ctx, "after the first missing event the later steps waited %d s", ST_SLOW_SEC);
        }
    }
    return w->tl;
}

/* A change: the applied list plus a new TEST certificate, then the list as it
 * was. *write and *back: the events of each. */
static UA_StatusCode aud_change_list(srv_target *t, ga_ctx *ctx, watcher *w, size_t *write,
                                     size_t *back, aud_steps *s) {
    UA_TrustListDataType l, more;
    UA_TrustListDataType_init(&l);
    UA_TrustListDataType_init(&more);
    gds_buf extra = {0};
    bool acr = false;
    UA_StatusCode r = st_admin(t);
    if(r == UA_STATUSCODE_GOOD)
        r = st_read_trustlist(t->client, ST_MASK_ALL, &l);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_status_to_ua(aud_peer(&extra));
    if(r == UA_STATUSCODE_GOOD)
        r = st_list_copy_add(&l, &extra, NULL, &more);
    gds_buf_free(&extra);
    l.specifiedLists = ST_MASK_ALL; /* writing it back replaces every list */
    for(int step = 0; r == UA_STATUSCODE_GOOD && step < 2; step++) {
        r = st_admin(t);
        if(r == UA_STATUSCODE_GOOD)
            r = st_write_trustlist(t->client, step ? &l : &more, 16384, &acr, ctx);
        if(r == UA_STATUSCODE_GOOD && acr)
            r = apply_watching(t->client, w);
        st_close(t);
        if(r == UA_STATUSCODE_GOOD) {
            st_wait_server(t); /* the change may have restarted it */
            UA_StatusCode rc = rechannel(w, t->url); /* or closed the channels */
            *(step ? back : write) = step_events(t, ctx, w, step ? &l : &more, rc, s);
        }
        counts_reset(w);
    }
    UA_TrustListDataType_clear(&l);
    UA_TrustListDataType_clear(&more);
    if(r == UA_STATUSCODE_GOOD)
        r = st_admin(t);
    return r;
}

/* AddCertificate and RemoveCertificate of a TEST certificate, and the events
 * of each. False: not both done. */
static bool aud_add_remove(srv_target *t, ga_ctx *ctx, watcher *w, size_t *add, size_t *rem,
                           aud_steps *s) {
    UA_TrustListDataType l, more;
    UA_TrustListDataType_init(&l);
    UA_TrustListDataType_init(&more);
    gds_buf peer = {0};
    bool addDone = false;
    UA_StatusCode ra = gds_status_to_ua(aud_peer(&peer));
    if(ra == UA_STATUSCODE_GOOD)
        ra = st_admin(t);
    if(ra == UA_STATUSCODE_GOOD)
        ra = st_read_trustlist(t->client, ST_MASK_ALL, &l);
    if(ra == UA_STATUSCODE_GOOD)
        ra = st_list_copy_add(&l, &peer, NULL, &more);
    if(ra == UA_STATUSCODE_GOOD) {
        UA_ByteString b = {peer.len, peer.data};
        UA_Boolean trusted = true;
        UA_Variant in[2];
        UA_Variant_setScalar(&in[0], &b, &UA_TYPES[UA_TYPES_BYTESTRING]);
        UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
        ra = call2(t->client, TLM(ADDCERTIFICATE), in);
        if(ra == UA_STATUSCODE_GOOD) {
            st_mark_changed();
            *add = step_events(t, ctx, w, &more, UA_STATUSCODE_GOOD, s);
        }
        counts_reset(w);
        char tp[X509_THUMBPRINT_LEN] = "";
        UA_StatusCode rr = UA_STATUSCODE_BADNOTHINGTODO;
        if(ra == UA_STATUSCODE_GOOD && x509_thumbprint(&peer, tp) == GDS_OK) {
            UA_String thumb = UA_STRING(tp);
            UA_Variant_setScalar(&in[0], &thumb, &UA_TYPES[UA_TYPES_STRING]);
            rr = st_admin(t);
            if(rr == UA_STATUSCODE_GOOD)
                rr = call2(t->client, TLM(REMOVECERTIFICATE), in);
            if(rr == UA_STATUSCODE_GOOD) {
                st_mark_changed();
                *rem = step_events(t, ctx, w, &l, UA_STATUSCODE_GOOD, s);
            }
        }
        ga_note(ctx, "AddCertificate -> %s, RemoveCertificate -> %s", UA_StatusCode_name(ra),
                UA_StatusCode_name(rr));
        addDone = ra == UA_STATUSCODE_GOOD && rr == UA_STATUSCODE_GOOD;
    }
    UA_TrustListDataType_clear(&l);
    UA_TrustListDataType_clear(&more);
    gds_buf_free(&peer);
    return addDone;
}

/* SRV-AUD-01's verdict. n: the events of the write, of writing it back, of
 * AddCertificate and of RemoveCertificate. */
static void aud_trustlist_verdict(ga_ctx *ctx, const size_t n[4], bool addDone,
                                  const aud_steps *s, const watcher *w) {
    size_t write = n[0], back = n[1], add = n[2], rem = n[3];
    bool ok = !s->twice && !s->noEvent && write == 1 && back == 1 &&
              (!addDone || (add == 1 && rem == 1));
    unsigned missing = w->tlMissing;
    if(w->tooMany)
        ga_not_tested(ctx, TOO_MANY_TYPES);
    else if(!s->twice && s->overflow) /* more events cannot make two into one */
        ga_not_tested(ctx, MORE_EVENTS);
    else if(!s->twice && s->unsure)
        ga_not_tested(ctx, "more than one event for a change after one with none (write %zu, write "
                           "back %zu, add %zu, remove %zu): an event of the earlier change may have "
                           "come late",
                      write, back, add, rem);
    else if(!s->twice && s->lost) /* twice is a Fail whatever was lost */
        ga_not_tested(ctx, "no event, but %s: it may be lost", s->lost);
    else if(ok && (missing & 1u << F_TRUSTLIST))
        ga_fail(ctx, "the TrustListUpdatedAuditEventType has no TrustListId (§7.8.2.13)");
    else if(ok && w->tlWrongList)
        ga_fail(ctx, "TrustListId does not name the TrustList that was changed");
    else if(ok && missing)
        ga_warn(ctx, "one event per update, but without %s", field_list(missing));
    else if(ok && w->lateSec > ST_SLOW_SEC)
        ga_warn(ctx, "one event per update, but one came only %ld s after its change", w->lateSec);
    else if(ok)
        ga_pass(ctx, "one TrustListUpdatedAuditEventType per update (write%s)",
                addDone ? ", AddCertificate, RemoveCertificate" : "; Add/RemoveCertificate not done");
    else
        ga_fail(ctx, "TrustListUpdatedAuditEventType: %zu for the write, %zu for writing it back, "
                     "%zu for AddCertificate, %zu for RemoveCertificate (one each expected)",
                write, back, add, rem);
}

/* SRV-AUD-01 (12 §7.8.2.13): one TrustListUpdatedAuditEventType per
 * completed trust list update: a write (CloseAndUpdate, ApplyChanges), an
 * AddCertificate and a RemoveCertificate. */
static void t_aud_trustlist(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!auditing(ctx, t))
        return;
    UA_StatusCode r = st_snapshot(t, ctx);
    watcher w = {0};
    if(r == UA_STATUSCODE_GOOD)
        r = watch(t, &w);
    if(r != UA_STATUSCODE_GOOD) {
        unwatch(t, &w);
        ga_not_tested(ctx, "setup: snapshot and event subscription -> %s", UA_StatusCode_name(r));
        return;
    }
    pump(&w, EARLIER_MS);
    forget_earlier(&w);
    size_t write = 0, back = 0, add = 0, rem = 0;
    aud_steps s = {0};
    r = aud_change_list(t, ctx, &w, &write, &back, &s);
    if(r != UA_STATUSCODE_GOOD) {
        unwatch(t, &w);
        if(w.tooMany)
            ga_not_tested(ctx, TOO_MANY_TYPES);
        else if(s.twice)
            ga_fail(ctx, "more than one TrustListUpdatedAuditEventType for a change (write %zu, "
                         "write back %zu); a later step failed: %s",
                    write, back, UA_StatusCode_name(r));
        else if(s.unsure)
            ga_not_tested(ctx, "more than one event for a change after one with none: an event of "
                               "the earlier change may have come late; a later step failed: %s",
                          UA_StatusCode_name(r));
        else if(s.noEvent && s.overflow)
            ga_not_tested(ctx, MORE_EVENTS);
        else if(s.noEvent && !s.lost)
            ga_fail(ctx, "no TrustListUpdatedAuditEventType for a change; a later step failed: %s",
                    UA_StatusCode_name(r));
        else
            ga_not_tested(ctx, "setup: change the trust list and put it back -> %s (SRV-TL-02 "
                               "checks it)",
                          UA_StatusCode_name(r));
        return;
    }
    bool addDone = aud_add_remove(t, ctx, &w, &add, &rem, &s);
    unwatch(t, &w); /* what it counted stays in w */
    ga_note(ctx, "TrustListUpdatedAuditEventType: write %zu, write back %zu, add %zu, remove %zu",
            write, back, add, rem);
    const size_t n[4] = {write, back, add, rem};
    aud_trustlist_verdict(ctx, n, addDone, &s, &w);
}

/* UpdateCertificate with a CA-issued certificate for a key the target does
 * not hold: the result (Good if the target accepted it) */
static UA_StatusCode update_wrong_key(srv_target *t) {
    gds_buf wrong = {0};
    EVP_PKEY *k = EVP_RSA_gen(2048);
    gds_status gs = k ? st_make_leaf(&t->ca, k, "t-aud-wrongkey", t->targetUri, -3600, 86400L,
                                     false, 0, &wrong)
                      : GDS_ECRYPTO;
    EVP_PKEY_free(k);
    ERR_clear_error();
    bool acr = false;
    UA_StatusCode bad = gds_status_to_ua(gs);
    if(bad == UA_STATUSCODE_GOOD && (bad = st_admin(t)) == UA_STATUSCODE_GOOD)
        bad = st_update_cert(t, t->client, &wrong, &t->caDer, 1, &acr);
    gds_buf_free(&wrong);
    return bad;
}

/* What SRV-AUD-02 saw besides the watcher's counts */
typedef struct {
    bool inUse, overflow, cannotTell, unknownOnFailure;
    size_t onFailure;
} aud_cert_run;

/* SRV-AUD-02's verdict */
static void aud_cert_verdict(ga_ctx *ctx, const aud_cert_run *run, const watcher *w) {
    size_t changed = w->cert, wrongSource = w->certWrongSource;
    unsigned missing = w->certMissing;
    long late = w->lateSec;
    if(!run->inUse)
        ga_not_tested(ctx, "t-aud-02 is not presented after ApplyChanges (SRV-TXN-03 checks it)");
    else if(w->tooMany)
        ga_not_tested(ctx, TOO_MANY_TYPES);
    else if(run->overflow)
        ga_not_tested(ctx, MORE_EVENTS);
    else if(run->onFailure)
        ga_fail(ctx, "a CertificateUpdatedAuditEventType for the failed UpdateCertificate");
    else if(run->cannotTell)
        ga_not_tested(ctx, "no event, but the event session or its subscription did not survive "
                           "the certificate change: it may be lost");
    else if(changed != 1)
        ga_fail(ctx, "%s CertificateUpdatedAuditEventType for one changed certificate",
                how_many(changed));
    else if(wrongSource)
        ga_fail(ctx, "the CertificateUpdatedAuditEventType's SourceNode is not ServerConfiguration");
    else if(missing & (1u << F_GROUP | 1u << F_CERTTYPE))
        ga_fail(ctx, "the CertificateUpdatedAuditEventType has no %s (Mandatory, §7.10.27)",
                field_list(missing & (1u << F_GROUP | 1u << F_CERTTYPE)));
    else if(missing)
        ga_warn(ctx, "one CertificateUpdatedAuditEventType, but without %s", field_list(missing));
    else if(late > ST_SLOW_SEC)
        ga_warn(ctx, "one CertificateUpdatedAuditEventType, but only %ld s after the change", late);
    else if(run->unknownOnFailure)
        ga_not_tested(ctx, "an event arrived during the failed UpdateCertificate whose type the "
                           "Auditor could not browse");
    else
        ga_pass(ctx, "one CertificateUpdatedAuditEventType from ServerConfiguration; none for the "
                     "failed call");
}

/* SRV-AUD-02 (12 §7.10.27): one CertificateUpdatedAuditEventType per
 * changed certificate, with SourceNode the ServerConfiguration Object, and
 * none for a failed UpdateCertificate. */
static void t_aud_cert(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!auditing(ctx, t))
        return;
    if(!t->applied) {
        ga_not_tested(ctx, "builds on SRV-TXN-03 (the test CA trusted, t-good in use)");
        return;
    }
    watcher w = {0};
    UA_StatusCode r = watch(t, &w);
    if(r != UA_STATUSCODE_GOOD) {
        unwatch(t, &w);
        ga_not_tested(ctx, "setup: event subscription -> %s", UA_StatusCode_name(r));
        return;
    }
    pump(&w, EARLIER_MS);
    forget_earlier(&w);
    /* 1. a failing call: a certificate for a key the target does not hold */
    gds_buf good = {0}, csr = {0};
    bool acr = false;
    UA_StatusCode bad = update_wrong_key(t);
    if(bad == UA_STATUSCODE_GOOD) { /* accepted: SRV-UPD-02 fails it; undo */
        st_close(t);
        unwatch(t, &w);
        ga_not_tested(ctx, "UpdateCertificate accepted t-aud-wrongkey (SRV-UPD-02 checks it)");
        return;
    }
    const char *unclear = st_unclear(t->client, bad);
    if(unclear) { /* the session it may be queued in must not apply below */
        st_drop_queued(t);
        unwatch(t, &w);
        ga_not_tested(ctx, "UpdateCertificate(t-aud-wrongkey) -> %s: %s, so it may have been "
                           "accepted",
                      UA_StatusCode_name(bad), unclear);
        return;
    }
    pump(&w, SETTLE_MS);
    tally(&w);
    size_t onFailure = w.cert;
    bool overflow = w.overflow;
    bool unknownOnFailure = unclassified(&w); /* may be the event not wanted */
    counts_reset(&w);
    /* 2. a new certificate for the target's key, applied */
    r = st_admin(t);
    if(r == UA_STATUSCODE_GOOD)
        r = st_csr(t, t->client, false, NULL, &csr);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_status_to_ua(testca_sign_csr(&t->ca, &csr, t->targetUri, TESTCA_MAX_DAYS, &good));
    gds_buf_free(&csr);
    if(r == UA_STATUSCODE_GOOD)
        r = st_update_cert(t, t->client, &good, &t->caDer, 1, &acr);
    if(r == UA_STATUSCODE_GOOD && acr)
        r = apply_watching(t->client, &w);
    st_close(t); /* the certificate change closes the channels (§7.10.9) */
    ga_note(ctx, "UpdateCertificate(t-aud-wrongkey) -> %s; t-aud-02 UpdateCertificate and "
                 "ApplyChanges -> %s",
            UA_StatusCode_name(bad), UA_StatusCode_name(r));
    if(r != UA_STATUSCODE_GOOD) {
        gds_buf_free(&good);
        unwatch(t, &w);
        ga_not_tested(ctx, "setup: put t-aud-02 in use -> %s (SRV-TXN-03 checks it)",
                      UA_StatusCode_name(r));
        return;
    }
    st_wait_server(t); /* the change may have restarted it */
    long sec = 0;
    bool inUse = st_wait_presented(t, &good, &sec);
    if(inUse) { /* the target's certificate from here on */
        gds_buf_free(&t->tGood);
        t->tGood = good;
        good = (gds_buf){0};
    }
    gds_buf_free(&good);
    pump(&w, 200);
    UA_StatusCode rc = rechannel(&w, t->url);
    ga_note(ctx, "event session on a new channel -> %s", UA_StatusCode_name(rc));
    await_events(t, &w, true);
    size_t changed = w.cert, wrongSource = w.certWrongSource;
    /* an event lost with the channel or the Session is no fault of the server */
    bool cannotTell = changed == 0 && (rc != UA_STATUSCODE_GOOD || !subscribed(&w) ||
                                       unclassified(&w));
    overflow = overflow || w.overflow;
    unwatch(t, &w);
    ga_note(ctx, "CertificateUpdatedAuditEventType: failed call %zu, change %zu (SourceNode not "
                 "ServerConfiguration: %zu)",
            onFailure, changed, wrongSource);
    const aud_cert_run run = {inUse, overflow, cannotTell, unknownOnFailure, onFailure};
    aud_cert_verdict(ctx, &run, &w);
}

const ga_test srv_audit_tests[] = {
    {"SRV-AUD-01", "12 §7.8.2.1, §7.8.2.13", "One TrustListUpdatedAuditEventType per update", true,
     false, t_aud_trustlist},
    {"SRV-AUD-02", "12 §7.10.27", "One CertificateUpdatedAuditEventType per changed certificate",
     true, false, t_aud_cert},
};
const size_t srv_audit_count = GDS_ARRAY_SIZE(srv_audit_tests);
