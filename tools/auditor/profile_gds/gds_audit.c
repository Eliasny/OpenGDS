/* OpenGDS Auditor GDS profile - audit events (gds_audit.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "gds_audit.h"

#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>

#include <string.h>

#include "common/banned.h"

#define EV_WAIT 3000 /* ms to wait for an event after the action */
#define F_STATUS 0
#define F_SECOND 1

static const void *field(const UA_KeyValueMap *f, size_t i, const UA_DataType *type) {
    return f->mapSize > i && UA_Variant_hasScalarType(&f->map[i].value, type)
               ? f->map[i].value.data
               : NULL;
}

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap f) {
    (void)c;
    (void)subId;
    (void)subCtx;
    (void)monId;
    gev_sink *s = monCtx;
    s->hits++;
    const UA_Boolean *status = field(&f, F_STATUS, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(status && *status)
        s->good++;
    else if(status)
        s->bad++;
    if(!UA_NodeId_isNull(&s->wantGroup)) {
        const UA_NodeId *group = field(&f, F_SECOND, &UA_TYPES[UA_TYPES_NODEID]);
        s->groupOk = s->groupOk && group && UA_NodeId_equal(group, &s->wantGroup);
    }
    if(s->wantStr) {
        const UA_String *v = field(&f, F_SECOND, &UA_TYPES[UA_TYPES_STRING]);
        bool ok = v && v->length > 0;
        if(ok && s->wantStr->length == 0)
            ok = UA_String_copy(v, s->wantStr) == UA_STATUSCODE_GOOD;
        else if(ok)
            ok = UA_String_equal(v, s->wantStr);
        s->strOk = s->strOk && ok;
    }
}

bool gev_auditing(ga_ctx *ctx, gds_target *t, bool *on) {
    *on = false;
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: admin session -> %s", UA_StatusCode_name(r));
        return false;
    }
    UA_Variant v;
    UA_Variant_init(&v);
    r = UA_Client_readValueAttribute(t->client, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_AUDITING), &v);
    *on = r == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN]) &&
          *(UA_Boolean *)v.data;
    UA_Variant_clear(&v);
    return true;
}

UA_StatusCode gev_start(gds_target *t, UA_NodeId type, const UA_QualifiedName *second,
                        gev_watch *w) {
    memset(w, 0, sizeof(*w));
    w->sink.groupOk = true;
    w->sink.strOk = true;
    UA_CreateSubscriptionRequest sreq = UA_CreateSubscriptionRequest_default();
    sreq.requestedPublishingInterval = 50;
    UA_CreateSubscriptionResponse sresp =
        UA_Client_Subscriptions_create(t->client, sreq, NULL, NULL, NULL);
    UA_StatusCode r = sresp.responseHeader.serviceResult;
    w->sub = sresp.subscriptionId;
    UA_CreateSubscriptionResponse_clear(&sresp);
    if(r != UA_STATUSCODE_GOOD)
        return r;

    UA_QualifiedName path[2] = {UA_QUALIFIEDNAME(0, "Status"), UA_QUALIFIEDNAME(0, "Status")};
    if(second)
        path[F_SECOND] = *second;
    UA_SimpleAttributeOperand sel[2];
    for(size_t i = 0; i < 2; i++) {
        UA_SimpleAttributeOperand_init(&sel[i]);
        sel[i].typeDefinitionId = UA_NODEID_NUMERIC(0, UA_NS0ID_BASEEVENTTYPE);
        sel[i].attributeId = UA_ATTRIBUTEID_VALUE;
        sel[i].browsePathSize = 1;
        sel[i].browsePath = &path[i];
    }

    UA_LiteralOperand lit;
    UA_LiteralOperand_init(&lit);
    UA_Variant_setScalar(&lit.value, &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_ExtensionObject op;
    UA_ExtensionObject_setValue(&op, &lit, &UA_TYPES[UA_TYPES_LITERALOPERAND]);
    UA_ContentFilterElement el;
    UA_ContentFilterElement_init(&el);
    el.filterOperator = UA_FILTEROPERATOR_OFTYPE;
    el.filterOperands = &op;
    el.filterOperandsSize = 1;

    UA_EventFilter filter;
    UA_EventFilter_init(&filter);
    filter.selectClauses = sel;
    filter.selectClausesSize = second ? 2 : 1;
    filter.whereClause.elements = &el;
    filter.whereClause.elementsSize = 1;

    UA_MonitoredItemCreateRequest item;
    UA_MonitoredItemCreateRequest_init(&item);
    item.itemToMonitor.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    UA_ExtensionObject_setValue(&item.requestedParameters.filter, &filter,
                                &UA_TYPES[UA_TYPES_EVENTFILTER]);
    item.requestedParameters.queueSize = 64;
    item.requestedParameters.discardOldest = true;
    UA_MonitoredItemCreateResult res = UA_Client_MonitoredItems_createEvent(
        t->client, w->sub, UA_TIMESTAMPSTORETURN_NEITHER, item, &w->sink, on_event, NULL);
    r = res.statusCode;
    UA_MonitoredItemCreateResult_clear(&res);
    if(r != UA_STATUSCODE_GOOD) {
        (void)UA_Client_Subscriptions_deleteSingle(t->client, w->sub);
        return r;
    }
    w->ok = true;
    (void)UA_Client_run_iterate(t->client, 100);
    return UA_STATUSCODE_GOOD;
}

void gev_refused(ga_ctx *ctx, bool on, UA_StatusCode r) {
    if(!on)
        ga_not_supported(ctx, "Server.Auditing is FALSE, and the event subscription is refused "
                              "with %s", UA_StatusCode_name(r));
    else if(r == UA_STATUSCODE_BADUSERACCESSDENIED)
        ga_not_tested(ctx, "event subscription -> %s: the --user may not view audit events "
                           "(12 §9.6.10)", UA_StatusCode_name(r));
    else
        ga_fail(ctx, "event subscription -> %s", UA_StatusCode_name(r));
}

void gev_wait(gds_target *t, gev_watch *w, size_t want) {
    for(int waited = 0; waited < EV_WAIT && w->sink.hits < want; waited += 50)
        (void)UA_Client_run_iterate(t->client, 50);
    (void)UA_Client_run_iterate(t->client, 50);
    t->auditSeen = t->auditSeen || w->sink.hits > 0;
}

void gev_end(gds_target *t, gev_watch *w) {
    if(w->ok && t->client)
        (void)UA_Client_Subscriptions_deleteSingle(t->client, w->sub);
    w->ok = false;
}

/* Does this Session receive audit events at all? Asked once per run, with a
 * registration and its removal: both raise one (12 §6.5.6, §6.5.8). */
static bool sees_events(ga_ctx *ctx, gds_target *t) {
    if(t->auditSeen || t->auditAsked)
        return t->auditSeen;
    t->auditAsked = true;
    gev_watch w;
    if(gev_start(t, UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITEVENTTYPE), NULL, &w) != UA_STATUSCODE_GOOD)
        return false;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    UA_NodeId id;
    if(gt_register(t, UA_APPLICATIONTYPE_CLIENT, uri, sizeof(uri), &id) == UA_STATUSCODE_GOOD) {
        gt_unregister(t, ctx, &id);
        UA_NodeId_clear(&id);
        gev_wait(t, &w, 1);
    }
    gev_end(t, &w);
    return t->auditSeen;
}

bool gev_silent(ga_ctx *ctx, gds_target *t, bool on, size_t hits) {
    if(hits > 0)
        return false;
    if(!on) {
        ga_not_supported(ctx, "Server.Auditing is FALSE and no audit event was raised");
        return true;
    }
    if(sees_events(ctx, t))
        return false;
    ga_not_tested(ctx, "no event, and this Session sees no audit event of any type although "
                       "Server.Auditing is TRUE: the --user may lack the right to view them "
                       "(12 §9.6.10; in OpenGDS the SecurityAdmin Role gives it)");
    return true;
}
