/* OpenGDS - past audit events by HistoryRead (OPC 10000-11 §6.5.3,
 * ReadEventDetails), served from the store's audit log (gds_audit.c).
 *
 * The Server Object is the only Node with event history: its
 * EventNotifier has HistoryRead set, and HistoryServerCapabilities says
 * AccessHistoryEventsCapability. The log is the record (decision G3): no
 * second copy, no history database of open62541's own.
 *
 * Who: SecurityAdmin over SignAndEncrypt, the Role every audit event is
 * visible to (docs/opengdsd.md, "Auditing"). Others get
 * Bad_UserAccessDenied.
 *
 * Time window (§6.5.3.2): StartTime < EndTime reads forward, StartTime >
 * EndTime backward; with one of them unset, NumValuesPerNode records from
 * the other. At most 1,000 records a call (MaxReturnEventValues); a
 * continuation point carries the position in the log, so the server holds
 * no state for it and releasing one costs nothing. The details and the
 * filter must be sent again with it, as §6.3 requires anyway.
 *
 * Filter: select clauses name fields by BrowseName (one path element);
 * a field the record does not have is a null Variant (§6.5.3.2). The
 * where clause may be empty or one OfType element.
 * SPDX-License-Identifier: MPL-2.0 */
#include "gds_internal.h"

#ifdef UA_ENABLE_HISTORIZING

#include <open62541/nodeids.h>

#include <stdlib.h>
#include <string.h>

#include "common/banned.h"

#define MAX_RETURN 1000u
#define MAX_SELECT 64u
#define MAX_SUBTYPE_DEPTH 32
#define CP_MAGIC "OGH1"
#define CP_LEN 13 /* magic, direction, position (8 bytes big-endian) */
#define BODY_ITEMS 9

/* One decoded log row: the event's fields, borrowed from the decoded body */
typedef struct {
    int64_t seq, time;
    UA_Variant body; /* Variant[9], see gds_audit.c */
} hrow;

static const UA_Variant *item(const hrow *r, size_t i) {
    return &((const UA_Variant *)r->body.data)[i];
}

static bool decode_row(const gds_audit_row *row, hrow *out) {
    UA_Variant_init(&out->body);
    out->seq = row->seq;
    out->time = row->time;
    UA_ByteString b = {row->body.len, (UA_Byte *)(uintptr_t)row->body.data};
    if(UA_decodeBinary(&b, &out->body, &UA_TYPES[UA_TYPES_VARIANT], NULL) != UA_STATUSCODE_GOOD)
        return false;
    if(out->body.type != &UA_TYPES[UA_TYPES_VARIANT] || out->body.arrayLength != BODY_ITEMS ||
       !UA_Variant_hasScalarType(item(out, 0), &UA_TYPES[UA_TYPES_EXPANDEDNODEID]) ||
       !UA_Variant_hasScalarType(item(out, 1), &UA_TYPES[UA_TYPES_EXPANDEDNODEID])) {
        UA_Variant_clear(&out->body);
        return false;
    }
    return true;
}

/* An ExpandedNodeId of the log (namespace URI) as a NodeId of this server */
static bool local_id(UA_Server *ua, const UA_ExpandedNodeId *e, UA_NodeId *out) {
    *out = e->nodeId;
    if(e->namespaceUri.length == 0)
        return true;
    size_t ns = 0;
    if(UA_Server_getNamespaceByName(ua, e->namespaceUri, &ns) != UA_STATUSCODE_GOOD ||
       ns > UA_UINT16_MAX)
        return false;
    out->namespaceIndex = (UA_UInt16)ns;
    return true;
}

static bool is_subtype(UA_Server *ua, const UA_NodeId *t, const UA_NodeId *of) {
    UA_NodeId cur;
    if(UA_NodeId_copy(t, &cur) != UA_STATUSCODE_GOOD)
        return false;
    bool found = false;
    for(int depth = 0; depth < MAX_SUBTYPE_DEPTH; depth++) {
        if(UA_NodeId_equal(&cur, of)) {
            found = true;
            break;
        }
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = cur;
        bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
        bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASSUBTYPE);
        bd.resultMask = UA_BROWSERESULTMASK_NONE;
        UA_BrowseResult br = UA_Server_browse(ua, 1, &bd);
        bool up = br.statusCode == UA_STATUSCODE_GOOD && br.referencesSize == 1 &&
                  UA_ExpandedNodeId_isLocal(&br.references[0].nodeId);
        UA_NodeId next = UA_NODEID_NULL;
        if(up && UA_NodeId_copy(&br.references[0].nodeId.nodeId, &next) != UA_STATUSCODE_GOOD)
            up = false;
        UA_BrowseResult_clear(&br);
        UA_NodeId_clear(&cur);
        if(!up)
            return false;
        cur = next;
    }
    UA_NodeId_clear(&cur);
    return found;
}

/* ---- the request ---- */

typedef struct {
    UA_Server *ua;
    UA_DateTime lo, hi; /* lo <= Time < hi, or lo < Time <= hi backward */
    bool backward;
    UA_UInt32 want;     /* records in this call */
    bool ofType;
    UA_NodeId type;     /* the where clause's OfType */
} query;

static UA_StatusCode parse_where(const UA_ContentFilter *w, query *q) {
    q->ofType = false;
    if(w->elementsSize == 0)
        return UA_STATUSCODE_GOOD;
    if(w->elementsSize != 1 || w->elements[0].filterOperator != UA_FILTEROPERATOR_OFTYPE ||
       w->elements[0].filterOperandsSize != 1)
        return UA_STATUSCODE_BADCONTENTFILTERINVALID;
    const UA_ExtensionObject *o = &w->elements[0].filterOperands[0];
    if(o->encoding != UA_EXTENSIONOBJECT_DECODED ||
       o->content.decoded.type != &UA_TYPES[UA_TYPES_LITERALOPERAND])
        return UA_STATUSCODE_BADCONTENTFILTERINVALID;
    const UA_LiteralOperand *lit = o->content.decoded.data;
    if(!UA_Variant_hasScalarType(&lit->value, &UA_TYPES[UA_TYPES_NODEID]))
        return UA_STATUSCODE_BADCONTENTFILTERINVALID;
    q->ofType = true;
    q->type = *(const UA_NodeId *)lit->value.data;
    return UA_STATUSCODE_GOOD;
}

/* §6.5.3.2: which records, in which order, how many */
static UA_StatusCode parse_window(const UA_ReadEventDetails *d, query *q) {
    bool start = d->startTime != 0, end = d->endTime != 0;
    if(!start && !end)
        return UA_STATUSCODE_BADINVALIDTIMESTAMPARGUMENT;
    if((!start || !end) && d->numValuesPerNode == 0)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    if(start && end) {
        q->backward = d->startTime > d->endTime;
        q->lo = q->backward ? d->endTime : d->startTime;
        q->hi = q->backward ? d->startTime : d->endTime;
        if(d->startTime == d->endTime) /* exactly that time */
            q->hi = q->lo + 1;
    } else if(start) {
        q->backward = false;
        q->lo = d->startTime;
        q->hi = INT64_MAX;
    } else {
        q->backward = true;
        q->lo = INT64_MIN;
        q->hi = d->endTime;
    }
    q->want = d->numValuesPerNode == 0 || d->numValuesPerNode > MAX_RETURN ? MAX_RETURN
                                                                            : d->numValuesPerNode;
    return UA_STATUSCODE_GOOD;
}

static bool in_window(const query *q, int64_t t) {
    return q->backward ? t > q->lo && t <= q->hi : t >= q->lo && t < q->hi;
}

static bool matches(const query *q, const hrow *r) {
    if(!q->ofType)
        return true;
    UA_NodeId t;
    return local_id(q->ua, item(r, 0)->data, &t) && is_subtype(q->ua, &t, &q->type);
}

/* ---- continuation points: the position in the log ---- */

static UA_StatusCode cp_write(UA_ByteString *cp, bool backward, int64_t pos) {
    if(UA_ByteString_allocBuffer(cp, CP_LEN) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    memcpy(cp->data, CP_MAGIC, 4);
    cp->data[4] = backward ? 1 : 0;
    uint64_t u = (uint64_t)pos;
    for(int i = 0; i < 8; i++)
        cp->data[5 + i] = (UA_Byte)(u >> (56 - 8 * i));
    return UA_STATUSCODE_GOOD;
}

static bool cp_read(const UA_ByteString *cp, bool backward, int64_t *pos) {
    if(cp->length != CP_LEN || memcmp(cp->data, CP_MAGIC, 4) != 0 ||
       cp->data[4] != (backward ? 1 : 0))
        return false;
    uint64_t u = 0;
    for(int i = 0; i < 8; i++)
        u = (u << 8) | cp->data[5 + i];
    *pos = (int64_t)u;
    return *pos >= 1;
}

/* ---- scanning the log ---- */

typedef struct {
    const query *q;
    int64_t from, below; /* forward: seq >= from; backward: seq < below */
    hrow *rows;          /* forward: in order; backward: a ring */
    size_t n, head;
    bool more;           /* a further record matches */
    int64_t next;        /* forward: the seq of that record */
    bool bad;
} scan_ctx;

static bool scan_cb(void *ctx, const gds_audit_row *row) {
    scan_ctx *c = ctx;
    const query *q = c->q;
    if(!q->backward && row->seq < c->from)
        return true;
    if(q->backward && row->seq >= c->below)
        return false;
    if(!in_window(q, row->time))
        return true;
    hrow r;
    if(!decode_row(row, &r))
        return true; /* not a record this server wrote: skipped */
    if(!matches(q, &r)) {
        UA_Variant_clear(&r.body);
        return true;
    }
    if(!q->backward) {
        if(c->n == q->want) {
            c->more = true;
            c->next = row->seq;
            UA_Variant_clear(&r.body);
            return false;
        }
        c->rows[c->n++] = r;
        return true;
    }
    /* backward: keep the newest want records; older ones mean more */
    if(c->n == q->want) {
        UA_Variant_clear(&c->rows[c->head].body);
        c->rows[c->head] = r;
        c->head = (c->head + 1) % q->want;
        c->more = true;
    } else {
        c->rows[c->n++] = r;
    }
    return true;
}

/* ---- the fields a select clause asks for ---- */

static bool is_name(const UA_QualifiedName *qn, const char *name) {
    UA_String n = UA_STRING((char *)(uintptr_t)name);
    return qn->namespaceIndex == 0 && UA_String_equal(&qn->name, &n);
}

/* A field the event carried itself, "<namespace URI>#<BrowseName>" in the
 * record; *found says whether the record has it. */
static UA_StatusCode own_field(UA_Server *ua, const hrow *r, const UA_QualifiedName *qn,
                               UA_Variant *out, bool *found) {
    *found = false;
    const UA_Variant *names = item(r, 7), *values = item(r, 8);
    if(names->type != &UA_TYPES[UA_TYPES_STRING] || values->type != &UA_TYPES[UA_TYPES_VARIANT] ||
       names->arrayLength != values->arrayLength)
        return UA_STATUSCODE_GOOD;
    UA_String uri = UA_STRING_NULL;
    if(UA_Server_getNamespaceByIndex(ua, qn->namespaceIndex, &uri) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_GOOD;
    const UA_String *n = names->data;
    UA_StatusCode s = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < names->arrayLength; i++) {
        if(n[i].length == uri.length + 1 + qn->name.length &&
           (uri.length == 0 || memcmp(n[i].data, uri.data, uri.length) == 0) &&
           n[i].data[uri.length] == '#' &&
           memcmp(n[i].data + uri.length + 1, qn->name.data, qn->name.length) == 0) {
            s = UA_Variant_copy(&((const UA_Variant *)values->data)[i], out);
            *found = true;
            break;
        }
    }
    UA_String_clear(&uri);
    return s;
}

static UA_StatusCode field(UA_Server *ua, const hrow *r, const UA_SimpleAttributeOperand *op,
                           UA_Variant *out) {
    UA_Variant_init(out);
    if(op->browsePathSize != 1 || op->attributeId != UA_ATTRIBUTEID_VALUE)
        return UA_STATUSCODE_GOOD; /* not a field of a record: null */
    const UA_QualifiedName *qn = &op->browsePath[0];
    UA_DateTime t = r->time;
    bool own = false;
    if(is_name(qn, "EventId")) {
        UA_ByteString id;
        /* stable: the record's place in the log */
        const UA_StatusCode made = cp_write(&id, false, r->seq);
        if(made != UA_STATUSCODE_GOOD)
            return made;
        UA_Variant_setScalar(out, UA_ByteString_new(), &UA_TYPES[UA_TYPES_BYTESTRING]);
        if(!out->data) {
            UA_ByteString_clear(&id);
            return UA_STATUSCODE_BADOUTOFMEMORY;
        }
        *(UA_ByteString *)out->data = id;
        return UA_STATUSCODE_GOOD;
    }
    if(is_name(qn, "EventType") || is_name(qn, "SourceNode")) {
        UA_NodeId id;
        if(!local_id(ua, item(r, is_name(qn, "EventType") ? 0 : 1)->data, &id))
            return UA_STATUSCODE_GOOD;
        return UA_Variant_setScalarCopy(out, &id, &UA_TYPES[UA_TYPES_NODEID]);
    }
    if(is_name(qn, "SourceName")) {
        /* the one the event gave, as the live event had it (the Respond
         * records: their dialog is gone); else its source's DisplayName */
        UA_StatusCode s = own_field(ua, r, qn, out, &own);
        if(own || s != UA_STATUSCODE_GOOD)
            return s;
        UA_NodeId id;
        UA_LocalizedText dn;
        if(!local_id(ua, item(r, 1)->data, &id) ||
           UA_Server_readDisplayName(ua, id, &dn) != UA_STATUSCODE_GOOD)
            return UA_STATUSCODE_GOOD;
        s = UA_Variant_setScalarCopy(out, &dn.text, &UA_TYPES[UA_TYPES_STRING]);
        UA_LocalizedText_clear(&dn);
        return s;
    }
    if(is_name(qn, "Time") || is_name(qn, "ReceiveTime") || is_name(qn, "ActionTimeStamp"))
        return UA_Variant_setScalarCopy(out, &t, &UA_TYPES[UA_TYPES_DATETIME]);
    if(is_name(qn, "Message")) {
        const UA_Variant *m = item(r, 3);
        UA_LocalizedText lt = UA_LOCALIZEDTEXT("", "");
        if(UA_Variant_hasScalarType(m, &UA_TYPES[UA_TYPES_STRING]))
            lt.text = *(const UA_String *)m->data;
        return UA_Variant_setScalarCopy(out, &lt, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    }
    static const struct {
        const char *name;
        size_t item;
    } plain[] = {{"Severity", 2}, {"Status", 4}, {"ServerId", 5}, {"ClientUserId", 6}};
    for(size_t i = 0; i < sizeof(plain) / sizeof(plain[0]); i++)
        if(is_name(qn, plain[i].name))
            return UA_Variant_copy(item(r, plain[i].item), out);
    /* a field of the event's own type */
    return own_field(ua, r, qn, out, &own);
}

static UA_StatusCode fill(UA_Server *ua, const UA_EventFilter *f, const hrow *r,
                          UA_HistoryEventFieldList *out) {
    out->eventFields = UA_Array_new(f->selectClausesSize, &UA_TYPES[UA_TYPES_VARIANT]);
    if(!out->eventFields)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    out->eventFieldsSize = f->selectClausesSize;
    UA_StatusCode s = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < f->selectClausesSize && s == UA_STATUSCODE_GOOD; i++)
        s = field(ua, r, &f->selectClauses[i], &out->eventFields[i]);
    return s;
}

/* ---- one node ---- */

/* The events of one answer take *left bytes at most (gds_page_bytes): those
 * from the first that does not fit on are left to the continuation point. The
 * first of a node always comes. Returns how many of *he stay. */
static size_t cut_events(UA_HistoryEvent *he, size_t *left) {
    const UA_DataType *t = &UA_TYPES[UA_TYPES_HISTORYEVENTFIELDLIST];
    size_t keep = 0;
    for(; keep < he->eventsSize; keep++) {
        const size_t size = UA_calcSizeBinary(&he->events[keep], t, NULL);
        if(size > *left && keep > 0)
            break;
        *left -= size < *left ? size : *left;
    }
    for(size_t i = keep; i < he->eventsSize; i++)
        UA_clear(&he->events[i], t);
    he->eventsSize = keep; /* the array keeps its place; the rest is empty */
    return keep;
}

/* The continuation point, if the first `kept` matches are not all: forward the
 * next matching record that is not returned, backward below the oldest
 * returned */
static UA_StatusCode cp_set(UA_HistoryReadResult *res, const scan_ctx *c, bool backward,
                            size_t kept) {
    const size_t n = c->n;
    if(!c->more && kept >= n)
        return UA_STATUSCODE_GOOD;
    int64_t at = c->next;
    if(backward)
        at = c->rows[(c->head + n - kept) % n].seq;
    else if(kept < n)
        at = c->rows[kept].seq;
    return cp_write(&res->continuationPoint, backward, at);
}

static UA_StatusCode read_node(gds_server *s, const UA_ReadEventDetails *d, bool release,
                               const UA_HistoryReadValueId *id, UA_HistoryReadResult *res,
                               UA_HistoryEvent *he, size_t *left) {
    UA_NodeId server = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    if(!UA_NodeId_equal(&id->nodeId, &server))
        return UA_STATUSCODE_BADHISTORYOPERATIONUNSUPPORTED;
    if(release)
        return UA_STATUSCODE_GOOD; /* nothing is held for a continuation point */
    if(id->indexRange.length)
        return UA_STATUSCODE_BADINDEXRANGEINVALID;
    if(id->dataEncoding.name.length)
        return UA_STATUSCODE_BADDATAENCODINGINVALID;
    const UA_EventFilter *f = &d->filter;
    if(f->selectClausesSize == 0 || f->selectClausesSize > MAX_SELECT)
        return UA_STATUSCODE_BADEVENTFILTERINVALID;
    query q = {.ua = s->ua};
    UA_StatusCode r = parse_window(d, &q);
    if(r == UA_STATUSCODE_GOOD)
        r = parse_where(&f->whereClause, &q);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    scan_ctx c = {.q = &q, .from = 1, .below = INT64_MAX};
    if(id->continuationPoint.length &&
       !cp_read(&id->continuationPoint, q.backward, q.backward ? &c.below : &c.from))
        return UA_STATUSCODE_BADCONTINUATIONPOINTINVALID;
    c.rows = calloc(q.want, sizeof(*c.rows));
    if(!c.rows)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    gds_lock(s);
    gds_status st = gds_store_audit_scan(s->store, q.backward ? 1 : c.from, scan_cb, &c);
    gds_unlock(s);
    if(st == GDS_EUNSUPPORTED)
        r = UA_STATUSCODE_BADHISTORYOPERATIONUNSUPPORTED; /* a store without the log */
    else if(st != GDS_OK)
        r = UA_STATUSCODE_BADINTERNALERROR;
    /* backward: newest first */
    size_t n = c.n;
    if(r == UA_STATUSCODE_GOOD && n) {
        he->events = UA_Array_new(n, &UA_TYPES[UA_TYPES_HISTORYEVENTFIELDLIST]);
        if(!he->events)
            r = UA_STATUSCODE_BADOUTOFMEMORY;
        else
            he->eventsSize = n;
    }
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        size_t k = q.backward ? (c.head + n - 1 - i) % n : i;
        r = fill(s->ua, f, &c.rows[k], &he->events[i]);
    }
    if(r == UA_STATUSCODE_GOOD)
        r = cp_set(res, &c, q.backward, n ? cut_events(he, left) : 0);
    for(size_t i = 0; i < n; i++)
        UA_Variant_clear(&c.rows[i].body);
    free(c.rows);
    if(r != UA_STATUSCODE_GOOD) {
        UA_Array_delete(he->events, he->eventsSize, &UA_TYPES[UA_TYPES_HISTORYEVENTFIELDLIST]);
        he->events = NULL;
        he->eventsSize = 0;
        UA_ByteString_clear(&res->continuationPoint);
    } else if(n == 0) {
        r = UA_STATUSCODE_GOODNODATA;
    }
    return r;
}

static void read_event(UA_Server *server, void *hdbContext, const UA_NodeId *sessionId,
                       void *sessionContext, const UA_RequestHeader *requestHeader,
                       const UA_ReadEventDetails *details, UA_TimestampsToReturn timestamps,
                       UA_Boolean release, size_t nodesSize, const UA_HistoryReadValueId *nodes,
                       UA_HistoryReadResponse *response, UA_HistoryEvent *const *const data) {
    (void)server, (void)sessionId, (void)requestHeader, (void)timestamps;
    gds_server *s = hdbContext;
    const gds_session *ss = gds_session_get(sessionContext);
    bool allowed = ss && ss->securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT &&
                   gds_session_has(sessionContext, GDS_ROLE_SECURITY_ADMIN);
    size_t left = gds_page_bytes(s); /* for all nodes of the request */
    for(size_t i = 0; i < nodesSize && i < response->resultsSize; i++) {
        UA_HistoryReadResult *res = &response->results[i];
        res->statusCode = allowed ? read_node(s, details, release, &nodes[i], res, data[i], &left)
                                  : UA_STATUSCODE_BADUSERACCESSDENIED;
    }
}

static void hdb_clear(UA_HistoryDatabase *hdb) {
    (void)hdb; /* the context is the gds_server, freed by its owner */
}

UA_StatusCode gds_history_install(gds_server *s) {
    UA_ServerConfig *cfg = UA_Server_getConfig(s->ua);
    if(cfg->historyDatabase.clear)
        cfg->historyDatabase.clear(&cfg->historyDatabase);
    memset(&cfg->historyDatabase, 0, sizeof(cfg->historyDatabase));
    cfg->historyDatabase.context = s;
    cfg->historyDatabase.clear = hdb_clear;
    cfg->historyDatabase.readEvent = read_event;
    cfg->accessHistoryEventsCapability = true;
    cfg->maxReturnEventValues = MAX_RETURN;
    UA_Boolean yes = true;
    UA_UInt32 max = MAX_RETURN;
    UA_Variant v;
    UA_Variant_setScalar(&v, &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_StatusCode r = UA_Server_writeValue(
        s->ua, UA_NODEID_NUMERIC(0, UA_NS0ID_HISTORYSERVERCAPABILITIES_ACCESSHISTORYEVENTSCAPABILITY),
        v);
    UA_Variant_setScalar(&v, &max, &UA_TYPES[UA_TYPES_UINT32]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_writeValue(
            s->ua, UA_NODEID_NUMERIC(0, UA_NS0ID_HISTORYSERVERCAPABILITIES_MAXRETURNEVENTVALUES), v);
    UA_Byte notifier = 0;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_readEventNotifier(s->ua, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER), &notifier);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_writeEventNotifier(s->ua, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER),
                                         (UA_Byte)(notifier | UA_EVENTNOTIFIER_HISTORY_READ));
    return r;
}

#else /* open62541 without historizing: HistoryRead is not offered */

UA_StatusCode gds_history_install(gds_server *s) {
    (void)s;
    return UA_STATUSCODE_GOOD;
}

#endif
