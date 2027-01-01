/* OpenGDS - audit events of other parts (UASM ask A7, issue #18).
 *
 * Order: check the event, encode it, append it to the store's audit log
 * (one transaction, hash-chained), and only then raise it, once per
 * permitted session (UA_Server_createEventEx with a sessionId). A refused
 * commit raises nothing, so every delivered audit event is in the log.
 *
 * Log body: the OPC UA binary encoding of a Variant array
 *   [0] ExpandedNodeId  eventType (with its namespace URI)
 *   [1] ExpandedNodeId  sourceNode
 *   [2] UInt16          severity
 *   [3] String          message
 *   [4] Boolean         status
 *   [5] String          serverId
 *   [6] String          clientUserId
 *   [7] String[]        field names, "<namespace URI>#<BrowseName>"
 *   [8] Variant[]       field values
 * Namespace URIs, not indexes, so the log reads the same after a restart.
 * A record has a limit (GDS_MAX_AUDIT_BODY), a call's arguments may not:
 * the largest InputArguments of an event that would not fit are replaced,
 * in the log and in the event, by a String that says so (shorten()). So are
 * those of a refused request, over a smaller limit (gds_refused.c).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gds_internal.h"
#include "common/banned.h"

#define MAX_SUBTYPE_DEPTH 32
#define MAX_AUDIT_SESSIONS 1024
#define BODY_ITEMS 9
#define NOTE_HEAD 128 /* "[shortened: ...]" */
#define NOTE_TEXT 200 /* bytes of its text that a shortened argument keeps */
#define NOTE_SIZE (NOTE_HEAD + NOTE_TEXT + 8) /* encoded; a smaller argument stays */

/* Is t AuditEventType or one of its subtypes (inverse HasSubtype)? */
static bool is_audit_type(UA_Server *ua, const UA_NodeId *t) {
    UA_NodeId audit = UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITEVENTTYPE);
    UA_NodeId cur;
    if(UA_NodeId_copy(t, &cur) != UA_STATUSCODE_GOOD)
        return false;
    bool found = false;
    for(int depth = 0; depth < MAX_SUBTYPE_DEPTH && !found; depth++) {
        if(UA_NodeId_equal(&cur, &audit)) {
            found = true;
            break;
        }
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = cur;
        bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
        bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASSUBTYPE);
        bd.includeSubtypes = false;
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

static UA_StatusCode expanded(UA_Server *ua, const UA_NodeId *id, UA_ExpandedNodeId *out) {
    UA_ExpandedNodeId_init(out);
    UA_StatusCode r = UA_NodeId_copy(id, &out->nodeId);
    if(r == UA_STATUSCODE_GOOD && id->namespaceIndex != 0)
        r = UA_Server_getNamespaceByIndex(ua, id->namespaceIndex, &out->namespaceUri);
    return r;
}

static UA_StatusCode field_name(UA_Server *ua, const gds_event_field *f, UA_String *out) {
    UA_String uri = UA_STRING_NULL;
    UA_StatusCode r = UA_Server_getNamespaceByIndex(ua, f->nsIndex, &uri);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    size_t nl = strlen(f->name);
    *out = UA_STRING_NULL;
    out->data = UA_malloc(uri.length + 1 + nl);
    if(!out->data) {
        UA_String_clear(&uri);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    if(uri.length)
        memcpy(out->data, uri.data, uri.length);
    out->data[uri.length] = '#';
    memcpy(out->data + uri.length + 1, f->name, nl);
    out->length = uri.length + 1 + nl;
    UA_String_clear(&uri);
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode encode_body(gds_server *s, const gds_audit_event *ev, const UA_NodeId *source,
                                 const UA_String *clientUser, UA_ByteString *out) {
    UA_Variant items[BODY_ITEMS];
    for(size_t i = 0; i < BODY_ITEMS; i++)
        UA_Variant_init(&items[i]);
    UA_ExpandedNodeId type, src;
    UA_StatusCode r = expanded(s->ua, &ev->eventType, &type);
    if(r == UA_STATUSCODE_GOOD)
        r = expanded(s->ua, source, &src);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[0], &type, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[1], &src, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    UA_ExpandedNodeId_clear(&type);
    UA_ExpandedNodeId_clear(&src);
    UA_String msg = ev->message ? UA_STRING((char *)(uintptr_t)ev->message) : UA_STRING_NULL;
    UA_Boolean status = ev->status;
    const UA_String *serverId = &UA_Server_getConfig(s->ua)->applicationDescription.applicationUri;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[2], &ev->severity, &UA_TYPES[UA_TYPES_UINT16]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[3], &msg, &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[4], &status, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[5], serverId, &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&items[6], clientUser, &UA_TYPES[UA_TYPES_STRING]);
    UA_String *names = NULL;
    UA_Variant *values = NULL;
    if(r == UA_STATUSCODE_GOOD && ev->fieldsSize > 0) {
        names = UA_Array_new(ev->fieldsSize, &UA_TYPES[UA_TYPES_STRING]);
        values = UA_Array_new(ev->fieldsSize, &UA_TYPES[UA_TYPES_VARIANT]);
        if(!names || !values)
            r = UA_STATUSCODE_BADOUTOFMEMORY;
        for(size_t i = 0; i < ev->fieldsSize && r == UA_STATUSCODE_GOOD; i++) {
            r = field_name(s->ua, &ev->fields[i], &names[i]);
            if(r == UA_STATUSCODE_GOOD)
                r = UA_Variant_copy(&ev->fields[i].value, &values[i]);
        }
    }
    if(r == UA_STATUSCODE_GOOD) {
        UA_Variant_setArray(&items[7], names, ev->fieldsSize, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setArray(&items[8], values, ev->fieldsSize, &UA_TYPES[UA_TYPES_VARIANT]);
        names = NULL;
        values = NULL;
        UA_Variant all;
        UA_Variant_setArray(&all, items, BODY_ITEMS, &UA_TYPES[UA_TYPES_VARIANT]);
        *out = UA_BYTESTRING_NULL;
        r = UA_encodeBinary(&all, &UA_TYPES[UA_TYPES_VARIANT], out, NULL);
    }
    if(names)
        UA_Array_delete(names, ev->fieldsSize, &UA_TYPES[UA_TYPES_STRING]);
    if(values)
        UA_Array_delete(values, ev->fieldsSize, &UA_TYPES[UA_TYPES_VARIANT]);
    for(size_t i = 0; i < BODY_ITEMS; i++)
        UA_Variant_clear(&items[i]);
    return r;
}

/* ---- an event that would not fit the log ---- */

/* An event with shortened InputArguments. Everything else is borrowed from
 * the original. */
typedef struct {
    gds_audit_event ev;
    gds_event_field fields[GDS_MAX_AUDIT_FIELDS];
    UA_Variant *args;
    UA_String *notes; /* notes[i]: what args[i] became */
    size_t nArgs;
} short_event;

static void short_event_clear(short_event *o) {
    free(o->args);
    if(o->notes)
        UA_Array_delete(o->notes, o->nArgs, &UA_TYPES[UA_TYPES_STRING]);
    memset(o, 0, sizeof(*o));
}

/* What a reader knows the argument by: a String's text, the first one of a
 * list, the ApplicationUri of a record. Empty for other types. */
static UA_String note_text(const UA_Variant *v) {
    if(!UA_Variant_isScalar(v) && v->arrayLength == 0)
        return UA_STRING_NULL;
    if(v->type == &UA_TYPES[UA_TYPES_STRING])
        return *(const UA_String *)v->data;
    if(v->type == &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE])
        return ((const UA_ApplicationRecordDataType *)v->data)->applicationUri;
    return UA_STRING_NULL;
}

/* The length of a String or ByteString, else the encoded size */
static size_t arg_size(const UA_Variant *v) {
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING]) ||
       UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_BYTESTRING]))
        return ((const UA_String *)v->data)->length;
    return UA_calcSizeBinary(v, &UA_TYPES[UA_TYPES_VARIANT], NULL);
}

/* "[shortened: String[3], 12345 bytes] <the start of its text>..." */
static bool write_note(const UA_Variant *v, UA_String *out) {
    const char *type = "argument";
#ifdef UA_ENABLE_TYPEDESCRIPTION
    if(v->type && v->type->typeName)
        type = v->type->typeName;
#endif
    char head[NOTE_HEAD], count[24] = "";
    int n = UA_Variant_isScalar(v) ? 0 : snprintf(count, sizeof(count), "[%zu]", v->arrayLength);
    if(n < 0 || (size_t)n >= sizeof(count))
        return false;
    UA_String t = note_text(v);
    size_t keep = t.length < NOTE_TEXT ? t.length : NOTE_TEXT;
    while(keep > 0 && keep < t.length && (t.data[keep] & 0xC0u) == 0x80u)
        keep--; /* not in the middle of a UTF-8 character */
    n = snprintf(head, sizeof(head), "[shortened: %.40s%s, %zu bytes]%s", type, count,
                 arg_size(v), keep ? " " : "");
    if(n < 0 || (size_t)n >= sizeof(head))
        return false;
    size_t dots = keep < t.length ? 3 : 0;
    if(UA_ByteString_allocBuffer(out, (size_t)n + keep + dots) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, head, (size_t)n);
    if(keep)
        memcpy(out->data + n, t.data, keep);
    memcpy(out->data + (size_t)n + keep, "...", dots);
    return true;
}

static bool is_input_arguments(const gds_event_field *f) {
    return f->nsIndex == 0 && strcmp(f->name, "InputArguments") == 0 &&
           UA_Variant_hasArrayType(&f->value, &UA_TYPES[UA_TYPES_VARIANT]) &&
           f->value.arrayLength > 0;
}

/* The largest argument that a note would make smaller; nArgs if none. */
static size_t largest_arg(const short_event *o, size_t *size) {
    size_t at = o->nArgs;
    *size = NOTE_SIZE;
    for(size_t i = 0; i < o->nArgs; i++) {
        size_t z = UA_calcSizeBinary(&o->args[i], &UA_TYPES[UA_TYPES_VARIANT], NULL);
        if(z > *size) {
            at = i;
            *size = z;
        }
    }
    return at;
}

/* o becomes ev with its largest InputArguments replaced by notes, as many
 * as it takes to bring `size` bytes, which hold them, down to max. A call
 * must leave its record however long the arguments were. */
static gds_status shorten(const gds_audit_event *ev, size_t size, size_t max, short_event *o) {
    size_t at = 0;
    while(at < ev->fieldsSize && !is_input_arguments(&ev->fields[at]))
        at++;
    if(at == ev->fieldsSize)
        return GDS_ETOOBIG;
    memcpy(&o->ev, ev, ev->struct_size < sizeof(o->ev) ? ev->struct_size : sizeof(o->ev));
    memcpy(o->fields, ev->fields, ev->fieldsSize * sizeof(o->fields[0]));
    o->ev.fields = o->fields;
    const UA_Variant *in = &ev->fields[at].value;
    o->nArgs = in->arrayLength;
    o->args = calloc(o->nArgs, sizeof(*o->args));
    o->notes = UA_Array_new(o->nArgs, &UA_TYPES[UA_TYPES_STRING]);
    if(!o->args || !o->notes)
        return GDS_ENOMEM;
    memcpy(o->args, in->data, o->nArgs * sizeof(*o->args));
    UA_Variant_setArray(&o->fields[at].value, o->args, o->nArgs, &UA_TYPES[UA_TYPES_VARIANT]);
    while(size > max) {
        size_t was = 0, i = largest_arg(o, &was);
        if(i == o->nArgs)
            return GDS_ETOOBIG;
        if(!write_note(&o->args[i], &o->notes[i]))
            return GDS_ENOMEM;
        UA_Variant_setScalar(&o->args[i], &o->notes[i], &UA_TYPES[UA_TYPES_STRING]);
        size -= was - UA_calcSizeBinary(&o->args[i], &UA_TYPES[UA_TYPES_VARIANT], NULL);
    }
    return GDS_OK;
}

/* The encoded size of the InputArguments of ev, 0 if it has none */
static size_t input_size(const gds_audit_event *ev) {
    for(size_t i = 0; i < ev->fieldsSize; i++)
        if(is_input_arguments(&ev->fields[i]))
            return UA_calcSizeBinary(&ev->fields[i].value, &UA_TYPES[UA_TYPES_VARIANT], NULL);
    return 0;
}

/* The log body of *ev. With argsMax not 0, its InputArguments take at most
 * so many bytes; a body is never too large for the log. *ev is the shortened
 * event in o from the time something was replaced. */
static gds_status make_body(gds_server *s, const gds_audit_event **ev, const UA_NodeId *source,
                            const UA_String *clientUser, size_t argsMax, short_event *o,
                            UA_ByteString *body) {
    size_t args = argsMax ? input_size(*ev) : 0;
    if(args > argsMax) {
        gds_status st = shorten(*ev, args, argsMax, o);
        if(st != GDS_OK)
            return st;
        *ev = &o->ev;
    }
    if(encode_body(s, *ev, source, clientUser, body) != UA_STATUSCODE_GOOD)
        return GDS_EINVAL;
    if(body->length <= GDS_MAX_AUDIT_BODY)
        return GDS_OK;
    gds_status st = o->args ? GDS_ETOOBIG
                            : shorten(*ev, body->length, GDS_MAX_AUDIT_BODY, o);
    UA_ByteString_clear(body);
    if(st != GDS_OK)
        return st;
    *ev = &o->ev;
    return encode_body(s, *ev, source, clientUser, body) == UA_STATUSCODE_GOOD ? GDS_OK
                                                                               : GDS_EINVAL;
}

/* The OPC UA event's fields: AuditEventType's (OPC 10000-5 §6.4.3) and
 * the plugin's. Values are borrowed from ev and the locals of raise(). */
static UA_StatusCode event_fields(const gds_audit_event *ev, UA_DateTime *now, UA_Boolean *status,
                                  UA_String *serverId, UA_String *clientUser,
                                  UA_KeyValueMap *map) {
    char path[GDS_MAX_STRING + 2];
    UA_StatusCode r = UA_KeyValueMap_setScalar(map, UA_QUALIFIEDNAME(0, "/ActionTimeStamp"), now,
                                               &UA_TYPES[UA_TYPES_DATETIME]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_KeyValueMap_setScalar(map, UA_QUALIFIEDNAME(0, "/Status"), status,
                                     &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_KeyValueMap_setScalar(map, UA_QUALIFIEDNAME(0, "/ServerId"), serverId,
                                     &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_KeyValueMap_setScalar(map, UA_QUALIFIEDNAME(0, "/ClientUserId"), clientUser,
                                     &UA_TYPES[UA_TYPES_STRING]);
    for(size_t i = 0; i < ev->fieldsSize && r == UA_STATUSCODE_GOOD; i++) {
        int n = snprintf(path, sizeof(path), "/%s", ev->fields[i].name);
        if(n < 0 || (size_t)n >= sizeof(path))
            return UA_STATUSCODE_BADINVALIDARGUMENT;
        r = UA_KeyValueMap_set(map, UA_QUALIFIEDNAME(ev->fields[i].nsIndex, path),
                               &ev->fields[i].value);
    }
    return r;
}

static bool fields_ok(const gds_audit_event *ev) {
    if(ev->fieldsSize > GDS_MAX_AUDIT_FIELDS || (ev->fieldsSize && !ev->fields))
        return false;
    for(size_t i = 0; i < ev->fieldsSize; i++) {
        const char *n = ev->fields[i].name;
        size_t len = n ? strnlen(n, GDS_MAX_STRING + 1) : 0;
        if(len == 0 || len > GDS_MAX_STRING || strchr(n, '/'))
            return false;
    }
    return true;
}

static gds_status deliver(gds_server *s, const gds_audit_event *ev, const UA_NodeId *source,
                          unsigned bits, bool anon, bool auth, UA_KeyValueMap *map) {
    UA_NodeId *ids = calloc(MAX_AUDIT_SESSIONS, sizeof(*ids));
    if(!ids)
        return GDS_ENOMEM;
    size_t n = gds_access_sessions_with(bits, anon, auth, ids, MAX_AUDIT_SESSIONS);
    UA_LocalizedText msg =
        UA_LOCALIZEDTEXT("", ev->message ? (char *)(uintptr_t)ev->message : (char *)(uintptr_t)"");
    gds_status st = GDS_OK;
    for(size_t i = 0; i < n; i++) {
        UA_EventDescription ed;
        memset(&ed, 0, sizeof(ed));
        ed.sourceNode = *source;
        ed.eventType = ev->eventType;
        ed.severity = ev->severity;
        ed.message = msg;
        ed.eventFields = map;
        ed.sessionId = &ids[i];
        if(UA_Server_createEventEx(s->ua, &ed, NULL) != UA_STATUSCODE_GOOD)
            st = GDS_EIO; /* logged; the audit log already has it */
        UA_NodeId_clear(&ids[i]);
    }
    free(ids);
    return st;
}

gds_status gds_server_raise_audit_event(gds_server *s, const gds_caller *caller,
                                        const gds_audit_event *ev, int64_t *seq) {
    return gds_audit_raise(s, caller ? caller->userName : NULL, ev, seq);
}

static gds_status append_and_raise(gds_server *s, const char *user, const gds_audit_event *ev,
                                   size_t argsMax, int64_t *seq) {
    if(!s || !ev || ev->abi_major != GDS_PLUGIN_ABI_MAJOR ||
       ev->struct_size < offsetof(gds_audit_event, visibleToSize) + sizeof(size_t) ||
       ev->severity < 1 || ev->severity > 1000 || ev->visibleToSize == 0 || !fields_ok(ev) ||
       (ev->message && strnlen(ev->message, GDS_MAX_STRING + 1) > GDS_MAX_STRING) ||
       !is_audit_type(s->ua, &ev->eventType))
        return GDS_EINVAL;
    unsigned bits = 0;
    bool anon = false, auth = false;
    gds_status st = gds_role_bits(s, ev->visibleTo, ev->visibleToSize, &bits, &anon, &auth);
    if(st != GDS_OK)
        return st;
    UA_NodeId source = UA_NodeId_isNull(&ev->sourceNode) ? UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER)
                                                         : ev->sourceNode;
    UA_String clientUser = user ? UA_STRING((char *)(uintptr_t)user) : UA_STRING_NULL;
    UA_ByteString body = UA_BYTESTRING_NULL;
    short_event cut;
    memset(&cut, 0, sizeof(cut));
    st = make_body(s, &ev, &source, &clientUser, argsMax, &cut, &body);
    UA_DateTime now = UA_DateTime_now();
    int64_t got = 0;
    if(st == GDS_OK) {
        gds_buf b = {body.data, body.length};
        gds_lock(s);
        st = gds_store_audit_append(s->store, now, &b, &got);
        gds_unlock(s);
    }
    UA_ByteString_clear(&body);
    if(st != GDS_OK) {
        short_event_clear(&cut);
        return st; /* not in the log: not raised */
    }
    if(seq)
        *seq = got;

    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    UA_Boolean status = ev->status;
    UA_String serverId = UA_Server_getConfig(s->ua)->applicationDescription.applicationUri;
    if(event_fields(ev, &now, &status, &serverId, &clientUser, &map) == UA_STATUSCODE_GOOD)
        st = deliver(s, ev, &source, bits, anon, auth, &map);
    else
        st = GDS_EINVAL;
    UA_KeyValueMap_clear(&map);
    short_event_clear(&cut);
    if(st != GDS_OK)
        fprintf(stderr, "opengds: audit event %lld logged but not raised: %s\n", (long long)got,
                gds_status_name(st));
    return GDS_OK; /* the log is the record; delivery is best effort */
}

gds_status gds_audit_raise(gds_server *s, const char *user, const gds_audit_event *ev,
                           int64_t *seq) {
    if(s)
        gds_refused_flush(s); /* what was left out stands before this record */
    return append_and_raise(s, user, ev, 0, seq);
}

gds_status gds_audit_write(gds_server *s, const char *user, const gds_audit_event *ev,
                           size_t argsMax) {
    return append_and_raise(s, user, ev, argsMax, NULL);
}

const char *gds_session_actor(const void *sessionContext) {
    const gds_session *ss = sessionContext;
    return ss && !gds_session_anonymous(ss) ? ss->user : NULL;
}

/* One String of gds_audit_comment; `out` holds max + GDS_CUT_MARK bytes. */
static UA_String cut(UA_String in, size_t max, char *out) {
    if(in.length <= max)
        return in;
    size_t n = max; /* not inside a UTF-8 sequence, of at most 4 bytes */
    while(max - n < 3 && (in.data[n] & 0xC0) == 0x80)
        n--;
    memcpy(out, in.data, n);
    char mark[GDS_CUT_MARK];
    size_t m = 0;
    if(gds_path(mark, sizeof(mark), " [cut: %zu bytes]", in.length - n) == GDS_OK)
        m = strlen(mark);
    memcpy(out + n, mark, m);
    UA_String r = {n + m, (UA_Byte *)out};
    return r;
}

const UA_LocalizedText *gds_audit_comment(const UA_LocalizedText *c, gds_cut_comment *buf) {
    if(gds_comment_ok(c))
        return c;
    buf->value.locale = cut(c->locale, GDS_MAX_COMMENT_LOCALE, buf->locale);
    buf->value.text = cut(c->text, GDS_MAX_COMMENT, buf->text);
    return &buf->value;
}

bool gds_audit_result(UA_StatusCode r) {
    return r != UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY && r != UA_STATUSCODE_BADUSERACCESSDENIED &&
           r != UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT && r != UA_STATUSCODE_BADINVALIDSTATE;
}
