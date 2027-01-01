/* OpenGDS - Directory methods (OPC 10000-12 §6.5): FindApplications,
 * RegisterApplication, UpdateApplication, UnregisterApplication,
 * GetApplication, QueryApplications, QueryServers.
 * Access: RegisterApplication needs DiscoveryAdmin; Update, Unregister and
 * GetApplication need DiscoveryAdmin or the application itself; Find and
 * Query are open to every session on an encrypted channel (§6.2).
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "ca_x509.h"
#include "common/ids.h"
#include "common/limits.h"
#include "gds_internal.h"
#include "common/banned.h"

static const UA_DataType *rec_type(void) {
    return &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE];
}

/* ---- FindApplications ---- */

static GDS_METHOD(find_applications) {
    GDS_METHOD_UNUSED;
    (void)sessionContext;
    gds_server *s = gds_ctx(methodContext);
    if(inputSize < 1)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    const UA_String *uri = NULL;
    UA_StatusCode r = gds_arg_string(&input[0], GDS_MAX_APPLICATION_URI, &uri);
    /* "too long or not a valid URI" (§6.5.4) */
    if(r != UA_STATUSCODE_GOOD || !gds_uri_ok(uri))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    gds_lock(s);
    gds_status st = gds_store_app_find_uri(s->store, uri, GDS_MAX_QUERY_RECORDS, &found, &n);
    gds_unlock(s);
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    for(size_t i = 0; i < n; i++)
        found[i].applicationId.namespaceIndex = s->ns;
    if(n == 0) {
        UA_Variant_setArray(&output[0], UA_EMPTY_ARRAY_SENTINEL, 0, rec_type());
        return UA_STATUSCODE_GOOD;
    }
    UA_Variant_setArray(&output[0], found, n, rec_type());
    return UA_STATUSCODE_GOOD;
}

/* ---- RegisterApplication / UpdateApplication / UnregisterApplication ---- */

/* ApplicationRegistrationChangedAuditEventType (§6.5.12) for a Register,
 * Update or Unregister the caller was allowed to make, with its outcome in
 * Status. */
static void audit_registration(gds_server *s, void *sessionContext, UA_UInt32 method,
                               size_t inputSize, const UA_Variant *input, UA_StatusCode r) {
    if(!gds_audit_result(r))
        return;
    static const char *const msg[] = {"application registered", "application updated",
                                      "application unregistered"};
    size_t i = method == UA_GDSID_DIRECTORY_REGISTERAPPLICATION ? 0
               : method == UA_GDSID_DIRECTORY_UPDATEAPPLICATION ? 1
                                                                : 2;
    gds_status a = gds_method_audit(s, gds_session_actor(sessionContext),
                                    UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE, method,
                                    UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN, NULL, 0, input,
                                    inputSize < 1 ? inputSize : 1, r == UA_STATUSCODE_GOOD,
                                    r == UA_STATUSCODE_GOOD ? msg[i] : UA_StatusCode_name(r));
    if(a != GDS_OK && a != GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: audit of a registration change: %s\n", gds_status_name(a));
}

/* "If the ApplicationUri already exists the Method returns Bad_EntryExists"
 * (§6.5.6) */
static UA_StatusCode app_status(gds_status st) {
    return st == GDS_EEXISTS ? UA_STATUSCODE_BADENTRYEXISTS : gds_status_to_ua(st);
}

static UA_StatusCode register_impl(gds_server *s, void *sessionContext, size_t inputSize,
                                   const UA_Variant *input, UA_Variant *output) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    if(!gds_session_has(sessionContext, GDS_ROLE_DISCOVERY_ADMIN))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    const UA_ApplicationRecordDataType *rec = NULL;
    UA_StatusCode r = gds_in_record(inputSize, input, 0, &rec);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_validate_record(rec);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Guid id;
    if(gds_guid_random(&id) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    gds_lock(s);
    gds_status st = gds_store_app_insert(s->store, &id, rec);
    gds_unlock(s);
    if(st != GDS_OK)
        return app_status(st);
    UA_NodeId nid = UA_NODEID_GUID(s->ns, id);
    return UA_Variant_setScalarCopy(&output[0], &nid, &UA_TYPES[UA_TYPES_NODEID]);
}

/* Does a certificate built from rec name something that one built from stored
 * does not? A record that names cannot be made from counts as one that does. */
static bool adds_names(const UA_ApplicationRecordDataType *rec,
                       const UA_ApplicationRecordDataType *stored) {
    bool covered = false;
    return cax_names_in_record(rec, stored, &covered) != GDS_OK || !covered;
}

typedef struct {
    const UA_Guid *app;
    bool found;
} app_search;

static bool find_request(void *ctx, const gds_request *q) {
    app_search *a = ctx;
    a->found = UA_Guid_equal(&q->appId, a->app);
    return !a->found;
}

static bool find_target(void *ctx, const gds_push_target_row *row) {
    app_search *a = ctx;
    a->found = UA_Guid_equal(&row->appId, a->app);
    return !a->found;
}

/* Stores the record. A certificate is built from the record when it is signed
 * (gds_certmgr.c), which may be after this call. selfAdds: the application
 * itself adds names. That is refused
 * - with Bad_UserAccessDenied (§6.5.7) when the application is a push target
 *   or the embedder has set an approval hook: then a certificate is signed
 *   from the record without anybody looking at its names, since the push
 *   engine asks nobody (push_engine.c) and the hook is told no names. Only a
 *   DiscoveryAdmin may give the application a new name;
 * - with Bad_InvalidState while a request of the application waits to be
 *   signed or for an administrator: the names would get into a certificate
 *   that was approved for the old ones.
 * storeLock keeps the signing worker from reading the record between the
 * check and the change. */
static UA_StatusCode write_record(gds_server *s, const UA_ApplicationRecordDataType *rec,
                                  bool selfAdds) {
    const UA_Guid *id = &rec->applicationId.identifier.guid;
    if(selfAdds && s->approve)
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    app_search open = {id, false}, pushed = {id, false};
    gds_status st = GDS_OK;
    gds_lock(s);
    if(selfAdds) {
        st = gds_store_req_scan(s->store, GDS_REQ_PENDING, find_request, &open);
        if(st == GDS_OK && !open.found)
            st = gds_store_req_scan(s->store, GDS_REQ_RECEIVED, find_request, &open);
        if(st == GDS_OK && !open.found) {
            st = gds_store_push_target_scan(s->store, find_target, &pushed);
            if(st == GDS_EUNSUPPORTED) /* a store without push targets */
                st = GDS_OK;
        }
    }
    if(st == GDS_OK && !open.found && !pushed.found)
        st = gds_store_app_update(s->store, id, rec);
    gds_unlock(s);
    if(open.found)
        return UA_STATUSCODE_BADINVALIDSTATE;
    return pushed.found ? UA_STATUSCODE_BADUSERACCESSDENIED : app_status(st);
}

/* The record the input names, and its stored state */
static UA_StatusCode named_record(gds_server *s, size_t inputSize, const UA_Variant *input,
                                  const UA_ApplicationRecordDataType **rec,
                                  UA_ApplicationRecordDataType *stored) {
    UA_StatusCode r = gds_in_record(inputSize, input, 0, rec);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if((*rec)->applicationId.identifierType != UA_NODEIDTYPE_GUID ||
       (*rec)->applicationId.namespaceIndex != s->ns)
        return UA_STATUSCODE_BADNOTFOUND;
    return gds_load_app(s, &(*rec)->applicationId.identifier.guid, stored);
}

static UA_StatusCode update_impl(gds_server *s, void *sessionContext, size_t inputSize,
                                 const UA_Variant *input) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    bool admin = gds_session_has(sessionContext, GDS_ROLE_DISCOVERY_ADMIN);
    if(!admin && !gds_session_app_uri(sessionContext))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    const UA_ApplicationRecordDataType *rec = NULL;
    UA_ApplicationRecordDataType stored;
    UA_ApplicationRecordDataType_init(&stored);
    UA_StatusCode r = named_record(s, inputSize, input, &rec, &stored);
    /* the application itself: the stored record's ApplicationUri counts, and
     * whatever does not name its own record is refused alike */
    if(!admin && !(r == UA_STATUSCODE_GOOD &&
                   gds_session_is_app(sessionContext, &stored.applicationUri)))
        r = UA_STATUSCODE_BADUSERACCESSDENIED;
    /* "the ApplicationUri cannot be changed" (§6.5.7), whatever the new one
     * is */
    if(r == UA_STATUSCODE_GOOD &&
       !UA_String_equal(&stored.applicationUri, &rec->applicationUri))
        r = UA_STATUSCODE_BADWRITENOTSUPPORTED;
    if(r == UA_STATUSCODE_GOOD)
        r = gds_validate_record(rec);
    /* with policy "auto" nothing waits for an administrator anyway */
    if(r == UA_STATUSCODE_GOOD)
        r = write_record(s, rec,
                         !admin && s->approval != GDS_APPROVE_ALL && adds_names(rec, &stored));
    UA_ApplicationRecordDataType_clear(&stored);
    return r;
}

/* The application of the session's certificate is the record's */
static bool own_record(gds_server *s, const void *sessionContext, const UA_Guid *id) {
    UA_ApplicationRecordDataType stored;
    UA_ApplicationRecordDataType_init(&stored);
    bool own = gds_load_app(s, id, &stored) == UA_STATUSCODE_GOOD &&
               gds_session_is_app(sessionContext, &stored.applicationUri);
    UA_ApplicationRecordDataType_clear(&stored);
    return own;
}

static UA_StatusCode unregister_impl(gds_server *s, void *sessionContext, size_t inputSize,
                                     const UA_Variant *input) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    bool admin = gds_session_has(sessionContext, GDS_ROLE_DISCOVERY_ADMIN);
    if(!admin && !gds_session_app_uri(sessionContext))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    UA_Guid id;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &id);
    if(!admin && !(r == UA_STATUSCODE_GOOD && own_record(s, sessionContext, &id)))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    return r == UA_STATUSCODE_GOOD
               ? gds_revoke_and_delete_app(s, &id, gds_session_actor(sessionContext))
               : r;
}

static GDS_METHOD(register_application) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    UA_StatusCode r = register_impl(s, sessionContext, inputSize, input, output);
    audit_registration(s, sessionContext, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, inputSize, input, r);
    return r;
}

static GDS_METHOD(update_application) {
    GDS_METHOD_UNUSED;
    (void)output;
    gds_server *s = gds_ctx(methodContext);
    UA_StatusCode r = update_impl(s, sessionContext, inputSize, input);
    audit_registration(s, sessionContext, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, inputSize, input, r);
    return r;
}

static GDS_METHOD(unregister_application) {
    GDS_METHOD_UNUSED;
    (void)output;
    gds_server *s = gds_ctx(methodContext);
    UA_StatusCode r = unregister_impl(s, sessionContext, inputSize, input);
    audit_registration(s, sessionContext, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, inputSize,
                       input, r);
    return r;
}

/* ---- GetApplication ---- */

static GDS_METHOD(get_application) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    UA_Guid id;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &id);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_ApplicationRecordDataType *rec = UA_new(rec_type());
    if(!rec)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    r = gds_load_app(s, &id, rec);
    if(r == UA_STATUSCODE_GOOD && !gds_session_has(sessionContext, GDS_ROLE_DISCOVERY_ADMIN) &&
       !gds_session_is_app(sessionContext, &rec->applicationUri))
        r = UA_STATUSCODE_BADUSERACCESSDENIED;
    if(r != UA_STATUSCODE_GOOD) {
        UA_delete(rec, rec_type());
        return r;
    }
    UA_Variant_setScalar(&output[0], rec, rec_type());
    return UA_STATUSCODE_GOOD;
}

/* ---- QueryApplications ---- */

static bool match(const UA_String *pattern, const UA_String *text) {
    return pattern->length == 0 || gds_like(pattern, text);
}

/* QueryApplications (§6.5.10) and QueryServers (§6.5.11) share the scan:
 * records with an identifier greater than StartingRecordId, in identifier
 * order, filters ANDed, never a record whose ServerCapabilities include NA.
 * NextRecordId (QueryApplications) is the identifier of the last record
 * returned when more match, else 0.
 *
 * QueryServers has no NextRecordId: "Clients request records in batches by
 * specifying the identifier for the last record received" (§6.5.11). So a
 * record's URLs, which share its identifier, are never split over two
 * answers: a record that does not fit comes with the next call, and the
 * first one comes whole even if it has more URLs than MaxRecordsToReturn.
 * And an answer is never cut silently: more than GDS_MAX_QUERY_RECORDS
 * entries, when the caller asked for them, is Bad_ResponseTooLarge.
 *
 * The entries of an answer also take at most gds_page_bytes, as the message
 * has a limit. QueryApplications then ends the page early, and NextRecordId
 * says that there is more. QueryServers cannot say it, so it answers
 * Bad_ResponseTooLarge, and the caller asks for fewer. */
typedef enum { Q_APPS, Q_SERVERS } query_kind;

typedef struct {
    query_kind kind;
    const UA_String *name, *uri, *product;
    UA_UInt32 typeMask; /* Q_APPS; Q_SERVERS: Servers only */
    const UA_String *caps;
    size_t capsN;
    const UA_String *locales; /* the Session's preferred locales */
    size_t localesN;
    size_t max;   /* entries the caller takes */
    void *out;    /* UA_ApplicationDescription or UA_ServerOnNetwork
                   * [GDS_MAX_QUERY_RECORDS] */
    size_t n;
    size_t bytes, budget; /* of the entries in out, encoded */
    int64_t last; /* identifier of the last record returned */
    bool more;
    UA_StatusCode r;
} query_ctx;

static bool type_ok(UA_UInt32 mask, UA_ApplicationType t) {
    if(mask == 0)
        return true;
    bool server = t != UA_APPLICATIONTYPE_CLIENT, client = t == UA_APPLICATIONTYPE_CLIENT ||
                                                          t == UA_APPLICATIONTYPE_CLIENTANDSERVER;
    return ((mask & 1u) && server) || ((mask & 2u) && client);
}

static bool has_cap(const UA_ApplicationRecordDataType *rec, const UA_String *cap) {
    for(size_t j = 0; j < rec->serverCapabilitiesSize; j++)
        if(UA_String_equal(cap, &rec->serverCapabilities[j]))
            return true;
    return false;
}

static bool record_matches(const query_ctx *c, const UA_ApplicationRecordDataType *rec) {
    static const UA_String na = {2, (UA_Byte *)(uintptr_t)"NA"};
    if(c->kind == Q_SERVERS && rec->applicationType == UA_APPLICATIONTYPE_CLIENT)
        return false;
    if(!type_ok(c->typeMask, rec->applicationType) || !match(c->uri, &rec->applicationUri) ||
       !match(c->product, &rec->productUri) || has_cap(rec, &na))
        return false;
    /* "The filter is only applied to the default ApplicationName" */
    if(c->name->length > 0 &&
       (rec->applicationNamesSize == 0 || !match(c->name, &rec->applicationNames[0].text)))
        return false;
    for(size_t i = 0; i < c->capsN; i++)
        if(!has_cap(rec, &c->caps[i]))
            return false;
    return true;
}

/* LocaleIds are compared without regard to case (RFC 5646 §2.1.1) */
static bool same_locale(const UA_String *a, const UA_String *b) {
    return a->length == b->length &&
           (a->length == 0 ||
            strncasecmp((const char *)a->data, (const char *)b->data, a->length) == 0);
}

/* "de" of "de-AT" */
static UA_String language(const UA_String *locale) {
    UA_String l = {0, locale->data};
    while(l.length < locale->length && locale->data[l.length] != '-')
        l.length++;
    return l;
}

/* "The name that best matches the preferredLocales for the current Session"
 * (§6.5.10, §6.5.11): the first of them that the record has a name for, else
 * the first whose language it has a name for, else the first (the default)
 * name. open62541 picks DisplayNames so. */
static const UA_LocalizedText *pick_name(const query_ctx *c,
                                         const UA_ApplicationRecordDataType *rec) {
    if(rec->applicationNamesSize == 0)
        return NULL;
    for(size_t i = 0; i < c->localesN; i++)
        for(size_t j = 0; j < rec->applicationNamesSize; j++)
            if(same_locale(&c->locales[i], &rec->applicationNames[j].locale))
                return &rec->applicationNames[j];
    for(size_t i = 0; i < c->localesN; i++) {
        UA_String want = language(&c->locales[i]);
        for(size_t j = 0; want.length > 0 && j < rec->applicationNamesSize; j++) {
            UA_String have = language(&rec->applicationNames[j].locale);
            if(same_locale(&want, &have))
                return &rec->applicationNames[j];
        }
    }
    return &rec->applicationNames[0];
}

static UA_StatusCode describe(const query_ctx *c, const UA_ApplicationRecordDataType *rec,
                              UA_ApplicationDescription *d) {
    UA_ApplicationDescription_init(d);
    UA_StatusCode r = UA_String_copy(&rec->applicationUri, &d->applicationUri);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&rec->productUri, &d->productUri);
    const UA_LocalizedText *name = pick_name(c, rec);
    if(r == UA_STATUSCODE_GOOD && name)
        r = UA_LocalizedText_copy(name, &d->applicationName);
    d->applicationType = rec->applicationType;
    if(r == UA_STATUSCODE_GOOD && rec->discoveryUrlsSize > 0)
        r = UA_Array_copy(rec->discoveryUrls, rec->discoveryUrlsSize, (void **)&d->discoveryUrls,
                          &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        d->discoveryUrlsSize = rec->discoveryUrlsSize;
    if(r != UA_STATUSCODE_GOOD)
        UA_ApplicationDescription_clear(d);
    return r;
}

/* §6.5.11: one ServerOnNetwork per DiscoveryUrl, with the record's
 * identifier, name and ServerCapabilities */
static UA_StatusCode on_network(const query_ctx *c, int64_t recordId,
                                const UA_ApplicationRecordDataType *rec, size_t url,
                                UA_ServerOnNetwork *o) {
    UA_ServerOnNetwork_init(o);
    o->recordId = (UA_UInt32)recordId;
    const UA_LocalizedText *name = pick_name(c, rec);
    UA_StatusCode r = name ? UA_String_copy(&name->text, &o->serverName) : UA_STATUSCODE_GOOD;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&rec->discoveryUrls[url], &o->discoveryUrl);
    if(r == UA_STATUSCODE_GOOD && rec->serverCapabilitiesSize > 0)
        r = UA_Array_copy(rec->serverCapabilities, rec->serverCapabilitiesSize,
                          (void **)&o->serverCapabilities, &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        o->serverCapabilitiesSize = rec->serverCapabilitiesSize;
    if(r != UA_STATUSCODE_GOOD)
        UA_ServerOnNetwork_clear(o);
    return r;
}

static const UA_DataType *out_type(query_kind k) {
    return k == Q_APPS ? &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]
                       : &UA_TYPES[UA_TYPES_SERVERONNETWORK];
}

static bool query_cb(void *p, int64_t recordId, const UA_ApplicationRecordDataType *rec) {
    query_ctx *c = p;
    if(recordId <= 0 || recordId > (int64_t)UINT32_MAX) {
        c->r = UA_STATUSCODE_BADINTERNALERROR; /* identifiers are UInt32 on the wire */
        return false;
    }
    if(!record_matches(c, rec))
        return true;
    size_t need = c->kind == Q_APPS ? 1 : rec->discoveryUrlsSize;
    if(need == 0)
        return true;
    if(c->n > 0 && c->n + need > c->max) {
        c->more = true;
        return false;
    }
    if(c->n + need > GDS_MAX_QUERY_RECORDS) { /* QueryServers only */
        c->r = UA_STATUSCODE_BADRESPONSETOOLARGE;
        return false;
    }
    /* the record's entries, behind the ones that are counted */
    const UA_DataType *t = out_type(c->kind);
    size_t made = 0, size = 0;
    for(size_t i = 0; i < need && c->r == UA_STATUSCODE_GOOD; i++) {
        void *to = (uint8_t *)c->out + (c->n + i) * t->memSize;
        c->r = c->kind == Q_APPS ? describe(c, rec, to) : on_network(c, recordId, rec, i, to);
        if(c->r == UA_STATUSCODE_GOOD) {
            size += UA_calcSizeBinary(to, t, NULL);
            made++;
        }
    }
    /* a record is never split, and the first comes whatever its size */
    if(c->r == UA_STATUSCODE_GOOD && c->n > 0 && c->bytes + size > c->budget) {
        for(size_t i = 0; i < made; i++)
            UA_clear((uint8_t *)c->out + (c->n + i) * t->memSize, t);
        if(c->kind == Q_APPS)
            c->more = true;
        else
            c->r = UA_STATUSCODE_BADRESPONSETOOLARGE;
        return false;
    }
    c->n += made;
    c->bytes += size;
    c->last = recordId;
    return c->r == UA_STATUSCODE_GOOD;
}

static UA_StatusCode arg_u32(const UA_Variant *v, UA_UInt32 *out) {
    const void *p = NULL;
    UA_StatusCode r = gds_arg_scalar(v, &UA_TYPES[UA_TYPES_UINT32], &p);
    if(r == UA_STATUSCODE_GOOD)
        *out = *(const UA_UInt32 *)p;
    return r;
}

/* QueryApplications: StartingRecordId, MaxRecordsToReturn, ApplicationName,
 * ApplicationUri, ApplicationType, ProductUri, Capabilities.
 * QueryServers: the same without ApplicationType. */
static UA_StatusCode query_inputs(size_t inputSize, const UA_Variant *input, query_ctx *c,
                                  UA_UInt32 *start) {
    size_t want = c->kind == Q_APPS ? 7 : 6;
    if(inputSize < want)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    UA_UInt32 max = 0;
    UA_StatusCode r = arg_u32(&input[0], start);
    if(r == UA_STATUSCODE_GOOD)
        r = arg_u32(&input[1], &max);
    /* 0 is "no limit". A page of QueryApplications is still bounded, and
     * NextRecordId continues; QueryServers cannot say that there is more. */
    c->max = max == 0 ? SIZE_MAX : max;
    if(c->kind == Q_APPS && c->max > GDS_MAX_QUERY_RECORDS)
        c->max = GDS_MAX_QUERY_RECORDS;
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_string(&input[2], GDS_MAX_STRING, &c->name);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_string(&input[3], GDS_MAX_APPLICATION_URI, &c->uri);
    size_t i = 4;
    if(r == UA_STATUSCODE_GOOD && c->kind == Q_APPS)
        r = arg_u32(&input[i++], &c->typeMask);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_string(&input[i++], GDS_MAX_APPLICATION_URI, &c->product);
    const void *p = NULL;
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_array(&input[i], &UA_TYPES[UA_TYPES_STRING], GDS_MAX_ARRAY_FIELD, &p,
                          &c->capsN);
    if(r == UA_STATUSCODE_GOOD)
        c->caps = p;
    return r == UA_STATUSCODE_GOOD ? r : UA_STATUSCODE_BADINVALIDARGUMENT;
}

static UA_StatusCode query(UA_Server *server, const UA_NodeId *sessionId, gds_server *s,
                           query_kind kind, size_t inputSize, const UA_Variant *input,
                           UA_Variant *output) {
    query_ctx c;
    memset(&c, 0, sizeof(c));
    c.kind = kind;
    UA_UInt32 start = 0;
    UA_StatusCode r = query_inputs(inputSize, input, &c, &start);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Variant locales;
    UA_Variant_init(&locales);
    if(UA_Server_getSessionAttributeCopy(server, sessionId, UA_QUALIFIEDNAME(0, "localeIds"),
                                         &locales) == UA_STATUSCODE_GOOD &&
       UA_Variant_hasArrayType(&locales, &UA_TYPES[UA_TYPES_STRING])) {
        c.locales = locales.data;
        c.localesN = locales.arrayLength;
    }
    const UA_DataType *t = out_type(kind);
    c.budget = gds_page_bytes(s);
    c.out = UA_Array_new(GDS_MAX_QUERY_RECORDS, t);
    if(!c.out) {
        UA_Variant_clear(&locales);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    gds_lock(s);
    gds_status st = gds_store_app_scan(s->store, start, query_cb, &c);
    gds_unlock(s);
    UA_Variant_clear(&locales);
    r = st != GDS_OK ? gds_status_to_ua(st) : c.r;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[0], &s->counterReset, &UA_TYPES[UA_TYPES_DATETIME]);
    size_t res = 1;
    if(r == UA_STATUSCODE_GOOD && kind == Q_APPS) {
        UA_UInt32 next = c.more ? (UA_UInt32)c.last : 0;
        r = UA_Variant_setScalarCopy(&output[1], &next, &UA_TYPES[UA_TYPES_UINT32]);
        res = 2;
    }
    if(r != UA_STATUSCODE_GOOD || c.n == 0) {
        UA_Array_delete(c.out, GDS_MAX_QUERY_RECORDS, t);
        if(r == UA_STATUSCODE_GOOD)
            UA_Variant_setArray(&output[res], UA_EMPTY_ARRAY_SENTINEL, 0, t);
        return r;
    }
    /* the unused tail entries are empty (zeroed); the array keeps them out */
    UA_Variant_setArray(&output[res], c.out, c.n, t);
    return UA_STATUSCODE_GOOD;
}

static GDS_METHOD(query_applications) {
    GDS_METHOD_UNUSED;
    (void)sessionContext;
    return query(server, sessionId, gds_ctx(methodContext), Q_APPS, inputSize, input, output);
}

/* Deprecated, but Mandatory on the Directory (§6.5.11) */
static GDS_METHOD(query_servers) {
    GDS_METHOD_UNUSED;
    (void)sessionContext;
    return query(server, sessionId, gds_ctx(methodContext), Q_SERVERS, inputSize, input, output);
}

/* The callers are what the UserExecutable attribute answers
 * (gds_bind_method); each method checks them itself as well. Update and
 * Unregister are for DiscoveryAdmin and the application itself (§6.5.7,
 * §6.5.8), Register for DiscoveryAdmin (§6.5.6). The ApplicationAdmin
 * Privilege (§6.2 Table 2) is not honoured. GetApplication is for the
 * application itself too. */
UA_StatusCode gds_directory_install(gds_server *s) {
    static const gds_method_entry m[] = {
        {UA_GDSID_DIRECTORY_FINDAPPLICATIONS, find_applications, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_REGISTERAPPLICATION, register_application, GDS_CALLERS_ROLES,
         GDS_ROLE_DISCOVERY_ADMIN},
        {UA_GDSID_DIRECTORY_UPDATEAPPLICATION, update_application, GDS_CALLERS_ROLES_OR_APP,
         GDS_ROLE_DISCOVERY_ADMIN},
        {UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, unregister_application,
         GDS_CALLERS_ROLES_OR_APP, GDS_ROLE_DISCOVERY_ADMIN},
        {UA_GDSID_DIRECTORY_GETAPPLICATION, get_application, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, query_applications, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_QUERYSERVERS, query_servers, GDS_CALLERS_ANY, 0},
    };
    return gds_install_methods(s, m, GDS_ARRAY_SIZE(m));
}
