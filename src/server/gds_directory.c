/* OpenGDS - Directory methods (OPC 10000-12 §6.5): FindApplications,
 * RegisterApplication, UpdateApplication, UnregisterApplication,
 * GetApplication, QueryApplications, QueryServers.
 * Access: RegisterApplication needs DiscoveryAdmin; Update, Unregister and
 * GetApplication need DiscoveryAdmin or the application itself; Find and
 * Query are open to every session on an encrypted channel (§6.2). An
 * embedder's registration hook (gds_plugin.h) may allow a Register, Update
 * or Unregister besides. With one, the record is checked before the right is
 * known, and until a right is established every refusal and every failed
 * check answers Bad_UserAccessDenied.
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

static GDS_METHOD(register_application);
static GDS_METHOD(update_application);
static GDS_METHOD(unregister_application);

/* The right a call was made with. REG_STALE: the hook allowed it, but the
 * record is no longer the one it saw. */
typedef enum { REG_NONE = 0, REG_ROLE, REG_SELF, REG_HOOK, REG_STALE } reg_how;

/* The arguments of a Method call, for the deferral to the hook */
typedef struct {
    const UA_NodeId *sessionId;
    void *sessionContext;
    const UA_NodeId *methodId, *objectId;
    size_t inputSize;
    const UA_Variant *input;
    size_t outputSize;
    UA_Variant *output;
} dir_call;

/* May the embedder's hook be asked about a call by this session? The
 * certificate of the SecureChannel identifies the caller (§6.2 Table 2). */
static bool can_ask(const gds_server *s, const gds_session *ss) {
    return s->mayRegister && s->plugWorkers > 0 && ss && !ss->regGranted &&
           ss->clientCert.length > 0 &&
           (ss->securityMode == UA_MESSAGESECURITYMODE_SIGN ||
            ss->securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
}

/* The hook allowed this action, and on the record as it is stored now */
static bool granted(const gds_session *ss, uint32_t action,
                    const UA_ApplicationRecordDataType *storedNow) {
    if(!ss || !ss->regGranted || ss->regAction != action)
        return false;
    return action == GDS_REGISTRATION_REGISTER ||
           (ss->regStored && UA_equal(storedNow, ss->regStored, rec_type()));
}

/* A job holds a copy of the record; nothing else bounds its ApplicationId */
static bool record_fits(const UA_ApplicationRecordDataType *rec) {
    size_t n = UA_calcSizeBinary(rec, rec_type(), NULL);
    return n > 0 && n <= GDS_MAX_RECORD_SIZE;
}

static UA_StatusCode ask(gds_server *s, UA_MethodCallback fn, const dir_call *c, uint32_t action,
                         UA_ApplicationRecordDataType *stored) {
    return gds_embed_defer_registration(s, fn, c->sessionId, c->sessionContext, c->methodId,
                                        c->objectId, action, stored, c->inputSize, c->input,
                                        c->outputSize, c->output);
}

/* The refused request of a caller without a right, where there is a hook
 * that could have given one */
static void refused_registration(gds_server *s, const dir_call *c, UA_UInt32 method,
                                 UA_StatusCode r, const char *why) {
    gds_refused_audit_why(s, c->sessionId, c->sessionContext,
                          UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE, method,
                          UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN, NULL, 0, c->input,
                          c->inputSize < 1 ? c->inputSize : 1, r, why);
}

/* text, and for a call the hook allowed who allowed it and the certificate
 * of the channel: such a caller is often anonymous. */
static const char *audit_message(const gds_session *ss, reg_how how, const char *text, char *buf,
                                 size_t len) {
    if(how != REG_HOOK)
        return text;
    char cert[96] = "";
    bool has = ss && gds_cert_sha256_text(&ss->clientCert, cert, sizeof(cert));
    int n = snprintf(buf, len, "%s; allowed by the embedder's registration hook%s%s", text,
                     has ? "; certificate " : "", has ? cert : "");
    return n < 0 || (size_t)n >= len ? text : buf;
}

/* ApplicationRegistrationChangedAuditEventType (§6.5.12) for a Register,
 * Update or Unregister, with its outcome in Status: how says with which
 * right it was made. */
static void audit_registration(gds_server *s, const dir_call *c, UA_UInt32 method, reg_how how,
                               UA_StatusCode r) {
    if(how == REG_NONE || how == REG_STALE) {
        if(s->mayRegister && r != UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY &&
           r != UA_STATUSCODE_BADINVALIDSTATE)
            refused_registration(s, c, method, r,
                                 how == REG_STALE ? "the record changed while the hook was asked"
                                                  : NULL);
        return;
    }
    if(!gds_audit_result(r))
        return;
    static const char *const msg[] = {"application registered", "application updated",
                                      "application unregistered"};
    size_t i = method == UA_GDSID_DIRECTORY_REGISTERAPPLICATION ? 0
               : method == UA_GDSID_DIRECTORY_UPDATEAPPLICATION ? 1
                                                                : 2;
    char buf[256];
    gds_status a = gds_method_audit(
        s, gds_session_actor(c->sessionContext),
        UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE, method,
        UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN, NULL, 0, c->input,
        c->inputSize < 1 ? c->inputSize : 1, r == UA_STATUSCODE_GOOD,
        audit_message(c->sessionContext, how,
                      r == UA_STATUSCODE_GOOD ? msg[i] : UA_StatusCode_name(r), buf, sizeof(buf)));
    if(a != GDS_OK && a != GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: audit of a registration change: %s\n", gds_status_name(a));
}

void gds_directory_hook_refused(gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId,
                                void *sessionContext, size_t inputSize, const UA_Variant *input) {
    UA_UInt32 method = 0;
    if(fn == register_application)
        method = UA_GDSID_DIRECTORY_REGISTERAPPLICATION;
    else if(fn == update_application)
        method = UA_GDSID_DIRECTORY_UPDATEAPPLICATION;
    else if(fn == unregister_application)
        method = UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION;
    else
        return;
    dir_call c = {.sessionId = sessionId,
                  .sessionContext = sessionContext,
                  .inputSize = inputSize,
                  .input = input};
    refused_registration(s, &c, method, UA_STATUSCODE_BADUSERACCESSDENIED, NULL);
}

/* "If the ApplicationUri already exists the Method returns Bad_EntryExists"
 * (§6.5.6) */
static UA_StatusCode app_status(gds_status st) {
    return st == GDS_EEXISTS ? UA_STATUSCODE_BADENTRYEXISTS : gds_status_to_ua(st);
}

static UA_StatusCode register_impl(gds_server *s, const dir_call *c, reg_how *how) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    if(gds_session_has(c->sessionContext, GDS_ROLE_DISCOVERY_ADMIN))
        *how = REG_ROLE;
    else if(granted(c->sessionContext, GDS_REGISTRATION_REGISTER, NULL))
        *how = REG_HOOK;
    else if(!can_ask(s, c->sessionContext))
        return UA_STATUSCODE_BADUSERACCESSDENIED; /* before any input is read */
    const UA_ApplicationRecordDataType *rec = NULL;
    UA_StatusCode r = gds_in_record(c->inputSize, c->input, 0, &rec);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_validate_record(rec);
    if(*how == REG_NONE)
        return r == UA_STATUSCODE_GOOD && record_fits(rec)
                   ? ask(s, register_application, c, GDS_REGISTRATION_REGISTER, NULL)
                   : UA_STATUSCODE_BADUSERACCESSDENIED;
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
    return UA_Variant_setScalarCopy(&c->output[0], &nid, &UA_TYPES[UA_TYPES_NODEID]);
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

/* Who looks at the names that an update adds */
typedef enum {
    ADDS_NOTHING = 0, /* no new name, or a DiscoveryAdmin's, or approval "auto" */
    ADDS_SEEN,        /* the embedder's registration hook allowed the names */
    ADDS_UNSEEN       /* the application itself adds them */
} adds_kind;

/* Stores the record. A certificate is built from the record when it is signed
 * (gds_certmgr.c), which may be after this call. New names that the
 * application itself adds (ADDS_UNSEEN) are refused
 * - with Bad_UserAccessDenied (§6.5.7) when the application is a push target
 *   or the embedder has set an approval hook: then a certificate is signed
 *   from the record without anybody looking at its names, since the push
 *   engine asks nobody (push_engine.c) and the hook is told no names. A
 *   DiscoveryAdmin or the registration hook may give the application a new
 *   name: the hook is given the names.
 * New names of either kind (ADDS_UNSEEN, ADDS_SEEN) are refused with
 * Bad_InvalidState while a request of the application waits to be signed or
 * for an administrator: the names would get into a certificate that was
 * approved for the old ones, and the caller may be known by a certificate
 * alone.
 * storeLock keeps the signing worker from reading the record between the
 * check and the change. */
static UA_StatusCode write_record(gds_server *s, const UA_ApplicationRecordDataType *rec,
                                  adds_kind adds) {
    const UA_Guid *id = &rec->applicationId.identifier.guid;
    if(adds == ADDS_UNSEEN && s->approve)
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    app_search open = {id, false}, pushed = {id, false};
    gds_status st = GDS_OK;
    gds_lock(s);
    if(adds != ADDS_NOTHING) {
        st = gds_store_req_scan(s->store, GDS_REQ_PENDING, find_request, &open);
        if(st == GDS_OK && !open.found)
            st = gds_store_req_scan(s->store, GDS_REQ_RECEIVED, find_request, &open);
        if(st == GDS_OK && !open.found && adds == ADDS_UNSEEN) {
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

/* For Update and Unregister: the right that the stored record gives. r is
 * what loading it gave. */
static reg_how record_right(const gds_session *ss, uint32_t action, UA_StatusCode r,
                            const UA_ApplicationRecordDataType *stored) {
    if(r == UA_STATUSCODE_GOOD && gds_session_is_app(ss, &stored->applicationUri))
        return REG_SELF;
    if(r == UA_STATUSCODE_GOOD && granted(ss, action, stored))
        return REG_HOOK;
    /* the hook allowed it and the record is another one, or gone */
    if(ss && ss->regGranted && (r == UA_STATUSCODE_GOOD || r == UA_STATUSCODE_BADNOTFOUND))
        return REG_STALE;
    return REG_NONE;
}

/* Without the Role, is there anything that could still give the right? */
static bool may_have_right(const gds_session *ss, bool canAsk) {
    return canAsk || gds_session_app_uri(ss) || (ss && ss->regGranted);
}

/* The names an update with the right how adds, as write_record takes them */
static adds_kind adds_of(const gds_server *s, reg_how how,
                         const UA_ApplicationRecordDataType *rec,
                         const UA_ApplicationRecordDataType *stored) {
    /* with policy "auto" nothing waits for an administrator anyway */
    if(how == REG_ROLE || s->approval == GDS_APPROVE_ALL || !adds_names(rec, stored))
        return ADDS_NOTHING;
    return how == REG_HOOK ? ADDS_SEEN : ADDS_UNSEEN;
}

/* The checks of an update that need no right, in this order */
static UA_StatusCode update_checks(const UA_ApplicationRecordDataType *rec,
                                   const UA_ApplicationRecordDataType *stored) {
    /* "the ApplicationUri cannot be changed" (§6.5.7), whatever the new one
     * is */
    if(!UA_String_equal(&stored->applicationUri, &rec->applicationUri))
        return UA_STATUSCODE_BADWRITENOTSUPPORTED;
    return gds_validate_record(rec);
}

static UA_StatusCode update_impl(gds_server *s, const dir_call *c, reg_how *how) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    const gds_session *ss = c->sessionContext;
    bool admin = gds_session_has(ss, GDS_ROLE_DISCOVERY_ADMIN);
    bool canAsk = !admin && can_ask(s, ss);
    if(!admin && !may_have_right(ss, canAsk))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    const UA_ApplicationRecordDataType *rec = NULL;
    UA_ApplicationRecordDataType stored;
    UA_ApplicationRecordDataType_init(&stored);
    UA_StatusCode r = named_record(s, c->inputSize, c->input, &rec, &stored);
    *how = admin ? REG_ROLE : record_right(ss, GDS_REGISTRATION_UPDATE, r, &stored);
    bool established = *how != REG_NONE && *how != REG_STALE;
    if((established || canAsk) && r == UA_STATUSCODE_GOOD)
        r = update_checks(rec, &stored);
    if(!established)
        r = canAsk && r == UA_STATUSCODE_GOOD && record_fits(rec)
                ? ask(s, update_application, c, GDS_REGISTRATION_UPDATE, &stored)
                : UA_STATUSCODE_BADUSERACCESSDENIED;
    else if(r == UA_STATUSCODE_GOOD)
        r = write_record(s, rec, adds_of(s, *how, rec, &stored));
    UA_ApplicationRecordDataType_clear(&stored);
    return r;
}

static UA_StatusCode unregister_impl(gds_server *s, const dir_call *c, reg_how *how) {
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    const gds_session *ss = c->sessionContext;
    bool admin = gds_session_has(ss, GDS_ROLE_DISCOVERY_ADMIN);
    bool canAsk = !admin && can_ask(s, ss);
    if(!admin && !may_have_right(ss, canAsk))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    UA_Guid id;
    UA_StatusCode r = gds_in_guid(s, c->inputSize, c->input, 0, &id);
    UA_ApplicationRecordDataType stored;
    UA_ApplicationRecordDataType_init(&stored);
    if(admin) {
        *how = REG_ROLE;
    } else {
        if(r == UA_STATUSCODE_GOOD)
            r = gds_load_app(s, &id, &stored);
        *how = record_right(ss, GDS_REGISTRATION_UNREGISTER, r, &stored);
    }
    if(*how == REG_NONE || *how == REG_STALE)
        r = canAsk && r == UA_STATUSCODE_GOOD
                ? ask(s, unregister_application, c, GDS_REGISTRATION_UNREGISTER, &stored)
                : UA_STATUSCODE_BADUSERACCESSDENIED;
    else if(r == UA_STATUSCODE_GOOD)
        r = gds_revoke_and_delete_app(s, &id, gds_session_actor(ss));
    UA_ApplicationRecordDataType_clear(&stored);
    return r;
}

#define DIR_CALL                                                                               \
    {sessionId, sessionContext, methodId, objectId, inputSize, input, outputSize, output}

static GDS_METHOD(register_application) {
    (void)server, (void)objectContext;
    gds_server *s = gds_ctx(methodContext);
    const dir_call c = DIR_CALL;
    reg_how how = REG_NONE;
    UA_StatusCode r = register_impl(s, &c, &how);
    audit_registration(s, &c, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, how, r);
    return r;
}

static GDS_METHOD(update_application) {
    (void)server, (void)objectContext;
    gds_server *s = gds_ctx(methodContext);
    const dir_call c = DIR_CALL;
    reg_how how = REG_NONE;
    UA_StatusCode r = update_impl(s, &c, &how);
    audit_registration(s, &c, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, how, r);
    return r;
}

static GDS_METHOD(unregister_application) {
    (void)server, (void)objectContext;
    gds_server *s = gds_ctx(methodContext);
    const dir_call c = DIR_CALL;
    reg_how how = REG_NONE;
    UA_StatusCode r = unregister_impl(s, &c, &how);
    audit_registration(s, &c, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, how, r);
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

/* The Methods a registration hook may allow, as a server without one binds
 * them */
static const gds_method_entry registration_methods[] = {
    {UA_GDSID_DIRECTORY_REGISTERAPPLICATION, register_application, GDS_CALLERS_ROLES,
     GDS_ROLE_DISCOVERY_ADMIN},
    {UA_GDSID_DIRECTORY_UPDATEAPPLICATION, update_application, GDS_CALLERS_ROLES_OR_APP,
     GDS_ROLE_DISCOVERY_ADMIN},
    {UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, unregister_application, GDS_CALLERS_ROLES_OR_APP,
     GDS_ROLE_DISCOVERY_ADMIN},
};

#define HOOK_PROPERTY "Directory.RegisterNeedsDiscoveryAdmin"
#define HOOK_PROPERTY_NAME "RegisterNeedsDiscoveryAdmin"

static UA_StatusCode add_hook_property(gds_server *s, UA_NodeId id) {
    UA_Boolean no = false;
    UA_VariableAttributes va = UA_VariableAttributes_default;
    va.displayName = UA_LOCALIZEDTEXT("en", HOOK_PROPERTY_NAME);
    va.dataType = UA_TYPES[UA_TYPES_BOOLEAN].typeId;
    va.valueRank = UA_VALUERANK_SCALAR;
    va.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_Variant_setScalar(&va.value, &no, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_StatusCode r = UA_Server_addVariableNode(
        s->ua, id, UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY), UA_NS0ID(HASPROPERTY),
        UA_QUALIFIEDNAME(1, HOOK_PROPERTY_NAME), UA_NS0ID(PROPERTYTYPE), va, NULL, NULL);
    /* the mark of OpenGDS's own nodes (docs/architecture.md) */
    return r == UA_STATUSCODE_GOOD ? UA_Server_setNodeContext(s->ua, id, s) : r;
}

UA_StatusCode gds_directory_hook_changed(gds_server *s, bool hook) {
    UA_NodeId id = UA_NODEID_STRING(1, HOOK_PROPERTY);
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    bool there = UA_Server_readNodeClass(s->ua, id, &nc) == UA_STATUSCODE_GOOD;
    void *mark = NULL;
    bool ours = there && UA_Server_getNodeContext(s->ua, id, &mark) == UA_STATUSCODE_GOOD &&
                mark == s;
    if(hook && there && !ours)
        return UA_STATUSCODE_BADNODEIDEXISTS;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(registration_methods) && r == UA_STATUSCODE_GOOD; i++) {
        const gds_method_entry *m = &registration_methods[i];
        UA_NodeId method = UA_NODEID_NUMERIC(s->ns, m->id);
        /* with a hook nobody's call is refused before the hook is asked */
        r = gds_bind_method(s, &method, m->cb, hook ? GDS_CALLERS_ANY : m->callers,
                            hook ? 0 : m->roles);
    }
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(hook && !there)
        return add_hook_property(s, id);
    return !hook && ours ? UA_Server_deleteNode(s->ua, id, true) : r;
}

/* The callers are what the UserExecutable attribute answers
 * (gds_bind_method); each method checks them itself as well. Update and
 * Unregister are for DiscoveryAdmin and the application itself (§6.5.7,
 * §6.5.8), Register for DiscoveryAdmin (§6.5.6). The ApplicationAdmin
 * Privilege (§6.2 Table 2) is what an embedder's registration hook gives; the
 * three are then bound for every session (gds_directory_hook_changed).
 * GetApplication is for the application itself too. */
UA_StatusCode gds_directory_install(gds_server *s) {
    static const gds_method_entry m[] = {
        {UA_GDSID_DIRECTORY_FINDAPPLICATIONS, find_applications, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_GETAPPLICATION, get_application, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, query_applications, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_QUERYSERVERS, query_servers, GDS_CALLERS_ANY, 0},
    };
    UA_StatusCode r = gds_install_methods(s, m, GDS_ARRAY_SIZE(m));
    return r == UA_STATUSCODE_GOOD ? gds_directory_hook_changed(s, false) : r;
}
