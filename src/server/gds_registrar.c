/* OpenGDS - the Directory and the CertificateManager for embedders (UASM
 * ask A13, issue #81): register an application, hold back its issuance,
 * sign a CSR and read a trust list without the Part 12 methods, for a
 * Part 21 Registrar (OPC 10000-21 §7.2, §7.3, §9.2.8). gds_plugin.h has
 * the contract.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "common/ids.h"
#include "common/limits.h"
#include "gds_internal.h"
#include "common/banned.h"

#define POLL_MS 20u
#define MAX_ACTOR 256
#define SEVERITY_CHANGE 500
#define MAX_HOLDS 65536

/* ---- shared ---- */

static bool actor_ok(const char *actor) {
    size_t n = actor ? strnlen(actor, MAX_ACTOR + 1) : 0;
    return n > 0 && n <= MAX_ACTOR;
}

static gds_status standby(gds_server *s) {
    return gds_server_role(s) == GDS_NODE_STANDBY ? GDS_ENOTLEADER : GDS_OK;
}

/* An ApplicationId: a GUID NodeId in the GDS namespace. */
static bool app_guid(const gds_server *s, const UA_NodeId *id, UA_Guid *out) {
    if(!id || id->namespaceIndex != s->ns || id->identifierType != UA_NODEIDTYPE_GUID)
        return false;
    *out = id->identifier.guid;
    return true;
}

/* The event of a GDS method and what it points to */
typedef struct {
    gds_audit_event ev;
    gds_event_field f[4];
    UA_NodeId methodId, visible[2];
} method_event;

static void method_event_of(const gds_server *s, UA_UInt32 type, UA_UInt32 method,
                            unsigned gdsRole, const gds_event_field *extra, size_t nExtra,
                            const UA_Variant *args, size_t nArgs, bool ok, const char *msg,
                            method_event *m) {
    memset(m, 0, sizeof(*m));
    size_t n = 0;
    m->methodId = UA_NODEID_NUMERIC(s->ns, method);
    m->f[n].nsIndex = 0;
    m->f[n].name = "MethodId";
    UA_Variant_setScalar(&m->f[n].value, &m->methodId, &UA_TYPES[UA_TYPES_NODEID]);
    n++;
    m->f[n].nsIndex = 0;
    m->f[n].name = "InputArguments";
    UA_Variant_setArray(&m->f[n].value, (void *)(uintptr_t)args, nArgs,
                        &UA_TYPES[UA_TYPES_VARIANT]);
    n++;
    for(size_t i = 0; i < nExtra && n < GDS_ARRAY_SIZE(m->f); i++)
        m->f[n++] = extra[i];
    m->visible[0] = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    m->visible[1] = UA_NODEID_NUMERIC(s->ns, gdsRole);
    gds_audit_event *ev = &m->ev;
    ev->abi_major = GDS_PLUGIN_ABI_MAJOR;
    ev->abi_minor = GDS_PLUGIN_ABI_MINOR;
    ev->struct_size = sizeof(*ev);
    ev->eventType = type ? UA_NODEID_NUMERIC(s->ns, type)
                         : UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE);
    ev->severity = SEVERITY_CHANGE;
    ev->message = msg;
    ev->status = ok;
    ev->fields = m->f;
    ev->fieldsSize = n;
    ev->visibleTo = m->visible;
    ev->visibleToSize = 2;
}

gds_status gds_method_audit(gds_server *s, const char *actor, UA_UInt32 type, UA_UInt32 method,
                            unsigned gdsRole, const gds_event_field *extra, size_t nExtra,
                            const UA_Variant *args, size_t nArgs, bool ok, const char *msg) {
    method_event m;
    method_event_of(s, type, method, gdsRole, extra, nExtra, args, nArgs, ok, msg, &m);
    return gds_audit_raise(s, actor, &m.ev, NULL);
}

gds_status gds_method_audit_unflushed(gds_server *s, const char *actor, UA_UInt32 type,
                                      UA_UInt32 method, unsigned gdsRole,
                                      const gds_event_field *extra, size_t nExtra,
                                      const UA_Variant *args, size_t nArgs, const char *msg,
                                      size_t argsMax) {
    method_event m;
    method_event_of(s, type, method, gdsRole, extra, nExtra, args, nArgs, false, msg, &m);
    return gds_audit_write(s, actor, &m.ev, argsMax);
}

/* ---- RegisterApplication ---- */

gds_status gds_server_register_application(gds_server *s, const char *actor,
                                           const UA_ApplicationRecordDataType *rec,
                                           UA_NodeId *appId, bool *created) {
    if(!s || !rec || !appId || !created || !actor_ok(actor))
        return GDS_EINVAL;
    *created = false;
    UA_NodeId_init(appId);
    gds_status st = standby(s);
    if(st != GDS_OK)
        return st;
    if(gds_validate_record(rec) != UA_STATUSCODE_GOOD)
        return GDS_EINVAL;
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    UA_Guid id;
    gds_lock(s);
    st = gds_store_app_find_uri(s->store, &rec->applicationUri, 1, &found, &n);
    if(st == GDS_OK && n > 0) {
        id = found[0].applicationId.identifier.guid;
    } else if(st == GDS_OK) {
        st = gds_guid_random(&id);
        if(st == GDS_OK)
            st = gds_store_app_insert(s->store, &id, rec);
        *created = st == GDS_OK;
    }
    gds_unlock(s);
    if(found)
        UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    if(st != GDS_OK)
        return st;
    *appId = UA_NODEID_GUID(s->ns, id);
    if(!*created)
        return GDS_OK;
    UA_Variant arg;
    UA_Variant_setScalar(&arg, (void *)(uintptr_t)rec,
                         &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    gds_status a = gds_method_audit(s, actor, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE,
                         UA_GDSID_DIRECTORY_REGISTERAPPLICATION, UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN,
                         NULL, 0, &arg, 1, true, "application registered");
    if(a != GDS_OK)
        fprintf(stderr, "opengds: audit of a registration: %s\n", gds_status_name(a));
    return GDS_OK;
}

/* ---- issuance holds ---- */

bool gds_issuance_held(gds_server *s, const UA_Guid *appId) {
    bool held = false;
    pthread_mutex_lock(&s->holdLock);
    for(size_t i = 0; i < s->nHolds && !held; i++)
        held = UA_Guid_equal(&s->holds[i], appId);
    pthread_mutex_unlock(&s->holdLock);
    return held;
}

void gds_holds_free(gds_server *s) {
    free(s->holds);
    s->holds = NULL;
    s->nHolds = s->capHolds = 0;
}

static gds_status hold_add(gds_server *s, const UA_Guid *id) {
    gds_status st = GDS_OK;
    pthread_mutex_lock(&s->holdLock);
    bool have = false;
    for(size_t i = 0; i < s->nHolds && !have; i++)
        have = UA_Guid_equal(&s->holds[i], id);
    if(!have && s->nHolds == s->capHolds) {
        size_t cap = s->capHolds ? s->capHolds * 2 : 16;
        UA_Guid *h = cap <= MAX_HOLDS ? realloc(s->holds, cap * sizeof(*h)) : NULL;
        if(h) {
            s->holds = h;
            s->capHolds = cap;
        } else {
            st = cap <= MAX_HOLDS ? GDS_ENOMEM : GDS_ETOOBIG;
        }
    }
    if(!have && st == GDS_OK)
        s->holds[s->nHolds++] = *id;
    pthread_mutex_unlock(&s->holdLock);
    return st;
}

static void hold_remove(gds_server *s, const UA_Guid *id) {
    pthread_mutex_lock(&s->holdLock);
    for(size_t i = 0; i < s->nHolds; i++) {
        if(UA_Guid_equal(&s->holds[i], id)) {
            s->holds[i] = s->holds[--s->nHolds];
            break;
        }
    }
    pthread_mutex_unlock(&s->holdLock);
}

gds_status gds_server_set_issuance_allowed(gds_server *s, const UA_NodeId *appId, bool allowed) {
    UA_Guid id;
    if(!s || !app_guid(s, appId, &id))
        return GDS_EINVAL;
    if(allowed) {
        hold_remove(s, &id);
        return GDS_OK;
    }
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gds_lock(s);
    gds_status st = gds_store_app_get(s->store, &id, &rec);
    gds_unlock(s);
    UA_ApplicationRecordDataType_clear(&rec);
    return st == GDS_OK ? hold_add(s, &id) : st;
}

/* ---- signing ---- */

static bool csr_ok(const UA_ByteString *csr) {
    if(!csr || csr->length == 0 || csr->length > GDS_MAX_CSR_SIZE)
        return false;
    const unsigned char *p = csr->data;
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)csr->length);
    EVP_PKEY *pk = req && p == csr->data + csr->length ? X509_REQ_get_pubkey(req) : NULL;
    bool ok = pk && X509_REQ_verify(req, pk) == 1;
    EVP_PKEY_free(pk);
    X509_REQ_free(req);
    return ok;
}

static bool group_ok(const gds_server *s, const UA_NodeId *g) {
    UA_NodeId def =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    return !g || UA_NodeId_isNull(g) || UA_NodeId_equal(g, &def);
}


static void sleep_ms(uint32_t ms) {
    struct timespec ts = {(time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L};
    (void)nanosleep(&ts, NULL);
}

static void remove_waiter(gds_server *s, const gds_sign_waiter *w) {
    gds_sign_waiter **p = &s->signWaiters;
    while(*p && *p != w)
        p = &(*p)->next;
    if(*p)
        *p = w->next;
}

/* Waits until the worker has left the request Received. w leaves the list
 * under the lock of the last look at the request, so the worker and this
 * caller agree on who records a refusal. With failLate, a wait that did not
 * see the request leave Received keeps w for give_up, which looks once more. */
static gds_status wait_signed(gds_server *s, const gds_sign_waiter *w, uint32_t timeoutMs,
                              bool failLate, gds_request *q) {
    for(uint32_t waited = 0;; waited += POLL_MS) {
        gds_request_clear(q);
        memset(q, 0, sizeof(*q));
        gds_lock(s);
        gds_status st = gds_store_req_get(s->store, &w->id, q);
        bool waiting = st == GDS_OK && q->state == GDS_REQ_RECEIVED && waited < timeoutMs;
        if(!waiting && (!failLate || (st == GDS_OK && q->state != GDS_REQ_RECEIVED)))
            remove_waiter(s, w);
        gds_unlock(s);
        if(st != GDS_OK)
            return st;
        if(q->state != GDS_REQ_RECEIVED)
            return GDS_OK;
        if(!waiting)
            return GDS_EREMOTE;
        gds_worker_kick(s);
        sleep_ms(POLL_MS);
    }
}

void gds_cert_event_fields(const gds_server *s, UA_UInt32 certType, gds_cert_fields *out) {
    out->group =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    out->type = UA_NODEID_NUMERIC(0, certType);
    out->f[0].nsIndex = s->ns;
    out->f[0].name = "CertificateGroup";
    UA_Variant_setScalar(&out->f[0].value, &out->group, &UA_TYPES[UA_TYPES_NODEID]);
    out->f[1].nsIndex = s->ns;
    out->f[1].name = "CertificateType";
    UA_Variant_setScalar(&out->f[1].value, &out->type, &UA_TYPES[UA_TYPES_NODEID]);
}

gds_status gds_cert_audit(gds_server *s, const char *actor, UA_UInt32 type, UA_UInt32 method,
                          UA_UInt32 certType, const UA_Variant *args, size_t nArgs, bool ok,
                          const char *msg) {
    gds_cert_fields c;
    gds_cert_event_fields(s, certType, &c);
    return gds_method_audit(s, actor, type, method, UA_GDSID_WELLKNOWNROLE_CERTIFICATEAUTHORITYADMIN,
                            c.f, 2, args, nArgs, ok, msg);
}

typedef struct {
    UA_Guid app;
    UA_UInt32 type;
    const UA_ByteString *csr;
    bool held; /* refused because issuance to the application is held */
} sign_input;

/* The ApplicationUri in the CSR is not compared with the record's here:
 * §7.9.3 sets that for a Client's StartSigningRequest. The embedder
 * approves this request itself, and every name in the certificate comes
 * from the record (decision G5). The push engine passes the CSR a Server
 * made in CreateSigningRequest (§7.10.10), over a session it opened with
 * the record's ApplicationUri as the ServerUri. */
static gds_status sign_checks(gds_server *s, const char *actor, const UA_NodeId *appId,
                              const UA_NodeId *groupId, const UA_NodeId *typeId,
                              const UA_ByteString *csr, sign_input *in) {
    if(!actor_ok(actor) || !app_guid(s, appId, &in->app) || !group_ok(s, groupId) ||
       !gds_group_type(s, typeId, &in->type) || !csr_ok(csr))
        return GDS_EINVAL;
    in->csr = csr;
    gds_status st = standby(s);
    if(st != GDS_OK)
        return st;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gds_lock(s);
    st = gds_store_app_get(s->store, &in->app, &rec);
    gds_unlock(s);
    UA_ApplicationRecordDataType_clear(&rec);
    if(st == GDS_OK && gds_issuance_held(s, &in->app)) {
        in->held = true;
        st = GDS_EDENIED;
    }
    return st;
}

static gds_status deliver(gds_server *s, const gds_request *q, UA_ByteString *cert,
                          UA_ByteString **issuers, size_t *nIssuers) {
    const gds_buf *ib = gds_issuer_for(s, q->certType, &q->cert);
    if(!ib)
        return GDS_EREMOTE; /* its CA is gone: as a CA that cannot be reached */
    gds_lock(s);
    gds_status st = gds_store_req_set_state(s->store, &q->id, GDS_REQ_DELIVERED, &q->cert,
                                            UA_STATUSCODE_GOOD);
    gds_unlock(s);
    if(st != GDS_OK)
        return st;
    UA_ByteString c = {q->cert.len, q->cert.data}, ca = {0, NULL};
    ca.length = ib->len;
    ca.data = ib->data;
    if(UA_ByteString_copy(&c, cert) != UA_STATUSCODE_GOOD ||
       UA_Array_copy(&ca, 1, (void **)issuers, &UA_TYPES[UA_TYPES_BYTESTRING]) !=
           UA_STATUSCODE_GOOD) {
        UA_ByteString_clear(cert);
        return GDS_ENOMEM;
    }
    *nIssuers = 1;
    return GDS_OK;
}

/* CertificateRequested of gds_server_sign_request. */
static void audit_requested(gds_server *s, const char *actor, UA_UInt32 certType,
                            const UA_Variant args[4], bool ok) {
    gds_status a = gds_cert_audit(s, actor, UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE,
                                  UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, certType, args, 4, ok,
                                  NULL);
    if(a != GDS_OK)
        fprintf(stderr, "opengds: audit of a signing request: %s\n", gds_status_name(a));
}

/* A request that was not signed in time, for a caller that drops its key.
 * Safe beside the signing worker: it records a certificate under the same
 * lock, and the store refuses one for a request that is no longer Received
 * (gds_store_cert_issue: GDS_ESTATE, nothing written). GDS_OK: the worker has
 * done with it after all, and *q says how; GDS_EREMOTE: now Failed.
 * One FALSE event in each order: the worker records no refusal while w is listed, and w leaves
 * under the lock of the caller's last look, so a refusal stored before that look is the caller's.
 * The worker acts only on a request still Received, so it says nothing after this set Failed. */
static gds_status give_up(gds_server *s, const gds_sign_waiter *w, gds_request *q) {
    gds_request_clear(q);
    memset(q, 0, sizeof(*q));
    gds_lock(s);
    gds_status st = gds_store_req_get(s->store, &w->id, q);
    const bool late = st == GDS_OK && q->state == GDS_REQ_RECEIVED;
    if(late)
        st = gds_store_req_set_state(s->store, &w->id, GDS_REQ_FAILED, NULL,
                                     UA_STATUSCODE_BADTIMEOUT);
    remove_waiter(s, w);
    gds_unlock(s);
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: a request that was not signed in time could not be set to "
                        "Failed: %s\n", gds_status_name(st));
        return st;
    }
    return late ? GDS_EREMOTE : GDS_OK;
}

/* gds_server_sign_request; failLate: gds_server_sign_own_cert */
static gds_status sign_request(gds_server *s, const char *actor, const UA_NodeId *appId,
                               const UA_NodeId *groupId, const UA_NodeId *typeId,
                               const UA_ByteString *csr, uint32_t timeoutMs, bool failLate,
                               UA_ByteString *cert, UA_ByteString **issuers, size_t *nIssuers) {
    if(!s || !cert || !issuers || !nIssuers)
        return GDS_EINVAL;
    *cert = UA_BYTESTRING_NULL;
    *issuers = NULL;
    *nIssuers = 0;
    sign_input in = {.held = false};
    gds_status st = sign_checks(s, actor, appId, groupId, typeId, csr, &in);
    if(st != GDS_OK && !in.held)
        return st;
    gds_request q;
    memset(&q, 0, sizeof(q));
    if(gds_guid_random(&q.id) != GDS_OK)
        return GDS_ECRYPTO;
    q.appId = in.app;
    q.groupId = UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP;
    q.certType = in.type;
    q.state = GDS_REQ_RECEIVED; /* approved: the embedder is the approver */
    /* no q.caller: no Client asked, and nobody fetches it with FinishRequest */
    q.csr.data = csr->data; /* borrowed for the insert */
    q.csr.len = csr->length;
    UA_Variant args[4];
    UA_NodeId group = UA_NODEID_NUMERIC(s->ns, q.groupId), type = UA_NODEID_NUMERIC(0, q.certType);
    UA_Variant_setScalar(&args[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&args[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&args[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&args[3], (void *)(uintptr_t)csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(in.held) { /* rejected (§7.9.12), as StartSigningRequest records it */
        audit_requested(s, actor, q.certType, args, false);
        return st;
    }
    gds_sign_waiter w = {.id = q.id};
    gds_lock(s);
    st = gds_store_req_insert(s->store, &q);
    if(st == GDS_OK) { /* before the worker can see the request */
        w.next = s->signWaiters;
        /* wait_signed takes it out again, below */
        /* cppcheck-suppress autoVariables */
        s->signWaiters = &w;
    }
    gds_unlock(s);
    if(st != GDS_OK) {
        if(st != GDS_ENOTLEADER) /* a refused commit leaves no record */
            audit_requested(s, actor, q.certType, args, false);
        return st;
    }
    /* accepted (§7.9.12): recorded now, so that a stop of the store or of
     * the process during the wait cannot lose it */
    audit_requested(s, actor, q.certType, args, true);
    gds_worker_kick(s);
    gds_request done;
    memset(&done, 0, sizeof(done));
    st = wait_signed(s, &w, timeoutMs, failLate, &done);
    if(st != GDS_OK && failLate) {
        /* also when the wait ended for another reason than the time */
        const gds_status waited = st;
        st = give_up(s, &w, &done);
        if(st == GDS_EREMOTE)
            audit_requested(s, actor, q.certType, args, false);
        if(st != GDS_OK)
            st = waited;
    }
    /* Failed: the signer or a hold refused it */
    bool rejected = st == GDS_OK && done.state != GDS_REQ_ISSUED;
    if(rejected) {
        audit_requested(s, actor, q.certType, args, false);
        st = GDS_EDENIED;
    } else if(st == GDS_OK) {
        st = deliver(s, &done, cert, issuers, nIssuers);
    }
    UA_NodeId rid = UA_NODEID_GUID(s->ns, q.id);
    UA_Variant fin[2];
    UA_Variant_setScalar(&fin[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&fin[1], &rid, &UA_TYPES[UA_TYPES_NODEID]);
    if(st == GDS_OK) { /* only a certificate that went out (§7.9.13) */
        gds_status a = gds_cert_audit(s, actor, UA_GDSID_CERTIFICATEDELIVEREDAUDITEVENTTYPE,
                                      UA_GDSID_DIRECTORY_FINISHREQUEST, q.certType, fin, 2, true,
                                      NULL);
        if(a != GDS_OK)
            fprintf(stderr, "opengds: audit of a delivery: %s\n", gds_status_name(a));
    }
    gds_request_clear(&done);
    return st;
}

gds_status gds_server_sign_request(gds_server *s, const char *actor, const UA_NodeId *appId,
                                   const UA_NodeId *groupId, const UA_NodeId *typeId,
                                   const UA_ByteString *csr, uint32_t timeoutMs,
                                   UA_ByteString *cert, UA_ByteString **issuers,
                                   size_t *nIssuers) {
    return sign_request(s, actor, appId, groupId, typeId, csr, timeoutMs, false, cert, issuers,
                        nIssuers);
}

/* ---- the server's own certificate ---- */

static bool same_urls(const UA_ApplicationRecordDataType *a,
                      const UA_ApplicationRecordDataType *b) {
    if(a->discoveryUrlsSize != b->discoveryUrlsSize)
        return false;
    for(size_t i = 0; i < a->discoveryUrlsSize; i++)
        if(!UA_String_equal(&a->discoveryUrls[i], &b->discoveryUrls[i]))
            return false;
    return true;
}

/* The record with rec's ApplicationUri, registered when there is none, its
 * DiscoveryUrls those of rec */
static gds_status own_record(gds_server *s, const char *actor,
                             const UA_ApplicationRecordDataType *rec, UA_NodeId *appId) {
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    UA_ApplicationRecordDataType upd;
    bool changed = false;
    gds_lock(s);
    gds_status st = gds_store_app_find_uri(s->store, &rec->applicationUri, 1, &found, &n);
    if(st == GDS_OK && n > 0) {
        *appId = UA_NODEID_GUID(s->ns, found[0].applicationId.identifier.guid);
        if(!same_urls(&found[0], rec)) {
            upd = found[0]; /* borrowed */
            upd.applicationId = *appId; /* the store leaves the namespace to its caller */
            upd.discoveryUrls = rec->discoveryUrls;
            upd.discoveryUrlsSize = rec->discoveryUrlsSize;
            st = gds_store_app_update(s->store, &appId->identifier.guid, &upd);
            changed = st == GDS_OK;
        }
    }
    gds_unlock(s);
    if(changed) {
        UA_Variant arg;
        UA_Variant_setScalar(&arg, &upd, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
        gds_status a = gds_method_audit(
            s, actor, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE,
            UA_GDSID_DIRECTORY_UPDATEAPPLICATION, UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN, NULL, 0,
            &arg, 1, true, "application updated");
        if(a != GDS_OK)
            fprintf(stderr, "opengds: audit of a registration change: %s\n", gds_status_name(a));
    }
    if(found)
        UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    if(st != GDS_OK || n > 0)
        return st;
    bool created = false;
    return gds_server_register_application(s, actor, rec, appId, &created);
}

gds_status gds_server_sign_own_cert(gds_server *s, const char *actor,
                                    const UA_ApplicationRecordDataType *rec,
                                    const UA_ByteString *csr, uint32_t timeoutMs,
                                    UA_ByteString *cert) {
    if(!s || !rec || !cert || !actor_ok(actor) || !csr_ok(csr))
        return GDS_EINVAL;
    *cert = UA_BYTESTRING_NULL;
    UA_NodeId app = UA_NODEID_NULL;
    gds_status st = standby(s);
    if(st == GDS_OK)
        st = own_record(s, actor, rec, &app);
    if(st != GDS_OK)
        return st;
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_ByteString *issuers = NULL;
    size_t n = 0;
    st = sign_request(s, actor, &app, NULL, &type, csr, timeoutMs, true, cert, &issuers, &n);
    UA_Array_delete(issuers, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return st;
}

/* ---- trust list ---- */

gds_status gds_server_get_trust_list(gds_server *s, const UA_NodeId *groupId,
                                     UA_TrustListDataType *out) {
    if(!s || !out)
        return GDS_EINVAL;
    UA_TrustListDataType_init(out);
    if(!group_ok(s, groupId)) {
        bool found = false; /* a plugin's group (A18) */
        gds_status st = gds_ptl_get(s, groupId, out, &found);
        return found ? st : GDS_ENOTFOUND;
    }
    UA_StatusCode r = gds_trustlist_data(s, (UA_UInt32)UA_TRUSTLISTMASKS_ALL, out);
    return r == UA_STATUSCODE_GOOD ? GDS_OK : gds_ua_status(r);
}
