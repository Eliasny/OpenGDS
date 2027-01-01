/* OpenGDS - the audit events of refused requests.
 *
 * OPC 10000-12 §7.9.3, §7.9.4 and §8.5.9 ask for the event of a
 * StartSigningRequest, StartNewKeyPairRequest or StartRequest also when the
 * call fails. With a registration rights hook set, refused
 * RegisterApplication, UpdateApplication and UnregisterApplication calls are
 * recorded here too, within the same limits. Anyone who can open a session
 * can make such a call, so what a caller without the right leaves in the log
 * is limited: per session and for the whole server, the arguments to
 * REFUSED_ARGS_MAX bytes. A call beyond a limit is only counted. The count
 * goes into the log with the next of these events, or as a record of its own
 * before any other record and when the server stops.
 *
 * One refused call makes the log grow by at most about 6 KiB: the
 * InputArguments (at most 4,096 bytes), a Message (under 256), a user name (at
 * most 64) and under 1,024 of types, field names, ids and the configured URIs
 * (ServerId, ResourceUri) of ordinary length: 5,440 together. The at most 6
 * arguments always fit the 4,096: one is replaced only if it takes more than
 * NOTE_SIZE, and what replaces it takes no more (gds_audit.c), so 6 * 350.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <openssl/evp.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/buf.h"
#include "gds_internal.h"
#include "common/banned.h"

/* The limits: so many refused requests at once, then so many a minute */
#define SESSION_BURST      10u
#define SESSION_PER_MINUTE 1u
#define SERVER_BURST       100u
#define SERVER_PER_MINUTE  10u
#define REFUSED_ARGS_MAX   4096u
#define COUNT_SEVERITY     500 /* that of the events of the Methods */

#define MINUTE (60 * UA_DATETIME_SEC)
#define SHA256_LEN ((size_t)32)
#define CERT_TEXT (sizeof("sha256:") + 2 * SHA256_LEN)
#define MSG_LEN 256

typedef struct {
    unsigned left;
    UA_DateTime at; /* the refill counts from here; 0: never used */
} bucket;

typedef struct {
    UA_NodeId session;
    bucket b;
} session_entry;

/* A leaf lock; any thread. */
struct gds_refused {
    pthread_mutex_t lock;
    gds_clock_fn now;
    bucket server;
    /* One per session that had a record. An entry whose bucket is full again
     * says nothing and is taken for another session: with the server's limit
     * no more than 200 are ever not full. */
    session_entry sessions[GDS_MAX_SESSIONS];
    unsigned long long leftOut; /* counted and not yet in the log */
};

struct gds_refused *gds_refused_new(void) {
    struct gds_refused *r = calloc(1, sizeof(*r));
    if(!r)
        return NULL;
    if(pthread_mutex_init(&r->lock, NULL) != 0) {
        free(r);
        return NULL;
    }
    r->now = UA_DateTime_nowMonotonic;
    return r;
}

void gds_refused_free(struct gds_refused *r) {
    if(!r)
        return;
    /* at the server's end: a STANDBY, or a failed write, left a count */
    if(r->leftOut > 0)
        fprintf(stderr, "opengds: refused requests that are not in the audit log: %llu\n",
                r->leftOut);
    for(size_t i = 0; i < GDS_MAX_SESSIONS; i++)
        UA_NodeId_clear(&r->sessions[i].session);
    pthread_mutex_destroy(&r->lock);
    free(r);
}

void gds_refused_audit_clock(gds_server *s, UA_DateTime (*nowMonotonic)(void)) {
    pthread_mutex_lock(&s->refused->lock);
    s->refused->now = nowMonotonic ? nowMonotonic : UA_DateTime_nowMonotonic;
    pthread_mutex_unlock(&s->refused->lock);
}

bool gds_cert_sha256_text(const UA_ByteString *der, char *out, size_t outLen) {
    uint8_t h[SHA256_LEN];
    unsigned int n = 0;
    if(!der || der->length == 0 || outLen < CERT_TEXT ||
       EVP_Digest(der->data, der->length, h, &n, EVP_sha256(), NULL) != 1 || n != SHA256_LEN)
        return false;
    size_t prefix = sizeof("sha256:") - 1;
    memcpy(out, "sha256:", sizeof("sha256:"));
    return gds_hex(h, n, out + prefix, outLen - prefix) == GDS_OK;
}

static void refill(bucket *b, UA_DateTime now, unsigned burst, unsigned perMinute) {
    UA_DateTime minutes = b->at ? (now - b->at) / MINUTE : burst;
    if(minutes < burst && b->left + (unsigned)minutes * perMinute < burst) {
        b->left += (unsigned)minutes * perMinute;
        b->at += minutes * MINUTE;
    } else {
        b->left = burst;
        b->at = now;
    }
}

/* The session's entry, or one that is free for it; NULL if there is none. */
static session_entry *entry_of(struct gds_refused *r, const UA_NodeId *sessionId,
                               UA_DateTime now) {
    session_entry *unused = NULL;
    for(size_t i = 0; i < GDS_MAX_SESSIONS; i++) {
        session_entry *e = &r->sessions[i];
        if(e->b.at)
            refill(&e->b, now, SESSION_BURST, SESSION_PER_MINUTE);
        if(e->b.at && UA_NodeId_equal(&e->session, sessionId))
            return e;
        if(!unused && (!e->b.at || e->b.left == SESSION_BURST))
            unused = e;
    }
    if(!unused)
        return NULL;
    UA_NodeId_clear(&unused->session);
    memset(&unused->b, 0, sizeof(unused->b));
    if(UA_NodeId_copy(sessionId, &unused->session) != UA_STATUSCODE_GOOD)
        return NULL;
    refill(&unused->b, now, SESSION_BURST, SESSION_PER_MINUTE);
    return unused;
}

/* May this session's refused request be recorded? Takes its place in both
 * limits. Under the lock. */
static bool allowed(struct gds_refused *r, const UA_NodeId *sessionId) {
    UA_DateTime now = r->now();
    refill(&r->server, now, SERVER_BURST, SERVER_PER_MINUTE);
    if(r->server.left == 0)
        return false;
    session_entry *e = entry_of(r, sessionId, now);
    if(!e || e->b.left == 0)
        return false;
    e->b.left--;
    r->server.left--;
    return true;
}

static void count(struct gds_refused *r, unsigned long long n) {
    pthread_mutex_lock(&r->lock);
    r->leftOut += n;
    pthread_mutex_unlock(&r->lock);
}

void gds_refused_audit_why(gds_server *s, const UA_NodeId *sessionId, const void *sessionContext,
                           UA_UInt32 eventType, UA_UInt32 method, unsigned gdsRole,
                           const gds_event_field *extra, size_t nExtra, const UA_Variant *args,
                           size_t nArgs, UA_StatusCode status, const char *why) {
    struct gds_refused *r = s->refused;
    /* a STANDBY's store is read-only */
    if(!gds_store_has_audit(s->store) || gds_server_role(s) == GDS_NODE_STANDBY)
        return;
    pthread_mutex_lock(&r->lock);
    bool record = allowed(r, sessionId);
    unsigned long long before = record ? r->leftOut : 0;
    if(record)
        r->leftOut = 0;
    pthread_mutex_unlock(&r->lock);
    if(!record) {
        count(r, 1);
        return;
    }
    const gds_session *ss = sessionContext;
    char cert[CERT_TEXT], left[96] = "", msg[MSG_LEN];
    bool hasCert = ss && gds_cert_sha256_text(&ss->clientCert, cert, sizeof(cert));
    if(before && gds_path(left, sizeof(left), "; %llu refused request%s before this one %s "
                          "not recorded", before, before == 1 ? "" : "s",
                          before == 1 ? "was" : "were") != GDS_OK)
        left[0] = '\0';
    if(gds_path(msg, sizeof(msg), "%s%s%s%s%s%s", UA_StatusCode_name(status),
                why ? "; " : "", why ? why : "",
                hasCert ? "; certificate " : "", hasCert ? cert : "", left) != GDS_OK)
        msg[0] = '\0';
    gds_status st = gds_method_audit_unflushed(s, gds_session_actor(sessionContext), eventType,
                                               method, gdsRole, extra, nExtra, args, nArgs,
                                               msg, REFUSED_ARGS_MAX);
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: audit of a refused request: %s\n", gds_status_name(st));
        count(r, before + 1);
    }
}

void gds_refused_audit(gds_server *s, const UA_NodeId *sessionId, const void *sessionContext,
                       UA_UInt32 eventType, UA_UInt32 method, unsigned gdsRole,
                       const gds_event_field *extra, size_t nExtra, const UA_Variant *args,
                       size_t nArgs, UA_StatusCode status) {
    gds_refused_audit_why(s, sessionId, sessionContext, eventType, method, gdsRole, extra, nExtra,
                          args, nArgs, status, NULL);
}

/* The count as a record of its own, for SecurityAdmin. It stands for calls of
 * any of the three request Methods, and with a registration rights hook of the
 * Directory's three too, so it is a plain AuditEventType. The NodeSet marks
 * that type abstract, as it does AuditUpdateMethodEventType, which OpenGDS
 * raises for a failed revocation; no clause of OPC 10000-12 forbids it. */
void gds_refused_flush(gds_server *s) {
    struct gds_refused *r = s->refused;
    if(!r || gds_server_role(s) == GDS_NODE_STANDBY)
        return; /* a STANDBY's store is read-only: the count waits */
    pthread_mutex_lock(&r->lock);
    unsigned long long n = r->leftOut;
    r->leftOut = 0;
    pthread_mutex_unlock(&r->lock);
    if(n == 0)
        return;
    char msg[MSG_LEN];
    if(gds_path(msg, sizeof(msg), "%llu refused request%s not recorded", n,
                n == 1 ? " was" : "s were") != GDS_OK)
        msg[0] = '\0';
    UA_NodeId admin = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    gds_audit_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.abi_major = GDS_PLUGIN_ABI_MAJOR;
    ev.abi_minor = GDS_PLUGIN_ABI_MINOR;
    ev.struct_size = sizeof(ev);
    ev.eventType = UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITEVENTTYPE);
    ev.severity = COUNT_SEVERITY;
    ev.message = msg;
    ev.visibleTo = &admin;
    ev.visibleToSize = 1;
    gds_status st = gds_audit_write(s, NULL, &ev, 0);
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: audit of %llu refused requests: %s\n", n, gds_status_name(st));
        count(r, n);
    }
}
