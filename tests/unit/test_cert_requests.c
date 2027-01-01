/* OpenGDS unit test: the certificate Methods answer what OPC 10000-12 §7.9
 * says, and the audit log has what happened.
 *
 * StartSigningRequest judges a request when it arrives (§7.9.3): exactly
 * the record's ApplicationUri in the CSR (Bad_CertificateUriInvalid), a key
 * the CertificateType allows (Bad_NotSupported), nothing stored otherwise.
 * FinishRequest (§7.9.5): Bad_NotFound for the application,
 * Bad_InvalidArgument for the request, Bad_RequestNotAllowed for a refused
 * one, a key pair once, and only over the certificate that started it.
 * GetCertificateStatus (§7.9.10): TRUE for a group the application is not
 * in and when the newest certificate is revoked. GetCertificateGroups
 * (§7.9.7): not for a DiscoveryAdmin. A request the signer refuses, a
 * revocation that fails, a key lost after signing and a call with oversized
 * arguments leave the record they should. A certificate stored while its application is being
 * unregistered is revoked too (§6.5.8). Each request that still waits when
 * its application is unregistered has its "rejected" event (§7.9.12).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sqlite3.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:requests"
#define APP_URI TEST_URI ":app"
#define OTHER_URI TEST_URI ":other"
#define PLUGIN_NS "urn:opengds:test:requests:plugin"
#define RSA_TYPE UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE
#define P256_TYPE UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE
#define BP256_TYPE UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE
#define BP384_TYPE UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE
#define ED25519_TYPE UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE
#define ED448_TYPE UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE

/* The directories of the CAs that are made where theirs is there */
static const char *const moreDirs[] = {"brainpoolP256r1", "brainpoolP384r1", "curve25519",
                                       "curve448"};

static gds_session admin, discovery, approver;

/* ---- a CA that can refuse, wait and count ---- */

#define MAX_SERIALS 64

typedef struct {
    gds_buf s[MAX_SERIALS];
    size_t n;
} serials;

/* The OpenSSL CA behind a gate. */
typedef struct {
    gds_ca *inner;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    gds_status answer; /* sign_csr's; GDS_OK: it signs */
    bool hold;         /* sign_csr waits until this is false */
    bool waiting;      /* it does */
    serials issued, revoked;
    /* revoke lets the waiting sign_csr go and returns only when this
     * request is Issued: a certificate stored while UnregisterApplication
     * revokes the ones it knew */
    gds_server *raceServer;
    UA_Guid raceRequest;
} gate;

static gate g;

static void remember(serials *l, const gds_buf *serial) {
    if(l->n < MAX_SERIALS && gds_buf_dup(serial->data, serial->len, &l->s[l->n]) == GDS_OK)
        l->n++;
}

static bool among(const serials *l, const gds_buf *serial) {
    for(size_t i = 0; i < l->n; i++)
        if(l->s[i].len == serial->len && memcmp(l->s[i].data, serial->data, serial->len) == 0)
            return true;
    return false;
}

static void serials_clear(serials *l) {
    for(size_t i = 0; i < l->n; i++)
        gds_buf_free(&l->s[i]);
    l->n = 0;
}

static gds_status g_sign(void *ctx, const gds_ca_subject *subj, const gds_buf *csr,
                         gds_ca_issued *out) {
    (void)ctx;
    pthread_mutex_lock(&g.lock);
    while(g.hold) {
        g.waiting = true;
        pthread_cond_broadcast(&g.cond);
        pthread_cond_wait(&g.cond, &g.lock);
    }
    g.waiting = false;
    gds_status r = g.answer;
    pthread_mutex_unlock(&g.lock);
    if(r == GDS_OK)
        r = gds_ca_sign_csr(g.inner, subj, csr, out);
    if(r == GDS_OK) {
        pthread_mutex_lock(&g.lock);
        remember(&g.issued, &out->serial);
        pthread_mutex_unlock(&g.lock);
    }
    return r;
}

static void set_gate(gds_status answer, bool hold) {
    pthread_mutex_lock(&g.lock);
    g.answer = answer;
    g.hold = hold;
    pthread_cond_broadcast(&g.cond);
    pthread_mutex_unlock(&g.lock);
}

/* The worker is inside sign_csr (up to 20 s). */
static bool wait_held(void) {
    bool in = false;
    for(int i = 0; i < 1000 && !in; i++) {
        pthread_mutex_lock(&g.lock);
        in = g.waiting;
        pthread_mutex_unlock(&g.lock);
        if(!in)
            usleep(20000);
    }
    return in;
}

/* The stored state of a request, up to 20 s until it is `want` */
static bool wait_state(gds_server *s, const UA_Guid *id, gds_req_state want) {
    for(int i = 0; i < 1000; i++) {
        gds_request q;
        gds_lock(s);
        gds_status st = gds_store_req_get(s->store, id, &q);
        gds_unlock(s);
        gds_req_state got = q.state;
        gds_request_clear(&q);
        if(st == GDS_OK && got == want)
            return true;
        usleep(20000);
    }
    return false;
}

static gds_status g_revoke_issuer(void *ctx, gds_ca_issuer issuer, const gds_buf *serial) {
    (void)ctx;
    if(g.raceServer) {
        gds_server *s = g.raceServer;
        g.raceServer = NULL;
        set_gate(GDS_OK, false);
        CHECK(wait_state(s, &g.raceRequest, GDS_REQ_ISSUED));
    }
    pthread_mutex_lock(&g.lock);
    remember(&g.revoked, serial);
    pthread_mutex_unlock(&g.lock);
    return gds_ca_revoke_issuer(g.inner, issuer, serial);
}

static gds_status g_revoke(void *ctx, const gds_buf *serial) {
    return g_revoke_issuer(ctx, GDS_CA_ISSUER_RSA, serial);
}
static gds_status g_ca_cert(void *ctx, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_ca_cert(g.inner, out);
}
static gds_status g_crl(void *ctx, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_crl(g.inner, out);
}
static gds_status g_issuer_cert(void *ctx, gds_ca_issuer issuer, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_issuer_cert(g.inner, issuer, out);
}
static gds_status g_issuer_crl(void *ctx, gds_ca_issuer issuer, gds_buf *out) {
    (void)ctx;
    return gds_ca_get_issuer_crl(g.inner, issuer, out);
}
static void g_destroy(void *ctx) {
    (void)ctx;
}

static gds_status gate_open(gds_ca *inner, gds_ca **out) {
    static gds_ca_backend b;
    b.abiVersion = GDS_CA_ABI_VERSION;
    b.sign_csr = g_sign;
    b.get_ca_cert = g_ca_cert;
    b.get_crl = g_crl;
    b.destroy = g_destroy;
    b.revoke = g_revoke;
    b.get_issuer_cert = g_issuer_cert;
    b.get_issuer_crl = g_issuer_crl;
    b.revoke_issuer = g_revoke_issuer;
    g.inner = inner;
    CHECK(pthread_mutex_init(&g.lock, NULL) == 0 && pthread_cond_init(&g.cond, NULL) == 0);
    return gds_ca_wrap(&b, &g, out);
}

/* ---- calls ---- */

static UA_CallMethodResult call_as(gds_server *s, gds_session *as, UA_UInt32 method, UA_Variant *in,
                                   size_t n) {
    UA_Server_setAdminSessionContext(gds_server_ua(s), as);
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY);
    req.methodId = UA_NODEID_NUMERIC(s->ns, method);
    req.inputArguments = in;
    req.inputArgumentsSize = n;
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(s), &req);
    UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
    return res;
}

static UA_StatusCode call_status(gds_server *s, gds_session *as, UA_UInt32 method, UA_Variant *in,
                                 size_t n) {
    UA_CallMethodResult res = call_as(s, as, method, in, n);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* The result code, and the NodeId a Method returned. */
static UA_StatusCode call_id(gds_server *s, gds_session *as, UA_UInt32 method, UA_Variant *in,
                             size_t n, UA_NodeId *id) {
    UA_CallMethodResult res = call_as(s, as, method, in, n);
    UA_StatusCode r = res.statusCode;
    UA_NodeId_init(id);
    if(r == UA_STATUSCODE_GOOD &&
       !(res.outputArgumentsSize == 1 &&
         UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_NODEID]) &&
         UA_NodeId_copy(res.outputArguments[0].data, id) == UA_STATUSCODE_GOOD))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_CallMethodResult_clear(&res);
    return r;
}

static bool register_app(gds_server *s, const char *uri, UA_NodeId *appId) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Requests app");
    UA_String disc = UA_STRING("opc.tcp://localhost:4840");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    return CHECK_EQ_INT(call_id(s, &admin, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1, appId),
                        UA_STATUSCODE_GOOD);
}

static UA_StatusCode unregister(gds_server *s, const UA_NodeId *appId) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    return call_status(s, &admin, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, 1);
}

/* StartSigningRequest with these bytes as the CertificateRequest */
static UA_StatusCode start_raw(gds_server *s, gds_session *as, const UA_NodeId *appId,
                               UA_UInt32 certType, const gds_buf *csr, UA_NodeId *reqId) {
    UA_NodeId group = UA_NODEID_NULL, type = UA_NODEID_NUMERIC(0, certType);
    UA_ByteString b = {csr->len, csr->data};
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &b, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return call_id(s, as, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4, reqId);
}

/* StartSigningRequest of the application uri for a new RSA key */
static UA_StatusCode start(gds_server *s, gds_session *as, const UA_NodeId *appId, const char *uri,
                           UA_NodeId *reqId) {
    gds_buf csr = {0};
    UA_NodeId_init(reqId);
    if(!CHECK(csr_rsa(uri, &csr) == GDS_OK))
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_StatusCode r = start_raw(s, as, appId, RSA_TYPE, &csr, reqId);
    gds_buf_free(&csr);
    return r;
}

/* StartNewKeyPairRequest (PEM, no password) with these DomainNames */
static UA_StatusCode start_key_pair(gds_server *s, gds_session *as, const UA_NodeId *appId,
                                    UA_String *domains, size_t n, UA_NodeId *reqId) {
    UA_NodeId null = UA_NODEID_NULL;
    UA_String subject = UA_STRING_NULL, format = UA_STRING("PEM"), password = UA_STRING_NULL;
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[4], domains, n, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[5], &format, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[6], &password, &UA_TYPES[UA_TYPES_STRING]);
    return call_id(s, as, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, in, 7, reqId);
}

static UA_ByteString lastIssuer; /* IssuerCertificates[0] of the newest Good one */

/* FinishRequest: its code; the certificate in *cert, whether a key came in
 * *key (each NULL: not wanted). */
static UA_StatusCode finish(gds_server *s, gds_session *as, const UA_NodeId *appId,
                            const UA_NodeId *reqId, UA_ByteString *cert, bool *key) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)reqId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call_as(s, as, UA_GDSID_DIRECTORY_FINISHREQUEST, in, 2);
    UA_StatusCode r = res.statusCode;
    if(r == UA_STATUSCODE_GOOD &&
       CHECK(res.outputArgumentsSize == 3 &&
             UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_BYTESTRING]) &&
             UA_Variant_hasScalarType(&res.outputArguments[1], &UA_TYPES[UA_TYPES_BYTESTRING]))) {
        const UA_ByteString *c = res.outputArguments[0].data, *k = res.outputArguments[1].data;
        CHECK(c->length > 0);
        if(cert)
            CHECK(UA_ByteString_copy(c, cert) == UA_STATUSCODE_GOOD);
        const UA_Variant *i = &res.outputArguments[2];
        UA_ByteString_clear(&lastIssuer);
        if(CHECK(UA_Variant_hasArrayType(i, &UA_TYPES[UA_TYPES_BYTESTRING]) &&
                 i->arrayLength == 1))
            CHECK(UA_ByteString_copy(i->data, &lastIssuer) == UA_STATUSCODE_GOOD);
        if(key)
            *key = k->length > 0;
    }
    UA_CallMethodResult_clear(&res);
    return r;
}

/* FinishRequest until it stops answering Bad_NothingToDo (up to 20 s) */
static UA_StatusCode finish_wait(gds_server *s, gds_session *as, const UA_NodeId *appId,
                                 const UA_NodeId *reqId, UA_ByteString *cert, bool *key) {
    UA_StatusCode r = UA_STATUSCODE_BADNOTHINGTODO;
    for(int i = 0; i < 1000 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        r = finish(s, as, appId, reqId, cert, key);
        if(r == UA_STATUSCODE_BADNOTHINGTODO)
            usleep(20000);
    }
    return r;
}

static bool issue(gds_server *s, const UA_NodeId *appId, const char *uri, UA_ByteString *cert) {
    UA_NodeId req;
    return CHECK_EQ_INT(start(s, &admin, appId, uri, &req), UA_STATUSCODE_GOOD) &&
           CHECK_EQ_INT(finish_wait(s, &admin, appId, &req, cert, NULL), UA_STATUSCODE_GOOD);
}

static UA_StatusCode revoke_cert(gds_server *s, const UA_NodeId *appId, const UA_ByteString *cert) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return call_status(s, &admin, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, in, 2);
}

/* GetCertificateStatus: its code, and UpdateRequired in *update */
static UA_StatusCode status(gds_server *s, const UA_NodeId *appId, UA_NodeId group,
                            UA_Boolean *update) {
    UA_NodeId type = UA_NODEID_NULL;
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call_as(s, &admin, UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, in, 3);
    UA_StatusCode r = res.statusCode;
    if(r == UA_STATUSCODE_GOOD &&
       CHECK(res.outputArgumentsSize == 1 &&
             UA_Variant_hasScalarType(&res.outputArguments[0], &UA_TYPES[UA_TYPES_BOOLEAN])))
        *update = *(UA_Boolean *)res.outputArguments[0].data;
    UA_CallMethodResult_clear(&res);
    return r;
}

static bool update_required(gds_server *s, const UA_NodeId *appId, UA_NodeId group) {
    UA_Boolean update = false;
    CHECK_EQ_INT(status(s, appId, group, &update), UA_STATUSCODE_GOOD);
    return update;
}

/* ---- the store and the audit log ---- */

static bool count_request(void *ctx, const gds_request *r) {
    (void)r;
    (*(int *)ctx)++;
    return true;
}

static int stored_requests(gds_server *s) {
    int n = 0;
    gds_lock(s);
    for(int st = GDS_REQ_RECEIVED; st <= GDS_REQ_PENDING; st++)
        CHECK(gds_store_req_scan(s->store, (gds_req_state)st, count_request, &n) == GDS_OK);
    gds_unlock(s);
    return n;
}

#define MAX_RECORDS 72

typedef struct {
    UA_UInt32 type;   /* the event type's numeric id (namespace 0 or GDS) */
    UA_UInt32 method; /* MethodId */
    bool ok;
    char user[64], message[160], note[320]; /* note: of the shortened argument */
    UA_Guid app;                           /* InputArguments 1 to 3, if NodeIds */
    UA_UInt32 group, certType;
    size_t nArgs;
} record;

typedef struct {
    int64_t last; /* seq of the newest row */
    size_t n;
    record r[MAX_RECORDS];
} records;

static void text(const UA_String *t, char *out, size_t len) {
    size_t n = t->length < len - 1 ? t->length : len - 1;
    if(n)
        memcpy(out, t->data, n);
    out[n] = '\0';
}

/* An argument that starts with "[shortened" */
static void find_note(const UA_Variant *args, record *o) {
    const UA_Variant *a = args->data;
    for(size_t i = 0; i < args->arrayLength; i++) {
        if(!UA_Variant_hasScalarType(&a[i], &UA_TYPES[UA_TYPES_STRING]))
            continue;
        const UA_String *t = a[i].data;
        if(t->length > 10 && memcmp(t->data, "[shortened", 10) == 0)
            text(t, o->note, sizeof(o->note));
    }
}

/* ApplicationId, CertificateGroupId and CertificateTypeId */
static void request_args(const UA_Variant *args, record *o) {
    const UA_Variant *a = args->data;
    o->nArgs = args->arrayLength;
    for(size_t i = 0; i < args->arrayLength && i < 3; i++) {
        if(!UA_Variant_hasScalarType(&a[i], &UA_TYPES[UA_TYPES_NODEID]))
            return;
        const UA_NodeId *n = a[i].data;
        if(i == 0 && n->identifierType == UA_NODEIDTYPE_GUID)
            o->app = n->identifier.guid;
        else if(i == 1)
            o->group = n->identifier.numeric;
        else if(i == 2)
            o->certType = n->identifier.numeric;
    }
}

/* The body as gds_audit.c writes it (Variant[9]) */
static bool collect(void *ctx, const gds_audit_row *row) {
    records *l = ctx;
    l->last = row->seq;
    UA_Variant v;
    UA_ByteString b = {row->body.len, row->body.data};
    if(l->n == MAX_RECORDS ||
       !CHECK(UA_decodeBinary(&b, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) == UA_STATUSCODE_GOOD))
        return true;
    const UA_Variant *it = v.data;
    record *o = &l->r[l->n++];
    memset(o, 0, sizeof(*o));
    o->type = ((const UA_ExpandedNodeId *)it[0].data)->nodeId.identifier.numeric;
    text(it[3].data, o->message, sizeof(o->message));
    o->ok = *(const UA_Boolean *)it[4].data;
    text(it[6].data, o->user, sizeof(o->user));
    const UA_Variant *values = it[8].data; /* MethodId, InputArguments first */
    if(it[8].arrayLength >= 2 && UA_Variant_hasScalarType(&values[0], &UA_TYPES[UA_TYPES_NODEID])) {
        o->method = ((const UA_NodeId *)values[0].data)->identifier.numeric;
        find_note(&values[1], o);
        request_args(&values[1], o);
    }
    UA_Variant_clear(&v);
    return true;
}

static records records_since(gds_server *s, int64_t seq) {
    records l;
    memset(&l, 0, sizeof(l));
    l.last = seq;
    gds_lock(s);
    CHECK(gds_store_audit_scan(s->store, seq + 1, collect, &l) == GDS_OK);
    gds_unlock(s);
    return l;
}

static int64_t newest_record(gds_server *s) {
    return records_since(s, 0).last;
}

/* The records of one kind since seq: how many; the last one in *out */
static int count_records(gds_server *s, int64_t seq, UA_UInt32 type, bool ok, record *out) {
    records l = records_since(s, seq);
    int n = 0;
    for(size_t i = 0; i < l.n; i++)
        if(l.r[i].type == type && l.r[i].ok == ok) {
            n++;
            if(out)
                *out = l.r[i];
        }
    return n;
}

#define REQUESTED UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE
#define DELIVERED UA_GDSID_CERTIFICATEDELIVEREDAUDITEVENTTYPE
#define REVOKED UA_GDSID_CERTIFICATEREVOKEDAUDITEVENTTYPE

/* The event of a rejected request follows the stored state at once: 5 s at
 * most, and none is a failed CHECK. */
static void wait_rejected(gds_server *s, int64_t seq) {
    int n = 0;
    for(int k = 0; k < 250 && n == 0; k++) {
        n = count_records(s, seq, REQUESTED, false, NULL);
        if(n == 0)
            usleep(20000);
    }
    CHECK(n > 0);
}

/* ---- StartSigningRequest ---- */

/* Refused with `want`: nothing stored, one record that says so. */
static void refused(gds_server *s, const UA_NodeId *appId, UA_UInt32 type, const gds_buf *csr,
                    UA_StatusCode want) {
    int before = stored_requests(s);
    int64_t seq = newest_record(s);
    UA_NodeId req;
    CHECK_EQ_INT(start_raw(s, &admin, appId, type, csr, &req), want);
    CHECK_EQ_INT(stored_requests(s), before);
    record r;
    memset(&r, 0, sizeof(r));
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, true, NULL), 0);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(strcmp(r.message, UA_StatusCode_name(want)) == 0 && strcmp(r.user, "admin") == 0 &&
          r.method == UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST);
}

/* A CSR with two subjectAltName extensions, the first with the right URI */
static gds_status csr_two_sans(EVP_PKEY *key, gds_buf *out) {
    X509_REQ *req = X509_REQ_new();
    X509_EXTENSION *a = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, "URI:" APP_URI);
    X509_EXTENSION *b = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, "URI:" OTHER_URI);
    STACK_OF(X509_EXTENSION) *exts = NULL;
    gds_status r = GDS_ECRYPTO;
    if(req && a && b && X509v3_add_ext(&exts, a, -1) && X509v3_add_ext(&exts, b, -1) &&
       X509_REQ_add_extensions(req, exts) == 1 && X509_REQ_set_pubkey(req, key) == 1 &&
       X509_REQ_sign(req, key, EVP_sha256()) > 0) {
        unsigned char *der = NULL;
        int len = i2d_X509_REQ(req, &der);
        r = len > 0 ? gds_buf_dup(der, (size_t)len, out) : GDS_ECRYPTO;
        OPENSSL_free(der);
    }
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_EXTENSION_free(a);
    X509_EXTENSION_free(b);
    X509_REQ_free(req);
    return r;
}

static void test_uri(gds_server *s, const UA_NodeId *app) {
    static const char *const bad[] = {
        NULL,                               /* no extension request */
        "DNS:localhost",                    /* no URI */
        "URI:" OTHER_URI,                   /* another application's */
        "URI:" APP_URI "/",                 /* a byte more */
        "URI:" TEST_URI ":APP",             /* another case */
        "URI:" APP_URI ",URI:" OTHER_URI,   /* more than one */
        "URI:" OTHER_URI ",URI:" APP_URI,
        "URI:" APP_URI ",URI:" APP_URI,
    };
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    gds_buf csr = {0};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(bad); i++) {
        CHECK(csr_make(key, bad[i], &csr) == GDS_OK);
        refused(s, app, RSA_TYPE, &csr, UA_STATUSCODE_BADCERTIFICATEURIINVALID);
        gds_buf_free(&csr);
    }
    CHECK(csr_two_sans(key, &csr) == GDS_OK);
    refused(s, app, RSA_TYPE, &csr, UA_STATUSCODE_BADCERTIFICATEURIINVALID);
    gds_buf_free(&csr);
    /* the right one, between other names */
    UA_NodeId req;
    int64_t seq = newest_record(s);
    CHECK(csr_make(key, "DNS:a.example,URI:" APP_URI ",IP:127.0.0.1", &csr) == GDS_OK);
    CHECK_EQ_INT(start_raw(s, &admin, app, RSA_TYPE, &csr, &req), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(finish_wait(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_GOOD);
    record r;
    memset(&r, 0, sizeof(r));
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, true, &r), 1);
    CHECK(strcmp(r.message, "request accepted") == 0);
    gds_buf_free(&csr);
    EVP_PKEY_free(key);
}

typedef struct {
    const char *alg;
    size_t bits;       /* RSA */
    const char *curve; /* EC */
    UA_UInt32 type;
    UA_StatusCode want;
} key_case;

static EVP_PKEY *make_key(const key_case *c) {
    if(c->bits)
        return EVP_PKEY_Q_keygen(NULL, NULL, c->alg, c->bits);
    return c->curve ? EVP_PKEY_Q_keygen(NULL, NULL, c->alg, c->curve)
                    : EVP_PKEY_Q_keygen(NULL, NULL, c->alg);
}

/* The certificate is signed with the key of certType's CA, and that CA is
 * the issuer the last FinishRequest named. */
static void from_ca_of(const UA_ByteString *cert, UA_UInt32 certType) {
    gds_ca_issuer i = GDS_CA_ISSUER_RSA;
    gds_buf der = {0};
    CHECK(gds_ca_issuer_of(certType, &i) &&
          gds_ca_get_issuer_cert(g.inner, i, &der) == GDS_OK);
    const unsigned char *p = cert->data, *q = der.data;
    X509 *x = cert->length ? d2i_X509(NULL, &p, (long)cert->length) : NULL;
    X509 *ca = der.len ? d2i_X509(NULL, &q, (long)der.len) : NULL;
    CHECK(x && ca && X509_verify(x, X509_get0_pubkey(ca)) == 1);
    CHECK(der.len > 0 && lastIssuer.length == der.len &&
          memcmp(lastIssuer.data, der.data, der.len) == 0);
    X509_free(x);
    X509_free(ca);
    gds_buf_free(&der);
}

/* §7.9.3 Bad_NotSupported: "public algorithm or public key size"; the sizes
 * are §7.8.4.9's, the curves §7.8.4.11's to §7.8.4.16's. */
static void test_key(gds_server *s, const UA_NodeId *app) {
    static const key_case c[] = {
        {"RSA", 1024, NULL, RSA_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"RSA", 2560, NULL, RSA_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "P-256", RSA_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"ED25519", 0, NULL, RSA_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"RSA", 2048, NULL, P256_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "P-384", P256_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "P-256", P256_TYPE, UA_STATUSCODE_GOOD},
        {"EC", 0, "brainpoolP256r1", P256_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "P-256", BP256_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "brainpoolP384r1", BP256_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "brainpoolP256r1", BP256_TYPE, UA_STATUSCODE_GOOD},
        {"EC", 0, "P-384", BP384_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"EC", 0, "brainpoolP384r1", BP384_TYPE, UA_STATUSCODE_GOOD},
        {"ED448", 0, NULL, ED25519_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"ED25519", 0, NULL, ED25519_TYPE, UA_STATUSCODE_GOOD},
        {"ED25519", 0, NULL, ED448_TYPE, UA_STATUSCODE_BADNOTSUPPORTED},
        {"ED448", 0, NULL, ED448_TYPE, UA_STATUSCODE_GOOD},
        {"RSA", 3072, NULL, RSA_TYPE, UA_STATUSCODE_GOOD},
    };
    gds_buf csr = {0};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(c); i++) {
        EVP_PKEY *key = make_key(&c[i]);
        CHECK(csr_make(key, "URI:" APP_URI, &csr) == GDS_OK);
        EVP_PKEY_free(key);
        if(c[i].want != UA_STATUSCODE_GOOD) {
            refused(s, app, c[i].type, &csr, c[i].want);
        } else {
            UA_NodeId req;
            UA_ByteString cert = UA_BYTESTRING_NULL;
            CHECK_EQ_INT(start_raw(s, &admin, app, c[i].type, &csr, &req), UA_STATUSCODE_GOOD);
            CHECK_EQ_INT(finish_wait(s, &admin, app, &req, &cert, NULL), UA_STATUSCODE_GOOD);
            from_ca_of(&cert, c[i].type);
            UA_ByteString_clear(&cert);
        }
        gds_buf_free(&csr);
    }
    /* no valid request: a broken signature, trailing bytes, no DER */
    CHECK(csr_rsa(APP_URI, &csr) == GDS_OK && csr.len > 8);
    csr.data[csr.len - 3] ^= 0x55u;
    refused(s, app, RSA_TYPE, &csr, UA_STATUSCODE_BADINVALIDARGUMENT);
    csr.data[csr.len - 3] ^= 0x55u;
    CHECK(gds_buf_append(&csr, "x", 1, csr.len + 1) == GDS_OK);
    refused(s, app, RSA_TYPE, &csr, UA_STATUSCODE_BADINVALIDARGUMENT);
    csr.len = 5;
    refused(s, app, RSA_TYPE, &csr, UA_STATUSCODE_BADINVALIDARGUMENT);
    gds_buf_free(&csr);
}

/* ---- FinishRequest ---- */

static void test_finish_ids(gds_server *s, const UA_NodeId *app, const UA_NodeId *other) {
    UA_NodeId req;
    if(!CHECK_EQ_INT(start(s, &admin, app, APP_URI, &req), UA_STATUSCODE_GOOD))
        return;
    CHECK_EQ_INT(finish_wait(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_GOOD);
    UA_Guid gid;
    CHECK(gds_guid_random(&gid) == GDS_OK);
    UA_NodeId unknown = UA_NODEID_GUID(s->ns, gid), notOurs = UA_NODEID_NUMERIC(0, 2253);
    /* the ApplicationId */
    CHECK_EQ_INT(finish(s, &admin, &unknown, &req, NULL, NULL), UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(finish(s, &admin, &notOurs, &req, NULL, NULL), UA_STATUSCODE_BADNOTFOUND);
    /* the RequestId */
    CHECK_EQ_INT(finish(s, &admin, app, &unknown, NULL, NULL), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(finish(s, &admin, app, &notOurs, NULL, NULL), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(finish(s, &admin, other, &req, NULL, NULL), UA_STATUSCODE_BADINVALIDARGUMENT);
    /* a signed request may be fetched again: its client lost the answer */
    CHECK_EQ_INT(finish(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_GOOD);
}

/* The signer refuses a request that was accepted: FinishRequest says so
 * (§7.9.5 Bad_RequestNotAllowed), and the event is raised then (§7.9.12). */
static void test_signer_refuses(gds_server *s, const UA_NodeId *app) {
    static const gds_status why[] = {GDS_EINVAL, GDS_EUNSUPPORTED, GDS_ESTATE};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(why); i++) {
        int64_t seq = newest_record(s);
        UA_NodeId req;
        set_gate(why[i], false);
        CHECK_EQ_INT(start(s, &admin, app, APP_URI, &req), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(finish_wait(s, &admin, app, &req, NULL, NULL),
                     UA_STATUSCODE_BADREQUESTNOTALLOWED);
        set_gate(GDS_OK, false);
        wait_rejected(s, seq);
        record r;
        memset(&r, 0, sizeof(r));
        CHECK_EQ_INT(count_records(s, seq, REQUESTED, true, NULL), 1);
        CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
        CHECK(r.user[0] == '\0' && r.method == UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST);
        CHECK(strncmp(r.message, "rejected: ", 10) == 0 &&
              strstr(r.message, gds_status_name(why[i])) != NULL);
        CHECK_EQ_INT(count_records(s, seq, DELIVERED, true, NULL), 0);
    }
}

/* A request made in process (gds_server_sign_request): one event says that
 * the signer refused it, the caller's while it waits, else the worker's. */
static void test_signer_refuses_in_process(gds_server *s, const UA_NodeId *app) {
    gds_buf csr = {0};
    if(!CHECK(csr_rsa(APP_URI, &csr) == GDS_OK))
        return;
    static const struct {
        uint32_t timeoutMs;
        gds_status want;
        const char *user;
    } c[] = {{30000, GDS_EDENIED, "embedder-test"}, {0, GDS_EREMOTE, ""}};
    UA_ByteString req = {csr.len, csr.data};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(c); i++) {
        int64_t seq = newest_record(s);
        UA_ByteString cert = UA_BYTESTRING_NULL, *issuers = NULL;
        size_t n = 0;
        /* the second time the CA still holds the request when the caller
         * gives up */
        set_gate(GDS_EINVAL, c[i].timeoutMs == 0);
        CHECK_EQ_INT(gds_server_sign_request(s, "embedder-test", app, NULL, NULL, &req,
                                             c[i].timeoutMs, &cert, &issuers, &n),
                     c[i].want);
        set_gate(GDS_EINVAL, false);
        wait_rejected(s, seq);
        usleep(200000); /* a second event would have been written by now */
        record r;
        memset(&r, 0, sizeof(r));
        CHECK_EQ_INT(count_records(s, seq, REQUESTED, true, NULL), 1);
        CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
        CHECK(strcmp(r.user, c[i].user) == 0);
        set_gate(GDS_OK, false);
    }
    gds_buf_free(&csr);
}

/* A key pair whose format and password were lost with the process, and a
 * request whose application was held back after it was accepted (A13) */
static void test_rejected_later(gds_server *s, const UA_NodeId *app) {
    gds_request q;
    memset(&q, 0, sizeof(q));
    CHECK(gds_guid_random(&q.id) == GDS_OK);
    q.appId = app->identifier.guid;
    q.groupId = UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP;
    q.certType = RSA_TYPE;
    q.state = GDS_REQ_RECEIVED;
    int64_t seq = newest_record(s);
    gds_lock(s);
    CHECK(gds_store_req_insert(s->store, &q) == GDS_OK);
    gds_unlock(s);
    gds_worker_kick(s);
    UA_NodeId req = UA_NODEID_GUID(s->ns, q.id);
    CHECK_EQ_INT(finish_wait(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    wait_rejected(s, seq);
    record r;
    memset(&r, 0, sizeof(r));
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(r.method == UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST && strstr(r.message, "restart"));

    UA_NodeId first, second;
    set_gate(GDS_OK, true);
    CHECK_EQ_INT(start(s, &admin, app, APP_URI, &first), UA_STATUSCODE_GOOD);
    CHECK(wait_held()); /* the worker signs the first; the second waits */
    CHECK_EQ_INT(start(s, &admin, app, APP_URI, &second), UA_STATUSCODE_GOOD);
    seq = newest_record(s);
    CHECK(gds_server_set_issuance_allowed(s, app, false) == GDS_OK);
    set_gate(GDS_OK, false);
    CHECK_EQ_INT(finish_wait(s, &admin, app, &second, NULL, NULL),
                 UA_STATUSCODE_BADREQUESTNOTALLOWED);
    wait_rejected(s, seq);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(strstr(r.message, "held back") != NULL);
    CHECK(gds_server_set_issuance_allowed(s, app, true) == GDS_OK);
    CHECK_EQ_INT(finish_wait(s, &admin, app, &first, NULL, NULL), UA_STATUSCODE_GOOD);
}

/* A key pair is handed over once; then the client starts again (§7.9.5). */
static void test_key_pair_once(gds_server *s, const UA_NodeId *app) {
    UA_NodeId req;
    UA_ByteString cert = UA_BYTESTRING_NULL;
    bool key = false;
    int64_t seq = newest_record(s);
    if(!CHECK_EQ_INT(start_key_pair(s, &admin, app, NULL, 0, &req), UA_STATUSCODE_GOOD))
        return;
    CHECK_EQ_INT(finish_wait(s, &admin, app, &req, &cert, &key), UA_STATUSCODE_GOOD);
    CHECK(key && cert.length > 0);
    CHECK_EQ_INT(count_records(s, seq, DELIVERED, true, NULL), 1);
    CHECK_EQ_INT(finish(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(count_records(s, seq, DELIVERED, true, NULL), 1);
    UA_ByteString_clear(&cert);
}

/* A signed key pair whose private key is not there any more when it is
 * fetched (a restart, a switchover): rejected then, one event */
static void test_key_lost(gds_server *s, const UA_NodeId *app) {
    UA_NodeId req;
    int64_t seq = newest_record(s);
    if(!CHECK_EQ_INT(start_key_pair(s, &admin, app, NULL, 0, &req), UA_STATUSCODE_GOOD) ||
       !CHECK(wait_state(s, &req.identifier.guid, GDS_REQ_ISSUED)))
        return;
    gds_lock(s);
    gds_kp_drop(s, &req.identifier.guid);
    gds_unlock(s);
    CHECK_EQ_INT(finish(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    record r;
    memset(&r, 0, sizeof(r));
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(r.user[0] == '\0' && r.method == UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST &&
          strcmp(r.message, "rejected: the private key was lost after signing") == 0);
    CHECK_EQ_INT(finish(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, NULL), 1);
    CHECK_EQ_INT(count_records(s, seq, DELIVERED, true, NULL), 0);
}

/* §7.9.5: "the Client Certificate shall be the same as the one used to call
 * StartSigningRequest or StartNewKeyPairRequest". */
static void test_same_certificate(gds_server *s, const UA_NodeId *app) {
    static UA_Byte certA[] = "certificate A", certB[] = "certificate B";
    gds_session own, renewed, none, otherAdmin;
    memset(&own, 0, sizeof(own));
    own.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    own.clientAppUri = UA_STRING(APP_URI);
    own.clientCert = (UA_ByteString){sizeof(certA) - 1, certA};
    renewed = own; /* the same application with another certificate */
    renewed.clientCert = (UA_ByteString){sizeof(certB) - 1, certB};
    none = own; /* no certificate at all */
    none.clientCert = UA_BYTESTRING_NULL;
    otherAdmin = admin; /* also an administrator finishes only what it started */
    otherAdmin.clientCert = renewed.clientCert;

    UA_NodeId req[2];
    CHECK_EQ_INT(start(s, &own, app, APP_URI, &req[0]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(start_key_pair(s, &own, app, NULL, 0, &req[1]), UA_STATUSCODE_GOOD);
    for(size_t i = 0; i < 2; i++) {
        int64_t seq = newest_record(s);
        /* before it is signed and after */
        CHECK_EQ_INT(finish(s, &renewed, app, &req[i], NULL, NULL), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK(wait_state(s, &req[i].identifier.guid, GDS_REQ_ISSUED));
        CHECK_EQ_INT(finish(s, &renewed, app, &req[i], NULL, NULL), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(finish(s, &none, app, &req[i], NULL, NULL), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(finish(s, &otherAdmin, app, &req[i], NULL, NULL),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(count_records(s, seq, DELIVERED, true, NULL), 0);
        CHECK_EQ_INT(finish(s, &own, app, &req[i], NULL, NULL), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(count_records(s, seq, DELIVERED, true, NULL), 1);
    }
    /* started by an administrator over certificate B */
    UA_NodeId third;
    CHECK_EQ_INT(start(s, &otherAdmin, app, APP_URI, &third), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(finish_wait(s, &own, app, &third, NULL, NULL), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(finish_wait(s, &otherAdmin, app, &third, NULL, NULL), UA_STATUSCODE_GOOD);
    /* started without one (in process, or before schema 7): anyone with the
     * rights finishes it */
    CHECK_EQ_INT(start(s, &admin, app, APP_URI, &third), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(finish_wait(s, &renewed, app, &third, NULL, NULL), UA_STATUSCODE_GOOD);
}

/* ---- GetCertificateStatus, GetCertificateGroups ---- */

static UA_NodeId plugin_group(gds_server *s, const char *dir) {
    UA_UInt16 ns = UA_Server_addNamespace(gds_server_ua(s), PLUGIN_NS);
    UA_NodeId src = UA_NODEID_STRING(ns, "KeyService"), objects = UA_NS0ID(OBJECTSFOLDER);
    static const UA_NodeId secAdmin = {0, UA_NODEIDTYPE_NUMERIC,
                                       {UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN}};
    static char pki[1100];
    CHECK(gds_path(pki, sizeof(pki), "%s/pki", dir) == GDS_OK);
    CHECK(gds_server_add_object(s, &src, &objects, "KeyService", NULL) == GDS_OK);
    gds_trust_list_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.groupId = UA_NODEID_STRING(ns, "PushTargets");
    d.parentId = src;
    d.name = "PushTargets";
    d.pkiDir = pki;
    d.roles = &secAdmin;
    d.rolesSize = 1;
    CHECK(gds_server_add_trust_list(s, &d) == GDS_OK);
    return d.groupId;
}

/* §7.9.10: "for a CertificateGroup which the application does not belong to
 * then the Method shall return UpdateRequired=TRUE"; what is no group is
 * Bad_InvalidArgument. */
static void test_other_groups(gds_server *s, const UA_NodeId *app, const char *dir) {
    UA_ByteString cert = UA_BYTESTRING_NULL;
    CHECK(issue(s, app, APP_URI, &cert));
    UA_ByteString_clear(&cert);
    UA_NodeId def =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    CHECK(!update_required(s, app, UA_NODEID_NULL));
    CHECK(!update_required(s, app, def));
    static const UA_UInt32 groups[] = {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTHTTPSGROUP,
                                       UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(groups); i++)
        CHECK(update_required(s, app, UA_NODEID_NUMERIC(s->ns, groups[i])));
    CHECK(update_required(s, app, plugin_group(s, dir)));
    static const UA_UInt32 none[] = {
        UA_GDSID_DIRECTORY, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS,
        UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTHTTPSGROUP_TRUSTLIST, 999999};
    UA_Boolean update = false;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(none); i++)
        CHECK_EQ_INT(status(s, app, UA_NODEID_NUMERIC(s->ns, none[i]), &update),
                     UA_STATUSCODE_BADINVALIDARGUMENT);
    /* the ApplicationId is checked first */
    UA_Guid gid;
    CHECK(gds_guid_random(&gid) == GDS_OK);
    UA_NodeId unknown = UA_NODEID_GUID(s->ns, gid);
    CHECK_EQ_INT(status(s, &unknown, UA_NODEID_NUMERIC(s->ns, groups[0]), &update),
                 UA_STATUSCODE_BADNOTFOUND);
}

/* The newest certificate counts, also when an older one is still valid. */
static void test_newest_revoked(gds_server *s) {
    UA_NodeId app, null = UA_NODEID_NULL;
    if(!register_app(s, TEST_URI ":renewing", &app))
        return;
    UA_ByteString first = UA_BYTESTRING_NULL, second = UA_BYTESTRING_NULL, third = UA_BYTESTRING_NULL;
    CHECK(update_required(s, &app, null)); /* none yet */
    CHECK(issue(s, &app, TEST_URI ":renewing", &first) && issue(s, &app, TEST_URI ":renewing", &second));
    CHECK(!update_required(s, &app, null));
    CHECK_EQ_INT(revoke_cert(s, &app, &second), UA_STATUSCODE_GOOD);
    CHECK(update_required(s, &app, null)); /* the first is still valid */
    CHECK(issue(s, &app, TEST_URI ":renewing", &third));
    CHECK(!update_required(s, &app, null));
    CHECK_EQ_INT(revoke_cert(s, &app, &first), UA_STATUSCODE_GOOD); /* an old one */
    CHECK(!update_required(s, &app, null));
    CHECK_EQ_INT(unregister(s, &app), UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&first);
    UA_ByteString_clear(&second);
    UA_ByteString_clear(&third);
}

/* §7.9.7: CertificateAuthorityAdmin, ApplicationAdmin, ApplicationSelfAdmin */
static void test_group_rights(gds_server *s, const UA_NodeId *app) {
    gds_session own;
    memset(&own, 0, sizeof(own));
    own.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    own.clientAppUri = UA_STRING(APP_URI);
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    CHECK_EQ_INT(call_status(s, &admin, UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, &in, 1),
                 UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(call_status(s, &own, UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, &in, 1),
                 UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(call_status(s, &discovery, UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, &in, 1),
                 UA_STATUSCODE_BADUSERACCESSDENIED);
}

/* ---- the audit log ---- */

/* DomainNames: at most a DNS name each; whatever was sent, the call is on
 * record, with a note in place of what did not fit. */
static void test_long_domains(gds_server *s, const UA_NodeId *app) {
    static char longName[4001];
    memset(longName, 'd', sizeof(longName) - 1);
    UA_String names[32], one = {GDS_MAX_DOMAIN_NAME, (UA_Byte *)longName};
    UA_NodeId req;
    CHECK_EQ_INT(start_key_pair(s, &admin, app, &one, 1, &req), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(finish_wait(s, &admin, app, &req, NULL, NULL), UA_STATUSCODE_GOOD);
    record r;
    memset(&r, 0, sizeof(r));
    int64_t seq = newest_record(s);
    one.length++;
    CHECK_EQ_INT(start_key_pair(s, &admin, app, &one, 1, &req), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(r.note[0] == '\0'); /* it fits */
    for(size_t i = 0; i < GDS_ARRAY_SIZE(names); i++)
        names[i] = UA_STRING(longName);
    seq = newest_record(s);
    CHECK_EQ_INT(start_key_pair(s, &admin, app, names, GDS_ARRAY_SIZE(names), &req),
                 UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(strncmp(r.note, "[shortened: String[32], 1", 25) == 0 && strstr(r.note, " bytes] ddd"));
    CHECK(strlen(r.note) < 300 && strcmp(r.note + strlen(r.note) - 3, "...") == 0);
}

static void test_oversized(gds_server *s, const UA_NodeId *app) {
    /* a request far above the 16 KiB a CSR may have */
    gds_buf big = {calloc(1, 70000), 70000};
    UA_NodeId req;
    record r;
    memset(&r, 0, sizeof(r));
    int64_t seq = newest_record(s);
    CHECK(big.data != NULL);
    CHECK_EQ_INT(start_raw(s, &admin, app, RSA_TYPE, &big, &req), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, &r), 1);
    CHECK(strcmp(r.note, "[shortened: ByteString, 70000 bytes]") == 0);
    gds_buf_free(&big);

    /* a registration within the limits of a record: accepted, and on record
     * under its ApplicationUri */
    static char url[3000];
    memset(url, 'u', sizeof(url) - 1);
    /* NOLINTNEXTLINE(bugprone-not-null-terminated-result): the u's follow */
    memcpy(url, "opc.tcp://host/", 15);
    UA_String urls[32];
    for(size_t i = 0; i < GDS_ARRAY_SIZE(urls); i++)
        urls[i] = UA_STRING(url);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Many endpoints");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(TEST_URI ":large");
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = urls;
    rec.discoveryUrlsSize = GDS_ARRAY_SIZE(urls);
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    seq = newest_record(s);
    CHECK_EQ_INT(call_id(s, &admin, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1, &req),
                 UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(count_records(s, seq, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE, true,
                               &r), 1);
    CHECK(strncmp(r.note, "[shortened: ApplicationRecordDataType, ", 39) == 0 &&
          strstr(r.note, " bytes] " TEST_URI ":large") != NULL);
    CHECK_EQ_INT(unregister(s, &req), UA_STATUSCODE_GOOD);
}

/* An event that is too large without its arguments has nothing to shorten;
 * a text is cut between two characters. */
static void test_raise(gds_server *s) {
    static char euros[90001];
    for(size_t i = 0; i + 3 < sizeof(euros); i += 3)
        /* the euro sign. NOLINTNEXTLINE(bugprone-not-null-terminated-result) */
        memcpy(euros + i, "\xE2\x82\xAC", 3);
    UA_String t = UA_STRING(euros);
    UA_Variant arg;
    UA_Variant_setScalar(&arg, &t, &UA_TYPES[UA_TYPES_STRING]);
    gds_event_field f[2];
    memset(f, 0, sizeof(f));
    f[0].name = "MethodId";
    UA_NodeId method = UA_NODEID_NUMERIC(0, 4711);
    UA_Variant_setScalar(&f[0].value, &method, &UA_TYPES[UA_TYPES_NODEID]);
    f[1].name = "InputArguments";
    UA_Variant_setArray(&f[1].value, &arg, 1, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_NodeId visible = UA_NS0ID(WELLKNOWNROLE_SECURITYADMIN);
    gds_audit_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.abi_major = GDS_PLUGIN_ABI_MAJOR;
    ev.struct_size = sizeof(ev);
    ev.eventType = UA_NS0ID(AUDITUPDATEMETHODEVENTTYPE);
    ev.severity = 500;
    ev.fields = f;
    ev.fieldsSize = 2;
    ev.visibleTo = &visible;
    ev.visibleToSize = 1;
    record r;
    memset(&r, 0, sizeof(r));
    int64_t seq = newest_record(s), at = 0;
    CHECK(gds_server_raise_audit_event(s, NULL, &ev, &at) == GDS_OK && at > seq);
    CHECK_EQ_INT(count_records(s, seq, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE, false, &r), 1);
    static const char head[] = "[shortened: String, 90000 bytes] ";
    size_t n = strlen(r.note);
    CHECK_EQ_INT(n, sizeof(head) - 1 + 198 + 3); /* 66 characters of 3 bytes, and "..." */
    CHECK(strncmp(r.note, head, sizeof(head) - 1) == 0 &&
          strcmp(r.note + n - 6, "\xE2\x82\xAC...") == 0);
    /* the same text in a field that is no argument */
    f[1].name = "Comment";
    UA_Variant_setScalar(&f[1].value, &t, &UA_TYPES[UA_TYPES_STRING]);
    CHECK(gds_server_raise_audit_event(s, NULL, &ev, &at) == GDS_ETOOBIG);
}

/* §7.9.14: CertificateRevoked is "the result of a RevokeCertificate Method
 * completing successfully"; a call that failed is a failed Method call. */
static void test_failed_revoke(gds_server *s, const UA_NodeId *app) {
    UA_ByteString junk = UA_BYTESTRING("not a certificate"), cert = UA_BYTESTRING_NULL;
    record r;
    memset(&r, 0, sizeof(r));
    int64_t seq = newest_record(s);
    CHECK_EQ_INT(revoke_cert(s, app, &junk), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(count_records(s, seq, REVOKED, false, NULL), 0);
    CHECK_EQ_INT(count_records(s, seq, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE, false, &r), 1);
    CHECK(r.method == UA_GDSID_DIRECTORY_REVOKECERTIFICATE && strcmp(r.user, "admin") == 0 &&
          strcmp(r.message, "RevokeCertificate: BadInvalidArgument") == 0);
    if(!issue(s, app, APP_URI, &cert))
        return;
    seq = newest_record(s);
    CHECK_EQ_INT(revoke_cert(s, app, &cert), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(count_records(s, seq, REVOKED, true, NULL), 1);
    CHECK_EQ_INT(count_records(s, seq, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE, false, NULL), 0);
    UA_ByteString_clear(&cert);
}

/* ---- UnregisterApplication ---- */

/* The worker is signing while the application is unregistered, and stores
 * its certificate after the first look for the application's certificates:
 * that one is revoked like the others (§6.5.8). */
static void test_unregister_race(gds_server *s) {
    UA_NodeId app, late;
    UA_ByteString cert = UA_BYTESTRING_NULL;
    if(!register_app(s, TEST_URI ":leaving", &app) || !issue(s, &app, TEST_URI ":leaving", &cert))
        return;
    UA_ByteString_clear(&cert);
    serials_clear(&g.issued);
    serials_clear(&g.revoked);
    set_gate(GDS_OK, true);
    CHECK_EQ_INT(start(s, &admin, &app, TEST_URI ":leaving", &late), UA_STATUSCODE_GOOD);
    CHECK(wait_held());
    g.raceRequest = late.identifier.guid;
    g.raceServer = s;
    CHECK_EQ_INT(unregister(s, &app), UA_STATUSCODE_GOOD);
    CHECK(g.raceServer == NULL); /* the race took place */
    CHECK_EQ_INT(g.issued.n, 1);
    for(size_t i = 0; i < g.issued.n; i++)
        CHECK(among(&g.revoked, &g.issued.s[i]));
    CHECK_EQ_INT(unregister(s, &app), UA_STATUSCODE_BADNOTFOUND);
}

/* A CA without the four directories: their types are not offered and not
 * known (§7.9.3 Bad_InvalidArgument). */
static void test_without_dirs(const char *dir, const gds_server_config *base,
                              const gds_ca_config *baseCa) {
    char db[1024], caDir[1024];
    if(!CHECK(gds_path(db, sizeof(db), "%s/three.db", dir) == GDS_OK &&
              gds_path(caDir, sizeof(caDir), "%s/ca-three", dir) == GDS_OK))
        return;
    (void)unlink(db);
    gds_ca_config cc = *baseCa;
    cc.dir = caDir;
    gds_server_config cfg = *base;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    gds_server *s = NULL;
    if(CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) && CHECK(gds_store_open(db, &st) == GDS_OK)) {
        cfg.ca = ca;
        cfg.store = st;
        CHECK(gds_server_new(&cfg, &s) == GDS_OK);
    }
    if(s) {
        UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
        UA_Variant v;
        UA_Variant_init(&v);
        UA_NodeId types = UA_NODEID_NUMERIC(
            s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_CERTIFICATETYPES);
        CHECK(UA_Server_readValue(gds_server_ua(s), types, &v) == UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(v.arrayLength, 3);
        UA_Variant_clear(&v);
        UA_NodeId app;
        gds_buf csr = {0};
        EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
        if(register_app(s, APP_URI, &app) && CHECK(csr_make(key, "URI:" APP_URI, &csr) == GDS_OK))
            refused(s, &app, ED25519_TYPE, &csr, UA_STATUSCODE_BADINVALIDARGUMENT);
        EVP_PKEY_free(key);
        gds_buf_free(&csr);
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    }
    gds_server_delete(s);
    gds_store_close(st);
    gds_ca_close(ca);
}

/* One of the events for the requests that waited */
static void check_unregistered(const record *r, const UA_NodeId *app, UA_UInt32 method,
                               size_t nArgs) {
    CHECK_EQ_INT(r->type, REQUESTED);
    CHECK(!r->ok);
    CHECK(strcmp(r->message, "rejected: the application was unregistered") == 0);
    CHECK(strcmp(r->user, "directory") == 0);
    CHECK_EQ_INT(r->method, method);
    CHECK_EQ_INT(r->nArgs, nArgs);
    CHECK(UA_Guid_equal(&r->app, &app->identifier.guid));
    CHECK_EQ_INT(r->group, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    CHECK_EQ_INT(r->certType, RSA_TYPE);
}

static UA_StatusCode unregister_as(gds_server *s, gds_session *as, const UA_NodeId *appId) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    return call_status(s, as, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, &in, 1);
}

/* The answer to the dialog of a Pending request */
static UA_StatusCode approve(gds_server *s, const UA_NodeId *reqId) {
    UA_Int32 resp = 0;
    UA_Variant in;
    UA_Variant_setScalar(&in, &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_Server_setAdminSessionContext(gds_server_ua(s), &approver);
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = UA_NODEID_GUID(1, reqId->identifier.guid);
    req.methodId = UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND);
    req.inputArguments = &in;
    req.inputArgumentsSize = 1;
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(s), &req);
    UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* Is the request's approval dialog offered? */
static bool dialog_exists(gds_server *s, const UA_NodeId *reqId) {
    UA_NodeClass nc;
    return UA_Server_readNodeClass(gds_server_ua(s), UA_NODEID_GUID(1, reqId->identifier.guid),
                                   &nc) == UA_STATUSCODE_GOOD;
}

/* The store refuses to delete a record while this trigger is there. */
static bool keep_records(const char *dir, bool keep) {
    char path[1024];
    sqlite3 *db = NULL;
    bool ok = gds_path(path, sizeof(path), "%s/store.db", dir) == GDS_OK &&
              sqlite3_open(path, &db) == SQLITE_OK &&
              sqlite3_exec(db,
                           keep ? "CREATE TRIGGER test_keep BEFORE DELETE ON applications "
                                  "BEGIN SELECT RAISE(ABORT, 'kept by the test'); END"
                                : "DROP TRIGGER test_keep",
                           NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}

/* A key pair request waits for an administrator and a signing request for
 * the signer: unregistering the application says how both ended, before it
 * says that the application is gone. */
static void test_unregister_waiting(gds_server *s, const char *dir) {
    UA_NodeId app, other, pending, held, theirs;
    if(!register_app(s, TEST_URI ":waiting", &app) ||
       !register_app(s, TEST_URI ":staying", &other))
        return;
    s->approval = GDS_APPROVE_MANUAL;
    const size_t waiting = s->pendingApprovals;
    CHECK_EQ_INT(start_key_pair(s, &admin, &app, NULL, 0, &pending), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(start(s, &admin, &other, TEST_URI ":staying", &theirs), UA_STATUSCODE_GOOD);
    s->approval = GDS_APPROVE_ALL;
    set_gate(GDS_OK, true);
    CHECK_EQ_INT(start(s, &admin, &app, TEST_URI ":waiting", &held), UA_STATUSCODE_GOOD);
    CHECK(wait_held());

    /* the record is not deleted: its requests wait on */
    int64_t seq = newest_record(s);
    CHECK(keep_records(dir, true));
    CHECK(unregister_as(s, &discovery, &app) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, NULL), 0);
    CHECK(keep_records(dir, false));
    CHECK(dialog_exists(s, &pending));
    CHECK_EQ_INT(s->pendingApprovals, waiting + 2);

    seq = newest_record(s);
    CHECK_EQ_INT(unregister_as(s, &discovery, &app), UA_STATUSCODE_GOOD);
    records l = records_since(s, seq);
    if(CHECK_EQ_INT(l.n, 3)) {
        check_unregistered(&l.r[0], &app, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, 3);
        check_unregistered(&l.r[1], &app, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4);
        CHECK_EQ_INT(l.r[2].type, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE);
        CHECK_EQ_INT(l.r[2].method, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION);
        CHECK(l.r[2].ok);
    }
    /* its dialog is gone, the other's waits on; an answer to the gone one is
     * one to a node that is not there */
    CHECK(!dialog_exists(s, &pending));
    CHECK(dialog_exists(s, &theirs));
    CHECK_EQ_INT(s->pendingApprovals, waiting + 1);
    CHECK_EQ_INT(approve(s, &pending), UA_STATUSCODE_BADNODEIDUNKNOWN);
    CHECK_EQ_INT(finish(s, &admin, &app, &held, NULL, NULL), UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(finish(s, &admin, &other, &held, NULL, NULL), UA_STATUSCODE_BADINVALIDARGUMENT);

    /* the other application's request is as it was; the signer comes to it
     * after the deleted one, which gets no second event */
    CHECK_EQ_INT(approve(s, &theirs), UA_STATUSCODE_GOOD);
    set_gate(GDS_OK, false);
    CHECK_EQ_INT(finish_wait(s, &admin, &other, &theirs, NULL, NULL), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, NULL), 2);
}

/* 64 events at most; the rest are counted on stderr. Every dialog goes. */
static void test_unregister_many(gds_server *s) {
    UA_NodeId app;
    gds_buf csr = {0};
    if(!register_app(s, TEST_URI ":many", &app) ||
       !CHECK(csr_rsa(TEST_URI ":many", &csr) == GDS_OK))
        return;
    s->approval = GDS_APPROVE_MANUAL;
    const size_t waiting = s->pendingApprovals;
    UA_NodeId ids[65];
    for(int i = 0; i < 65; i++)
        CHECK_EQ_INT(start_raw(s, &admin, &app, RSA_TYPE, &csr, &ids[i]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(s->pendingApprovals, waiting + 65);
    s->approval = GDS_APPROVE_ALL;
    int64_t seq = newest_record(s);
    CHECK_EQ_INT(unregister(s, &app), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(count_records(s, seq, REQUESTED, false, NULL), 64);
    CHECK_EQ_INT(s->pendingApprovals, waiting);
    for(int i = 0; i < 65; i++)
        CHECK(!dialog_exists(s, &ids[i]));
    gds_buf_free(&csr);
}

/* ---- main ---- */

static void run(gds_server *s, const char *dir) {
    UA_NodeId app, other;
    if(!register_app(s, APP_URI, &app) || !register_app(s, OTHER_URI, &other))
        return;
    test_uri(s, &app);
    test_key(s, &app);
    test_finish_ids(s, &app, &other);
    test_signer_refuses(s, &app);
    test_signer_refuses_in_process(s, &app);
    test_rejected_later(s, &app);
    test_key_pair_once(s, &app);
    test_key_lost(s, &app);
    test_same_certificate(s, &app);
    test_other_groups(s, &app, dir);
    test_newest_revoked(s);
    test_group_rights(s, &app);
    test_long_domains(s, &app);
    test_oversized(s, &app);
    test_raise(s);
    test_failed_revoke(s, &app);
    test_unregister_race(s);
    test_unregister_waiting(s, dir);
    test_unregister_many(s);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "requests-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(moreDirs); i++) {
        char d[1100];
        CHECK(gds_path(d, sizeof(d), "%s/%s", caDir, moreDirs[i]) == GDS_OK &&
              gds_mkdirs(d, 0700) == GDS_OK);
    }
    gds_ca *inner = NULL, *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    if(!CHECK(gds_ca_openssl_open(&cc, &inner) == GDS_OK) || !CHECK(gate_open(inner, &ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD))
        return CHECK_DONE();

    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(admin.user, "admin", sizeof("admin"));
    discovery.roles = GDS_ROLE_DISCOVERY_ADMIN;
    discovery.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(discovery.user, "directory", sizeof("directory"));
    approver.roles = GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN;
    approver.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(approver.user, "approver", sizeof("approver"));

    static gds_users users;
    gds_server_config cfg = {0};
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS requests test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s) {
        UA_Server_setAdminSessionContext(gds_server_ua(s), &admin);
        /* no loop here, and the signing worker comes with its first turn */
        CHECK(gds_threads_start(s) == GDS_OK);
        run(s, argv[1]);
        UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    }
    set_gate(GDS_OK, false); /* a failed check must not leave the worker waiting */
    gds_server_delete(s);
    gds_store_close(st);
    gds_ca_close(ca);
    gds_ca_close(inner);
    test_without_dirs(argv[1], &cfg, &cc);
    serials_clear(&g.issued);
    serials_clear(&g.revoked);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    return CHECK_DONE();
}
