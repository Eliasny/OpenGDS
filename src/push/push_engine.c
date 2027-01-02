/* OpenGDS push engine - the scheduler (push_engine.h).
 *
 * Threads: one engine thread ticks (lists the targets, notes the trust
 * list, asks the scheduler slot which due jobs start) and `concurrency`
 * workers run the jobs. `lock` guards the targets, the queue and the
 * counters and the GDS's own pair; no gds_server or network call is made under
 * it, except the scheduler's next_jobs, which must not block.
 * SPDX-License-Identifier: MPL-2.0 */
#include "push_engine.h"

#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/types_gds_generated.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "client/gdsc_push.h"
#include "client/gdsc_session.h"
#include "common/limits.h"
#include "common/monotonic.h"
#include "common/url_host.h"
#include "gds_internal.h" /* gds_load_app */
#include "gds_plugin.h"
#include "push_rejected.h"
#include "push_sched.h"
#include "push_setup.h"
#include "push_trust.h"
#include "push_workflows.h"
#include "common/banned.h"

#define DEFAULT_TICK_MS 60000u
#define DEFAULT_CONCURRENCY 4u
#define DEFAULT_BACKOFF_MIN_S 60u
#define DEFAULT_BACKOFF_MAX_S (6u * 3600u)
#define DEFAULT_TIMEOUT_MS 10000u
#define DEFAULT_SIGN_TIMEOUT_MS 60000u
#define DEFAULT_PRESENT_TIMEOUT_MS 30000u

typedef struct {
    UA_NodeId appId;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    char endpoint[GDS_MAX_PUSH_ENDPOINT];
    bool enabled;
    bool seen;     /* in the latest target list */
    bool running;  /* queued or running */
    bool removed;  /* left the list while running: freed after the job */
    uint32_t reasons; /* of the queued job */
    push_state st;
    UA_StatusCode lastResult;
    uint64_t jobs, tlPushes, certPushes, harvests;
    /* a renewal held back: the host the record lacks and why, "" if none.
     * heldHost outlasts a new endpoint, so the hold's end is still logged */
    char heldHost[GDS_MAX_HOST + 1];
    char held[PUSH_HELD_LEN];
} target;

struct push_engine {
    push_engine_cfg cfg;
    push_timing timing;
    push_rejected *rejected;
    gds_push_scheduler sched;
    UA_ByteString issuers[GDS_CA_ISSUERS]; /* views of cfg.issuers */
    size_t issuersN;
    gds_buf cert, key; /* what a job takes a copy of (lock) */
    pthread_mutex_t lock;
    pthread_cond_t tickCond, workCond;
    target **targets;
    size_t n, cap;
    target *queue[PUSH_MAX_CONCURRENCY];
    size_t queued, running;
    bool stop, kick, wasStandby;
    pthread_t tickThread;
    pthread_t workers[PUSH_MAX_CONCURRENCY];
    size_t nWorkers;
    bool tickStarted;
};

static uint64_t rnd64(void) {
    uint64_t r = 0;
    if(getrandom(&r, sizeof(r), 0) != (ssize_t)sizeof(r))
        r = (uint64_t)UA_DateTime_now(); /* never: getrandom does not fail for 8 bytes */
    return r;
}

static UA_DateTime secs(uint32_t s) {
    return (UA_DateTime)s * UA_DATETIME_SEC;
}

/* ---- certificates ---- */

static bool to_datetime(const ASN1_TIME *t, UA_DateTime *out) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if(!t || ASN1_TIME_to_tm(t, &tm) != 1)
        return false;
    time_t s = timegm(&tm);
    if(s == (time_t)-1)
        return false;
    *out = (UA_DateTime)s * UA_DATETIME_SEC + UA_DATETIME_UNIX_EPOCH;
    return true;
}

/* ---- the trust list ---- */

static bool tl_hash(const UA_TrustListDataType *tl, uint8_t out[PUSH_HASH_LEN]) {
    UA_TrustListDataType t = *tl; /* shallow: only the mask differs */
    t.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(UA_encodeBinary(&t, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &enc, NULL) !=
       UA_STATUSCODE_GOOD)
        return false;
    unsigned int n = 0;
    bool ok = EVP_Digest(enc.data, enc.length, out, &n, EVP_sha256(), NULL) == 1 &&
              n == PUSH_HASH_LEN;
    UA_ByteString_clear(&enc);
    return ok;
}

static bool same_set(const UA_ByteString *a, size_t na, const UA_ByteString *b, size_t nb) {
    if(na != nb)
        return false;
    for(size_t i = 0; i < na; i++) {
        bool found = false;
        for(size_t k = 0; !found && k < nb; k++)
            found = UA_ByteString_equal(&a[i], &b[k]);
        if(!found)
            return false;
    }
    return true;
}

/* The Server holds the same four lists (in any order) */
static bool same_lists(const UA_TrustListDataType *a, const UA_TrustListDataType *b) {
    return same_set(a->trustedCertificates, a->trustedCertificatesSize, b->trustedCertificates,
                    b->trustedCertificatesSize) &&
           same_set(a->trustedCrls, a->trustedCrlsSize, b->trustedCrls, b->trustedCrlsSize) &&
           same_set(a->issuerCertificates, a->issuerCertificatesSize, b->issuerCertificates,
                    b->issuerCertificatesSize) &&
           same_set(a->issuerCrls, a->issuerCrlsSize, b->issuerCrls, b->issuerCrlsSize);
}

/* ---- one job ---- */

typedef struct {
    UA_NodeId appId;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    char endpoint[GDS_MAX_PUSH_ENDPOINT];
    uint32_t reasons;
    push_state st; /* the state when the job started */
    gds_buf cert, key; /* the GDS's own pair, this job's copy */
    char heldHost[GDS_MAX_HOST + 1];
} job_in;

typedef struct {
    UA_StatusCode result;
    bool connected;
    bool certOurs;
    UA_DateTime notBefore, notAfter;
    bool tlValid;
    uint8_t tlSent[PUSH_HASH_LEN];
    bool harvested, tlPushed, certPushed;
    bool applied; /* ApplyChanges answered Good */
    bool holdSeen; /* the job decided whether the renewal is held back */
    char heldHost[GDS_MAX_HOST + 1];
    char held[PUSH_HELD_LEN];
} job_out;

typedef struct {
    push_engine *e;
    const job_in *in;
} sign_ctx;

/* The Server's CSR, signed by the GDS CA for the target's record (decision
 * G5: every field from the record). The engine is the approver: the
 * administrator approved the target when adding it. The names are the
 * record's, so while an application is a target it cannot add any itself
 * (gds_directory.c, write_record). */
static gds_status sign_cb(void *ctx, const gds_buf *csrDer, gds_buf *certOut,
                          gds_buf *issuersOut, size_t *issuersN) {
    sign_ctx *sc = ctx;
    UA_ByteString csr = {csrDer->len, csrDer->data};
    UA_ByteString cert = UA_BYTESTRING_NULL;
    UA_ByteString *iss = NULL;
    size_t nIss = 0;
    gds_status st = gds_server_sign_request(sc->e->cfg.server, PUSH_ACTOR, &sc->in->appId, NULL,
                                            NULL, &csr, sc->e->cfg.signTimeoutMs, &cert, &iss,
                                            &nIss);
    *issuersN = 0;
    if(st == GDS_OK)
        st = gds_buf_dup(cert.data, cert.length, certOut);
    for(size_t i = 0; st == GDS_OK && i < nIss && i < GDS_MAX_CHAIN_LEN; i++) {
        st = gds_buf_dup(iss[i].data, iss[i].length, &issuersOut[i]);
        if(st == GDS_OK)
            *issuersN = i + 1;
    }
    UA_ByteString_clear(&cert);
    if(iss)
        UA_Array_delete(iss, nIss, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return st;
}

/* What the Server presents now */
static void look_at_cert(const push_engine *e, gdsc_session *dev, const UA_TrustListDataType *tl,
                         job_out *out) {
    gds_buf der = {0};
    if(gdsc_session_server_cert(dev, &der) != GDS_OK)
        return;
    UA_ByteString bs = {der.len, der.data};
    X509 *x = push_cert_parse(&bs);
    if(x && to_datetime(X509_get0_notBefore(x), &out->notBefore) &&
       to_datetime(X509_get0_notAfter(x), &out->notAfter))
        out->certOurs =
            e->issuersN
                ? push_cert_issued_by(x, e->issuers, e->issuersN)
                : push_cert_issued_by(x, tl->trustedCertificates, tl->trustedCertificatesSize) ||
                      push_cert_issued_by(x, tl->issuerCertificates, tl->issuerCertificatesSize);
    X509_free(x);
    gds_buf_free(&der);
}

static bool channel_open(UA_Client *c) {
    UA_SecureChannelState state = UA_SECURECHANNELSTATE_CLOSED;
    UA_Client_getState(c, &state, NULL, NULL);
    return state == UA_SECURECHANNELSTATE_OPEN;
}

/* False when the harvest is given up with the connection closed */
static bool harvest(push_engine *e, UA_Client *c, const job_in *in,
                    const UA_TrustListDataType *tl, job_out *out) {
    UA_ByteString *certs = NULL;
    size_t n = 0;
    UA_StatusCode r = gdsc_get_rejected_list(c, &certs, &n);
    out->harvested = true; /* also on an error: try again next period */
    if(r != UA_STATUSCODE_GOOD && !channel_open(c)) {
        /* so it ends when a device's list is larger than our message limit.
         * The library dials again at the next call: a push still follows */
        fprintf(stderr, "opengds: push: %s: GetRejectedList: %s and the connection is closed, as "
                        "by an answer of more than %u bytes: its rejected list is left out this "
                        "time\n", in->uri, UA_StatusCode_name(r), (unsigned)GDS_MSG_MAX_SIZE);
        return false;
    }
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: push: %s: GetRejectedList: %s\n", in->uri,
                UA_StatusCode_name(r));
        return true;
    }
    size_t opened = push_rejected_offer(e->rejected, in->uri, certs, n, tl);
    if(opened)
        fprintf(stderr, "opengds: push: %s refused %zu unknown client(s): dialogs opened\n",
                in->uri, opened);
    UA_Array_delete(certs, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return true;
}

static void run_push(push_engine *e, UA_Client *c, const job_in *in, UA_TrustListDataType *tl,
                     const uint8_t cur[PUSH_HASH_LEN], bool needTl, bool needCert,
                     job_out *out) {
    sign_ctx sc = {e, in};
    push_job job;
    memset(&job, 0, sizeof(job));
    job.certificateGroup = GDSC_DEFAULT_APP_GROUP;
    job.trustListNode = GDSC_DEFAULT_APP_TRUSTLIST;
    job.certificateType = GDSC_RSA_SHA256_APP_CERT;
    job.trustList = needTl ? tl : NULL;
    job.sign = needCert ? sign_cb : NULL;
    job.signCtx = &sc;
    push_report rep;
    gds_status st = push_run(c, &job, &rep);
    out->applied = rep.applied;
    if(rep.trustListUpdated && st == GDS_OK) {
        out->tlPushed = true;
        out->tlValid = true;
        memcpy(out->tlSent, cur, PUSH_HASH_LEN);
    }
    if(st != GDS_OK) {
        out->result = rep.failedCode != UA_STATUSCODE_GOOD ? rep.failedCode
                                                            : UA_STATUSCODE_BADINTERNALERROR;
        fprintf(stderr, "opengds: push: %s: %s failed: %s%s\n", in->uri,
                push_step_name(rep.failedStep), UA_StatusCode_name(out->result),
                rep.cancelled ? " (CancelChanges called)" : "");
    } else if(rep.certificateUpdated) {
        /* §7.7.2: ApplyChanges may close the endpoints; the new certificate
         * counts once the Server presents it */
        UA_StatusCode r = gdsc_wait_presents(in->endpoint, &job.certificateType, &rep.issued,
                                             e->cfg.presentTimeoutMs);
        if(r != UA_STATUSCODE_GOOD) {
            out->result = r;
            fprintf(stderr, "opengds: push: %s does not present the new certificate: %s\n",
                    in->uri, UA_StatusCode_name(r));
        } else {
            UA_ByteString bs = {rep.issued.len, rep.issued.data};
            X509 *x = push_cert_parse(&bs);
            if(x && to_datetime(X509_get0_notBefore(x), &out->notBefore) &&
               to_datetime(X509_get0_notAfter(x), &out->notAfter))
                out->certOurs = true;
            X509_free(x);
            out->certPushed = true;
        }
    }
    push_report_clear(&rep);
}

/* An AuditCertificateDataMismatchEventType (OPC 10000-5) for host; cert: the
 * certificate that does not name it, NULL when there is none */
static void audit_mismatch(const push_engine *e, const job_in *in, const char *host,
                           const gds_buf *cert, const char *msg) {
    UA_StatusCode code = UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID;
    UA_ByteString der = {cert ? cert->len : 0, cert ? cert->data : NULL};
    UA_String name = UA_STRING((char *)(uintptr_t)host);
    gds_event_field f[3] = {{0, "StatusCodeId", {0}},
                            {0, "InvalidHostname", {0}},
                            {0, "Certificate", {0}}};
    UA_Variant_setScalar(&f[0].value, &code, &UA_TYPES[UA_TYPES_STATUSCODE]);
    UA_Variant_setScalar(&f[1].value, &name, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&f[2].value, &der, &UA_TYPES[UA_TYPES_BYTESTRING]);
    const UA_NodeId visible =
        UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    gds_audit_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.abi_major = GDS_PLUGIN_ABI_MAJOR;
    ev.abi_minor = GDS_PLUGIN_ABI_MINOR;
    ev.struct_size = sizeof(ev);
    ev.eventType = UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITCERTIFICATEDATAMISMATCHEVENTTYPE);
    ev.severity = 500;
    ev.message = msg;
    ev.status = false; /* the certificate did not pass the check */
    ev.fields = f;
    ev.fieldsSize = cert ? 3 : 2;
    ev.visibleTo = &visible;
    ev.visibleToSize = 1;
    gds_caller caller;
    memset(&caller, 0, sizeof(caller));
    caller.abi_major = GDS_PLUGIN_ABI_MAJOR;
    caller.abi_minor = GDS_PLUGIN_ABI_MINOR;
    caller.struct_size = sizeof(caller);
    caller.userName = PUSH_ACTOR;
    gds_status st = gds_server_raise_audit_event(e->cfg.server, &caller, &ev, NULL);
    if(st != GDS_OK)
        fprintf(stderr, "opengds: push: %s: the audit event was not written: %s\n", in->uri,
                gds_status_name(st));
}

/* The Server's certificate does not name the host of its endpoint and that was
 * let pass: audited whether or not the session then came up (OPC 10000-4
 * §6.1.3) */
static void audit_host(const push_engine *e, const job_in *in, const char *host,
                       const gds_buf *cert, bool connected) {
    char msg[GDS_MAX_APPLICATION_URI + GDS_MAX_HOST + 128];
    (void)snprintf(msg, sizeof(msg), "push to %s: its certificate does not name the host %s; %s",
                   in->uri, host, connected ? "connected" : "let pass, but no session came up");
    audit_mismatch(e, in, host, cert, msg);
}

/* cert does not name the endpoint's host: log it, and audit it unless
 * push_hostname_check = enforce refused it */
static void report_host(const push_engine *e, const job_in *in, const gds_buf *cert,
                        bool connected) {
    char host[GDS_MAX_HOST + 1] = "", names[512];
    bool isIp = false;
    const UA_String url = UA_STRING((char *)(uintptr_t)in->endpoint);
    if(gds_url_host(&url, host, sizeof(host), &isIp) != GDS_OK)
        host[0] = '\0'; /* the session refuses such an endpoint */
    gds_cert_host_list(cert->data, cert->len, names, sizeof(names));
    fprintf(stderr, "opengds: push: %s: the certificate does not name the host %s (it names: %s)"
                    "%s\n", in->uri, host, names[0] ? names : "no host",
            e->cfg.enforceHostName ? ""
            : connected            ? "; connected, as push_hostname_check = report says"
                                   : "; let pass, as push_hostname_check = report says, but no "
                                     "session came up");
    if(!e->cfg.enforceHostName)
        audit_host(e, in, host, cert, connected);
}

/* A session on the Server, which the GDS's trust list must vouch for
 * (§7.8.2.8). NULL: refused, out->result and the log say why. */
static gdsc_session *open_server(const push_engine *e, const job_in *in,
                                 const UA_TrustListDataType *tl, job_out *out) {
    push_anchors a;
    gdsc_session *dev = NULL;
    out->result = push_anchors_init(&a, tl);
    if(out->result != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: push: %s: not connected, the GDS's trust list %s: %s\n", in->uri,
                out->result == UA_STATUSCODE_BADCERTIFICATEUNTRUSTED ? "trusts no certificate"
                                                                     : "cannot be used",
                UA_StatusCode_name(out->result));
        push_anchors_clear(&a);
        return NULL;
    }
    if(a.issuersLeftOut)
        fprintf(stderr, "opengds: push: %s: the trust list is too large for a session with its "
                        "%zu issuer certificate(s); a chain that needs one is refused\n",
                in->uri, a.issuersLeftOut);
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = in->endpoint;
    c.serverUri = in->uri;
    c.cert = &in->cert;
    c.key = &in->key;
    c.trust = a.trust;
    c.trustN = a.trustN;
    c.issuers = a.issuers;
    c.issuerN = a.issuerN;
    c.crls = a.crls;
    c.crlN = a.crlN;
    c.identity = GDSC_IDENTITY_APP_CERT; /* Annex G.3 */
    c.timeoutMs = e->cfg.timeoutMs;
    c.hostCheck = e->cfg.enforceHostName ? GDSC_HOST_ENFORCE : GDSC_HOST_SUPPRESS;
    gds_buf other = {0};
    c.hostMismatch = &other;
    out->result = gdsc_session_open(&c, &dev);
    if(out->result != UA_STATUSCODE_GOOD)
        fprintf(stderr, "opengds: push: %s: connect to %s: %s\n", in->uri, in->endpoint,
                UA_StatusCode_name(out->result));
    if(other.len)
        report_host(e, in, &other, dev != NULL);
    gds_buf_free(&other);
    push_anchors_clear(&a);
    return dev;
}

/* Annex G.2: a Server in the application setup state stays in it until the
 * SecurityAdmin Role is configured, which `gdsadm push setup` does and a push
 * does not. "it is good practice for a Client to always check the
 * ServerState after creating a Session" */
static bool in_setup(gdsc_session *dev, const job_in *in, job_out *out) {
    push_setup_state st;
    if(push_setup_probe(gdsc_session_client(dev), &st) != UA_STATUSCODE_GOOD) {
        /* st holds what could be read */
    }
    if(!push_setup_in_setup(&st))
        return false;
    out->result = UA_STATUSCODE_BADINVALIDSTATE;
    fprintf(stderr, "opengds: push: %s is in the application setup state: nothing pushed, use "
                    "gdsadm push setup\n", in->uri);
    return true;
}

/* The renewal is held back, the record naming `names` and the engine dialling
 * host: the status text, and a log line and an event when the hold begins */
static void hold_renewal(const push_engine *e, const job_in *in, const char *host,
                         const char *names, job_out *out) {
    memcpy(out->heldHost, host, strlen(host) + 1);
    (void)snprintf(out->held, sizeof(out->held),
                   "its certificate is not renewed: the record names %s and the engine dials %s; "
                   "add the address to the record or change the endpoint",
                   names[0] ? names : "no host", host);
    if(strcmp(in->heldHost, host) == 0)
        return;
    fprintf(stderr, "opengds: push: %s: %s\n", in->uri, out->held);
    char msg[GDS_MAX_APPLICATION_URI + PUSH_HELD_LEN + 16];
    (void)snprintf(msg, sizeof(msg), "push to %s: %s", in->uri, out->held);
    audit_mismatch(e, in, host, NULL, msg);
}

/* push_hostname_check = enforce: a certificate that would not name the host of
 * the endpoint is not asked for, or no later job could connect to the Server.
 * due: the certificate is to be renewed. Returns whether to renew it now. */
static bool may_renew(const push_engine *e, const job_in *in, bool due, job_out *out) {
    char host[GDS_MAX_HOST + 1] = "", names[512] = "";
    bool named = true;
    if(due) {
        bool isIp = false;
        const UA_String url = UA_STRING((char *)(uintptr_t)in->endpoint);
        gds_status st = gds_url_host(&url, host, sizeof(host), &isIp);
        UA_ApplicationRecordDataType rec;
        UA_ApplicationRecordDataType_init(&rec);
        UA_StatusCode r = st == GDS_OK
                              ? gds_load_app(e->cfg.server, &in->appId.identifier.guid, &rec)
                              : UA_STATUSCODE_BADTCPENDPOINTURLINVALID;
        if(r == UA_STATUSCODE_GOOD)
            st = gds_record_names_host(&rec, host, &named, names, sizeof(names));
        UA_ApplicationRecordDataType_clear(&rec);
        if(r == UA_STATUSCODE_GOOD && st == GDS_ENOMEM)
            r = UA_STATUSCODE_BADOUTOFMEMORY;
        if(r != UA_STATUSCODE_GOOD) {
            out->result = r; /* unchecked, so not renewed */
            fprintf(stderr, "opengds: push: %s: the record was not checked for the host: %s\n",
                    in->uri, UA_StatusCode_name(r));
            return false;
        }
        if(st != GDS_OK)
            return true; /* the CA refuses such a record, and says why */
    }
    out->holdSeen = true;
    if(!named) {
        hold_renewal(e, in, host, names, out);
        return false;
    }
    if(in->heldHost[0])
        fprintf(stderr, "opengds: push: %s: its certificate is no longer held back\n", in->uri);
    return due;
}

static void run_job(push_engine *e, const job_in *in, job_out *out) {
    memset(out, 0, sizeof(*out));
    out->result = UA_STATUSCODE_GOOD;
    out->tlValid = in->st.tlValid;
    memcpy(out->tlSent, in->st.tlSent, PUSH_HASH_LEN);
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    uint8_t cur[PUSH_HASH_LEN];
    if(gds_server_get_trust_list(e->cfg.server, NULL, &tl) != GDS_OK || !tl_hash(&tl, cur)) {
        out->result = UA_STATUSCODE_BADINTERNALERROR;
        UA_TrustListDataType_clear(&tl);
        return;
    }
    gdsc_session *dev = open_server(e, in, &tl, out);
    if(!dev || in_setup(dev, in, out)) {
        gdsc_session_close(dev);
        UA_TrustListDataType_clear(&tl);
        return;
    }
    out->connected = true;
    UA_Client *cl = gdsc_session_client(dev);
    look_at_cert(e, dev, &tl, out);
    UA_DateTime now = UA_DateTime_now();
    bool needCert = !out->certOurs || now >= push_renew_at(out->notBefore, out->notAfter);
    bool needTl = !out->tlValid || memcmp(out->tlSent, cur, PUSH_HASH_LEN) != 0;
    if(e->cfg.enforceHostName)
        needCert = may_renew(e, in, needCert, out);
    if(needTl && !in->st.tlValid) {
        /* nothing known: the Server may hold the list already */
        UA_TrustListDataType dev_tl;
        UA_NodeId tlNode = GDSC_DEFAULT_APP_TRUSTLIST;
        if(gdsc_trustlist_read(cl, &tlNode, &dev_tl) == UA_STATUSCODE_GOOD) {
            if(same_lists(&tl, &dev_tl)) {
                needTl = false;
                out->tlValid = true;
                memcpy(out->tlSent, cur, PUSH_HASH_LEN);
            }
            UA_TrustListDataType_clear(&dev_tl);
        }
    }
    bool cut = false;
    if(e->rejected && (in->reasons & (GDS_PUSH_REJECTED | GDS_PUSH_CHECK)))
        cut = !harvest(e, cl, in, &tl, out);
    if(needTl || needCert)
        run_push(e, cl, in, &tl, cur, needTl, needCert, out);
    else if(cut)
        (void)gdsc_session_rejoin(dev); /* whatever it says, only the close is left */
    if(out->applied) {
        /* after the wait of run_push: ApplyChanges closes the SecureChannel,
         * and the Session stays on the Server (§7.10.9) */
        const UA_StatusCode r = gdsc_session_rejoin(dev);
        if(r != UA_STATUSCODE_GOOD)
            fprintf(stderr, "opengds: push: %s: the Session could not be closed after the "
                            "change: %s; the device keeps it until its timeout\n",
                    in->uri, UA_StatusCode_name(r));
    }
    gdsc_session_close(dev);
    UA_TrustListDataType_clear(&tl);
}

/* ---- targets (lock held) ---- */

static target *find_target(push_engine *e, const UA_NodeId *id) {
    for(size_t i = 0; i < e->n; i++)
        if(UA_NodeId_equal(&e->targets[i]->appId, id))
            return e->targets[i];
    return NULL;
}

static void target_free(target *t) {
    if(!t)
        return;
    UA_NodeId_clear(&t->appId);
    free(t);
}

static void drop_at(push_engine *e, size_t i) {
    target *t = e->targets[i];
    e->targets[i] = e->targets[--e->n];
    if(t->running)
        t->removed = true; /* the worker frees it */
    else
        target_free(t);
}

typedef struct {
    UA_NodeId id;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    char endpoint[GDS_MAX_PUSH_ENDPOINT];
    bool enabled;
} listed;

typedef struct {
    listed *v;
    size_t n, cap;
    bool err;
} listing;

static bool list_cb(void *ctx, const UA_NodeId *id, const char *uri, const char *endpoint,
                    bool enabled) {
    listing *l = ctx;
    if(l->n == l->cap) {
        size_t cap = l->cap ? 2 * l->cap : 32;
        listed *v = cap <= GDS_MAX_PUSH_TARGETS ? realloc(l->v, cap * sizeof(*v)) : NULL;
        if(!v) {
            l->err = true;
            return false;
        }
        l->v = v;
        l->cap = cap;
    }
    listed *x = &l->v[l->n];
    if(strlen(uri) >= sizeof(x->uri) || strlen(endpoint) >= sizeof(x->endpoint) ||
       UA_NodeId_copy(id, &x->id) != UA_STATUSCODE_GOOD)
        return true;
    memcpy(x->uri, uri, strlen(uri) + 1);
    memcpy(x->endpoint, endpoint, strlen(endpoint) + 1);
    x->enabled = enabled;
    l->n++;
    return true;
}

/* Nothing is known of the Server, and its first look spreads over the
 * jitter */
static push_state state_new(const push_engine *e, UA_DateTime now) {
    push_state st;
    memset(&st, 0, sizeof(st));
    st.notBefore = now + push_jitter(&e->timing, rnd64());
    return st;
}

/* A new target, NULL when out of memory */
static target *add_target(push_engine *e, const UA_NodeId *id, UA_DateTime now) {
    if(e->n == e->cap) {
        size_t cap = e->cap ? 2 * e->cap : 32;
        target **v = (target **)realloc((void *)e->targets, cap * sizeof(target *));
        if(!v)
            return NULL;
        e->targets = v;
        e->cap = cap;
    }
    target *t = calloc(1, sizeof(*t));
    if(!t || UA_NodeId_copy(id, &t->appId) != UA_STATUSCODE_GOOD) {
        free(t);
        return NULL;
    }
    t->st = state_new(e, now);
    e->targets[e->n++] = t;
    return t;
}

static void merge(push_engine *e, listing *l, UA_DateTime now) {
    for(size_t i = 0; i < e->n; i++)
        e->targets[i]->seen = false;
    for(size_t i = 0; i < l->n; i++) {
        listed *x = &l->v[i];
        target *t = find_target(e, &x->id);
        if(!t)
            t = add_target(e, &x->id, now);
        if(!t)
            continue;
        if(!t->running) {
            /* another endpoint is another device: what was sent, the
             * back-off and the last answer were the old one's */
            if(t->endpoint[0] && strcmp(t->endpoint, x->endpoint) != 0) {
                t->st = state_new(e, now);
                t->lastResult = UA_STATUSCODE_GOOD;
                t->held[0] = '\0';
            }
            memcpy(t->uri, x->uri, sizeof(t->uri));
            memcpy(t->endpoint, x->endpoint, sizeof(t->endpoint));
        }
        t->enabled = x->enabled;
        t->seen = true;
    }
    for(size_t i = e->n; i-- > 0;)
        if(!e->targets[i]->seen)
            drop_at(e, i);
}

static void listing_clear(listing *l) {
    for(size_t i = 0; i < l->n; i++)
        UA_NodeId_clear(&l->v[i].id);
    free(l->v);
}

/* ---- held renewals ---- */

typedef struct {
    UA_NodeId appId;
    char host[GDS_MAX_HOST + 1];
    bool named; /* the record names host now */
} held_look;

/* The held targets that wait, into v (e->n entries). Lock held. */
static size_t collect_held(const push_engine *e, held_look *v) {
    size_t n = 0;
    for(size_t i = 0; i < e->n; i++) {
        const target *t = e->targets[i];
        if(!t->enabled || t->running || !t->st.certHeldUntil ||
           UA_NodeId_copy(&t->appId, &v[n].appId) != UA_STATUSCODE_GOOD)
            continue;
        memcpy(v[n].host, t->heldHost, sizeof(v[n].host));
        n++;
    }
    return n;
}

/* false also when the record cannot be read */
static bool record_names(const push_engine *e, const UA_NodeId *id, const char *host) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    char names[512];
    bool named = false;
    if(gds_load_app(e->cfg.server, &id->identifier.guid, &rec) == UA_STATUSCODE_GOOD &&
       gds_record_names_host(&rec, host, &named, names, sizeof(names)) != GDS_OK)
        named = false;
    UA_ApplicationRecordDataType_clear(&rec);
    return named;
}

/* A held target whose record names the host now is due at once, not only at
 * its next job. Costs one read of the record per held target per tick. */
static void release_holds(push_engine *e) {
    pthread_mutex_lock(&e->lock);
    held_look *v = e->n ? calloc(e->n, sizeof(*v)) : NULL; /* NULL: next tick */
    size_t n = v ? collect_held(e, v) : 0;
    pthread_mutex_unlock(&e->lock);
    for(size_t i = 0; i < n; i++) /* the store is never read under the lock */
        v[i].named = record_names(e, &v[i].appId, v[i].host);
    pthread_mutex_lock(&e->lock);
    for(size_t i = 0; i < n; i++) {
        target *t = v[i].named ? find_target(e, &v[i].appId) : NULL;
        if(t && !t->running && strcmp(t->heldHost, v[i].host) == 0)
            t->st.certHeldUntil = 0;
        UA_NodeId_clear(&v[i].appId);
    }
    pthread_mutex_unlock(&e->lock);
    free(v);
}

/* ---- the tick ---- */

typedef struct {
    gds_push_job job;
    target *t;
} due_job;

static int by_due(const void *a, const void *b) {
    const due_job *x = a, *y = b;
    return x->job.due < y->job.due ? -1 : x->job.due > y->job.due;
}

/* The targets that are due now, into due (e->n entries) */
static size_t collect_due(push_engine *e, const uint8_t cur[PUSH_HASH_LEN], UA_DateTime now,
                          due_job *due) {
    size_t nDue = 0;
    for(size_t i = 0; i < e->n; i++) {
        target *t = e->targets[i];
        if(!t->enabled || t->running)
            continue;
        push_note_trust_list(&t->st, cur, now);
        UA_DateTime when = 0;
        uint32_t reasons = push_due(&t->st, &e->timing, cur, now, &when);
        if(!e->rejected)
            reasons &= ~GDS_PUSH_REJECTED;
        if(!reasons || reasons == GDS_PUSH_RETRY)
            continue;
        gds_push_job *j = &due[nDue].job;
        j->applicationId = t->appId;
        j->applicationUri = t->uri;
        j->endpointUrl = t->endpoint;
        j->reasons = reasons;
        j->due = when;
        j->certNotAfter = t->st.known ? t->st.certNotAfter : 0;
        j->failures = t->st.failures;
        due[nDue++].t = t;
    }
    return nDue;
}

static void pick(push_engine *e, const uint8_t cur[PUSH_HASH_LEN], UA_DateTime now) {
    size_t budget = e->cfg.concurrency - e->running - e->queued;
    if(budget == 0 || e->n == 0)
        return;
    due_job *due = calloc(e->n, sizeof(*due));
    size_t *picked = calloc(budget, sizeof(*picked));
    size_t nDue = due && picked ? collect_due(e, cur, now, due) : 0;
    if(nDue > 0) {
        qsort(due, nDue, sizeof(*due), by_due);
        gds_push_job *jobs = calloc(nDue, sizeof(*jobs));
        for(size_t i = 0; jobs && i < nDue; i++)
            jobs[i] = due[i].job;
        size_t k = jobs ? e->sched.next_jobs(e->sched.ctx, now, budget, jobs, nDue, picked) : 0;
        free(jobs);
        for(size_t i = 0; i < k && i < budget; i++) {
            size_t p = picked[i];
            if(p >= nDue || due[p].t->running)
                continue; /* out of range or picked twice */
            target *t = due[p].t;
            t->running = true;
            t->reasons = due[p].job.reasons;
            e->queue[e->queued++] = t;
        }
        if(e->queued)
            pthread_cond_broadcast(&e->workCond);
    }
    free(due);
    free(picked);
}

static void tick(push_engine *e) {
    gds_server *s = e->cfg.server;
    if(gds_server_role(s) == GDS_NODE_STANDBY) {
        pthread_mutex_lock(&e->lock);
        e->wasStandby = true;
        pthread_mutex_unlock(&e->lock);
        return;
    }
    listing l;
    memset(&l, 0, sizeof(l));
    gds_status st = gds_server_push_targets(s, list_cb, &l);
    if(st != GDS_OK || l.err) {
        if(st != GDS_EUNSUPPORTED)
            fprintf(stderr, "opengds: push: target list: %s\n",
                    gds_status_name(st != GDS_OK ? st : GDS_ENOMEM));
        listing_clear(&l);
        return;
    }
    UA_TrustListDataType tl;
    uint8_t cur[PUSH_HASH_LEN];
    bool haveTl = gds_server_get_trust_list(s, NULL, &tl) == GDS_OK;
    haveTl = haveTl && tl_hash(&tl, cur);
    if(haveTl || tl.trustedCertificatesSize)
        UA_TrustListDataType_clear(&tl);
    if(e->cfg.enforceHostName)
        release_holds(e);
    UA_DateTime now = UA_DateTime_now();
    pthread_mutex_lock(&e->lock);
    if(e->wasStandby) {
        /* now primary: what the old primary pushed is not known here */
        for(size_t i = 0; i < e->n; i++)
            memset(&e->targets[i]->st, 0, sizeof(push_state));
        e->wasStandby = false;
    }
    merge(e, &l, now);
    if(haveTl)
        pick(e, cur, now);
    pthread_mutex_unlock(&e->lock);
    listing_clear(&l);
    push_rejected_tick(e->rejected);
}

static void *tick_main(void *p) {
    push_engine *e = p;
    for(;;) {
        tick(e);
        struct timespec until;
        gds_deadline_in_ms(e->cfg.tickMs, &until);
        pthread_mutex_lock(&e->lock);
        while(!e->stop && !e->kick &&
              pthread_cond_timedwait(&e->tickCond, &e->lock, &until) == 0) {
        }
        bool stop = e->stop;
        e->kick = false;
        pthread_mutex_unlock(&e->lock);
        if(stop)
            return NULL;
    }
}

/* ---- workers ---- */

static void finish(push_engine *e, target *t, const job_in *in, const job_out *out) {
    UA_DateTime now = UA_DateTime_now();
    bool ok = out->result == UA_STATUSCODE_GOOD;
    t->jobs++;
    t->lastResult = out->result;
    t->tlPushes += out->tlPushed;
    t->certPushes += out->certPushed;
    t->harvests += out->harvested;
    if(out->connected) {
        t->st.known = true;
        t->st.certOurs = out->certOurs;
        t->st.certNotBefore = out->notBefore;
        t->st.certNotAfter = out->notAfter;
        t->st.tlValid = out->tlValid;
        memcpy(t->st.tlSent, out->tlSent, PUSH_HASH_LEN);
        if(out->tlValid)
            t->st.tlChangedAt = 0;
    }
    if(out->holdSeen) {
        memcpy(t->heldHost, out->heldHost, sizeof(t->heldHost));
        memcpy(t->held, out->held, sizeof(t->held));
        t->st.certHeldUntil = out->held[0] ? now + e->timing.backoffMax : 0;
    }
    if(out->harvested)
        t->st.lastRejected = now;
    push_after_job(&t->st, &e->timing, ok, now, rnd64());
    (void)in;
}

static void *worker_main(void *p) {
    push_engine *e = p;
    pthread_mutex_lock(&e->lock);
    for(;;) {
        while(!e->stop && e->queued == 0)
            pthread_cond_wait(&e->workCond, &e->lock);
        if(e->stop)
            break;
        target *t = e->queue[0];
        memmove((void *)&e->queue[0], (const void *)&e->queue[1],
                (--e->queued) * sizeof(target *)); // NOLINT(bugprone-sizeof-expression): an array of pointers
        e->running++;
        job_in in;
        memset(&in, 0, sizeof(in));
        bool ok = UA_NodeId_copy(&t->appId, &in.appId) == UA_STATUSCODE_GOOD &&
                  gds_buf_dup(e->cert.data, e->cert.len, &in.cert) == GDS_OK &&
                  gds_buf_dup(e->key.data, e->key.len, &in.key) == GDS_OK;
        memcpy(in.uri, t->uri, sizeof(in.uri));
        memcpy(in.endpoint, t->endpoint, sizeof(in.endpoint));
        in.reasons = t->reasons;
        in.st = t->st;
        memcpy(in.heldHost, t->heldHost, sizeof(in.heldHost));
        gds_push_job done;
        memset(&done, 0, sizeof(done));
        pthread_mutex_unlock(&e->lock);
        job_out out;
        if(ok) {
            run_job(e, &in, &out);
        } else {
            memset(&out, 0, sizeof(out));
            out.result = UA_STATUSCODE_BADOUTOFMEMORY;
        }
        if(e->sched.job_done) {
            done.applicationId = in.appId;
            done.applicationUri = in.uri;
            done.endpointUrl = in.endpoint;
            done.reasons = in.reasons;
            done.due = UA_DateTime_now();
            done.certNotAfter = out.notAfter;
            done.failures = in.st.failures + (out.result != UA_STATUSCODE_GOOD);
            e->sched.job_done(e->sched.ctx, &done, out.result);
        }
        UA_NodeId_clear(&in.appId);
        gds_buf_free(&in.cert);
        gds_buf_free_secret(&in.key);
        pthread_mutex_lock(&e->lock);
        e->running--;
        t->running = false;
        if(t->removed)
            target_free(t);
        else
            finish(e, t, &in, &out);
    }
    pthread_mutex_unlock(&e->lock);
    return NULL;
}

/* ---- life cycle ---- */

/* push_rejected_cfg.isTarget */
static bool is_target(void *ctx, const char *uri) {
    push_engine *e = ctx;
    bool found = false;
    pthread_mutex_lock(&e->lock);
    for(size_t i = 0; !found && i < e->n; i++)
        found = strcmp(e->targets[i]->uri, uri) == 0;
    pthread_mutex_unlock(&e->lock);
    return found;
}

static void defaults(push_engine_cfg *c) {
    if(!c->tickMs)
        c->tickMs = DEFAULT_TICK_MS;
    if(!c->concurrency)
        c->concurrency = DEFAULT_CONCURRENCY;
    if(c->concurrency > PUSH_MAX_CONCURRENCY)
        c->concurrency = PUSH_MAX_CONCURRENCY;
    if(!c->backoffMinS)
        c->backoffMinS = DEFAULT_BACKOFF_MIN_S;
    if(!c->backoffMaxS)
        c->backoffMaxS = DEFAULT_BACKOFF_MAX_S;
    if(c->backoffMaxS < c->backoffMinS)
        c->backoffMaxS = c->backoffMinS;
    if(!c->timeoutMs)
        c->timeoutMs = DEFAULT_TIMEOUT_MS;
    if(!c->signTimeoutMs)
        c->signTimeoutMs = DEFAULT_SIGN_TIMEOUT_MS;
    if(!c->presentTimeoutMs)
        c->presentTimeoutMs = DEFAULT_PRESENT_TIMEOUT_MS;
}

gds_status push_engine_start(const push_engine_cfg *cfg, push_engine **out) {
    *out = NULL;
    if(!cfg || !cfg->server || !cfg->cert.data || !cfg->key.data)
        return GDS_EINVAL;
    push_engine *e = calloc(1, sizeof(*e));
    if(!e)
        return GDS_ENOMEM;
    e->cfg = *cfg;
    defaults(&e->cfg);
    e->cfg.cert = e->cfg.key = (gds_buf){0}; /* the caller's; e has its own */
    if(gds_buf_dup(cfg->cert.data, cfg->cert.len, &e->cert) != GDS_OK ||
       gds_buf_dup(cfg->key.data, cfg->key.len, &e->key) != GDS_OK) {
        gds_buf_free(&e->cert);
        free(e);
        return GDS_ENOMEM;
    }
    for(size_t i = 0; cfg->issuers && i < cfg->issuersN && i < GDS_CA_ISSUERS; i++)
        e->issuers[e->issuersN++] = (UA_ByteString){cfg->issuers[i].len, cfg->issuers[i].data};
    e->timing.jitterMax = secs(e->cfg.jitterS);
    e->timing.backoffMin = secs(e->cfg.backoffMinS);
    e->timing.backoffMax = secs(e->cfg.backoffMaxS);
    e->timing.rejectedInterval = secs(e->cfg.rejectedS);
    if(!gds_server_push_scheduler(cfg->server, &e->sched)) {
        memset(&e->sched, 0, sizeof(e->sched));
        e->sched.next_jobs = gds_push_next_jobs_default;
    }
    pthread_mutex_init(&e->lock, NULL);
    pthread_cond_init(&e->workCond, NULL);
    gds_status st = gds_cond_init_monotonic(&e->tickCond);
    if(st == GDS_OK && e->cfg.rejectedS) {
        push_rejected_cfg rc = {.server = cfg->server, .isTarget = is_target, .ctx = e};
        st = push_rejected_new(&rc, &e->rejected);
    }
    for(size_t i = 0; st == GDS_OK && i < e->cfg.concurrency; i++) {
        if(pthread_create(&e->workers[i], NULL, worker_main, e) != 0)
            st = GDS_ENOMEM;
        else
            e->nWorkers++;
    }
    if(st == GDS_OK) {
        if(pthread_create(&e->tickThread, NULL, tick_main, e) != 0)
            st = GDS_ENOMEM;
        else
            e->tickStarted = true;
    }
    if(st != GDS_OK) {
        push_engine_stop(e);
        return st;
    }
    *out = e;
    return GDS_OK;
}

gds_status push_engine_set_cert(push_engine *e, const gds_buf *cert, const gds_buf *key) {
    if(!e || !cert || !key || !cert->len || !key->len)
        return GDS_EINVAL;
    gds_buf c = {0}, k = {0};
    gds_status st = gds_buf_dup(cert->data, cert->len, &c);
    if(st == GDS_OK)
        st = gds_buf_dup(key->data, key->len, &k);
    if(st == GDS_OK) {
        pthread_mutex_lock(&e->lock);
        gds_buf oldCert = e->cert, oldKey = e->key;
        e->cert = c;
        e->key = k;
        pthread_mutex_unlock(&e->lock);
        c = oldCert;
        k = oldKey;
    }
    gds_buf_free(&c);
    gds_buf_free_secret(&k);
    return st;
}

void push_engine_kick(push_engine *e) {
    if(!e)
        return;
    pthread_mutex_lock(&e->lock);
    e->kick = true;
    pthread_cond_signal(&e->tickCond);
    pthread_mutex_unlock(&e->lock);
}

void push_engine_stop(push_engine *e) {
    if(!e)
        return;
    pthread_mutex_lock(&e->lock);
    e->stop = true;
    pthread_cond_broadcast(&e->tickCond);
    pthread_cond_broadcast(&e->workCond);
    pthread_mutex_unlock(&e->lock);
    if(e->tickStarted)
        pthread_join(e->tickThread, NULL);
    for(size_t i = 0; i < e->nWorkers; i++)
        pthread_join(e->workers[i], NULL);
    for(size_t i = 0; i < e->n; i++)
        target_free(e->targets[i]); /* nothing runs now */
    free((void *)e->targets);
    push_rejected_free(e->rejected);
    gds_buf_free(&e->cert);
    gds_buf_free_secret(&e->key);
    pthread_cond_destroy(&e->workCond);
    pthread_cond_destroy(&e->tickCond);
    pthread_mutex_destroy(&e->lock);
    free(e);
}

gds_status push_engine_status(push_engine *e, const char *uri, push_target_status *out) {
    memset(out, 0, sizeof(*out));
    if(!e || !uri)
        return GDS_EINVAL;
    gds_status st = GDS_ENOTFOUND;
    pthread_mutex_lock(&e->lock);
    for(size_t i = 0; i < e->n; i++) {
        const target *t = e->targets[i];
        if(strcmp(t->uri, uri) != 0)
            continue;
        out->known = t->st.known;
        out->certOurs = t->st.certOurs;
        out->certNotAfter = t->st.certNotAfter;
        out->trustListCurrent = t->st.tlValid && t->st.tlChangedAt == 0;
        out->failures = t->st.failures;
        out->lastResult = t->lastResult;
        out->jobs = t->jobs;
        out->trustListPushes = t->tlPushes;
        out->certificatePushes = t->certPushes;
        out->rejectedHarvests = t->harvests;
        memcpy(out->certHeld, t->held, sizeof(out->certHeld));
        st = GDS_OK;
        break;
    }
    pthread_mutex_unlock(&e->lock);
    return st;
}

size_t push_engine_open_dialogs(push_engine *e) {
    return e ? push_rejected_open(e->rejected) : 0;
}
