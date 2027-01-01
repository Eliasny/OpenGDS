/* OpenGDS integration test - the push scheduler (OpenGDS plan W3,
 * push_engine.c) inside an in-process GDS against the Auditor's
 * push_test_server (OPC 10000-12 v1.05.07 §7.7, §7.10).
 * SPDX-License-Identifier: MPL-2.0
 *
 * Usage: test_push_engine <push_test_server> <work-dir> <port>
 * (port: the device; port + 1: the GDS; port + 2: nobody; port + 3: a device
 * in the application setup state; port + 4: the device the target moves to;
 * port + 5: a device with room for one Session; port + 6: a device whose
 * rejected list is larger than one message)
 *
 * Besides its own CA the GDS trust list holds the Auditor's test CA
 * (trusted), an intermediate CA of it and an unrelated CA (both only in
 * IssuerCertificates). The device is first set up as `gdsadm push now
 * --server-cert` would: its self-signed certificate pinned, the GDS's trust
 * list written and a certificate from the unrelated CA. Then, with the push
 * engine running:
 *   issuer-only    the engine refuses the device: a CA in the issuer list
 *                  only completes chains and is not trusted (§7.8.2.8).
 *                  Nothing is pushed
 *   renew-foreign  with a certificate of the intermediate CA the chain
 *                  reaches the trusted test CA: the engine connects and
 *                  replaces the certificate, which the GDS CA did not issue,
 *                  at once (CreateSigningRequest, the GDS CA,
 *                  UpdateCertificate, ApplyChanges, §7.7.2). It leaves the
 *                  trust list alone: the device holds it already
 *   trust-list     a certificate added to the GDS trust list reaches the
 *                  device without anyone asking (§7.7.3)
 *   rejected       a client the device refused shows up as a "Register and
 *                  trust?" DialogCondition (GetRejectedList, §7.10.12;
 *                  Part 9 §5.6); a DiscoveryAdmin's Respond2 registers it
 *                  and trusts it, and the new list is pushed
 *   rejected-target  a refused client whose certificate has the device's own
 *                  ApplicationUri, a push target's: no dialog, because the
 *                  engine would take it for the device once it is trusted
 *   rejected-issuer-only  a refused client of the unrelated CA is as unknown
 *                  as a self-signed one: a dialog
 *   rejected-target-later  its application becomes a push target before the
 *                  answer: "Register and trust" is refused and trusts nothing,
 *                  "Ignore" closes the dialog
 *   back-off       an unreachable target fails with growing delays and
 *                  nothing is pushed
 *   standby        a STANDBY node runs no jobs; back to primary, the engine
 *                  looks at the device again and finds nothing to push
 *   moved          the target gets the endpoint of another device, which
 *                  trusts the GDS CA only: the list the first one holds is
 *                  pushed to it
 *   moved-reset    the dead target gets another endpoint, disabled: no
 *                  failures and no last result of the old one are left
 *   host-name      an endpoint whose host the device's certificate lacks:
 *                  reported and pushed, or enforced and nothing pushed; let
 *                  pass it is audited also when no session comes up
 *   own-cert       push_engine_set_cert: the next jobs present the new
 *                  certificate (one the device does not trust, so it lists
 *                  it), and after the old pair is set again they succeed
 *   held           enforce, a renewal due, and the record lacks the host the
 *                  engine dials: the trust list is pushed, nothing is signed,
 *                  logged and audited once, no further job while nothing is
 *                  due, renewed as soon as the record names the host. By
 *                  default it renews as before
 *   rejected-too-large  its harvest is given up and logged, and the push of the
 *                  same period is made over a new connection; with nothing to
 *                  push, no Session stays on the device
 *   setup-state    a device whose self-signed certificate the GDS trusts,
 *                  but which is in the application setup state (Annex G.2):
 *                  the job fails and nothing is pushed
 *   slot           the jobs went through a replaced scheduler (next_jobs,
 *                  job_done) */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/nodeids_gds.h>

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "client/gdsc_push.h"
#include "client/gdsc_session.h"
#include "common/limits.h"
#include "common/safeint.h"
#include "gds_access.h"
#include "gds_internal.h" /* gds_lock */
#include "gds_plugin.h"
#include "gds_server.h"
#include "own_cert.h"
#include "push/push_workflows.h"
#include "push_engine.h"
#include "push_rejected.h"
#include "store.h"
#include "test_ca.h"
#include "../unit/client_timeout.h"
#include "common/banned.h"

extern char **environ;

#define GDS_URI "urn:opengds:test:engine-gds"
#define SERVER_URI "urn:opengds:test:pushserver" /* push_test_server's own */
#define DEAD_URI "urn:opengds:test:engine-dead"
#define STRANGER_URI "urn:opengds:test:engine-stranger"
#define OUTSIDER_URI "urn:opengds:test:engine-outsider"
#define FRIEND_URI "urn:opengds:test:engine-friend"
#define CLIENT_URI "urn:opengds:test:engine-admin"
#define PASSWORD "engine-test-password"
#define WAIT_S 90

static int failures = 0;

static bool result(const char *name, bool ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "ok" : "not ok", name, detail ? " # " : "", detail ? detail : "");
    fflush(stdout);
    if(!ok)
        failures++;
    return ok;
}

static struct {
    const char *work;
    char devUrl[64], gdsUrl[64], setupUrl[64], movedUrl[64];
    UA_UInt16 gdsPort;
    pid_t device, setupDevice, movedDevice, fullDevice, manyDevice;
    testca_t testca, subca, outca; /* trusted; its intermediate; unrelated */
    gds_store *store;
    gds_ca *ca;
    gds_users users;
    gds_server *server;
    pthread_t serverThread;
    bool serverStarted;
    UA_Boolean running; /* written by the server thread's stop callback */
    push_engine *engine;
    push_engine_cfg pc; /* what the engine was started with */
    gds_buf gdsCert, gdsKey, caDer, crlDer, testcaDer, testcaCrl, devSelf, setupSelf;
    gds_buf subDer, subCrl, outDer, outCrl, movedSelf, fullSelf;
    /* the scheduler slot */
    unsigned long nextCalls, doneCalls;
} F;

/* ---- the scheduler slot: the built-in order, counted ---- */

static size_t counting_next(void *ctx, UA_DateTime now, size_t budget, const gds_push_job *due,
                            size_t nDue, size_t *picked) {
    (void)ctx;
    __atomic_add_fetch(&F.nextCalls, 1, __ATOMIC_RELAXED);
    return gds_push_next_jobs_default(NULL, now, budget, due, nDue, picked);
}

static void counting_done(void *ctx, const gds_push_job *job, UA_StatusCode r) {
    (void)ctx, (void)job, (void)r;
    __atomic_add_fetch(&F.doneCalls, 1, __ATOMIC_RELAXED);
}

/* ---- helpers ---- */

static void nap_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static push_target_status status_of(const char *uri) {
    push_target_status s;
    if(push_engine_status(F.engine, uri, &s) != GDS_OK)
        memset(&s, 0, sizeof(s));
    return s;
}

typedef bool (*cond_fn)(void);

static bool wait_for(cond_fn c, int seconds) {
    for(int i = 0; i < seconds * 10; i++) {
        if(c())
            return true;
        push_engine_kick(F.engine);
        nap_ms(100);
    }
    return c();
}

static gds_status write_file(const char *name, const gds_buf *b, char *path, size_t len) {
    gds_status s = gds_path(path, len, "%s/%s", F.work, name);
    return s == GDS_OK ? gds_file_write_atomic(path, b->data, b->len, 0644) : s;
}

static bool self_signed(const char *cn, const char *uri, UA_ByteString *cert,
                        UA_ByteString *key) {
    char subj[128], sanUri[256];
    (void)snprintf(subj, sizeof(subj), "CN=%s", cn);
    (void)snprintf(sanUri, sizeof(sanUri), "URI:%s", uri);
    UA_String subject[] = {UA_STRING(subj)};
    UA_String san[] = {UA_STRING(sanUri), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                NULL, key, cert) == UA_STATUSCODE_GOOD;
}

/* ---- the device ---- */

/* <work>/pki-<name>, <work>/<name>.log; opt, val, more, last: more arguments,
 * up to the first NULL */
static gds_status start_device_with(const char *bin, long portNo, const char *name,
                                    const char *opt, const char *val, const char *more,
                                    const char *last, pid_t *pid) {
    char pki[GDS_MAX_PATH], caf[GDS_MAX_PATH], crlf[GDS_MAX_PATH], gdsf[GDS_MAX_PATH],
        log[GDS_MAX_PATH], port[16];
    gds_status s;
    if((s = gds_path(pki, sizeof(pki), "%s/pki-%s", F.work, name)) != GDS_OK ||
       (s = gds_path(log, sizeof(log), "%s/%s.log", F.work, name)) != GDS_OK ||
       (s = gds_path(port, sizeof(port), "%ld", portNo)) != GDS_OK ||
       (s = write_file("gdsca.der", &F.caDer, caf, sizeof(caf))) != GDS_OK ||
       (s = write_file("gdsca.crl", &F.crlDer, crlf, sizeof(crlf))) != GDS_OK ||
       (s = write_file("gds.der", &F.gdsCert, gdsf, sizeof(gdsf))) != GDS_OK)
        return s;
    posix_spawn_file_actions_t fa;
    if(posix_spawn_file_actions_init(&fa) != 0)
        return GDS_ENOMEM;
    int rc = posix_spawn_file_actions_addopen(&fa, 1, log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if(rc == 0)
        rc = posix_spawn_file_actions_adddup2(&fa, 1, 2);
    char *argv[] = {(char *)(uintptr_t)bin, "--port", port, "--pki", pki, "--trust", caf, "--crl",
                    crlf, "--admin-cert", gdsf, (char *)(uintptr_t)opt, (char *)(uintptr_t)val,
                    (char *)(uintptr_t)more, (char *)(uintptr_t)last, NULL};
    if(rc == 0)
        rc = posix_spawn(pid, bin, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    return rc == 0 ? GDS_OK : GDS_EIO;
}

static gds_status start_device(const char *bin, long portNo, const char *name, const char *opt,
                               const char *val, pid_t *pid) {
    return start_device_with(bin, portNo, name, opt, val, NULL, NULL, pid);
}

static gds_status read_self_signed(const char *name, gds_buf *out) {
    char dir[GDS_MAX_PATH], p[GDS_MAX_PATH];
    gds_status s = gds_path(dir, sizeof(dir), "%s/pki-%s/ApplCerts/own/certs", F.work, name);
    DIR *d = s == GDS_OK ? opendir(dir) : NULL;
    if(!d)
        return GDS_ENOTFOUND;
    s = GDS_ENOTFOUND;
    const struct dirent *e;
    while(s == GDS_ENOTFOUND && (e = readdir(d)))
        if(strncmp(e->d_name, "selfsigned", 10) == 0 &&
           gds_path(p, sizeof(p), "%s/%s", dir, e->d_name) == GDS_OK)
            s = gds_file_read(p, GDS_MAX_CERT_SIZE, out);
    closedir(d);
    return s;
}

static const UA_NodeId *rsa_type(void) {
    static UA_NodeId t;
    t = GDSC_RSA_SHA256_APP_CERT;
    return &t;
}

/* It presents its first, self-signed certificate: self */
static bool wait_device(const char *name, const char *url, gds_buf *self) {
    for(int i = 0; i < 100; i++) {
        if(read_self_signed(name, self) == GDS_OK &&
           gdsc_wait_presents(url, rsa_type(), self, 0) == UA_STATUSCODE_GOOD)
            return true;
        gds_buf_free(self);
        nap_ms(100);
    }
    return false;
}

/* A session to the device at url as the GDS, trusting `trust` */
static gdsc_session *open_at(const char *url, const gds_buf *trust, size_t trustN) {
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = url;
    c.serverUri = SERVER_URI;
    c.cert = &F.gdsCert;
    c.key = &F.gdsKey;
    c.trust = trust;
    c.trustN = trustN;
    gds_buf crls[4] = {F.crlDer, F.testcaCrl, F.subCrl, F.outCrl};
    c.crls = crls;
    c.crlN = 4;
    c.identity = GDSC_IDENTITY_APP_CERT;
    c.hostCheck = GDSC_HOST_ENFORCE;
    gdsc_session *s = NULL;
    UA_StatusCode r = gdsc_session_open(&c, &s);
    if(r != UA_STATUSCODE_GOOD)
        fprintf(stderr, "device session: %s\n", UA_StatusCode_name(r));
    return s;
}

static gdsc_session *open_device(const gds_buf *trust, size_t trustN) {
    return open_at(F.devUrl, trust, trustN);
}

static gds_status sign_by(void *ctx, const gds_buf *csr, gds_buf *out, gds_buf *iss,
                          size_t *issN) {
    const testca_t *ca = ctx;
    gds_status s = testca_sign_csr(ca, csr, SERVER_URI, TESTCA_MAX_DAYS, out);
    *issN = 0;
    if(s == GDS_OK && (s = testca_cert_der(ca, &iss[0])) == GDS_OK)
        *issN = 1;
    return s;
}

/* What `gdsadm push now --server-cert` does, with a certificate of ca. now
 * vouches for the certificate the device presents */
static bool push_cert_of(testca_t *ca, const gds_buf *now) {
    UA_TrustListDataType tl;
    if(gds_server_get_trust_list(F.server, NULL, &tl) != GDS_OK)
        return false;
    gdsc_session *dev = open_device(now, 1);
    bool ok = false;
    if(dev) {
        push_job j;
        memset(&j, 0, sizeof(j));
        j.certificateGroup = GDSC_DEFAULT_APP_GROUP;
        j.trustListNode = GDSC_DEFAULT_APP_TRUSTLIST;
        j.certificateType = GDSC_RSA_SHA256_APP_CERT;
        j.trustList = &tl;
        j.sign = sign_by;
        j.signCtx = ca;
        push_report rep;
        ok = push_run(gdsc_session_client(dev), &j, &rep) == GDS_OK && rep.certificateUpdated;
        gdsc_session_close(dev);
        ok = ok && gdsc_wait_presents(F.devUrl, rsa_type(), &rep.issued, 20000) ==
                       UA_STATUSCODE_GOOD;
        push_report_clear(&rep);
    }
    UA_TrustListDataType_clear(&tl);
    return ok;
}

/* The TrustList of the device at url, which `trust` vouches for, holds cert */
static bool list_holds(const char *url, const gds_buf *trust, const UA_ByteString *cert) {
    gdsc_session *dev = open_at(url, trust, 1);
    if(!dev)
        return false;
    UA_TrustListDataType tl;
    UA_NodeId node = GDSC_DEFAULT_APP_TRUSTLIST;
    bool found = false;
    if(gdsc_trustlist_read(gdsc_session_client(dev), &node, &tl) == UA_STATUSCODE_GOOD) {
        for(size_t i = 0; i < tl.trustedCertificatesSize; i++)
            found = found || UA_ByteString_equal(&tl.trustedCertificates[i], cert);
        UA_TrustListDataType_clear(&tl);
    }
    gdsc_session_close(dev);
    return found;
}

static bool trusted_at(const char *url, const UA_ByteString *cert) {
    return list_holds(url, &F.caDer, cert);
}

static bool device_trusts(const UA_ByteString *cert) {
    return trusted_at(F.devUrl, cert);
}

static bool gds_trusts(const UA_ByteString *cert) {
    UA_TrustListDataType tl;
    if(gds_server_get_trust_list(F.server, NULL, &tl) != GDS_OK)
        return false;
    bool found = false;
    for(size_t i = 0; i < tl.trustedCertificatesSize; i++)
        found = found || UA_ByteString_equal(&tl.trustedCertificates[i], cert);
    UA_TrustListDataType_clear(&tl);
    return found;
}

/* ---- a client of the device that the device refuses ---- */

static void knock(const char *uri, const UA_ByteString *cert, const UA_ByteString *key) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_FATAL);
    UA_Client *c = NULL;
    if(UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, *cert, *key, NULL, 0, NULL, 0) ==
           UA_STATUSCODE_GOOD) {
        cfg.timeout = CLIENT_TIMEOUT_MS;
        cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri =
            UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(uri);
        c = UA_Client_newWithConfig(&cfg);
    }
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return;
    }
    (void)UA_Client_connect(c, F.devUrl); /* refused: the certificate is unknown */
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

/* ---- a DiscoveryAdmin on the GDS ---- */

static UA_Client *connect_disco(void) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    UA_Client *c = NULL;
    UA_ByteString ca = {F.caDer.len, F.caDer.data}, crl = {F.crlDer.len, F.crlDer.data};
    if(self_signed("engine test admin", CLIENT_URI, &cert, &key) &&
       UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, cert, key, &ca, 1, &crl, 1) ==
           UA_STATUSCODE_GOOD) {
        cfg.timeout = CLIENT_TIMEOUT_MS;
        cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri =
            UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
        c = UA_Client_newWithConfig(&cfg);
    }
    if(!c)
        UA_ClientConfig_clear(&cfg);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    for(int i = 0; c && i < 50 && r != UA_STATUSCODE_GOOD; i++) {
        r = UA_Client_connectUsername(c, F.gdsUrl, "disco", PASSWORD);
        if(r != UA_STATUSCODE_GOOD)
            nap_ms(100);
    }
    if(c && r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "connect to the GDS: %s\n", UA_StatusCode_name(r));
        UA_Client_delete(c);
        c = NULL;
    }
    return c;
}

/* The one "Rejected_..." dialog under the Push object */
static bool find_dialog(UA_Client *c, UA_NodeId *out) {
    UA_UInt16 ns = 0;
    if(UA_Client_NamespaceGetIndex(c, (UA_String[]){UA_STRING_STATIC(PUSH_NS_URI)}, &ns) !=
       UA_STATUSCODE_GOOD)
        return false;
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = UA_NODEID_NUMERIC(ns, PUSH_NODE_PUSH);
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    bd.includeSubtypes = true;
    bd.resultMask = UA_BROWSERESULTMASK_ALL;
    req.nodesToBrowse = &bd;
    req.nodesToBrowseSize = 1;
    UA_BrowseResponse res = UA_Client_Service_browse(c, req);
    bool found = false;
    for(size_t i = 0; res.resultsSize == 1 && i < res.results[0].referencesSize && !found; i++) {
        const UA_ReferenceDescription *r = &res.results[0].references[i];
        if(r->browseName.name.length > 9 && memcmp(r->browseName.name.data, "Rejected_", 9) == 0)
            found = UA_NodeId_copy(&r->nodeId.nodeId, out) == UA_STATUSCODE_GOOD;
    }
    UA_BrowseResponse_clear(&res);
    return found;
}

static UA_StatusCode respond2(UA_Client *c, const UA_NodeId *d, UA_Int32 resp) {
    UA_Variant in[2];
    UA_LocalizedText lt = UA_LOCALIZEDTEXT("en", "known contractor laptop");
    UA_Variant_setScalar(&in[0], &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&in[1], &lt, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, *d, UA_NODEID_NUMERIC(0, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2),
                                     2, in, &nOut, &out);
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* ---- the cases ---- */

static bool refused_twice(void) {
    return status_of(SERVER_URI).failures >= 2;
}

static void case_issuer_only(void) {
    bool ok = wait_for(refused_twice, WAIT_S);
    push_target_status s = status_of(SERVER_URI);
    char d[160];
    (void)snprintf(d, sizeof(d), "failures %u, certificate pushes %llu, trust list pushes %llu, %s",
                   s.failures, (unsigned long long)s.certificatePushes,
                   (unsigned long long)s.trustListPushes, UA_StatusCode_name(s.lastResult));
    result("issuer-only", ok && !s.known && s.certificatePushes == 0 && s.trustListPushes == 0 &&
                              s.lastResult == UA_STATUSCODE_BADCERTIFICATEUNTRUSTED,
           d);
}

static bool renewed(void) {
    push_target_status s = status_of(SERVER_URI);
    return s.certificatePushes >= 1 && s.certOurs && s.lastResult == UA_STATUSCODE_GOOD;
}

static void case_renew_foreign(void) {
    bool ok = push_cert_of(&F.subca, &F.outDer) && wait_for(renewed, WAIT_S);
    push_target_status s = status_of(SERVER_URI);
    char d[160];
    (void)snprintf(d, sizeof(d), "jobs %llu, certificate pushes %llu, trust list pushes %llu, %s",
                   (unsigned long long)s.jobs, (unsigned long long)s.certificatePushes,
                   (unsigned long long)s.trustListPushes, UA_StatusCode_name(s.lastResult));
    /* The device starts with the GDS CA; its first look may still push the
     * full trust list once. open62541's file store does not keep every CRL it
     * is given (one of the three GDS CA CRLs is lost), so the device's list
     * never matches and the first look of every primary term pushes it. */
    result("renew-foreign", ok && s.known && s.certificatePushes == 1 && s.trustListPushes <= 1 &&
                                s.trustListCurrent,
           d);
}

static unsigned long long tlPushesWanted;

static bool tl_pushed(void) {
    push_target_status s = status_of(SERVER_URI);
    return s.trustListPushes >= tlPushesWanted && s.trustListCurrent;
}

static void case_trust_list(void) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    bool ok = self_signed("engine test friend", FRIEND_URI, &cert, &key) &&
              gds_server_trust_certificate(F.server, "test", &cert, 10000) == GDS_OK;
    tlPushesWanted = status_of(SERVER_URI).trustListPushes + 1;
    ok = ok && wait_for(tl_pushed, WAIT_S) && device_trusts(&cert);
    result("trust-list", ok && status_of(SERVER_URI).certificatePushes == 1, NULL);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
}

static bool dialog_open(void) {
    return push_engine_open_dialogs(F.engine) == 1;
}

static bool dialog_gone(void) {
    return push_engine_open_dialogs(F.engine) == 0;
}

static void case_rejected(void) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    if(!result("rejected-setup", self_signed("engine test stranger", STRANGER_URI, &cert, &key),
               NULL))
        return;
    knock(STRANGER_URI, &cert, &key);
    bool opened = wait_for(dialog_open, WAIT_S);
    result("rejected-dialog", opened, NULL);
    UA_Client *c = opened ? connect_disco() : NULL;
    UA_NodeId d = UA_NODEID_NULL;
    bool found = c && find_dialog(c, &d);
    result("rejected-browse", found, NULL);
    tlPushesWanted = status_of(SERVER_URI).trustListPushes + 1;
    UA_StatusCode r = found ? respond2(c, &d, 0) : UA_STATUSCODE_BADNOTFOUND;
    result("rejected-respond", r == UA_STATUSCODE_GOOD, UA_StatusCode_name(r));
    /* registered as a Client, trusted, and pushed */
    UA_LocalizedText name = UA_LOCALIZEDTEXT("", "x");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(STRANGER_URI);
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    UA_NodeId id = UA_NODEID_NULL;
    bool created = true;
    bool registered = gds_server_register_application(F.server, "test", &rec, &id, &created) ==
                          GDS_OK &&
                      !created;
    bool pushed = gds_trusts(&cert) && wait_for(tl_pushed, WAIT_S) && device_trusts(&cert);
    result("rejected-trusted", registered && pushed, NULL);
    result("rejected-closed", wait_for(dialog_gone, WAIT_S), NULL);
    UA_NodeId_clear(&id);
    UA_NodeId_clear(&d);
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
}

/* The device's own list of refused certificates holds cert */
static bool device_rejected(const UA_ByteString *cert) {
    gdsc_session *dev = open_device(&F.caDer, 1);
    if(!dev)
        return false;
    UA_ByteString *certs = NULL;
    size_t n = 0;
    bool found = false;
    if(gdsc_get_rejected_list(gdsc_session_client(dev), &certs, &n) == UA_STATUSCODE_GOOD) {
        for(size_t i = 0; i < n; i++)
            found = found || UA_ByteString_equal(&certs[i], cert);
        UA_Array_delete(certs, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    gdsc_session_close(dev);
    return found;
}

static unsigned long long harvestsWanted;

static bool harvested(void) {
    return status_of(SERVER_URI).rejectedHarvests >= harvestsWanted;
}

static void case_rejected_target(void) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    bool ok = self_signed("engine test impostor", SERVER_URI, &cert, &key);
    if(ok)
        knock(SERVER_URI, &cert, &key);
    ok = ok && device_rejected(&cert);
    /* the first may have started before the knock, the second did not */
    harvestsWanted = status_of(SERVER_URI).rejectedHarvests + 2;
    ok = ok && wait_for(harvested, WAIT_S);
    char d[64];
    (void)snprintf(d, sizeof(d), "open dialogs %zu", push_engine_open_dialogs(F.engine));
    result("rejected-target", ok && dialog_gone() && !gds_trusts(&cert), d);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
}

static bool put_target(const char *uri, const char *url, bool enabled);

/* The dialog for cert (OUTSIDER_URI) is open; a disabled target counts too */
static void case_rejected_target_later(const UA_ByteString *cert) {
    bool ok = put_target(OUTSIDER_URI, "opc.tcp://outsider.invalid:4840", false);
    UA_Client *c = ok ? connect_disco() : NULL;
    UA_NodeId d = UA_NODEID_NULL;
    ok = c && find_dialog(c, &d);
    UA_StatusCode r = ok ? respond2(c, &d, 0) : UA_STATUSCODE_BADNOTFOUND;
    result("rejected-target-later",
           r == UA_STATUSCODE_BADREQUESTNOTALLOWED && !gds_trusts(cert) && dialog_open(),
           UA_StatusCode_name(r));
    r = ok ? respond2(c, &d, 1) : UA_STATUSCODE_BADNOTFOUND;
    result("rejected-target-ignore", r == UA_STATUSCODE_GOOD && dialog_gone() && !gds_trusts(cert),
           UA_StatusCode_name(r));
    UA_NodeId_clear(&d);
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

static void case_rejected_issuer_only(void) {
    gds_buf cert = {0}, key = {0};
    bool ok = testca_issue(&F.outca, "OpenGDS Auditor TEST outsider", OUTSIDER_URI, "localhost",
                           TESTCA_MAX_DAYS, &cert, &key) == GDS_OK;
    UA_ByteString c = {cert.len, cert.data}, k = {key.len, key.data};
    if(ok)
        knock(OUTSIDER_URI, &c, &k);
    if(result("rejected-issuer-only", ok && wait_for(dialog_open, WAIT_S), NULL))
        case_rejected_target_later(&c);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
}

static bool dead_failed_twice(void) {
    return status_of(DEAD_URI).failures >= 2;
}

static void case_backoff(void) {
    bool ok = wait_for(dead_failed_twice, WAIT_S);
    push_target_status s = status_of(DEAD_URI);
    char d[120];
    (void)snprintf(d, sizeof(d), "jobs %llu, failures %u, %s", (unsigned long long)s.jobs,
                   s.failures, UA_StatusCode_name(s.lastResult));
    result("back-off", ok && !s.known && s.jobs == s.failures &&
                           s.lastResult != UA_STATUSCODE_GOOD && s.certificatePushes == 0,
           d);
}

static unsigned long long jobsBefore;

static bool looked_again(void) {
    push_target_status s = status_of(SERVER_URI);
    return s.jobs > jobsBefore && s.known && s.lastResult == UA_STATUSCODE_GOOD;
}

static void case_standby(void) {
    if(!result("standby-role", gds_server_set_role(F.server, GDS_NODE_STANDBY, 100, 0) == GDS_OK,
               NULL))
        return;
    /* a job that started before may still finish: wait until the counts
     * have held for 1 s (slow under TSan: a connect can take seconds) */
    unsigned long long dead = status_of(DEAD_URI).jobs, dev = status_of(SERVER_URI).jobs;
    for(int held = 0, i = 0; held < 10 && i < 10 * WAIT_S; i++) {
        nap_ms(100);
        unsigned long long d2 = status_of(DEAD_URI).jobs, v2 = status_of(SERVER_URI).jobs;
        held = d2 == dead && v2 == dev ? held + 1 : 0;
        dead = d2;
        dev = v2;
    }
    for(int i = 0; i < 40; i++) { /* 4 s: the dead target would have been retried */
        push_engine_kick(F.engine);
        nap_ms(100);
    }
    result("standby-idle", status_of(DEAD_URI).jobs == dead && status_of(SERVER_URI).jobs == dev,
           NULL);
    push_target_status before = status_of(SERVER_URI);
    jobsBefore = before.jobs;
    bool ok = gds_server_set_role(F.server, GDS_NODE_PRIMARY, 255, 0) == GDS_OK &&
              wait_for(looked_again, WAIT_S);
    push_target_status after = status_of(SERVER_URI);
    result("primary-again", ok && after.certificatePushes == before.certificatePushes &&
                                after.trustListPushes <= before.trustListPushes + 1 &&
                                after.trustListCurrent && after.certOurs,
           NULL);
}

static UA_StatusCode resultWanted;

static bool has_result(void) {
    return status_of(SERVER_URI).lastResult == resultWanted;
}

static bool target(const char *uri, const char *url);

static unsigned long long certPushesWanted;

static bool moved_pushed(void) {
    push_target_status s = status_of(SERVER_URI);
    return s.certificatePushes >= certPushesWanted && s.lastResult == UA_STATUSCODE_GOOD;
}

/* The first device holds the current list; the second one, which the target
 * moves to, does not */
static void case_moved(const char *bin, long port) {
    bool ok = start_device(bin, port, "moved", NULL, NULL, &F.movedDevice) == GDS_OK &&
              wait_device("moved", F.movedUrl, &F.movedSelf);
    const UA_ByteString self = {F.movedSelf.len, F.movedSelf.data};
    tlPushesWanted = status_of(SERVER_URI).trustListPushes + 1;
    ok = ok && gds_server_trust_certificate(F.server, "test", &self, 10000) == GDS_OK &&
         wait_for(tl_pushed, WAIT_S);
    certPushesWanted = status_of(SERVER_URI).certificatePushes + 1;
    ok = ok && target(SERVER_URI, F.movedUrl) && wait_for(moved_pushed, WAIT_S);
    const UA_ByteString testca = {F.testcaDer.len, F.testcaDer.data};
    result("moved", ok && trusted_at(F.movedUrl, &testca),
           UA_StatusCode_name(status_of(SERVER_URI).lastResult));
}

static bool dead_forgotten(void) {
    push_target_status s = status_of(DEAD_URI);
    return s.failures == 0 && s.lastResult == UA_STATUSCODE_GOOD && !s.known;
}

/* A disabled target runs no job, so what is left of the old endpoint stays
 * to be seen */
static void case_moved_reset(void) {
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u/moved", (unsigned)F.gdsPort + 1u);
    push_target_status before = status_of(DEAD_URI);
    bool ok = before.failures > 0 && before.lastResult != UA_STATUSCODE_GOOD &&
              put_target(DEAD_URI, url, false) && wait_for(dead_forgotten, WAIT_S);
    result("moved-reset", ok && status_of(DEAD_URI).jobs >= before.jobs, NULL);
}

/* ---- a certificate that does not name the host of the endpoint ---- */

static const char *auditWanted;

static bool audit_row(void *count, const gds_audit_row *row) {
    const size_t n = strlen(auditWanted);
    for(size_t i = 0; row->body.len >= n && i <= row->body.len - n; i++)
        if(memcmp(row->body.data + i, auditWanted, n) == 0) {
            (*(size_t *)count)++;
            break;
        }
    return true;
}

/* How many audit events hold text; SIZE_MAX: the store cannot be read */
static size_t audit_count(const char *text) {
    size_t count = 0;
    auditWanted = text;
    gds_lock(F.server);
    const gds_status s = gds_store_audit_scan(F.store, 0, audit_row, &count);
    gds_unlock(F.server);
    return s == GDS_OK ? count : SIZE_MAX;
}

static bool audited(const char *text) {
    const size_t n = audit_count(text);
    return n > 0 && n != SIZE_MAX;
}

/* A new certificate for the device's TrustList: whether the push delivers it */
static bool trust_new(const char *cn, UA_ByteString *cert) {
    UA_ByteString key = UA_BYTESTRING_NULL;
    const bool ok = self_signed(cn, FRIEND_URI, cert, &key) &&
                    gds_server_trust_certificate(F.server, "test", cert, 10000) == GDS_OK;
    UA_ByteString_clear(&key);
    return ok;
}

static bool restart_engine(bool enforce) {
    push_engine_stop(F.engine);
    F.engine = NULL;
    F.pc.enforceHostName = enforce;
    return push_engine_start(&F.pc, &F.engine) == GDS_OK;
}

/* A mismatch that was let pass is audited also when no session comes up
 * (OPC 10000-4 §6.1.3). This device has room for one Session and the test
 * holds it, so the engine's is refused after the certificate check */
static void case_host_name_no_session(const char *bin, long port) {
    char url[64], other[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://localhost:%ld", port);
    (void)snprintf(other, sizeof(other), "opc.tcp://127.0.1:%ld", port);
    static const char words[] = "does not name the host 127.0.1";
    bool ok = start_device(bin, port, "full", "--max-sessions", "1", &F.fullDevice) == GDS_OK &&
              wait_device("full", url, &F.fullSelf);
    const UA_ByteString self = {F.fullSelf.len, F.fullSelf.data};
    ok = ok && gds_server_trust_certificate(F.server, "test", &self, 10000) == GDS_OK;
    gdsc_session *held = ok ? open_at(url, &F.fullSelf, 1) : NULL;
    resultWanted = UA_STATUSCODE_BADTOOMANYSESSIONS;
    ok = held && !audited(words) && target(SERVER_URI, other) && wait_for(has_result, WAIT_S);
    /* one job has run (the next is a back-off away): one event */
    result("host-name-no-session", ok && audit_count(words) == 1 && audited("no session came up"),
           UA_StatusCode_name(status_of(SERVER_URI).lastResult));
    /* and nothing was pushed: the GDS trusts the test CA, the device not */
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    UA_NodeId node = GDSC_DEFAULT_APP_TRUSTLIST;
    ok = held && gdsc_trustlist_read(gdsc_session_client(held), &node, &tl) == UA_STATUSCODE_GOOD;
    const UA_ByteString testca = {F.testcaDer.len, F.testcaDer.data};
    for(size_t i = 0; ok && i < tl.trustedCertificatesSize; i++)
        ok = !UA_ByteString_equal(&tl.trustedCertificates[i], &testca);
    result("host-name-no-session-nothing-pushed", ok, NULL);
    UA_TrustListDataType_clear(&tl);
    gdsc_session_close(held);
}

static const UA_ByteString *certWanted;

static bool device_has_it(void) {
    return device_trusts(certWanted);
}

/* "127.1" is the device's address and in no name of its certificate. By
 * default the push goes on and says so in the audit log; with
 * push_hostname_check = enforce nothing is pushed */
static void case_host_name(long port) {
    char other[64];
    (void)snprintf(other, sizeof(other), "opc.tcp://127.1:%ld", port);
    static const char words[] = "does not name the host 127.1";
    UA_ByteString first = UA_BYTESTRING_NULL, second = UA_BYTESTRING_NULL;
    bool ok = !audited(words) && target(SERVER_URI, other) && trust_new("by default", &first);
    /* the device is asked, not the counts: a job under way when the target
     * changed is on the device before, and counts as a push all the same */
    certWanted = &first;
    ok = ok && wait_for(device_has_it, WAIT_S);
    result("host-name-report", ok && audited(words) && audited("InvalidHostname"), NULL);

    resultWanted = UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID;
    ok = restart_engine(true) && trust_new("enforced", &second) && wait_for(has_result, WAIT_S);
    push_target_status s = status_of(SERVER_URI);
    result("host-name-enforce",
           ok && s.trustListPushes == 0 && s.certificatePushes == 0 && !device_trusts(&second),
           UA_StatusCode_name(s.lastResult));

    ok = target(SERVER_URI, F.devUrl);
    tlPushesWanted = 1;
    result("host-name-enforce-right", ok && wait_for(tl_pushed, WAIT_S) && device_trusts(&second),
           NULL);
    UA_ByteString_clear(&first);
    UA_ByteString_clear(&second);
}

static bool job_failed(void) {
    return status_of(SERVER_URI).lastResult != UA_STATUSCODE_GOOD;
}

/* The engine has its own copies: the caller's are gone when the jobs run. The
 * device refuses a certificate it does not trust and keeps it in its rejected
 * list, which shows which one the engine presented */
static void case_own_cert(void) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    bool ok = self_signed("engine test renewed", GDS_URI, &cert, &key);
    gds_buf c = {cert.data, cert.length}, k = {key.data, key.length};
    ok = ok && !device_rejected(&cert) && push_engine_set_cert(F.engine, &c, &k) == GDS_OK;
    UA_ByteString seen = UA_BYTESTRING_NULL;
    ok = ok && UA_ByteString_copy(&cert, &seen) == UA_STATUSCODE_GOOD;
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    ok = ok && wait_for(job_failed, WAIT_S) && device_rejected(&seen);
    result("own-cert-new", ok, UA_StatusCode_name(status_of(SERVER_URI).lastResult));
    resultWanted = UA_STATUSCODE_GOOD;
    ok = ok && push_engine_set_cert(F.engine, &F.gdsCert, &F.gdsKey) == GDS_OK &&
         wait_for(has_result, WAIT_S);
    result("own-cert-back", ok, UA_StatusCode_name(status_of(SERVER_URI).lastResult));
    UA_ByteString_clear(&seen);
}

/* ---- a renewal held back (push_hostname_check = enforce) ---- */

/* The record of the target, with the DiscoveryUrls disc from now on.
 * Registering its ApplicationUri again gives the id and changes nothing */
static bool set_record(const char *uri, UA_String *disc, size_t discN) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Engine test device");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = disc;
    rec.discoveryUrlsSize = discN;
    UA_NodeId id = UA_NODEID_NULL;
    bool created = false;
    bool ok = gds_server_register_application(F.server, "test", &rec, &id, &created) == GDS_OK;
    gds_lock(F.server);
    ok = ok && gds_store_app_update(F.store, &id.identifier.guid, &rec) == GDS_OK;
    gds_unlock(F.server);
    UA_NodeId_clear(&id);
    return ok;
}

static bool count_cert(void *count, const gds_cert_row *row) {
    (void)row;
    (*(size_t *)count)++;
    return true;
}

/* How many certificates the CA has issued; SIZE_MAX: the store cannot say */
static size_t issued(void) {
    size_t count = 0;
    gds_lock(F.server);
    const gds_status s = gds_store_cert_scan(F.store, count_cert, &count);
    gds_unlock(F.server);
    return s == GDS_OK ? count : SIZE_MAX;
}

/* How often text is in the file */
static size_t in_file(const char *path, const char *text) {
    gds_buf b = {0};
    if(gds_file_read(path, (size_t)4 * 1024 * 1024, &b) != GDS_OK)
        return SIZE_MAX;
    const size_t n = strlen(text);
    size_t count = 0;
    for(size_t i = 0; b.len >= n && i <= b.len - n; i++)
        count += memcmp(b.data + i, text, n) == 0;
    gds_buf_free(&b);
    return count;
}

/* stderr into <work>/<name>, so that the engine's lines can be counted;
 * returns what to give log_back, -1: not redirected */
static int log_to(const char *name, char *path, size_t len) {
    if(gds_path(path, len, "%s/%s", F.work, name) != GDS_OK)
        return -1;
    (void)fflush(stderr);
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
    int was = fd >= 0 ? dup(2) : -1;
    if(was >= 0 && dup2(fd, 2) < 0) {
        (void)close(was);
        was = -1;
    }
    if(fd >= 0)
        (void)close(fd);
    return was;
}

static void log_back(int was) {
    if(was < 0)
        return;
    (void)fflush(stderr);
    if(dup2(was, 2) < 0)
        printf("# stderr stays redirected\n");
    (void)close(was);
}

static bool held_looked_twice(void) {
    const push_target_status s = status_of(SERVER_URI);
    return s.jobs >= jobsBefore + 2 && tl_pushed();
}

static bool held_said(void) {
    const push_target_status s = status_of(SERVER_URI);
    return s.jobs >= 1 && s.certHeld[0];
}

/* Held, the target gets no job however often the engine looks */
static bool held_stays_quiet(unsigned long long *jobs, unsigned long long *after) {
    *jobs = status_of(SERVER_URI).jobs;
    for(int i = 0; i < 20; i++) {
        push_engine_kick(F.engine);
        nap_ms(100);
    }
    *after = status_of(SERVER_URI).jobs;
    return *after == *jobs;
}

static bool cert_renewed(void) {
    const push_target_status s = status_of(SERVER_URI);
    return s.certificatePushes >= 1 && s.lastResult == UA_STATUSCODE_GOOD && !s.certHeld[0];
}

static bool mismatch_audited(void) {
    return audited("does not name the host 127.0.0.1");
}

/* A new device takes the port of the one with room for one Session. It
 * presents its self-signed certificate, which names 127.0.0.1, the endpoint.
 * The record names localhost only. The test asks the device for its trust
 * list only while no engine runs */
static void case_held(const char *bin, long port) {
    char url[64], named[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%ld", port);
    (void)snprintf(named, sizeof(named), "opc.tcp://localhost:%ld", port);
    UA_String disc[2] = {UA_STRING(named), UA_STRING(url)};
    static const char words[] = "its certificate is not renewed: the record names localhost and "
                                "the engine dials 127.0.0.1";
    static const char over[] = "its certificate is no longer held back";
    push_engine_stop(F.engine);
    F.engine = NULL;
    char log[GDS_MAX_PATH];
    const size_t before = issued();
    if(F.fullDevice > 0) {
        (void)kill(F.fullDevice, SIGTERM);
        (void)waitpid(F.fullDevice, NULL, 0);
        F.fullDevice = 0;
    }
    gds_buf_free(&F.fullSelf);
    bool ok = start_device(bin, port, "held", NULL, NULL, &F.fullDevice) == GDS_OK &&
              wait_device("held", named, &F.fullSelf);
    const UA_ByteString self = {F.fullSelf.len, F.fullSelf.data};
    ok = ok && gds_server_trust_certificate(F.server, "test", &self, 10000) == GDS_OK &&
         set_record(SERVER_URI, disc, 1) && target(SERVER_URI, url);
    const int was = log_to("engine-held.log", log, sizeof(log));
    ok = ok && was >= 0 && restart_engine(true);
    UA_ByteString friend = UA_BYTESTRING_NULL;
    tlPushesWanted = 1;
    ok = ok && wait_for(tl_pushed, WAIT_S);
    jobsBefore = status_of(SERVER_URI).jobs;
    tlPushesWanted = 2;
    ok = ok && trust_new("while held", &friend) && wait_for(held_looked_twice, WAIT_S);
    const push_target_status held = status_of(SERVER_URI);
    push_engine_stop(F.engine);
    F.engine = NULL;
    result("held-trust-list", ok && list_holds(named, &F.fullSelf, &friend),
           UA_StatusCode_name(held.lastResult));
    result("held-nothing-signed",
           ok && issued() == before && held.certificatePushes == 0 &&
               gdsc_wait_presents(named, rsa_type(), &F.fullSelf, 0) == UA_STATUSCODE_GOOD,
           NULL);
    result("held-status", ok && held.lastResult == UA_STATUSCODE_GOOD && held.failures == 0 &&
                              strncmp(held.certHeld, words, sizeof(words) - 1) == 0,
           held.certHeld);
    result("held-once", ok && in_file(log, words) == 1 && in_file(log, over) == 0 &&
                            audit_count(words) == 1,
           NULL);

    /* the record gains the address; a new engine says the hold again, so
     * this one holds first. No rejected list and a back-off of an hour: only
     * the hold's end gives a job */
    F.pc.rejectedS = 0;
    F.pc.backoffMaxS = 3600;
    ok = ok && restart_engine(true) && wait_for(held_said, WAIT_S);
    unsigned long long jobs = 0, after = 0;
    const bool quiet = ok && held_stays_quiet(&jobs, &after);
    char d[64];
    (void)snprintf(d, sizeof(d), "jobs %llu, then %llu", jobs, after);
    result("held-quiet", quiet, d);
    ok = ok && set_record(SERVER_URI, disc, 2) && wait_for(cert_renewed, WAIT_S);
    log_back(was);
    result("held-corrected",
           ok && issued() == before + 1 && in_file(log, words) == 2 && in_file(log, over) == 1 &&
               audit_count(words) == 2,
           NULL);

    /* by default the same record is renewed from, and the mismatch of what it
     * gives is reported. The device's certificate counts as foreign here, so
     * that a renewal is due */
    push_engine_stop(F.engine);
    F.engine = NULL;
    F.pc.issuers = &F.outDer;
    F.pc.rejectedS = 1;
    F.pc.backoffMaxS = 2;
    ok = ok && set_record(SERVER_URI, disc, 1) && !mismatch_audited();
    const int again = log_to("engine-report.log", log, sizeof(log));
    ok = ok && again >= 0 && restart_engine(false) && wait_for(cert_renewed, WAIT_S) &&
         wait_for(mismatch_audited, WAIT_S);
    push_engine_stop(F.engine);
    F.engine = NULL;
    log_back(again);
    result("held-not-by-default",
           ok && issued() > before + 1 && in_file(log, "is not renewed") == 0 &&
               in_file(log, "does not name the host 127.0.0.1") > 0,
           NULL);
    F.pc.issuers = &F.caDer;
    result("held-engine-back", restart_engine(true), NULL);
    UA_ByteString_clear(&friend);
}

/* The target moves to a device in setup. Its self-signed certificate
 * is refused until the GDS trusts it: a trusted certificate need not be a CA */
static void case_setup_state(const char *bin, long port) {
    bool ok = start_device(bin, port, "setup", "--setup", NULL, &F.setupDevice) == GDS_OK &&
              wait_device("setup", F.setupUrl, &F.setupSelf) && target(SERVER_URI, F.setupUrl);
    resultWanted = UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
    ok = ok && wait_for(has_result, WAIT_S);
    push_target_status before = status_of(SERVER_URI);
    result("setup-untrusted", ok, UA_StatusCode_name(before.lastResult));
    const UA_ByteString self = {F.setupSelf.len, F.setupSelf.data};
    resultWanted = UA_STATUSCODE_BADINVALIDSTATE;
    ok = ok && gds_server_trust_certificate(F.server, "test", &self, 10000) == GDS_OK &&
         wait_for(has_result, WAIT_S);
    push_target_status after = status_of(SERVER_URI);
    char d[160];
    (void)snprintf(d, sizeof(d), "certificate pushes %llu, trust list pushes %llu, %s",
                   (unsigned long long)(after.certificatePushes - before.certificatePushes),
                   (unsigned long long)(after.trustListPushes - before.trustListPushes),
                   UA_StatusCode_name(after.lastResult));
    result("setup-state", ok && !after.known &&
                              after.certificatePushes == before.certificatePushes &&
                              after.trustListPushes == before.trustListPushes,
           d);
}

static unsigned long long certPushesBefore, harvestsBefore;

static bool harvested_anew(void) {
    return status_of(SERVER_URI).rejectedHarvests > harvestsBefore;
}

/* The engine's line for the harvest that it gives up */
#define GIVEN_UP "opengds: push: " SERVER_URI ": GetRejectedList: BadSecureChannelClosed and " \
                 "the connection is closed, as by an answer of more than 1310720 bytes"

/* The device is started again with room for one Session. Nothing is to be
 * pushed, and the harvest of a period leaves no Session behind: that of the
 * next one gets its own */
static void case_rejected_too_large_again(const char *bin, long port) {
    const unsigned long long pushed = status_of(SERVER_URI).certificatePushes;
    bool ok = F.manyDevice > 0 && kill(F.manyDevice, SIGTERM) == 0 &&
              waitpid(F.manyDevice, NULL, 0) == F.manyDevice;
    if(ok)
        F.manyDevice = 0;
    char log[GDS_MAX_PATH];
    const int was = log_to("engine-few.log", log, sizeof(log));
    ok = ok && was >= 0 &&
         start_device_with(bin, port, "many", "--max-sessions", "1", "--many-rejected", NULL,
                           &F.manyDevice) == GDS_OK;
    harvestsBefore = status_of(SERVER_URI).rejectedHarvests + 1; /* two more */
    ok = ok && wait_for(harvested_anew, WAIT_S);
    const push_target_status st = status_of(SERVER_URI);
    result("rejected-too-large-session",
           ok && st.certificatePushes == pushed && in_file(log, GIVEN_UP) >= 2 &&
               in_file(log, "BadTooManySessions") == 0,
           UA_StatusCode_name(st.lastResult));
    log_back(was);
}

/* The target moves to a device whose rejected list is larger than one message:
 * the harvest is given up, the push of the same period is made over a new
 * connection */
static void case_rejected_too_large(const char *bin, long port) {
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://localhost:%ld", port);
    gds_buf self = {0};
    certPushesBefore = status_of(SERVER_URI).certificatePushes;
    harvestsBefore = status_of(SERVER_URI).rejectedHarvests;
    bool ok = start_device(bin, port, "many", "--many-rejected", NULL, &F.manyDevice) == GDS_OK &&
              wait_device("many", url, &self);
    const UA_ByteString cert = {self.len, self.data};
    ok = ok && gds_server_trust_certificate(F.server, "test", &cert, 10000) == GDS_OK;
    char log[GDS_MAX_PATH];
    const int was = log_to("engine-many.log", log, sizeof(log));
    ok = ok && was >= 0 && target(SERVER_URI, url);
    ok = ok && wait_for(harvested_anew, WAIT_S);
    /* the job that gave up the harvest is the one that pushed */
    push_target_status st = status_of(SERVER_URI);
    const bool given = ok && in_file(log, GIVEN_UP) >= 1;
    result("rejected-too-large-harvest", given, NULL);
    result("rejected-too-large-push",
           given && st.certificatePushes > certPushesBefore && st.lastResult == UA_STATUSCODE_GOOD,
           UA_StatusCode_name(st.lastResult));
    log_back(was);
    gds_buf_free(&self);
}

/* ---- the Session after a change ---- */

static bool stop_device(pid_t *pid) {
    const bool ok = *pid > 0 && kill(*pid, SIGTERM) == 0 && waitpid(*pid, NULL, 0) == *pid;
    if(ok)
        *pid = 0;
    return ok;
}

#define LEFT_OPEN "opengds: push: " SERVER_URI ": the Session could not be closed after the change: "

static bool cert_pushed_anew(void) {
    return status_of(SERVER_URI).certificatePushes > certPushesBefore;
}

/* The target moves to a new device with room for one Session. It gets a
 * certificate, closes the SecureChannel (7.10.9), and the job of the next
 * period gets its own Session at once */
static void case_session_closed(const char *bin, long port) {
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://localhost:%ld", port);
    gds_buf self = {0};
    bool ok = stop_device(&F.manyDevice) &&
              start_device(bin, port, "one", "--max-sessions", "1", &F.manyDevice) == GDS_OK &&
              wait_device("one", url, &self);
    const UA_ByteString cert = {self.len, self.data};
    ok = ok && gds_server_trust_certificate(F.server, "test", &cert, 10000) == GDS_OK;
    char log[GDS_MAX_PATH];
    const int was = log_to("engine-one.log", log, sizeof(log));
    certPushesBefore = status_of(SERVER_URI).certificatePushes;
    ok = ok && was >= 0 && target(SERVER_URI, url) && wait_for(cert_pushed_anew, WAIT_S);
    harvestsBefore = status_of(SERVER_URI).rejectedHarvests;
    ok = ok && wait_for(harvested_anew, WAIT_S);
    const push_target_status st = status_of(SERVER_URI);
    log_back(was);
    result("session-closed-after-push",
           ok && st.lastResult == UA_STATUSCODE_GOOD &&
               in_file(log, "BadTooManySessions") == 0 && in_file(log, LEFT_OPEN) == 0,
           UA_StatusCode_name(st.lastResult));
    gds_buf_free(&self);
}

static char leftLog[GDS_MAX_PATH];

static bool left_said(void) {
    const size_t n = in_file(leftLog, LEFT_OPEN);
    return n > 0 && n != SIZE_MAX;
}

/* A device that restarts for its certificate and is not back in time: the
 * job fails as for any such device, and one line says what it keeps */
static void case_session_left(const char *bin, long port) {
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://localhost:%ld", port);
    gds_buf self = {0};
    bool ok = stop_device(&F.manyDevice) &&
              start_device_with(bin, port, "away", "--variant", "restarts", "--away", "60",
                                &F.manyDevice) == GDS_OK &&
              wait_device("away", url, &self);
    const UA_ByteString cert = {self.len, self.data};
    ok = ok && gds_server_trust_certificate(F.server, "test", &cert, 10000) == GDS_OK;
    const int was = log_to("engine-away.log", leftLog, sizeof(leftLog));
    F.pc.presentTimeoutMs = 3000; /* well under --away */
    ok = ok && was >= 0 && restart_engine(true) && target(SERVER_URI, url) &&
         wait_for(left_said, WAIT_S);
    const push_target_status st = status_of(SERVER_URI);
    push_engine_stop(F.engine);
    F.engine = NULL;
    log_back(was);
    result("session-left-said",
           ok && in_file(leftLog, LEFT_OPEN) == 1 &&
               in_file(leftLog, "does not present the new certificate: ") == 1 &&
               st.certificatePushes == 0 && st.lastResult != UA_STATUSCODE_GOOD,
           UA_StatusCode_name(st.lastResult));
    F.pc.presentTimeoutMs = 20000;
    result("session-left-engine-back", restart_engine(true), NULL);
    gds_buf_free(&self);
}

/* ---- set-up ---- */

static bool write_users(void) {
    char path[GDS_MAX_PATH], cred[256], text[1024];
    static const uint8_t pw[] = PASSWORD;
    if(gds_path(path, sizeof(path), "%s/users", F.work) != GDS_OK ||
       gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) != GDS_OK)
        return false;
    int n = snprintf(text, sizeof(text), "disco DiscoveryAdmin %s\n", cred);
    return n > 0 && (size_t)n < sizeof(text) &&
           gds_file_write_atomic(path, text, (size_t)n, 0600) == GDS_OK &&
           gds_users_load(path, &F.users) == GDS_OK;
}

static UA_ByteString view(const gds_buf *b) {
    return (UA_ByteString){b->len, b->data};
}

/* The GDS trust list also trusts the Auditor's test CA. Its intermediate and
 * the unrelated CA are issuers only. */
static bool seed_trust_list(void) {
    UA_ByteString certs[1] = {view(&F.testcaDer)}, crls[1] = {view(&F.testcaCrl)};
    UA_ByteString issuers[2] = {view(&F.subDer), view(&F.outDer)};
    UA_ByteString issuerCrls[2] = {view(&F.subCrl), view(&F.outCrl)};
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    tl.trustedCertificates = certs;
    tl.trustedCertificatesSize = 1;
    tl.trustedCrls = crls;
    tl.trustedCrlsSize = 1;
    tl.issuerCertificates = issuers;
    tl.issuerCertificatesSize = 2;
    tl.issuerCrls = issuerCrls;
    tl.issuerCrlsSize = 2;
    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(UA_encodeBinary(&tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &enc, NULL) !=
       UA_STATUSCODE_GOOD)
        return false;
    gds_buf b = {enc.data, enc.length};
    bool ok = gds_store_tl_put(F.store, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
                               &b, UA_DateTime_now()) == GDS_OK;
    UA_ByteString_clear(&enc);
    return ok;
}

static bool put_target(const char *uri, const char *url, bool enabled) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Engine test device");
    UA_String disc = UA_STRING((char *)(uintptr_t)url);
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    UA_NodeId id = UA_NODEID_NULL;
    bool created = false;
    bool ok = gds_server_register_application(F.server, "test", &rec, &id, &created) == GDS_OK;
    gds_lock(F.server);
    ok = ok && gds_store_push_target_put(F.store, &id.identifier.guid, url, enabled) == GDS_OK;
    gds_unlock(F.server);
    UA_NodeId_clear(&id);
    return ok;
}

static bool target(const char *uri, const char *url) {
    return put_target(uri, url, true);
}

static void *server_main(void *p) {
    (void)p;
    if(gds_server_run(F.server, &F.running) != GDS_OK)
        fprintf(stderr, "gds_server_run failed\n");
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

static bool make_test_cas(const char *dir) {
    return testca_load_or_create(&F.testca, dir, "OpenGDS Auditor TEST engine CA") == GDS_OK &&
           testca_cert_der(&F.testca, &F.testcaDer) == GDS_OK &&
           testca_crl_der(&F.testca, &F.testcaCrl) == GDS_OK &&
           testca_create_sub(&F.subca, &F.testca, "OpenGDS Auditor TEST engine sub CA") == GDS_OK &&
           testca_cert_der(&F.subca, &F.subDer) == GDS_OK &&
           testca_crl_der(&F.subca, &F.subCrl) == GDS_OK;
}

static bool make_unrelated_ca(const char *dir) {
    return testca_load_or_create(&F.outca, dir, "OpenGDS Auditor TEST unrelated CA") == GDS_OK &&
           testca_cert_der(&F.outca, &F.outDer) == GDS_OK &&
           testca_crl_der(&F.outca, &F.outCrl) == GDS_OK;
}

static bool setup(const char *bin, long devPort) {
    char db[GDS_MAX_PATH], caDir[GDS_MAX_PATH], tcaDir[GDS_MAX_PATH], ucaDir[GDS_MAX_PATH],
        data[GDS_MAX_PATH];
    if(gds_mkdirs(F.work, 0700) != GDS_OK ||
       gds_path(db, sizeof(db), "%s/store.db", F.work) != GDS_OK ||
       gds_path(caDir, sizeof(caDir), "%s/ca", F.work) != GDS_OK ||
       gds_path(tcaDir, sizeof(tcaDir), "%s/testca", F.work) != GDS_OK ||
       gds_path(ucaDir, sizeof(ucaDir), "%s/unrelatedca", F.work) != GDS_OK ||
       gds_path(data, sizeof(data), "%s/gds-data", F.work) != GDS_OK)
        return false;
    (void)unlink(db);
    static uint8_t pw[] = "engine-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gdsd_own_params op = {data, GDS_URI, "OpenGDS engine test", "urn:opengds:test", "localhost",
                          F.gdsPort, 0, NULL, 0, true};
    if(!result("setup-pki",
               gds_store_open(db, &F.store) == GDS_OK && gds_ca_openssl_open(&cc, &F.ca) == GDS_OK &&
                   gds_ca_get_ca_cert(F.ca, &F.caDer) == GDS_OK &&
                   gds_ca_get_crl(F.ca, &F.crlDer) == GDS_OK &&
                   gdsd_own_cert(&op, F.store, F.ca, &F.gdsCert, &F.gdsKey, NULL) == GDS_OK &&
                   make_test_cas(tcaDir) && make_unrelated_ca(ucaDir) && seed_trust_list() &&
                   write_users(),
               NULL))
        return false;
    gds_server_config cfg = {0};
    cfg.port = F.gdsPort;
    cfg.loopbackOnly = true;
    cfg.applicationUri = GDS_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS engine test";
    cfg.ownCert = F.gdsCert;
    cfg.ownKey = F.gdsKey;
    cfg.store = F.store;
    cfg.ca = F.ca;
    cfg.users = &F.users;
    cfg.approval = GDS_APPROVE_MANUAL; /* the engine's requests need no approval */
    gds_push_scheduler sched;
    memset(&sched, 0, sizeof(sched));
    sched.abi_major = GDS_PLUGIN_ABI_MAJOR;
    sched.abi_minor = GDS_PLUGIN_ABI_MINOR;
    sched.struct_size = sizeof(sched);
    sched.next_jobs = counting_next;
    sched.job_done = counting_done;
    char deadUrl[64];
    (void)snprintf(deadUrl, sizeof(deadUrl), "opc.tcp://127.0.0.1:%u", (unsigned)F.gdsPort + 1u);
    if(!result("setup-gds",
               gds_server_new(&cfg, &F.server) == GDS_OK &&
                   gds_server_set_push_scheduler(F.server, &sched) == GDS_OK &&
                   target(SERVER_URI, F.devUrl) && target(DEAD_URI, deadUrl),
               NULL))
        return false;
    if(!result("setup-device",
               start_device(bin, devPort, "dev", NULL, NULL, &F.device) == GDS_OK &&
                   wait_device("dev", F.devUrl, &F.devSelf) && push_cert_of(&F.outca, &F.devSelf),
               NULL))
        return false;
    F.running = true;
    if(pthread_create(&F.serverThread, NULL, server_main, NULL) != 0)
        return false;
    F.serverStarted = true;
    push_engine_cfg *pc = &F.pc;
    pc->server = F.server;
    pc->cert = F.gdsCert;
    pc->key = F.gdsKey;
    pc->issuers = &F.caDer;
    pc->issuersN = 1;
    pc->tickMs = 200;
    pc->concurrency = 2;
    pc->jitterS = 0;
    pc->backoffMinS = 1;
    pc->backoffMaxS = 2;
    pc->rejectedS = 1;
    pc->timeoutMs = CLIENT_TIMEOUT_MS;
    pc->presentTimeoutMs = 20000;
    return result("setup-engine", push_engine_start(&F.pc, &F.engine) == GDS_OK, NULL);
}

static void teardown(void) {
    push_engine_stop(F.engine);
    if(F.serverStarted) {
        (void)UA_Server_addTimedCallback(gds_server_ua(F.server), stop_cb, &F.running,
                                         UA_DateTime_nowMonotonic(), NULL);
        (void)pthread_join(F.serverThread, NULL);
    }
    gds_server_delete(F.server);
    const pid_t devices[5] = {F.device, F.setupDevice, F.movedDevice, F.fullDevice,
                              F.manyDevice};
    for(size_t i = 0; i < 5; i++) {
        if(devices[i] > 0) {
            kill(devices[i], SIGTERM);
            waitpid(devices[i], NULL, 0);
        }
    }
    gds_store_close(F.store);
    gds_ca_close(F.ca);
    testca_free(&F.subca);
    testca_free(&F.outca);
    testca_free(&F.testca);
    gds_buf_free(&F.gdsCert);
    gds_buf_free_secret(&F.gdsKey);
    gds_buf_free(&F.caDer);
    gds_buf_free(&F.crlDer);
    gds_buf_free(&F.testcaDer);
    gds_buf_free(&F.testcaCrl);
    gds_buf_free(&F.subDer);
    gds_buf_free(&F.subCrl);
    gds_buf_free(&F.outDer);
    gds_buf_free(&F.outCrl);
    gds_buf_free(&F.devSelf);
    gds_buf_free(&F.setupSelf);
    gds_buf_free(&F.movedSelf);
    gds_buf_free(&F.fullSelf);
}

int main(int argc, char **argv) {
    if(argc != 4) {
        fprintf(stderr, "usage: %s <push_test_server> <work-dir> <port>\n", argv[0]);
        return 2;
    }
    /* clients and server share this process (see tests/unit/test_audit.c) */
    (void)setenv("TZ", "UTC", 1);
    tzset();
    F.work = argv[2];
    long port = 0;
    if(!gds_parse_long(argv[3], 1, 65530, &port))
        return 2;
    F.gdsPort = (UA_UInt16)(port + 1);
    (void)snprintf(F.devUrl, sizeof(F.devUrl), "opc.tcp://localhost:%ld", port);
    (void)snprintf(F.gdsUrl, sizeof(F.gdsUrl), "opc.tcp://127.0.0.1:%u", (unsigned)F.gdsPort);
    (void)snprintf(F.setupUrl, sizeof(F.setupUrl), "opc.tcp://localhost:%ld", port + 3);
    (void)snprintf(F.movedUrl, sizeof(F.movedUrl), "opc.tcp://localhost:%ld", port + 4);
    if(setup(argv[1], port)) {
        case_issuer_only();
        case_renew_foreign();
        case_trust_list();
        case_rejected();
        case_rejected_target();
        case_rejected_issuer_only();
        case_backoff();
        case_standby();
        case_moved(argv[1], port + 4);
        case_moved_reset();
        case_host_name_no_session(argv[1], port + 5);
        case_host_name(port);
        case_own_cert();
        case_held(argv[1], port + 5);
        case_setup_state(argv[1], port + 3);
        case_rejected_too_large(argv[1], port + 6);
        case_rejected_too_large_again(argv[1], port + 6);
        case_session_closed(argv[1], port + 6);
        case_session_left(argv[1], port + 6);
        result("slot", __atomic_load_n(&F.nextCalls, __ATOMIC_RELAXED) > 0 &&
                           __atomic_load_n(&F.doneCalls, __ATOMIC_RELAXED) > 0,
               NULL);
    }
    teardown();
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
