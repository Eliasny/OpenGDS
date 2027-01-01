/* OpenGDS unit test: the pull agent (src/client/gdsc_pull_agent.c) and its
 * reader of the TrustList against a GDS that misbehaves (fault_gds.h). OPC
 * 10000-12 v1.05.07 §6.4 Table 3, §7.6 Table 21, §7.9.5, §7.9.8, §7.8.2.1;
 * OPC 10000-4 §6.1.3 Table 100; OPC 10000-20 §4.2.4.
 *
 * Every run starts from what the persist callback stored, as after a restart
 * of the application.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client/gdsc_gds.h"
#include "client/gdsc_pull_agent.h"
#include "client/gdsc_push.h"
#include "client/gdsc_session.h"
#include "client_timeout.h"
#include "common/limits.h"
#include "fault_gds.h"
#include "common/banned.h"

/* The Reads of one TrustList: 4 MiB in blocks of 1 KiB, and the one that finds
 * the end (gdsc_trustlist_read) */
#define MAX_READS (GDS_MAX_TRUSTLIST_SIZE / 1024u + 1u)

/* ---- an application and its storage ---- */

typedef struct {
    const char *uri;
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String urls[2];
    gdsc_pull_state disk;
    int persisted; /* calls of the persist callback in the last run */
    unsigned repeat;
    UA_UInt32 timeoutMs; /* 0 = CLIENT_TIMEOUT_MS */
    UA_UInt32 certType;  /* 0 = the configuration names none */
} app;

static bool copy_buf(const gds_buf *from, gds_buf *to) {
    return from->len == 0 || gds_buf_dup(from->data, from->len, to) == GDS_OK;
}

static bool copy_state(const gdsc_pull_state *from, gdsc_pull_state *to) {
    memset(to, 0, sizeof(*to));
    bool ok = copy_buf(&from->cert, &to->cert) && copy_buf(&from->key, &to->key) &&
              copy_buf(&from->pendingKey, &to->pendingKey) &&
              UA_NodeId_copy(&from->applicationId, &to->applicationId) == UA_STATUSCODE_GOOD &&
              UA_NodeId_copy(&from->pendingRequest, &to->pendingRequest) == UA_STATUSCODE_GOOD &&
              UA_TrustListDataType_copy(&from->trustList, &to->trustList) == UA_STATUSCODE_GOOD;
    for(size_t i = 0; ok && i < from->issuersN; i++) {
        ok = copy_buf(&from->issuers[i], &to->issuers[i]);
        to->issuersN = i + 1;
    }
    to->trustListTime = from->trustListTime;
    return ok;
}

static gds_status persist(void *ctx, const gdsc_pull_state *st) {
    app *a = ctx;
    a->persisted++;
    gdsc_pull_state_clear(&a->disk);
    return copy_state(st, &a->disk) ? GDS_OK : GDS_ENOMEM;
}

/* A new application with its own self-signed certificate */
static bool app_new(app *a, const char *uri, UA_ApplicationType type) {
    memset(a, 0, sizeof(*a));
    a->uri = uri;
    a->name = UA_LOCALIZEDTEXT("en", "Pull agent test");
    a->rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    a->rec.applicationType = type;
    a->rec.applicationNames = &a->name;
    a->rec.applicationNamesSize = 1;
    a->rec.productUri = UA_STRING("urn:opengds:test:product");
    if(type != UA_APPLICATIONTYPE_CLIENT) {
        a->urls[0] = UA_STRING("opc.tcp://plc7.example:4840");
        a->urls[1] = UA_STRING("opc.tcp://10.0.0.7:4840");
        a->rec.discoveryUrls = a->urls;
        a->rec.discoveryUrlsSize = 2;
    }
    char san[256];
    (void)snprintf(san, sizeof(san), "URI:%s", uri);
    UA_String subject[1] = {UA_STRING_STATIC("CN=Pull agent test")}, sans[1] = {UA_STRING(san)};
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    bool ok = UA_CreateCertificate(UA_Log_Stdout, subject, 1, sans, 1, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD &&
              gds_buf_dup(cert.data, cert.length, &a->disk.cert) == GDS_OK &&
              gds_buf_dup(key.data, key.length, &a->disk.key) == GDS_OK;
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&cert);
    return CHECK(ok);
}

static UA_StatusCode run(app *a, gdsc_pull_result *res) {
    static uint8_t pw[] = FAULT_GDS_PASSWORD;
    static const gds_buf password = {pw, sizeof(pw) - 1};
    gdsc_pull_cfg c;
    memset(&c, 0, sizeof(c));
    c.gdsUrl = fault_gds_url();
    c.gdsUri = FAULT_GDS_URI;
    c.trust = fault_gds_cert();
    c.trustN = 1;
    c.record = &a->rec;
    c.userName = FAULT_GDS_USER;
    c.password = &password;
    c.finishRepeat = a->repeat ? a->repeat : 200; /* wait for the certificate, 10 s */
    c.finishDelayMs = 50;
    c.timeoutMs = a->timeoutMs ? a->timeoutMs : CLIENT_TIMEOUT_MS;
    c.hostCheck = GDSC_HOST_ENFORCE;
    c.persist = persist;
    c.persistCtx = a;
    if(a->certType)
        c.certificateType = UA_NODEID_NUMERIC(0, a->certType);
    a->persisted = 0;
    memset(res, 0, sizeof(*res));
    gdsc_pull_state st;
    if(!CHECK(copy_state(&a->disk, &st)))
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = gdsc_pull_agent_run(&c, &st, res);
    gdsc_pull_state_clear(&st);
    const gds_calls n = fault_gds_calls();
    printf("  %s at %s: issued=%d pending=%d list=%d persisted=%d; "
           "start=%d finish=%d getcerts=%d status=%d open=%d read=%d\n",
           UA_StatusCode_name(r), gdsc_pull_step_name(res->failedStep), res->certificateIssued,
           res->pending, res->trustListDownloaded, a->persisted, n.start, n.finish,
           n.getCertificates, n.status, n.open, n.read);
    return r;
}

/* ---- what to look for ---- */

static bool same(const gds_buf *a, const gds_buf *b) {
    return a->len == b->len && a->len > 0 && memcmp(a->data, b->data, a->len) == 0;
}

/* The stored certificate goes with the stored key and is not self-signed, and
 * the CA's certificate is stored as its issuer */
static bool has_issued_certificate(const app *a) {
    const unsigned char *pc = a->disk.cert.data, *pk = a->disk.key.data;
    X509 *x = pc ? d2i_X509(NULL, &pc, (long)a->disk.cert.len) : NULL;
    EVP_PKEY *k = pk ? d2i_AutoPrivateKey(NULL, &pk, (long)a->disk.key.len) : NULL;
    const bool ok = x && k && X509_check_private_key(x, k) == 1 && X509_self_signed(x, 0) == 0;
    X509_free(x);
    EVP_PKEY_free(k);
    return ok && a->disk.issuersN == 1 && same(&a->disk.issuers[0], fault_gds_ca());
}

static bool has_request(const app *a) {
    return !UA_NodeId_isNull(&a->disk.pendingRequest) && a->disk.pendingKey.len > 0;
}

static bool has_no_request(const app *a) {
    return UA_NodeId_isNull(&a->disk.pendingRequest) && a->disk.pendingKey.len == 0;
}

static bool list_trusts(const app *a, const gds_buf *ca) {
    const UA_ByteString want = {ca->len, ca->data};
    bool found = false;
    for(size_t i = 0; i < a->disk.trustList.trustedCertificatesSize; i++)
        found = found || UA_ByteString_equal(&a->disk.trustList.trustedCertificates[i], &want);
    return found;
}

static bool trusts_ca(const app *a) {
    return list_trusts(a, fault_gds_ca());
}

/* A run with these faults that must succeed */
static bool good_run(app *a, gds_faults f, gdsc_pull_result *res) {
    fault_gds_set(f);
    return CHECK_EQ_INT(run(a, res), UA_STATUSCODE_GOOD);
}

/* A first run whose answer from FinishRequest gets lost: the GDS has delivered
 * the certificate, the application has its request and the key */
static void lose_answer(app *a) {
    gdsc_pull_result res;
    fault_gds_set((gds_faults){.cutFinish = true});
    CHECK(run(a, &res) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(res.pending && !res.certificateIssued);
    CHECK_EQ_INT(a->persisted, 1);
    CHECK(has_request(a) && a->disk.issuersN == 0);
    CHECK_EQ_INT(fault_gds_calls().start, 1);
}

/* The bytes of the CommonName in the last CertificateRequest */
static int cn_length_in_csr(void) {
    gds_buf csr = {0};
    if(!CHECK(fault_gds_last_csr(&csr)))
        return -1;
    const unsigned char *p = csr.data;
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)csr.len);
    X509_NAME *subject = req ? X509_REQ_get_subject_name(req) : NULL;
    const int i = subject ? X509_NAME_get_index_by_NID(subject, NID_commonName, -1) : -1;
    const int n =
        i >= 0 ? ASN1_STRING_length(X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, i))) : -1;
    X509_REQ_free(req);
    gds_buf_free(&csr);
    return n;
}

/* ---- the cases ---- */

/* The connection breaks while FinishRequest runs. The next run asks again; the
 * GDS does not know the RequestId any more, and the certificate comes from
 * GetCertificates (§7.9.5), with the key that was kept. */
static void case_lost_answer(void) {
    printf("a lost answer, and the certificate from GetCertificates\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:lost-answer", UA_APPLICATIONTYPE_CLIENT))
        return;
    lose_answer(&a);
    gds_buf key = {0};
    CHECK(copy_buf(&a.disk.pendingKey, &key));
    if(good_run(&a, (gds_faults){.forgetFinished = true}, &res)) {
        const gds_calls n = fault_gds_calls();
        CHECK(res.certificateIssued && !res.pending && res.trustListDownloaded);
        CHECK(has_issued_certificate(&a) && same(&a.disk.key, &key));
        CHECK(has_no_request(&a) && trusts_ca(&a));
        CHECK_EQ_INT(a.persisted, 1);
        CHECK_EQ_INT(n.start, 0);
        CHECK_EQ_INT(n.finish, 1);
        CHECK_EQ_INT(n.getCertificates, 1);
        CHECK_EQ_INT(n.open, 1); /* the list of the chain is the list of the run */
    }
    /* and that was all: the certificate is the one the GDS holds */
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(!res.certificateIssued && !res.trustListDownloaded);
        CHECK_EQ_INT(fault_gds_calls().start, 0);
        CHECK_EQ_INT(a.persisted, 0);
    }
    gds_buf_free_secret(&key);
    gdsc_pull_state_clear(&a.disk);
}

/* The same, and the GDS answers the second FinishRequest */
static void case_answer_again(void) {
    printf("a lost answer, and the GDS gives it again\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:answer-again", UA_APPLICATIONTYPE_CLIENT))
        return;
    lose_answer(&a);
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(res.certificateIssued && has_issued_certificate(&a) && has_no_request(&a));
        CHECK_EQ_INT(fault_gds_calls().start, 0);
    }
    gdsc_pull_state_clear(&a.disk);
}

/* A refused request ends the run; the new one belongs to the next cycle
 * (Table 21 FinishRequest) */
static void case_refused(void) {
    printf("a refused request\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:refused", UA_APPLICATIONTYPE_CLIENT))
        return;
    a.repeat = 1;
    if(good_run(&a, (gds_faults){.finish = UA_STATUSCODE_BADNOTHINGTODO}, &res)) {
        CHECK(res.pending && has_request(&a));
        CHECK_EQ_INT(fault_gds_calls().finish, 2); /* once, and one repeat */
    }
    fault_gds_set((gds_faults){.finish = UA_STATUSCODE_BADREQUESTNOTALLOWED});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(!res.pending && has_no_request(&a) && a.persisted == 1);
    CHECK_EQ_INT(fault_gds_calls().start, 0);
    a.repeat = 0;
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(res.certificateIssued && has_issued_certificate(&a));
        CHECK_EQ_INT(fault_gds_calls().start, 1);
    }
    gdsc_pull_state_clear(&a.disk);
}

/* Bad_InvalidArgument, and the certificate that the GDS holds is for another
 * key than the one of our request: it is not ours to take */
static void case_unknown_request(void) {
    printf("an unknown request, and a certificate for another key at the GDS\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:unknown-request", UA_APPLICATIONTYPE_CLIENT))
        return;
    lose_answer(&a);
    gds_buf csr = {0}, own = {0};
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    gds_buf_free_secret(&a.disk.pendingKey);
    CHECK(gdsc_make_csr(&type, a.uri, "Other key", &a.disk.pendingKey, &csr) == GDS_OK);
    CHECK(copy_buf(&a.disk.cert, &own));
    fault_gds_set((gds_faults){.forgetFinished = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(has_no_request(&a) && !res.pending && same(&a.disk.cert, &own));
    CHECK_EQ_INT(fault_gds_calls().start, 0);
    CHECK_EQ_INT(fault_gds_calls().getCertificates, 1);
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(!res.updateRequired && res.certificateIssued && has_issued_certificate(&a));
        CHECK_EQ_INT(fault_gds_calls().start, 1);
    }
    gds_buf_free(&csr);
    gds_buf_free(&own);
    gdsc_pull_state_clear(&a.disk);
}

/* GetCertificates is Optional (Table 74). Without it a lost answer cannot be
 * recovered, but "a new request must be sent in the next cycle" (Table 21),
 * although GetCertificateStatus sees no reason for one - and only one. */
static void case_no_get_certificates(void) {
    printf("a lost answer, and a GDS without GetCertificates\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:no-get-certificates", UA_APPLICATIONTYPE_CLIENT))
        return;
    lose_answer(&a);
    const gds_faults none = {.getCertificates = UA_STATUSCODE_BADMETHODINVALID};
    fault_gds_set((gds_faults){.forgetFinished = true,
                               .getCertificates = UA_STATUSCODE_BADMETHODINVALID});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADINVALIDARGUMENT);
    CHECK(has_no_request(&a) && a.disk.issuersN == 0);
    CHECK_EQ_INT(fault_gds_calls().start, 0);
    if(good_run(&a, none, &res)) {
        CHECK(!res.updateRequired && res.certificateIssued && has_issued_certificate(&a));
        CHECK_EQ_INT(fault_gds_calls().start, 1);
    }
    if(good_run(&a, none, &res)) {
        CHECK(!res.certificateIssued);
        CHECK_EQ_INT(fault_gds_calls().start, 0);
    }
    gdsc_pull_state_clear(&a.disk);
}

/* A session of somebody else with the GDS, as the application or as the user */
static UA_StatusCode session_open(const app *a, gdsc_identity identity, gdsc_session **s,
                                  UA_UInt16 *ns) {
    static uint8_t pw[] = FAULT_GDS_PASSWORD;
    static const gds_buf password = {pw, sizeof(pw) - 1};
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = fault_gds_url();
    c.serverUri = FAULT_GDS_URI;
    c.applicationUri = a->uri;
    c.cert = &a->disk.cert;
    c.key = &a->disk.key;
    c.trust = fault_gds_cert();
    c.trustN = 1;
    c.identity = identity;
    c.userName = FAULT_GDS_USER;
    c.password = &password;
    c.timeoutMs = CLIENT_TIMEOUT_MS;
    c.hostCheck = GDSC_HOST_ENFORCE;
    UA_StatusCode r = gdsc_session_open(&c, s);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_gds_bind(gdsc_session_client(*s), ns);
    return r;
}

/* Somebody else has a certificate made for the application: with its rights,
 * or as the user */
static bool issue_elsewhere(const app *a, gdsc_identity identity) {
    gdsc_session *s = NULL;
    gds_buf key = {0}, csr = {0}, cert = {0}, issuers[GDS_MAX_CHAIN_LEN];
    size_t issuersN = 0;
    UA_UInt16 ns = 0;
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_StatusCode r = session_open(a, identity, &s, &ns);
    if(r == UA_STATUSCODE_GOOD && gdsc_make_csr(&type, a->uri, "Other", &key, &csr) != GDS_OK)
        r = UA_STATUSCODE_BADINTERNALERROR;
    const UA_NodeId group = gdsc_gds_default_group(ns);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_sign_csr(gdsc_session_client(s), ns, &a->disk.applicationId, &group, &type, &csr,
                          10, &cert, issuers, &issuersN);
    gdsc_session_close(s);
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    gds_buf_free(&cert);
    for(size_t i = 0; i < issuersN; i++)
        gds_buf_free(&issuers[i]);
    return CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
}

/* The GDS holds a newer certificate than the application, which "can keep using
 * the existing Certificate" (§7.9.10) for the GDS: one new request, and none in
 * the run after it. While that one is pending there is no second. */
static void case_missed_renewal(void) {
    printf("a renewal that never arrived\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:missed-renewal", UA_APPLICATIONTYPE_CLIENT))
        return;
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.certificateIssued);
    gds_buf old = {0};
    CHECK(copy_buf(&a.disk.cert, &old));
    if(!issue_elsewhere(&a, GDSC_IDENTITY_APP_CERT)) {
        gds_buf_free(&old);
        gdsc_pull_state_clear(&a.disk);
        return;
    }
    a.repeat = 1;
    for(int i = 0; i < 2; i++) {
        CHECK(good_run(&a, (gds_faults){.finish = UA_STATUSCODE_BADNOTHINGTODO}, &res));
        CHECK(!res.updateRequired && res.pending && has_request(&a));
        CHECK_EQ_INT(fault_gds_calls().start, i == 0 ? 1 : 0);
    }
    a.repeat = 0;
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(res.certificateIssued && has_issued_certificate(&a) && !same(&a.disk.cert, &old));
        CHECK_EQ_INT(fault_gds_calls().start, 0);
    }
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(!res.certificateIssued);
        CHECK_EQ_INT(fault_gds_calls().start, 0);
        CHECK_EQ_INT(a.persisted, 0);
    }
    /* A GDS without GetCertificates cannot tell: UpdateRequired decides */
    CHECK(issue_elsewhere(&a, GDSC_IDENTITY_APP_CERT));
    if(good_run(&a, (gds_faults){.getCertificates = UA_STATUSCODE_BADNOTIMPLEMENTED}, &res)) {
        CHECK(!res.certificateIssued);
        CHECK_EQ_INT(fault_gds_calls().start, 0);
    }
    gds_buf_free(&old);
    gdsc_pull_state_clear(&a.disk);
}

/* The application has a certificate, and the GDS holds another one for it */
static bool missed_a_renewal(app *a, const char *uri) {
    gdsc_pull_result res;
    return app_new(a, uri, UA_APPLICATIONTYPE_CLIENT) &&
           CHECK(good_run(a, (gds_faults){0}, &res) && res.certificateIssued) && issue_elsewhere(a, GDSC_IDENTITY_APP_CERT);
}

/* What the next run downloads is another list than the stored one */
static void forget_crls(app *a) {
    UA_Array_delete(a->disk.trustList.trustedCrls, a->disk.trustList.trustedCrlsSize,
                    &UA_TYPES[UA_TYPES_BYTESTRING]);
    a->disk.trustList.trustedCrls = NULL;
    a->disk.trustList.trustedCrlsSize = 0;
    CHECK(fault_gds_list_time(UA_DateTime_now()));
}

/* "If all Certificates for a CertificateGroup are up-to-date, the TrustList is
 * checked for updates" (Table 21): a request that the GDS refuses, run after
 * run, does not keep the application from its revocation lists */
static void case_refused_new_request(void) {
    printf("a new request refused, and the trust list\n");
    app a;
    gdsc_pull_result res;
    if(!missed_a_renewal(&a, "urn:opengds:test:refused-new-request"))
        return;
    for(int i = 0; i < 3; i++) {
        forget_crls(&a);
        fault_gds_set((gds_faults){.start = UA_STATUSCODE_BADREQUESTNOTALLOWED});
        CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
        CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
        CHECK(res.trustListDownloaded && !res.pending && has_no_request(&a));
        CHECK(a.disk.trustList.trustedCrlsSize > 0);
        CHECK_EQ_INT(fault_gds_calls().open, 1);
    }
    /* the list fails as well: the run keeps the first failure */
    forget_crls(&a);
    fault_gds_set(
        (gds_faults){.start = UA_STATUSCODE_BADREQUESTNOTALLOWED, .readTooMuch = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(!res.trustListDownloaded);
    CHECK_EQ_INT(fault_gds_calls().open, 1);
    gdsc_pull_state_clear(&a.disk);
}

/* The same while the new request waits for approval, and then is refused: one
 * request, and no second one in the run that hears of the refusal */
static void case_pending_new_request(void) {
    printf("a new request waiting, and the trust list\n");
    app a;
    gdsc_pull_result res;
    if(!missed_a_renewal(&a, "urn:opengds:test:pending-new-request"))
        return;
    a.repeat = 1;
    int starts = 0;
    for(int i = 0; i < 3; i++) {
        forget_crls(&a);
        CHECK(good_run(&a, (gds_faults){.finish = UA_STATUSCODE_BADNOTHINGTODO}, &res));
        CHECK(res.pending && res.trustListDownloaded && has_request(&a));
        CHECK_EQ_INT(fault_gds_calls().open, 1);
        starts += fault_gds_calls().start;
    }
    CHECK_EQ_INT(starts, 1);
    forget_crls(&a);
    fault_gds_set((gds_faults){.finish = UA_STATUSCODE_BADREQUESTNOTALLOWED});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(res.trustListDownloaded && !res.pending && has_no_request(&a));
    CHECK_EQ_INT(fault_gds_calls().start, 0);
    gdsc_pull_state_clear(&a.disk);
}

/* A GDS without GetCertificates and without IssuerCertificates, and no chain
 * for the certificate. A TrustList without the CA: the certificate is refused,
 * one request in a run. One that cannot be read: the request waits, and there
 * is no second. */
static void case_no_request_loop(void) {
    printf("no request in every run\n");
    static const struct {
        const char *uri;
        gds_faults f;
        int starts; /* in three runs */
    } t[] = {{"urn:opengds:test:no-loop-empty",
              {.getCertificates = UA_STATUSCODE_BADMETHODINVALID, .noIssuers = true,
               .emptyList = true},
              3},
             {"urn:opengds:test:no-loop-unread",
              {.getCertificates = UA_STATUSCODE_BADMETHODINVALID, .noIssuers = true,
               .readTooMuch = true},
              1}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        app a;
        gdsc_pull_result res;
        if(!app_new(&a, t[i].uri, UA_APPLICATIONTYPE_CLIENT))
            return;
        int starts = 0;
        for(int n = 0; n < 3; n++) {
            fault_gds_set(t[i].f);
            (void)run(&a, &res);
            starts += fault_gds_calls().start;
        }
        CHECK_EQ_INT(starts, t[i].starts);
        CHECK_EQ_INT(a.disk.issuersN, 0);
        gdsc_pull_state_clear(&a.disk);
    }
}

/* A certificate without IssuerCertificates, and the TrustList cannot be read in
 * that run: nothing vouches for it, and the next run asks for it again. A state
 * that holds an issued certificate without its chain gets it in a later run. */
static void case_chain_later(void) {
    printf("the chain in a later run\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:chain-later", UA_APPLICATIONTYPE_CLIENT))
        return;
    fault_gds_set((gds_faults){.noIssuers = true, .readTooMuch = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    CHECK(!res.certificateIssued && res.pending && has_request(&a));
    if(good_run(&a, (gds_faults){0}, &res))
        CHECK(res.certificateIssued && has_issued_certificate(&a) && has_no_request(&a));
    for(size_t i = 0; i < a.disk.issuersN; i++)
        gds_buf_free(&a.disk.issuers[i]);
    a.disk.issuersN = 0;
    if(good_run(&a, (gds_faults){0}, &res))
        CHECK(!res.certificateIssued && has_issued_certificate(&a) && a.persisted == 1);
    gdsc_pull_state_clear(&a.disk);
}

/* PrivateKey "is null if no private key was requested" (§7.9.5): a Null Variant
 * too, as the OPC Foundation's .NET GDS sends it */
static void case_null_key(void) {
    printf("a Null Variant as PrivateKey\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:null-key", UA_APPLICATIONTYPE_CLIENT))
        return;
    if(good_run(&a, (gds_faults){.nullKey = true}, &res))
        CHECK(res.certificateIssued && has_issued_certificate(&a));
    if(good_run(&a, (gds_faults){.nullKey = true}, &res))
        CHECK_EQ_INT(fault_gds_calls().start, 0);
    gdsc_pull_state_clear(&a.disk);
}

/* A null ByteString is an empty one, and it may come as a Null Variant */
static void case_null_end(void) {
    printf("a Null Variant at the end of the TrustList\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:null-end", UA_APPLICATIONTYPE_CLIENT))
        return;
    if(good_run(&a, (gds_faults){.nullEnd = true}, &res))
        CHECK(res.trustListDownloaded && trusts_ca(&a));
    gdsc_pull_state_clear(&a.disk);
}

/* The connection breaks while the lost certificate is being recovered, at
 * GetCertificates and then at a Read: the request and its key stay */
static void case_cut_recovery(void) {
    printf("the connection breaks during the recovery\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:cut-recovery", UA_APPLICATIONTYPE_CLIENT))
        return;
    lose_answer(&a);
    fault_gds_set((gds_faults){.forgetFinished = true, .cutGetCerts = true});
    CHECK(run(&a, &res) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(res.pending && has_request(&a));
    fault_gds_set((gds_faults){.forgetFinished = true, .cutRead = true});
    CHECK(run(&a, &res) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    CHECK(res.pending && has_request(&a));
    if(good_run(&a, (gds_faults){.forgetFinished = true}, &res))
        CHECK(res.certificateIssued && has_issued_certificate(&a) && has_no_request(&a));
    gdsc_pull_state_clear(&a.disk);
}

/* FinishRequest takes longer than the client waits: a lost answer as well */
static void case_slow_answer(void) {
    printf("an answer that comes too late\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:slow-answer", UA_APPLICATIONTYPE_CLIENT))
        return;
    a.timeoutMs = 1000;
    fault_gds_set((gds_faults){.slowFinishMs = 2000});
    CHECK(run(&a, &res) != UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(res.pending && has_request(&a));
    a.timeoutMs = 0;
    if(good_run(&a, (gds_faults){.forgetFinished = true}, &res))
        CHECK(res.certificateIssued && has_issued_certificate(&a) && has_no_request(&a));
    gdsc_pull_state_clear(&a.disk);
}

/* A CommonName has 64 bytes here: a longer ApplicationName is cut before a
 * character, not inside it */
static void case_long_name(void) {
    printf("an ApplicationName cut at a two-byte character\n");
    char name[80];
    memset(name, 'a', sizeof(name));
    name[63] = (char)0xc3; /* a-umlaut, bytes 63 and 64 */
    name[64] = (char)0xa4;
    name[70] = '\0';
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:long-name", UA_APPLICATIONTYPE_CLIENT))
        return;
    a.name = UA_LOCALIZEDTEXT("en", name);
    if(good_run(&a, (gds_faults){0}, &res))
        CHECK(res.certificateIssued && cn_length_in_csr() == 63);
    gdsc_pull_state_clear(&a.disk);
}

/* A certificate without a chain. FinishRequest without IssuerCertificates: the
 * chain comes from the TrustList. A recovered one for which the TrustList has
 * no issuer is not taken (its chain is incomplete), and the next run asks for
 * a new one. */
static void case_no_chain(void) {
    printf("certificates without their issuer\n");
    app a;
    gdsc_pull_result res;
    if(app_new(&a, "urn:opengds:test:no-issuers", UA_APPLICATIONTYPE_CLIENT)) {
        if(good_run(&a, (gds_faults){.noIssuers = true}, &res))
            CHECK(res.certificateIssued && has_issued_certificate(&a));
        gdsc_pull_state_clear(&a.disk);
    }
    if(!app_new(&a, "urn:opengds:test:no-chain", UA_APPLICATIONTYPE_CLIENT))
        return;
    lose_answer(&a);
    gds_buf own = {0};
    CHECK(copy_buf(&a.disk.cert, &own));
    fault_gds_set((gds_faults){.forgetFinished = true, .emptyList = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE);
    CHECK(!res.certificateIssued && has_no_request(&a) && same(&a.disk.cert, &own));
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(res.certificateIssued && has_issued_certificate(&a));
        CHECK_EQ_INT(fault_gds_calls().start, 1);
    }
    gds_buf_free(&own);
    gdsc_pull_state_clear(&a.disk);
}

/* A certificate for somebody else's key would leave the application without a
 * usable one */
static void case_other_key(void) {
    printf("a certificate for another key\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:other-key", UA_APPLICATIONTYPE_CLIENT))
        return;
    gds_buf own = {0};
    CHECK(copy_buf(&a.disk.cert, &own));
    fault_gds_set((gds_faults){.otherCert = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADCERTIFICATEINVALID);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(!res.certificateIssued && has_no_request(&a) && same(&a.disk.cert, &own));
    if(good_run(&a, (gds_faults){0}, &res))
        CHECK(res.certificateIssued && has_issued_certificate(&a));
    gds_buf_free(&own);
    gdsc_pull_state_clear(&a.disk);
}

/* A certificate and a key belong together when the certificate carries the
 * key's public key */
static void case_pair_fits(void) {
    printf("a certificate and its key\n");
    app a;
    if(!app_new(&a, "urn:opengds:test:pair", UA_APPLICATIONTYPE_CLIENT))
        return;
    CHECK(gdsc_pull_pair_fits(&a.disk.cert, &a.disk.key));
    gds_buf key = {0}, csr = {0};
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    if(CHECK(gdsc_make_csr(&type, a.uri, "Other key", &key, &csr) == GDS_OK))
        CHECK(!gdsc_pull_pair_fits(&a.disk.cert, &key));
    static uint8_t noise[16] = {0x30, 0x82, 0xff, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const gds_buf none = {0}, junk = {noise, sizeof(noise)};
    CHECK(!gdsc_pull_pair_fits(&a.disk.cert, &none) && !gdsc_pull_pair_fits(&none, &a.disk.key));
    CHECK(!gdsc_pull_pair_fits(&a.disk.cert, &junk) && !gdsc_pull_pair_fits(&junk, &a.disk.key));
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    gdsc_pull_state_clear(&a.disk);
}

/* Brainpool, Ed25519 and Ed448: a key and a request of the type, and no run
 * with it yet: nothing could connect with its certificate (§7.8.4.13 to
 * §7.8.4.16) */
static void case_curve_types(void) {
    printf("the Brainpool, Ed25519 and Ed448 types\n");
    static const struct {
        UA_UInt32 type;
        const char *key, *curve;
    } k[] = {
        {UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE, "EC", "brainpoolP256r1"},
        {UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE, "EC", "brainpoolP384r1"},
        {UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE, "ED25519", NULL},
        {UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE, "ED448", NULL},
    };
    app a;
    if(!app_new(&a, "urn:opengds:test:curves", UA_APPLICATIONTYPE_CLIENT))
        return;
    for(size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        const UA_NodeId type = UA_NODEID_NUMERIC(0, k[i].type);
        gds_buf key = {0}, csr = {0};
        if(CHECK_EQ_INT(gdsc_make_csr(&type, a.uri, "Curve", &key, &csr), GDS_OK)) {
            const unsigned char *p = csr.data;
            X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)csr.len);
            EVP_PKEY *pk = req ? X509_REQ_get0_pubkey(req) : NULL;
            CHECK(pk && EVP_PKEY_is_a(pk, k[i].key) && X509_REQ_verify(req, pk) == 1);
            char group[64] = "";
            if(pk && k[i].curve)
                CHECK(EVP_PKEY_get_group_name(pk, group, sizeof(group), NULL) == 1 &&
                      strcmp(group, k[i].curve) == 0);
            X509_REQ_free(req);
        }
        gds_buf_free_secret(&key);
        gds_buf_free(&csr);
        a.certType = k[i].type;
        fault_gds_set((gds_faults){0});
        gdsc_pull_result res;
        CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADNOTSUPPORTED);
        CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_CONNECT);
        CHECK_EQ_INT(fault_gds_calls().find, 0);
        CHECK_EQ_INT(fault_gds_calls().reg, 0);
    }
    gdsc_pull_state_clear(&a.disk);
}

/* LastUpdateTime (§7.8.2.1): DateTime.MinValue says nothing, so the list is
 * read in every run, but stored only when it is another one. With a time, it
 * is read when the time moved. */
static void case_list_time(void) {
    printf("the trust list and its LastUpdateTime\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:list-time", UA_APPLICATIONTYPE_CLIENT))
        return;
    CHECK(fault_gds_list_time(0));
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(res.trustListDownloaded && trusts_ca(&a) && a.disk.trustListTime == 0);
        CHECK_EQ_INT(fault_gds_calls().open, 1);
    }
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(!res.trustListDownloaded);
        CHECK_EQ_INT(fault_gds_calls().open, 1);
        CHECK_EQ_INT(a.persisted, 0);
    }
    /* as if the GDS had got its CRLs since */
    UA_Array_delete(a.disk.trustList.trustedCrls, a.disk.trustList.trustedCrlsSize,
                    &UA_TYPES[UA_TYPES_BYTESTRING]);
    a.disk.trustList.trustedCrls = NULL;
    a.disk.trustList.trustedCrlsSize = 0;
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(res.trustListDownloaded && a.disk.trustList.trustedCrlsSize > 0);
        CHECK_EQ_INT(a.persisted, 1);
    }
    /* the GDS gives a time: read once more, then no more */
    const UA_DateTime t = UA_DateTime_now();
    CHECK(fault_gds_list_time(t));
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(!res.trustListDownloaded && a.disk.trustListTime == t);
        CHECK_EQ_INT(fault_gds_calls().open, 1);
        CHECK_EQ_INT(a.persisted, 1); /* the time */
    }
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK_EQ_INT(fault_gds_calls().open, 0);
        CHECK_EQ_INT(a.persisted, 0);
    }
    CHECK(fault_gds_list_time(0));
    gdsc_pull_state_clear(&a.disk);
}

/* "The Server is allowed to return less data than specified length" (OPC
 * 10000-20 §4.2.4): only an empty Read ends the file. More than asked for is an
 * error, and a file without an end is given up. */
static void case_reads(void) {
    printf("short, long and endless Reads\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:reads", UA_APPLICATIONTYPE_CLIENT))
        return;
    if(good_run(&a, (gds_faults){.readMax = 100}, &res)) {
        CHECK(res.trustListDownloaded && trusts_ca(&a) && a.disk.trustList.trustedCrlsSize > 0);
        CHECK(fault_gds_calls().read > 10);
    }
    /* the same list in one piece is no new one */
    if(good_run(&a, (gds_faults){0}, &res)) {
        CHECK(!res.trustListDownloaded);
        CHECK_EQ_INT(fault_gds_calls().read, 2);
    }
    fault_gds_set((gds_faults){.readTooMuch = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    fault_gds_set((gds_faults){.readEndless = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    CHECK_EQ_INT(fault_gds_calls().read, MAX_READS);
    CHECK_EQ_INT(a.persisted, 0);
    gdsc_pull_state_clear(&a.disk);
}

/* The application's certificate and key from a CA of the test's own, which
 * the GDS's TrustList gets as well */
static bool company_certificate(app *a, const char *dir, gds_buf *ca, gds_buf *crl) {
    static uint8_t pw[] = "company-ca-passphrase";
    static const gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = dir;
    cc.caSubjectCN = "Company CA";
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    const UA_Guid id = UA_Guid_random();
    const gds_ca_subject subj = {
        &id, &a->rec, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
        UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE};
    gds_ca *company = NULL;
    gds_buf key = {0}, csr = {0};
    gds_ca_issued issued = {0};
    const bool ok = gds_ca_openssl_open(&cc, &company) == GDS_OK &&
                    gdsc_make_csr(&type, a->uri, "Company", &key, &csr) == GDS_OK &&
                    gds_ca_sign_csr(company, &subj, &csr, &issued) == GDS_OK &&
                    gds_ca_get_ca_cert(company, ca) == GDS_OK &&
                    gds_ca_get_crl(company, crl) == GDS_OK;
    if(ok) {
        gds_buf_free(&a->disk.cert);
        gds_buf_free_secret(&a->disk.key);
        a->disk.cert = issued.der;
        a->disk.key = key;
        memset(&issued.der, 0, sizeof(issued.der));
        memset(&key, 0, sizeof(key));
    }
    gds_ca_issued_clear(&issued);
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    gds_ca_close(company);
    return CHECK(ok);
}

/* The administrator's part of the GDS's TrustList: this CA and its CRL, or
 * nothing */
static bool write_gds_list(const app *a, const gds_buf *ca, const gds_buf *crl) {
    UA_ByteString cert = {0}, list = {0};
    UA_TrustListDataType t;
    UA_TrustListDataType_init(&t);
    t.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES | UA_TRUSTLISTMASKS_TRUSTEDCRLS;
    if(ca && crl) {
        cert = (UA_ByteString){ca->len, ca->data};
        list = (UA_ByteString){crl->len, crl->data};
        t.trustedCertificates = &cert;
        t.trustedCertificatesSize = 1;
        t.trustedCrls = &list;
        t.trustedCrlsSize = 1;
    }
    gdsc_session *s = NULL;
    UA_UInt16 ns = 0;
    bool apply = false;
    UA_StatusCode r = session_open(a, GDSC_IDENTITY_USERNAME, &s, &ns);
    const UA_NodeId node = fault_gds_trust_list();
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_trustlist_write(gdsc_session_client(s), &node, &t, 0, &apply);
    gdsc_session_close(s);
    return CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
}

/* A certificate of another CA that the GDS's TrustList has too: the GDS did not
 * issue it, so the application goes on signing in with the user credentials
 * (Annex G.1) until it has one of the GDS */
static void case_company_certificate(const char *dir) {
    printf("a certificate from another CA\n");
    app a;
    gdsc_pull_result res;
    gds_buf ca = {0}, crl = {0}, own = {0};
    const gds_faults refused = {.start = UA_STATUSCODE_BADREQUESTNOTALLOWED};
    if(!app_new(&a, "urn:opengds:test:company", UA_APPLICATIONTYPE_CLIENT))
        return;
    if(company_certificate(&a, dir, &ca, &crl) && CHECK(copy_buf(&a.disk.cert, &own)) &&
       write_gds_list(&a, &ca, &crl)) {
        fault_gds_set(refused); /* registers */
        CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
        fault_gds_set((gds_faults){0});
        CHECK(issue_elsewhere(&a, GDSC_IDENTITY_USERNAME));
        for(int i = 0; i < 2; i++) {
            fault_gds_set(refused);
            CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
            CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
            CHECK(list_trusts(&a, &ca)); /* the chain is there to be had */
            CHECK_EQ_INT(a.disk.issuersN, 0);
            CHECK(same(&a.disk.cert, &own));
        }
        if(good_run(&a, (gds_faults){0}, &res))
            CHECK(res.certificateIssued && has_issued_certificate(&a));
        CHECK(write_gds_list(&a, NULL, NULL));
    }
    gds_buf_free(&ca);
    gds_buf_free(&crl);
    gds_buf_free(&own);
    gdsc_pull_state_clear(&a.disk);
}

/* A run whose signing call gets no answer ends there: nothing is asked of the
 * GDS after it, although there is a new TrustList to read */
static void no_answer_run(app *a, gds_faults f, int status) {
    gdsc_pull_result res;
    forget_crls(a);
    a->timeoutMs = f.slowFinishMs || f.slowStartMs ? 1000 : 0;
    fault_gds_set(f);
    CHECK(run(a, &res) != UA_STATUSCODE_GOOD);
    a->timeoutMs = 0;
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK_EQ_INT(res.pending, f.cutFinish || f.slowFinishMs);
    const gds_calls n = fault_gds_calls();
    CHECK_EQ_INT(n.status, status);
    CHECK_EQ_INT(n.getCertificates, 0);
    CHECK_EQ_INT(n.open, 0);
    CHECK_EQ_INT(n.read, 0);
}

/* FinishRequest of an earlier request, and StartSigningRequest, without an
 * answer: the connection breaks, or the answer comes too late */
static void case_run_ends(void) {
    printf("the run ends after a signing call without an answer\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:run-ends", UA_APPLICATIONTYPE_CLIENT))
        return;
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.certificateIssued);
    no_answer_run(&a, (gds_faults){.updateRequired = true, .cutStart = true}, 1);
    CHECK(has_no_request(&a));
    no_answer_run(&a, (gds_faults){.updateRequired = true, .slowStartMs = 1500}, 1);
    CHECK(has_no_request(&a));
    a.repeat = 1;
    CHECK(good_run(&a, (gds_faults){.updateRequired = true,
                                    .finish = UA_STATUSCODE_BADNOTHINGTODO},
                   &res) &&
          res.pending);
    no_answer_run(&a, (gds_faults){.updateRequired = true, .cutFinish = true}, 0);
    CHECK(has_request(&a));
    no_answer_run(&a, (gds_faults){.updateRequired = true, .slowFinishMs = 1500}, 0);
    CHECK(has_request(&a));
    gdsc_pull_state_clear(&a.disk);
}

/* "all Clients that read a copy of the TrustList should ... check for updates
 * to the TrustList within 2 times the UpdateFrequency" (§7.8.2.1): also while a
 * required certificate waits for approval. One that has no copy yet reads it
 * when its certificates are up to date (Table 21). */
static void case_update_required(void) {
    printf("an update required, and the trust list\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:update-required", UA_APPLICATIONTYPE_CLIENT))
        return;
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.certificateIssued);
    a.repeat = 1;
    const gds_faults waits = {.updateRequired = true, .finish = UA_STATUSCODE_BADNOTHINGTODO};
    int starts = 0;
    for(int i = 0; i < 2; i++) {
        forget_crls(&a);
        CHECK(good_run(&a, waits, &res));
        CHECK(res.updateRequired && res.pending && res.trustListDownloaded);
        CHECK_EQ_INT(fault_gds_calls().open, 1);
        starts += fault_gds_calls().start;
    }
    CHECK_EQ_INT(starts, 1);
    forget_crls(&a);
    fault_gds_set(
        (gds_faults){.updateRequired = true, .finish = UA_STATUSCODE_BADREQUESTNOTALLOWED});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
    CHECK(res.trustListDownloaded && a.disk.trustList.trustedCrlsSize > 0);
    CHECK_EQ_INT(fault_gds_calls().open, 1);
    gdsc_pull_state_clear(&a.disk);
    if(!app_new(&a, "urn:opengds:test:first-waits", UA_APPLICATIONTYPE_CLIENT))
        return;
    a.repeat = 1;
    for(int i = 0; i < 2; i++) {
        CHECK(good_run(&a, waits, &res));
        CHECK(res.pending && !res.trustListDownloaded);
        CHECK_EQ_INT(fault_gds_calls().open, 0);
    }
    gdsc_pull_state_clear(&a.disk);
}

/* How many names of the type the last CertificateRequest has */
static int names_in_csr(int type) {
    gds_buf csr = {0};
    if(!CHECK(fault_gds_last_csr(&csr)))
        return -1;
    const unsigned char *p = csr.data;
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)csr.len);
    STACK_OF(X509_EXTENSION) *exts = req ? X509_REQ_get_extensions(req) : NULL;
    GENERAL_NAMES *names = X509V3_get_d2i(exts, NID_subject_alt_name, NULL, NULL);
    int n = 0;
    for(int i = 0; names && i < sk_GENERAL_NAME_num(names); i++)
        n += sk_GENERAL_NAME_value(names, i)->type == type ? 1 : 0;
    GENERAL_NAMES_free(names);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_REQ_free(req);
    gds_buf_free(&csr);
    return n;
}

/* "For Servers, the list of domain names shall be specified in the CSR"
 * (§7.9.3) */
static void case_csr(void) {
    printf("the names in the certificate request\n");
    static const struct {
        const char *uri;
        UA_ApplicationType type;
        int hosts;
    } t[] = {{"urn:opengds:test:csr-client", UA_APPLICATIONTYPE_CLIENT, 0},
             {"urn:opengds:test:csr-server", UA_APPLICATIONTYPE_SERVER, 1},
             {"urn:opengds:test:csr-both", UA_APPLICATIONTYPE_CLIENTANDSERVER, 1}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        app a;
        gdsc_pull_result res;
        if(!app_new(&a, t[i].uri, t[i].type))
            return;
        if(good_run(&a, (gds_faults){0}, &res)) {
            CHECK(res.certificateIssued);
            CHECK_EQ_INT(names_in_csr(GEN_URI), 1);
            CHECK_EQ_INT(names_in_csr(GEN_DNS), t[i].hosts);
            CHECK_EQ_INT(names_in_csr(GEN_IPADD), t[i].hosts);
        }
        gdsc_pull_state_clear(&a.disk);
    }
}

/* ---- answers of FinishRequest that the GDS would not give ---- */

typedef enum {
    FORGE_OTHER_KEY,
    FORGE_OTHER_URI,
    FORGE_EXPIRED,
    FORGE_TOMORROW,
    FORGE_IN_10_MINUTES,
    FORGE_IN_2_MINUTES, /* a clock that is a little behind */
    FORGE_UNNEEDED_ONLY, /* only an unrelated CA is sent with it */
    FORGE_REISSUED_CA,   /* sent: the GDS's CA issued again, self-signed */
    FORGE_NINE_ISSUERS,  /* the GDS's CA, and eight times one not needed */
    FORGE_SELF_SIGNED,   /* signed with the request's own key */
    /* from here on another CA than the GDS's issues */
    FORGE_OTHER_CA,     /* a CA that no list holds, sent as the issuer */
    FORGE_INTERMEDIATE, /* issued by a CA under the GDS's; both are sent */
    FORGE_INTERMEDIATE_ONLY,
    FORGE_WRONG_ORDER, /* the GDS's CA first, then the one under it */
    FORGE_EXTRA_CA,    /* as INTERMEDIATE, and a CA that nothing needs */
    FORGE_EXTRA_NOT_CA,
    FORGE_CROSS,      /* the intermediate also from an old root, sent first */
    FORGE_ISSUER_IN_2_MINUTES,
    FORGE_ISSUER_TOMORROW,
    FORGE_ISSUER_EXPIRED,
    FORGE_NOT_A_CA, /* the intermediate is no CA certificate */
    FORGE_NO_ISSUER,  /* what is sent did not sign the certificate */
    FORGE_OTHER_ROOT, /* an intermediate under a CA that no list holds */
    FORGE_LOOP,       /* two CAs that signed each other */
    FORGE_ISSUER_MISSING, /* two CAs under the GDS's; the upper is not sent */
    FORGE_GARBAGE,        /* as INTERMEDIATE, and bytes that are no certificate */
    FORGE_THREE_TIMES,    /* the intermediate three times */
    FORGE_LISTED_INTERMEDIATE /* as INTERMEDIATE_ONLY, the CA kept */
} forgery;

static forgery forging; /* set before the run */
/* The request's key, for FORGE_SELF_SIGNED */
static const gds_buf *requestKey;
/* The intermediate CA of FORGE_LISTED_INTERMEDIATE: the same in every answer */
static EVP_PKEY *keptKey;
static X509 *keptCa;

static bool add_ext(X509 *x, int nid, const char *value) {
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, nid, value);
    const bool ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

static void drop_ext(X509 *x, int nid) {
    const int i = X509_get_ext_by_NID(x, nid, -1);
    if(i >= 0)
        X509_EXTENSION_free(X509_delete_ext(x, i));
}

/* A certificate over the key, signed by `by`; NULL signer: self-signed */
static X509 *make_ca(const char *cn, EVP_PKEY *key, X509 *signer, EVP_PKEY *by, bool isCa) {
    X509 *x = X509_new();
    X509_NAME *n = X509_NAME_new();
    const bool ok =
        x && n &&
        X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_UTF8, (const unsigned char *)cn, -1, -1,
                                   0) == 1 &&
        X509_set_version(x, X509_VERSION_3) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(x), 7) == 1 && X509_set_subject_name(x, n) == 1 &&
        X509_set_issuer_name(x, signer ? X509_get_subject_name(signer) : n) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(x), -3600) &&
        X509_gmtime_adj(X509_getm_notAfter(x), 86400) && X509_set_pubkey(x, key) == 1 &&
        add_ext(x, NID_basic_constraints, isCa ? "critical,CA:TRUE" : "critical,CA:FALSE") &&
        X509_sign(x, by, EVP_sha256()) > 0;
    X509_NAME_free(n);
    if(!ok) {
        X509_free(x);
        x = NULL;
    }
    return x;
}

static UA_StatusCode der_of(X509 *x, UA_ByteString *out) {
    unsigned char *d = NULL;
    const int n = i2d_X509(x, &d);
    UA_StatusCode r = n > 0 ? UA_ByteString_allocBuffer(out, (size_t)n)
                            : UA_STATUSCODE_BADINTERNALERROR;
    if(r == UA_STATUSCODE_GOOD)
        memcpy(out->data, d, (size_t)n);
    OPENSSL_free(d);
    return r;
}

/* The issuers of the answer: these, in this order, up to the first NULL */
static UA_StatusCode set_issuers(UA_Variant *output, X509 *first, X509 *second, X509 *third) {
    X509 *const x[3] = {first, second, third};
    UA_ByteString list[3] = {{0, NULL}, {0, NULL}, {0, NULL}};
    size_t n = 0;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(; r == UA_STATUSCODE_GOOD && n < 3 && x[n]; n++)
        r = der_of(x[n], &list[n]);
    if(r == UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&output[2]);
        r = UA_Variant_setArrayCopy(&output[2], list, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    for(size_t i = 0; i < 3; i++)
        UA_ByteString_clear(&list[i]);
    return r;
}

static EVP_PKEY *load_ca_key(void) {
    const char *pass = NULL;
    const char *path = fault_gds_ca_key(&pass);
    FILE *file = fopen(path, "r");
    EVP_PKEY *key = file ? PEM_read_PrivateKey(file, NULL, NULL, (void *)(uintptr_t)pass) : NULL;
    if(file)
        (void)fclose(file);
    return key;
}

/* The certificate as its own issuer, signed with the request's key */
static bool self_sign(X509 *x) {
    const unsigned char *p = requestKey->data;
    EVP_PKEY *pk = d2i_AutoPrivateKey(NULL, &p, (long)requestKey->len);
    drop_ext(x, NID_authority_key_identifier);
    drop_ext(x, NID_key_usage);
    const bool ok = pk && X509_set_issuer_name(x, X509_get_subject_name(x)) == 1 &&
                    add_ext(x, NID_key_usage, "critical,digitalSignature,keyCertSign") &&
                    X509_sign(x, pk, EVP_sha256()) > 0;
    EVP_PKEY_free(pk);
    return ok;
}

/* One thing wrong with the certificate itself (or nearly so) */
static bool forge_field(X509 *x, EVP_PKEY *otherKey) {
    switch(forging) {
    case FORGE_OTHER_KEY:
        return X509_set_pubkey(x, otherKey) == 1;
    case FORGE_OTHER_URI:
        drop_ext(x, NID_subject_alt_name);
        return add_ext(x, NID_subject_alt_name, "URI:urn:opengds:test:somebody-else");
    case FORGE_EXPIRED:
        return X509_gmtime_adj(X509_getm_notBefore(x), -172800) &&
               X509_gmtime_adj(X509_getm_notAfter(x), -86400);
    case FORGE_TOMORROW:
        return X509_gmtime_adj(X509_getm_notBefore(x), 86400) &&
               X509_gmtime_adj(X509_getm_notAfter(x), 172800);
    case FORGE_IN_10_MINUTES:
        return X509_gmtime_adj(X509_getm_notBefore(x), 600) != NULL;
    case FORGE_IN_2_MINUTES:
        return X509_gmtime_adj(X509_getm_notBefore(x), 120) != NULL;
    case FORGE_UNNEEDED_ONLY:
    case FORGE_REISSUED_CA:
    case FORGE_NINE_ISSUERS:
    case FORGE_SELF_SIGNED: /* self_sign does it */
        return true;
    case FORGE_OTHER_CA:
    case FORGE_INTERMEDIATE:
    case FORGE_INTERMEDIATE_ONLY:
    case FORGE_WRONG_ORDER:
    case FORGE_EXTRA_CA:
    case FORGE_EXTRA_NOT_CA:
    case FORGE_CROSS:
    case FORGE_ISSUER_IN_2_MINUTES:
    case FORGE_ISSUER_TOMORROW:
    case FORGE_ISSUER_EXPIRED:
    case FORGE_NOT_A_CA:
    case FORGE_NO_ISSUER:
    case FORGE_OTHER_ROOT:
    case FORGE_LOOP:
    case FORGE_ISSUER_MISSING:
    case FORGE_GARBAGE:
    case FORGE_THREE_TIMES:
    case FORGE_LISTED_INTERMEDIATE:
    default:
        return false;
    }
}

/* The intermediate with another validity: from and to, in seconds from now */
static bool revalidate(X509 *x, long from, long to, EVP_PKEY *by) {
    return X509_gmtime_adj(X509_getm_notBefore(x), from) &&
           X509_gmtime_adj(X509_getm_notAfter(x), to) && X509_sign(x, by, EVP_sha256()) > 0;
}

#define BELOW "Test CA below or beside"

/* The CA over `key`, under a CA under the GDS's that is not sent */
static X509 *under_missing(X509 *ca, EVP_PKEY *caKey, EVP_PKEY *key) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509 *above = k ? make_ca("Test missing CA", k, ca, caKey, true) : NULL;
    X509 *x = above ? make_ca(BELOW, key, above, k, true) : NULL;
    X509_free(above);
    EVP_PKEY_free(k);
    return x;
}

/* The CA that issues the certificate instead of the GDS's, and its key in
 * *key (one the caller owns); NULL on failure */
static X509 *forge_ca(X509 *ca, EVP_PKEY *caKey, EVP_PKEY **key) {
    const bool kept = forging == FORGE_LISTED_INTERMEDIATE;
    if(kept && keptCa) {
        EVP_PKEY_free(*key);
        *key = EVP_PKEY_up_ref(keptKey) == 1 ? keptKey : NULL;
        return *key && X509_up_ref(keptCa) == 1 ? keptCa : NULL;
    }
    const bool beside = forging == FORGE_OTHER_CA;
    X509 *x = forging == FORGE_ISSUER_MISSING
                  ? under_missing(ca, caKey, *key)
                  : make_ca(BELOW, *key, beside ? NULL : ca, beside ? *key : caKey,
                            forging != FORGE_NOT_A_CA);
    bool ok = x != NULL;
    if(ok && forging == FORGE_ISSUER_IN_2_MINUTES)
        ok = revalidate(x, 120, 86400, caKey);
    else if(ok && forging == FORGE_ISSUER_TOMORROW)
        ok = revalidate(x, 86400, 172800, caKey);
    else if(ok && forging == FORGE_ISSUER_EXPIRED)
        ok = revalidate(x, -172800, -86400, caKey);
    if(!ok) {
        X509_free(x);
        return NULL;
    }
    if(kept && X509_up_ref(x) == 1) {
        keptCa = x;
        keptKey = EVP_PKEY_up_ref(*key) == 1 ? *key : NULL;
    }
    return x;
}

/* One more IssuerCertificate at the end of the answer's */
static UA_StatusCode add_issuer(UA_Variant *output, X509 *x) {
    UA_ByteString der = UA_BYTESTRING_NULL;
    UA_StatusCode r = der_of(x, &der);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Array_appendCopy(&output[2].data, &output[2].arrayLength, &der,
                                &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_ByteString_clear(&der);
    return r;
}

/* The GDS's CA with the same name and key, issued again by itself */
static X509 *reissued(X509 *ca, EVP_PKEY *caKey) {
    X509 *x = X509_dup(ca);
    if(x && !(ASN1_INTEGER_set(X509_get_serialNumber(x), 8) == 1 &&
              X509_sign(x, caKey, EVP_sha256()) > 0)) {
        X509_free(x);
        x = NULL;
    }
    return x;
}

/* A copy of the GDS's CA, more than the limit, bytes that are no certificate,
 * or the same one three times */
static UA_StatusCode odd_issuers(UA_Variant *output, X509 *other, X509 *ca, EVP_PKEY *caKey) {
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    if(forging == FORGE_THREE_TIMES)
        return set_issuers(output, other, other, other);
    if(forging == FORGE_GARBAGE) {
        r = set_issuers(output, ca, other, ca);
        if(r == UA_STATUSCODE_GOOD) { /* the first one is no certificate */
            UA_ByteString *l = output[2].data;
            UA_ByteString_clear(&l[0]);
            l[0] = UA_BYTESTRING_ALLOC("not a certificate");
        }
        return r;
    }
    X509 *a = reissued(ca, caKey); /* also the one that is sent eight times */
    if(a && forging == FORGE_REISSUED_CA)
        r = set_issuers(output, a, NULL, NULL);
    else if(a)
        r = set_issuers(output, ca, a, NULL);
    for(size_t i = 2; forging == FORGE_NINE_ISSUERS && r == UA_STATUSCODE_GOOD &&
                      i < GDS_MAX_CHAIN_LEN + 1;
        i++)
        r = add_issuer(output, a);
    X509_free(a);
    return r;
}

/* What goes with a certificate of that CA, `other` with its key */
static UA_StatusCode forge_issuers(UA_Variant *output, X509 *other, EVP_PKEY *key, X509 *ca,
                                   EVP_PKEY *caKey) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509 *a = NULL, *b = NULL;
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    switch((int)forging) { /* the rest: one issuer, `other` */
    case FORGE_INTERMEDIATE:
    case FORGE_ISSUER_IN_2_MINUTES:
    case FORGE_ISSUER_TOMORROW:
    case FORGE_ISSUER_EXPIRED:
    case FORGE_NOT_A_CA:
        r = set_issuers(output, other, ca, NULL);
        break;
    case FORGE_REISSUED_CA:
    case FORGE_NINE_ISSUERS:
    case FORGE_GARBAGE:
    case FORGE_THREE_TIMES:
        r = odd_issuers(output, other, ca, caKey);
        break;
    case FORGE_WRONG_ORDER:
        r = set_issuers(output, ca, other, NULL);
        break;
    case FORGE_EXTRA_CA:
        a = make_ca("Test unrelated CA", k, NULL, k, true);
        if(a)
            r = set_issuers(output, a, other, ca);
        break;
    case FORGE_EXTRA_NOT_CA:
        a = make_ca("Test unrelated", k, NULL, k, false);
        if(a)
            r = set_issuers(output, a, other, NULL);
        break;
    case FORGE_CROSS:
        a = make_ca("Test old root", k, NULL, k, true);
        b = a ? make_ca(BELOW, key, a, k, true) : NULL;
        if(b)
            r = set_issuers(output, b, other, NULL);
        break;
    case FORGE_UNNEEDED_ONLY:
    case FORGE_NO_ISSUER:
        a = make_ca("Test unrelated CA", k, NULL, k, true);
        if(a)
            r = set_issuers(output, a, NULL, NULL);
        break;
    case FORGE_OTHER_ROOT:
        a = make_ca("Test other root", k, NULL, k, true);
        b = a ? make_ca(BELOW, key, a, k, true) : NULL;
        if(b)
            r = set_issuers(output, a, b, NULL);
        break;
    case FORGE_LOOP: {
        X509 *name = make_ca("Test CA in a loop", k, NULL, k, true);
        a = name ? make_ca(BELOW, key, name, k, true) : NULL;
        b = a ? make_ca("Test CA in a loop", k, a, key, true) : NULL;
        if(b)
            r = set_issuers(output, a, b, NULL);
        X509_free(name);
        break;
    }
    default:
        r = set_issuers(output, other, NULL, NULL);
        break;
    }
    X509_free(a);
    X509_free(b);
    EVP_PKEY_free(k);
    return r;
}

/* The GDS's certificate for the request, changed as `forging` says */
static UA_StatusCode forge(UA_Variant *output) {
    EVP_PKEY *caKey = load_ca_key();
    const unsigned char *p = fault_gds_ca()->data;
    X509 *ca = d2i_X509(NULL, &p, (long)fault_gds_ca()->len);
    const UA_ByteString *issued = output[0].data;
    p = issued->data;
    X509 *x = d2i_X509(NULL, &p, (long)issued->length);
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509 *other = NULL;
    EVP_PKEY *by = caKey;
    bool ok = caKey && ca && x && key;
    if(ok && forging >= FORGE_OTHER_CA) {
        other = forge_ca(ca, caKey, &key);
        ok = other && X509_set_issuer_name(x, X509_get_subject_name(other)) == 1;
        if(ok)
            drop_ext(x, NID_authority_key_identifier);
        by = key;
    } else if(ok) {
        ok = forge_field(x, key);
    }
    ok = ok && (forging == FORGE_SELF_SIGNED ? self_sign(x) : X509_sign(x, by, EVP_sha256()) > 0);
    UA_ByteString cert = UA_BYTESTRING_NULL;
    UA_StatusCode r = ok ? der_of(x, &cert) : UA_STATUSCODE_BADINTERNALERROR;
    if(r == UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&output[0]);
        r = UA_Variant_setScalarCopy(&output[0], &cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    if(r == UA_STATUSCODE_GOOD && (other || forging == FORGE_UNNEEDED_ONLY ||
                                   forging == FORGE_REISSUED_CA || forging == FORGE_NINE_ISSUERS))
        r = forge_issuers(output, other, key, ca, caKey);
    UA_ByteString_clear(&cert);
    X509_free(other);
    X509_free(x);
    X509_free(ca);
    EVP_PKEY_free(key);
    EVP_PKEY_free(caKey);
    return r;
}

/* A renewal with a certificate that the application cannot use: the old one
 * and its key stay, the request is over, one was made in the run, and the next
 * run asks again */
static void case_unusable(void) {
    static const struct {
        forgery how;
        UA_StatusCode code;
        const char *uri;
    } t[] = {
        {FORGE_OTHER_KEY, UA_STATUSCODE_BADCERTIFICATEINVALID, "urn:opengds:test:forged-key"},
        {FORGE_OTHER_URI, UA_STATUSCODE_BADCERTIFICATEURIINVALID, "urn:opengds:test:other-uri"},
        {FORGE_EXPIRED, UA_STATUSCODE_BADCERTIFICATETIMEINVALID, "urn:opengds:test:expired"},
        {FORGE_TOMORROW, UA_STATUSCODE_BADCERTIFICATETIMEINVALID, "urn:opengds:test:tomorrow"},
        {FORGE_IN_10_MINUTES, UA_STATUSCODE_BADCERTIFICATETIMEINVALID, "urn:opengds:test:ten"},
        {FORGE_OTHER_CA, UA_STATUSCODE_BADCERTIFICATEUNTRUSTED, "urn:opengds:test:other-ca"},
        {FORGE_OTHER_ROOT, UA_STATUSCODE_BADCERTIFICATEUNTRUSTED, "urn:opengds:test:other-root"},
        /* no certificate of the loop is self-signed: an issuer is missing */
        {FORGE_LOOP, UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE, "urn:opengds:test:loop"},
        {FORGE_ISSUER_MISSING, UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE,
         "urn:opengds:test:issuer-missing"},
        /* more than GDS_MAX_CHAIN_LEN: gdsc_finish_request refuses the whole
         * answer (gdsc_gds.c), with Bad_UnexpectedError */
        {FORGE_NINE_ISSUERS, UA_STATUSCODE_BADUNEXPECTEDERROR, "urn:opengds:test:nine"},
        {FORGE_NO_ISSUER, UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE,
         "urn:opengds:test:no-issuer"},
        {FORGE_ISSUER_TOMORROW, UA_STATUSCODE_BADCERTIFICATEISSUERTIMEINVALID,
         "urn:opengds:test:issuer-tomorrow"},
        {FORGE_ISSUER_EXPIRED, UA_STATUSCODE_BADCERTIFICATEISSUERTIMEINVALID,
         "urn:opengds:test:issuer-expired"},
        {FORGE_NOT_A_CA, UA_STATUSCODE_BADCERTIFICATEISSUERUSENOTALLOWED,
         "urn:opengds:test:not-a-ca"}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        printf("an unusable certificate: %s\n", t[i].uri);
        app a;
        gdsc_pull_result res;
        gds_buf cert = {0}, key = {0};
        if(!app_new(&a, t[i].uri, UA_APPLICATIONTYPE_CLIENT))
            return;
        CHECK(good_run(&a, (gds_faults){0}, &res) && res.certificateIssued);
        CHECK(copy_buf(&a.disk.cert, &cert) && copy_buf(&a.disk.key, &key));
        forging = t[i].how;
        fault_gds_set((gds_faults){.updateRequired = true, .answer = forge});
        CHECK_EQ_INT(run(&a, &res), t[i].code);
        CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_SIGN);
        CHECK(!res.certificateIssued && !res.pending && has_no_request(&a));
        CHECK(same(&a.disk.cert, &cert) && same(&a.disk.key, &key));
        CHECK_EQ_INT(fault_gds_calls().start, 1);
        if(good_run(&a, (gds_faults){.updateRequired = true}, &res))
            CHECK(res.certificateIssued && !same(&a.disk.cert, &cert));
        gds_buf_free(&cert);
        gds_buf_free_secret(&key);
        gdsc_pull_state_clear(&a.disk);
    }
}

/* A self-signed certificate is a complete chain, and no list holds it. The
 * request waits first, so that its key is in the state. */
static void case_self_signed(void) {
    printf("a new certificate that is self-signed\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:self-signed", UA_APPLICATIONTYPE_CLIENT))
        return;
    fault_gds_set((gds_faults){.finish = UA_STATUSCODE_BADNOTHINGTODO});
    CHECK(run(&a, &res) == UA_STATUSCODE_GOOD && res.pending);
    gds_buf own = {0}, key = {0};
    CHECK(copy_buf(&a.disk.cert, &own) && copy_buf(&a.disk.pendingKey, &key));
    forging = FORGE_SELF_SIGNED;
    requestKey = &key;
    fault_gds_set((gds_faults){.answer = forge});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    CHECK(!res.certificateIssued && has_no_request(&a) && same(&a.disk.cert, &own));
    gds_buf_free(&own);
    gds_buf_free_secret(&key);
    gdsc_pull_state_clear(&a.disk);
}

/* The issuers on disk are a path: each one signed the one before */
static bool stored_path(const app *a) {
    const unsigned char *p = a->disk.cert.data;
    X509 *x = d2i_X509(NULL, &p, (long)a->disk.cert.len);
    bool ok = x != NULL;
    for(size_t i = 0; ok && i < a->disk.issuersN; i++) {
        p = a->disk.issuers[i].data;
        X509 *ca = d2i_X509(NULL, &p, (long)a->disk.issuers[i].len);
        ok = ca && X509_verify(x, X509_get0_pubkey(ca)) == 1;
        X509_free(x);
        x = ca;
    }
    X509_free(x);
    return ok;
}

/* What is usable is taken: a notBefore a little ahead of our clock, and a
 * chain over an intermediate CA, with or without the CA of the TrustList, in
 * any order and with certificates that it does not need, among them a copy of
 * that CA, bytes that are no certificate and the same one three times */
static void case_usable(void) {
    static const struct {
        forgery how;
        size_t issuers; /* the path that is kept */
        const char *uri;
    } t[] = {{FORGE_IN_2_MINUTES, 1, "urn:opengds:test:two"},
             {FORGE_INTERMEDIATE, 2, "urn:opengds:test:intermediate"},
             {FORGE_INTERMEDIATE_ONLY, 1, "urn:opengds:test:intermediate-only"},
             {FORGE_WRONG_ORDER, 2, "urn:opengds:test:wrong-order"},
             {FORGE_EXTRA_CA, 2, "urn:opengds:test:extra-ca"},
             {FORGE_EXTRA_NOT_CA, 1, "urn:opengds:test:extra-not-ca"},
             {FORGE_CROSS, 1, "urn:opengds:test:cross"},
             {FORGE_UNNEEDED_ONLY, 1, "urn:opengds:test:unneeded-only"},
             {FORGE_ISSUER_IN_2_MINUTES, 2, "urn:opengds:test:issuer-two"},
             {FORGE_REISSUED_CA, 1, "urn:opengds:test:reissued-ca"},
             {FORGE_GARBAGE, 2, "urn:opengds:test:garbage"},
             {FORGE_THREE_TIMES, 1, "urn:opengds:test:three-times"}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        printf("a usable certificate: %s\n", t[i].uri);
        app a;
        gdsc_pull_result res;
        if(!app_new(&a, t[i].uri, UA_APPLICATIONTYPE_CLIENT))
            return;
        forging = t[i].how;
        if(good_run(&a, (gds_faults){.answer = forge}, &res)) {
            CHECK(res.certificateIssued && has_no_request(&a));
            CHECK_EQ_INT(a.disk.issuersN, t[i].issuers);
            CHECK(stored_path(&a));
            CHECK(t[i].issuers < 2 || same(&a.disk.issuers[1], fault_gds_ca()));
            /* the CA of the TrustList, not the sent copy */
            CHECK(t[i].how != FORGE_REISSUED_CA || same(&a.disk.issuers[0], fault_gds_ca()));
        }
        gdsc_pull_state_clear(&a.disk);
    }
}

/* The CA of the TrustList may be one below a root that is not in it */
static void case_listed_intermediate(void) {
    printf("an intermediate CA in the TrustList, and not its root\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:listed-intermediate", UA_APPLICATIONTYPE_CLIENT))
        return;
    /* the first answer makes the intermediate; no list vouches for it, so the
     * request waits */
    forging = FORGE_LISTED_INTERMEDIATE;
    fault_gds_set((gds_faults){.answer = forge, .readTooMuch = true});
    CHECK(run(&a, &res) != UA_STATUSCODE_GOOD && res.pending);
    UA_ByteString intermediate = UA_BYTESTRING_NULL, list = UA_BYTESTRING_NULL;
    UA_TrustListDataType t;
    UA_TrustListDataType_init(&t);
    t.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    t.trustedCertificates = &intermediate;
    t.trustedCertificatesSize = 1;
    if(CHECK(keptCa && der_of(keptCa, &intermediate) == UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(UA_encodeBinary(&t, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &list, NULL),
                    UA_STATUSCODE_GOOD) &&
       good_run(&a, (gds_faults){.answer = forge, .list = &list}, &res))
        CHECK(res.certificateIssued && a.disk.issuersN == 1);
    UA_ByteString_clear(&list);
    UA_ByteString_clear(&intermediate);
    X509_free(keptCa);
    EVP_PKEY_free(keptKey);
    gdsc_pull_state_clear(&a.disk);
}

/* The TrustList of the run cannot be read: the stored one says whether the
 * certificate is taken */
static void case_list_unread(void) {
    printf("a new certificate, and a TrustList that cannot be read\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:list-unread", UA_APPLICATIONTYPE_CLIENT))
        return;
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.certificateIssued);
    gds_buf old = {0};
    CHECK(copy_buf(&a.disk.cert, &old));
    fault_gds_set((gds_faults){.updateRequired = true, .readTooMuch = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    CHECK(res.certificateIssued && !res.pending && !same(&a.disk.cert, &old));
    CHECK_EQ_INT(fault_gds_calls().open, 1);
    /* one it does not vouch for waits */
    gds_buf_free(&old);
    CHECK(copy_buf(&a.disk.cert, &old));
    forging = FORGE_OTHER_CA;
    fault_gds_set((gds_faults){.updateRequired = true, .readTooMuch = true, .answer = forge});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    CHECK(!res.certificateIssued && res.pending && has_request(&a) && same(&a.disk.cert, &old));
    gds_buf_free(&old);
    gdsc_pull_state_clear(&a.disk);
}

/* "If the array size is one and the record does not match the expected
 * application record, the registration must be verified with a DiscoveryAdmin"
 * (§6.4 Table 3): the agent says so and goes on; the record stays */
static void case_record_differs(void) {
    printf("a record that is not the one the agent would register\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:differs", UA_APPLICATIONTYPE_SERVER))
        return;
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.registered && res.recordDiffers == 0);
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.recordDiffers == 0);
    UA_String swapped[2] = {a.urls[1], a.urls[0]};
    a.rec.discoveryUrls = swapped;
    CHECK(good_run(&a, (gds_faults){0}, &res) && res.recordDiffers == 0);
    a.rec.discoveryUrlsSize = 1;
    CHECK(good_run(&a, (gds_faults){0}, &res));
    CHECK_EQ_INT(res.recordDiffers, GDSC_RECORD_DISCOVERY_URLS);
    a.rec.discoveryUrlsSize = 2;
    a.rec.applicationType = UA_APPLICATIONTYPE_CLIENTANDSERVER;
    a.name = UA_LOCALIZEDTEXT("en", "Another name");
    a.rec.productUri = UA_STRING("urn:opengds:test:another-product");
    UA_String capability = UA_STRING_STATIC("LDS");
    a.rec.serverCapabilities = &capability;
    a.rec.serverCapabilitiesSize = 1;
    for(int i = 0; i < 2; i++) { /* the record is not written over */
        CHECK(good_run(&a, (gds_faults){0}, &res) && !res.registered);
        CHECK_EQ_INT(res.recordDiffers,
                     GDSC_RECORD_APPLICATION_TYPE | GDSC_RECORD_APPLICATION_NAMES |
                         GDSC_RECORD_PRODUCT_URI | GDSC_RECORD_SERVER_CAPABILITIES);
    }
    /* another application's record is not ours to use */
    fault_gds_set((gds_faults){.otherUri = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_REGISTER);
    CHECK(!res.registered && a.persisted == 0);
    CHECK_EQ_INT(fault_gds_calls().reg, 0);
    fault_gds_set((gds_faults){.twoRecords = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADDUPLICATEREFERENCENOTALLOWED);
    CHECK_EQ_INT(fault_gds_calls().reg, 0);
    gdsc_pull_state_clear(&a.disk);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    /* client and server share this process (see test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    if(CHECK(fault_gds_start(argv[1], (UA_UInt16)(12000 + 2 * (getpid() % 500))))) {
        case_lost_answer();
        case_answer_again();
        case_refused();
        case_unknown_request();
        case_no_get_certificates();
        case_missed_renewal();
        case_no_chain();
        case_other_key();
        case_list_time();
        case_pair_fits();
        case_curve_types();
        case_reads();
        case_csr();
        case_refused_new_request();
        case_pending_new_request();
        case_no_request_loop();
        case_chain_later();
        case_null_key();
        case_null_end();
        case_cut_recovery();
        case_slow_answer();
        case_long_name();
        case_run_ends();
        case_update_required();
        case_unusable();
        case_usable();
        case_self_signed();
        case_list_unread();
        case_listed_intermediate();
        case_record_differs();
        char company[GDS_MAX_PATH];
        if(CHECK(gds_path(company, sizeof(company), "%s/company-ca", argv[1]) == GDS_OK))
            case_company_certificate(company);
    }
    fault_gds_stop();
    return CHECK_DONE();
}
