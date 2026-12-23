/* OpenGDS unit test: the pull agent (src/client/gdsc_pull_agent.c) and its
 * reader of the TrustList against a GDS that misbehaves (fault_gds.h). OPC
 * 10000-12 v1.05.07 §7.6 Table 21, §7.9.5, §7.9.8, §7.8.2.1; OPC 10000-20
 * §4.2.4.
 *
 * Every run starts from what the persist callback stored, as after a restart
 * of the application.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "check.h"
#include "client/gdsc_gds.h"
#include "client/gdsc_pull_agent.h"
#include "client/gdsc_session.h"
#include "common/limits.h"
#include "fault_gds.h"
#include "common/banned.h"

/* The Reads of one TrustList: 4 MiB in blocks of 1 KiB, and the one that finds
 * the end (gdsc_trustlist_read) */
#define MAX_READS (GDS_MAX_TRUSTLIST_SIZE / 1024u + 1u)

/* The library's 5 s are less than a busy machine's disk may stall */
#define CLIENT_TIMEOUT_MS 30000u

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
    c.persist = persist;
    c.persistCtx = a;
    a->persisted = 0;
    memset(res, 0, sizeof(*res));
    gdsc_pull_state st;
    if(!CHECK(copy_state(&a->disk, &st)))
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = gdsc_pull_agent_run(&c, &st, res);
    gdsc_pull_state_clear(&st);
    const gds_calls n = fault_gds_calls();
    printf("  %s at %s: issued=%d pending=%d list=%d persisted=%d; "
           "start=%d finish=%d getcerts=%d open=%d read=%d\n",
           UA_StatusCode_name(r), gdsc_pull_step_name(res->failedStep), res->certificateIssued,
           res->pending, res->trustListDownloaded, a->persisted, n.start, n.finish,
           n.getCertificates, n.open, n.read);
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

static bool trusts_ca(const app *a) {
    const gds_buf *ca = fault_gds_ca();
    const UA_ByteString want = {ca->len, ca->data};
    bool found = false;
    for(size_t i = 0; i < a->disk.trustList.trustedCertificatesSize; i++)
        found = found || UA_ByteString_equal(&a->disk.trustList.trustedCertificates[i], &want);
    return found;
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

/* Somebody else has a certificate made for the application, with its rights */
static bool issue_elsewhere(const app *a) {
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = fault_gds_url();
    c.serverUri = FAULT_GDS_URI;
    c.applicationUri = a->uri;
    c.cert = &a->disk.cert;
    c.key = &a->disk.key;
    c.trust = fault_gds_cert();
    c.trustN = 1;
    c.identity = GDSC_IDENTITY_APP_CERT;
    c.timeoutMs = CLIENT_TIMEOUT_MS;
    gdsc_session *s = NULL;
    gds_buf key = {0}, csr = {0}, cert = {0}, issuers[GDS_MAX_CHAIN_LEN];
    size_t issuersN = 0;
    UA_UInt16 ns = 0;
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_StatusCode r = gdsc_session_open(&c, &s);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_gds_bind(gdsc_session_client(s), &ns);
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
    if(!issue_elsewhere(&a)) {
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
    CHECK(issue_elsewhere(&a));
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
           CHECK(good_run(a, (gds_faults){0}, &res) && res.certificateIssued) && issue_elsewhere(a);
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
 * for the certificate, be it that the TrustList has no CA or that it cannot be
 * read: one request, not one in every run */
static void case_no_request_loop(void) {
    printf("no request in every run\n");
    static const struct {
        const char *uri;
        gds_faults f;
    } t[] = {{"urn:opengds:test:no-loop-empty",
              {.getCertificates = UA_STATUSCODE_BADMETHODINVALID, .noIssuers = true,
               .emptyList = true}},
             {"urn:opengds:test:no-loop-unread",
              {.getCertificates = UA_STATUSCODE_BADMETHODINVALID, .noIssuers = true,
               .readTooMuch = true}}};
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
        CHECK_EQ_INT(starts, 1);
        CHECK_EQ_INT(a.disk.issuersN, 0);
        gdsc_pull_state_clear(&a.disk);
    }
}

/* A certificate without IssuerCertificates, and the TrustList cannot be read in
 * that run: a later one completes the chain and stores it */
static void case_chain_later(void) {
    printf("the chain in a later run\n");
    app a;
    gdsc_pull_result res;
    if(!app_new(&a, "urn:opengds:test:chain-later", UA_APPLICATIONTYPE_CLIENT))
        return;
    fault_gds_set((gds_faults){.noIssuers = true, .readTooMuch = true});
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_TRUSTLIST);
    CHECK(res.certificateIssued && a.disk.issuersN == 0);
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
 * no issuer is not taken, and the next run asks for a new one. */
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
    CHECK_EQ_INT(run(&a, &res), UA_STATUSCODE_BADINVALIDARGUMENT);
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
    }
    fault_gds_stop();
    return CHECK_DONE();
}
