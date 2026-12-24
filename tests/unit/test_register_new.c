/* OpenGDS unit test: gdsc_register_new (src/client/gdsc_gds.c) against a GDS
 * that misbehaves (fault_gds.h). OPC 10000-12 v1.05.07 §6.4 Table 3: the first
 * step is FindApplications, and RegisterApplication comes only when the GDS has
 * no record with the ApplicationUri.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "check.h"
#include "client/gdsc_gds.h"
#include "client/gdsc_session.h"
#include "client_timeout.h"
#include "common/limits.h"
#include "fault_gds.h"
#include "common/banned.h"

#define OWN_URI "urn:opengds:test:register-new"

static gds_buf cert, key;

static bool make_identity(void) {
    UA_String subject[1] = {UA_STRING_STATIC("CN=Register test")};
    UA_String san[1] = {UA_STRING_STATIC("URI:" OWN_URI)};
    UA_ByteString k = UA_BYTESTRING_NULL, c = UA_BYTESTRING_NULL;
    bool ok = UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 1, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &k, &c) == UA_STATUSCODE_GOOD &&
              gds_buf_dup(c.data, c.length, &cert) == GDS_OK &&
              gds_buf_dup(k.data, k.length, &key) == GDS_OK;
    UA_ByteString_clear(&k);
    UA_ByteString_clear(&c);
    return ok;
}

/* A session of the registrar with the GDS */
static bool session_open(gdsc_session **s, UA_UInt16 *ns) {
    static uint8_t pw[] = FAULT_GDS_PASSWORD;
    static const gds_buf password = {pw, sizeof(pw) - 1};
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = fault_gds_url();
    c.serverUri = FAULT_GDS_URI;
    c.applicationUri = OWN_URI;
    c.cert = &cert;
    c.key = &key;
    c.trust = fault_gds_cert();
    c.trustN = 1;
    c.identity = GDSC_IDENTITY_USERNAME;
    c.userName = FAULT_GDS_USER;
    c.password = &password;
    c.timeoutMs = CLIENT_TIMEOUT_MS;
    c.hostCheck = GDSC_HOST_ENFORCE;
    UA_StatusCode r = gdsc_session_open(&c, s);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_gds_bind(gdsc_session_client(*s), ns);
    return CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
}

typedef struct {
    UA_StatusCode status;
    UA_NodeId id;
    UA_ApplicationRecordDataType found;
    bool findFailed;
    gds_calls calls;
} answer;

static void answer_clear(answer *a) {
    UA_NodeId_clear(&a->id);
    UA_ApplicationRecordDataType_clear(&a->found);
}

/* gdsc_register_new of a Client with this ApplicationUri, over a session of its
 * own, from a GDS with these faults. want: whether found is asked for. */
static answer register_new(UA_String uri, gds_faults faults, bool want) {
    answer a;
    memset(&a, 0, sizeof(a));
    a.status = UA_STATUSCODE_BADINTERNALERROR;
    gdsc_session *s = NULL;
    UA_UInt16 ns = 0;
    if(session_open(&s, &ns)) {
        UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Register test");
        UA_ApplicationRecordDataType rec;
        UA_ApplicationRecordDataType_init(&rec);
        rec.applicationUri = uri;
        rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
        rec.applicationNames = &name;
        rec.applicationNamesSize = 1;
        fault_gds_set(faults);
        a.status = gdsc_register_new(gdsc_session_client(s), ns, &rec, &a.id,
                                     want ? &a.found : NULL, &a.findFailed);
        a.calls = fault_gds_calls();
        fault_gds_set((gds_faults){0});
    }
    gdsc_session_close(s);
    return a;
}

/* How many records the GDS has with this ApplicationUri */
static size_t records(const char *uri) {
    gdsc_session *s = NULL;
    UA_UInt16 ns = 0;
    UA_ApplicationRecordDataType *recs = NULL;
    size_t n = 0;
    if(session_open(&s, &ns))
        CHECK_EQ_INT(gdsc_find_applications(gdsc_session_client(s), ns, uri, &recs, &n),
                     UA_STATUSCODE_GOOD);
    UA_Array_delete(recs, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    gdsc_session_close(s);
    return n;
}

static bool is_empty(const answer *a) {
    return a->found.applicationUri.length == 0 && UA_NodeId_isNull(&a->found.applicationId);
}

#define KNOWN "urn:opengds:test:known"

static void case_new_and_known(void) {
    printf("a new ApplicationUri, then the same again\n");
    answer first = register_new(UA_STRING(KNOWN), (gds_faults){0}, true);
    CHECK_EQ_INT(first.status, UA_STATUSCODE_GOOD);
    CHECK(!UA_NodeId_isNull(&first.id) && is_empty(&first));
    CHECK_EQ_INT(first.calls.find, 1);
    CHECK_EQ_INT(first.calls.reg, 1);
    CHECK_EQ_INT(records(KNOWN), 1);

    answer a = register_new(UA_STRING(KNOWN), (gds_faults){0}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADENTRYEXISTS);
    CHECK(UA_NodeId_equal(&a.found.applicationId, &first.id) && UA_NodeId_isNull(&a.id));
    CHECK_EQ_INT(a.calls.find, 1);
    CHECK_EQ_INT(a.calls.reg, 0);
    CHECK(!a.findFailed);
    answer_clear(&a);

    printf("the records with a status that is not Bad\n");
    a = register_new(UA_STRING(KNOWN),
                     (gds_faults){.findBits = UA_STATUSCODE_UNCERTAINSUBNORMAL}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADENTRYEXISTS);
    CHECK(UA_NodeId_equal(&a.found.applicationId, &first.id) && !a.findFailed);
    CHECK_EQ_INT(a.calls.reg, 0);
    answer_clear(&a);

    printf("a record with another ApplicationUri\n");
    a = register_new(UA_STRING(KNOWN), (gds_faults){.otherUri = true}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADUNEXPECTEDERROR);
    CHECK(is_empty(&a) && a.findFailed);
    CHECK_EQ_INT(a.calls.find, 1);
    CHECK_EQ_INT(a.calls.reg, 0);
    answer_clear(&a);

    printf("another client was faster\n");
    a = register_new(UA_STRING(KNOWN), (gds_faults){.hideFinds = 1}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADENTRYEXISTS);
    CHECK(UA_NodeId_equal(&a.found.applicationId, &first.id));
    CHECK_EQ_INT(a.calls.find, 2);
    CHECK_EQ_INT(a.calls.reg, 1);
    answer_clear(&a);

    printf("a record the GDS does not show\n");
    a = register_new(UA_STRING(KNOWN), (gds_faults){.hideFinds = 2}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADENTRYEXISTS);
    CHECK(is_empty(&a));
    CHECK_EQ_INT(a.calls.find, 2);
    CHECK_EQ_INT(a.calls.reg, 1);
    answer_clear(&a);

    printf("more than one record\n");
    a = register_new(UA_STRING(KNOWN), (gds_faults){.twoRecords = true}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADTOOMANYMATCHES);
    CHECK(is_empty(&a));
    CHECK_EQ_INT(a.calls.reg, 0);
    answer_clear(&a);
    a = register_new(UA_STRING(KNOWN), (gds_faults){.hideFinds = 1, .twoRecords = true}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADTOOMANYMATCHES);
    CHECK(is_empty(&a));
    CHECK_EQ_INT(a.calls.reg, 1);
    answer_clear(&a);
    answer_clear(&first);
}

static void case_without_found(void) {
    printf("without found\n");
    answer a = register_new(UA_STRING("urn:opengds:test:no-found"), (gds_faults){0}, false);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(a.calls.reg, 1);
    answer_clear(&a);
    a = register_new(UA_STRING("urn:opengds:test:no-found"), (gds_faults){0}, false);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADENTRYEXISTS);
    CHECK_EQ_INT(a.calls.reg, 0);
    answer_clear(&a);
}

/* A GDS that does not let this user look, or whose Method cannot be called,
 * still takes a registration */
static void case_find_refused(void) {
    static const struct {
        const char *uri;
        UA_StatusCode find;
    } cases[] = {
        {"urn:opengds:test:find-refused", UA_STATUSCODE_BADUSERACCESSDENIED},
        {"urn:opengds:test:find-not-executable", UA_STATUSCODE_BADNOTEXECUTABLE},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        printf("FindApplications refused: %s\n", UA_StatusCode_name(cases[i].find));
        answer a = register_new(UA_STRING((char *)(uintptr_t)cases[i].uri),
                                (gds_faults){.find = cases[i].find}, true);
        CHECK_EQ_INT(a.status, UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(a.calls.find, 1);
        CHECK_EQ_INT(a.calls.reg, 1);
        CHECK(!a.findFailed);
        answer_clear(&a);
    }
}

/* No usable answer to FindApplications, or an error that does not say the GDS
 * withholds it: nothing is registered */
static void case_no_answer(void) {
    static const struct {
        const char *what, *uri;
        gds_faults faults;
    } cases[] = {
        {"the answer is lost", "urn:opengds:test:lost", {.cutFind = true}},
        {"an answer that is no list", "urn:opengds:test:no-list", {.badFind = true}},
        {"FindApplications fails", "urn:opengds:test:find-failed",
         {.find = UA_STATUSCODE_BADINTERNALERROR}},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        printf("%s\n", cases[i].what);
        answer a = register_new(UA_STRING((char *)(uintptr_t)cases[i].uri), cases[i].faults, true);
        CHECK(a.status != UA_STATUSCODE_GOOD && UA_NodeId_isNull(&a.id) && is_empty(&a));
        CHECK(a.findFailed);
        CHECK_EQ_INT(a.calls.find, 1);
        CHECK_EQ_INT(a.calls.reg, 0);
        CHECK_EQ_INT(records(cases[i].uri), 0);
        answer_clear(&a);
    }
}

static void case_uri_bytes(void) {
    printf("an ApplicationUri of the longest length\n");
    char longest[GDS_MAX_APPLICATION_URI + 1];
    memset(longest, 'x', GDS_MAX_APPLICATION_URI);
    memcpy(longest, "urn:", 4);
    longest[GDS_MAX_APPLICATION_URI] = '\0';
    answer a = register_new(UA_STRING(longest), (gds_faults){0}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_GOOD);
    answer_clear(&a);
    a = register_new(UA_STRING(longest), (gds_faults){0}, true);
    CHECK_EQ_INT(a.status, UA_STATUSCODE_BADENTRYEXISTS);
    CHECK_EQ_INT(a.found.applicationUri.length, GDS_MAX_APPLICATION_URI);
    CHECK_EQ_INT(a.calls.reg, 0);
    answer_clear(&a);

    printf("a zero byte after a known ApplicationUri\n");
    static char zero[] = KNOWN "\0x";
    const UA_String uri = {sizeof(zero) - 1, (UA_Byte *)zero};
    a = register_new(uri, (gds_faults){0}, true);
    CHECK(a.status != UA_STATUSCODE_GOOD && a.status != UA_STATUSCODE_BADENTRYEXISTS);
    CHECK(is_empty(&a));
    answer_clear(&a);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    /* client and server share this process (see test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    if(CHECK(make_identity()) &&
       CHECK(fault_gds_start(argv[1], (UA_UInt16)(2000 + 2 * (getpid() % 500))))) {
        case_new_and_known();
        case_without_found();
        case_find_refused();
        case_no_answer();
        case_uri_bytes();
    }
    fault_gds_stop();
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    return CHECK_DONE();
}
