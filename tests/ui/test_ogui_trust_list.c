/* OpenGDS frontends' shared base: ogui_session_read_trust_list against a GDS
 * that returns less than a Read asks for, which "the Server is allowed to" (OPC
 * 10000-20 §4.2.4), or more, which it is not.
 * Usage: test_ogui_trust_list DIR
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "check.h"
#include "fault_gds.h"
#include "ogui_session.h"

#include "common/banned.h"

static GMainLoop *loop;
static guint32 lastStatus;
static UA_TrustListDataType *lastList;

static gboolean on_timeout(gpointer data) {
    (void)data;
    printf("timed out\n");
    lastStatus = UA_STATUSCODE_BADTIMEOUT;
    g_main_loop_quit(loop);
    return G_SOURCE_CONTINUE; /* removed below */
}

static void wait_loop(void) {
    guint t = g_timeout_add_seconds(60, on_timeout, NULL);
    g_main_loop_run(loop);
    g_source_remove(t);
}

static void on_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)data;
    lastStatus = status;
    g_main_loop_quit(loop);
}

static void on_list(UA_TrustListDataType *tl, guint32 status, gpointer data) {
    (void)data;
    lastStatus = status;
    lastList = tl;
    g_main_loop_quit(loop);
}

/* The TrustList as this GDS gives it; NULL with lastStatus when it fails */
static UA_TrustListDataType *read_list(OguiSession *s, gds_faults f) {
    fault_gds_set(f);
    lastList = NULL;
    ogui_session_read_trust_list(s, fault_gds_trust_list(), on_list, NULL);
    wait_loop();
    printf("trust list: %s after %d Reads\n", UA_StatusCode_name(lastStatus),
           fault_gds_calls().read);
    return lastList;
}

static void test_reads(OguiSession *s) {
    UA_TrustListDataType *whole = read_list(s, (gds_faults){0});
    CHECK(whole && whole->trustedCertificatesSize > 0 && whole->trustedCrlsSize > 0);
    CHECK_EQ_INT(fault_gds_calls().read, 2); /* the list, and its end */
    UA_TrustListDataType *pieces = read_list(s, (gds_faults){.readMax = 100});
    CHECK(pieces && fault_gds_calls().read > 10);
    CHECK(whole && pieces &&
          UA_order(whole, pieces, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE]) == UA_ORDER_EQ);
    if(whole)
        UA_TrustListDataType_delete(whole);
    if(pieces)
        UA_TrustListDataType_delete(pieces);
    CHECK(!read_list(s, (gds_faults){.readTooMuch = true}));
    CHECK_EQ_INT(lastStatus, UA_STATUSCODE_BADUNEXPECTEDERROR);
    /* a null ByteString at the end, sent as a Null Variant */
    UA_TrustListDataType *ended = read_list(s, (gds_faults){.nullEnd = true});
    CHECK(ended && ended->trustedCertificatesSize > 0);
    if(ended)
        UA_TrustListDataType_delete(ended);
}

static GBytes *bytes(const UA_ByteString *b) {
    return g_bytes_new(b->data, b->length);
}

static OguiSession *connect_session(void) {
    UA_String subject[] = {UA_STRING_STATIC("CN=Trust list test")};
    UA_String san[] = {UA_STRING_STATIC("URI:urn:opengds:test:ui-trust-list")};
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    if(!CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 1, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD))
        return NULL;
    GBytes *own = bytes(&cert), *ownKey = bytes(&key);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    OguiSession *s = ogui_session_new(own, ownKey);
    g_bytes_unref(own);
    g_bytes_unref(ownKey);
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(fault_gds_url());
    p->kind = OGUI_SIGNIN_USERNAME;
    p->user = g_strdup(FAULT_GDS_USER);
    p->password = g_bytes_new(FAULT_GDS_PASSWORD, strlen(FAULT_GDS_PASSWORD));
    p->events = FALSE;
    p->timeoutMs = 30000; /* more than a busy machine's disk may stall */
    g_ptr_array_add(p->trust, g_bytes_new(fault_gds_cert()->data, fault_gds_cert()->len));
    ogui_session_connect(s, p, on_done, NULL);
    ogui_connect_params_free(p);
    wait_loop();
    printf("connect: %s\n", UA_StatusCode_name(lastStatus));
    return s;
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: test_ogui_trust_list DIR\n");
        return 2;
    }
    /* client and server share this process (see tests/unit/test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    loop = g_main_loop_new(NULL, FALSE);
    if(CHECK(fault_gds_start(argv[1], (UA_UInt16)(11000 + 2 * (getpid() % 500))))) {
        OguiSession *s = connect_session();
        if(s && CHECK_EQ_INT(lastStatus, UA_STATUSCODE_GOOD))
            test_reads(s);
        if(s) {
            ogui_session_disconnect(s);
            g_object_unref(s);
        }
    }
    fault_gds_stop();
    g_main_loop_unref(loop);
    return CHECK_DONE();
}
