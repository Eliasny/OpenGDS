/* OpenGDS frontends' shared base: the connection against a real opengdsd
 * (tests/ui/run_ogui_session.sh starts it, with approval = manual and a
 * pull client whose certificate request waits).
 *   1. nothing vouches for the server: refused before any traffic
 *   2. the server's certificate is fetched without trust, with the CA
 *      certificate it sends after it in its OpenSecureChannel answer;
 *      ogui_fetch_server_cert still gives the certificate alone; a server
 *      of this test with a CA certificate after its own in the endpoint,
 *      which does not open the channel, gives the certificate alone too;
 *      the Hello of that fetch says the limits of OpenGDS's messages
 *      The same from a server that lists no endpoint without security
 *      (tests/sdk/sdk_server.c): its certificate
 *   3. a wrong password is refused with a sign-in code
 *   4. the approver connects over SignAndEncrypt; the session reports the
 *      URL, user, policy and the server certificate seen in step 2
 *   5. the waiting request arrives as a DialogCondition, also when it
 *      was raised before the subscription (ConditionRefresh)
 *   6. a job reads the ServerStatus State on the worker thread
 *   7. the DefaultApplicationGroup trust list is read (Open, Read, Close)
 *      and holds the GDS CA and its CRL
 *   8. a job answers the dialog with Respond2 (Approve), as the Manager's
 *      Approve button will; the script checks the pull client finishes
 *   9. disconnect; a job then answers BadNotConnected
 *  10. the server certificate trusted one by one (the sign-in dialog's
 *      "Trust this server") is enough to connect, without the CA file
 *  11. the end of a program: no answer is taken on the worker thread while
 *      no main loop runs, and ogui_session_shutdown ends the worker while
 *      the session is still referenced, and says so while a server's
 *      certificate is being read
 * Usage: test_ogui_session URL CA_DER CRL_DER PASSWORD_FILE SDK_URL SDK_CERT_DER
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>
#include <open62541/types.h>

#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogui_cert.h"
#include "ogui_pki.h"
#include "ogui_session.h"
#include "ui_plain_server.h"

#include "common/banned.h"

static GMainLoop *loop;
static guint32 lastStatus;
static GBytes *fetched;
static OguiEvent *dialog;
static UA_TrustListDataType *readTl;

static gboolean on_timeout(gpointer data) {
    (void)data;
    printf("timed out\n");
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

static void wait_loop(guint seconds) {
    guint t = g_timeout_add_seconds(seconds, on_timeout, NULL);
    g_main_loop_run(loop);
    g_source_remove(t);
}

static void on_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)data;
    lastStatus = status;
    g_main_loop_quit(loop);
}

static void on_fetched(GBytes *der, guint32 status, gpointer data) {
    (void)data;
    lastStatus = status;
    fetched = der ? g_bytes_ref(der) : NULL;
    g_main_loop_quit(loop);
}

static void on_event(OguiSession *s, OguiEvent *e, gpointer data) {
    (void)s, (void)data;
    printf("event %s %s: %s (refresh %d, retain %d, condition %s)\n", e->eventType,
           e->sourceName ? e->sourceName : "-", e->message ? e->message : "-", e->refresh, e->retain,
           e->conditionId ? e->conditionId : "-");
    if(!dialog && e->conditionId && g_strcmp0(e->eventType, "DialogConditionType") == 0 && e->retain) {
        dialog = ogui_event_copy(e);
        g_main_loop_quit(loop);
    }
}

static void on_tl(UA_TrustListDataType *tl, guint32 status, gpointer data) {
    (void)data;
    lastStatus = status;
    readTl = tl;
    g_main_loop_quit(loop);
}

static UA_StatusCode read_state(UA_Client *c, gpointer data) {
    (void)data;
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = UA_Client_readValueAttribute(
        c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE), &v);
    /* an enumeration travels as Int32 (OPC 10000-6 §5.2.2.16) */
    if(r == UA_STATUSCODE_GOOD && !UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_SERVERSTATE]) &&
       !UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_INT32]))
        r = UA_STATUSCODE_BADTYPEMISMATCH;
    if(r == UA_STATUSCODE_GOOD && *(UA_Int32 *)v.data != (UA_Int32)UA_SERVERSTATE_RUNNING)
        r = UA_STATUSCODE_BADINVALIDSTATE;
    UA_Variant_clear(&v);
    return r;
}

static UA_StatusCode approve(UA_Client *c, gpointer data) {
    const char *conditionId = data;
    UA_NodeId cond;
    UA_StatusCode r = UA_NodeId_parse(&cond, UA_STRING((char *)(uintptr_t)conditionId));
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Int32 selected = 0; /* Approve (OpenGDS: ResponseOptionSet Approve, Reject) */
    UA_LocalizedText comment = UA_LOCALIZEDTEXT("en", "approved by the frontends' session test");
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &selected, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&in[1], &comment, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    r = UA_Client_call(c, cond, UA_NODEID_NUMERIC(0, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2), 2, in,
                       &outN, &out);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_NodeId_clear(&cond);
    return r;
}

typedef struct {
    UA_UInt16 ns;
} ns_job;

static UA_StatusCode gds_ns(UA_Client *c, gpointer data) {
    ns_job *j = data;
    UA_String uri = UA_STRING((char *)(uintptr_t)"http://opcfoundation.org/UA/GDS/");
    return UA_Client_NamespaceGetIndex(c, &uri, &j->ns);
}

static GBytes *load(const char *path) {
    GError *e = NULL;
    GBytes *b = ogui_pki_load_der(path, &e);
    if(!b)
        printf("cannot read %s: %s\n", path, e ? e->message : "?");
    g_clear_error(&e);
    return b;
}

static OguiConnectParams *params(const char *url, const char *user, const char *pw, GBytes *ca,
                                 GBytes *crl) {
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(url);
    p->kind = OGUI_SIGNIN_USERNAME;
    p->user = g_strdup(user);
    p->password = g_bytes_new(pw, strlen(pw));
    if(ca)
        g_ptr_array_add(p->trust, g_bytes_ref(ca));
    if(crl)
        g_ptr_array_add(p->crls, g_bytes_ref(crl));
    return p;
}

static gboolean blob_is(const UA_ByteString *b, GBytes *g) {
    gsize len = 0;
    const void *d = g_bytes_get_data(g, &len);
    return b->length == len && memcmp(b->data, d, len) == 0;
}

static GThread *answeredOn;
static guint answers, freed;

static void on_answer(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)status, (void)data;
    answeredOn = g_thread_self();
    answers++;
}

static UA_StatusCode slow(UA_Client *c, gpointer data) {
    (void)c;
    g_usleep(GPOINTER_TO_UINT(data) * 1000);
    return UA_STATUSCODE_GOOD;
}

static void count_free(gpointer data) {
    (void)data;
    freed++;
}

static void on_quiet(GBytes *der, guint32 status, gpointer data) {
    CHECK(!der && status != UA_STATUSCODE_GOOD);
    *(gboolean *)data = TRUE;
}

/* The sign-in dialog reads the certificate of a server that takes the
 * connection and says nothing, and the program ends. */
static void test_shutdown_fetch(OguiSession *s) {
    GSocketListener *quiet = g_socket_listener_new();
    guint16 port = g_socket_listener_add_any_inet_port(quiet, NULL, NULL);
    char *url = g_strdup_printf("opc.tcp://127.0.0.1:%u", port);
    gboolean done = FALSE;
    CHECK(port != 0);
    ogui_fetch_server_cert(url, 3000, on_quiet, &done);
    CHECK(!ogui_session_shutdown(s, 10000));
    while(!done && g_main_context_iteration(NULL, TRUE)) {
    }
    CHECK(ogui_session_shutdown(s, 10000));
    g_free(url);
    g_object_unref(quiet);
}

/* The buffers, MaxMessageSize and MaxChunkCount of the Hello of a
 * connection (OPC 10000-6 §7.1.2.3) */
static uint32_t helloSays[4];

static gpointer read_hello(gpointer data) {
    GSocketConnection *c = g_socket_listener_accept(data, NULL, NULL, NULL);
    if(!c)
        return NULL;
    guint8 h[28]; /* header, ProtocolVersion and the four numbers */
    gsize n = 0;
    if(g_input_stream_read_all(g_io_stream_get_input_stream(G_IO_STREAM(c)), h, sizeof(h), &n,
                               NULL, NULL) &&
       n == sizeof(h) && memcmp(h, "HELF", 4) == 0)
        for(size_t i = 0; i < 4; i++) {
            guint32 v;
            memcpy(&v, h + 12 + 4 * i, 4);
            helloSays[i] = GUINT32_FROM_LE(v);
        }
    g_object_unref(c);
    return NULL;
}

static void test_hello(void) {
    GSocketListener *sink = g_socket_listener_new();
    guint16 port = g_socket_listener_add_any_inet_port(sink, NULL, NULL);
    char *url = g_strdup_printf("opc.tcp://127.0.0.1:%u", port);
    CHECK(port != 0);
    GThread *t = g_thread_new("hello", read_hello, sink);
    GBytes *kept = fetched;
    fetched = NULL;
    ogui_fetch_server_cert(url, 5000, on_fetched, NULL);
    wait_loop(30);
    CHECK(lastStatus != UA_STATUSCODE_GOOD && !fetched);
    fetched = kept;
    g_thread_join(t);
    CHECK_EQ_INT(helloSays[0], 65536);
    CHECK_EQ_INT(helloSays[1], 65536);
    CHECK_EQ_INT(helloSays[2], 1310720);
    CHECK_EQ_INT(helloSays[3], 320);
    g_free(url);
    g_object_unref(sink);
}

/* CA certificates are not taken from the endpoint's field */
static void test_chain_in_endpoint(OguiSession *s) {
    if(!CHECK(plain_start(TRUE)))
        return;
    GBytes *kept = fetched; /* step 10 stores it */
    fetched = NULL;
    ogui_session_fetch_server_cert(s, PLAIN_URL, 10000, on_fetched, NULL);
    wait_loop(30);
    CHECK(lastStatus == UA_STATUSCODE_GOOD && fetched && g_bytes_equal(fetched, plainLeaf));
    g_clear_pointer(&fetched, g_bytes_unref);
    ogui_fetch_server_cert(PLAIN_URL, 10000, on_fetched, NULL);
    wait_loop(30);
    CHECK(lastStatus == UA_STATUSCODE_GOOD && fetched && g_bytes_equal(fetched, plainLeaf));
    g_clear_pointer(&fetched, g_bytes_unref);
    fetched = kept;
    plain_stop();
}

/* A server that lists secured endpoints only: its certificate is still read,
 * and the one fetched before stays */
static void test_no_none_endpoint(OguiSession *s, const char *url, const char *certFile) {
    GBytes *own = load(certFile), *kept = fetched;
    if(!CHECK(own))
        return;
    fetched = NULL;
    ogui_fetch_server_cert(url, 10000, on_fetched, NULL);
    wait_loop(30);
    CHECK_EQ_INT(lastStatus, UA_STATUSCODE_GOOD);
    CHECK(fetched && g_bytes_equal(fetched, own));
    g_clear_pointer(&fetched, g_bytes_unref);
    ogui_session_fetch_server_cert(s, url, 10000, on_fetched, NULL);
    wait_loop(30);
    CHECK_EQ_INT(lastStatus, UA_STATUSCODE_GOOD);
    CHECK(fetched && g_bytes_equal(fetched, own));
    g_clear_pointer(&fetched, g_bytes_unref);
    fetched = kept;
    g_bytes_unref(own);
}

static void test_shutdown(OguiSession *s) {
    printf("=== 11. the end of a program\n");
    while(g_main_context_iteration(NULL, FALSE)) {
    }
    ogui_session_run(s, read_state, NULL, NULL, on_answer, NULL);
    g_usleep(G_USEC_PER_SEC); /* answered by now, and no loop has run */
    CHECK_EQ_INT(answers, 0);
    while(!answers && g_main_context_iteration(NULL, TRUE)) {
    }
    CHECK(answeredOn == g_thread_self());

    /* a call that takes longer than the bound, and one behind it */
    ogui_session_run(s, slow, GUINT_TO_POINTER(1500), NULL, on_answer, NULL);
    ogui_session_run(s, read_state, &freed, count_free, on_answer, NULL);
    g_usleep(200000);
    CHECK(!ogui_session_shutdown(s, 100));
    CHECK(!ogui_session_is_connected(s));
    g_object_ref(s); /* a second reference, as a window holds one */
    CHECK(ogui_session_shutdown(s, 10000));
    CHECK(ogui_session_shutdown(s, 10000));
    CHECK_EQ_INT(freed, 1);   /* the call that did not start: its data ... */
    CHECK_EQ_INT(answers, 1); /* ... and no answer on any thread */
    test_shutdown_fetch(s);
    g_object_unref(s);
}

int main(int argc, char **argv) {
    if(argc != 7) {
        fprintf(stderr, "usage: test_ogui_session URL CA_DER CRL_DER PASSWORD_FILE SDK_URL "
                        "SDK_CERT_DER\n");
        return 2;
    }
    const char *url = argv[1];
    GBytes *ca = load(argv[2]), *crl = load(argv[3]);
    char *pw = NULL;
    CHECK(ca && crl && g_file_get_contents(argv[4], &pw, NULL, NULL));
    if(!ca || !crl || !pw)
        return CHECK_DONE();
    g_strchomp(pw);
    loop = g_main_loop_new(NULL, FALSE);

    GBytes *own = NULL, *key = NULL;
    GError *e = NULL;
    CHECK(ogui_pki_own("session-test", &own, &key, &e));
    g_clear_error(&e);
    ogui_cert_info oc;
    gsize ol = 0;
    const unsigned char *od = own ? g_bytes_get_data(own, &ol) : NULL;
    CHECK(od && ogui_cert_parse(od, ol, &oc) && g_str_has_suffix(oc.applicationUri, ":opengds:session-test"));
    OguiSession *s = ogui_session_new(own, key);
    g_signal_connect(s, "event", G_CALLBACK(on_event), NULL);

    printf("=== 1. nothing vouches for the server\n");
    OguiConnectParams *p = params(url, "approver", pw, NULL, NULL);
    ogui_session_connect(s, p, on_done, NULL);
    ogui_connect_params_free(p);
    wait_loop(30);
    CHECK(lastStatus == UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);

    printf("=== 2. the server certificate without trust\n");
    ogui_fetch_server_cert(url, 10000, on_fetched, NULL);
    wait_loop(30);
    CHECK(lastStatus == UA_STATUSCODE_GOOD && fetched);
    GBytes *alone = fetched;
    fetched = NULL;
    ogui_session_fetch_server_cert(s, url, 10000, on_fetched, NULL);
    wait_loop(30);
    CHECK(lastStatus == UA_STATUSCODE_GOOD && fetched);
    GPtrArray *sentBy = fetched ? ogui_pki_split_chain(fetched) : g_ptr_array_new();
    CHECK_EQ_INT(sentBy->len, 2);
    GBytes *leaf = sentBy->len ? g_bytes_ref(sentBy->pdata[0]) : NULL;
    g_ptr_array_unref(sentBy);
    CHECK(leaf && alone && g_bytes_equal(leaf, alone));
    ogui_cert_info sc;
    gsize sl = 0;
    const unsigned char *sd = leaf ? g_bytes_get_data(leaf, &sl) : NULL;
    CHECK(sd && ogui_cert_parse(sd, sl, &sc) && strcmp(sc.applicationUri, "urn:opengds:ui-session:gds") == 0);

    test_chain_in_endpoint(s);
    test_hello();
    test_no_none_endpoint(s, argv[5], argv[6]);

    printf("=== 3. a wrong password\n");
    p = params(url, "approver", "wrong password", ca, crl);
    ogui_session_connect(s, p, on_done, NULL);
    ogui_connect_params_free(p);
    wait_loop(30);
    printf("wrong password: %s\n", UA_StatusCode_name(lastStatus));
    CHECK(lastStatus == UA_STATUSCODE_BADIDENTITYTOKENREJECTED ||
          lastStatus == UA_STATUSCODE_BADUSERACCESSDENIED ||
          lastStatus == UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    CHECK(!ogui_session_is_connected(s));

    printf("=== 4. the approver connects\n");
    p = params(url, "approver", pw, ca, crl);
    ogui_session_connect(s, p, on_done, NULL);
    ogui_connect_params_free(p);
    wait_loop(30);
    printf("connect: %s\n", UA_StatusCode_name(lastStatus));
    CHECK(lastStatus == UA_STATUSCODE_GOOD && ogui_session_is_connected(s));
    CHECK(g_strcmp0(ogui_session_url(s), url) == 0);
    CHECK(g_strcmp0(ogui_session_user(s), "approver") == 0);
    printf("policy %s, server %s\n", ogui_session_policy(s), ogui_session_server_name(s));
    CHECK(ogui_session_policy(s) && strlen(ogui_session_policy(s)) > 4);
    CHECK(ogui_session_server_cert(s) && leaf && g_bytes_equal(ogui_session_server_cert(s), leaf));
    CHECK(g_strcmp0(ogui_session_server_name(s), "OpenGDS ui session") == 0);

    printf("=== 5. the waiting request as a DialogCondition\n");
    if(!dialog)
        wait_loop(60);
    CHECK(dialog != NULL);
    CHECK(dialog && dialog->conditionId && g_str_has_prefix(dialog->conditionId, "ns=1;g="));
    CHECK(dialog && dialog->severity == 500);

    printf("=== 6. a job on the worker thread\n");
    ogui_session_run(s, read_state, NULL, NULL, on_done, NULL);
    wait_loop(30);
    printf("server state: %s\n", UA_StatusCode_name(lastStatus));
    CHECK(lastStatus == UA_STATUSCODE_GOOD);

    printf("=== 7. the GDS's DefaultApplicationGroup trust list\n");
    ns_job nj = {0};
    ogui_session_run(s, gds_ns, &nj, NULL, on_done, NULL);
    wait_loop(30);
    CHECK(lastStatus == UA_STATUSCODE_GOOD && nj.ns > 0);
    ogui_session_read_trust_list(
        s, UA_NODEID_NUMERIC(nj.ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST),
        on_tl, NULL);
    wait_loop(30);
    printf("trust list: %s\n", UA_StatusCode_name(lastStatus));
    CHECK(lastStatus == UA_STATUSCODE_GOOD && readTl);
    if(readTl) {
        gboolean hasCa = FALSE;
        for(size_t i = 0; i < readTl->trustedCertificatesSize; i++)
            hasCa |= blob_is(&readTl->trustedCertificates[i], ca);
        printf("trusted %zu, crls %zu, issuers %zu\n", readTl->trustedCertificatesSize,
               readTl->trustedCrlsSize, readTl->issuerCertificatesSize);
        CHECK(hasCa && readTl->trustedCrlsSize >= 1);
        UA_TrustListDataType_delete(readTl);
    }

    printf("=== 8. approve the request\n");
    if(dialog) {
        ogui_session_run(s, approve, g_strdup(dialog->conditionId), g_free, on_done, NULL);
        wait_loop(30);
        printf("respond2: %s\n", UA_StatusCode_name(lastStatus));
        CHECK(lastStatus == UA_STATUSCODE_GOOD);
    }

    printf("=== 9. disconnect\n");
    ogui_session_disconnect(s);
    CHECK(!ogui_session_is_connected(s) && !ogui_session_url(s));
    ogui_session_run(s, read_state, NULL, NULL, on_done, NULL);
    wait_loop(10);
    CHECK(lastStatus == UA_STATUSCODE_BADNOTCONNECTED);

    printf("=== 10. the server certificate trusted one by one\n");
    CHECK(fetched && ogui_pki_trust(fetched, NULL));
    CHECK(fetched && ogui_pki_is_trusted(fetched));
    GPtrArray *pinned = ogui_pki_trusted(), *issuers = ogui_pki_issuers();
    CHECK(pinned->len == 1 && issuers->len == 1);
    /* the pinned certificate with its issuer, which vouches for nothing */
    p = params(url, "approver", pw, NULL, crl);
    g_ptr_array_add(p->trust, g_bytes_ref(pinned->pdata[0]));
    for(guint i = 0; i < issuers->len; i++)
        g_ptr_array_add(p->issuers, g_bytes_ref(issuers->pdata[i]));
    g_ptr_array_unref(pinned);
    g_ptr_array_unref(issuers);
    ogui_session_connect(s, p, on_done, NULL);
    ogui_connect_params_free(p);
    wait_loop(30);
    printf("pinned with its issuer: %s\n", UA_StatusCode_name(lastStatus));
    CHECK(lastStatus == UA_STATUSCODE_GOOD);
    test_shutdown(s);

    g_object_unref(s);
    if(dialog)
        ogui_event_free(dialog);
    if(fetched)
        g_bytes_unref(fetched);
    if(alone)
        g_bytes_unref(alone);
    if(leaf)
        g_bytes_unref(leaf);
    g_bytes_unref(own);
    g_bytes_unref(key);
    g_bytes_unref(ca);
    g_bytes_unref(crl);
    g_free(pw);
    g_main_loop_unref(loop);
    return CHECK_DONE();
}
