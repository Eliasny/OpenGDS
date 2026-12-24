/* OpenGDS tests: the client refuses a Server whose certificate does not name
 * it, before it sends anything (gdsc_session.h; OPC 10000-4 §6.1.3 Table 100,
 * "Host Name" and "URI"). The Servers here count ActivateSession: a refused
 * one must not see a single session, so not a password either.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "check.h"
#include "client/gdsc_connect.h"
#include "client/gdsc_pull_agent.h"
#include "client/gdsc_session.h"
#include "common/url_host.h"
#include "common/banned.h"

#define SERVER_URI "urn:opengds:test:host-server"
#define CLIENT_URI "urn:opengds:test:host-client"
#define USER "setup"
#define PASSWORD "host-check-test-pw"

/* ---- certificates ---- */

typedef struct {
    gds_buf cert, key;
} identity;

/* Self-signed, with these two subjectAltName entries */
static bool make_cert(const char *name, const char *uri, UA_UInt16 bits, identity *out) {
    char san1[128], san2[128];
    if(gds_path(san1, sizeof(san1), "%s", name) != GDS_OK ||
       gds_path(san2, sizeof(san2), "URI:%s", uri) != GDS_OK)
        return false;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS TEST host check")};
    UA_String san[] = {UA_STRING(san1), UA_STRING(san2)};
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    UA_KeyValueMap *params = UA_KeyValueMap_new();
    bool ok = params &&
              UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "key-size-bits"), &bits,
                                       &UA_TYPES[UA_TYPES_UINT16]) == UA_STATUSCODE_GOOD &&
              UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   params, &key, &cert) == UA_STATUSCODE_GOOD &&
              gds_buf_dup(cert.data, cert.length, &out->cert) == GDS_OK &&
              gds_buf_dup(key.data, key.length, &out->key) == GDS_OK;
    UA_KeyValueMap_delete(params);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    return ok;
}

static void identity_free(identity *i) {
    gds_buf_free(&i->cert);
    gds_buf_free_secret(&i->key);
}

/* ---- a Server that counts sessions ---- */

typedef struct {
    UA_Server *ua;
    pthread_t loop;
    atomic_bool stop;
    bool up;
} server;

static atomic_int sessions; /* ActivateSession calls, of all servers */
static UA_StatusCode (*activate)(UA_Server *, UA_AccessControl *, const UA_EndpointDescription *,
                                 const UA_ByteString *, const UA_NodeId *,
                                 const UA_ExtensionObject *, void **);

static UA_StatusCode count_activate(UA_Server *ua, UA_AccessControl *ac,
                                    const UA_EndpointDescription *e, const UA_ByteString *cert,
                                    const UA_NodeId *session, const UA_ExtensionObject *token,
                                    void **context) {
    atomic_fetch_add(&sessions, 1);
    return activate(ua, ac, e, cert, session, token, context);
}

static void *server_main(void *arg) {
    server *s = arg;
    while(!atomic_load(&s->stop)) {
        (void)UA_Server_run_iterate(s->ua, false);
        (void)usleep(1000);
    }
    return NULL;
}

/* describes: the ApplicationUri the Server says it has */
static bool server_start(server *s, UA_UInt16 port, const identity *id, const char *describes) {
    memset(s, 0, sizeof(*s));
    UA_ServerConfig conf;
    memset(&conf, 0, sizeof(conf));
    const UA_ByteString cert = {id->cert.len, id->cert.data};
    const UA_ByteString key = {id->key.len, id->key.data};
    if(UA_ServerConfig_setDefaultWithSecurityPolicies(&conf, port, &cert, &key, NULL, 0, NULL, 0,
                                                      NULL, 0) != UA_STATUSCODE_GOOD)
        return false;
    conf.reverseReconnectInterval = 500; /* ms */
    UA_String_clear(&conf.applicationDescription.applicationUri);
    conf.applicationDescription.applicationUri = UA_STRING_ALLOC(describes);
    UA_UsernamePasswordLogin login = {UA_STRING_STATIC(USER), UA_STRING_STATIC(PASSWORD)};
    conf.accessControl.clear(&conf.accessControl);
    if(UA_AccessControl_default(&conf, false, NULL, 1, &login) != UA_STATUSCODE_GOOD)
        return false;
    activate = conf.accessControl.activateSession;
    conf.accessControl.activateSession = count_activate;
    s->ua = UA_Server_newWithConfig(&conf);
    s->up = s->ua && UA_Server_run_startup(s->ua) == UA_STATUSCODE_GOOD &&
            pthread_create(&s->loop, NULL, server_main, s) == 0;
    return s->up;
}

static void server_stop(server *s) {
    if(s->up) {
        atomic_store(&s->stop, true);
        (void)pthread_join(s->loop, NULL);
        (void)UA_Server_run_shutdown(s->ua);
    }
    if(s->ua)
        (void)UA_Server_delete(s->ua);
    s->ua = NULL;
    s->up = false;
}

/* ---- the client ---- */

static identity me, right, localName, otherUri;
static UA_UInt16 base; /* the ports of this run */

static char pw[] = PASSWORD;
static const gds_buf password = {(uint8_t *)pw, sizeof(pw) - 1};

static gdsc_session_cfg session_cfg(const char *url, const identity *of,
                                    gdsc_host_check check) {
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = url;
    c.applicationUri = CLIENT_URI;
    c.cert = &me.cert;
    c.key = &me.key;
    c.trust = &of->cert;
    c.trustN = 1;
    c.identity = GDSC_IDENTITY_USERNAME;
    c.userName = USER;
    c.password = &password;
    c.timeoutMs = 30000; /* more than a busy machine may stall */
    c.hostCheck = check;
    return c;
}

static const char *url_of(const char *host, UA_UInt16 port) {
    static char url[96];
    CHECK(gds_path(url, sizeof(url), "opc.tcp://%s:%u", host, (unsigned)port) == GDS_OK);
    return url;
}

/* One attempt: its result, how many sessions the Servers saw, and whether
 * the certificate was handed out as one that does not name the host */
static void attempt_at(int line, gdsc_session_cfg c, UA_StatusCode want, int wantSessions,
                       bool wantMismatch) {
    gds_buf wrong = {NULL, 0};
    c.hostMismatch = &wrong;
    const int before = atomic_load(&sessions);
    gdsc_session *s = NULL;
    const UA_StatusCode r = gdsc_session_open(&c, &s);
    const int seen = atomic_load(&sessions) - before;
    if(!CHECK(r == want && seen == wantSessions && (wrong.len > 0) == wantMismatch))
        fprintf(stderr, "  line %d, %s: %s, %d session(s), mismatch %d\n", line, c.endpointUrl,
                UA_StatusCode_name(r), seen, (int)(wrong.len > 0));
    gdsc_session_close(s);
    gds_buf_free(&wrong);
}
#define ATTEMPT(c, want, n, mismatch) attempt_at(__LINE__, (c), (want), (n), (mismatch))

/* ---- the comparison ---- */

static void test_names(void) {
    static const struct {
        const char *san, *url;
        bool local, want;
    } t[] = {
        {"DNS:plc1.example", "opc.tcp://plc1.example:4840", false, true},
        {"DNS:plc1.example", "opc.tcp://PLC1.Example:4840/path", false, true},
        {"DNS:PLC1.EXAMPLE", "opc.tcp://plc1.example", false, true},
        {"DNS:plc1.example.", "opc.tcp://plc1.example:4840", false, true},
        {"DNS:plc1.example", "opc.tcp://plc1.example.:4840", false, true},
        /* the whole name, and nothing but it */
        {"DNS:plc1.example", "opc.tcp://plc1:4840", false, false},
        {"DNS:plc1", "opc.tcp://plc1.example:4840", false, false},
        {"DNS:plc1.example", "opc.tcp://plc2.example:4840", false, false},
        {"DNS:plc1.example.evil", "opc.tcp://plc1.example:4840", false, false},
        {"DNS:*.example", "opc.tcp://plc1.example:4840", false, false},
        {"DNS:plc_1", "opc.tcp://plc_1:4840", false, true},
        /* addresses: the iPAddress entry, or a dNSName that spells it */
        {"IP:10.0.0.7", "opc.tcp://10.0.0.7:4840", false, true},
        {"IP:10.0.0.7", "opc.tcp://10.0.0.8:4840", false, false},
        {"DNS:10.0.0.7", "opc.tcp://10.0.0.7:4840", false, true},
        {"DNS:10.0.0.7", "opc.tcp://10.0.0.8:4840", false, false},
        {"IP:2001:db8::7", "opc.tcp://[2001:db8::7]:4840", false, true},
        {"IP:2001:db8::7", "opc.tcp://[2001:DB8:0:0::7]:4840", false, true},
        {"DNS:2001:db8:0::7", "opc.tcp://[2001:db8::7]:4840", false, true},
        {"IP:fe80::7", "opc.tcp://[fe80::7%25eth0]:4840", false, true},
        {"IP:2001:db8::7", "opc.tcp://[2001:db8::8]:4840", false, false},
        {"DNS:plc1.example", "opc.tcp://10.0.0.7:4840", false, false},
        /* 'local' counts, except for a URL from an LDS-ME */
        {"DNS:plc1", "opc.tcp://plc1.local:4840", false, false},
        {"DNS:plc1", "opc.tcp://plc1.local:4840", true, true},
        {"DNS:plc1.local", "opc.tcp://plc1:4840", true, true},
        {"DNS:plc1.local", "opc.tcp://plc1.LOCAL.:4840", false, true},
        {"DNS:plc2", "opc.tcp://plc1.local:4840", true, false},
        /* no URL, no name */
        {"DNS:plc1.example", "plc1.example", false, false},
        {"DNS:plc1.example", "opc.tcp://plc1 example:4840", false, false},
        {"DNS:plc1.example", "opc.tcp://:4840", false, false},
    };
    for(size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        identity id = {{NULL, 0}, {NULL, 0}};
        if(CHECK(make_cert(t[i].san, SERVER_URI, 1024, &id) /* only read */) &&
           !CHECK(gdsc_cert_names_host(&id.cert, t[i].url, t[i].local) == t[i].want))
            fprintf(stderr, "  %s, %s, local %d\n", t[i].san, t[i].url, (int)t[i].local);
        identity_free(&id);
    }
    /* the subject is not looked at: CN only, no name */
    CHECK(!gdsc_cert_names_host(&me.cert, "opc.tcp://OpenGDS:4840", false));
    char names[64];
    gds_cert_host_list(right.cert.data, right.cert.len, names, sizeof(names));
    CHECK(strcmp(names, "localhost") == 0);
}

/* ---- connecting ---- */

static void test_session(void) {
    server s;
    if(!CHECK(server_start(&s, base, &right, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    /* refused first: the wrong name, then an address the certificate lacks
     * ("127.1" is 127.0.0.1 and no address to the comparison) */
    ATTEMPT(session_cfg(url_of("127.0.0.1", base), &right, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID, 0, true);
    ATTEMPT(session_cfg(url_of("127.1", base), &right, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID, 0, true);
    ATTEMPT(session_cfg(url_of("127.0.0.1", base), &right, GDSC_HOST_ENFORCE_LOCAL),
            UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID, 0, true);
    /* a caller that has not chosen, or claims that no URL is dialled */
    ATTEMPT(session_cfg(url_of("localhost", base), &right, GDSC_HOST_UNSET),
            UA_STATUSCODE_BADINVALIDARGUMENT, 0, false);
    ATTEMPT(session_cfg(url_of("127.0.0.1", base), &right, GDSC_HOST_NONE),
            UA_STATUSCODE_BADINVALIDARGUMENT, 0, false);
    ATTEMPT(session_cfg("opc.tcp://local host:4840", &right, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_BADTCPENDPOINTURLINVALID, 0, false);

    ATTEMPT(session_cfg(url_of("localhost", base), &right, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_GOOD, 1, false);
    ATTEMPT(session_cfg(url_of("LocalHost", base), &right, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_GOOD, 1, false);
    /* suppressed: it connects, and the caller is told */
    ATTEMPT(session_cfg(url_of("127.0.0.1", base), &right, GDSC_HOST_SUPPRESS),
            UA_STATUSCODE_GOOD, 1, true);
    server_stop(&s);
}

static void test_local_domain(void) {
    server s;
    if(!CHECK(server_start(&s, base, &localName, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    ATTEMPT(session_cfg(url_of("localhost", base), &localName, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID, 0, true);
    ATTEMPT(session_cfg(url_of("localhost", base), &localName, GDSC_HOST_ENFORCE_LOCAL),
            UA_STATUSCODE_GOOD, 1, false);
    server_stop(&s);
}

/* A Server whose certificate is another application's than it says: refused
 * before the session, whatever is said about the host name */
static void test_application_uri(void) {
    server s;
    if(!CHECK(server_start(&s, base, &otherUri, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    ATTEMPT(session_cfg(url_of("localhost", base), &otherUri, GDSC_HOST_ENFORCE),
            UA_STATUSCODE_BADCERTIFICATEURIINVALID, 0, false);
    ATTEMPT(session_cfg(url_of("127.0.0.1", base), &otherUri, GDSC_HOST_SUPPRESS),
            UA_STATUSCODE_BADCERTIFICATEURIINVALID, 0, true);
    gdsc_session_cfg c = session_cfg(url_of("localhost", base), &otherUri, GDSC_HOST_ENFORCE);
    c.serverUri = SERVER_URI;
    ATTEMPT(c, UA_STATUSCODE_BADCERTIFICATEURIINVALID, 0, false);
    server_stop(&s);
}

/* The client a caller keeps checks the next SecureChannel too: the Server is
 * replaced by a trusted one with another name */
static void test_reconnect(void) {
    server s;
    if(!CHECK(server_start(&s, base, &right, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    const gds_buf both[2] = {right.cert, localName.cert};
    gdsc_session_cfg c = session_cfg(url_of("localhost", base), &right, GDSC_HOST_ENFORCE);
    c.trust = both;
    c.trustN = 2;
    gdsc_session *session = NULL;
    CHECK_EQ_INT(gdsc_session_open(&c, &session), UA_STATUSCODE_GOOD);
    UA_Client *client = gdsc_session_release(session);
    server_stop(&s);
    if(CHECK(client != NULL) && CHECK(server_start(&s, base, &localName, SERVER_URI))) {
        const int before = atomic_load(&sessions);
        (void)UA_Client_disconnect(client);
        const UA_StatusCode r = UA_Client_connect(client, c.endpointUrl);
        CHECK(r != UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(atomic_load(&sessions), before);
    }
    if(client)
        UA_Client_delete(client);
    server_stop(&s);
}

/* How often standard error gets text while client connects anew */
static int said_at_reconnect(UA_Client *client, const char *url, const char *text) {
    FILE *file = tmpfile();
    const int saved = dup(STDERR_FILENO);
    if(!CHECK(file && saved >= 0 && fflush(stderr) == 0 &&
              dup2(fileno(file), STDERR_FILENO) >= 0)) {
        if(file)
            (void)fclose(file);
        if(saved >= 0)
            (void)close(saved);
        return -1;
    }
    (void)UA_Client_disconnect(client);
    const UA_StatusCode r = UA_Client_connect(client, url);
    (void)dup2(saved, STDERR_FILENO);
    (void)close(saved);
    CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
    char err[4096];
    CHECK(fseek(file, 0, SEEK_SET) == 0);
    err[fread(err, 1, sizeof(err) - 1, file)] = '\0';
    (void)fclose(file);
    (void)fputs(err, stderr);
    int n = 0;
    for(const char *at = err; (at = strstr(at, text)) != NULL; at++)
        n++;
    return n;
}

/* Suppressed: the open had nothing to report, so the wrong name that appears
 * with the next SecureChannel is said on standard error, once a session */
static void test_reconnect_suppressed(void) {
    server s;
    if(!CHECK(server_start(&s, base, &right, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    const gds_buf both[2] = {right.cert, localName.cert};
    gdsc_session_cfg c = session_cfg(url_of("localhost", base), &right, GDSC_HOST_SUPPRESS);
    c.trust = both;
    c.trustN = 2;
    gdsc_session *session = NULL;
    CHECK_EQ_INT(gdsc_session_open(&c, &session), UA_STATUSCODE_GOOD);
    UA_Client *client = gdsc_session_release(session);
    server_stop(&s);
    if(CHECK(client != NULL) && CHECK(server_start(&s, base, &localName, SERVER_URI))) {
        static const char line[] = "does not name the host localhost";
        CHECK_EQ_INT(said_at_reconnect(client, c.endpointUrl, line), 1);
        CHECK_EQ_INT(said_at_reconnect(client, c.endpointUrl, line), 0);
    }
    if(client)
        UA_Client_delete(client);
    server_stop(&s);
}

static void test_admin_connect(void) {
    server s;
    if(!CHECK(server_start(&s, base, &right, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    gds_buf wrong = {NULL, 0};
    gdsc_admin_cfg a;
    memset(&a, 0, sizeof(a));
    a.url = url_of("127.0.0.1", base);
    a.user = USER;
    a.password = &password;
    a.trust = &right.cert;
    a.trustN = 1;
    a.timeoutMs = 30000;
    a.hostMismatch = &wrong;
    UA_Client *c = NULL;
    const int before = atomic_load(&sessions);
    /* nothing chosen */
    CHECK_EQ_INT(gdsc_admin_connect(&a, &c), UA_STATUSCODE_BADINVALIDARGUMENT);
    a.hostCheck = GDSC_HOST_ENFORCE;
    CHECK_EQ_INT(gdsc_admin_connect(&a, &c), UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID);
    CHECK(!c && wrong.len > 0);
    a.url = url_of("localhost", base);
    a.gdsUri = "urn:opengds:test:another-gds";
    CHECK_EQ_INT(gdsc_admin_connect(&a, &c), UA_STATUSCODE_BADSERVERURIINVALID);
    CHECK_EQ_INT(atomic_load(&sessions), before);
    a.gdsUri = SERVER_URI;
    CHECK_EQ_INT(gdsc_admin_connect(&a, &c), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(atomic_load(&sessions), before + 1);
    gdsc_admin_close(c);
    gds_buf_free(&wrong);
    server_stop(&s);
}

static gds_status no_persist(void *ctx, const gdsc_pull_state *st) {
    (void)ctx, (void)st;
    return GDS_OK;
}

static void test_pull_agent(void) {
    server s;
    if(!CHECK(server_start(&s, base, &right, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    gdsc_pull_state st;
    memset(&st, 0, sizeof(st));
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(CLIENT_URI);
    gds_buf wrong = {NULL, 0};
    gdsc_pull_cfg c;
    memset(&c, 0, sizeof(c));
    c.gdsUrl = url_of("127.0.0.1", base);
    c.trust = &right.cert;
    c.trustN = 1;
    c.record = &rec;
    c.userName = USER;
    c.password = &password;
    c.persist = no_persist;
    c.timeoutMs = 30000;
    c.hostMismatch = &wrong;
    gdsc_pull_result res;
    const int before = atomic_load(&sessions);
    if(CHECK(gds_buf_dup(me.cert.data, me.cert.len, &st.cert) == GDS_OK &&
             gds_buf_dup(me.key.data, me.key.len, &st.key) == GDS_OK)) {
        CHECK_EQ_INT(gdsc_pull_agent_run(&c, &st, &res), UA_STATUSCODE_BADINVALIDARGUMENT);
        c.hostCheck = GDSC_HOST_ENFORCE;
        CHECK_EQ_INT(gdsc_pull_agent_run(&c, &st, &res),
                     UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID);
        CHECK(wrong.len > 0);
        CHECK_EQ_INT(atomic_load(&sessions), before);
    }
    gds_buf_free(&wrong);
    gdsc_pull_state_clear(&st);
    server_stop(&s);
}

/* ---- Reverse Connect ---- */

/* No URL is dialled, so there is no host name; the ApplicationUri is checked
 * all the same, on both connections of the caller */
static void test_reverse(const identity *of, UA_UInt16 port, UA_StatusCode want,
                         int wantSessions) {
    server s;
    if(!CHECK(server_start(&s, base, of, SERVER_URI))) {
        server_stop(&s);
        return;
    }
    char url[64];
    UA_UInt64 handle = 0;
    CHECK(gds_path(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port) == GDS_OK);
    CHECK_EQ_INT(UA_Server_addReverseConnect(s.ua, UA_STRING(url), NULL, NULL, &handle),
                 UA_STATUSCODE_GOOD);
    gdsc_session_cfg c = session_cfg(NULL, of, GDSC_HOST_NONE);
    c.serverUri = SERVER_URI;
    c.reversePort = port;
    c.reverseHost = "127.0.0.1";
    c.reverseWaitMs = 60000;
    const int before = atomic_load(&sessions);
    gdsc_session *session = NULL;
    const UA_StatusCode r = gdsc_session_open(&c, &session);
    if(!CHECK(r == want && atomic_load(&sessions) - before == wantSessions))
        fprintf(stderr, "  reverse: %s, %d session(s)\n", UA_StatusCode_name(r),
                atomic_load(&sessions) - before);
    gdsc_session_close(session);
    server_stop(&s);
}

int main(void) {
    /* clients and servers share this process (see test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    base = (UA_UInt16)(7000 + getpid() % 990);
    if(!CHECK(make_cert("DNS:localhost", CLIENT_URI, 2048, &me) &&
              make_cert("DNS:localhost", SERVER_URI, 2048, &right) &&
              make_cert("DNS:localhost.local", SERVER_URI, 2048, &localName) &&
              make_cert("DNS:localhost", "urn:opengds:test:someone-else", 2048, &otherUri)))
        return check_done();
    test_names();
    test_session();
    test_local_domain();
    test_application_uri();
    test_reconnect();
    test_reconnect_suppressed();
    test_admin_connect();
    test_pull_agent();
    test_reverse(&otherUri, (UA_UInt16)(base + 1), UA_STATUSCODE_BADCERTIFICATEURIINVALID, 0);
    test_reverse(&right, (UA_UInt16)(base + 2), UA_STATUSCODE_GOOD, 1);
    identity_free(&me);
    identity_free(&right);
    identity_free(&localName);
    identity_free(&otherUri);
    return check_done();
}
