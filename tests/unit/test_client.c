/* OpenGDS unit test: libgdsclient without a GDS.
 *   the host in a URL (src/common/url_host.c), also in hostile ones
 *   the names in a certificate request (gdsc_make_csr_hosts, OPC 10000-12
 *     §7.9.3): the hosts of a Server's DiscoveryUrls, each one once
 *   no session and no run of the pull agent without a trust list, and no
 *     connection either
 *   the messages of the OPC UA library on standard error, none of them on
 *     standard output, where programs print their results
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/types.h>
#include <openssl/evp.h>
#include <openssl/ui.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "check.h"
#include "client/gdsc_connect.h"
#include "client/gdsc_log.h"
#include "client/gdsc_pull_agent.h"
#include "client/gdsc_session.h"
#include "common/limits.h"
#include "common/url_host.h"
#include "common/banned.h"

#define APP_URI "urn:opengds:test:client"

/* ---- the host in a URL ---- */

static void url_ok(const char *url, const char *want, bool wantIp) {
    char host[GDS_MAX_HOST + 1] = "";
    bool isIp = !wantIp;
    const UA_String u = UA_STRING((char *)(uintptr_t)url);
    printf("%s -> %s\n", url, want);
    CHECK(gds_url_host(&u, host, sizeof(host), &isIp) == GDS_OK);
    CHECK(strcmp(host, want) == 0 && isIp == wantIp);
}

static void url_bad(const char *url, size_t len) {
    char host[GDS_MAX_HOST + 1] = "";
    bool isIp = false;
    const UA_String u = {len, (UA_Byte *)(uintptr_t)url};
    if(!CHECK(gds_url_host(&u, host, sizeof(host), &isIp) != GDS_OK))
        fprintf(stderr, "  accepted: %.*s (host %s)\n", (int)len, url, host);
}

static void test_url_host(void) {
    url_ok("opc.tcp://plc7.example:4840", "plc7.example", false);
    url_ok("opc.tcp://plc7", "plc7", false);
    url_ok("OPC.TCP://PLC7:4840/path:1", "PLC7", false);
    url_ok("opc.https://web.example/", "web.example", false);
    url_ok("https://web.example:443/x?y", "web.example", false);
    url_ok("opc.wss://ws.example:443", "ws.example", false);
    url_ok("opc.tcp://10.0.0.7:4840", "10.0.0.7", true);
    url_ok("opc.tcp://[2001:db8::7]:4840", "2001:db8::7", true);
    url_ok("opc.tcp://[::ffff:10.0.0.7]/x", "::ffff:10.0.0.7", true);
    static const char *const bad[] = {
        "",
        "plc7",
        "plc7:4840",
        "opc.tcp:/plc7",
        "opc.tcp://",
        "opc.tcp://:4840",
        "opc.tcp:///plc7",
        "mailto:plc7",
        "opc.tcp://plc 7:4840",
        "opc.tcp://user@plc7:4840",
        "opc.tcp://plc7,DNS:evil.example",
        "opc.tcp://plc7?x",
        "opc.tcp://plc%37",
        "opc.tcp://pl\xc3\xa7:4840",
        "opc.tcp://*.example:4840",
        "opc.tcp://[plc7]:4840",
        "opc.tcp://[10.0.0.7",
        "opc.tcp://[2001:db8::7",
        "opc.tcp://[2001:db8::7]x",
        "opc.tcp://[]:4840",
        "opc.tcp://[1:2:3]:4840",
    };
    for(size_t i = 0; i < GDS_ARRAY_SIZE(bad); i++)
        url_bad(bad[i], strlen(bad[i]));
    /* a NUL inside: what follows must not be cut off silently */
    static const char nul[] = "opc.tcp://plc7\0.evil.example:4840";
    url_bad(nul, sizeof(nul) - 1);
    /* a name with one character too many, and without it */
    char longest[10 + GDS_MAX_HOST + 2];
    CHECK_EQ_INT(snprintf(longest, sizeof(longest), "opc.tcp://%0*d", GDS_MAX_HOST + 1, 7),
                 10 + GDS_MAX_HOST + 1);
    url_bad(longest, strlen(longest));
    char host[GDS_MAX_HOST + 1];
    bool isIp = true;
    const UA_String u = {strlen(longest) - 1, (UA_Byte *)longest};
    CHECK(gds_url_host(&u, host, sizeof(host), &isIp) == GDS_OK && strlen(host) == GDS_MAX_HOST);
    CHECK(gds_url_host(&u, host, 16, &isIp) != GDS_OK);
}

/* ---- the names in a CSR ---- */

/* "U:urn:x", "D:plc7" or "I:0A000007" */
static void name_text(const GENERAL_NAME *name, char *out, size_t outLen) {
    int type = 0;
    const ASN1_STRING *v = GENERAL_NAME_get0_value(name, &type);
    const unsigned char *d = ASN1_STRING_get0_data(v);
    const int len = ASN1_STRING_length(v);
    char hex[2 * 16 + 1] = "?";
    if(type != GEN_IPADD) {
        (void)snprintf(out, outLen, "%c:%.*s", type == GEN_URI ? 'U' : type == GEN_DNS ? 'D' : '?',
                       len, (const char *)d);
        return;
    }
    if(CHECK(len == 4 || len == 16))
        CHECK(gds_hex(d, (size_t)len, hex, sizeof(hex)) == GDS_OK);
    (void)snprintf(out, outLen, "I:%s", hex);
}

/* The entries of the subjectAltName, one after the other */
static void names_of(const gds_buf *csr, char *out, size_t outLen) {
    out[0] = '\0';
    const unsigned char *p = csr->data;
    X509_REQ *req = p ? d2i_X509_REQ(NULL, &p, (long)csr->len) : NULL;
    STACK_OF(X509_EXTENSION) *exts = req ? X509_REQ_get_extensions(req) : NULL;
    GENERAL_NAMES *names = X509V3_get_d2i(exts, NID_subject_alt_name, NULL, NULL);
    size_t at = 0;
    for(int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
        char one[300];
        name_text(sk_GENERAL_NAME_value(names, i), one, sizeof(one));
        const int n = snprintf(out + at, outLen - at, "%s%s", at ? " " : "", one);
        if(CHECK(n > 0 && (size_t)n < outLen - at))
            at += (size_t)n;
    }
    GENERAL_NAMES_free(names);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_REQ_free(req);
}

/* The request is signed with the key that came with it */
static bool goes_with(const gds_buf *csr, const gds_buf *key) {
    const unsigned char *pc = csr->data, *pk = key->data;
    X509_REQ *req = pc ? d2i_X509_REQ(NULL, &pc, (long)csr->len) : NULL;
    EVP_PKEY *k = pk ? d2i_AutoPrivateKey(NULL, &pk, (long)key->len) : NULL;
    bool ok = req && k && X509_REQ_verify(req, k) == 1 &&
              EVP_PKEY_eq(X509_REQ_get0_pubkey(req), k) == 1;
    X509_REQ_free(req);
    EVP_PKEY_free(k);
    return ok;
}

static void csr_is(UA_UInt32 certType, const UA_String *urls, size_t n, const char *want) {
    char got[2048];
    gds_buf key, csr;
    const UA_NodeId type = UA_NODEID_NUMERIC(0, certType);
    CHECK(gdsc_make_csr_hosts(&type, APP_URI, "Test client", urls, n, &key, &csr) == GDS_OK);
    names_of(&csr, got, sizeof(got));
    printf("CSR names: %s\n", got);
    CHECK(strcmp(got, want) == 0);
    CHECK(goes_with(&csr, &key));
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
}

static void test_csr_names(void) {
    const UA_String urls[] = {
        UA_STRING_STATIC("opc.tcp://plc7.example:4840"),
        UA_STRING_STATIC("opc.tcp://PLC7.example:4841/x"), /* the same host */
        UA_STRING_STATIC("opc.https://plc7.example"),      /* and again */
        UA_STRING_STATIC("not a URL"),
        UA_STRING_STATIC("opc.tcp://10.0.0.7:4840"),
        UA_STRING_STATIC("opc.tcp://bad host:4840"),
        UA_STRING_STATIC("opc.tcp://[2001:db8::7]:4840"),
        UA_STRING_STATIC("opc.tcp://[2001:0db8:0:0:0:0:0:7]:4841"), /* the same address */
        UA_STRING_NULL,
        UA_STRING_STATIC("rcp+opc.tcp://line3.example:4842"),
        UA_STRING_STATIC("rcp+"),
    };
    csr_is(UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, urls, GDS_ARRAY_SIZE(urls),
           "U:" APP_URI " D:plc7.example I:0A000007 I:20010DB8000000000000000000000007 "
           "D:line3.example");
    csr_is(UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, urls, 1, "U:" APP_URI " D:plc7.example");
    csr_is(UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, NULL, 0, "U:" APP_URI);

    /* the function without DiscoveryUrls names the ApplicationUri alone */
    char got[256];
    gds_buf key, csr;
    UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE);
    CHECK(gdsc_make_csr(&type, APP_URI, "Test client", &key, &csr) == GDS_OK);
    names_of(&csr, got, sizeof(got));
    CHECK(strcmp(got, "U:" APP_URI) == 0 && goes_with(&csr, &key));
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);

    /* wrong arguments leave nothing behind */
    CHECK(gdsc_make_csr_hosts(&type, APP_URI, "x", NULL, 1, &key, &csr) == GDS_EINVAL);
    CHECK(!key.data && !csr.data);
    type.identifier.numeric = UA_NS0ID_HTTPSCERTIFICATETYPE;
    CHECK(gdsc_make_csr_hosts(&type, APP_URI, "x", urls, 1, &key, &csr) == GDS_EUNSUPPORTED);
    CHECK(!key.data && !csr.data);
}

/* A bound on the names: a request must not grow with the caller's list */
static void test_csr_many_hosts(void) {
    char text[GDS_MAX_ARRAY_FIELD + 1][32];
    UA_String urls[GDS_MAX_ARRAY_FIELD + 1];
    for(size_t i = 0; i <= GDS_MAX_ARRAY_FIELD; i++) {
        (void)snprintf(text[i], sizeof(text[i]), "opc.tcp://plc%zu:4840", i);
        urls[i] = UA_STRING(text[i]);
    }
    gds_buf key, csr;
    const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE);
    CHECK(gdsc_make_csr_hosts(&type, APP_URI, "x", urls, GDS_MAX_ARRAY_FIELD, &key, &csr) ==
          GDS_OK);
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    CHECK(gdsc_make_csr_hosts(&type, APP_URI, "x", urls, GDS_MAX_ARRAY_FIELD + 1, &key, &csr) ==
          GDS_ETOOBIG);
    CHECK(!key.data && !csr.data);
}

/* ---- no trust list, no session ---- */

/* A server that answers nothing: all that counts is whether somebody calls */
static int listen_somewhere(char *url, size_t urlLen) {
    struct sockaddr_in a;
    socklen_t len = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(!CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(fd, 4) == 0 &&
              getsockname(fd, (struct sockaddr *)&a, &len) == 0))
        return -1;
    (void)snprintf(url, urlLen, "opc.tcp://127.0.0.1:%u", (unsigned)ntohs(a.sin_port));
    return fd;
}

static gds_status count_persist(void *ctx, const gdsc_pull_state *st) {
    (void)st;
    (*(int *)ctx)++;
    return GDS_OK;
}

/* A run of the pull agent that trusts `trustN` certificates (its own, for
 * want of another), and all else in order */
static UA_StatusCode pull(const char *url, gdsc_pull_state *st, const gds_buf *password,
                          size_t trustN, gdsc_pull_result *res) {
    int persisted = 0;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(APP_URI);
    gdsc_pull_cfg c;
    memset(&c, 0, sizeof(c));
    c.gdsUrl = url;
    c.trust = &st->cert;
    c.trustN = trustN;
    c.record = &rec;
    c.userName = "registrar";
    c.password = password;
    c.persist = count_persist;
    c.persistCtx = &persisted;
    c.hostCheck = GDSC_HOST_ENFORCE;
    UA_StatusCode r = gdsc_pull_agent_run(&c, st, res);
    CHECK_EQ_INT(persisted, 0);
    return r;
}

static bool self_signed(gdsc_pull_state *st) {
    memset(st, 0, sizeof(*st));
    UA_String subject[] = {UA_STRING_STATIC("CN=Test client")};
    UA_String san[] = {UA_STRING_STATIC("URI:" APP_URI)};
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    bool ok = UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 1, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD &&
              gds_buf_dup(cert.data, cert.length, &st->cert) == GDS_OK &&
              gds_buf_dup(key.data, key.length, &st->key) == GDS_OK;
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&cert);
    return CHECK(ok);
}

static void test_no_trust(void) {
    char url[64];
    gdsc_pull_state st;
    int fd = listen_somewhere(url, sizeof(url));
    if(fd < 0 || !self_signed(&st))
        return;
    static uint8_t pw[] = "secret";
    const gds_buf password = {pw, sizeof(pw) - 1};
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = url;
    c.applicationUri = APP_URI;
    c.cert = &st.cert;
    c.key = &st.key;
    c.identity = GDSC_IDENTITY_USERNAME;
    c.userName = "registrar";
    c.password = &password;
    c.hostCheck = GDSC_HOST_ENFORCE;
    gdsc_session *s = NULL;
    CHECK_EQ_INT(gdsc_session_open(&c, &s), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    CHECK(!s);
    /* a list to look at, with nothing in it; and issuers vouch for nobody */
    c.trust = &st.cert;
    CHECK_EQ_INT(gdsc_session_open(&c, &s), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    c.issuers = &st.cert;
    c.issuerN = 1;
    CHECK_EQ_INT(gdsc_session_open(&c, &s), UA_STATUSCODE_BADCERTIFICATEUNTRUSTED);
    CHECK(!s);
    gdsc_pull_result res;
    CHECK_EQ_INT(pull(url, &st, &password, 0, &res), UA_STATUSCODE_BADINVALIDARGUMENT);
    struct pollfd p = {.fd = fd, .events = POLLIN};
    CHECK_EQ_INT(poll(&p, 1, 0), 0);
    (void)close(fd);
    /* it is the empty list: with an entry the agent gets as far as Connect. It
     * makes the first client of this process: a program that embeds the library
     * need not call gds_no_prompt() */
    CHECK(UI_get_default_method() == UI_OpenSSL());
    CHECK(pull(url, &st, &password, 1, &res) != UA_STATUSCODE_GOOD);
    CHECK(UI_get_default_method() != UI_OpenSSL());
    CHECK_EQ_INT(res.failedStep, GDSC_PULL_STEP_CONNECT);
    gdsc_pull_state_clear(&st);
}

/* ---- the library's messages ---- */

/* What is written to standard output and standard error from here to
 * caught() */
typedef struct {
    FILE *file[2];
    int saved[2];
} capture;

static bool catch_output(capture *c) {
    bool ok = fflush(stdout) == 0 && fflush(stderr) == 0;
    for(int i = 0; i < 2; i++) {
        c->file[i] = tmpfile();
        c->saved[i] = dup(STDOUT_FILENO + i);
        ok = ok && c->file[i] && c->saved[i] >= 0 &&
             dup2(fileno(c->file[i]), STDOUT_FILENO + i) >= 0;
    }
    return ok;
}

static void caught(capture *c, char *out, char *err, size_t len) {
    (void)fflush(stdout);
    char *text[2] = {out, err};
    for(int i = 0; i < 2; i++) {
        (void)dup2(c->saved[i], STDOUT_FILENO + i);
        (void)close(c->saved[i]);
        CHECK(fseek(c->file[i], 0, SEEK_SET) == 0);
        text[i][fread(text[i], 1, len - 1, c->file[i])] = '\0';
        (void)fclose(c->file[i]);
    }
}

/* A process that answers each client's Hello with a message of no type */
static pid_t bad_server(int fd) {
    pid_t pid = fork();
    if(pid != 0)
        return pid;
    static const char answer[8] = {'X', 'X', 'X', 'F', 8, 0, 0, 0};
    for(;;) {
        int c = accept(fd, NULL, NULL);
        char in[512];
        if(c < 0 || read(c, in, sizeof(in)) <= 0 ||
           write(c, answer, sizeof(answer)) != (ssize_t)sizeof(answer))
            _exit(1);
        while(read(c, in, sizeof(in)) > 0)
            ; /* until the client closes */
        (void)close(c);
    }
}

typedef void (*client_call)(const char *url, const gdsc_session_cfg *c);

static void call_session(const char *url, const gdsc_session_cfg *c) {
    (void)url;
    gdsc_session *s = NULL;
    CHECK(gdsc_session_open(c, &s) != UA_STATUSCODE_GOOD);
    CHECK(!s);
}

static void call_admin(const char *url, const gdsc_session_cfg *c) {
    gdsc_admin_cfg ac;
    memset(&ac, 0, sizeof(ac));
    ac.url = url;
    ac.user = c->userName;
    ac.password = c->password;
    ac.trust = c->trust;
    ac.trustN = c->trustN;
    ac.hostCheck = c->hostCheck;
    UA_Client *client = NULL;
    CHECK(gdsc_admin_connect(&ac, &client) != UA_STATUSCODE_GOOD);
    CHECK(!client);
}

static void call_endpoints(const char *url, const gdsc_session_cfg *c) {
    const UA_NodeId type =
        UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    CHECK(gdsc_wait_presents(url, &type, c->cert, 0) != UA_STATUSCODE_GOOD);
}

static void test_messages_on_stderr(void) {
    char url[64];
    gdsc_pull_state st;
    int fd = listen_somewhere(url, sizeof(url));
    if(fd < 0 || !self_signed(&st))
        return;
    static uint8_t pw[] = "secret";
    const gds_buf password = {pw, sizeof(pw) - 1};
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = url;
    c.applicationUri = APP_URI;
    c.cert = &st.cert;
    c.key = &st.key;
    c.trust = &st.cert;
    c.trustN = 1;
    c.identity = GDSC_IDENTITY_USERNAME;
    c.userName = "registrar";
    c.password = &password;
    c.timeoutMs = 5000;
    c.hostCheck = GDSC_HOST_ENFORCE; /* without a mode no connection is tried */
    const pid_t pid = bad_server(fd);
    if(!CHECK(pid > 0))
        return;
    static const client_call calls[] = {call_session, call_admin, call_endpoints};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(calls); i++) {
        capture cap;
        char out[4096], err[4096];
        if(!CHECK(catch_output(&cap)))
            break;
        calls[i](url, &c);
        caught(&cap, out, err, sizeof(out));
        printf("call %zu, standard error:\n%s", i, err);
        if(!CHECK(out[0] == '\0'))
            fprintf(stderr, "  on standard output: %s\n", out);
        CHECK(strstr(err, "error/client\tProcessing the message returned the error code"));
    }
    CHECK(kill(pid, SIGTERM) == 0 && waitpid(pid, NULL, 0) == pid);
    (void)close(fd);
    gdsc_pull_state_clear(&st);
}

/* The line itself: errors and worse only, one line each, a long text cut */
static void test_log_line(void) {
    char longText[2000];
    memset(longText, 'x', sizeof(longText) - 1);
    longText[sizeof(longText) - 1] = '\0';
    const UA_Logger *log = gdsc_log_stderr();
    capture cap;
    char out[4096], err[4096];
    if(!CHECK(catch_output(&cap)))
        return;
    UA_LOG_WARNING(log, UA_LOGCATEGORY_CLIENT, "a warning");
    UA_LOG_ERROR(log, UA_LOGCATEGORY_NETWORK, "%s", "one\nline");
    UA_LOG_FATAL(log, UA_LOGCATEGORY_SECURITY, "%s", longText);
    caught(&cap, out, err, sizeof(out));
    CHECK(out[0] == '\0');
    CHECK(!strstr(err, "a warning"));
    CHECK(strstr(err, "error/network\tone line\n"));
    const char *fatal = strstr(err, "fatal/security\tx");
    if(CHECK(fatal != NULL)) {
        const size_t n = strlen(fatal);
        CHECK(n > 400 && n < 600 && strchr(fatal, '\n') == fatal + n - 1);
    }
    CHECK(err[0] == '[');
}

int main(void) {
    test_url_host();
    test_csr_names();
    test_csr_many_hosts();
    test_no_trust();
    test_messages_on_stderr();
    test_log_line();
    return CHECK_DONE();
}
