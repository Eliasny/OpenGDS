/* OpenGDS unit test: the UserExecutable attribute answers for the session
 * that reads it (OPC 10000-3 §5.7.1; gds_method_user_executable), over the
 * wire.
 *
 * One session per administrator Role, one with all four, one with the
 * Observer Role, the Anonymous one, one over Sign and one of an application,
 * with a certificate of the GDS CA, read the attribute and are compared with
 * the table below. The others have a certificate of their own making. Each of them then calls three of the
 * methods: a method that reads FALSE still answers the Call with its own
 * StatusCode, as before. Also what gds_bind_method refuses.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server_config_default.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:userexec"
#define CLIENT_URI "urn:opengds:test:userexec:client"
#define PASSWORD "user-exec-pw-for-the-test"
#define POLICY "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

#define TL(m) UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##m

/* ---- the table ---- */

typedef enum {
    REGISTER,
    UPDATE,
    UNREGISTER,
    REVOKE,
    TL_ADD,
    TL_REMOVE,
    TL_WRITE,
    TL_UPDATE,
    TL_OPENMASKS,
    RESPOND2,
    ADDUSER,
    CHANGEPASSWORD,
    QUERY,
    N_METHODS
} method;

static const struct {
    bool gds; /* in the GDS namespace, else in namespace 0 */
    UA_UInt32 id;
    const char *name;
} methods[N_METHODS] = {
    [REGISTER] = {true, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, "RegisterApplication"},
    [UPDATE] = {true, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, "UpdateApplication"},
    [UNREGISTER] = {true, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, "UnregisterApplication"},
    [REVOKE] = {true, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, "RevokeCertificate"},
    [TL_ADD] = {true, TL(ADDCERTIFICATE), "AddCertificate"},
    [TL_REMOVE] = {true, TL(REMOVECERTIFICATE), "RemoveCertificate"},
    [TL_WRITE] = {true, TL(WRITE), "Write"},
    [TL_UPDATE] = {true, TL(CLOSEANDUPDATE), "CloseAndUpdate"},
    [TL_OPENMASKS] = {true, TL(OPENWITHMASKS), "OpenWithMasks"},
    [RESPOND2] = {false, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2, "Respond2"},
    [ADDUSER] = {false, UA_NS0ID_USERMANAGEMENT_ADDUSER, "AddUser"},
    [CHANGEPASSWORD] = {false, UA_NS0ID_USERMANAGEMENT_CHANGEPASSWORD, "ChangePassword"},
    [QUERY] = {true, UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, "QueryApplications"},
};

#define B(m) (1u << (m))
#define EVERYONE (B(TL_OPENMASKS) | B(QUERY))
/* also for the application itself (§6.5.7, §6.5.8) */
#define SELF (B(UPDATE) | B(UNREGISTER))
#define DISCOVERY (B(REGISTER) | SELF)
#define CA_ONLY (B(REVOKE) | B(TL_ADD) | B(TL_REMOVE) | B(TL_WRITE) | B(TL_UPDATE))

/* who signs in (user NULL: Anonymous), what reads TRUE, and what the three
 * calls answer */
static const struct {
    const char *who, *user;
    UA_MessageSecurityMode mode;
    unsigned yes;
    UA_StatusCode reg, revoke, addUser;
    bool issued; /* the certificate is one of the GDS CA */
} sessions[] = {
    {"disco", "disco", UA_MESSAGESECURITYMODE_SIGNANDENCRYPT,
     EVERYONE | DISCOVERY | B(CHANGEPASSWORD), UA_STATUSCODE_GOOD,
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_BADUSERACCESSDENIED, false},
    {"ca", "ca", UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, EVERYONE | CA_ONLY | B(CHANGEPASSWORD),
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_BADNOTFOUND,
     UA_STATUSCODE_BADUSERACCESSDENIED, false},
    {"ra", "ra", UA_MESSAGESECURITYMODE_SIGNANDENCRYPT,
     EVERYONE | B(RESPOND2) | B(CHANGEPASSWORD), UA_STATUSCODE_BADUSERACCESSDENIED,
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_BADUSERACCESSDENIED, false},
    {"sec", "sec", UA_MESSAGESECURITYMODE_SIGNANDENCRYPT,
     EVERYONE | B(ADDUSER) | B(CHANGEPASSWORD), UA_STATUSCODE_BADUSERACCESSDENIED,
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_GOOD, false},
    {"obs", "obs", UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, EVERYONE | B(CHANGEPASSWORD),
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_BADUSERACCESSDENIED,
     UA_STATUSCODE_BADUSERACCESSDENIED, false},
    /* ChangePassword: its refusal here is Bad_InvalidState (§5.2.8), which
     * is no matter of rights */
    {"anonymous", NULL, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, EVERYONE | B(CHANGEPASSWORD),
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_BADUSERACCESSDENIED,
     UA_STATUSCODE_BADUSERACCESSDENIED, false},
    /* every Role, but not encrypted: the OPC 10000-18 methods are refused */
    {"sign", "all", UA_MESSAGESECURITYMODE_SIGN,
     EVERYONE | DISCOVERY | CA_ONLY | B(RESPOND2), UA_STATUSCODE_GOOD, UA_STATUSCODE_BADNOTFOUND,
     UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT, false},
    {"application", NULL, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT,
     EVERYONE | SELF | B(CHANGEPASSWORD), UA_STATUSCODE_BADUSERACCESSDENIED,
     UA_STATUSCODE_BADUSERACCESSDENIED, UA_STATUSCODE_BADUSERACCESSDENIED, true},
};

/* ---- clients ---- */

typedef struct {
    UA_ByteString cert, keyDer;
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    pair own, app, issued;
} fixture;

static bool make_pair(pair *p, const char *uri) {
    UA_String subject[] = {UA_STRING_STATIC("CN=user-exec"), UA_STRING_STATIC("O=OpenGDS")};
    char name[256];
    (void)snprintf(name, sizeof(name), "URI:%s", uri);
    UA_String san[] = {UA_STRING(name), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                                &p->keyDer, &p->cert) == UA_STATUSCODE_GOOD;
}

/* A session that trusts the server's certificate, Anonymous when user is
 * NULL. */
static UA_Client *sign_in(const char *url, const char *user, UA_MessageSecurityMode mode,
                          const fixture *f, const pair *app) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    UA_StatusCode r = UA_ClientConfig_setDefault(&cfg);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_ClientConfig_setDefaultEncryption(&cfg, app->cert, app->keyDer, &f->own.cert, 1,
                                                 NULL, 0);
    if(!CHECK_EQ_INT(r, UA_STATUSCODE_GOOD)) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
    cfg.securityMode = mode;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri = UA_STRING_ALLOC(POLICY);
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!CHECK(c != NULL)) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    r = user ? UA_Client_connectUsername(c, url, user, PASSWORD) : UA_Client_connect(c, url);
    if(!CHECK_EQ_INT(r, UA_STATUSCODE_GOOD)) {
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

static UA_StatusCode call(UA_Client *c, UA_NodeId object, UA_NodeId m, size_t n,
                          const UA_Variant *in) {
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, object, m, n, in, &nOut, &out);
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode register_app(UA_Client *c, UA_UInt16 ns, const char *who) {
    char uri[128];
    (void)snprintf(uri, sizeof(uri), "urn:opengds:test:userexec:%s", who);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "a server");
    UA_String url = UA_STRING_STATIC("opc.tcp://device.example:4840");
    UA_String cap = UA_STRING_STATIC("DA");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(uri);
    rec.productUri = UA_STRING((char *)(uintptr_t)"urn:opengds:test");
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &url;
    rec.discoveryUrlsSize = 1;
    rec.serverCapabilities = &cap;
    rec.serverCapabilitiesSize = 1;
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    return call(c, UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY),
                UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION), 1, &in);
}

/* For an application that is not registered. */
static UA_StatusCode revoke_unknown(UA_Client *c, UA_UInt16 ns) {
    UA_Guid g = {1, 2, 3, {4, 5, 6, 7, 8, 9, 10, 11}};
    UA_NodeId app = UA_NODEID_GUID(ns, g);
    UA_ByteString cert = UA_BYTESTRING("not looked at");
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return call(c, UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY),
                UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_REVOKECERTIFICATE), 2, in);
}

static UA_StatusCode add_user(UA_Client *c, const char *who) {
    char text[64];
    (void)snprintf(text, sizeof(text), "new-%s", who);
    UA_String name = UA_STRING(text), pw = UA_STRING_STATIC(PASSWORD), desc = UA_STRING_STATIC("");
    UA_UInt32 config = 0;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &name, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &pw, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &config, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[3], &desc, &UA_TYPES[UA_TYPES_STRING]);
    return call(c, UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT),
                UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT_ADDUSER), 4, in);
}

static void test_session(const char *url, const fixture *f, size_t i) {
    UA_Client *c = sign_in(url, sessions[i].user, sessions[i].mode, f,
                           sessions[i].issued ? &f->issued : &f->app);
    if(!c)
        return;
    UA_UInt16 ns = 0;
    UA_String uri = UA_STRING_STATIC("http://opcfoundation.org/UA/GDS/");
    CHECK_EQ_INT(UA_Client_NamespaceGetIndex(c, &uri, &ns), UA_STATUSCODE_GOOD);
    for(int m = 0; m < N_METHODS; m++) {
        UA_Boolean got = false;
        UA_NodeId id = UA_NODEID_NUMERIC(methods[m].gds ? ns : 0, methods[m].id);
        CHECK_EQ_INT(UA_Client_readUserExecutableAttribute(c, id, &got), UA_STATUSCODE_GOOD);
        bool want = (sessions[i].yes & B(m)) != 0;
        if(!CHECK(got == want))
            fprintf(stderr, "%s: UserExecutable of %s is %d\n", sessions[i].who, methods[m].name,
                    (int)got);
    }
    UA_StatusCode reg = register_app(c, ns, sessions[i].who);
    UA_StatusCode rev = revoke_unknown(c, ns);
    UA_StatusCode add = add_user(c, sessions[i].who);
    bool ok = CHECK_EQ_INT(reg, sessions[i].reg);
    ok = CHECK_EQ_INT(rev, sessions[i].revoke) && ok;
    ok = CHECK_EQ_INT(add, sessions[i].addUser) && ok;
    if(!ok)
        fprintf(stderr, "%s: RegisterApplication %s, RevokeCertificate %s, AddUser %s\n",
                sessions[i].who, UA_StatusCode_name(reg), UA_StatusCode_name(rev),
                UA_StatusCode_name(add));
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

/* ---- gds_bind_method ---- */

static UA_StatusCode never_called(UA_Server *server, const UA_NodeId *sessionId,
                                  void *sessionContext, const UA_NodeId *methodId,
                                  void *methodContext, const UA_NodeId *objectId,
                                  void *objectContext, size_t inputSize, const UA_Variant *input,
                                  size_t outputSize, UA_Variant *output) {
    (void)server, (void)sessionId, (void)sessionContext, (void)methodId, (void)methodContext;
    (void)objectId, (void)objectContext, (void)inputSize, (void)input;
    (void)outputSize, (void)output;
    return UA_STATUSCODE_BADINTERNALERROR;
}

/* An entry states its callers, and Roles go with GDS_CALLERS_ROLES only.
 * A refused entry binds nothing, so the calls above reach the methods of
 * the GDS. */
static void test_bind(gds_server *s) {
    UA_NodeId m = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION);
    const unsigned role = GDS_ROLE_DISCOVERY_ADMIN;
    CHECK_EQ_INT(gds_bind_method(s, &m, never_called, GDS_CALLERS_UNSTATED, 0),
                 UA_STATUSCODE_BADINTERNALERROR);
    CHECK_EQ_INT(gds_bind_method(s, &m, never_called, GDS_CALLERS_UNSTATED, role),
                 UA_STATUSCODE_BADINTERNALERROR);
    CHECK_EQ_INT(gds_bind_method(s, &m, never_called, GDS_CALLERS_ANY, role),
                 UA_STATUSCODE_BADINTERNALERROR);
    CHECK_EQ_INT(gds_bind_method(s, &m, never_called, GDS_CALLERS_ROLES, 0),
                 UA_STATUSCODE_BADINTERNALERROR);
    const gds_method_entry unstated = {.id = UA_GDSID_DIRECTORY_REGISTERAPPLICATION,
                                       .cb = never_called};
    CHECK_EQ_INT(gds_install_methods(s, &unstated, 1), UA_STATUSCODE_BADINTERNALERROR);
}

/* ---- the server ---- */

static UA_Boolean running = true;

static void *loop_main(void *arg) {
    CHECK(gds_server_run(arg, &running) == GDS_OK);
    return NULL;
}

/* UA_Server_run reads *running without atomics, so the flag is cleared on
 * the server thread itself, from a callback. */
static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

/* The server thread opens its socket a little after it starts. */
static bool wait_listening(UA_UInt16 port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for(int i = 0; i < 200; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        bool up = fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0;
        if(fd >= 0)
            (void)close(fd);
        if(up)
            return true;
        (void)usleep(50000);
    }
    return false;
}

static void serve(const fixture *f, const gds_users *users) {
    UA_UInt16 port = (UA_UInt16)(13000 + getpid() % 1000);
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS UserExecutable test";
    cfg.ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg.ownKey = (gds_buf){f->own.keyDer.data, f->own.keyDer.length};
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = users;
    cfg.approval = GDS_APPROVE_ALL;
    cfg.singleAdmin = true; /* the "all" user */
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(&cfg, &s) == GDS_OK))
        return;
    /* the GDS offers SignAndEncrypt only; an embedder may add Sign */
    CHECK_EQ_INT(UA_ServerConfig_addEndpoint(UA_Server_getConfig(gds_server_ua(s)),
                                             UA_STRING((char *)(uintptr_t)POLICY),
                                             UA_MESSAGESECURITYMODE_SIGN),
                 UA_STATUSCODE_GOOD);
    test_bind(s);
    pthread_t loop;
    running = true;
    if(CHECK(pthread_create(&loop, NULL, loop_main, s) == 0)) {
        char url[64];
        (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
        if(CHECK(wait_listening(port))) {
            for(size_t i = 0; i < sizeof(sessions) / sizeof(sessions[0]); i++)
                test_session(url, f, i);
            /* the answers are read without a lock: no binding any more */
            UA_NodeId m = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION);
            CHECK_EQ_INT(gds_bind_method(s, &m, never_called, GDS_CALLERS_ANY, 0),
                         UA_STATUSCODE_BADINVALIDSTATE);
        }
        (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                         UA_DateTime_nowMonotonic(), NULL);
        (void)pthread_join(loop, NULL);
    }
    gds_server_delete(s);
}

static bool write_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], text[2048];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(text, sizeof(text),
                     "disco DiscoveryAdmin %s\n"
                     "ca CertificateAuthorityAdmin %s\n"
                     "ra RegistrationAuthorityAdmin %s\n"
                     "sec SecurityAdmin %s\n"
                     "obs Observer %s\n"
                     "all DiscoveryAdmin,CertificateAuthorityAdmin,RegistrationAuthorityAdmin,"
                     "SecurityAdmin %s\n",
                     cred, cred, cred, cred, cred, cred);
    return CHECK(n > 0 && (size_t)n < sizeof(text)) &&
           CHECK(gds_file_write_atomic(path, text, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

/* A certificate for CLIENT_URI from the GDS CA */
static bool issue_pair(fixture *f) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509_REQ *req = X509_REQ_new();
    unsigned char *k = NULL, *c = NULL;
    bool ok = key && req && X509_REQ_set_pubkey(req, key) == 1 &&
              X509_REQ_sign(req, key, EVP_sha256()) > 0;
    int kl = ok ? i2d_PrivateKey(key, &k) : -1, cl = ok ? i2d_X509_REQ(req, &c) : -1;
    ok = kl > 0 && cl > 0;
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "an application");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)CLIENT_URI);
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    static const UA_Guid request = {1, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}};
    gds_ca_subject subj = {&request, &rec, 0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE};
    gds_ca_issued issued;
    memset(&issued, 0, sizeof(issued));
    gds_buf csr = {c, cl > 0 ? (size_t)cl : 0};
    ok = ok && gds_ca_sign_csr(f->ca, &subj, &csr, &issued) == GDS_OK;
    UA_ByteString cert = {issued.der.len, issued.der.data};
    UA_ByteString keyDer = {kl > 0 ? (size_t)kl : 0, k};
    ok = ok && UA_ByteString_copy(&cert, &f->issued.cert) == UA_STATUSCODE_GOOD &&
         UA_ByteString_copy(&keyDer, &f->issued.keyDer) == UA_STATUSCODE_GOOD;
    gds_ca_issued_clear(&issued);
    OPENSSL_free(k);
    OPENSSL_free(c);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return ok;
}

static bool make_fixture(fixture *f, const char *dir) {
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(dir, 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", dir) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", dir) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "user-exec-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    return CHECK(gds_ca_openssl_open(&cc, &f->ca) == GDS_OK) &&
           CHECK(gds_store_open(db, &f->store) == GDS_OK) &&
           CHECK(make_pair(&f->own, TEST_URI)) && CHECK(make_pair(&f->app, CLIENT_URI)) &&
           CHECK(issue_pair(f));
}

static void fixture_clear(fixture *f) {
    pair *pairs[] = {&f->own, &f->app, &f->issued};
    for(size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        UA_ByteString_clear(&pairs[i]->cert);
        UA_ByteString_clear(&pairs[i]->keyDer);
    }
    gds_store_close(f->store);
    gds_ca_close(f->ca);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    /* clients and server share this process (see test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    static fixture f;
    static gds_users users;
    if(make_fixture(&f, argv[1]) && write_users(argv[1], &users))
        serve(&f, &users);
    fixture_clear(&f);
    return CHECK_DONE();
}
