/* OpenGDS unit test: failed identity checks (gds_lockout.c, OPC 10000-4
 * §7.40.2.1, §5.7.3.1). The table and the shared count of unknown
 * certificates on their own, then ActivateSession of real clients over
 * SignAndEncrypt. The clock is the test's own, and the passwords the server
 * hashes are counted (--wrap in CMakeLists.txt).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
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
#include "common/ids.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI  "urn:opengds:test:lockout"
#define PASSWORD  "lockout-test-pw"
#define B256      "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
#define STRANGERS 6
#define SECOND    ((UA_DateTime)UA_DATETIME_SEC)

typedef struct {
    UA_ByteString cert, key;
    char uri[64];
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    pair own, app, app2, trusted, user, nobody, stranger[STRANGERS];
    char url[64];
} fixture;

/* ---- the clock and the password hashes ---- */

static UA_DateTime fakeNow;

static UA_DateTime fake_now(void) {
    return __atomic_load_n(&fakeNow, __ATOMIC_SEQ_CST);
}

static void advance(int seconds) {
    (void)__atomic_add_fetch(&fakeNow, seconds * SECOND, __ATOMIC_SEQ_CST);
}

static int hashes;

int __real_PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt,
                             int saltlen, int iter, const EVP_MD *digest, int keylen,
                             unsigned char *out);
int __wrap_PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt,
                             int saltlen, int iter, const EVP_MD *digest, int keylen,
                             unsigned char *out);
int __wrap_PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt,
                             int saltlen, int iter, const EVP_MD *digest, int keylen,
                             unsigned char *out) {
    (void)__atomic_add_fetch(&hashes, 1, __ATOMIC_SEQ_CST);
    return __real_PKCS5_PBKDF2_HMAC(pass, passlen, salt, saltlen, iter, digest, keylen, out);
}

static int hashed(void) {
    return __atomic_load_n(&hashes, __ATOMIC_SEQ_CST);
}

/* ---- the module on its own ---- */

static void key_n(uint8_t k[32], int n) {
    memset(k, 0, 32);
    k[0] = (uint8_t)n;
    k[1] = (uint8_t)(n >> 8);
}

static void fail_n(gds_lockout *l, int n, int times) {
    uint8_t k[32];
    key_n(k, n);
    for(int i = 0; i < times; i++)
        gds_lockout_failed(l, k, false, "a test client");
}

static bool locked(gds_lockout *l, int n) {
    uint8_t k[32];
    key_n(k, n);
    return gds_lockout_locked(l, k);
}

static void test_table(void) {
    gds_lockout *l = gds_lockout_new();
    if(!CHECK(l != NULL))
        return;
    gds_lockout_set_clock(l, fake_now);
    uint8_t k[32];
    key_n(k, 1);
    fail_n(l, 1, 4);
    CHECK(!locked(l, 1));
    gds_lockout_succeeded(l, k);
    fail_n(l, 1, 4);
    CHECK(!locked(l, 1));
    fail_n(l, 1, 1);
    CHECK(locked(l, 1));
    CHECK(!locked(l, 2));
    advance(299);
    CHECK(locked(l, 1));
    advance(1);
    CHECK(!locked(l, 1));
    fail_n(l, 1, 4); /* starts over */
    CHECK(!locked(l, 1));
    gds_lockout_free(l);

    /* a flood of new certificates keeps what counts most */
    l = gds_lockout_new();
    if(!CHECK(l != NULL))
        return;
    gds_lockout_set_clock(l, fake_now);
    fail_n(l, 1, 5);
    fail_n(l, 2, 4);
    for(int i = 0; i < 3 * GDS_MAX_LOCKOUTS; i++) {
        advance(1);
        fail_n(l, 100 + i, 1);
    }
    CHECK(locked(l, 1));
    fail_n(l, 2, 1);
    CHECK(locked(l, 2));
    gds_lockout_free(l);

    /* all entries locked: the one that ends first goes */
    l = gds_lockout_new();
    if(!CHECK(l != NULL))
        return;
    gds_lockout_set_clock(l, fake_now);
    for(int i = 0; i <= GDS_MAX_LOCKOUTS; i++) {
        advance(1);
        fail_n(l, i, 5);
    }
    CHECK(!locked(l, 0));
    for(int i = 1; i <= GDS_MAX_LOCKOUTS; i++)
        CHECK(locked(l, i));
    gds_lockout_free(l);
}

/* ---- certificates ---- */

static bool make_cert(const char *cn, const char *uri, pair *p) {
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    char entry[80];
    (void)snprintf(entry, sizeof(entry), "%s%s", strncmp(uri, "URI:", 4) == 0 ? "" : "URI:", uri);
    UA_String san[] = {UA_STRING(entry), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER,
                                NULL, &p->key, &p->cert) == UA_STATUSCODE_GOOD;
}

static void pair_clear(pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_clear(&p->key);
}

static bool insert_app(gds_store *st, const char *uri, UA_ApplicationType type, UA_Guid *id) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)uri);
    UA_String durl = UA_STRING("opc.tcp://localhost:4840");
    rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec.applicationType = type;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.productUri = UA_STRING("urn:opengds:test");
    if(type != UA_APPLICATIONTYPE_CLIENT) {
        rec.discoveryUrls = &durl;
        rec.discoveryUrlsSize = 1;
    }
    return gds_guid_random(id) == GDS_OK && gds_store_app_insert(st, id, &rec) == GDS_OK;
}

/* A client application certificate issued by the GDS CA. */
static bool issue_client(fixture *f, const char *uri, pair *out) {
    UA_Guid app;
    if(!insert_app(f->store, uri, UA_APPLICATIONTYPE_CLIENT, &app))
        return false;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509_REQ *req = X509_REQ_new();
    unsigned char *k = NULL, *c = NULL;
    int kl = -1, cl = -1;
    if(key && req && X509_REQ_set_pubkey(req, key) == 1 &&
       X509_REQ_sign(req, key, EVP_sha256()) > 0) {
        kl = i2d_PrivateKey(key, &k);
        cl = i2d_X509_REQ(req, &c);
    }
    bool ok = false;
    gds_request q;
    memset(&q, 0, sizeof(q));
    q.appId = app;
    q.groupId = UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP;
    q.certType = UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE;
    q.state = GDS_REQ_RECEIVED;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gds_ca_issued is;
    memset(&is, 0, sizeof(is));
    if(kl > 0 && cl > 0 && gds_guid_random(&q.id) == GDS_OK &&
       gds_buf_dup(c, (size_t)cl, &q.csr) == GDS_OK &&
       gds_store_req_insert(f->store, &q) == GDS_OK &&
       gds_store_app_get(f->store, &app, &rec) == GDS_OK) {
        gds_ca_subject subj = {&q.id, &rec, q.groupId, q.certType};
        ok = gds_ca_sign_csr(f->ca, &subj, &q.csr, &is) == GDS_OK &&
             UA_ByteString_allocBuffer(&out->cert, is.der.len) == UA_STATUSCODE_GOOD &&
             UA_ByteString_allocBuffer(&out->key, (size_t)kl) == UA_STATUSCODE_GOOD;
        if(ok) {
            memcpy(out->cert.data, is.der.data, is.der.len);
            memcpy(out->key.data, k, (size_t)kl);
        }
    }
    gds_ca_issued_clear(&is);
    UA_ApplicationRecordDataType_clear(&rec);
    gds_request_clear(&q);
    if(k)
        OPENSSL_clear_free(k, (size_t)kl);
    OPENSSL_free(c);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return ok;
}

static bool thumb(const UA_ByteString *der, uint8_t out[32]) {
    unsigned len = 0;
    return EVP_Digest(der->data, der->length, out, &len, EVP_sha256(), NULL) == 1 && len == 32;
}


/* ---- clients ---- */

static UA_Client *new_client(fixture *f, const pair *app) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_FATAL);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, app->cert, app->key, &f->own.cert, 1, NULL, 0) !=
           UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri = UA_STRING_ALLOC(B256);
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(app->uri);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

static void drop(UA_Client *c) {
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

/* One connection: with password, with a user certificate, or Anonymous. */
static UA_StatusCode sign_in(fixture *f, const pair *app, const char *password,
                             const pair *userCert) {
    UA_Client *c = new_client(f, app);
    if(!c)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    if(userCert)
        r = UA_ClientConfig_setAuthenticationCert(UA_Client_getConfig(c), userCert->cert,
                                                  userCert->key);
    if(r == UA_STATUSCODE_GOOD)
        r = password ? UA_Client_connectUsername(c, f->url, "pw", password)
                     : UA_Client_connect(c, f->url);
    drop(c);
    return r;
}

#define RIGHT(app) sign_in(f, app, PASSWORD, NULL)
#define WRONG(app) CHECK_EQ_INT(sign_in(f, app, "wrong", NULL), UA_STATUSCODE_BADUSERACCESSDENIED)
#define ANONYMOUS(app) CHECK_EQ_INT(sign_in(f, app, NULL, NULL), UA_STATUSCODE_GOOD)
#define REFUSED_UNSEEN(app)                                                  \
    do {                                                                     \
        int unseen = hashed();                                               \
        CHECK_EQ_INT(RIGHT(app), UA_STATUSCODE_BADUSERACCESSDENIED);         \
        CHECK_EQ_INT(hashed(), unseen);                                      \
    } while(0)

static UA_StatusCode read_state(UA_Client *c) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = UA_Client_readValueAttribute(
        c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE), &v);
    UA_Variant_clear(&v);
    return r;
}

/* ---- the table over ActivateSession ---- */

static void test_per_certificate(fixture *f) {
    UA_Client *held = new_client(f, &f->app);
    if(!CHECK(held && UA_Client_connectUsername(held, f->url, "pw", PASSWORD) ==
                          UA_STATUSCODE_GOOD)) {
        drop(held);
        return;
    }
    for(int i = 0; i < 4; i++)
        WRONG(&f->app);
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD); /* clears */
    for(int i = 0; i < 4; i++)
        WRONG(&f->app);
    ANONYMOUS(&f->app); /* does not */
    WRONG(&f->app);
    REFUSED_UNSEEN(&f->app);
    ANONYMOUS(&f->app);
    CHECK_EQ_INT(sign_in(f, &f->app, NULL, &f->user), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(sign_in(f, &f->app2, NULL, &f->user), UA_STATUSCODE_GOOD);
    /* the open Session goes on, but cannot be activated with a password */
    CHECK_EQ_INT(read_state(held), UA_STATUSCODE_GOOD);
    int before = hashed();
    CHECK_EQ_INT(UA_Client_activateCurrentSession(held), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(hashed(), before);
    drop(held);
    advance(240);
    REFUSED_UNSEEN(&f->app);
    advance(60); /* that attempt did not extend it */
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);

    /* refused user certificates count too */
    for(int i = 0; i < 5; i++)
        CHECK_EQ_INT(sign_in(f, &f->app2, NULL, &f->nobody), UA_STATUSCODE_BADUSERACCESSDENIED);
    REFUSED_UNSEEN(&f->app2);
    /* none of this limits unknown certificates */
    CHECK_EQ_INT(RIGHT(&f->stranger[0]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(RIGHT(&f->stranger[1]), UA_STATUSCODE_GOOD);
    advance(300);
}

/* ---- unknown certificates together ---- */

static void five_strangers(fixture *f) {
    for(int i = 0; i < 4; i++)
        WRONG(&f->stranger[i]);
    CHECK_EQ_INT(RIGHT(&f->stranger[5]), UA_STATUSCODE_GOOD); /* not on yet */
    WRONG(&f->stranger[4]);
}

static void test_unknown(fixture *f) {
    five_strangers(f);
    REFUSED_UNSEEN(&f->stranger[5]);
    CHECK_EQ_INT(sign_in(f, &f->stranger[5], NULL, &f->user), UA_STATUSCODE_BADUSERACCESSDENIED);
    ANONYMOUS(&f->stranger[5]);
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(RIGHT(&f->trusted), UA_STATUSCODE_GOOD);
    advance(9);
    REFUSED_UNSEEN(&f->stranger[5]);
    advance(1);
    int before = hashed();
    CHECK_EQ_INT(RIGHT(&f->stranger[5]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(hashed(), before + 1);
    REFUSED_UNSEEN(&f->stranger[5]); /* a success does not end it */
    advance(10);
    before = hashed();
    WRONG(&f->stranger[0]);
    CHECK(hashed() > before); /* a wrong password costs more than one hash */
    advance(299);
    CHECK_EQ_INT(RIGHT(&f->stranger[5]), UA_STATUSCODE_GOOD);
    REFUSED_UNSEEN(&f->stranger[5]);
    advance(1); /* five minutes without a failure */
    CHECK_EQ_INT(RIGHT(&f->stranger[5]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(RIGHT(&f->stranger[5]), UA_STATUSCODE_GOOD);
}

/* ---- the server ---- */

static UA_Boolean running = true;

static void *loop_main(void *arg) {
    CHECK(gds_server_run(arg, &running) == GDS_OK);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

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

static void serve(fixture *f, gds_server *s, UA_UInt16 port) {
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, s) == 0))
        return;
    (void)snprintf(f->url, sizeof(f->url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    CHECK(wait_listening(port));
    if(CHECK(gds_server_trust_certificate(s, "test", &f->trusted.cert, CLIENT_TIMEOUT_MS) ==
             GDS_OK)) {
        test_per_certificate(f);
        test_unknown(f);
    }
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
}

static bool write_file(const char *path, const void *data, size_t n) {
    return CHECK(gds_file_write_atomic(path, data, n, 0600) == GDS_OK);
}

static bool hex_of(const UA_ByteString *der, char out[65]) {
    uint8_t md[32];
    return thumb(der, md) && gds_hex(md, sizeof(md), out, 65) == GDS_OK;
}

static void test_served(fixture *f, const char *dir) {
    static gds_users users;
    char path[1024], pki[1024], certs[1024], text[1024], hash[256], tp[65];
    if(!CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK) ||
       !CHECK(hex_of(&f->user.cert, tp)))
        return;
    (void)snprintf(text, sizeof(text), "pw Operator %s\ncert Operator x509-sha256:%s\n", hash, tp);
    const pair *userCerts[] = {&f->user, &f->nobody};
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !write_file(path, text, strlen(text)) || !CHECK(gds_users_load(path, &users) == GDS_OK) ||
       !CHECK(gds_path(pki, sizeof(pki), "%s/pki", dir) == GDS_OK) ||
       !CHECK(gds_path(certs, sizeof(certs), "%s/UserTokenCerts/trusted/certs", pki) == GDS_OK) ||
       !CHECK(gds_mkdirs(certs, 0700) == GDS_OK))
        return;
    for(size_t i = 0; i < 2; i++)
        if(!CHECK(gds_path(path, sizeof(path), "%s/user%zu.der", certs, i) == GDS_OK) ||
           !write_file(path, userCerts[i]->cert.data, userCerts[i]->cert.length))
            return;
    UA_UInt16 port = (UA_UInt16)(9000 + getpid() % 1000);
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS sign-in limit test";
    cfg.ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg.ownKey = (gds_buf){f->own.key.data, f->own.key.length};
    cfg.userPkiDir = pki;
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK)) {
        gds_lockout_set_clock(s->lockout, fake_now);
        serve(f, s, port);
    }
    gds_server_delete(s);
}

static bool self_signed(const char *name, pair *p) {
    (void)snprintf(p->uri, sizeof(p->uri), TEST_URI ":%s", name);
    char cn[32];
    (void)snprintf(cn, sizeof(cn), "CN=%s", name);
    return make_cert(cn, p->uri, p);
}

static bool registered(fixture *f, const char *name, pair *p) {
    (void)snprintf(p->uri, sizeof(p->uri), TEST_URI ":%s", name);
    return issue_client(f, p->uri, p);
}

static bool certificates(fixture *f) {
    static const char *const names[STRANGERS] = {"s0", "s1", "s2", "s3", "s4", "s5"};
    bool ok = make_cert("CN=OpenGDS sign-in limit test", "URI:" TEST_URI, &f->own) &&
              registered(f, "app", &f->app) &&
              registered(f, "app2", &f->app2) && self_signed("trusted", &f->trusted) &&
              self_signed("user", &f->user) && self_signed("nobody", &f->nobody);
    for(size_t i = 0; i < STRANGERS && ok; i++)
        ok = self_signed(names[i], &f->stranger[i]);
    return ok;
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    fakeNow = UA_DateTime_nowMonotonic();
    test_table();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "lockout-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    static fixture f;
    if(CHECK(gds_ca_openssl_open(&cc, &f.ca) == GDS_OK) &&
       CHECK(gds_store_open(db, &f.store) == GDS_OK) && CHECK(certificates(&f)))
        test_served(&f, argv[1]);
    pair *all[] = {&f.own, &f.app, &f.app2, &f.trusted, &f.user, &f.nobody};
    for(size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        pair_clear(all[i]);
    for(size_t i = 0; i < STRANGERS; i++)
        pair_clear(&f.stranger[i]);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
