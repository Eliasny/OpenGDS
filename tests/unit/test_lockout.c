/* OpenGDS unit test: failed identity checks (gds_lockout.c, OPC 10000-4
 * §7.40.2.1, §5.7.3.1). The tables and the shared count of unknown
 * certificates on their own, then ActivateSession and ChangePassword of real
 * clients over SignAndEncrypt, with the tokens that open62541 refuses
 * itself. The clock is the test's own, the passwords the server hashes are
 * counted and a client's encrypted password can be spoilt (--wrap in
 * CMakeLists.txt).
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
    bool asWritten; /* send these bytes, not the library's re-encoding */
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    /* app again: a renewed certificate, and the first one in other bytes.
     * outsider: a user certificate that the user trust list refuses. */
    pair own, app, renewed, rewritten, app2, trusted, user, nobody, outsider, stranger[STRANGERS];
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

/* ---- a password that does not decrypt ---- */

#define SPOILT "a-password-no-server-can-read"

int __real_EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                            const unsigned char *in, size_t inlen);
int __wrap_EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                            const unsigned char *in, size_t inlen);
int __wrap_EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                            const unsigned char *in, size_t inlen) {
    int r = __real_EVP_PKEY_encrypt(ctx, out, outlen, in, inlen);
    /* the secret of a UserName token: length, password, nonce (OPC 10000-4
     * §7.40.2.2) */
    const size_t n = sizeof(SPOILT) - 1;
    if(r == 1 && out && inlen >= 4 + n && memcmp(in + 4, SPOILT, n) == 0)
        out[0] ^= 1;
    return r;
}

/* ---- the module on its own ---- */

static void key_n(uint8_t k[32], int n) {
    memset(k, 0, 32);
    k[0] = (uint8_t)n;
    k[1] = (uint8_t)(n >> 8);
}

static void mark_n(uint8_t m[GDS_MARK_LEN], char identity) {
    memset(m, 0, GDS_MARK_LEN);
    m[0] = (uint8_t)identity;
}

static void fail_as(gds_lockout *l, int n, bool unknown, char identity, int times) {
    uint8_t k[32], m[GDS_MARK_LEN];
    key_n(k, n);
    mark_n(m, identity);
    for(int i = 0; i < times; i++)
        gds_lockout_failed(l, k, unknown, m, "a test client");
}

static void fail_n(gds_lockout *l, int n, int times) {
    fail_as(l, n, false, 'a', times);
}

static void succeed_as(gds_lockout *l, int n, char identity) {
    uint8_t k[32], m[GDS_MARK_LEN];
    key_n(k, n);
    mark_n(m, identity);
    gds_lockout_succeeded(l, k, false, m);
}

static bool locked(gds_lockout *l, int n) {
    uint8_t k[32];
    key_n(k, n);
    return gds_lockout_locked(l, k, false);
}

static gds_lockout *new_table(void) {
    gds_lockout *l = gds_lockout_new();
    if(CHECK(l != NULL))
        gds_lockout_set_clock(l, fake_now);
    return l;
}

/* A success forgets the failures of its identity, and failures age out. */
static void test_counts(void) {
    gds_lockout *l = new_table();
    if(!l)
        return;
    fail_as(l, 1, false, 'b', 4);
    succeed_as(l, 1, 'a');
    CHECK(!locked(l, 1));
    fail_as(l, 1, false, 'b', 1);
    CHECK(locked(l, 1));

    fail_n(l, 2, 4);
    succeed_as(l, 2, 'a');
    fail_n(l, 2, 4);
    CHECK(!locked(l, 2));

    fail_n(l, 3, 3);
    advance(300);
    fail_n(l, 3, 2);
    CHECK(!locked(l, 3));

    for(int i = 0; i < 5; i++) {
        if(i > 0)
            advance(70);
        CHECK(!locked(l, 4));
        fail_n(l, 4, 1);
    }
    CHECK(locked(l, 4));

    /* five minutes old is too old, a second less is not */
    fail_n(l, 5, 1);
    advance(299);
    fail_n(l, 5, 4);
    CHECK(locked(l, 5));
    fail_n(l, 6, 1);
    advance(300);
    fail_n(l, 6, 4);
    CHECK(!locked(l, 6));
    fail_n(l, 6, 1);
    CHECK(locked(l, 6));

    /* a failure of a client that is locked out neither makes the time longer
     * nor counts afterwards */
    fail_n(l, 7, 5);
    advance(240);
    fail_n(l, 7, 1);
    advance(60);
    CHECK(!locked(l, 7));
    fail_n(l, 7, 4);
    CHECK(!locked(l, 7));
    gds_lockout_free(l);
}

/* A stranger that is locked out and goes on sending what the library refuses
 * does not keep the limit of the unknown certificates on. */
static void test_locked_stranger(void) {
    gds_lockout *l = new_table();
    if(!l)
        return;
    uint8_t k[32];
    key_n(k, 1);
    fail_as(l, 1, true, 'a', 5);
    CHECK(gds_lockout_locked(l, k, true));
    CHECK(gds_lockout_limiting(l));
    advance(100);
    fail_as(l, 1, true, 'a', 3);
    advance(199);
    CHECK(gds_lockout_limiting(l));
    advance(1); /* five minutes after the fifth failure */
    CHECK(!gds_lockout_limiting(l));
    CHECK(!gds_lockout_locked(l, k, true));
    gds_lockout_free(l);
}

static void test_table(void) {
    gds_lockout *l = new_table();
    if(!l)
        return;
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
    if(!(l = new_table()))
        return;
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

    /* unknown certificates, however many failures they have, take no known
     * client's place */
    if(!(l = new_table()))
        return;
    for(int i = 0; i < GDS_MAX_LOCKOUTS; i++)
        fail_as(l, 100 + i, true, 'a', 4);
    fail_n(l, 1, 3);
    fail_as(l, 1000, true, 'a', 1);
    fail_n(l, 1, 2);
    CHECK(locked(l, 1));
    gds_lockout_free(l);

    /* all entries locked: the one that ends first goes */
    if(!(l = new_table()))
        return;
    for(int i = 0; i <= GDS_MAX_LOCKOUTS; i++) {
        advance(1);
        fail_n(l, i, 5);
    }
    CHECK(!locked(l, 0));
    for(int i = 1; i <= GDS_MAX_LOCKOUTS; i++)
        CHECK(locked(l, i));
    gds_lockout_free(l);
}

static const UA_ByteString *channel_cert(gds_lockout *l, uint32_t id) {
    return gds_lockout_channel_cert(l, id);
}

/* The channels' certificates and Endpoint URLs: a closed one is forgotten,
 * and of a full table the one opened first goes. */
static void test_channels(void) {
    gds_lockout *l = new_table();
    if(!l)
        return;
    uint8_t b[4] = {1, 2, 3, 4};
    UA_ByteString cert = {sizeof(b), b}, none = {0, NULL};
    for(uint32_t i = 1; i <= GDS_MAX_CHANNELS; i++)
        gds_lockout_channel_opened(l, i, &cert, i == 2 ? "opc.tcp://two:4840" : "");
    CHECK(strcmp(gds_lockout_channel_url(l, 2), "opc.tcp://two:4840") == 0);
    CHECK(strcmp(gds_lockout_channel_url(l, 1), "") == 0);
    CHECK(strcmp(gds_lockout_channel_url(l, GDS_MAX_CHANNELS + 1), "") == 0);
    CHECK(channel_cert(l, 1) && UA_ByteString_equal(channel_cert(l, 1), &cert));
    gds_lockout_channel_closed(l, 2);
    CHECK(!channel_cert(l, 2));
    CHECK(strcmp(gds_lockout_channel_url(l, 2), "") == 0);
    gds_lockout_channel_opened(l, 5000, &cert, ""); /* into the free place */
    CHECK(channel_cert(l, 1) && channel_cert(l, 5000));
    gds_lockout_channel_opened(l, 5001, &cert, "");
    CHECK(!channel_cert(l, 1) && channel_cert(l, 3) && channel_cert(l, 5001));
    gds_lockout_channel_opened(l, 5002, &none, ""); /* nothing to count under */
    CHECK(!channel_cert(l, 5002));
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

/* A certificate of the application, issued by the GDS CA. */
static bool issue_for(fixture *f, const UA_Guid *appId, pair *out) {
    UA_Guid app = *appId;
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

/* The same certificate with the length of its outer SEQUENCE in three bytes
 * where two do (30 82 xx xx to 30 83 00 xx xx): the signed part and the key
 * are the same, the bytes are not. */
static bool rewrite(const pair *in, pair *out) {
    size_t n = in->cert.length;
    if(n < 4 || in->cert.data[0] != 0x30 || in->cert.data[1] != 0x82 ||
       UA_ByteString_allocBuffer(&out->cert, n + 1) != UA_STATUSCODE_GOOD ||
       UA_ByteString_copy(&in->key, &out->key) != UA_STATUSCODE_GOOD)
        return false;
    out->cert.data[0] = 0x30;
    out->cert.data[1] = 0x83;
    out->cert.data[2] = 0;
    memcpy(out->cert.data + 3, in->cert.data + 2, n - 2);
    memcpy(out->uri, in->uri, sizeof(out->uri));
    out->asWritten = true;
    return true;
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
    /* the library writes the certificate it loads anew, in the shortest form */
    for(size_t i = 0; app->asWritten && i < cfg.securityPoliciesSize; i++) {
        UA_ByteString *lc = &cfg.securityPolicies[i].localCertificate;
        UA_ByteString_clear(lc);
        if(UA_ByteString_copy(&app->cert, lc) != UA_STATUSCODE_GOOD) {
            UA_ClientConfig_clear(&cfg);
            return NULL;
        }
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
static UA_StatusCode sign_in_as(fixture *f, const pair *app, const char *name,
                                const char *password, const pair *userCert) {
    UA_Client *c = new_client(f, app);
    if(!c)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    if(userCert)
        r = UA_ClientConfig_setAuthenticationCert(UA_Client_getConfig(c), userCert->cert,
                                                  userCert->key);
    if(r == UA_STATUSCODE_GOOD)
        r = password ? UA_Client_connectUsername(c, f->url, name, password)
                     : UA_Client_connect(c, f->url);
    drop(c);
    return r;
}

static UA_StatusCode sign_in(fixture *f, const pair *app, const char *password,
                             const pair *userCert) {
    return sign_in_as(f, app, "pw", password, userCert);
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

/* One application, whatever bytes its certificate is: renewed, or rewritten. */
static void test_application(fixture *f) {
    for(int i = 0; i < 5; i++)
        WRONG(&f->app);
    REFUSED_UNSEEN(&f->rewritten);
    REFUSED_UNSEEN(&f->renewed);
    advance(300);
    /* the server does take these certificates */
    CHECK_EQ_INT(RIGHT(&f->rewritten), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(RIGHT(&f->renewed), UA_STATUSCODE_GOOD);
}

/* One user's password gives no new count for another's. */
static void test_two_users(fixture *f) {
    for(int i = 0; i < 4; i++)
        CHECK_EQ_INT(sign_in_as(f, &f->app, "bee", "wrong", NULL),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(sign_in_as(f, &f->app, "bee", "wrong", NULL), UA_STATUSCODE_BADUSERACCESSDENIED);
    REFUSED_UNSEEN(&f->app);
    advance(300);
}

/* ---- what open62541 refuses before it asks OpenGDS ---- */

static void untrusted_cert(fixture *f, const pair *app) {
    CHECK_EQ_INT(sign_in(f, app, NULL, &f->outsider), UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
}

static void undecryptable(fixture *f, const pair *app) {
    CHECK_EQ_INT(sign_in(f, app, SPOILT, NULL), UA_STATUSCODE_BADIDENTITYTOKENINVALID);
}

/* the certificate of a user, the signature made with another key */
static void wrong_signature(fixture *f, const pair *app) {
    pair mixed = f->user;
    mixed.key = f->nobody.key;
    CHECK_EQ_INT(sign_in(f, app, NULL, &mixed), UA_STATUSCODE_BADUSERSIGNATUREINVALID);
}

typedef void (*refused_fn)(fixture *, const pair *);

/* Five such failures lock a client out as five wrong passwords do, and a
 * success forgets none of them. */
static void five_lock(fixture *f, refused_fn refused) {
    int before = hashed();
    for(int i = 0; i < 4; i++)
        refused(f, &f->app);
    CHECK_EQ_INT(hashed(), before); /* opengdsd was not asked */
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
    refused(f, &f->app);
    REFUSED_UNSEEN(&f->app);
    advance(240);
    refused(f, &f->app); /* the library still looks at it */
    CHECK_EQ_INT(RIGHT(&f->app2), UA_STATUSCODE_GOOD);
    REFUSED_UNSEEN(&f->app);
    advance(60); /* five minutes after the fifth: that one did not extend it */
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
}

/* They age out, and those of unknown certificates share their count. */
static void test_refused_rules(fixture *f, refused_fn refused) {
    for(int i = 0; i < 4; i++)
        refused(f, &f->app);
    advance(300);
    refused(f, &f->app);
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
    advance(300);

    for(int i = 0; i < 4; i++)
        refused(f, &f->stranger[i]);
    CHECK_EQ_INT(RIGHT(&f->stranger[5]), UA_STATUSCODE_GOOD);
    refused(f, &f->stranger[4]);
    REFUSED_UNSEEN(&f->stranger[5]);
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
    advance(300);
}

/* A new Session, then an attempt to activate it as another user. The client
 * drops the Session after a refusal, so each attempt has its own. */
static void change_identity(fixture *f) {
    UA_Client *c = new_client(f, &f->app);
    if(CHECK(c && UA_Client_connectUsername(c, f->url, "pw", PASSWORD) == UA_STATUSCODE_GOOD &&
             UA_ClientConfig_setAuthenticationUsername(UA_Client_getConfig(c), "bee", PASSWORD) ==
                 UA_STATUSCODE_GOOD)) {
        int before = hashed();
        CHECK_EQ_INT(UA_Client_activateCurrentSession(c),
                     UA_STATUSCODE_BADIDENTITYCHANGENOTSUPPORTED);
        CHECK_EQ_INT(hashed(), before);
    }
    drop(c);
}

/* Such attempts count too, whatever succeeds in between. */
static void test_identity_change(fixture *f) {
    for(int i = 0; i < 4; i++)
        change_identity(f);
    CHECK_EQ_INT(RIGHT(&f->app), UA_STATUSCODE_GOOD);
    change_identity(f);
    REFUSED_UNSEEN(&f->app);
    advance(300);
}

/* ---- ChangePassword (OPC 10000-18 §5.2.8) ---- */

#define FIRST_PW  "Changing-password-1"
#define SECOND_PW "Changing-password-2"

static UA_StatusCode call_users(UA_Client *c, UA_UInt32 method, size_t n, UA_Variant *in) {
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r =
        UA_Client_call(c, UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT),
                       UA_NODEID_NUMERIC(0, method), n, in, &outN, &out);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode change(UA_Client *c, const char *from, const char *to) {
    UA_String a = UA_STRING((char *)(uintptr_t)from), b = UA_STRING((char *)(uintptr_t)to);
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &a, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &b, &UA_TYPES[UA_TYPES_STRING]);
    return call_users(c, UA_NS0ID_USERMANAGEMENT_CHANGEPASSWORD, 2, in);
}

static bool add_managed(fixture *f, const char *name, const char *password) {
    UA_String n = UA_STRING((char *)(uintptr_t)name), p = UA_STRING((char *)(uintptr_t)password);
    UA_String d = UA_STRING_NULL;
    UA_UInt32 mask = 0;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &n, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &p, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &mask, &UA_TYPES[UA_TYPES_USERCONFIGURATIONMASK]);
    UA_Variant_setScalar(&in[3], &d, &UA_TYPES[UA_TYPES_STRING]);
    UA_Client *c = new_client(f, &f->app2);
    bool ok = c && UA_Client_connectUsername(c, f->url, "sec", PASSWORD) == UA_STATUSCODE_GOOD &&
              call_users(c, UA_NS0ID_USERMANAGEMENT_ADDUSER, 4, in) == UA_STATUSCODE_GOOD;
    drop(c);
    return ok;
}

static void test_change_password(fixture *f) {
    if(!CHECK(add_managed(f, "chg", FIRST_PW)))
        return;
    UA_Client *c = new_client(f, &f->app);
    if(!CHECK(c && UA_Client_connectUsername(c, f->url, "chg", FIRST_PW) == UA_STATUSCODE_GOOD)) {
        drop(c);
        return;
    }
    /* the right old password forgets this user's failures */
    for(int i = 0; i < 4; i++)
        CHECK_EQ_INT(change(c, "wrong", SECOND_PW), UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    CHECK_EQ_INT(change(c, FIRST_PW, SECOND_PW), UA_STATUSCODE_GOOD);
    for(int i = 0; i < 4; i++)
        CHECK_EQ_INT(change(c, "wrong", FIRST_PW), UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    CHECK_EQ_INT(change(c, SECOND_PW, FIRST_PW), UA_STATUSCODE_GOOD);
    for(int i = 0; i < 5; i++)
        CHECK_EQ_INT(change(c, "wrong", SECOND_PW), UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    int before = hashed();
    CHECK_EQ_INT(change(c, FIRST_PW, SECOND_PW), UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    CHECK_EQ_INT(hashed(), before);
    REFUSED_UNSEEN(&f->app); /* the sign-in's count */
    drop(c);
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
        test_application(f);
        test_two_users(f);
        five_lock(f, untrusted_cert);
        five_lock(f, undecryptable);
        five_lock(f, wrong_signature);
        test_refused_rules(f, untrusted_cert);
        test_identity_change(f);
        test_change_password(f);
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
    (void)snprintf(text, sizeof(text),
                   "pw Operator %s\nbee Operator %s\nsec SecurityAdmin %s\n"
                   "cert Operator x509-sha256:%s\n",
                   hash, hash, hash, tp);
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
    UA_UInt16 port = (UA_UInt16)(32500 + getpid() % 250);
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

static bool registered(fixture *f, const char *name, pair *p, UA_Guid *id) {
    (void)snprintf(p->uri, sizeof(p->uri), TEST_URI ":%s", name);
    return insert_app(f->store, p->uri, UA_APPLICATIONTYPE_CLIENT, id) && issue_for(f, id, p);
}

static bool certificates(fixture *f) {
    static const char *const names[STRANGERS] = {"s0", "s1", "s2", "s3", "s4", "s5"};
    UA_Guid app, app2;
    bool ok = make_cert("CN=OpenGDS sign-in limit test", "URI:" TEST_URI, &f->own) &&
              registered(f, "app", &f->app, &app) && issue_for(f, &app, &f->renewed) &&
              rewrite(&f->app, &f->rewritten) && registered(f, "app2", &f->app2, &app2) &&
              self_signed("trusted", &f->trusted) && self_signed("user", &f->user) &&
              self_signed("nobody", &f->nobody) && self_signed("outsider", &f->outsider);
    if(ok)
        memcpy(f->renewed.uri, f->app.uri, sizeof(f->renewed.uri));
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
    test_counts();
    test_locked_stranger();
    test_table();
    test_channels();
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
    pair *all[] = {&f.own,     &f.app,  &f.renewed, &f.rewritten, &f.app2,
                   &f.trusted, &f.user, &f.nobody, &f.outsider};
    for(size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        pair_clear(all[i]);
    for(size_t i = 0; i < STRANGERS; i++)
        pair_clear(&f.stranger[i]);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
