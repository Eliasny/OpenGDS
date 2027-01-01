/* OpenGDS unit test: the AuthorizationService (OPC 10000-12 §9.6) and its
 * JWT AccessTokens (OPC 10000-6 §6.5.2). Real clients over SignAndEncrypt
 * call StartRequestToken, FinishRequestToken and RefreshToken for each
 * UserTokenPolicy; the tokens are decoded and their signature checked with
 * the ServiceCertificate. Then: the Roles of every kind of identity, the
 * Endpoints and Applications lists, a user certificate that ends, the audit
 * events, the ServiceCertificate check and the type's references.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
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
#include "gds_jwt.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI    "urn:opengds:test:authz"
#define CLIENT_URI  "urn:opengds:test:authz:client"
#define CLIENT2_URI "urn:opengds:test:authz:client2"
#define CLIENT3_URI "urn:opengds:test:authz:client3"
#define RESOURCE    "urn:opengds:test:authz:target"
#define CLIENTONLY  "urn:opengds:test:authz:only-a-client"
/* a Server whose ApplicationUri contains the client's */
#define NEIGHBOUR   CLIENT_URI ":server"
#define BRIEF_S     20 /* how long the certificate of user "brief" lasts */
#define PASSWORD    "authz-test-pw"
#define B256        "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

#define ID_START   95
#define ID_FINISH  98
#define ID_REFRESH 64

typedef struct {
    UA_ByteString cert, key;
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    pair own, svc, app, app2, app3, stranger, admin, ruled;
    char url[64];
    UA_UInt16 ns;
} fixture;

/* ---- the JWT encoding itself ---- */

static void test_b64url(void) {
    static const struct {
        const char *in, *out;
    } v[] = {{"", ""}, {"f", "Zg"}, {"fo", "Zm8"}, {"foo", "Zm9v"}, {"foob", "Zm9vYg"},
             {"fooba", "Zm9vYmE"}, {"foobar", "Zm9vYmFy"}, {"\xfb\xff", "-_8"}};
    for(size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        gds_buf e = {0}, d = {0};
        size_t n = strlen(v[i].in);
        if(CHECK(gds_b64url((const uint8_t *)v[i].in, n, &e) == GDS_OK))
            CHECK(strcmp((const char *)e.data, v[i].out) == 0);
        if(CHECK(gds_b64url_decode(v[i].out, strlen(v[i].out), &d) == GDS_OK))
            CHECK(d.len == n && (n == 0 || memcmp(d.data, v[i].in, n) == 0));
        gds_buf_free(&e);
        gds_buf_free(&d);
    }
    gds_buf d = {0};
    CHECK(gds_b64url_decode("Zm9v=", 5, &d) == GDS_EINVAL); /* no padding */
    CHECK(gds_b64url_decode("Zh", 2, &d) == GDS_EINVAL);    /* stray bits */
    CHECK(gds_b64url_decode("Z", 1, &d) == GDS_EINVAL);
}

/* "<b64url>.<b64url>.<b64url>": the decoded parts. */
static bool jwt_split(const char *tok, size_t len, gds_buf parts[3], size_t *signedLen) {
    const char *dot1 = memchr(tok, '.', len);
    const char *dot2 = dot1 ? memchr(dot1 + 1, '.', len - (size_t)(dot1 + 1 - tok)) : NULL;
    if(!dot2 || memchr(dot2 + 1, '.', len - (size_t)(dot2 + 1 - tok)))
        return false;
    *signedLen = (size_t)(dot2 - tok);
    return gds_b64url_decode(tok, (size_t)(dot1 - tok), &parts[0]) == GDS_OK &&
           gds_b64url_decode(dot1 + 1, (size_t)(dot2 - dot1 - 1), &parts[1]) == GDS_OK &&
           gds_b64url_decode(dot2 + 1, len - (size_t)(dot2 + 1 - tok), &parts[2]) == GDS_OK;
}

static bool has(const gds_buf *json, const char *needle) {
    size_t n = strlen(needle);
    for(size_t i = 0; json->len >= n && i <= json->len - n; i++)
        if(memcmp(json->data + i, needle, n) == 0)
            return true;
    return false;
}

static bool verify_rs256(const UA_ByteString *certDer, const char *tok, size_t signedLen,
                         const gds_buf *sig) {
    const unsigned char *p = certDer->data;
    X509 *x = d2i_X509(NULL, &p, (long)certDer->length);
    EVP_PKEY *pk = x ? X509_get0_pubkey(x) : NULL;
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    bool ok = pk && mc && EVP_DigestVerifyInit(mc, NULL, EVP_sha256(), NULL, pk) == 1 &&
              EVP_DigestVerify(mc, sig->data, sig->len, (const unsigned char *)tok, signedLen) == 1;
    EVP_MD_CTX_free(mc);
    X509_free(x);
    return ok;
}

static void check_es256_parts(const gds_buf parts[3]) {
    CHECK(has(&parts[0], "\"alg\":\"ES256\""));
    CHECK(has(&parts[1], "\"roles\":[\"Operator\",\"a\\\"b\\\\c\\u000a\"]"));
    CHECK(has(&parts[1], "\"exp\":70"));
    CHECK(!has(&parts[1], "\"cnf\""));
}

/* A JWS ES256 signature (R || S) over msg, checked as DER */
static bool es256_verifies(EVP_PKEY *pk, const gds_buf *rs, const uint8_t *msg, size_t len) {
    if(rs->len != 64)
        return false;
    ECDSA_SIG *es = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(rs->data, 32, NULL), *s = BN_bin2bn(rs->data + 32, 32, NULL);
    unsigned char *sd = NULL;
    int sdl = -1;
    if(es && r && s && ECDSA_SIG_set0(es, r, s) == 1)
        sdl = i2d_ECDSA_SIG(es, &sd);
    else {
        BN_free(r);
        BN_free(s);
    }
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    bool ok = sdl > 0 && mc && EVP_DigestVerifyInit(mc, NULL, EVP_sha256(), NULL, pk) == 1 &&
              EVP_DigestVerify(mc, sd, (size_t)sdl, msg, len) == 1;
    EVP_MD_CTX_free(mc);
    OPENSSL_free(sd);
    ECDSA_SIG_free(es);
    return ok;
}

static void test_jwt_es256(void) {
    EVP_PKEY *pk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    unsigned char *der = NULL;
    int dl = pk ? i2d_PrivateKey(pk, &der) : -1;
    gds_buf kd = {der, dl > 0 ? (size_t)dl : 0};
    gds_jwt_key *k = NULL;
    const char *alg = NULL;
    if(CHECK(dl > 0) && CHECK(gds_jwt_key_new(&kd, &k, &alg) == GDS_OK) &&
       CHECK(strcmp(alg, "ES256") == 0)) {
        uint8_t x5t[GDS_JWT_THUMBPRINT] = {1};
        const char *roles[] = {"Operator", "a\"b\\c\n"};
        gds_jwt_claims c = {"urn:iss", "user", "urn:aud", "jti-1", 10, 10, 70, roles, 2, NULL};
        gds_buf t = {0}, parts[3] = {{0}, {0}, {0}};
        size_t sl = 0;
        if(CHECK(gds_jwt_make(alg, x5t, &c, gds_jwt_key_sign, k, &t) == GDS_OK) &&
           CHECK(jwt_split((const char *)t.data, t.len, parts, &sl))) {
            check_es256_parts(parts);
            /* R || S, 64 bytes, verifies once turned back into DER */
            CHECK(es256_verifies(pk, &parts[2], t.data, sl));
        }
        /* exp must follow nbf; no empty subject */
        c.exp = c.nbf;
        gds_buf t2 = {0};
        CHECK(gds_jwt_make(alg, x5t, &c, gds_jwt_key_sign, k, &t2) == GDS_EINVAL);
        c.exp = 70;
        c.sub = "";
        CHECK(gds_jwt_make(alg, x5t, &c, gds_jwt_key_sign, k, &t2) == GDS_EINVAL);
        for(size_t i = 0; i < 3; i++)
            gds_buf_free(&parts[i]);
        gds_buf_free(&t);
    }
    gds_jwt_key_free(k);
    OPENSSL_clear_free(der, kd.len);
    EVP_PKEY_free(pk);
}

/* ---- certificates ---- */

static bool make_cert(const char *cn, const char *uri, pair *p) {
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING((char *)(uintptr_t)uri), UA_STRING_STATIC("DNS:localhost")};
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

/* A client over SignAndEncrypt, not connected */
static UA_Client *new_client(fixture *f, const pair *app, const char *appUri) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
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
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(appUri);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

static UA_Client *connect_as(fixture *f, const pair *app, const char *appUri, bool user) {
    UA_Client *c = new_client(f, app, appUri);
    if(!c)
        return NULL;
    UA_StatusCode r = user ? UA_Client_connectUsername(c, f->url, "pw", PASSWORD)
                           : UA_Client_connect(c, f->url);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "connect: %s\n", UA_StatusCode_name(r));
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

static void drop(UA_Client *c) {
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

static UA_NodeId service(const fixture *f) {
    return UA_NODEID_STRING(f->ns, "AuthorizationServices.OpenGDS");
}

static UA_StatusCode call(fixture *f, UA_Client *c, UA_UInt32 m, size_t nIn, UA_Variant *in,
                          size_t *nOut, UA_Variant **out) {
    *nOut = 0;
    *out = NULL;
    return UA_Client_call(c, service(f), UA_NODEID_NUMERIC(f->ns, m), nIn, in, nOut, out);
}

static UA_StatusCode start(fixture *f, UA_Client *c, const char *res, const char *policy,
                           const UA_ByteString *rdata, UA_Guid *id, UA_ByteString *sd) {
    UA_String r = UA_STRING((char *)(uintptr_t)res), p = UA_STRING((char *)(uintptr_t)policy);
    UA_ByteString none = UA_BYTESTRING_NULL;
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], &r, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &p, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], (void *)(uintptr_t)(rdata ? rdata : &none),
                         &UA_TYPES[UA_TYPES_BYTESTRING]);
    size_t n = 0;
    UA_Variant *out = NULL;
    UA_StatusCode st = call(f, c, ID_START, 3, in, &n, &out);
    if(st == UA_STATUSCODE_GOOD && n == 2) {
        *id = *(UA_Guid *)out[1].data;
        if(sd)
            st = UA_ByteString_copy(out[0].data, sd);
    }
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return st;
}

typedef struct {
    UA_String access, refresh;
    UA_DateTime accessExp, refreshExp;
} tokens;

static void tokens_clear(tokens *t) {
    UA_String_clear(&t->access);
    UA_String_clear(&t->refresh);
}

static UA_StatusCode take_tokens(UA_StatusCode st, UA_Variant *out, size_t n, tokens *t) {
    memset(t, 0, sizeof(*t));
    if(st == UA_STATUSCODE_GOOD && n == 4) {
        st = UA_String_copy(out[0].data, &t->access);
        t->accessExp = *(UA_DateTime *)out[1].data;
        if(st == UA_STATUSCODE_GOOD)
            st = UA_String_copy(out[2].data, &t->refresh);
        t->refreshExp = *(UA_DateTime *)out[3].data;
    }
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return st;
}

static UA_StatusCode finish(fixture *f, UA_Client *c, const UA_Guid *id, const UA_String *roles,
                            size_t nRoles, void *token, const UA_DataType *type,
                            const UA_SignatureData *sig, tokens *t) {
    UA_ExtensionObject eo;
    UA_AnonymousIdentityToken anon;
    UA_AnonymousIdentityToken_init(&anon);
    anon.policyId = UA_STRING("opengds-session");
    if(!token) {
        token = &anon;
        type = &UA_TYPES[UA_TYPES_ANONYMOUSIDENTITYTOKEN];
    }
    UA_ExtensionObject_setValue(&eo, token, type);
    UA_SignatureData none;
    UA_SignatureData_init(&none);
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)id, &UA_TYPES[UA_TYPES_GUID]);
    UA_Variant_setArray(&in[1], nRoles ? (void *)(uintptr_t)roles : UA_EMPTY_ARRAY_SENTINEL,
                        nRoles, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    UA_Variant_setScalar(&in[3], (void *)(uintptr_t)(sig ? sig : &none),
                         &UA_TYPES[UA_TYPES_SIGNATUREDATA]);
    size_t n = 0;
    UA_Variant *out = NULL;
    UA_StatusCode st = call(f, c, ID_FINISH, 4, in, &n, &out);
    return take_tokens(st, out, n, t);
}

static UA_StatusCode refresh(fixture *f, UA_Client *c, const char *res, const UA_String *cur,
                             tokens *t) {
    UA_String r = UA_STRING((char *)(uintptr_t)res);
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &r, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)cur, &UA_TYPES[UA_TYPES_STRING]);
    size_t n = 0;
    UA_Variant *out = NULL;
    UA_StatusCode st = call(f, c, ID_REFRESH, 2, in, &n, &out);
    return take_tokens(st, out, n, t);
}

/* The token verifies with the ServiceCertificate and carries these claims. */
/* The RS256 token's header and claims */
static bool claims_ok(const gds_buf parts[3], const char *sub, const char *roles,
                      const pair *client) {
    char want[512];
    uint8_t ct[32];
    gds_buf cnf = {0};
    bool ok = CHECK(has(&parts[0], "\"alg\":\"RS256\"")) &&
              CHECK(has(&parts[1], "\"iss\":\"" TEST_URI "/AuthorizationService\"")) &&
              CHECK(has(&parts[1], "\"aud\":\"" RESOURCE "\""));
    (void)snprintf(want, sizeof(want), "\"sub\":\"%s\"", sub);
    ok = ok && CHECK(has(&parts[1], want));
    (void)snprintf(want, sizeof(want), "\"roles\":[%s]", roles);
    ok = ok && CHECK(has(&parts[1], want));
    ok = ok && CHECK(thumb(&client->cert, ct)) && CHECK(gds_b64url(ct, 32, &cnf) == GDS_OK);
    (void)snprintf(want, sizeof(want), "\"cnf\":{\"x5t#S256\":\"%s\"}",
                   cnf.data ? (const char *)cnf.data : "");
    ok = ok && CHECK(has(&parts[1], want));
    gds_buf_free(&cnf);
    return ok;
}

static bool token_ok(fixture *f, const UA_String *tok, const char *sub, const char *roles,
                     const pair *client) {
    if(tok->length == 0 || !tok->data) {
        CHECK(tok->length > 0 && tok->data); /* reports the empty token */
        return false;
    }
    gds_buf parts[3] = {{0}, {0}, {0}};
    size_t sl = 0;
    char *s = malloc(tok->length + 1);
    if(!s)
        return false;
    memcpy(s, tok->data, tok->length);
    s[tok->length] = 0;
    bool ok = CHECK(jwt_split(s, tok->length, parts, &sl)) &&
              CHECK(verify_rs256(&f->svc.cert, s, sl, &parts[2])) &&
              claims_ok(parts, sub, roles, client);
    for(size_t i = 0; i < 3; i++)
        gds_buf_free(&parts[i]);
    free(s);
    return ok;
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

static size_t audit_rows(gds_store *st);

static void test_description(fixture *f, UA_Client *c) {
    size_t n = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, service(f),
                                     UA_NODEID_NUMERIC(f->ns, UA_GDSID_AUTHORIZATIONSERVICETYPE_GETSERVICEDESCRIPTION),
                                     0, NULL, &n, &out);
    if(CHECK_EQ_INT(r, UA_STATUSCODE_GOOD) && CHECK_EQ_INT(n, 3)) {
        UA_String uri = UA_STRING(TEST_URI "/AuthorizationService");
        CHECK(UA_String_equal(out[0].data, &uri));
        CHECK(UA_ByteString_equal(out[1].data, &f->svc.cert));
        CHECK_EQ_INT(out[2].arrayLength, 3); /* session, username, x509 */
    }
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
}

static void test_refusals(fixture *f, UA_Client *user, UA_Client *stranger) {
    UA_Guid id;
    CHECK_EQ_INT(start(f, user, "urn:opengds:test:authz:nowhere", "opengds-session", NULL, &id, NULL),
                 UA_STATUSCODE_BADNOTFOUND);
    /* a Client application is no Resource */
    CHECK_EQ_INT(start(f, user, CLIENTONLY, "opengds-session", NULL, &id, NULL),
                 UA_STATUSCODE_BADNOTFOUND);
    CHECK_EQ_INT(start(f, user, RESOURCE, "no-such-policy", NULL, &id, NULL),
                 UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    /* Table 149: RequestorData only with the Certificate policy */
    UA_ByteString junk = UA_BYTESTRING("not used");
    CHECK_EQ_INT(start(f, user, RESOURCE, "opengds-session", &junk, &id, NULL),
                 UA_STATUSCODE_BADNONCEINVALID);
    CHECK_EQ_INT(start(f, user, RESOURCE, "opengds-x509", &junk, &id, NULL),
                 UA_STATUSCODE_BADNONCEINVALID);
    /* AccessTokenRequestor: a certificate the GDS CA did not issue */
    CHECK_EQ_INT(start(f, stranger, RESOURCE, "opengds-session", NULL, &id, NULL),
                 UA_STATUSCODE_BADUSERACCESSDENIED);
    tokens t;
    UA_Guid unknown = UA_Guid_random();
    CHECK_EQ_INT(finish(f, user, &unknown, NULL, 0, NULL, NULL, NULL, &t),
                 UA_STATUSCODE_BADNOTFOUND);
    UA_String bogus = UA_STRING("not-a-refresh-token");
    CHECK_EQ_INT(refresh(f, user, RESOURCE, &bogus, &t), UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    CHECK_EQ_INT(refresh(f, user, "urn:opengds:test:authz:nowhere", &bogus, &t),
                 UA_STATUSCODE_BADNOTFOUND);
}

/* Implicit (§9.3): the Session's user and Roles. */
static void test_session_policy(fixture *f, UA_Client *user, UA_Client *other) {
    size_t before = audit_rows(f->store);
    UA_Guid id;
    tokens t;
    if(CHECK_EQ_INT(start(f, user, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD)) {
        /* another Session cannot finish it (§9.6.6) */
        CHECK_EQ_INT(finish(f, other, &id, NULL, 0, NULL, NULL, NULL, &t), UA_STATUSCODE_BADNOTFOUND);
        if(CHECK_EQ_INT(finish(f, user, &id, NULL, 0, NULL, NULL, NULL, &t), UA_STATUSCODE_GOOD)) {
            token_ok(f, &t.access, "pw", "\"Operator\",\"Engineer\"", &f->app);
            UA_DateTime now = UA_DateTime_now();
            CHECK(t.accessExp > now + 3500 * UA_DATETIME_SEC && t.accessExp < now + 3700 * UA_DATETIME_SEC);
            CHECK(t.refresh.length > 0 && t.refreshExp > t.accessExp);
            /* RefreshToken (§9.6.8): a new pair, the old RefreshToken is spent */
            tokens t2, t3;
            if(CHECK_EQ_INT(refresh(f, user, RESOURCE, &t.refresh, &t2), UA_STATUSCODE_GOOD)) {
                token_ok(f, &t2.access, "pw", "\"Operator\",\"Engineer\"", &f->app);
                CHECK(!UA_String_equal(&t2.refresh, &t.refresh));
                CHECK_EQ_INT(refresh(f, user, RESOURCE, &t.refresh, &t3),
                             UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
                /* only for the client certificate that received it */
                CHECK_EQ_INT(refresh(f, other, RESOURCE, &t2.refresh, &t3),
                             UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
            }
            tokens_clear(&t2);
            tokens_clear(&t3);
        }
        tokens_clear(&t);
        /* the request is single use */
        CHECK_EQ_INT(finish(f, user, &id, NULL, 0, NULL, NULL, NULL, &t), UA_STATUSCODE_BADNOTFOUND);
    }
    /* RequestedRoles narrow the token; Roles not held are refused */
    UA_String op = UA_STRING("Operator"), sa = UA_STRING("SecurityAdmin"), no = UA_STRING("NoSuchRole");
    if(CHECK_EQ_INT(start(f, user, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(finish(f, user, &id, &op, 1, NULL, NULL, NULL, &t), UA_STATUSCODE_GOOD))
        token_ok(f, &t.access, "pw", "\"Operator\"", &f->app);
    tokens_clear(&t);
    if(CHECK_EQ_INT(start(f, user, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, user, &id, &sa, 1, NULL, NULL, NULL, &t), UA_STATUSCODE_BADUSERACCESSDENIED);
    if(CHECK_EQ_INT(start(f, user, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, user, &id, &no, 1, NULL, NULL, NULL, &t), UA_STATUSCODE_BADINVALIDARGUMENT);
    /* a Session without a user: the client application is the subject */
    if(CHECK_EQ_INT(start(f, other, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(finish(f, other, &id, NULL, 0, NULL, NULL, NULL, &t), UA_STATUSCODE_GOOD))
        token_ok(f, &t.access, CLIENT2_URI, "", &f->app2);
    tokens_clear(&t);
    /* AccessTokenRequested for each Finish that named a live request (5),
     * AccessTokenIssued for each token (4) */
    CHECK_EQ_INT(audit_rows(f->store), before + 9);
}

/* Explicit (§9.4) with a UserName token; then the lockout. */
static void test_username_policy(fixture *f, UA_Client *c) {
    UA_Guid id;
    tokens t;
    UA_UserNameIdentityToken u;
    UA_UserNameIdentityToken_init(&u);
    u.policyId = UA_STRING("opengds-username");
    u.userName = UA_STRING("pw");
    u.password = UA_BYTESTRING(PASSWORD);
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-username", NULL, &id, NULL), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, &t),
                    UA_STATUSCODE_GOOD))
        token_ok(f, &t.access, "pw", "\"Operator\",\"Engineer\"", &f->app2);
    tokens_clear(&t);
    /* a token of another policy */
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-username", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, c, &id, NULL, 0, NULL, NULL, NULL, &t), UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    /* three more: four failures */
    u.password = UA_BYTESTRING("wrong");
    for(int i = 0; i < 3; i++)
        if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-username", NULL, &id, NULL), UA_STATUSCODE_GOOD))
            CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, &t),
                         UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    /* the implicit policy has no credentials: its success does not clear
     * the count, and what it refuses does not add to it */
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, c, &id, NULL, 0, NULL, NULL, NULL, &t), UA_STATUSCODE_GOOD);
    tokens_clear(&t);
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-session", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, &t),
                     UA_STATUSCODE_BADIDENTITYTOKENINVALID);
    /* the fifth failure locks the certificate out: the right password too,
     * here and at ActivateSession */
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-username", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, &t),
                     UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    u.password = UA_BYTESTRING(PASSWORD);
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-username", NULL, &id, NULL), UA_STATUSCODE_GOOD))
        CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, &t),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK(connect_as(f, &f->app2, CLIENT2_URI, true) == NULL);
}

static UA_StatusCode password_token(fixture *f, UA_Client *c, const char *name,
                                    const char *password) {
    UA_UserNameIdentityToken u;
    UA_UserNameIdentityToken_init(&u);
    u.policyId = UA_STRING("opengds-username");
    u.userName = UA_STRING((char *)(uintptr_t)name);
    u.password = UA_BYTESTRING((char *)(uintptr_t)password);
    UA_Guid id;
    tokens t;
    UA_StatusCode r = start(f, c, RESOURCE, "opengds-username", NULL, &id, NULL);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    r = finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, &t);
    tokens_clear(&t);
    return r;
}

/* A success forgets the failures of its own user name only: guesses at
 * another one stay counted. */
static void test_two_users(fixture *f, UA_Client *c) {
    for(int i = 0; i < 4; i++)
        CHECK_EQ_INT(password_token(f, c, "other", "wrong"), UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    CHECK_EQ_INT(password_token(f, c, "pw", PASSWORD), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(password_token(f, c, "other", "wrong"), UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    CHECK_EQ_INT(password_token(f, c, "pw", PASSWORD), UA_STATUSCODE_BADUSERACCESSDENIED);
}

/* Certificate policy: RSA-SHA256 over the GDS certificate || ServiceData. */
static bool sign_x509(fixture *f, const UA_ByteString *key, const UA_ByteString *sd,
                      UA_SignatureData *sig) {
    const unsigned char *p = key->data;
    EVP_PKEY *pk = d2i_AutoPrivateKey(NULL, &p, (long)key->length);
    size_t n = f->own.cert.length + sd->length, sl = 0;
    unsigned char *data = malloc(n);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    bool ok = false;
    if(pk && data && mc) {
        memcpy(data, f->own.cert.data, f->own.cert.length);
        memcpy(data + f->own.cert.length, sd->data, sd->length);
        ok = EVP_DigestSignInit(mc, NULL, EVP_sha256(), NULL, pk) == 1 &&
             EVP_DigestSign(mc, NULL, &sl, data, n) == 1 &&
             UA_ByteString_allocBuffer(&sig->signature, sl) == UA_STATUSCODE_GOOD &&
             EVP_DigestSign(mc, sig->signature.data, &sl, data, n) == 1;
        sig->signature.length = sl;
        sig->algorithm = UA_STRING_ALLOC("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
    }
    EVP_MD_CTX_free(mc);
    free(data);
    EVP_PKEY_free(pk);
    return ok;
}

static void test_x509_policy(fixture *f, UA_Client *c) {
    uint8_t nonce[32];
    memset(nonce, 7, sizeof(nonce));
    UA_ByteString rd = {sizeof(nonce), nonce}, sd = UA_BYTESTRING_NULL;
    UA_Guid id;
    tokens t;
    UA_X509IdentityToken x;
    UA_X509IdentityToken_init(&x);
    x.policyId = UA_STRING("opengds-x509");
    x.certificateData = f->admin.cert;
    UA_SignatureData sig;
    UA_SignatureData_init(&sig);
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-x509", &rd, &id, &sd), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(sd.length, 32) && CHECK(sign_x509(f, &f->admin.key, &sd, &sig)) &&
       CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &x, &UA_TYPES[UA_TYPES_X509IDENTITYTOKEN], &sig, &t),
                    UA_STATUSCODE_GOOD))
        token_ok(f, &t.access, "admin", "\"SecurityAdmin\"", &f->app);
    tokens_clear(&t);
    UA_SignatureData_clear(&sig);
    UA_ByteString_clear(&sd);
    /* signed with another key */
    if(CHECK_EQ_INT(start(f, c, RESOURCE, "opengds-x509", &rd, &id, &sd), UA_STATUSCODE_GOOD) &&
       CHECK(sign_x509(f, &f->stranger.key, &sd, &sig)))
        CHECK_EQ_INT(finish(f, c, &id, NULL, 0, &x, &UA_TYPES[UA_TYPES_X509IDENTITYTOKEN], &sig, &t),
                     UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    UA_SignatureData_clear(&sig);
    UA_ByteString_clear(&sd);
}

static bool count_row(void *ctx, const gds_audit_row *row) {
    (void)row;
    (*(size_t *)ctx)++;
    return true;
}

static size_t audit_rows(gds_store *st) {
    size_t n = 0;
    CHECK(gds_store_audit_scan(st, 0, count_row, &n) == GDS_OK);
    return n;
}

static void serve(fixture *f, gds_server *s, UA_UInt16 port) {
    running = true;
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, s) == 0))
        return;
    (void)snprintf(f->url, sizeof(f->url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    CHECK(wait_listening(port));
    UA_Client *user = connect_as(f, &f->app, CLIENT_URI, true);
    UA_Client *other = connect_as(f, &f->app2, CLIENT2_URI, false);
    UA_Client *stranger = connect_as(f, &f->stranger, "urn:opengds:test:authz:stranger", true);
    /* an application with no failed sign-in yet */
    UA_Client *fresh = connect_as(f, &f->app3, CLIENT3_URI, false);
    if(CHECK(user && other && stranger && fresh) &&
       CHECK(UA_Client_getNamespaceIndex(user, UA_STRING("http://opcfoundation.org/UA/GDS/"), &f->ns) ==
             UA_STATUSCODE_GOOD)) {
        test_description(f, user);
        test_refusals(f, user, stranger);
        test_session_policy(f, user, other);
        test_x509_policy(f, user);
        test_username_policy(f, other);
        test_two_users(f, fresh);
    }
    drop(user);
    drop(other);
    drop(stranger);
    drop(fresh);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
}

static bool write_file(const char *path, const char *text) {
    return CHECK(gds_file_write_atomic(path, text, strlen(text), 0600) == GDS_OK);
}

static void test_served(fixture *f, const char *dir) {
    static gds_users users;
    char path[1024], pki[1024], certs[1024], text[1024], hash[256], tp[65];
    uint8_t md[32];
    UA_Guid rid;
    if(!CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK) ||
       !CHECK(thumb(&f->admin.cert, md)) || !CHECK(gds_hex(md, 32, tp, sizeof(tp)) == GDS_OK))
        return;
    (void)snprintf(text, sizeof(text), "pw Operator,Engineer %s\nadmin SecurityAdmin x509-sha256:%s\n",
                   hash, tp);
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) || !write_file(path, text) ||
       !CHECK(gds_users_load(path, &users) == GDS_OK) ||
       !CHECK(gds_path(pki, sizeof(pki), "%s/pki", dir) == GDS_OK) ||
       !CHECK(gds_path(certs, sizeof(certs), "%s/UserTokenCerts/trusted/certs", pki) == GDS_OK) ||
       !CHECK(gds_mkdirs(certs, 0700) == GDS_OK) ||
       !CHECK(gds_path(path, sizeof(path), "%s/admin.der", certs) == GDS_OK) ||
       !CHECK(gds_file_write_atomic(path, f->admin.cert.data, f->admin.cert.length, 0600) == GDS_OK) ||
       !CHECK(insert_app(f->store, RESOURCE, UA_APPLICATIONTYPE_SERVER, &rid)) ||
       !CHECK(insert_app(f->store, CLIENTONLY, UA_APPLICATIONTYPE_CLIENT, &rid)))
        return;

    const char *alg = NULL;
    gds_jwt_key *k = NULL;
    gds_buf kd = {f->svc.key.data, f->svc.key.length};
    if(!CHECK(gds_jwt_key_new(&kd, &k, &alg) == GDS_OK))
        return;
    gds_authz_config az;
    memset(&az, 0, sizeof(az));
    az.serviceCertificate = (gds_buf){f->svc.cert.data, f->svc.cert.length};
    az.sign = gds_jwt_key_sign;
    az.signCtx = k;
    az.alg = alg;
    az.accessLifetime = 3600;
    az.refreshLifetime = 86400;
    UA_UInt16 port = (UA_UInt16)(30000 + getpid() % 1000);
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS AuthorizationService test";
    cfg.ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg.ownKey = (gds_buf){f->own.key.data, f->own.key.length};
    cfg.userPkiDir = pki;
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    cfg.authz = &az;
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK))
        serve(f, s, port);
    gds_server_delete(s);
    gds_jwt_key_free(k);
}

/* ---- Roles of every identity, audit events, SupportedRoles ---- */

typedef struct {
    gds_server *s;
    pthread_t loop;
    UA_UInt16 port;
    bool up;
} bench;

static UA_UInt16 test_port(void) {
    return (UA_UInt16)(30000 + getpid() % 1000);
}

static void base_config(fixture *f, gds_server_config *cfg, const gds_users *users,
                        const gds_authz_config *az) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->port = test_port();
    cfg->loopbackOnly = true;
    cfg->applicationUri = TEST_URI;
    cfg->productUri = "urn:opengds:test";
    cfg->applicationName = "OpenGDS AuthorizationService test";
    cfg->ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg->ownKey = (gds_buf){f->own.key.data, f->own.key.length};
    cfg->store = f->store;
    cfg->ca = f->ca;
    cfg->users = users;
    cfg->approval = GDS_APPROVE_ALL;
    cfg->authz = az;
}

static bool run_bench(fixture *f, bench *b) {
    running = true;
    (void)snprintf(f->url, sizeof(f->url), "opc.tcp://127.0.0.1:%u", (unsigned)test_port());
    b->up = CHECK(pthread_create(&b->loop, NULL, loop_main, b->s) == 0) &&
            CHECK(wait_listening(test_port()));
    return b->up;
}

static void stop_bench(bench *b) {
    if(b->up) {
        (void)UA_Server_addTimedCallback(gds_server_ua(b->s), stop_cb, &running,
                                         UA_DateTime_nowMonotonic(), NULL);
        (void)pthread_join(b->loop, NULL);
    }
    gds_server_delete(b->s);
    b->s = NULL;
    b->up = false;
}

static UA_Client *connect_named(fixture *f, const pair *app, const char *appUri,
                                const char *name) {
    UA_Client *c = connect_as(f, app, appUri, false);
    if(!c)
        return NULL;
    /* the same channel, now with a user */
    (void)UA_Client_disconnect(c);
    UA_StatusCode r = UA_Client_connectUsername(c, f->url, name, PASSWORD);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "connect: %s\n", UA_StatusCode_name(r));
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

static UA_StatusCode session_token(fixture *f, UA_Client *c, tokens *t) {
    UA_Guid id;
    memset(t, 0, sizeof(*t));
    UA_StatusCode r = start(f, c, RESOURCE, "opengds-session", NULL, &id, NULL);
    return r == UA_STATUSCODE_GOOD ? finish(f, c, &id, NULL, 0, NULL, NULL, NULL, t) : r;
}

static UA_StatusCode name_token_for(fixture *f, UA_Client *c, const char *res, const char *name,
                                    tokens *t) {
    UA_UserNameIdentityToken u;
    UA_UserNameIdentityToken_init(&u);
    u.policyId = UA_STRING("opengds-username");
    u.userName = UA_STRING((char *)(uintptr_t)name);
    u.password = UA_BYTESTRING(PASSWORD);
    UA_Guid id;
    memset(t, 0, sizeof(*t));
    UA_StatusCode r = start(f, c, res, "opengds-username", NULL, &id, NULL);
    return r == UA_STATUSCODE_GOOD
               ? finish(f, c, &id, NULL, 0, &u, &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN], NULL, t)
               : r;
}

static UA_StatusCode name_token(fixture *f, UA_Client *c, const char *name, tokens *t) {
    return name_token_for(f, c, RESOURCE, name, t);
}

static UA_StatusCode cert_token(fixture *f, UA_Client *c, const pair *user, tokens *t) {
    uint8_t nonce[32];
    memset(nonce, 9, sizeof(nonce));
    UA_ByteString rd = {sizeof(nonce), nonce}, sd = UA_BYTESTRING_NULL;
    UA_X509IdentityToken x;
    UA_X509IdentityToken_init(&x);
    x.policyId = UA_STRING("opengds-x509");
    x.certificateData = user->cert;
    UA_SignatureData sig;
    UA_SignatureData_init(&sig);
    UA_Guid id;
    memset(t, 0, sizeof(*t));
    UA_StatusCode r = start(f, c, RESOURCE, "opengds-x509", &rd, &id, &sd);
    if(r == UA_STATUSCODE_GOOD && CHECK(sign_x509(f, &user->key, &sd, &sig)))
        r = finish(f, c, &id, NULL, 0, &x, &UA_TYPES[UA_TYPES_X509IDENTITYTOKEN], &sig, t);
    UA_SignatureData_clear(&sig);
    UA_ByteString_clear(&sd);
    return r;
}

/* No RefreshToken: as with refreshLifetime 0 */
static void check_no_refresh(const tokens *t) {
    CHECK_EQ_INT(t->refresh.length, 0);
    CHECK_EQ_INT(t->refreshExp, 0);
}

/* Refresh t once; the new token carries these Roles. */
static void check_refresh(fixture *f, UA_Client *c, tokens *t, const char *sub,
                          const char *roles, const pair *client) {
    tokens n;
    if(CHECK(t->refresh.length > 0) &&
       CHECK_EQ_INT(refresh(f, c, RESOURCE, &t->refresh, &n), UA_STATUSCODE_GOOD)) {
        token_ok(f, &n.access, sub, roles, client);
        tokens_clear(t);
        *t = n;
    }
}

static bool add_endpoint_rule(fixture *f, const char *role, const char *url) {
    gds_role_rule r;
    memset(&r, 0, sizeof(r));
    (void)snprintf(r.role, sizeof(r.role), "%s", role);
    r.kind = GDS_RULE_ENDPOINT;
    (void)snprintf(r.criteria, sizeof(r.criteria), "%s", url);
    return CHECK(gds_store_rule_add(f->store, &r) == GDS_OK);
}

/* The entries of a store, for check_stored: nobody has these two Roles */
static bool add_stored_endpoints(fixture *f) {
    char spelled[80], withPath[80];
    (void)snprintf(spelled, sizeof(spelled), "OPC.TCP://127.0.0.1:%u/", (unsigned)test_port());
    (void)snprintf(withPath, sizeof(withPath), "opc.tcp://127.0.0.1:%u/x", (unsigned)test_port());
    return add_endpoint_rule(f, "SecurityKeyServerPush", spelled) &&
           add_endpoint_rule(f, "SecurityKeyServerAccess", withPath);
}

static bool add_rule(fixture *f, const char *role, UA_IdentityCriteriaType type,
                     const char *criteria) {
    gds_role_rule r;
    memset(&r, 0, sizeof(r));
    (void)snprintf(r.role, sizeof(r.role), "%s", role);
    r.kind = GDS_RULE_IDENTITY;
    r.criteriaType = (int32_t)type;
    (void)snprintf(r.criteria, sizeof(r.criteria), "%s", criteria);
    return CHECK(gds_store_rule_add(f->store, &r) == GDS_OK);
}

static UA_StatusCode role_call(UA_Client *admin, UA_UInt32 role, UA_UInt32 method, void *arg,
                               const UA_DataType *type) {
    UA_Variant in;
    UA_Variant_setScalar(&in, arg, type);
    size_t n = 0;
    UA_Variant *out = NULL;
    UA_StatusCode st = UA_Client_call(admin, UA_NODEID_NUMERIC(0, role),
                                      UA_NODEID_NUMERIC(0, method), 1, &in, &n, &out);
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return st;
}

static UA_StatusCode remove_rule(UA_Client *admin, UA_UInt32 role, UA_UInt32 method,
                                 UA_IdentityCriteriaType type, const char *criteria) {
    UA_IdentityMappingRuleType r;
    UA_IdentityMappingRuleType_init(&r);
    r.criteriaType = type;
    r.criteria = UA_STRING((char *)(uintptr_t)criteria);
    return role_call(admin, role, method, &r, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
}

/* The AuthorizationService's events after the first `from` rows */
typedef struct {
    int64_t from;
    size_t requested, issued;
    bool requestedStatus;
    char requestedUser[512], issuedUser[512]; /* "(null)": a null String */
    char requestedMsg[1024], issuedMsg[1024];
} events;

static void copy_text(char *dst, size_t cap, const UA_String *v) {
    (void)snprintf(dst, cap, "%.*s", v->data ? (int)v->length : 6,
                   v->data ? (const char *)v->data : "(null)");
}

static bool event_row(void *ctx, const gds_audit_row *row) {
    events *e = ctx;
    UA_ByteString body = {row->body.len, row->body.data};
    UA_Variant v;
    if(!CHECK(UA_decodeBinary(&body, &v, &UA_TYPES[UA_TYPES_VARIANT], NULL) ==
              UA_STATUSCODE_GOOD))
        return false;
    if(row->seq > e->from && CHECK(v.arrayLength > 6)) {
        const UA_Variant *i = v.data;
        const UA_ExpandedNodeId *type = i[0].data;
        UA_UInt32 id = type->nodeId.identifier.numeric;
        if(id == 111) {
            e->requested++;
            e->requestedStatus = *(const UA_Boolean *)i[4].data;
            copy_text(e->requestedUser, sizeof(e->requestedUser), i[6].data);
            copy_text(e->requestedMsg, sizeof(e->requestedMsg), i[3].data);
        } else if(id == UA_GDSID_ACCESSTOKENISSUEDAUDITEVENTTYPE) {
            e->issued++;
            copy_text(e->issuedUser, sizeof(e->issuedUser), i[6].data);
            copy_text(e->issuedMsg, sizeof(e->issuedMsg), i[3].data);
        }
    }
    UA_Variant_clear(&v);
    return true;
}

static events events_after(fixture *f, size_t from) {
    events e;
    memset(&e, 0, sizeof(e));
    e.from = (int64_t)from;
    CHECK(gds_store_audit_scan(f->store, 1, event_row, &e) == GDS_OK);
    return e;
}

/* The service key, which can be made to fail */
typedef struct {
    gds_jwt_key *key;
    bool fail;
} test_signer;

static gds_status test_sign(void *ctx, const uint8_t *data, size_t len, gds_buf *sig) {
    test_signer *t = ctx;
    if(__atomic_load_n(&t->fail, __ATOMIC_ACQUIRE))
        return GDS_EIO;
    return gds_jwt_key_sign(t->key, data, len, sig);
}

/* A token carries the Roles of a Session of the same identity; only the
 * application and users of the users file get a RefreshToken. */
static void test_roles(fixture *f, UA_Client *app, UA_Client *app2, UA_Client *managed,
                       UA_Client *admin) {
    tokens t;
    /* a managed user: Roles only from rules, as its Session */
    if(CHECK_EQ_INT(name_token(f, app, "mara", &t), UA_STATUSCODE_GOOD)) {
        token_ok(f, &t.access, "mara", "\"Observer\"", &f->app);
        check_no_refresh(&t);
    }
    tokens_clear(&t);
    if(CHECK_EQ_INT(session_token(f, managed, &t), UA_STATUSCODE_GOOD)) {
        token_ok(f, &t.access, "mara", "\"Observer\"", &f->app3);
        check_no_refresh(&t);
    }
    tokens_clear(&t);
    /* a user certificate that only a rule names */
    char sub[64] = "x509:", hex[41];
    uint8_t sha1[20];
    unsigned n = 0;
    if(CHECK(EVP_Digest(f->ruled.cert.data, f->ruled.cert.length, sha1, &n, EVP_sha1(), NULL) == 1) &&
       CHECK(gds_hex(sha1, sizeof(sha1), hex, sizeof(hex)) == GDS_OK) &&
       CHECK_EQ_INT(cert_token(f, app, &f->ruled, &t), UA_STATUSCODE_GOOD)) {
        (void)snprintf(sub, sizeof(sub), "x509:%s", hex);
        token_ok(f, &t.access, sub, "\"Supervisor\"", &f->app);
        check_no_refresh(&t);
        tokens_clear(&t);
    }
    /* a users-file user: the rule's Role too, and it stays at a refresh
     * until the rule is gone */
    tokens file;
    if(CHECK_EQ_INT(name_token(f, app, "pw", &file), UA_STATUSCODE_GOOD)) {
        token_ok(f, &file.access, "pw", "\"Observer\",\"Operator\",\"Engineer\"", &f->app);
        check_refresh(f, app, &file, "pw", "\"Observer\",\"Operator\",\"Engineer\"", &f->app);
    }
    /* an application: the Roles its Application rule gives, none without */
    tokens own;
    if(CHECK_EQ_INT(session_token(f, app2, &own), UA_STATUSCODE_GOOD)) {
        token_ok(f, &own.access, CLIENT2_URI, "\"ConfigureAdmin\"", &f->app2);
        check_refresh(f, app2, &own, CLIENT2_URI, "\"ConfigureAdmin\"", &f->app2);
    }
    if(CHECK_EQ_INT(session_token(f, app, &t), UA_STATUSCODE_GOOD)) {
        token_ok(f, &t.access, CLIENT_URI, "", &f->app);
        check_refresh(f, app, &t, CLIENT_URI, "", &f->app);
    }
    tokens_clear(&t);
    CHECK_EQ_INT(remove_rule(admin, UA_NS0ID_WELLKNOWNROLE_OBSERVER,
                             UA_NS0ID_WELLKNOWNROLE_OBSERVER_REMOVEIDENTITY,
                             UA_IDENTITYCRITERIATYPE_USERNAME, "pw"), UA_STATUSCODE_GOOD);
    check_refresh(f, app, &file, "pw", "\"Operator\",\"Engineer\"", &f->app);
    CHECK_EQ_INT(remove_rule(admin, UA_NS0ID_WELLKNOWNROLE_CONFIGUREADMIN,
                             UA_NS0ID_WELLKNOWNROLE_CONFIGUREADMIN_REMOVEIDENTITY,
                             UA_IDENTITYCRITERIATYPE_APPLICATION, CLIENT2_URI), UA_STATUSCODE_GOOD);
    check_refresh(f, app2, &own, CLIENT2_URI, "", &f->app2);
    tokens_clear(&file);
    tokens_clear(&own);
}

/* AddEndpoint or RemoveEndpoint of the Role, with a mode and a policy */
static UA_StatusCode endpoint_call(UA_Client *admin, UA_UInt32 role, UA_UInt32 method,
                                   const char *url, UA_MessageSecurityMode mode,
                                   const char *policy) {
    UA_EndpointType e;
    UA_EndpointType_init(&e);
    e.endpointUrl = UA_STRING((char *)(uintptr_t)url);
    e.securityMode = mode;
    e.securityPolicyUri = UA_STRING((char *)(uintptr_t)policy);
    return role_call(admin, role, method, &e, &UA_TYPES[UA_TYPES_ENDPOINTTYPE]);
}

/* How many Sessions hold the Role */
static size_t sessions_of(unsigned role) {
    UA_NodeId ids[8];
    size_t n = gds_access_sessions_with(role, false, false, ids, 8);
    for(size_t i = 0; i < n; i++)
        UA_NodeId_clear(&ids[i]);
    return n;
}

/* The token of the Session of user (pw) carries Engineer, or not */
static void check_session_engineer(fixture *f, UA_Client *user, bool has) {
    tokens t;
    if(CHECK_EQ_INT(session_token(f, user, &t), UA_STATUSCODE_GOOD))
        token_ok(f, &t.access, "pw", has ? "\"Operator\",\"Engineer\"" : "\"Operator\"", &f->app);
    tokens_clear(&t);
}

/* The Session of user has Engineer, or not: the Server's count, its token and
 * the token app gets for the same user over the same Endpoint */
static void check_engineer(fixture *f, UA_Client *user, UA_Client *app, bool has) {
    CHECK_EQ_INT(sessions_of(GDS_ROLE_ENGINEER), has ? 1 : 0);
    check_session_engineer(f, user, has);
    tokens t;
    if(CHECK_EQ_INT(name_token(f, app, "pw", &t), UA_STATUSCODE_GOOD))
        token_ok(f, &t.access, "pw", has ? "\"Operator\",\"Engineer\"" : "\"Operator\"", &f->app);
    tokens_clear(&t);
}

/* Engineer with one Endpoints entry: has the Role, or not */
static void check_entry(fixture *f, UA_Client *user, UA_Client *app, UA_Client *admin,
                        const char *url, UA_MessageSecurityMode mode, const char *policy,
                        bool has) {
    CHECK_EQ_INT(endpoint_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                               UA_NS0ID_WELLKNOWNROLE_ENGINEER_ADDENDPOINT, url, mode, policy),
                 UA_STATUSCODE_GOOD);
    check_engineer(f, user, app, has);
    CHECK_EQ_INT(endpoint_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                               UA_NS0ID_WELLKNOWNROLE_ENGINEER_REMOVEENDPOINT, url, mode, policy),
                 UA_STATUSCODE_GOOD);
}

/* Engineer with one Endpoints entry for f->url that names a transport profile:
 * has the Role, or not */
static void check_profile(fixture *f, UA_Client *user, UA_Client *app, UA_Client *admin,
                          const char *profile, bool has) {
    UA_EndpointType e;
    UA_EndpointType_init(&e);
    e.endpointUrl = UA_STRING((char *)(uintptr_t)f->url);
    e.transportProfileUri = UA_STRING((char *)(uintptr_t)profile);
    CHECK_EQ_INT(role_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                           UA_NS0ID_WELLKNOWNROLE_ENGINEER_ADDENDPOINT, &e,
                           &UA_TYPES[UA_TYPES_ENDPOINTTYPE]),
                 UA_STATUSCODE_GOOD);
    check_engineer(f, user, app, has);
    CHECK_EQ_INT(role_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                           UA_NS0ID_WELLKNOWNROLE_ENGINEER_REMOVEENDPOINT, &e,
                           &UA_TYPES[UA_TYPES_ENDPOINTTYPE]),
                 UA_STATUSCODE_GOOD);
}

/* A client whose Hello names url while it dials f->url (the library takes the
 * URL of a configured EndpointDescription for the Hello) */
static UA_Client *connect_naming(fixture *f, const char *url) {
    UA_Client *c = new_client(f, &f->app, CLIENT_URI);
    if(!c)
        return NULL;
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    UA_StatusCode r = UA_Client_getEndpoints(c, f->url, &n, &eps);
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    UA_String b256 = UA_STRING(B256);
    bool found = false;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && !found && i < n; i++) {
        if(eps[i].securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT ||
           !UA_String_equal(&eps[i].securityPolicyUri, &b256))
            continue;
        UA_EndpointDescription_clear(&cc->endpoint);
        r = UA_EndpointDescription_copy(&eps[i], &cc->endpoint);
        found = r == UA_STATUSCODE_GOOD;
    }
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    if(found) {
        UA_String_clear(&cc->endpoint.endpointUrl);
        cc->endpoint.endpointUrl = UA_STRING_ALLOC(url);
        r = UA_Client_connectUsername(c, f->url, "pw", PASSWORD);
    }
    if(!CHECK(found) || !CHECK_EQ_INT(r, UA_STATUSCODE_GOOD)) {
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

/* The Hello's URL counts, without its path; a Session that moves to another
 * SecureChannel has that channel's Endpoint */
static void check_moving(fixture *f, UA_Client *user, UA_Client *admin) {
    CHECK_EQ_INT(endpoint_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                               UA_NS0ID_WELLKNOWNROLE_ENGINEER_ADDENDPOINT,
                               "opc.tcp://gds.example:4840", UA_MESSAGESECURITYMODE_INVALID, ""),
                 UA_STATUSCODE_GOOD);
    UA_Client *c = connect_naming(f, "opc.tcp://GDS.Example./x");
    if(c) {
        CHECK_EQ_INT(sessions_of(GDS_ROLE_ENGINEER), 1);
        check_session_engineer(f, c, true);
        check_session_engineer(f, user, false);
        UA_ClientConfig *cc = UA_Client_getConfig(c);
        CHECK_EQ_INT(UA_Client_disconnectSecureChannel(c), UA_STATUSCODE_GOOD);
        UA_String_clear(&cc->endpoint.endpointUrl);
        cc->endpoint.endpointUrl = UA_STRING_ALLOC(f->url);
        cc->noNewSession = true; /* a refused move fails the connect */
        if(CHECK_EQ_INT(UA_Client_connectUsername(c, f->url, "pw", PASSWORD),
                        UA_STATUSCODE_GOOD)) {
            CHECK_EQ_INT(sessions_of(GDS_ROLE_ENGINEER), 0);
            check_session_engineer(f, c, false);
        }
    }
    drop(c);
    CHECK_EQ_INT(endpoint_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                               UA_NS0ID_WELLKNOWNROLE_ENGINEER_REMOVEENDPOINT,
                               "opc.tcp://gds.example:4840", UA_MESSAGESECURITYMODE_INVALID, ""),
                 UA_STATUSCODE_GOOD);
}

/* The two entries add_stored_endpoints put into the store: another spelling of
 * f->url matches, one with a path (AddEndpoint takes none) does not */
static void check_stored(fixture *f, UA_Client *admin) {
    static const UA_UInt32 roles[2] = {UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERPUSH,
                                       UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERACCESS};
    static const UA_UInt32 add[2] = {
        UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERPUSH_ADDIDENTITY,
        UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERACCESS_ADDIDENTITY};
    static const UA_UInt32 removeId[2] = {
        UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERPUSH_REMOVEIDENTITY,
        UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERACCESS_REMOVEIDENTITY};
    char push[80], access[80];
    (void)snprintf(push, sizeof(push), "OPC.TCP://127.0.0.1:%u/", (unsigned)test_port());
    (void)snprintf(access, sizeof(access), "%s/x", f->url);
    UA_IdentityMappingRuleType who;
    UA_IdentityMappingRuleType_init(&who);
    who.criteriaType = UA_IDENTITYCRITERIATYPE_USERNAME;
    who.criteria = UA_STRING("pw");
    for(int i = 0; i < 2; i++)
        CHECK_EQ_INT(role_call(admin, roles[i], add[i], &who,
                               &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(sessions_of(GDS_ROLE_SKS_PUSH), 1);
    CHECK_EQ_INT(sessions_of(GDS_ROLE_SKS_ACCESS), 0);
    CHECK_EQ_INT(endpoint_call(admin, roles[1],
                               UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERACCESS_REMOVEENDPOINT,
                               access, UA_MESSAGESECURITYMODE_INVALID, ""), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(sessions_of(GDS_ROLE_SKS_ACCESS), 1);
    CHECK_EQ_INT(endpoint_call(admin, roles[0],
                               UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERPUSH_REMOVEENDPOINT, push,
                               UA_MESSAGESECURITYMODE_INVALID, ""), UA_STATUSCODE_GOOD);
    for(int i = 0; i < 2; i++)
        CHECK_EQ_INT(role_call(admin, roles[i], removeId[i], &who,
                               &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]), UA_STATUSCODE_GOOD);
}

/* SecurityAdmin's list is not changed to one that would not admit the Session
 * that changes it */
static void check_guard(fixture *f, UA_Client *admin) {
    const UA_UInt32 role = UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN,
                    add = UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN_ADDENDPOINT,
                    rem = UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN_REMOVEENDPOINT;
    const UA_MessageSecurityMode any = UA_MESSAGESECURITYMODE_INVALID;
    char other[64];
    (void)snprintf(other, sizeof(other), "opc.tcp://127.0.0.1:%u", (unsigned)test_port() + 1);
    CHECK_EQ_INT(endpoint_call(admin, role, add, other, any, ""),
                 UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(endpoint_call(admin, role, add, f->url, UA_MESSAGESECURITYMODE_SIGN, ""),
                 UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(endpoint_call(admin, role, add, f->url, any, ""), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(endpoint_call(admin, role, add, other, any, ""), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(endpoint_call(admin, role, rem, f->url, any, ""),
                 UA_STATUSCODE_BADREQUESTNOTALLOWED);
    CHECK_EQ_INT(endpoint_call(admin, role, rem, other, any, ""), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(endpoint_call(admin, role, rem, f->url, any, ""), UA_STATUSCODE_GOOD);
}

/* The Endpoints list of a Role (OPC 10000-18 §4.4.1) admits the Sessions on a
 * listed Endpoint, and the token service's identity as it admits a Session */
static void test_endpoints(fixture *f, UA_Client *app, UA_Client *admin) {
    const UA_MessageSecurityMode any = UA_MESSAGESECURITYMODE_INVALID;
    const char *aes128 = "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep";
    const unsigned port = test_port();
    char spelled[80], other[80], name[80], https[80], path[80], zero[80], bare[80];
    (void)snprintf(spelled, sizeof(spelled), "OPC.TCP://127.0.0.1:%u/", port);
    (void)snprintf(other, sizeof(other), "opc.tcp://127.0.0.1:%u", port + 1);
    (void)snprintf(name, sizeof(name), "opc.tcp://localhost:%u", port);
    (void)snprintf(https, sizeof(https), "opc.https://127.0.0.1:%u", port);
    (void)snprintf(path, sizeof(path), "%s/x", f->url);
    (void)snprintf(zero, sizeof(zero), "opc.tcp://127.0.0.1:0");
    (void)snprintf(bare, sizeof(bare), "127.0.0.1:%u", port);
    UA_Client *user = connect_named(f, &f->app, CLIENT_URI, "pw");
    if(!CHECK(user != NULL))
        return;
    check_entry(f, user, app, admin, spelled, any, "", true);
    check_entry(f, user, app, admin, other, any, "", false);
    check_entry(f, user, app, admin, name, any, "", false);
    check_entry(f, user, app, admin, f->url, UA_MESSAGESECURITYMODE_SIGN, "", false);
    check_entry(f, user, app, admin, f->url, any, aes128, false);
    check_entry(f, user, app, admin, f->url, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, "", true);
    check_entry(f, user, app, admin, f->url, any, B256, true);
    /* the transport profile of an entry counts too: another one than the
     * Session's admits nobody on that URL */
    check_profile(f, user, app, admin,
                  "http://opcfoundation.org/UA-Profile/Transport/https-uabinary", false);
    check_profile(f, user, app, admin,
                  "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary", true);
    const char *refused[] = {"", https, path, zero, bare};
    for(size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
        CHECK_EQ_INT(endpoint_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                                   UA_NS0ID_WELLKNOWNROLE_ENGINEER_ADDENDPOINT, refused[i], any,
                                   ""), UA_STATUSCODE_BADINVALIDARGUMENT);
    check_moving(f, user, admin);
    check_stored(f, admin);
    check_guard(f, admin);
    drop(user);
}

/* The Applications list of a Role (OPC 10000-18 §4.4.1) admits the token
 * service's identity as it admits a Session: Operator's lists the caller,
 * which needs its signed channel too, Engineer's another client. */
static void test_lists(fixture *f, UA_Client *app, UA_Client *admin) {
    UA_String caller = UA_STRING(CLIENT_URI), other = UA_STRING(CLIENT2_URI);
    CHECK_EQ_INT(role_call(admin, UA_NS0ID_WELLKNOWNROLE_OPERATOR,
                           UA_NS0ID_WELLKNOWNROLE_OPERATOR_ADDAPPLICATION, &caller,
                           &UA_TYPES[UA_TYPES_STRING]), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(role_call(admin, UA_NS0ID_WELLKNOWNROLE_ENGINEER,
                           UA_NS0ID_WELLKNOWNROLE_ENGINEER_ADDAPPLICATION, &other,
                           &UA_TYPES[UA_TYPES_STRING]), UA_STATUSCODE_GOOD);
    tokens t;
    UA_Client *user = connect_named(f, &f->app, CLIENT_URI, "pw");
    if(CHECK(user != NULL) && CHECK_EQ_INT(session_token(f, user, &t), UA_STATUSCODE_GOOD)) {
        token_ok(f, &t.access, "pw", "\"Operator\"", &f->app);
        tokens_clear(&t);
    }
    drop(user);
    if(CHECK_EQ_INT(name_token(f, app, "pw", &t), UA_STATUSCODE_GOOD)) {
        token_ok(f, &t.access, "pw", "\"Operator\"", &f->app);
        check_refresh(f, app, &t, "pw", "\"Operator\"", &f->app);
        tokens_clear(&t);
    }
}

static void test_events(fixture *f, UA_Client *app, UA_Client *managed, test_signer *sign) {
    tokens t;
    /* a Session without a user: no ClientUserId, the message names it */
    size_t before = audit_rows(f->store);
    CHECK_EQ_INT(session_token(f, app, &t), UA_STATUSCODE_GOOD);
    tokens_clear(&t);
    events e = events_after(f, before);
    CHECK_EQ_INT(e.requested, 1);
    CHECK_EQ_INT(e.issued, 1);
    CHECK(e.requestedStatus);
    CHECK(strcmp(e.requestedUser, "(null)") == 0);
    CHECK(strcmp(e.issuedUser, "(null)") == 0);
    CHECK(strstr(e.requestedMsg, CLIENT_URI) != NULL);
    CHECK(strstr(e.issuedMsg, CLIENT_URI) != NULL);
    /* once: the application is the token's subject */
    CHECK(strstr(e.requestedMsg, "(application ") == NULL);
    CHECK(strstr(e.issuedMsg, "(application ") == NULL);
    /* a resource whose URI contains the client's does not name the client */
    before = audit_rows(f->store);
    CHECK_EQ_INT(name_token_for(f, app, NEIGHBOUR, "pw", &t), UA_STATUSCODE_GOOD);
    tokens_clear(&t);
    e = events_after(f, before);
    CHECK(strstr(e.requestedMsg, "(application " CLIENT_URI ")") != NULL);
    CHECK(strstr(e.issuedMsg, "(application " CLIENT_URI ")") != NULL);
    /* also when the token is for a user the Session does not have */
    before = audit_rows(f->store);
    CHECK_EQ_INT(name_token(f, app, "pw", &t), UA_STATUSCODE_GOOD);
    tokens_clear(&t);
    e = events_after(f, before);
    CHECK(strcmp(e.requestedUser, "(null)") == 0);
    CHECK(strstr(e.requestedMsg, CLIENT_URI) != NULL);
    CHECK(strstr(e.issuedMsg, CLIENT_URI) != NULL);
    before = audit_rows(f->store);
    CHECK_EQ_INT(session_token(f, managed, &t), UA_STATUSCODE_GOOD);
    tokens_clear(&t);
    e = events_after(f, before);
    CHECK(strcmp(e.requestedUser, "mara") == 0);
    CHECK(strcmp(e.issuedUser, "mara") == 0);
    /* a token that cannot be signed: one Requested event, Status FALSE */
    __atomic_store_n(&sign->fail, true, __ATOMIC_RELEASE);
    before = audit_rows(f->store);
    CHECK_EQ_INT(session_token(f, app, &t), UA_STATUSCODE_BADINTERNALERROR);
    tokens_clear(&t);
    e = events_after(f, before);
    CHECK_EQ_INT(e.requested, 1);
    CHECK_EQ_INT(e.issued, 0);
    CHECK(!e.requestedStatus);
    __atomic_store_n(&sign->fail, false, __ATOMIC_RELEASE);
}

static void test_supported_roles(fixture *f, UA_Client *c) {
    UA_NodeId id = UA_NODEID_STRING(f->ns, "AuthorizationServices.OpenGDS.SupportedRoles");
    UA_Variant v;
    UA_Variant_init(&v);
    if(CHECK_EQ_INT(UA_Client_readValueAttribute(c, id, &v), UA_STATUSCODE_GOOD) &&
       CHECK(v.type == &UA_TYPES[UA_TYPES_STRING] && v.arrayLength > 2)) {
        const UA_String *r = v.data;
        UA_String first = UA_STRING("DiscoveryAdmin"), added = UA_STRING("RegistrarAdmin");
        CHECK(UA_String_equal(&r[0], &first));
        CHECK(UA_String_equal(&r[v.arrayLength - 1], &added));
    }
    UA_Variant_clear(&v);
}

/* Table 147, and the placeholder of the v1.05.07 NodeSet */
static void test_generates_event(fixture *f, UA_Client *c) {
    static const UA_UInt32 from[] = {
        UA_GDSID_AUTHORIZATIONSERVICETYPE,
        UA_GDSID_AUTHORIZATIONSERVICESFOLDERTYPE_SERVICENAME_PLACEHOLDER};
    for(size_t i = 0; i < 2; i++) {
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = UA_NODEID_NUMERIC(f->ns, from[i]);
        bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
        bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_GENERATESEVENT);
        bd.resultMask = UA_BROWSERESULTMASK_ALL;
        UA_BrowseRequest rq;
        UA_BrowseRequest_init(&rq);
        rq.nodesToBrowse = &bd;
        rq.nodesToBrowseSize = 1;
        UA_BrowseResponse rs = UA_Client_Service_browse(c, rq);
        bool requested = false, issued = false;
        for(size_t k = 0; rs.resultsSize == 1 && k < rs.results[0].referencesSize; k++) {
            const UA_NodeId *n = &rs.results[0].references[k].nodeId.nodeId;
            if(n->namespaceIndex != f->ns)
                continue;
            requested = requested || n->identifier.numeric == 111;
            issued = issued || n->identifier.numeric == UA_GDSID_ACCESSTOKENISSUEDAUDITEVENTTYPE;
        }
        CHECK(requested);
        CHECK(issued);
        UA_BrowseResponse_clear(&rs);
    }
}

static bool dated_cert(const char *cn, EVP_PKEY *pub, X509 *issuer, EVP_PKEY *issuerKey, long from,
                       long to, X509 **cert, gds_buf *out);

/* A user certificate with ruled's key that ends BRIEF_S from now */
static bool brief_cert(const fixture *f, pair *brief, time_t *end) {
    const unsigned char *p = f->ruled.key.data;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &p, (long)f->ruled.key.length);
    gds_buf der = {0};
    *end = time(NULL) + BRIEF_S;
    bool ok = key && dated_cert("brief", key, NULL, key, -60, BRIEF_S, NULL, &der) &&
              UA_ByteString_allocBuffer(&brief->cert, der.len) == UA_STATUSCODE_GOOD &&
              UA_ByteString_copy(&f->ruled.key, &brief->key) == UA_STATUSCODE_GOOD;
    if(ok)
        memcpy(brief->cert.data, der.data, der.len);
    gds_buf_free(&der);
    EVP_PKEY_free(key);
    return ok;
}

/* The users, the rules, the Server and the user certificates of
 * test_identities */
static bool identities_setup(fixture *f, const char *dir, gds_users *users, char *pki,
                             size_t pkiCap, pair *brief, time_t *briefEnd) {
    char path[1024], certs[1024], text[1024], hash[256], tp[65], briefTp[65];
    uint8_t md[32];
    UA_Guid rid;
    gds_store_user mara;
    memset(&mara, 0, sizeof(mara));
    (void)snprintf(mara.name, sizeof(mara.name), "mara");
    if(!add_stored_endpoints(f) ||
       !CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK) ||
       !CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000,
                                mara.credential, sizeof(mara.credential)) == GDS_OK) ||
       !CHECK(gds_store_user_put(f->store, &mara, true) == GDS_OK) ||
       !CHECK(insert_app(f->store, NEIGHBOUR, UA_APPLICATIONTYPE_SERVER, &rid)) ||
       !CHECK(brief_cert(f, brief, briefEnd)) || !CHECK(thumb(&brief->cert, md)) ||
       !CHECK(gds_hex(md, 32, briefTp, sizeof(briefTp)) == GDS_OK) ||
       !CHECK(thumb(&f->ruled.cert, md)) || !CHECK(gds_hex(md, 32, tp, sizeof(tp)) == GDS_OK))
        return false;
    for(char *p = tp; *p; p++)
        if(*p >= 'a' && *p <= 'f')
            *p = (char)(*p - 'a' + 'A');
    (void)snprintf(text, sizeof(text),
                   "pw Operator,Engineer %s\nsec SecurityAdmin %s\nbrief Observer x509-sha256:%s\n",
                   hash, hash, briefTp);
    if(!add_rule(f, "Observer", UA_IDENTITYCRITERIATYPE_USERNAME, "mara") ||
       !add_rule(f, "Observer", UA_IDENTITYCRITERIATYPE_USERNAME, "pw") ||
       !add_rule(f, "Supervisor", UA_IDENTITYCRITERIATYPE_THUMBPRINT, tp) ||
       !add_rule(f, "ConfigureAdmin", UA_IDENTITYCRITERIATYPE_APPLICATION, CLIENT2_URI) ||
       !CHECK(gds_path(path, sizeof(path), "%s/users2", dir) == GDS_OK) || !write_file(path, text) ||
       !CHECK(gds_users_load(path, users) == GDS_OK) ||
       !CHECK(gds_path(pki, pkiCap, "%s/pki", dir) == GDS_OK) ||
       !CHECK(gds_path(certs, sizeof(certs), "%s/UserTokenCerts/trusted/certs", pki) == GDS_OK) ||
       !CHECK(gds_path(path, sizeof(path), "%s/ruled.der", certs) == GDS_OK) ||
       !CHECK(gds_file_write_atomic(path, f->ruled.cert.data, f->ruled.cert.length, 0600) == GDS_OK) ||
       !CHECK(gds_path(path, sizeof(path), "%s/brief.der", certs) == GDS_OK) ||
       !CHECK(gds_file_write_atomic(path, brief->cert.data, brief->cert.length, 0600) == GDS_OK))
        return false;
    return true;
}

static void test_identities(fixture *f, const char *dir) {
    static gds_users users;
    char pki[1024];
    pair brief = {UA_BYTESTRING_NULL, UA_BYTESTRING_NULL};
    time_t briefEnd = 0;
    if(!identities_setup(f, dir, &users, pki, sizeof(pki), &brief, &briefEnd)) {
        pair_clear(&brief);
        return;
    }
    const char *alg = NULL;
    test_signer sign = {NULL, false};
    gds_buf kd = {f->svc.key.data, f->svc.key.length};
    if(!CHECK(gds_jwt_key_new(&kd, &sign.key, &alg) == GDS_OK))
        return;
    gds_authz_config az;
    memset(&az, 0, sizeof(az));
    az.serviceCertificate = (gds_buf){f->svc.cert.data, f->svc.cert.length};
    az.sign = test_sign;
    az.signCtx = &sign;
    az.alg = alg;
    az.accessLifetime = 3600;
    az.refreshLifetime = 86400;
    gds_server_config cfg;
    base_config(f, &cfg, &users, &az);
    cfg.userPkiDir = pki;
    bench b = {0};
    UA_NodeId registrar = UA_NODEID_NUMERIC(1, 5001);
    if(CHECK(gds_server_new(&cfg, &b.s) == GDS_OK) &&
       CHECK(gds_server_add_role(b.s, "RegistrarAdmin", &registrar) == GDS_OK) && run_bench(f, &b)) {
        UA_Client *app = connect_as(f, &f->app, CLIENT_URI, false);
        UA_Client *app2 = connect_as(f, &f->app2, CLIENT2_URI, false);
        UA_Client *managed = connect_named(f, &f->app3, CLIENT3_URI, "mara");
        UA_Client *admin = connect_named(f, &f->app3, CLIENT3_URI, "sec");
        if(CHECK(app && app2 && managed && admin)) {
            /* a user certificate that ends: refreshed before, then after */
            tokens ended = {0};
            if(CHECK_EQ_INT(cert_token(f, app, &brief, &ended), UA_STATUSCODE_GOOD))
                check_refresh(f, app, &ended, "brief", "\"Observer\"", &f->app);
            test_supported_roles(f, app);
            test_generates_event(f, app);
            test_events(f, app, managed, &sign);
            test_roles(f, app, app2, managed, admin);
            test_endpoints(f, app, admin);
            test_lists(f, app, admin);
            while(time(NULL) <= briefEnd + 1)
                (void)sleep(1);
            tokens t;
            CHECK_EQ_INT(refresh(f, app, RESOURCE, &ended.refresh, &t),
                         UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
            tokens_clear(&t);
            tokens_clear(&ended);
        }
        drop(app);
        drop(app2);
        drop(managed);
        drop(admin);
    }
    stop_bench(&b);
    gds_jwt_key_free(sign.key);
    pair_clear(&brief);
}

/* ---- the ServiceCertificate (§9.6.4) ---- */

/* A certificate for pub, valid from now + from to now + to seconds, signed
 * by issuerKey; self-signed when issuer is NULL. DER into out. */
static bool dated_cert(const char *cn, EVP_PKEY *pub, X509 *issuer, EVP_PKEY *issuerKey, long from,
                       long to, X509 **cert, gds_buf *out) {
    X509 *x = X509_new();
    static long serial = 1000;
    bool ok = x && X509_set_version(x, X509_VERSION_3) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(x), ++serial) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(x), from) &&
              X509_gmtime_adj(X509_getm_notAfter(x), to) &&
              X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC,
                                         (const unsigned char *)cn, -1, -1, 0) == 1 &&
              X509_set_issuer_name(x, X509_get_subject_name(issuer ? issuer : x)) == 1 &&
              X509_set_pubkey(x, pub) == 1 && X509_sign(x, issuerKey, EVP_sha256()) > 0;
    unsigned char *der = NULL;
    int n = ok ? i2d_X509(x, &der) : -1;
    ok = n > 0 && gds_buf_dup(der, (size_t)n, out) == GDS_OK;
    OPENSSL_free(der);
    if(ok && cert)
        *cert = x;
    else
        X509_free(x);
    return ok;
}

#define DAY 86400L

/* The chains of a fake CA, all for the service key: soon ends in 10 days,
 * foreign is one of its own for the store to revoke. And two CAs with the
 * name of the GDS CA, one of them expired, with a leaf of theirs. */
typedef struct {
    gds_buf good, expired, early, deadCa, soon, foreign;
    gds_buf namesake, deadNamesake, ofNamesake;
} chains;

/* A CA with the subject of the GDS's RSA CA, so that the GDS CA's CRL goes
 * for it too */
static bool namesake(gds_ca *real, EVP_PKEY *key, long to, X509 **cert, gds_buf *out) {
    gds_buf der = {0};
    X509 *x = NULL;
    bool ok = gds_ca_get_ca_cert(real, &der) == GDS_OK;
    if(ok) {
        const unsigned char *p = der.data;
        x = d2i_X509(NULL, &p, (long)der.len);
    }
    ok = x && X509_set_pubkey(x, key) == 1 && X509_gmtime_adj(X509_getm_notBefore(x), -10 * DAY) &&
         X509_gmtime_adj(X509_getm_notAfter(x), to) && X509_sign(x, key, EVP_sha256()) > 0;
    unsigned char *d = NULL;
    int n = ok ? i2d_X509(x, &d) : -1;
    ok = n > 0 && gds_buf_dup(d, (size_t)n, out) == GDS_OK;
    OPENSSL_free(d);
    gds_buf_free(&der);
    if(ok)
        *cert = x;
    else
        X509_free(x);
    return ok;
}

static bool make_chains(const fixture *f, chains *c) {
    const unsigned char *p = f->svc.key.data;
    EVP_PKEY *svc = d2i_AutoPrivateKey(NULL, &p, (long)f->svc.key.length);
    EVP_PKEY *caKey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509 *ca = NULL, *old = NULL, *live = NULL, *dead = NULL;
    gds_buf caDer = {0}, oldDer = {0};
    bool ok = svc && caKey &&
              dated_cert("test CA", caKey, NULL, caKey, -10 * DAY, 100 * DAY, &ca, &caDer) &&
              dated_cert("old test CA", caKey, NULL, caKey, -10 * DAY, -DAY, &old, &oldDer) &&
              dated_cert("tokens", svc, ca, caKey, -DAY, 90 * DAY, NULL, &c->good) &&
              dated_cert("tokens", svc, ca, caKey, -9 * DAY, -DAY, NULL, &c->expired) &&
              dated_cert("tokens", svc, ca, caKey, DAY, 90 * DAY, NULL, &c->early) &&
              dated_cert("tokens", svc, old, caKey, -DAY, 90 * DAY, NULL, &c->deadCa) &&
              gds_buf_append(&c->good, caDer.data, caDer.len, 16384) == GDS_OK &&
              gds_buf_append(&c->expired, caDer.data, caDer.len, 16384) == GDS_OK &&
              gds_buf_append(&c->early, caDer.data, caDer.len, 16384) == GDS_OK &&
              gds_buf_append(&c->deadCa, oldDer.data, oldDer.len, 16384) == GDS_OK &&
              dated_cert("tokens", svc, ca, caKey, -DAY, 10 * DAY, NULL, &c->soon) &&
              gds_buf_append(&c->soon, caDer.data, caDer.len, 16384) == GDS_OK &&
              dated_cert("tokens", svc, ca, caKey, -DAY, 90 * DAY, NULL, &c->foreign) &&
              gds_buf_append(&c->foreign, caDer.data, caDer.len, 16384) == GDS_OK &&
              namesake(f->ca, caKey, 100 * DAY, &live, &c->namesake) &&
              namesake(f->ca, caKey, -DAY, &dead, &c->deadNamesake) &&
              dated_cert("tokens", svc, live, caKey, -DAY, 90 * DAY, NULL, &c->ofNamesake);
    gds_buf_free(&caDer);
    gds_buf_free(&oldDer);
    X509_free(ca);
    X509_free(old);
    X509_free(live);
    X509_free(dead);
    EVP_PKEY_free(caKey);
    EVP_PKEY_free(svc);
    return ok;
}

/* Answers first with `first`, then with `next`, then with `last`; a NULL one
 * fails. With
 * gdsCa set, that becomes the server's RSA CA certificate at the fetch: the
 * fetch runs on the server thread, which also reads it. */
typedef struct {
    test_signer sign; /* first member: the same context signs */
    const gds_buf *first, *next, *last; /* last: from the third fetch on */
    int calls;
    gds_server *s;
    const gds_buf *gdsCa;
    bool expectToken;
} test_chain;

static gds_status chain_cb(void *ctx, const char *serviceUri, gds_buf *out) {
    (void)serviceUri;
    test_chain *t = ctx;
    int call = __atomic_add_fetch(&t->calls, 1, __ATOMIC_ACQ_REL);
    const gds_buf *c = call == 1 ? t->first : call == 2 ? t->next : t->last;
    if(t->gdsCa && t->s) { /* t->s: not at the start */
        gds_buf *slot = &t->s->issuerCert[GDS_CA_ISSUER_RSA];
        gds_buf_free(slot);
        if(gds_buf_dup(t->gdsCa->data, t->gdsCa->len, slot) != GDS_OK)
            return GDS_ENOMEM;
    }
    return c ? gds_buf_dup(c->data, c->len, out) : GDS_EIO;
}

/* A server with this AuthorizationService and one client without a user */
static void with_service(fixture *f, const gds_authz_config *az,
                         void (*body)(fixture *, gds_server *, UA_Client *, void *), void *arg) {
    static gds_users none;
    gds_server_config cfg;
    base_config(f, &cfg, &none, az);
    bench b = {0};
    if(CHECK(gds_server_new(&cfg, &b.s) == GDS_OK) && run_bench(f, &b)) {
        UA_Client *c = connect_as(f, &f->app, CLIENT_URI, false);
        if(CHECK(c != NULL))
            body(f, b.s, c, arg);
        drop(c);
    }
    stop_bench(&b);
}

/* No token, and the Requested event says so */
static void check_refused(fixture *f, UA_Client *c) {
    size_t before = audit_rows(f->store);
    tokens t;
    CHECK_EQ_INT(session_token(f, c, &t), UA_STATUSCODE_BADINTERNALERROR);
    CHECK_EQ_INT(t.access.length, 0);
    tokens_clear(&t);
    events e = events_after(f, before);
    CHECK_EQ_INT(e.requested, 1);
    CHECK_EQ_INT(e.issued, 0);
    CHECK(!e.requestedStatus);
}

static void refused_body(fixture *f, gds_server *s, UA_Client *c, void *arg) {
    (void)s, (void)arg;
    check_refused(f, c);
}

static void renewed_body(fixture *f, gds_server *s, UA_Client *c, void *arg) {
    test_chain *chain = arg;
    /* within the hour of the fetch at the start nothing is fetched */
    check_refused(f, c);
    CHECK_EQ_INT(__atomic_load_n(&chain->calls, __ATOMIC_ACQUIRE), 1);
    gds_authz_retry_now(s);
    tokens t;
    if(chain->next) {
        CHECK_EQ_INT(session_token(f, c, &t), UA_STATUSCODE_GOOD);
        CHECK(t.access.length > 0);
        tokens_clear(&t);
    } else {
        check_refused(f, c);
        check_refused(f, c); /* one try an hour */
    }
    CHECK_EQ_INT(__atomic_load_n(&chain->calls, __ATOMIC_ACQUIRE), 2);
}

/* A refused check does not use up the RefreshToken (§9.6.8): a good
 * certificate that ends soon, then one not yet valid, then a good one. */
static void kept_body(fixture *f, gds_server *s, UA_Client *c, void *arg) {
    test_chain *chain = arg;
    tokens t, n;
    if(!CHECK_EQ_INT(session_token(f, c, &t), UA_STATUSCODE_GOOD))
        return;
    gds_authz_retry_now(s);
    CHECK_EQ_INT(refresh(f, c, RESOURCE, &t.refresh, &n), UA_STATUSCODE_BADINTERNALERROR);
    tokens_clear(&n);
    CHECK_EQ_INT(__atomic_load_n(&chain->calls, __ATOMIC_ACQUIRE), 2);
    gds_authz_retry_now(s);
    CHECK_EQ_INT(refresh(f, c, RESOURCE, &t.refresh, &n), UA_STATUSCODE_GOOD);
    CHECK(n.access.length > 0);
    tokens_clear(&n);
    CHECK_EQ_INT(refresh(f, c, RESOURCE, &t.refresh, &n), UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
    tokens_clear(&n);
    tokens_clear(&t);
}

/* A leaf of a CA with the GDS CA's name; at the renewal the server's CA
 * certificate becomes chain->gdsCa */
static void issuer_body(fixture *f, gds_server *s, UA_Client *c, void *arg) {
    test_chain *chain = arg;
    chain->s = s;
    gds_authz_retry_now(s); /* orders that write before the fetch */
    tokens t;
    if(chain->expectToken) {
        CHECK_EQ_INT(session_token(f, c, &t), UA_STATUSCODE_GOOD);
        CHECK(t.access.length > 0);
        tokens_clear(&t);
    } else {
        check_refused(f, c);
    }
    CHECK_EQ_INT(__atomic_load_n(&chain->calls, __ATOMIC_ACQUIRE), 2);
}

/* A fixed chain of another CA whose first certificate the store marks
 * revoked (§9.6.4) */
static bool mark_revoked(fixture *f, const gds_buf *chain) {
    const unsigned char *p = chain->data;
    X509 *x = d2i_X509(NULL, &p, (long)chain->len);
    uint8_t sn[GDS_MAX_SERIAL_SIZE];
    gds_buf serial = {sn, x ? gds_cert_serial(x, sn) : 0};
    gds_buf der = {chain->data, x ? (size_t)(p - chain->data) : 0};
    gds_buf marked = {0};
    UA_Guid app;
    bool ok = serial.len > 0 &&
              insert_app(f->store, "urn:opengds:test:authz:tokens", UA_APPLICATIONTYPE_CLIENT, &app) &&
              gds_store_cert_add(f->store, &app, 0, 0, &serial, &der, 0, INT64_MAX) == GDS_OK &&
              gds_store_cert_revoke(f->store, &app, &der, &marked) == GDS_OK;
    gds_buf_free(&marked);
    X509_free(x);
    return ok;
}

/* The GDS CA issued this one, and it is revoked while the server runs */
static void revoked_body(fixture *f, gds_server *s, UA_Client *c, void *arg) {
    const gds_buf *chain = arg;
    tokens t, t2;
    if(!CHECK_EQ_INT(session_token(f, c, &t), UA_STATUSCODE_GOOD))
        return;
    const unsigned char *p = chain->data;
    X509 *x = d2i_X509(NULL, &p, (long)chain->len);
    uint8_t sn[GDS_MAX_SERIAL_SIZE];
    UA_ByteString serial = {x ? gds_cert_serial(x, sn) : 0, sn};
    UA_ByteString der = {(size_t)(p - chain->data), chain->data};
    if(CHECK(x && serial.length > 0) &&
       CHECK(gds_server_revoke_serial(s, &serial, &der, NULL) == GDS_OK)) {
        check_refused(f, c);
        CHECK_EQ_INT(refresh(f, c, RESOURCE, &t.refresh, &t2), UA_STATUSCODE_BADINTERNALERROR);
        tokens_clear(&t2);
    }
    X509_free(x);
    tokens_clear(&t);
}

static gds_status ca_sign(void *ctx, const uint8_t *data, size_t len, gds_buf *sig) {
    gds_buf input = {(uint8_t *)(uintptr_t)data, len};
    return gds_ca_token_sign(ctx, &input, sig);
}

static void test_certificates(fixture *f) {
    chains c;
    memset(&c, 0, sizeof(c));
    const char *alg = NULL;
    test_chain chain;
    memset(&chain, 0, sizeof(chain));
    gds_buf kd = {f->svc.key.data, f->svc.key.length}, own = {0};
    if(CHECK(make_chains(f, &c)) && CHECK(gds_jwt_key_new(&kd, &chain.sign.key, &alg) == GDS_OK)) {
        gds_authz_config az;
        memset(&az, 0, sizeof(az));
        az.sign = test_sign;
        az.signCtx = &chain;
        az.alg = alg;
        az.accessLifetime = 3600;
        az.refreshLifetime = 86400;
        /* a fixed serviceCertificate: checked, never renewed */
        const gds_buf *bad[] = {&c.expired, &c.early, &c.deadCa};
        for(size_t i = 0; i < 3; i++) {
            az.serviceCertificate = *bad[i];
            with_service(f, &az, refused_body, NULL);
        }
        /* a renewal that succeeds, and one that fails */
        az.serviceCertificate = (gds_buf){0};
        az.chain = chain_cb;
        chain.first = &c.expired;
        chain.next = &c.good;
        with_service(f, &az, renewed_body, &chain);
        chain.calls = 0;
        chain.next = NULL;
        with_service(f, &az, renewed_body, &chain);
        /* no good with 90 days left: fetched again too */
        chain.calls = 0;
        chain.first = &c.early;
        chain.next = &c.good;
        with_service(f, &az, renewed_body, &chain);
        chain.calls = 0;
        chain.first = &c.soon;
        chain.next = &c.early;
        chain.last = &c.good;
        with_service(f, &az, kept_body, &chain);
        /* the CA of the GDS that issued it, expired and not */
        chain.first = &c.expired;
        chain.next = &c.ofNamesake;
        for(int live = 0; live < 2; live++) {
            chain.calls = 0;
            chain.s = NULL;
            chain.gdsCa = live ? &c.namesake : &c.deadNamesake;
            chain.expectToken = live != 0;
            with_service(f, &az, issuer_body, &chain);
        }
        /* revoked */
        if(CHECK(gds_ca_token_chain(f->ca, TEST_URI "/AuthorizationService", &own) == GDS_OK)) {
            az.chain = NULL;
            az.serviceCertificate = own;
            az.sign = ca_sign;
            az.signCtx = f->ca;
            az.alg = "RS256";
            with_service(f, &az, revoked_body, &own);
        }
        /* another CA's, revoked by the store's mark alone */
        az.sign = test_sign;
        az.signCtx = &chain;
        az.alg = alg;
        az.serviceCertificate = c.foreign;
        if(CHECK(mark_revoked(f, &c.foreign)))
            with_service(f, &az, refused_body, NULL);
    }
    gds_jwt_key_free(chain.sign.key);
    gds_buf_free(&own);
    gds_buf_free(&c.good);
    gds_buf_free(&c.expired);
    gds_buf_free(&c.early);
    gds_buf_free(&c.deadCa);
    gds_buf_free(&c.soon);
    gds_buf_free(&c.foreign);
    gds_buf_free(&c.namesake);
    gds_buf_free(&c.deadNamesake);
    gds_buf_free(&c.ofNamesake);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    test_b64url();
    test_jwt_es256();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);
    /* the CA stays between runs; a run revokes its token certificate */
    char tokenCert[1100];
    CHECK(gds_path(tokenCert, sizeof(tokenCert), "%s/token/token.der", caDir) == GDS_OK);
    (void)unlink(tokenCert);
    static uint8_t pw[] = "authz-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    fixture f;
    memset(&f, 0, sizeof(f));
    if(CHECK(gds_ca_openssl_open(&cc, &f.ca) == GDS_OK) &&
       CHECK(gds_store_open(db, &f.store) == GDS_OK) &&
       CHECK(make_cert("CN=OpenGDS authz test", "URI:" TEST_URI, &f.own)) &&
       CHECK(make_cert("CN=OpenGDS tokens", "URI:" TEST_URI "/AuthorizationService", &f.svc)) &&
       CHECK(make_cert("CN=Stranger", "URI:urn:opengds:test:authz:stranger", &f.stranger)) &&
       CHECK(make_cert("CN=Admin", "URI:urn:opengds:test:user:admin", &f.admin)) &&
       CHECK(make_cert("CN=Ruled", "URI:urn:opengds:test:user:ruled", &f.ruled)) &&
       CHECK(issue_client(&f, CLIENT_URI, &f.app)) && CHECK(issue_client(&f, CLIENT2_URI, &f.app2)) &&
       CHECK(issue_client(&f, CLIENT3_URI, &f.app3))) {
        test_served(&f, argv[1]);
        test_identities(&f, argv[1]);
        test_certificates(&f);
    }
    pair *all[] = {&f.own, &f.svc, &f.app, &f.app2, &f.app3, &f.stranger, &f.admin, &f.ruled};
    for(size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        pair_clear(all[i]);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
