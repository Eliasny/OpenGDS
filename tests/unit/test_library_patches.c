/* OpenGDS unit test: the carried open62541 patches 0009 to 0013
 * (docs/upstream/README.md), 0009 to 0012 on a plain open62541 server, 0013
 * on a certificate group alone:
 * 0009 a certificate exchange with channels that are not open yet;
 * 0010 the exchange of an ECC certificate;
 * 0011 the issuer certificates in OpenSecureChannel (OPC 10000-6 6.7.2.3);
 * 0012 empty Variants as null Method arguments (OPC 10000-6 5.1.9);
 * 0013 issuer certificates with one subject name (OPC 10000-4 6.1.3).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel_async.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "check.h"
#include "common/banned.h"

#define SERVER_URI "urn:opengds:test:library"
#define CLIENT_URI "urn:opengds:test:library:client"
#define TIMEOUT_MS 30000
#define RSA_SHA256 "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
#define RSA_PSS "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
#define ECC_P256 "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256"

typedef struct {
    UA_ByteString cert, key;
} pair;

static UA_UInt16 port;
static char url[64];

/* ---- certificates ---- */

static bool make_cert(const char *cn, const char *uri, bool ecc, pair *p) {
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING((char *)(uintptr_t)uri), UA_STRING_STATIC("DNS:localhost")};
    UA_KeyValueMap *params = UA_KeyValueMap_new();
    UA_String type = UA_STRING_STATIC("ec"), curve = UA_STRING_STATIC("prime256v1");
    UA_UInt16 bits = 2048;
    UA_StatusCode r = UA_STATUSCODE_BADOUTOFMEMORY;
    if(params)
        r = UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "key-size-bits"), &bits,
                                     &UA_TYPES[UA_TYPES_UINT16]);
    if(r == UA_STATUSCODE_GOOD && ecc)
        r = UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "key-type"), &type,
                                     &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD && ecc)
        r = UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "ecc-curve"), &curve,
                                     &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER,
                                 params, &p->key, &p->cert);
    UA_KeyValueMap_delete(params);
    return CHECK(r == UA_STATUSCODE_GOOD);
}

static void pair_clear(pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_clear(&p->key);
}

static bool add_ext(X509 *x, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    bool ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

/* A CA or server certificate for key, issued by issuer (NULL: self-signed). */
static X509 *issue(const char *cn, EVP_PKEY *key, X509 *issuer, EVP_PKEY *issuerKey, bool ca) {
    X509 *x = X509_new();
    X509_NAME *name = x ? X509_get_subject_name(x) : NULL;
    bool ok = name && X509_set_version(x, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(x), ca ? 1 : 2) == 1 &&
              X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1,
                                         -1, 0) == 1 &&
              X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : name) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(x), -3600) != NULL &&
              X509_gmtime_adj(X509_getm_notAfter(x), 86400) != NULL &&
              X509_set_pubkey(x, key) == 1;
    X509 *from = issuer ? issuer : x;
    ok = ok && add_ext(x, from, NID_subject_key_identifier, "hash") &&
         add_ext(x, from, NID_authority_key_identifier, "keyid:always");
    if(!ca)
        ok = ok && add_ext(x, from, NID_basic_constraints, "critical,CA:FALSE") &&
             add_ext(x, from, NID_key_usage,
                     "critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment") &&
             add_ext(x, from, NID_ext_key_usage, "serverAuth,clientAuth") &&
             add_ext(x, from, NID_subject_alt_name, "URI:" SERVER_URI ",DNS:localhost");
    else
        ok = ok && add_ext(x, from, NID_basic_constraints, "critical,CA:TRUE") &&
             add_ext(x, from, NID_key_usage, "critical,keyCertSign,cRLSign");
    if(!ok || X509_sign(x, issuerKey, EVP_sha256()) <= 0) {
        X509_free(x);
        return NULL;
    }
    return x;
}

static bool to_bytes(const unsigned char *der, int len, UA_ByteString *out) {
    if(len <= 0 || UA_ByteString_allocBuffer(out, (size_t)len) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, der, (size_t)len);
    return true;
}

static bool add_revoked(X509_CRL *crl, X509 *cert, ASN1_TIME *when) {
    X509_REVOKED *r = X509_REVOKED_new();
    if(r && X509_REVOKED_set_serialNumber(r, X509_get_serialNumber(cert)) == 1 &&
       X509_REVOKED_set_revocationDate(r, when) == 1 && X509_CRL_add0_revoked(crl, r) == 1)
        return true;
    X509_REVOKED_free(r);
    return false;
}

/* The CA's CRL; it revokes revoked, or nothing when that is NULL. */
static bool make_crl(X509 *ca, EVP_PKEY *caKey, X509 *revoked, UA_ByteString *out) {
    X509_CRL *crl = X509_CRL_new();
    ASN1_TIME *now = X509_gmtime_adj(NULL, -3600);
    ASN1_TIME *next = X509_gmtime_adj(NULL, 86400);
    unsigned char *der = NULL;
    int len = 0;
    if(crl && now && next && X509_CRL_set_version(crl, 1) == 1 &&
       X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca)) == 1 &&
       X509_CRL_set1_lastUpdate(crl, now) == 1 && X509_CRL_set1_nextUpdate(crl, next) == 1 &&
       (!revoked || add_revoked(crl, revoked, now)) &&
       X509_CRL_sign(crl, caKey, EVP_sha256()) > 0)
        len = i2d_X509_CRL(crl, &der);
    bool ok = to_bytes(der, len, out);
    OPENSSL_free(der);
    ASN1_TIME_free(now);
    ASN1_TIME_free(next);
    X509_CRL_free(crl);
    return ok;
}

/* A CA, its CRL, and a server certificate with key that the CA issued. */
static bool make_chain(UA_ByteString *ca, UA_ByteString *crl, pair *server) {
    EVP_PKEY *caKey = EVP_RSA_gen(2048), *key = EVP_RSA_gen(2048);
    X509 *caCert = caKey ? issue("library test CA", caKey, NULL, caKey, true) : NULL;
    X509 *leaf = caCert && key ? issue("library test server", key, caCert, caKey, false) : NULL;
    unsigned char *a = NULL, *b = NULL, *k = NULL;
    bool ok = leaf != NULL;
    int alen = ok ? i2d_X509(caCert, &a) : 0;
    int blen = ok ? i2d_X509(leaf, &b) : 0;
    int klen = ok ? i2d_PrivateKey(key, &k) : 0;
    ok = ok && to_bytes(a, alen, ca) && to_bytes(b, blen, &server->cert) &&
         to_bytes(k, klen, &server->key) && make_crl(caCert, caKey, NULL, crl);
    OPENSSL_free(a);
    OPENSSL_free(b);
    OPENSSL_clear_free(k, klen > 0 ? (size_t)klen : 0);
    X509_free(leaf);
    X509_free(caCert);
    EVP_PKEY_free(caKey);
    EVP_PKEY_free(key);
    return CHECK(ok);
}

/* ---- 0013: issuer certificates with one subject name ---- */

/* A, B and E are CAs of one subject name, E with an EC key; A2 is A renewed.
 * X and Y issued each other. L is a server certificate of A, LX one of X. N and
 * the eight after it are CAs of other names. 0 ends a list. */
enum { A = 1, B, E, A2, OTHER, X, Y, L, LX, N, CERTS = N + 9 };
enum { CRL_A = 1, CRL_A_REVOKES_L, CRL_OTHER, CRL_X, CRL_Y, CRLS };
enum { KEY_A, KEY_B, KEY_E, KEY_OTHER, KEY_X, KEY_Y, KEY_LEAF, KEYS };

#define SENT_MAX 11

typedef struct {
    const char *name;
    int trusted[3], issuers[3], crls[3];
    int sent[SENT_MAX + 1];
    UA_StatusCode expected;
} issuer_case;

static const issuer_case issuer_cases[] = {
    {"pinned", {L, B}, {A}, {CRL_A}, {L}, UA_STATUSCODE_GOOD},
    {"pinned, other order", {B, L}, {A}, {CRL_A}, {L}, UA_STATUSCODE_GOOD},
    {"not pinned", {B}, {A}, {CRL_A}, {L}, UA_STATUSCODE_BADCERTIFICATEUNTRUSTED},
    {"revoked", {A, B}, {0}, {CRL_A_REVOKES_L}, {L}, UA_STATUSCODE_BADCERTIFICATEREVOKED},
    {"pinned and revoked", {L, B}, {A}, {CRL_A_REVOKES_L}, {L},
     UA_STATUSCODE_BADCERTIFICATEREVOKED},
    {"other key type first", {E, A}, {0}, {CRL_A}, {L}, UA_STATUSCODE_GOOD},
    {"other key type only", {E}, {0}, {CRL_A}, {L}, UA_STATUSCODE_BADCERTIFICATEINVALID},
    {"only the wrong CA", {B}, {0}, {CRL_A}, {L}, UA_STATUSCODE_BADCERTIFICATEINVALID},
    {"the right CA first", {A, B}, {0}, {CRL_A}, {L}, UA_STATUSCODE_GOOD},
    {"the right CA last", {B, A}, {0}, {CRL_A}, {L}, UA_STATUSCODE_GOOD},
    {"no CA of that name", {OTHER}, {0}, {CRL_OTHER, CRL_A}, {L},
     UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE},
    {"a renewed CA of the same key", {L}, {A, A2}, {CRL_A}, {L}, UA_STATUSCODE_GOOD},
    {"CAs that issued each other", {0}, {X, Y}, {CRL_X, CRL_Y}, {LX},
     UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE},
    {"ten certificates", {A}, {0}, {CRL_A},
     {L, A, N, N + 1, N + 2, N + 3, N + 4, N + 5, N + 6, N + 7}, UA_STATUSCODE_GOOD},
    {"eleven certificates", {A}, {0}, {CRL_A},
     {L, A, N, N + 1, N + 2, N + 3, N + 4, N + 5, N + 6, N + 7, N + 8},
     UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE},
};

static bool issuer_certs(EVP_PKEY **k, X509 **x) {
    static const char *const same = "library test CA";
    for(int i = 0; i < KEYS; i++) {
        k[i] = i == KEY_E ? EVP_EC_gen("P-256") : EVP_RSA_gen(2048);
        if(!k[i])
            return false;
    }
    x[A] = issue(same, k[KEY_A], NULL, k[KEY_A], true);
    x[B] = issue(same, k[KEY_B], NULL, k[KEY_B], true);
    x[E] = issue(same, k[KEY_E], NULL, k[KEY_E], true);
    x[A2] = issue(same, k[KEY_A], NULL, k[KEY_A], true);
    if(!x[A] || !x[A2] || ASN1_INTEGER_set(X509_get_serialNumber(x[A2]), 3) != 1 ||
       X509_sign(x[A2], k[KEY_A], EVP_sha256()) <= 0)
        return false;
    x[OTHER] = issue("library other CA", k[KEY_OTHER], NULL, k[KEY_OTHER], true);
    for(int i = 0; i < CERTS - N; i++) {
        char name[32];
        (void)snprintf(name, sizeof(name), "library CA %d", i);
        x[N + i] = issue(name, k[KEY_OTHER], NULL, k[KEY_OTHER], true);
    }
    /* the self-signed Y only gives X the name of its issuer */
    X509 *first = issue("library CA Y", k[KEY_Y], NULL, k[KEY_Y], true);
    x[X] = first ? issue("library CA X", k[KEY_X], first, k[KEY_Y], true) : NULL;
    X509_free(first);
    x[Y] = x[X] ? issue("library CA Y", k[KEY_Y], x[X], k[KEY_X], true) : NULL;
    x[L] = x[A] ? issue("library test server", k[KEY_LEAF], x[A], k[KEY_A], false) : NULL;
    x[LX] = x[X] ? issue("library test server", k[KEY_LEAF], x[X], k[KEY_X], false) : NULL;
    for(int i = 1; i < CERTS; i++)
        if(!x[i])
            return false;
    return true;
}

static bool issuer_encode(EVP_PKEY *const *k, X509 *const *x, UA_ByteString *cert,
                          UA_ByteString *crl) {
    for(int i = 1; i < CERTS; i++) {
        unsigned char *der = NULL;
        int len = i2d_X509(x[i], &der);
        bool ok = to_bytes(der, len, &cert[i]);
        OPENSSL_free(der);
        if(!ok)
            return false;
    }
    return make_crl(x[A], k[KEY_A], NULL, &crl[CRL_A]) &&
           make_crl(x[A], k[KEY_A], x[L], &crl[CRL_A_REVOKES_L]) &&
           make_crl(x[OTHER], k[KEY_OTHER], NULL, &crl[CRL_OTHER]) &&
           make_crl(x[X], k[KEY_X], NULL, &crl[CRL_X]) &&
           make_crl(x[Y], k[KEY_Y], NULL, &crl[CRL_Y]);
}

/* The entries that list names; the bytes stay with all. */
static size_t pick(const int *list, const UA_ByteString *all, UA_ByteString *out) {
    size_t n = 0;
    for(; list[n]; n++)
        out[n] = all[list[n]];
    return n;
}

static void run_issuer_case(const issuer_case *t, const UA_ByteString *cert,
                            const UA_ByteString *crl) {
    UA_ByteString trusted[2], issuers[2], crls[2];
    UA_TrustListDataType trust;
    UA_TrustListDataType_init(&trust);
    trust.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    trust.trustedCertificates = trusted;
    trust.trustedCertificatesSize = pick(t->trusted, cert, trusted);
    trust.issuerCertificates = issuers;
    trust.issuerCertificatesSize = pick(t->issuers, cert, issuers);
    trust.trustedCrls = crls;
    trust.trustedCrlsSize = pick(t->crls, crl, crls);

    /* what the peer sends: its certificate, then the others */
    unsigned char bytes[SENT_MAX * 2048];
    UA_ByteString sent = {0, bytes};
    for(size_t i = 0; t->sent[i]; i++) {
        const UA_ByteString *c = &cert[t->sent[i]];
        if(!CHECK(c->length <= sizeof(bytes) - sent.length))
            return;
        memcpy(bytes + sent.length, c->data, c->length);
        sent.length += c->length;
    }

    UA_CertificateGroup group;
    memset(&group, 0, sizeof(group));
    UA_NodeId id = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_StatusCode r =
        UA_CertificateGroup_Memorystore(&group, &id, &trust, UA_Log_Stdout, NULL);
    if(CHECK(r == UA_STATUSCODE_GOOD)) {
        r = group.verifyCertificate(&group, &sent);
        printf("%s: %s\n", t->name, UA_StatusCode_name(r));
        if(!CHECK(r == t->expected))
            fprintf(stderr, "  case \"%s\": expected %s\n", t->name,
                    UA_StatusCode_name(t->expected));
    }
    if(group.clear)
        group.clear(&group);
}

static void test_issuer_names(void) {
    EVP_PKEY *k[KEYS] = {0};
    X509 *x[CERTS] = {0};
    UA_ByteString cert[CERTS], crl[CRLS];
    memset(cert, 0, sizeof(cert));
    memset(crl, 0, sizeof(crl));
    if(CHECK(issuer_certs(k, x) && issuer_encode(k, x, cert, crl)))
        for(size_t i = 0; i < sizeof(issuer_cases) / sizeof(issuer_cases[0]); i++)
            run_issuer_case(&issuer_cases[i], cert, crl);
    for(int i = 0; i < CERTS; i++) {
        X509_free(x[i]);
        UA_ByteString_clear(&cert[i]);
    }
    for(int i = 0; i < CRLS; i++)
        UA_ByteString_clear(&crl[i]);
    for(int i = 0; i < KEYS; i++)
        EVP_PKEY_free(k[i]);
}

/* ---- the server ---- */

static UA_Server *server;
static pthread_t loop;
static int looping;

static void *loop_main(void *arg) {
    (void)arg;
    while(__atomic_load_n(&looping, __ATOMIC_SEQ_CST))
        (void)UA_Server_run_iterate(server, true);
    return NULL;
}

static bool loop_start(void) {
    __atomic_store_n(&looping, 1, __ATOMIC_SEQ_CST);
    return CHECK(pthread_create(&loop, NULL, loop_main, NULL) == 0);
}

/* Between loop_stop and loop_start the configuration may be changed. */
static void loop_stop(void) {
    __atomic_store_n(&looping, 0, __ATOMIC_SEQ_CST);
    CHECK(pthread_join(loop, NULL) == 0);
}

/* #None, Basic256Sha256 and the second policy (ECC when eccPair is set, else
 * RsaPss). The channel trust list holds the client certificate only. */
static UA_StatusCode configure(UA_ServerConfig *c, const pair *rsa, const pair *eccPair,
                               const pair *client) {
    UA_StatusCode r = UA_ServerConfig_setBasics_withPort(c, port);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_String_clear(&c->applicationDescription.applicationUri);
    c->applicationDescription.applicationUri = UA_STRING_ALLOC(SERVER_URI);
    UA_NodeId group = UA_NODEID_NUMERIC(
        0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_TrustListDataType trust;
    UA_TrustListDataType_init(&trust);
    trust.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    UA_ByteString trusted = client->cert;
    trust.trustedCertificates = &trusted;
    trust.trustedCertificatesSize = 1;
    r = UA_CertificateGroup_Memorystore(&c->secureChannelPKI, &group, &trust, c->logging, NULL);
    /* GetRejectedList reads both groups; the AcceptAll group has no list */
    UA_NodeId userGroup = UA_NODEID_NUMERIC(
        0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_CertificateGroup_Memorystore(&c->sessionPKI, &userGroup, &trust, c->logging, NULL);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    r = UA_ServerConfig_addSecurityPolicyNone(c, &rsa->cert);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_ServerConfig_addSecurityPolicyBasic256Sha256(c, &rsa->cert, &rsa->key);
    if(r == UA_STATUSCODE_GOOD)
        r = eccPair ? UA_ServerConfig_addSecurityPolicyEccNistP256(c, &eccPair->cert,
                                                                   &eccPair->key)
                    : UA_ServerConfig_addSecurityPolicyAes256Sha256RsaPss(c, &rsa->cert,
                                                                          &rsa->key);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_ServerConfig_addAllEndpoints(c);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_AccessControl_default(c, true, NULL, 0, NULL);
    return r;
}

static bool server_start(const pair *rsa, const pair *eccPair, const pair *client) {
    UA_ServerConfig c;
    memset(&c, 0, sizeof(c));
    c.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    if(!CHECK(configure(&c, rsa, eccPair, client) == UA_STATUSCODE_GOOD)) {
        UA_ServerConfig_clear(&c);
        return false;
    }
    server = UA_Server_newWithConfig(&c);
    if(!CHECK(server != NULL)) {
        UA_ServerConfig_clear(&c);
        return false;
    }
    return CHECK(UA_Server_run_startup(server) == UA_STATUSCODE_GOOD) && loop_start();
}

static void server_stop(void) {
    loop_stop();
    CHECK(UA_Server_run_shutdown(server) == UA_STATUSCODE_GOOD);
    CHECK(UA_Server_delete(server) == UA_STATUSCODE_GOOD);
    server = NULL;
}

/* ---- clients ---- */

static UA_Client *plain_client(void) {
    UA_Client *c = UA_Client_new();
    if(c && UA_ClientConfig_setDefault(UA_Client_getConfig(c)) != UA_STATUSCODE_GOOD) {
        UA_Client_delete(c);
        return NULL;
    }
    if(c)
        UA_Client_getConfig(c)->timeout = TIMEOUT_MS;
    return c;
}

/* SignAndEncrypt with the given policy; trusted is the server certificate or
 * its CA, crl the CA's CRL or NULL. */
static UA_Client *secure_client(const pair *app, const UA_ByteString *trusted,
                                const UA_ByteString *crl, const char *policy) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, app->cert, app->key, trusted, 1, crl,
                                            crl ? 1 : 0) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = TIMEOUT_MS;
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri = UA_STRING_ALLOC(policy);
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

/* The encoded form of any value, to compare two of them. */
static bool encode(const void *value, const UA_DataType *type, UA_ByteString *out) {
    UA_ByteString_clear(out);
    return UA_encodeBinary(value, type, out, NULL) == UA_STATUSCODE_GOOD;
}

static bool get_endpoints(UA_EndpointDescription **eps, size_t *n) {
    UA_Client *c = plain_client();
    if(!c)
        return false;
    UA_StatusCode r = UA_Client_getEndpoints(c, url, n, eps);
    UA_Client_delete(c);
    return r == UA_STATUSCODE_GOOD && *n > 0;
}

/* Every endpoint of the policy has this certificate, and there is one. */
static bool endpoints_have(const char *policy, const UA_ByteString *cert) {
    UA_EndpointDescription *eps = NULL;
    size_t n = 0, found = 0, wrong = 0;
    if(!get_endpoints(&eps, &n))
        return false;
    UA_String uri = UA_STRING((char *)(uintptr_t)policy);
    for(size_t i = 0; i < n; i++) {
        if(!UA_String_equal(&eps[i].securityPolicyUri, &uri))
            continue;
        found++;
        if(!UA_ByteString_equal(&eps[i].serverCertificate, cert))
            wrong++;
    }
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    return found > 0 && wrong == 0;
}

static bool connects(const pair *app, const UA_ByteString *trusted, const char *policy) {
    UA_Client *c = secure_client(app, trusted, NULL, policy);
    if(!c)
        return false;
    UA_StatusCode r = UA_Client_connect(c, url);
    UA_Client_delete(c);
    return r == UA_STATUSCODE_GOOD;
}

/* ---- 0009: an exchange with channels that are not open yet ---- */

static int tcp_connect(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct timeval tv = {TIMEOUT_MS / 1000, 0};
    if(fd >= 0 && (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
                   connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0)) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void put32(unsigned char *p, uint32_t v) {
    for(int i = 0; i < 4; i++)
        p[i] = (unsigned char)(v >> (8 * i));
}

/* Hello, and wait for the Acknowledge (OPC 10000-6 7.1.2). */
static bool hello(int fd) {
    unsigned char m[96] = "HELF";
    size_t urlLen = strlen(url), len = 32 + urlLen;
    if(len > sizeof(m))
        return false;
    put32(m + 4, (uint32_t)len);
    put32(m + 12, 65535);
    put32(m + 16, 65535);
    put32(m + 28, (uint32_t)urlLen);
    /* a String on the wire has no terminator */
    memcpy(m + 32, url, urlLen); /* NOLINT(bugprone-not-null-terminated-result) */
    unsigned char ack[64];
    return send(fd, m, len, 0) == (ssize_t)len && recv(fd, ack, sizeof(ack), 0) >= 28 &&
           memcmp(ack, "ACKF", 4) == 0;
}

static bool still_open(int fd) {
    unsigned char b;
    return recv(fd, &b, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN;
}

static void test_exchange_unopened(const pair *client) {
    pair rsa = {0}, next = {0}, ecc = {0};
    if(make_cert("CN=a", "URI:" SERVER_URI, false, &rsa) && make_cert("CN=b", "URI:" SERVER_URI, false, &next) &&
       make_cert("CN=e", "URI:" SERVER_URI, true, &ecc) && server_start(&rsa, &ecc, client)) {
        CHECK(endpoints_have(RSA_SHA256, &rsa.cert));
        int silent = tcp_connect(), greeted = tcp_connect();
        CHECK(silent >= 0 && greeted >= 0 && hello(greeted));
        CHECK(UA_Server_updateCertificate(
                  server, UA_NODEID_NULL,
                  UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE), next.cert,
                  &next.key) == UA_STATUSCODE_GOOD);
        CHECK(endpoints_have(RSA_SHA256, &next.cert));
        CHECK(connects(client, &next.cert, RSA_SHA256));
        CHECK(still_open(silent) && still_open(greeted));
        CHECK(close(silent) == 0 && close(greeted) == 0);
        server_stop();
    }
    pair_clear(&rsa);
    pair_clear(&next);
    pair_clear(&ecc);
}

/* ---- 0010: the exchange of an ECC certificate ---- */

static UA_StatusCode exchange(UA_UInt32 type, const pair *p) {
    return UA_Server_updateCertificate(server, UA_NODEID_NULL, UA_NODEID_NUMERIC(0, type),
                                       p->cert, &p->key);
}

static void test_exchange_ecc(const pair *client) {
    pair rsa = {0}, ecc = {0}, next = {0};
    if(make_cert("CN=a", "URI:" SERVER_URI, false, &rsa) && make_cert("CN=e", "URI:" SERVER_URI, true, &ecc) &&
       make_cert("CN=f", "URI:" SERVER_URI, true, &next) && server_start(&rsa, &ecc, client)) {
        CHECK(endpoints_have(ECC_P256, &ecc.cert));
        /* no policy has this type, and the null type of #None is not one */
        CHECK(exchange(UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE, &next) ==
              UA_STATUSCODE_BADINVALIDARGUMENT);
        CHECK(exchange(0, &next) == UA_STATUSCODE_BADINVALIDARGUMENT);
        CHECK(endpoints_have(ECC_P256, &ecc.cert) && endpoints_have(RSA_SHA256, &rsa.cert));
        CHECK(exchange(UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, &next) ==
              UA_STATUSCODE_GOOD);
        CHECK(endpoints_have(ECC_P256, &next.cert) && endpoints_have(RSA_SHA256, &rsa.cert));
        server_stop();
    }
    pair_clear(&rsa);
    pair_clear(&ecc);
    pair_clear(&next);
}

/* ---- 0011: the relay that reads what the server sends ---- */

#define RELAY_MAX 32
#define SEEN_MAX 16384

/* The OpenSecureChannel answer with a signing policy, as last seen. */
static struct {
    pthread_mutex_t lock;
    size_t size;
    size_t certLen;
    char policy[128];
    unsigned char cert[SEEN_MAX];
} opn = {.lock = PTHREAD_MUTEX_INITIALIZER};

static int listener = -1;
static UA_UInt16 relayPort;
static pthread_t relays[RELAY_MAX];
static size_t relaysStarted;
static pthread_t acceptor;

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* The asymmetric header follows the 12 bytes of the message header: the
 * policy URI and the SenderCertificate, each with its length (not encrypted). */
static void note_opn(const unsigned char *m, size_t size) {
    if(size < 16)
        return;
    size_t uriLen = get32(m + 12);
    if(uriLen >= sizeof(opn.policy) || size < 20 + uriLen)
        return;
    size_t certLen = get32(m + 16 + uriLen);
    /* a null certificate (#None) has the length -1 */
    if(certLen > sizeof(opn.cert) || size < 20 + uriLen + certLen)
        return;
    (void)pthread_mutex_lock(&opn.lock);
    opn.size = size;
    opn.certLen = certLen;
    memcpy(opn.policy, m + 16, uriLen);
    opn.policy[uriLen] = '\0';
    memcpy(opn.cert, m + 20 + uriLen, certLen);
    (void)pthread_mutex_unlock(&opn.lock);
}

/* Look at the complete messages in buf from *at on. */
static void scan(const unsigned char *buf, size_t len, size_t *at) {
    while(len - *at >= 8) {
        size_t size = get32(buf + *at + 4);
        if(size < 8 || size > len - *at)
            return;
        if(memcmp(buf + *at, "OPN", 3) == 0)
            note_opn(buf + *at, size);
        *at += size;
    }
}

static bool forward(int from, int to, unsigned char *seen, size_t *len, size_t *at) {
    unsigned char b[4096];
    ssize_t n = recv(from, b, sizeof(b), 0);
    if(n <= 0)
        return false;
    if(seen && len && at && (size_t)n <= SEEN_MAX - *len) {
        memcpy(seen + *len, b, (size_t)n);
        *len += (size_t)n;
        scan(seen, *len, at);
    }
    return send(to, b, (size_t)n, MSG_NOSIGNAL) == n;
}

static void *relay_main(void *arg) {
    int client = *(int *)arg, up = tcp_connect();
    free(arg);
    unsigned char *seen = malloc(SEEN_MAX);
    size_t len = 0, at = 0;
    bool open = up >= 0 && seen;
    while(open) {
        struct pollfd p[2] = {{client, POLLIN, 0}, {up, POLLIN, 0}};
        if(poll(p, 2, TIMEOUT_MS) <= 0)
            break;
        if(p[0].revents)
            open = forward(client, up, NULL, NULL, NULL);
        if(open && p[1].revents)
            open = forward(up, client, seen, &len, &at);
    }
    free(seen);
    if(up >= 0)
        (void)close(up);
    (void)close(client);
    return NULL;
}

static void *accept_main(void *arg) {
    (void)arg;
    while(relaysStarted < RELAY_MAX) {
        int *fd = malloc(sizeof(*fd));
        if(!fd)
            break;
        *fd = accept(listener, NULL, NULL);
        if(*fd < 0 || pthread_create(&relays[relaysStarted], NULL, relay_main, fd) != 0) {
            if(*fd >= 0)
                (void)close(*fd);
            free(fd);
            break;
        }
        relaysStarted++;
    }
    return NULL;
}

/* A port that the system chooses. */
static bool relay_start(void) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    relaysStarted = 0;
    if(!CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&a, sizeof(a)) == 0 &&
              listen(listener, RELAY_MAX) == 0 &&
              getsockname(listener, (struct sockaddr *)&a, &len) == 0))
        return false;
    relayPort = ntohs(a.sin_port);
    return CHECK(pthread_create(&acceptor, NULL, accept_main, NULL) == 0);
}

/* The clients are gone by now, so every connection has ended. */
static void relay_stop(void) {
    CHECK(shutdown(listener, SHUT_RDWR) == 0);
    CHECK(pthread_join(acceptor, NULL) == 0);
    for(size_t i = 0; i < relaysStarted; i++)
        CHECK(pthread_join(relays[i], NULL) == 0);
    CHECK(close(listener) == 0);
}

/* ---- 0011: the issuer certificates ---- */

static UA_StatusCode echo(UA_Server *s, const UA_NodeId *sessionId, void *sessionContext,
                          const UA_NodeId *methodId, void *methodContext,
                          const UA_NodeId *objectId, void *objectContext, size_t inputSize,
                          const UA_Variant *input, size_t outputSize, UA_Variant *output) {
    (void)s, (void)sessionId, (void)sessionContext, (void)methodId, (void)methodContext;
    (void)objectId, (void)objectContext, (void)inputSize, (void)input, (void)outputSize;
    (void)output;
    return UA_STATUSCODE_GOOD;
}

static bool add_method(UA_UInt32 id, size_t n, const UA_Argument *in, UA_MethodCallback fn) {
    UA_MethodAttributes a = UA_MethodAttributes_default;
    a.executable = true;
    a.userExecutable = true;
    char name[16];
    (void)snprintf(name, sizeof(name), "m%u", id);
    return CHECK(UA_Server_addMethodNode(server, UA_NODEID_NUMERIC(1, id),
                                         UA_NS0ID(OBJECTSFOLDER), UA_NS0ID(HASCOMPONENT),
                                         UA_QUALIFIEDNAME(1, name), a, fn, n, in, 0, NULL, NULL,
                                         NULL) == UA_STATUSCODE_GOOD);
}

static UA_StatusCode call(UA_Client *c, const UA_NodeId object, const UA_NodeId method, size_t n,
                          const UA_Variant *in) {
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, object, method, n, in, &nOut, &out);
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode call_own(UA_Client *c, UA_UInt32 method, size_t n, const UA_Variant *in) {
    return call(c, UA_NS0ID(OBJECTSFOLDER), UA_NODEID_NUMERIC(1, method), n, in);
}

typedef struct {
    UA_CreateSessionResponse response;
    bool done;
} session_answer;

static void on_session(UA_Client *c, void *userdata, UA_UInt32 requestId, void *response) {
    (void)c, (void)requestId;
    session_answer *a = userdata;
    a->done = UA_CreateSessionResponse_copy(response, &a->response) == UA_STATUSCODE_GOOD;
}

/* CreateSession alone, over a channel that has no Session yet. */
static bool create_session(UA_Client *c, const UA_CreateSessionRequest *req, session_answer *a) {
    UA_UInt32 id = 0;
    if(__UA_Client_AsyncService(c, req, &UA_TYPES[UA_TYPES_CREATESESSIONREQUEST], on_session,
                                &UA_TYPES[UA_TYPES_CREATESESSIONRESPONSE], a,
                                &id) != UA_STATUSCODE_GOOD)
        return false;
    UA_DateTime end = UA_DateTime_nowMonotonic() + TIMEOUT_MS * UA_DATETIME_MSEC;
    while(!a->done && UA_DateTime_nowMonotonic() < end)
        if(UA_Client_run_iterate(c, 100) != UA_STATUSCODE_GOOD)
            break;
    return a->done && a->response.responseHeader.serviceResult == UA_STATUSCODE_GOOD;
}

/* What the two services that carry the server certificate answer: the
 * endpoints, and certificate and endpoints of CreateSession. */
static bool server_answers(const pair *app, const UA_ByteString *ca, const UA_ByteString *crl,
                           const char *policy, const UA_ByteString *cert, UA_ByteString *ends,
                           UA_ByteString *session) {
    UA_EndpointDescription *eps = NULL;
    size_t n = 0;
    if(!get_endpoints(&eps, &n))
        return false;
    bool ok = true;
    for(size_t i = 0; i < n; i++)
        ok = ok && UA_ByteString_equal(&eps[i].serverCertificate, cert);
    UA_Variant all;
    UA_Variant_setArray(&all, eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    ok = ok && encode(&all, &UA_TYPES[UA_TYPES_VARIANT], ends);
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);

    UA_Client *c = secure_client(app, ca, crl, policy);
    if(!c || UA_Client_connectSecureChannel(c, url) != UA_STATUSCODE_GOOD) {
        UA_Client_delete(c);
        return false;
    }
    UA_Byte nonce[32] = {1};
    UA_CreateSessionRequest req;
    UA_CreateSessionRequest_init(&req);
    req.clientDescription.applicationUri = UA_STRING(CLIENT_URI);
    req.clientDescription.applicationType = UA_APPLICATIONTYPE_CLIENT;
    req.endpointUrl = UA_STRING(url);
    req.sessionName = UA_STRING("s");
    req.clientNonce.length = sizeof(nonce);
    req.clientNonce.data = nonce;
    req.clientCertificate = app->cert;
    req.requestedSessionTimeout = 1000;
    session_answer answer;
    memset(&answer, 0, sizeof(answer));
    UA_CreateSessionResponse *res = &answer.response;
    ok = create_session(c, &req, &answer) && ok &&
         UA_ByteString_equal(&res->serverCertificate, cert);
    UA_Variant_setArray(&all, res->serverEndpoints, res->serverEndpointsSize,
                        &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_ByteString list = UA_BYTESTRING_NULL;
    ok = ok && encode(&all, &UA_TYPES[UA_TYPES_VARIANT], &list);
    /* certificate and endpoints, one after the other */
    UA_ByteString_clear(session);
    ok = ok && UA_ByteString_allocBuffer(session, res->serverCertificate.length + list.length) ==
                   UA_STATUSCODE_GOOD;
    if(ok) {
        memcpy(session->data, res->serverCertificate.data, res->serverCertificate.length);
        memcpy(session->data + res->serverCertificate.length, list.data, list.length);
    }
    UA_ByteString_clear(&list);
    UA_Client_delete(c);
    UA_CreateSessionResponse_clear(res);
    return ok;
}

/* Connect through the relay and call a Method; the OpenSecureChannel answer is
 * then in opn. The client's own issuers are set when issuers is not NULL. */
static bool through_relay(const pair *app, const UA_ByteString *ca, const UA_ByteString *crl,
                          const char *policy, const UA_ByteString *issuers) {
    UA_Client *c = secure_client(app, ca, crl, policy);
    if(!c)
        return false;
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    bool ok = true;
    for(size_t i = 0; issuers && i < cc->securityPoliciesSize; i++)
        ok = ok && UA_ByteString_copy(issuers, &cc->securityPolicies[i].localCertificateIssuers) ==
                       UA_STATUSCODE_GOOD;
    for(size_t i = 0; issuers && i < cc->authSecurityPoliciesSize; i++)
        ok = ok && UA_ByteString_copy(issuers,
                                      &cc->authSecurityPolicies[i].localCertificateIssuers) ==
                       UA_STATUSCODE_GOOD;
    (void)pthread_mutex_lock(&opn.lock);
    opn.size = 0;
    opn.certLen = 0;
    opn.policy[0] = '\0';
    (void)pthread_mutex_unlock(&opn.lock);
    char through[64];
    (void)snprintf(through, sizeof(through), "opc.tcp://127.0.0.1:%u", relayPort);
    ok = ok && UA_Client_connect(c, through) == UA_STATUSCODE_GOOD &&
         call_own(c, 1, 0, NULL) == UA_STATUSCODE_GOOD;
    UA_Client_delete(c);
    return ok;
}

/* The SenderCertificate seen is cert followed by issuers (may be empty). */
static bool sender_is(const char *policy, const UA_ByteString *cert, const UA_ByteString *issuers) {
    (void)pthread_mutex_lock(&opn.lock);
    bool ok = strcmp(opn.policy, policy) == 0 && opn.certLen == cert->length + issuers->length &&
              memcmp(opn.cert, cert->data, cert->length) == 0 &&
              (issuers->length == 0 ||
               memcmp(opn.cert + cert->length, issuers->data, issuers->length) == 0);
    (void)pthread_mutex_unlock(&opn.lock);
    return ok;
}

static size_t opn_size(void) {
    (void)pthread_mutex_lock(&opn.lock);
    size_t n = opn.size;
    (void)pthread_mutex_unlock(&opn.lock);
    return n;
}

/* The server's member for one policy; the loop must not run. */
static bool set_issuers(const char *policy, const UA_ByteString *issuers) {
    UA_ServerConfig *c = UA_Server_getConfig(server);
    UA_String uri = UA_STRING((char *)(uintptr_t)policy);
    for(size_t i = 0; i < c->securityPoliciesSize; i++) {
        UA_SecurityPolicy *sp = &c->securityPolicies[i];
        if(!UA_String_equal(&sp->policyUri, &uri))
            continue;
        UA_ByteString_clear(&sp->localCertificateIssuers);
        return !issuers ||
               UA_ByteString_copy(issuers, &sp->localCertificateIssuers) == UA_STATUSCODE_GOOD;
    }
    return false;
}

typedef struct {
    UA_ByteString ca, crl;
    pair rsa;
    const pair *client;
} chain;

static void issuer_steps(const chain *t) {
    const UA_ByteString none = UA_BYTESTRING_NULL;
    UA_ByteString ends[2] = {{0}, {0}}, session[2] = {{0}, {0}};
    /* without issuers */
    CHECK(server_answers(t->client, &t->ca, &t->crl, RSA_SHA256, &t->rsa.cert, &ends[0],
                         &session[0]));
    CHECK(through_relay(t->client, &t->ca, &t->crl, RSA_SHA256, NULL));
    CHECK(sender_is(RSA_SHA256, &t->rsa.cert, &none));
    size_t plain = opn_size();
    CHECK(through_relay(t->client, &t->ca, &t->crl, RSA_PSS, NULL));
    size_t plainPss = opn_size();

    loop_stop();
    CHECK(set_issuers(RSA_SHA256, &t->ca));
    if(!loop_start())
        return;
    CHECK(server_answers(t->client, &t->ca, &t->crl, RSA_SHA256, &t->rsa.cert, &ends[1],
                         &session[1]));
    CHECK(ends[0].length > 0 && UA_ByteString_equal(&ends[0], &ends[1]));
    CHECK(session[0].length > 0 && UA_ByteString_equal(&session[0], &session[1]));
    /* the client sends its own issuers here, and clears them with its config */
    CHECK(through_relay(t->client, &t->ca, &t->crl, RSA_SHA256, &t->ca));
    CHECK(sender_is(RSA_SHA256, &t->rsa.cert, &t->ca));
    CHECK(opn_size() > plain);
    CHECK(through_relay(t->client, &t->ca, &t->crl, RSA_PSS, NULL));
    CHECK(sender_is(RSA_PSS, &t->rsa.cert, &none) && opn_size() == plainPss);

    loop_stop();
    CHECK(set_issuers(RSA_SHA256, NULL));
    if(!loop_start())
        return;
    CHECK(through_relay(t->client, &t->ca, &t->crl, RSA_SHA256, NULL));
    CHECK(sender_is(RSA_SHA256, &t->rsa.cert, &none) && opn_size() == plain);

    /* set again: the server clears it with its configuration */
    loop_stop();
    CHECK(set_issuers(RSA_SHA256, &t->ca));
    (void)loop_start();
    for(int i = 0; i < 2; i++) {
        UA_ByteString_clear(&ends[i]);
        UA_ByteString_clear(&session[i]);
    }
}

static void test_issuers(const pair *client) {
    chain t = {.client = client};
    if(make_chain(&t.ca, &t.crl, &t.rsa) && server_start(&t.rsa, NULL, client)) {
        if(add_method(1, 0, NULL, echo) && relay_start()) {
            issuer_steps(&t);
            relay_stop();
        }
        server_stop();
    }
    UA_ByteString_clear(&t.ca);
    UA_ByteString_clear(&t.crl);
    pair_clear(&t.rsa);
}

/* ---- 0012: empty Variants as null arguments ---- */

#define SEEN_ARGS 32

typedef struct {
    const UA_DataType *type;
    size_t length;
    bool scalar, pointer, null;
} seen_arg;

/* Written on the server thread, read after the call has been answered. */
static seen_arg seenArgs[SEEN_ARGS];
static size_t seenN;

static bool is_zero(const UA_Variant *v) {
    static const unsigned char zero[128];
    if(!v->type || !UA_Variant_isScalar(v) || v->type->memSize > sizeof(zero))
        return false;
    return UA_order(v->data, zero, v->type) == UA_ORDER_EQ;
}

static UA_StatusCode record(UA_Server *s, const UA_NodeId *sessionId, void *sessionContext,
                            const UA_NodeId *methodId, void *methodContext,
                            const UA_NodeId *objectId, void *objectContext, size_t inputSize,
                            const UA_Variant *input, size_t outputSize, UA_Variant *output) {
    (void)s, (void)sessionId, (void)sessionContext, (void)methodId, (void)methodContext;
    (void)objectId, (void)objectContext, (void)outputSize, (void)output;
    seenN = inputSize;
    for(size_t i = 0; i < inputSize && i < SEEN_ARGS; i++) {
        seen_arg *a = &seenArgs[i];
        a->type = input[i].type;
        a->length = input[i].arrayLength;
        a->scalar = input[i].type && UA_Variant_isScalar(&input[i]);
        a->pointer = input[i].data != NULL;
        a->null = a->scalar ? is_zero(&input[i]) : input[i].arrayLength == 0;
    }
    return UA_STATUSCODE_GOOD;
}

/* The DataTypes with a nullable scalar (OPC 10000-6 5.1.2) and two subtypes of
 * them; the client sends the value of the built-in type. */
static const struct {
    UA_UInt32 dataType;
    size_t builtIn;
} nullable[] = {
    {UA_NS0ID_STRING, UA_TYPES_STRING},
    {UA_NS0ID_DATETIME, UA_TYPES_DATETIME},
    {UA_NS0ID_GUID, UA_TYPES_GUID},
    {UA_NS0ID_BYTESTRING, UA_TYPES_BYTESTRING},
    {UA_NS0ID_XMLELEMENT, UA_TYPES_XMLELEMENT},
    {UA_NS0ID_NODEID, UA_TYPES_NODEID},
    {UA_NS0ID_EXPANDEDNODEID, UA_TYPES_EXPANDEDNODEID},
    {UA_NS0ID_QUALIFIEDNAME, UA_TYPES_QUALIFIEDNAME},
    {UA_NS0ID_LOCALIZEDTEXT, UA_TYPES_LOCALIZEDTEXT},
    {UA_NS0ID_LOCALEID, UA_TYPES_STRING},
    {UA_NS0ID_UTCTIME, UA_TYPES_DATETIME},
};
#define NULLABLE (sizeof(nullable) / sizeof(nullable[0]))

/* Arrays of other types, with the type the callback has to see. */
static const struct {
    UA_UInt32 dataType;
    size_t type;
} arrays[] = {
    {UA_NS0ID_DOUBLE, UA_TYPES_DOUBLE},
    {UA_NS0ID_BOOLEAN, UA_TYPES_BOOLEAN},
    {UA_NS0ID_STATUSCODE, UA_TYPES_STATUSCODE},
    {UA_NS0ID_MESSAGESECURITYMODE, UA_TYPES_MESSAGESECURITYMODE},
    {UA_NS0ID_ARGUMENT, UA_TYPES_ARGUMENT},
};
#define ARRAYS (sizeof(arrays) / sizeof(arrays[0]))

/* Scalars that have no null value, or ValueRanks that ask for neither. */
static const struct {
    UA_UInt32 dataType;
    UA_Int32 valueRank;
} refused[] = {
    {UA_NS0ID_BOOLEAN, UA_VALUERANK_SCALAR},
    {UA_NS0ID_INT32, UA_VALUERANK_SCALAR},
    {UA_NS0ID_DOUBLE, UA_VALUERANK_SCALAR},
    {UA_NS0ID_STATUSCODE, UA_VALUERANK_SCALAR},
    {UA_NS0ID_DURATION, UA_VALUERANK_SCALAR},
    {UA_NS0ID_MESSAGESECURITYMODE, UA_VALUERANK_SCALAR},
    {UA_NS0ID_RANGE, UA_VALUERANK_SCALAR},
    {UA_NS0ID_STRING, UA_VALUERANK_ANY},
    {UA_NS0ID_STRING, UA_VALUERANK_SCALAR_OR_ONE_DIMENSION},
};
#define REFUSED (sizeof(refused) / sizeof(refused[0]))

/* scalars, their arrays, the other arrays, BaseDataType scalar and array */
#define ACCEPTED (2 * NULLABLE + ARRAYS + 2)

static void argument(UA_Argument *a, UA_UInt32 dataType, UA_Int32 valueRank) {
    UA_Argument_init(a);
    a->name = UA_STRING("a");
    a->dataType = UA_NODEID_NUMERIC(0, dataType);
    a->valueRank = valueRank;
}

static bool add_methods(void) {
    UA_Argument in[ACCEPTED], no[REFUSED], matrix;
    for(size_t i = 0; i < NULLABLE; i++) {
        argument(&in[i], nullable[i].dataType, UA_VALUERANK_SCALAR);
        argument(&in[NULLABLE + i], nullable[i].dataType, UA_VALUERANK_ONE_DIMENSION);
    }
    for(size_t i = 0; i < ARRAYS; i++)
        argument(&in[2 * NULLABLE + i], arrays[i].dataType, UA_VALUERANK_ONE_OR_MORE_DIMENSIONS);
    argument(&in[ACCEPTED - 2], UA_NS0ID_BASEDATATYPE, UA_VALUERANK_SCALAR);
    argument(&in[ACCEPTED - 1], UA_NS0ID_BASEDATATYPE, UA_VALUERANK_ONE_DIMENSION);
    for(size_t i = 0; i < REFUSED; i++)
        argument(&no[i], refused[i].dataType, refused[i].valueRank);
    UA_UInt32 dims[2] = {0, 0};
    argument(&matrix, UA_NS0ID_INT32, 2);
    matrix.arrayDimensions = dims;
    matrix.arrayDimensionsSize = 2;
    return add_method(2, ACCEPTED, in, record) && add_method(3, REFUSED, no, record) &&
           add_method(4, 1, &matrix, record);
}

/* What the callback saw for scalar i and its array. */
static bool saw_nullable(size_t i) {
    const seen_arg *s = &seenArgs[i], *a = &seenArgs[NULLABLE + i];
    const UA_DataType *builtIn = &UA_TYPES[nullable[i].builtIn];
    /* a subtype may have a UA_DataType of its own, with the same layout */
    bool sType = s->type && s->type->typeKind == builtIn->typeKind;
    bool aType = a->type && a->type->typeKind == builtIn->typeKind;
    return sType && s->scalar && s->pointer && s->null && aType && !a->scalar && a->pointer &&
           a->null;
}

static void check_seen(void) {
    CHECK_EQ_INT(seenN, ACCEPTED);
    for(size_t i = 0; i < NULLABLE; i++)
        if(!CHECK(saw_nullable(i)))
            fprintf(stderr, "  DataType i=%u\n", nullable[i].dataType);
    for(size_t i = 0; i < ARRAYS; i++) {
        const seen_arg *a = &seenArgs[2 * NULLABLE + i];
        if(!CHECK(a->type == &UA_TYPES[arrays[i].type] && !a->scalar && a->pointer && a->null))
            fprintf(stderr, "  DataType i=%u\n", arrays[i].dataType);
    }
    /* BaseDataType takes the empty Variant as it is */
    CHECK(!seenArgs[ACCEPTED - 2].type && !seenArgs[ACCEPTED - 1].type);
}

/* Empty Variants, then the typed nulls a client can send: the callback sees
 * the same. An empty array of structures comes as ExtensionObjects. */
static void test_accepted(UA_Client *c) {
    UA_Variant in[ACCEPTED];
    memset(in, 0, sizeof(in));
    seenN = 0;
    CHECK(call_own(c, 2, ACCEPTED, in) == UA_STATUSCODE_GOOD);
    check_seen();
    seen_arg empty[SEEN_ARGS];
    memcpy(empty, seenArgs, sizeof(empty));

    static const unsigned char zero[128];
    for(size_t i = 0; i < NULLABLE; i++) {
        const UA_DataType *t = &UA_TYPES[nullable[i].builtIn];
        UA_Variant_setScalar(&in[i], (void *)(uintptr_t)zero, t);
        UA_Variant_setArray(&in[NULLABLE + i], UA_EMPTY_ARRAY_SENTINEL, 0, t);
    }
    for(size_t i = 0; i < ARRAYS; i++)
        UA_Variant_setArray(&in[2 * NULLABLE + i], UA_EMPTY_ARRAY_SENTINEL, 0,
                            &UA_TYPES[arrays[i].type]);
    seenN = 0;
    CHECK(call_own(c, 2, ACCEPTED, in) == UA_STATUSCODE_GOOD);
    for(size_t i = 0; i + 3 < ACCEPTED; i++) {
        const seen_arg *a = &empty[i], *b = &seenArgs[i];
        if(!CHECK(a->type == b->type && a->scalar == b->scalar && a->null == b->null))
            fprintf(stderr, "  argument %zu\n", i);
    }
}

/* Every argument gets its own Bad_TypeMismatch, as before. */
static void test_refused(UA_Client *c) {
    UA_Variant in[REFUSED];
    memset(in, 0, sizeof(in));
    UA_CallMethodRequest item;
    UA_CallMethodRequest_init(&item);
    item.objectId = UA_NS0ID(OBJECTSFOLDER);
    item.methodId = UA_NODEID_NUMERIC(1, 3);
    item.inputArguments = in;
    item.inputArgumentsSize = REFUSED;
    UA_CallRequest req;
    UA_CallRequest_init(&req);
    req.methodsToCall = &item;
    req.methodsToCallSize = 1;
    UA_CallResponse res = UA_Client_Service_call(c, req);
    if(CHECK(res.responseHeader.serviceResult == UA_STATUSCODE_GOOD && res.resultsSize == 1)) {
        const UA_CallMethodResult *r = &res.results[0];
        CHECK(r->statusCode == UA_STATUSCODE_BADINVALIDARGUMENT);
        if(CHECK_EQ_INT(r->inputArgumentResultsSize, REFUSED))
            for(size_t i = 0; i < REFUSED; i++)
                if(!CHECK(r->inputArgumentResults[i] == UA_STATUSCODE_BADTYPEMISMATCH))
                    fprintf(stderr, "  refused argument %zu\n", i);
    }
    UA_CallResponse_clear(&res);
    UA_Variant matrix;
    UA_Variant_init(&matrix);
    seenN = 0;
    CHECK(call_own(c, 4, 1, &matrix) == UA_STATUSCODE_GOOD);
    CHECK(seenN == 1 && seenArgs[0].type == &UA_TYPES[UA_TYPES_INT32] && seenArgs[0].pointer &&
          !seenArgs[0].scalar && seenArgs[0].length == 0);
}

#define GROUP UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP
#define TL(x) UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##x

/* The library's own Methods with nothing but empty Variants. A status of the
 * Call, whatever it is, is an answer; a lost server is not. */
static const struct {
    UA_UInt32 object, method;
    size_t n;
    UA_StatusCode expected;
} own[] = {
    {UA_NS0ID_SERVERCONFIGURATION, UA_NS0ID_SERVERCONFIGURATION_UPDATECERTIFICATE, 6,
     UA_STATUSCODE_BADNOTSUPPORTED},
    {UA_NS0ID_SERVERCONFIGURATION, UA_NS0ID_SERVERCONFIGURATION_CREATESIGNINGREQUEST, 5,
     UA_STATUSCODE_BADINVALIDARGUMENT},
    {UA_NS0ID_SERVERCONFIGURATION, UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST, 0,
     UA_STATUSCODE_GOOD},
    {UA_NS0ID_SERVERCONFIGURATION, UA_NS0ID_SERVERCONFIGURATION_APPLYCHANGES, 0,
     UA_STATUSCODE_BADNOTHINGTODO},
    {TL(OPEN), TL(OPEN), 1, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(OPENWITHMASKS), 1, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(CLOSE), 1, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(READ), 2, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(WRITE), 2, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(GETPOSITION), 1, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(SETPOSITION), 2, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(CLOSEANDUPDATE), 1, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(ADDCERTIFICATE), 2, UA_STATUSCODE_BADINVALIDARGUMENT},
    {TL(OPEN), TL(REMOVECERTIFICATE), 2, UA_STATUSCODE_BADINVALIDARGUMENT},
    {UA_NS0ID_SERVER, UA_NS0ID_SERVER_GETMONITOREDITEMS, 1, UA_STATUSCODE_BADINVALIDARGUMENT},
    {UA_NS0ID_SERVER, UA_NS0ID_SERVER_RESENDDATA, 1, UA_STATUSCODE_BADINVALIDARGUMENT},
};

static void test_own_methods(UA_Client *c) {
    UA_Variant in[8];
    memset(in, 0, sizeof(in));
    UA_NodeId list = UA_NODEID_NUMERIC(
        0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
    for(size_t i = 0; i < sizeof(own) / sizeof(own[0]); i++) {
        /* the TrustList Methods are called on the TrustList Object */
        UA_NodeId object = own[i].object == TL(OPEN) ? list : UA_NODEID_NUMERIC(0, own[i].object);
        UA_StatusCode r =
            call(c, object, UA_NODEID_NUMERIC(0, own[i].method), own[i].n, in);
        if(!CHECK(r == own[i].expected))
            fprintf(stderr, "  Method i=%u: %s\n", own[i].method, UA_StatusCode_name(r));
    }
}

/* The callbacks that the typed arguments let in, with null values for the
 * rest. */
static void test_own_callbacks(UA_Client *c) {
    UA_NodeId config = UA_NS0ID(SERVERCONFIGURATION);
    UA_NodeId list = UA_NODEID_NUMERIC(
        0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
    UA_Variant in[5];

    UA_NodeId group = UA_NODEID_NUMERIC(0, GROUP);
    UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_Boolean no = false, yes = true;
    memset(in, 0, sizeof(in));
    UA_Variant_setScalar(&in[0], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &no, &UA_TYPES[UA_TYPES_BOOLEAN]);
    CHECK(call(c, config, UA_NS0ID(SERVERCONFIGURATION_CREATESIGNINGREQUEST), 5, in) ==
          UA_STATUSCODE_GOOD);

    memset(in, 0, sizeof(in));
    UA_Variant_setScalar(&in[1], &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    CHECK(call(c, list, UA_NODEID_NUMERIC(0, TL(ADDCERTIFICATE)), 2, in) ==
          UA_STATUSCODE_BADCERTIFICATEINVALID);

    /* Write with no data: open for writing, write, close */
    UA_Byte mode = UA_OPENFILEMODE_WRITE | UA_OPENFILEMODE_ERASEEXISTING;
    UA_Variant arg;
    UA_Variant_setScalar(&arg, &mode, &UA_TYPES[UA_TYPES_BYTE]);
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r =
        UA_Client_call(c, list, UA_NODEID_NUMERIC(0, TL(OPEN)), 1, &arg, &nOut, &out);
    if(CHECK(r == UA_STATUSCODE_GOOD && nOut == 1 &&
             UA_Variant_hasScalarType(out, &UA_TYPES[UA_TYPES_UINT32]))) {
        memset(in, 0, sizeof(in));
        in[0] = out[0];
        CHECK(call(c, list, UA_NODEID_NUMERIC(0, TL(WRITE)), 2, in) == UA_STATUSCODE_GOOD);
        CHECK(call(c, list, UA_NODEID_NUMERIC(0, TL(CLOSE)), 1, in) == UA_STATUSCODE_GOOD);
    }
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);

    /* last: a certificate that is not there */
    memset(in, 0, sizeof(in));
    UA_Variant_setScalar(&in[1], &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    CHECK(call(c, list, UA_NODEID_NUMERIC(0, TL(REMOVECERTIFICATE)), 2, in) ==
          UA_STATUSCODE_BADINVALIDARGUMENT);
}

/* Acknowledge has two nullable arguments, so the callback runs. */
static void test_acknowledge(UA_Client *c) {
    UA_NodeId condition = UA_NODEID_NULL;
    CHECK(UA_Server_createCondition(server, UA_NODEID_NULL,
                                    UA_NS0ID(ACKNOWLEDGEABLECONDITIONTYPE),
                                    UA_QUALIFIEDNAME(1, "condition"), UA_NS0ID(SERVER),
                                    UA_NS0ID(HASCOMPONENT), &condition) == UA_STATUSCODE_GOOD);
    UA_Variant in[2];
    memset(in, 0, sizeof(in));
    UA_StatusCode r = call(c, condition, UA_NS0ID(ACKNOWLEDGEABLECONDITIONTYPE_ACKNOWLEDGE), 2, in);
    printf("Acknowledge with empty arguments: %s\n", UA_StatusCode_name(r));
    CHECK(r != UA_STATUSCODE_BADINVALIDARGUMENT && r != UA_STATUSCODE_BADCONNECTIONCLOSED &&
          r != UA_STATUSCODE_BADTIMEOUT);
    UA_NodeId_clear(&condition);
}

static void test_null_arguments(const pair *client) {
    pair rsa = {0};
    if(make_cert("CN=a", "URI:" SERVER_URI, false, &rsa) && server_start(&rsa, NULL, client)) {
        UA_Client *c = plain_client();
        if(CHECK(c != NULL) && add_methods() &&
           CHECK(UA_Client_connect(c, url) == UA_STATUSCODE_GOOD)) {
            test_accepted(c);
            test_refused(c);
            test_own_methods(c);
            test_acknowledge(c);
            test_own_callbacks(c);
        }
        UA_Client_delete(c);
        server_stop();
    }
    pair_clear(&rsa);
}

int main(void) {
    port = (UA_UInt16)(8000 + (getpid() % 1000));
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", port);
    pair client = {0};
    test_issuer_names();
    if(make_cert("CN=client", "URI:" CLIENT_URI, false, &client)) {
        test_exchange_unopened(&client);
        test_exchange_ecc(&client);
        test_issuers(&client);
        test_null_arguments(&client);
    }
    pair_clear(&client);
    return CHECK_DONE();
}
