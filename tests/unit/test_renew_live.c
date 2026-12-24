/* OpenGDS unit test: the GDS's own certificate is exchanged while the server
 * runs (gds_server_set_own_cert; OPC 10000-12 §7.10.9), over the wire:
 *   exchange    a pair that does not fit is refused and nothing changes; after
 *               the exchange every endpoint, None included, shows the new
 *               certificate, the old SecureChannel is closed, a client
 *               connects with each SecurityPolicy, and an X509IdentityToken of
 *               StartRequestToken is signed over the new certificate (§9.6.6).
 *               The server is configured with its CA certificate after its
 *               own: the OpenSecureChannel answer carries the CA of the
 *               certificate in place (OPC 10000-6 §6.7.2.3), also of one of
 *               another CA, handed with or without that CA's certificate
 *   connecting  a renewal while clients are connecting (a TCP connection only,
 *               Hello acknowledged, a SecureChannel without a Session, a
 *               Session created and not activated, an activated Session)
 *               leaves the server running and answering
 * Usage: test_renew_live <dir> exchange|connecting
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_highlevel_async.h>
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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client/gdsc_session.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "common/ids.h"
#include "gds_jwt.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI   "urn:opengds:test:renew-live"
#define CLIENT_URI "urn:opengds:test:renew-live:client"
#define RESOURCE   "urn:opengds:test:renew-live:target"
#define PASSWORD   "renew-live-test-pw"
#define POLICY(n)  "http://opcfoundation.org/UA/SecurityPolicy#" n
#define B256       POLICY("Basic256Sha256")

#define ID_START  95 /* AuthorizationServiceType */
#define ID_FINISH 98

typedef struct {
    UA_ByteString cert, key;
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    UA_ByteString caCert, caCrl;
    pair old, new, svc, app, admin;
    UA_ByteString ca2Cert;
    pair foreign; /* a certificate for the GDS of another CA, ca2Cert */
    UA_UInt16 port;
    char url[64];
} fixture;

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

/* A new key and its certificate from the GDS CA for the record of app */
static bool issue(fixture *f, gds_ca *ca, const UA_Guid *app, pair *out) {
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
    q.appId = *app;
    q.groupId = UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP;
    q.certType = UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE;
    q.state = GDS_REQ_RECEIVED;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gds_ca_issued is;
    memset(&is, 0, sizeof(is));
    if(kl > 0 && cl > 0 && gds_guid_random(&q.id) == GDS_OK &&
       gds_buf_dup(c, (size_t)cl, &q.csr) == GDS_OK &&
       gds_store_app_get(f->store, app, &rec) == GDS_OK) {
        gds_ca_subject subj = {&q.id, &rec, q.groupId, q.certType};
        ok = gds_ca_sign_csr(ca, &subj, &q.csr, &is) == GDS_OK &&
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

static gds_buf view(const UA_ByteString *b) {
    return (gds_buf){b->data, b->length};
}

static gds_status set_pair(gds_server *s, const UA_ByteString *cert, const UA_ByteString *key) {
    const gds_buf c = view(cert), k = view(key);
    return gds_server_set_own_cert(s, &c, &k);
}

/* ---- clients ---- */

static bool dropped; /* the watched client's SecureChannel was not open once */

static void on_state(UA_Client *c, UA_SecureChannelState channel, UA_SessionState session,
                     UA_StatusCode status) {
    (void)c, (void)session, (void)status;
    if(channel != UA_SECURECHANNELSTATE_OPEN)
        dropped = true;
}

/* The application of the GDS CA, over policy, not connected yet */
static UA_Client *app_client(fixture *f, const char *policy) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, f->app.cert, f->app.key, &f->caCert, 1,
                                            &f->caCrl, 1) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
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

/* user NULL: anonymous */
static UA_Client *connect_app(fixture *f, const char *policy, const char *user) {
    UA_Client *c = app_client(f, policy);
    if(!c)
        return NULL;
    UA_StatusCode r = user ? UA_Client_connectUsername(c, f->url, user, PASSWORD)
                           : UA_Client_connect(c, f->url);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "connect %s: %s\n", policy, UA_StatusCode_name(r));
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

static UA_StatusCode read_state(UA_Client *c) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = UA_Client_readValueAttribute(
        c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE), &v);
    UA_Variant_clear(&v);
    return r;
}

/* GetEndpoints over None: how many, and do they all show cert? */
static bool endpoints_show(fixture *f, const UA_ByteString *cert) {
    UA_Client *c = UA_Client_new();
    if(!c)
        return false;
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    cc->timeout = CLIENT_TIMEOUT_MS;
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    bool none = false;
    bool ok = UA_Client_getEndpoints(c, f->url, &n, &eps) == UA_STATUSCODE_GOOD && n == 4;
    const UA_String noneUri = UA_STRING(POLICY("None"));
    for(size_t i = 0; ok && i < n; i++) {
        ok = UA_ByteString_equal(&eps[i].serverCertificate, cert);
        none = none || UA_String_equal(&eps[i].securityPolicyUri, &noneUri);
    }
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
    return ok && none;
}

/* A SecureChannel without a Session */
static UA_Client *open_channel(fixture *f) {
    UA_Client *c = app_client(f, B256);
    if(c && UA_Client_connectSecureChannel(c, f->url) != UA_STATUSCODE_GOOD) {
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

static void on_created(UA_Client *c, void *out, UA_UInt32 requestId, void *response) {
    (void)c, (void)requestId;
    const UA_CreateSessionResponse *res = response;
    *(int *)out = res->responseHeader.serviceResult == UA_STATUSCODE_GOOD &&
                          !UA_NodeId_isNull(&res->sessionId)
                      ? 1
                      : -1;
}

/* A Session on it that is not activated */
static bool create_session(fixture *f, UA_Client *c) {
    uint8_t nonce[32];
    memset(nonce, 3, sizeof(nonce));
    UA_CreateSessionRequest req;
    UA_CreateSessionRequest_init(&req);
    req.clientDescription.applicationUri = UA_STRING(CLIENT_URI);
    req.clientDescription.applicationType = UA_APPLICATIONTYPE_CLIENT;
    req.endpointUrl = UA_STRING(f->url);
    req.clientNonce = (UA_ByteString){sizeof(nonce), nonce};
    req.clientCertificate = f->app.cert;
    req.requestedSessionTimeout = 60000;
    int created = 0;
    if(__UA_Client_AsyncService(c, &req, &UA_TYPES[UA_TYPES_CREATESESSIONREQUEST], on_created,
                                &UA_TYPES[UA_TYPES_CREATESESSIONRESPONSE], &created,
                                NULL) != UA_STATUSCODE_GOOD)
        return false;
    for(int i = 0; i < 300 && created == 0; i++)
        (void)UA_Client_run_iterate(c, 100);
    return created == 1;
}

/* ---- StartRequestToken with an X509IdentityToken (§9.6.6) ---- */

static bool sign_x509(const UA_ByteString *key, const UA_ByteString *gdsCert,
                      const UA_ByteString *sd, UA_SignatureData *sig) {
    const unsigned char *p = key->data;
    EVP_PKEY *pk = d2i_AutoPrivateKey(NULL, &p, (long)key->length);
    size_t n = gdsCert->length + sd->length, sl = 0;
    unsigned char *data = malloc(n);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    bool ok = false;
    if(pk && data && mc) {
        memcpy(data, gdsCert->data, gdsCert->length);
        memcpy(data + gdsCert->length, sd->data, sd->length);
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

/* FinishRequestToken's answer to a signature over signedCert || ServiceData */
static UA_StatusCode token_over(fixture *f, UA_Client *c, const UA_ByteString *signedCert) {
    UA_UInt16 ns = 0;
    UA_StatusCode r = UA_Client_getNamespaceIndex(
        c, UA_STRING("http://opcfoundation.org/UA/GDS/"), &ns);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const UA_NodeId service = UA_NODEID_STRING(ns, "AuthorizationServices.OpenGDS");
    uint8_t nonce[32];
    memset(nonce, 7, sizeof(nonce));
    UA_ByteString rd = {sizeof(nonce), nonce};
    UA_String res = UA_STRING(RESOURCE), policy = UA_STRING("opengds-x509");
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &res, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &policy, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &rd, &UA_TYPES[UA_TYPES_BYTESTRING]);
    size_t n = 0;
    UA_Variant *out = NULL;
    r = UA_Client_call(c, service, UA_NODEID_NUMERIC(ns, ID_START), 3, in, &n, &out);
    UA_ByteString sd = UA_BYTESTRING_NULL;
    UA_Guid id = {0, 0, 0, {0}};
    if(r == UA_STATUSCODE_GOOD && n == 2) {
        id = *(UA_Guid *)out[1].data;
        r = UA_ByteString_copy(out[0].data, &sd);
    }
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_SignatureData sig;
    UA_SignatureData_init(&sig);
    if(r == UA_STATUSCODE_GOOD && !sign_x509(&f->admin.key, signedCert, &sd, &sig))
        r = UA_STATUSCODE_BADINTERNALERROR;
    if(r == UA_STATUSCODE_GOOD) {
        UA_X509IdentityToken x;
        UA_X509IdentityToken_init(&x);
        x.policyId = policy;
        x.certificateData = f->admin.cert;
        UA_ExtensionObject eo;
        UA_ExtensionObject_setValue(&eo, &x, &UA_TYPES[UA_TYPES_X509IDENTITYTOKEN]);
        UA_Variant_setScalar(&in[0], &id, &UA_TYPES[UA_TYPES_GUID]);
        UA_Variant_setArray(&in[1], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[2], &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        UA_Variant_setScalar(&in[3], &sig, &UA_TYPES[UA_TYPES_SIGNATUREDATA]);
        n = 0;
        out = NULL;
        r = UA_Client_call(c, service, UA_NODEID_NUMERIC(ns, ID_FINISH), 4, in, &n, &out);
        UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    }
    UA_SignatureData_clear(&sig);
    UA_ByteString_clear(&sd);
    return r;
}

/* ---- connections without a SecureChannel ---- */

static int tcp_connect(UA_UInt16 port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    const struct timeval t = {CLIENT_TIMEOUT_MS / 1000, 0};
    if(fd >= 0 && (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t)) != 0 ||
                   connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0)) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void put32(uint8_t *p, uint32_t v) {
    for(int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* Hello, answered with Acknowledge (OPC 10000-6 §7.1.2) */
static bool hello(const fixture *f, int fd) {
    uint8_t m[128] = {'H', 'E', 'L', 'F'};
    const size_t url = strlen(f->url), len = 32 + url;
    if(len > sizeof(m))
        return false;
    put32(m + 4, (uint32_t)len);
    put32(m + 12, 65536); /* ReceiveBufferSize */
    put32(m + 16, 65536); /* SendBufferSize */
    put32(m + 28, (uint32_t)url);
    memcpy(m + 32, f->url, url);
    uint8_t ack[64];
    return send(fd, m, len, MSG_NOSIGNAL) == (ssize_t)len &&
           recv(fd, ack, sizeof(ack), 0) >= 4 && memcmp(ack, "ACKF", 4) == 0;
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
    for(int i = 0; i < 200; i++) {
        int fd = tcp_connect(port);
        if(fd >= 0) {
            (void)close(fd);
            return true;
        }
        (void)usleep(50000);
    }
    return false;
}

/* Has the watched client lost its channel within 30 s? */
static bool cut_off(UA_Client *c) {
    for(int i = 0; i < 300 && !dropped; i++)
        (void)UA_Client_run_iterate(c, 100);
    return dropped;
}

static UA_Client *watched(fixture *f) {
    UA_Client *c = connect_app(f, B256, NULL);
    if(c) {
        UA_Client_getConfig(c)->stateCallback = on_state;
        dropped = false;
    }
    return c;
}

/* cert and after it: ca (NULL: nothing) */
static bool chain_of(const UA_ByteString *cert, const UA_ByteString *ca, UA_ByteString *out) {
    const size_t cl = ca ? ca->length : 0;
    if(!cert || UA_ByteString_allocBuffer(out, cert->length + cl) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, cert->data, cert->length);
    if(cl)
        memcpy(out->data + cert->length, ca->data, cl);
    return true;
}

/* Is the OpenSecureChannel answer cert followed by ca? */
static bool sends(fixture *f, const UA_ByteString *cert, const UA_ByteString *ca) {
    UA_Client *c = UA_Client_new();
    if(!c)
        return false;
    UA_Client_getConfig(c)->timeout = CLIENT_TIMEOUT_MS;
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    const UA_String policy = UA_STRING(B256);
    bool ok = false;
    UA_ByteString want = UA_BYTESTRING_NULL;
    if(UA_Client_getEndpoints(c, f->url, &n, &eps) == UA_STATUSCODE_GOOD && chain_of(cert, ca, &want)) {
        for(size_t i = 0; i < n; i++) {
            if(!UA_String_equal(&eps[i].securityPolicyUri, &policy))
                continue;
            const gds_buf own = view(&f->app.cert), key = view(&f->app.key);
            gds_buf got = {0};
            ok = gdsc_fetch_server_chain(f->url, &eps[i], &own, &key, CLIENT_TIMEOUT_MS, &got) ==
                     UA_STATUSCODE_GOOD &&
                 got.len == want.length && memcmp(got.data, want.data, got.len) == 0;
            gds_buf_free(&got);
        }
    }
    UA_ByteString_clear(&want);
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
    return ok;
}

/* The CA certificates after an exchange belong to the certificate in place */
static void test_other_ca(fixture *f, gds_server *s) {
    UA_ByteString with = UA_BYTESTRING_NULL, wrong = UA_BYTESTRING_NULL;
    if(!CHECK(chain_of(&f->foreign.cert, &f->ca2Cert, &with) &&
              chain_of(&f->new.cert, &f->ca2Cert, &wrong)))
        goto done;
    CHECK(sends(f, &f->old.cert, &f->caCert));
    /* another CA's certificate is not above this one: nothing changes */
    CHECK_EQ_INT(set_pair(s, &wrong, &f->new.key), GDS_EINVAL);
    CHECK(sends(f, &f->old.cert, &f->caCert));
    CHECK_EQ_INT(set_pair(s, &with, &f->foreign.key), GDS_OK);
    CHECK(endpoints_show(f, &f->foreign.cert));
    CHECK(sends(f, &f->foreign.cert, &f->ca2Cert));
    /* the same certificate without its CA: the old CA does not follow it,
     * and no channel is closed for that */
    CHECK_EQ_INT(set_pair(s, &f->foreign.cert, &f->foreign.key), GDS_OK);
    CHECK(sends(f, &f->foreign.cert, NULL));
    CHECK_EQ_INT(set_pair(s, &f->old.cert, &f->old.key), GDS_OK);
    CHECK(sends(f, &f->old.cert, &f->caCert));
done:
    UA_ByteString_clear(&with);
    UA_ByteString_clear(&wrong);
}

static void test_exchange(fixture *f, gds_server *s) {
    CHECK(endpoints_show(f, &f->old.cert));
    UA_Client *held = watched(f);
    if(!CHECK(held != NULL))
        return;
    CHECK_EQ_INT(read_state(held), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(token_over(f, held, &f->old.cert), UA_STATUSCODE_GOOD);

    /* refused: another key, a byte too few, none at all */
    UA_ByteString cut = {f->new.cert.length - 1, f->new.cert.data};
    CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->old.key), GDS_EINVAL);
    CHECK_EQ_INT(set_pair(s, &cut, &f->new.key), GDS_EINVAL);
    CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->new.cert), GDS_EINVAL);
    CHECK_EQ_INT(set_pair(s, &f->new.cert, &UA_BYTESTRING_NULL), GDS_EINVAL);
    CHECK(endpoints_show(f, &f->old.cert));
    CHECK_EQ_INT(read_state(held), UA_STATUSCODE_GOOD);
    CHECK(!dropped);

    CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->new.key), GDS_OK);
    CHECK(endpoints_show(f, &f->new.cert));
    CHECK(sends(f, &f->new.cert, &f->caCert)); /* renewed by the same CA */
    CHECK(cut_off(held));
    UA_Client_getConfig(held)->stateCallback = NULL;
    drop(held);

    static const char *const policies[] = {B256, POLICY("Aes128_Sha256_RsaOaep"),
                                           POLICY("Aes256_Sha256_RsaPss")};
    for(size_t i = 0; i < 3; i++) {
        /* the OpenSecureChannel is encrypted for the certificate GetEndpoints
         * shows; the password, on the first, likewise */
        UA_Client *c = connect_app(f, policies[i], i == 0 ? "pw" : NULL);
        if(!CHECK(c != NULL))
            continue;
        CHECK_EQ_INT(read_state(c), UA_STATUSCODE_GOOD);
        if(i == 0) {
            CHECK_EQ_INT(token_over(f, c, &f->new.cert), UA_STATUSCODE_GOOD);
            CHECK_EQ_INT(token_over(f, c, &f->old.cert), UA_STATUSCODE_BADIDENTITYTOKENREJECTED);
        }
        drop(c);
    }

    /* the pair that is in place: nothing is closed */
    UA_Client *same = watched(f);
    if(!CHECK(same != NULL))
        return;
    CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->new.key), GDS_OK);
    for(int i = 0; i < 20; i++)
        (void)UA_Client_run_iterate(same, 100);
    CHECK(!dropped);
    CHECK_EQ_INT(read_state(same), UA_STATUSCODE_GOOD);
    CHECK(!dropped);
    /* and another one is exchanged as before */
    CHECK_EQ_INT(set_pair(s, &f->old.cert, &f->old.key), GDS_OK);
    CHECK(cut_off(same));
    UA_Client_getConfig(same)->stateCallback = NULL;
    drop(same);
    CHECK(endpoints_show(f, &f->old.cert));
    test_other_ca(f, s);
}

static void test_connecting(fixture *f, gds_server *s) {
    int silent = tcp_connect(f->port), greeted = tcp_connect(f->port);
    UA_Client *channel = open_channel(f), *created = open_channel(f);
    UA_Client *held = watched(f); /* accepted after those above */
    if(CHECK(silent >= 0 && greeted >= 0 && channel != NULL && created != NULL && held != NULL) &&
       CHECK(hello(f, greeted)) && CHECK(create_session(f, created))) {
        CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->new.key), GDS_OK);
        CHECK(cut_off(held));
        UA_Client_getConfig(held)->stateCallback = NULL;
        CHECK(endpoints_show(f, &f->new.cert));
        CHECK(hello(f, silent)); /* it may still go on */
        UA_Client *c = connect_app(f, B256, NULL);
        if(CHECK(c != NULL))
            CHECK_EQ_INT(read_state(c), UA_STATUSCODE_GOOD);
        drop(c);
    }
    drop(held);
    drop(created);
    drop(channel);
    if(silent >= 0)
        (void)close(silent);
    if(greeted >= 0)
        (void)close(greeted);
}

static void serve(fixture *f, gds_server *s, bool connecting) {
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, s) == 0))
        return;
    CHECK(wait_listening(f->port));
    if(connecting)
        test_connecting(f, s);
    else
        test_exchange(f, s);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
    /* no longer running: no answer after the 10 s, and nothing is left
     * behind (the address sanitizer's leak check) */
    if(!connecting) {
        CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->new.key), GDS_EREMOTE);
        /* while that one waits, another is refused at once: far below the
         * 10 s of a wait (half a second was too little on a loaded machine) */
        const UA_DateTime before = UA_DateTime_nowMonotonic();
        CHECK_EQ_INT(set_pair(s, &f->new.cert, &f->new.key), GDS_EREMOTE);
        CHECK(UA_DateTime_nowMonotonic() - before < 3 * UA_DATETIME_SEC);
    }
}

static void test_served(fixture *f, const char *dir, bool connecting) {
    static gds_users users;
    char path[1024], pki[1024], certs[1024], text[1024], hash[256], tp[65];
    uint8_t md[32];
    unsigned mdLen = 0;
    UA_Guid rid;
    if(!CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK) ||
       !CHECK(EVP_Digest(f->admin.cert.data, f->admin.cert.length, md, &mdLen, EVP_sha256(),
                         NULL) == 1) ||
       !CHECK(gds_hex(md, 32, tp, sizeof(tp)) == GDS_OK))
        return;
    (void)snprintf(text, sizeof(text), "pw Operator %s\nadmin SecurityAdmin x509-sha256:%s\n",
                   hash, tp);
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_file_write_atomic(path, text, strlen(text), 0600) == GDS_OK) ||
       !CHECK(gds_users_load(path, &users) == GDS_OK) ||
       !CHECK(gds_path(pki, sizeof(pki), "%s/pki", dir) == GDS_OK) ||
       !CHECK(gds_path(certs, sizeof(certs), "%s/UserTokenCerts/trusted/certs", pki) == GDS_OK) ||
       !CHECK(gds_mkdirs(certs, 0700) == GDS_OK) ||
       !CHECK(gds_path(path, sizeof(path), "%s/admin.der", certs) == GDS_OK) ||
       !CHECK(gds_file_write_atomic(path, f->admin.cert.data, f->admin.cert.length, 0600) ==
              GDS_OK) ||
       !CHECK(insert_app(f->store, RESOURCE, UA_APPLICATIONTYPE_SERVER, &rid)))
        return;

    const char *alg = NULL;
    gds_jwt_key *k = NULL;
    gds_buf kd = view(&f->svc.key);
    if(!CHECK(gds_jwt_key_new(&kd, &k, &alg) == GDS_OK))
        return;
    gds_authz_config az;
    memset(&az, 0, sizeof(az));
    az.serviceCertificate = view(&f->svc.cert);
    az.sign = gds_jwt_key_sign;
    az.signCtx = k;
    az.alg = alg;
    az.accessLifetime = 3600;
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = f->port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS certificate exchange test";
    /* "exchange": with the CA certificate after the server's own */
    UA_ByteString configured = UA_BYTESTRING_NULL;
    if(!CHECK(chain_of(&f->old.cert, connecting ? NULL : &f->caCert, &configured)))
        return;
    cfg.ownCert = view(&configured);
    cfg.ownKey = view(&f->old.key);
    cfg.userPkiDir = pki;
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    cfg.authz = &az;
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK))
        serve(f, s, connecting);
    gds_server_delete(s);
    gds_jwt_key_free(k);
    UA_ByteString_clear(&configured);
}

static bool copy_der(const gds_buf *in, UA_ByteString *out) {
    if(UA_ByteString_allocBuffer(out, in->len) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, in->data, in->len);
    return true;
}

static gds_ca *ca2; /* opened by main */

static bool make_foreign(fixture *f, const UA_Guid *gds) {
    gds_buf ca = {0};
    bool ok = gds_ca_get_ca_cert(ca2, &ca) == GDS_OK && copy_der(&ca, &f->ca2Cert) &&
              issue(f, ca2, gds, &f->foreign);
    gds_buf_free(&ca);
    return ok;
}

static bool make_pki(fixture *f) {
    gds_buf ca = {0}, crl = {0};
    UA_Guid gds, client;
    bool ok = gds_ca_get_ca_cert(f->ca, &ca) == GDS_OK && gds_ca_get_crl(f->ca, &crl) == GDS_OK &&
              copy_der(&ca, &f->caCert) && copy_der(&crl, &f->caCrl) &&
              insert_app(f->store, TEST_URI, UA_APPLICATIONTYPE_DISCOVERYSERVER, &gds) &&
              insert_app(f->store, CLIENT_URI, UA_APPLICATIONTYPE_CLIENT, &client) &&
              issue(f, f->ca, &gds, &f->old) && issue(f, f->ca, &gds, &f->new) &&
              issue(f, f->ca, &client, &f->app) && make_foreign(f, &gds) &&
              make_cert("CN=OpenGDS tokens", "URI:" TEST_URI "/AuthorizationService", &f->svc) &&
              make_cert("CN=Admin", "URI:urn:opengds:test:user:admin", &f->admin);
    gds_buf_free(&ca);
    gds_buf_free(&crl);
    return ok;
}

int main(int argc, char **argv) {
    if(argc != 3 || (strcmp(argv[2], "exchange") != 0 && strcmp(argv[2], "connecting") != 0)) {
        fprintf(stderr, "usage: %s <dir> exchange|connecting\n", argv[0]);
        return 2;
    }
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "renew-live-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    fixture f;
    memset(&f, 0, sizeof(f));
    f.port = (UA_UInt16)(20100 + getpid() % 900);
    (void)snprintf(f.url, sizeof(f.url), "opc.tcp://127.0.0.1:%u", (unsigned)f.port);
    char ca2Dir[1024];
    CHECK(gds_path(ca2Dir, sizeof(ca2Dir), "%s/ca2", argv[1]) == GDS_OK);
    gds_ca_config cc2 = cc;
    cc2.dir = ca2Dir;
    if(CHECK(gds_ca_openssl_open(&cc, &f.ca) == GDS_OK) &&
       CHECK(gds_ca_openssl_open(&cc2, &ca2) == GDS_OK) &&
       CHECK(gds_store_open(db, &f.store) == GDS_OK) && CHECK(make_pki(&f)))
        test_served(&f, argv[1], strcmp(argv[2], "connecting") == 0);
    pair *all[] = {&f.old, &f.new, &f.svc, &f.app, &f.admin, &f.foreign};
    for(size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        pair_clear(all[i]);
    UA_ByteString_clear(&f.caCert);
    UA_ByteString_clear(&f.caCrl);
    UA_ByteString_clear(&f.ca2Cert);
    gds_ca_close(ca2);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
