/* OpenGDS unit test: a revoked certificate gives its application no rights
 * at the GDS (OPC 10000-12 §7.9.6). §6.2 Table 2: the certificate of the
 * SecureChannel "is used to determine the identity of the OPC UA
 * Application".
 *
 * Real clients over SignAndEncrypt, with certificates the GDS issued through
 * RegisterApplication, StartSigningRequest and FinishRequest. What the
 * certificate alone allows, without a user: GetApplication and
 * StartSigningRequest for itself (ApplicationSelfAdmin, §7.2),
 * StartRequestToken (AccessTokenRequestor, §9.2), a Role from an Application
 * rule (OPC 10000-18 §4.4.3), and what a plugin is told (gds_caller). After
 * RevokeCertificate, and after UnregisterApplication and a new registration
 * of the same ApplicationUri, a client gets no more than with a certificate
 * the GDS never issued, in the session that was open and in a new one.
 * Another certificate of the same application keeps working. A certificate
 * that passes its notAfter loses the same in the open session (OPC 10000-4
 * §6.1.7).
 *
 * A revocation by another node of a cluster is noticed, through the store or
 * through the CRL. A CRL past its nextUpdate changes nothing. While the CA
 * does not answer, no application has rights. If it goes away between the
 * revocation and the trust list, RevokeCertificate still answers Good, and
 * the next revocation cleans the list.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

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
#include "csr.h"
#include "gds_internal.h"
#include "gds_jwt.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:revoked"
#define RESOURCE TEST_URI ":resource"
#define PLUGIN_NS TEST_URI ":plugin"
#define PASSWORD "revoked-app-test-pw"
#define CA_PASS "revoked-app-ca-passphrase"
#define B256 "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
#define DAY ((time_t)86400)
#define ID_WHOAMI 10
#define ID_OPERATE 11
#define ID_STARTTOKEN 95
#define GROUP UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP
#define TL UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST
#define TL_ADD UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_ADDCERTIFICATE

typedef struct {
    UA_ByteString cert, key;
} pair;

/* The CA as the server sees it: the real one, whose RSA CRL can be long
 * overdue or out of reach. */
enum { CRL_CURRENT, CRL_OVERDUE, CRL_GONE };
typedef struct {
    gds_ca *real;
    EVP_PKEY *key;       /* of the RSA CA */
    int mode;            /* CRL_*; read by the server's threads */
    int modeOnceRevoked; /* the mode after a revocation, unless CRL_CURRENT */
} front_ca;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    front_ca *front; /* owned by ca */
    gds_server *s;
    pair own, svc, stranger;
    UA_ByteString csr; /* for the requests that are only tried */
    char url[64];
    UA_UInt16 ns, plugin;
    UA_Client *admin;
} fixture;

/* ---- the CA ---- */

static EVP_PKEY *load_ca_key(const char *caDir) {
    char path[1200];
    gds_buf pem = {0};
    EVP_PKEY *k = NULL;
    static char pass[] = CA_PASS;
    if(gds_path(path, sizeof(path), "%s/ca.key.pem", caDir) == GDS_OK &&
       gds_file_read(path, 65536, &pem) == GDS_OK) {
        BIO *b = BIO_new_mem_buf(pem.data, (int)pem.len);
        k = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, pass) : NULL;
        BIO_free(b);
    }
    gds_buf_free_secret(&pem);
    return k;
}

/* The same CRL as if it had been issued 40 days ago, for 30 days. */
static gds_status make_overdue(EVP_PKEY *key, gds_buf *der) {
    const unsigned char *p = der->data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)der->len);
    time_t now = time(NULL);
    ASN1_TIME *from = ASN1_TIME_set(NULL, now - 40 * DAY);
    ASN1_TIME *until = ASN1_TIME_set(NULL, now - 10 * DAY);
    unsigned char *out = NULL;
    int len = -1;
    if(crl && from && until && X509_CRL_set1_lastUpdate(crl, from) == 1 &&
       X509_CRL_set1_nextUpdate(crl, until) == 1 && X509_CRL_sign(crl, key, EVP_sha256()) > 0)
        len = i2d_X509_CRL(crl, &out);
    gds_buf_free(der);
    gds_status st = len > 0 ? gds_buf_dup(out, (size_t)len, der) : GDS_ECRYPTO;
    OPENSSL_free(out);
    ASN1_TIME_free(from);
    ASN1_TIME_free(until);
    X509_CRL_free(crl);
    return st;
}

static gds_status front_sign(void *ctx, const gds_ca_subject *subj, const gds_buf *csr,
                             gds_ca_issued *out) {
    return gds_ca_sign_csr(((front_ca *)ctx)->real, subj, csr, out);
}

static gds_status front_cert(void *ctx, gds_buf *out) {
    return gds_ca_get_ca_cert(((front_ca *)ctx)->real, out);
}

static gds_status front_issuer_cert(void *ctx, gds_ca_issuer issuer, gds_buf *out) {
    return gds_ca_get_issuer_cert(((front_ca *)ctx)->real, issuer, out);
}

static gds_status front_issuer_crl(void *ctx, gds_ca_issuer issuer, gds_buf *out) {
    front_ca *f = ctx;
    int mode = __atomic_load_n(&f->mode, __ATOMIC_ACQUIRE);
    if(mode == CRL_GONE)
        return GDS_EREMOTE;
    gds_status st = gds_ca_get_issuer_crl(f->real, issuer, out);
    return st == GDS_OK && mode == CRL_OVERDUE && issuer == GDS_CA_ISSUER_RSA
               ? make_overdue(f->key, out)
               : st;
}

static gds_status front_crl(void *ctx, gds_buf *out) {
    return front_issuer_crl(ctx, GDS_CA_ISSUER_RSA, out);
}

static gds_status front_revoke_issuer(void *ctx, gds_ca_issuer issuer, const gds_buf *serial) {
    front_ca *f = ctx;
    gds_status st = gds_ca_revoke_issuer(f->real, issuer, serial);
    if(__atomic_load_n(&f->modeOnceRevoked, __ATOMIC_ACQUIRE) != CRL_CURRENT)
        __atomic_store_n(&f->mode, f->modeOnceRevoked, __ATOMIC_RELEASE);
    return st;
}

static gds_status front_revoke(void *ctx, const gds_buf *serial) {
    return front_revoke_issuer(ctx, GDS_CA_ISSUER_RSA, serial);
}

static void front_destroy(void *ctx) {
    front_ca *f = ctx;
    gds_ca_close(f->real);
    EVP_PKEY_free(f->key);
    free(f);
}

static bool open_ca(fixture *f, const char *caDir) {
    static gds_buf pass = {(uint8_t *)(uintptr_t)CA_PASS, sizeof(CA_PASS) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    front_ca *fr = calloc(1, sizeof(*fr));
    if(!fr || !CHECK(gds_ca_openssl_open(&cc, &fr->real) == GDS_OK)) {
        free(fr);
        return false;
    }
    fr->key = load_ca_key(caDir);
    static const gds_ca_backend b = {.abiVersion = GDS_CA_ABI_VERSION,
                                     .sign_csr = front_sign,
                                     .get_ca_cert = front_cert,
                                     .get_crl = front_crl,
                                     .destroy = front_destroy,
                                     .revoke = front_revoke,
                                     .get_issuer_cert = front_issuer_cert,
                                     .get_issuer_crl = front_issuer_crl,
                                     .revoke_issuer = front_revoke_issuer};
    if(!CHECK(fr->key != NULL) || !CHECK(gds_ca_wrap(&b, fr, &f->ca) == GDS_OK)) {
        front_destroy(fr);
        return false;
    }
    f->front = fr;
    return true;
}

static void set_crl(fixture *f, int mode) {
    __atomic_store_n(&f->front->mode, mode, __ATOMIC_RELEASE);
}

/* ---- certificates and clients ---- */

static bool make_cert(const char *cn, const char *uri, pair *p) {
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING((char *)(uintptr_t)uri), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                                &p->key, &p->cert) == UA_STATUSCODE_GOOD;
}

static void pair_clear(pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_clear(&p->key);
}

static bool to_bytes(const unsigned char *d, int len, UA_ByteString *out) {
    if(len <= 0 || UA_ByteString_allocBuffer(out, (size_t)len) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, d, (size_t)len);
    return true;
}

/* A new RSA key and a CSR for it, both DER. */
/* A request of the application uri for a new key. */
static bool make_csr(const char *uri, UA_ByteString *keyDer, UA_ByteString *csr) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    char san[512];
    int n = snprintf(san, sizeof(san), "URI:%s", uri);
    gds_buf der = {0};
    bool ok = key && n > 0 && (size_t)n < sizeof(san) && csr_make(key, san, &der) == GDS_OK;
    unsigned char *k = NULL;
    int kl = ok ? i2d_PrivateKey(key, &k) : -1;
    ok = ok && to_bytes(k, kl, keyDer) && to_bytes(der.data, (int)der.len, csr);
    if(k)
        OPENSSL_clear_free(k, (size_t)(kl > 0 ? kl : 0));
    gds_buf_free(&der);
    EVP_PKEY_free(key);
    return ok;
}
/* With user, as the CertificateAuthorityAdmin; without, as the application
 * alone. */
static UA_Client *connect_as(fixture *f, const pair *app, const char *appUri, const char *user) {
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
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_StatusCode r = user ? UA_Client_connectUsername(c, f->url, user, PASSWORD)
                           : UA_Client_connect(c, f->url);
    if(r == UA_STATUSCODE_GOOD)
        return c;
    fprintf(stderr, "connect: %s\n", UA_StatusCode_name(r));
    UA_Client_delete(c);
    return NULL;
}

static void drop(UA_Client *c) {
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

/* Calls and moves the first output to *first (when wanted). */
static UA_StatusCode call(UA_Client *c, UA_NodeId object, UA_NodeId method, size_t n,
                          UA_Variant *in, UA_Variant *first) {
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, object, method, n, in, &nOut, &out);
    if(first) {
        UA_Variant_init(first);
        if(r == UA_STATUSCODE_GOOD && nOut > 0) {
            *first = out[0];
            UA_Variant_init(&out[0]);
        }
    }
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static UA_StatusCode directory(fixture *f, UA_Client *c, UA_UInt32 method, size_t n,
                               UA_Variant *in, UA_Variant *first) {
    return call(c, UA_NODEID_NUMERIC(f->ns, UA_GDSID_DIRECTORY), UA_NODEID_NUMERIC(f->ns, method),
                n, in, first);
}

/* ---- the administrator's part ---- */

static bool register_app(fixture *f, const char *uri, UA_NodeId *id) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Revoked app test");
    UA_String disc = UA_STRING("opc.tcp://localhost:4840");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    UA_Variant in, out;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    bool ok = CHECK_EQ_INT(directory(f, f->admin, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in,
                                     &out),
                           UA_STATUSCODE_GOOD) &&
              CHECK(UA_Variant_hasScalarType(&out, &UA_TYPES[UA_TYPES_NODEID])) &&
              UA_NodeId_copy(out.data, id) == UA_STATUSCODE_GOOD;
    UA_Variant_clear(&out);
    return ok;
}

static UA_StatusCode start_signing(fixture *f, UA_Client *c, const UA_NodeId *app,
                                   const UA_ByteString *csr, UA_Variant *request) {
    UA_NodeId none = UA_NODEID_NULL;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &none, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], (void *)(uintptr_t)csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return directory(f, c, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, request);
}

static bool issue(fixture *f, const char *uri, const UA_NodeId *app, pair *out) {
    UA_ByteString csr = UA_BYTESTRING_NULL;
    UA_Variant request, cert;
    UA_Variant_init(&request);
    bool ok = CHECK(make_csr(uri, &out->key, &csr)) &&
              CHECK_EQ_INT(start_signing(f, f->admin, app, &csr, &request), UA_STATUSCODE_GOOD) &&
              CHECK(UA_Variant_hasScalarType(&request, &UA_TYPES[UA_TYPES_NODEID]));
    UA_StatusCode r = UA_STATUSCODE_BADNOTHINGTODO;
    for(int i = 0; ok && i < 500 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        UA_Variant in[2];
        UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
        in[1] = request;
        r = directory(f, f->admin, UA_GDSID_DIRECTORY_FINISHREQUEST, 2, in, &cert);
        if(r == UA_STATUSCODE_GOOD)
            r = UA_ByteString_copy(cert.data, &out->cert);
        else
            (void)usleep(20000);
        UA_Variant_clear(&cert);
    }
    ok = ok && CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
    UA_Variant_clear(&request);
    UA_ByteString_clear(&csr);
    return ok;
}

static UA_StatusCode revoke_cert(fixture *f, const UA_NodeId *app, const pair *p) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)&p->cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return directory(f, f->admin, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, 2, in, NULL);
}

/* AddCertificate on the DefaultApplicationGroup's TrustList */
static UA_StatusCode trust(fixture *f, const pair *p) {
    UA_Boolean trusted = true;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)&p->cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return call(f->admin, UA_NODEID_NUMERIC(f->ns, TL), UA_NODEID_NUMERIC(f->ns, TL_ADD), 2, in,
                NULL);
}

static bool in_trust_list(fixture *f, const pair *p) {
    UA_NodeId g = UA_NODEID_NUMERIC(f->ns, GROUP);
    UA_TrustListDataType tl;
    if(!CHECK(gds_server_get_trust_list(f->s, &g, &tl) == GDS_OK))
        return false;
    bool in = false;
    for(size_t i = 0; i < tl.trustedCertificatesSize; i++)
        in = in || UA_ByteString_equal(&tl.trustedCertificates[i], &p->cert);
    UA_TrustListDataType_clear(&tl);
    return in;
}

static UA_StatusCode unregister(fixture *f, const UA_NodeId *app) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    return directory(f, f->admin, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, NULL);
}

/* ---- the plugin ---- */

/* WhoAmI() -> the ApplicationUri the plugin is told, "+self" with the
 * ApplicationSelfAdmin Privilege. */
static UA_StatusCode whoami(void *ctx, const gds_caller *c, const UA_NodeId *objectId,
                            size_t inputSize, const UA_Variant *input, size_t outputSize,
                            UA_Variant *output) {
    (void)ctx, (void)objectId, (void)inputSize, (void)input;
    char text[300];
    bool self = gds_caller_has_privilege(c, GDS_PRIVILEGE_APPLICATION_SELF_ADMIN);
    (void)snprintf(text, sizeof(text), "%s%s", c->applicationUri ? c->applicationUri : "",
                   self ? "+self" : "");
    UA_String t = UA_STRING(text);
    return outputSize == 1 ? UA_Variant_setScalarCopy(&output[0], &t, &UA_TYPES[UA_TYPES_STRING])
                           : UA_STATUSCODE_BADINTERNALERROR;
}

static bool add_method(fixture *f, UA_UInt32 id, const char *name, UA_UInt32 role) {
    UA_Argument out;
    UA_Argument_init(&out);
    out.name = UA_STRING("Text");
    out.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    out.valueRank = UA_VALUERANK_SCALAR;
    UA_NodeId r = UA_NODEID_NUMERIC(0, role);
    gds_method_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.methodId = UA_NODEID_NUMERIC(f->plugin, id);
    d.parentId = UA_NODEID_NUMERIC(f->plugin, 1);
    d.browseName = name;
    d.outputArguments = &out;
    d.outputArgumentsSize = 1;
    d.roles = &r;
    d.rolesSize = 1;
    d.fn = whoami;
    return CHECK(gds_server_add_method(f->s, &d) == GDS_OK);
}

static bool add_plugin(fixture *f) {
    UA_NodeId objects = UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER);
    if(!CHECK(gds_server_add_namespace(f->s, PLUGIN_NS, &f->plugin) == GDS_OK))
        return false;
    UA_NodeId obj = UA_NODEID_NUMERIC(f->plugin, 1);
    return CHECK(gds_server_add_object(f->s, &obj, &objects, "Plugin", NULL) == GDS_OK) &&
           add_method(f, ID_WHOAMI, "WhoAmI", UA_NS0ID_WELLKNOWNROLE_ANONYMOUS) &&
           add_method(f, ID_OPERATE, "Operate", UA_NS0ID_WELLKNOWNROLE_OPERATOR);
}

/* ---- what a client may do ---- */

static UA_StatusCode get_application(fixture *f, UA_Client *c, const UA_NodeId *app) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    return directory(f, c, UA_GDSID_DIRECTORY_GETAPPLICATION, 1, &in, NULL);
}

static UA_StatusCode start_token(fixture *f, UA_Client *c) {
    UA_String res = UA_STRING(RESOURCE), policy = UA_STRING("opengds-session");
    UA_ByteString none = UA_BYTESTRING_NULL;
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], &res, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &policy, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return call(c, UA_NODEID_STRING(f->ns, "AuthorizationServices.OpenGDS"),
                UA_NODEID_NUMERIC(f->ns, ID_STARTTOKEN), 3, in, NULL);
}

static UA_StatusCode plugin_call(fixture *f, UA_Client *c, UA_UInt32 method, UA_Variant *out) {
    return call(c, UA_NODEID_NUMERIC(f->plugin, 1), UA_NODEID_NUMERIC(f->plugin, method), 0, NULL,
                out);
}

static bool plugin_told(fixture *f, UA_Client *c, const char *want) {
    UA_Variant out;
    UA_StatusCode r = plugin_call(f, c, ID_WHOAMI, &out);
    UA_String w = UA_STRING((char *)(uintptr_t)want);
    bool ok = CHECK_EQ_INT(r, UA_STATUSCODE_GOOD) &&
              CHECK(UA_Variant_hasScalarType(&out, &UA_TYPES[UA_TYPES_STRING])) &&
              CHECK(UA_String_equal(out.data, &w));
    UA_Variant_clear(&out);
    return ok;
}

/* Each call answers `want`: Good for the application itself, otherwise what
 * a client that is no application gets. */
static bool each_answers(fixture *f, UA_Client *c, const UA_NodeId *app,
                         const UA_ByteString *csr, UA_StatusCode want) {
    if(!CHECK(c != NULL))
        return false;
    bool ok = CHECK_EQ_INT(get_application(f, c, app), want);
    ok = CHECK_EQ_INT(start_signing(f, c, app, csr, NULL), want) && ok;
    ok = CHECK_EQ_INT(start_token(f, c), want) && ok;
    return CHECK_EQ_INT(plugin_call(f, c, ID_OPERATE, NULL), want) && ok; /* the rule's Role */
}

/* The UserExecutable Attribute of the method with the rule's Role. */
static bool operate_executable(fixture *f, UA_Client *c, bool want) {
    UA_Boolean is = !want;
    return CHECK(c != NULL) &&
           CHECK_EQ_INT(UA_Client_readUserExecutableAttribute(
                            c, UA_NODEID_NUMERIC(f->plugin, ID_OPERATE), &is),
                        UA_STATUSCODE_GOOD) &&
           CHECK(is == want);
}

static bool own_rights(fixture *f, UA_Client *c, const UA_NodeId *app, const char *uri) {
    char told[300];
    (void)snprintf(told, sizeof(told), "%s+self", uri);
    /* the application's own request names it (OPC 10000-12 §7.9.3) */
    UA_ByteString key = UA_BYTESTRING_NULL, csr = UA_BYTESTRING_NULL;
    bool ok = CHECK(make_csr(uri, &key, &csr)) &&
              each_answers(f, c, app, &csr, UA_STATUSCODE_GOOD) && plugin_told(f, c, told);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&csr);
    return ok;
}

static bool no_rights(fixture *f, UA_Client *c, const UA_NodeId *app) {
    return each_answers(f, c, app, &f->csr, UA_STATUSCODE_BADUSERACCESSDENIED) &&
           plugin_told(f, c, "");
}

/* Waits for GetApplication to answer `want`: what another node or the CA
 * did is seen within a second or two. */
static bool soon(fixture *f, UA_Client *c, const UA_NodeId *app, UA_StatusCode want) {
    for(int i = 0; c && i < 100; i++) {
        if(get_application(f, c, app) == want)
            return true;
        (void)usleep(100000);
    }
    return false;
}

/* ---- tests ---- */

static void test_stranger(fixture *f, const UA_NodeId *app) {
    UA_Client *c = connect_as(f, &f->stranger, TEST_URI ":stranger", NULL);
    CHECK(no_rights(f, c, app));
    drop(c);
}

static void test_revoked(fixture *f, const char *uri) {
    UA_NodeId app = UA_NODEID_NULL;
    pair one = {0}, two = {0};
    if(register_app(f, uri, &app) && issue(f, uri, &app, &one) && issue(f, uri, &app, &two)) {
        test_stranger(f, &app);
        UA_Client *c1 = connect_as(f, &one, uri, NULL), *c2 = connect_as(f, &two, uri, NULL);
        CHECK(own_rights(f, c1, &app, uri));
        CHECK(own_rights(f, c2, &app, uri));
        CHECK(operate_executable(f, c1, true));
        CHECK_EQ_INT(revoke_cert(f, &app, &one), UA_STATUSCODE_GOOD);
        CHECK(operate_executable(f, c1, false));
        CHECK(no_rights(f, c1, &app)); /* the session that was open */
        UA_Client *again = connect_as(f, &one, uri, NULL), *c3 = connect_as(f, &two, uri, NULL);
        CHECK(no_rights(f, again, &app));
        CHECK(own_rights(f, c2, &app, uri)); /* the other certificate */
        CHECK(own_rights(f, c3, &app, uri));
        drop(c1);
        drop(c2);
        drop(c3);
        drop(again);
    }
    pair_clear(&one);
    pair_clear(&two);
    UA_NodeId_clear(&app);
}

/* The store forgets the certificates of an unregistered application: the
 * CRL still names them when the ApplicationUri is registered again. */
static void test_unregistered(fixture *f, const char *uri) {
    UA_NodeId first = UA_NODEID_NULL, second = UA_NODEID_NULL;
    pair old = {0}, neu = {0};
    if(register_app(f, uri, &first) && issue(f, uri, &first, &old)) {
        UA_Client *c = connect_as(f, &old, uri, NULL);
        CHECK(own_rights(f, c, &first, uri));
        CHECK_EQ_INT(unregister(f, &first), UA_STATUSCODE_GOOD);
        if(register_app(f, uri, &second)) {
            CHECK(no_rights(f, c, &second));
            UA_Client *again = connect_as(f, &old, uri, NULL);
            CHECK(no_rights(f, again, &second));
            drop(again);
            if(issue(f, uri, &second, &neu)) {
                UA_Client *n = connect_as(f, &neu, uri, NULL);
                CHECK(own_rights(f, n, &second, uri));
                drop(n);
            }
        }
        drop(c);
    }
    pair_clear(&old);
    pair_clear(&neu);
    UA_NodeId_clear(&first);
    UA_NodeId_clear(&second);
}

static bool serial_of(const UA_ByteString *cert, gds_buf *out) {
    const unsigned char *p = cert->data;
    X509 *x = d2i_X509(NULL, &p, (long)cert->length);
    BIGNUM *bn = x ? ASN1_INTEGER_to_BN(X509_get0_serialNumber(x), NULL) : NULL;
    uint8_t raw[GDS_MAX_SERIAL_SIZE];
    int n = bn && BN_num_bytes(bn) <= (int)sizeof(raw) ? BN_bn2bin(bn, raw) : 0;
    BN_free(bn);
    X509_free(x);
    return n > 0 && gds_buf_dup(raw, (size_t)n, out) == GDS_OK;
}

/* What another node of a cluster revokes reaches this one through a
 * replicated store, or through the CA and its CRL. */
static void test_other_node(fixture *f, const char *uri) {
    UA_NodeId app = UA_NODEID_NULL;
    pair one = {0}, two = {0};
    if(register_app(f, uri, &app) && issue(f, uri, &app, &one) && issue(f, uri, &app, &two)) {
        UA_Client *c1 = connect_as(f, &one, uri, NULL), *c2 = connect_as(f, &two, uri, NULL);
        CHECK(own_rights(f, c1, &app, uri));
        CHECK(own_rights(f, c2, &app, uri));
        gds_buf der = {one.cert.data, one.cert.length}, serial = {0};
        gds_lock(f->s);
        CHECK(gds_store_cert_revoke(f->store, &app.identifier.guid, &der, &serial) == GDS_OK);
        gds_unlock(f->s);
        gds_buf_free(&serial);
        CHECK(no_rights(f, c1, &app));
        CHECK(own_rights(f, c2, &app, uri));
        if(CHECK(serial_of(&two.cert, &serial)))
            CHECK(gds_ca_revoke(f->front->real, &serial) == GDS_OK);
        gds_buf_free(&serial);
        CHECK(soon(f, c2, &app, UA_STATUSCODE_BADUSERACCESSDENIED));
        CHECK(no_rights(f, c2, &app));
        drop(c1);
        drop(c2);
    }
    pair_clear(&one);
    pair_clear(&two);
    UA_NodeId_clear(&app);
}

static void test_crl_states(fixture *f, const char *uri) {
    UA_NodeId gone = UA_NODEID_NULL, app = UA_NODEID_NULL;
    pair old = {0}, neu = {0};
    if(register_app(f, uri, &gone) && issue(f, uri, &gone, &old) &&
       CHECK_EQ_INT(unregister(f, &gone), UA_STATUSCODE_GOOD) && register_app(f, uri, &app) &&
       issue(f, uri, &app, &neu)) {
        UA_Client *c = connect_as(f, &neu, uri, NULL), *r = connect_as(f, &old, uri, NULL);
        CHECK(own_rights(f, c, &app, uri));
        /* past its nextUpdate it still says who is revoked and who is not */
        set_crl(f, CRL_OVERDUE);
        (void)usleep(1500000); /* longer than a CRL is kept */
        CHECK(own_rights(f, c, &app, uri));
        CHECK(no_rights(f, r, &app));
        UA_Client *n = connect_as(f, &neu, uri, NULL);
        CHECK(own_rights(f, n, &app, uri));
        /* no answer: refused, and only until there is one */
        set_crl(f, CRL_GONE);
        CHECK(soon(f, c, &app, UA_STATUSCODE_BADUSERACCESSDENIED));
        CHECK(no_rights(f, c, &app));
        set_crl(f, CRL_CURRENT);
        CHECK(soon(f, c, &app, UA_STATUSCODE_GOOD));
        CHECK(own_rights(f, c, &app, uri));
        CHECK(no_rights(f, r, &app));
        drop(n);
        drop(c);
        drop(r);
    }
    pair_clear(&old);
    pair_clear(&neu);
    UA_NodeId_clear(&gone);
    UA_NodeId_clear(&app);
}

/* The CA goes away as soon as it has revoked. The caller is not told that
 * the revocation failed, because it did not; the trust list catches up with
 * the next one. */
static void test_half_done(fixture *f, const char *uri) {
    UA_NodeId app = UA_NODEID_NULL;
    pair one = {0}, two = {0};
    if(register_app(f, uri, &app) && issue(f, uri, &app, &one) && issue(f, uri, &app, &two) &&
       CHECK_EQ_INT(trust(f, &one), UA_STATUSCODE_GOOD)) {
        __atomic_store_n(&f->front->modeOnceRevoked, CRL_GONE, __ATOMIC_RELEASE);
        CHECK_EQ_INT(revoke_cert(f, &app, &one), UA_STATUSCODE_GOOD);
        __atomic_store_n(&f->front->modeOnceRevoked, CRL_CURRENT, __ATOMIC_RELEASE);
        set_crl(f, CRL_CURRENT);
        CHECK(in_trust_list(f, &one)); /* what the log says */
        CHECK_EQ_INT(revoke_cert(f, &app, &two), UA_STATUSCODE_GOOD);
        CHECK(!in_trust_list(f, &one));
    }
    pair_clear(&one);
    pair_clear(&two);
    UA_NodeId_clear(&app);
}

/* ---- expiry ---- */

static bool add_ext(X509 *x, X509 *ca, int nid, const char *value) {
    X509V3_CTX v;
    X509V3_set_ctx(&v, ca, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    bool ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

/* An application certificate of the RSA CA that ends at *end, a few seconds
 * from now. The CA itself issues none that short. */
static bool short_lived(fixture *f, const char *uri, int life_s, pair *out, time_t *end) {
    gds_buf caDer = {0};
    if(gds_ca_get_ca_cert(f->front->real, &caDer) != GDS_OK)
        return false;
    const unsigned char *p = caDer.data;
    X509 *ca = d2i_X509(NULL, &p, (long)caDer.len);
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509 *x = X509_new();
    char san[300];
    (void)snprintf(san, sizeof(san), "URI:%s,DNS:localhost", uri);
    time_t now = time(NULL);
    *end = now + life_s;
    bool ok = ca && key && x && X509_set_version(x, X509_VERSION_3) == 1 &&
              ASN1_INTEGER_set_int64(X509_get_serialNumber(x), 0x5eed0001) == 1 &&
              ASN1_TIME_set(X509_getm_notBefore(x), now - 60) &&
              ASN1_TIME_set(X509_getm_notAfter(x), *end) &&
              X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC,
                                         (const unsigned char *)"short lived", -1, -1, 0) == 1 &&
              X509_set_issuer_name(x, X509_get_subject_name(ca)) == 1 &&
              X509_set_pubkey(x, key) == 1 && add_ext(x, ca, NID_basic_constraints, "CA:FALSE") &&
              add_ext(x, ca, NID_key_usage,
                      "digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment") &&
              add_ext(x, ca, NID_ext_key_usage, "serverAuth,clientAuth") &&
              add_ext(x, ca, NID_subject_alt_name, san) &&
              X509_sign(x, f->front->key, EVP_sha256()) > 0;
    unsigned char *c = NULL, *k = NULL;
    int cl = ok ? i2d_X509(x, &c) : -1, kl = ok ? i2d_PrivateKey(key, &k) : -1;
    ok = to_bytes(c, cl, &out->cert) && to_bytes(k, kl, &out->key);
    OPENSSL_free(c);
    if(k)
        OPENSSL_clear_free(k, (size_t)(kl > 0 ? kl : 0));
    X509_free(x);
    X509_free(ca);
    EVP_PKEY_free(key);
    gds_buf_free(&caDer);
    return ok;
}

/* The certificate runs out while the session is open (OPC 10000-4 §6.1.7).
 * The calls made while it is still valid must finish before it expires; on a
 * busy machine a short lifetime can run out during the connect, so we retry
 * with a longer one and judge only a run that still had time to see the valid
 * state (own_rights and operate_executable call CHECK themselves). */
static void test_expired(fixture *f, const char *uri) {
    static const int lives[] = {6, 20, 60};
    UA_NodeId app = UA_NODEID_NULL;
    if(register_app(f, uri, &app)) {
        for(size_t i = 0; i < GDS_ARRAY_SIZE(lives); i++) {
            pair one = {0};
            time_t end = 0;
            if(!CHECK(short_lived(f, uri, lives[i], &one, &end))) {
                pair_clear(&one);
                break;
            }
            UA_Client *c = connect_as(f, &one, uri, NULL);
            /* at least 3 s left to run the valid-state calls, or try longer */
            if(time(NULL) + 3 > end && i + 1 < GDS_ARRAY_SIZE(lives)) {
                drop(c);
                pair_clear(&one);
                continue;
            }
            CHECK(own_rights(f, c, &app, uri));
            CHECK(operate_executable(f, c, true));
            while(time(NULL) <= end)
                (void)usleep(100000);
            CHECK(no_rights(f, c, &app));
            CHECK(operate_executable(f, c, false));
            drop(c);
            pair_clear(&one);
            break;
        }
    }
    UA_NodeId_clear(&app);
}

/* ---- the server ---- */

static const char *const appUris[] = {TEST_URI ":a", TEST_URI ":b", TEST_URI ":c", TEST_URI ":d",
                                      TEST_URI ":e", TEST_URI ":f"};

/* Operator for each application, by its ApplicationUri */
static bool add_rules(gds_store *st) {
    bool ok = true;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(appUris); i++) {
        gds_role_rule r;
        memset(&r, 0, sizeof(r));
        (void)snprintf(r.role, sizeof(r.role), "Operator");
        (void)snprintf(r.criteria, sizeof(r.criteria), "%s", appUris[i]);
        r.kind = GDS_RULE_IDENTITY;
        r.criteriaType = UA_IDENTITYCRITERIATYPE_APPLICATION;
        ok = CHECK(gds_store_rule_add(st, &r) == GDS_OK) && ok;
    }
    return ok;
}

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

static void serve(fixture *f, UA_UInt16 port) {
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, f->s) == 0))
        return;
    (void)snprintf(f->url, sizeof(f->url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    CHECK(wait_listening(port));
    UA_String gdsNs = UA_STRING("http://opcfoundation.org/UA/GDS/");
    UA_NodeId res = UA_NODEID_NULL;
    f->admin = connect_as(f, &f->stranger, TEST_URI ":stranger", "caadmin");
    if(CHECK(f->admin != NULL) &&
       CHECK(UA_Client_getNamespaceIndex(f->admin, gdsNs, &f->ns) == UA_STATUSCODE_GOOD) &&
       register_app(f, RESOURCE, &res)) {
        test_revoked(f, appUris[0]);
        test_unregistered(f, appUris[1]);
        test_other_node(f, appUris[2]);
        test_crl_states(f, appUris[3]);
        test_half_done(f, appUris[4]);
        test_expired(f, appUris[5]);
    }
    UA_NodeId_clear(&res);
    drop(f->admin);
    (void)UA_Server_addTimedCallback(gds_server_ua(f->s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
}

static bool load_users(const char *dir, gds_users *users) {
    char path[1200], hash[256], text[512];
    if(!CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK))
        return false;
    (void)snprintf(text, sizeof(text), "caadmin DiscoveryAdmin,CertificateAuthorityAdmin %s\n",
                   hash);
    return CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) &&
           CHECK(gds_file_write_atomic(path, text, strlen(text), 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, users) == GDS_OK);
}

static void test_served(fixture *f, const char *dir) {
    static gds_users users;
    const char *alg = NULL;
    gds_jwt_key *k = NULL;
    gds_buf kd = {f->svc.key.data, f->svc.key.length};
    if(!load_users(dir, &users) || !add_rules(f->store) ||
       !CHECK(gds_jwt_key_new(&kd, &k, &alg) == GDS_OK))
        return;
    gds_authz_config az;
    memset(&az, 0, sizeof(az));
    az.serviceCertificate = (gds_buf){f->svc.cert.data, f->svc.cert.length};
    az.sign = gds_jwt_key_sign;
    az.signCtx = k;
    az.alg = alg;
    az.accessLifetime = 3600;
    az.refreshLifetime = 86400;
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = (UA_UInt16)(31100 + getpid() % 400);
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS revoked application test";
    cfg.ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg.ownKey = (gds_buf){f->own.key.data, f->own.key.length};
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    cfg.authz = &az;
    if(CHECK(gds_server_new(&cfg, &f->s) == GDS_OK) && add_plugin(f))
        serve(f, cfg.port);
    gds_server_delete(f->s);
    gds_jwt_key_free(k);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1100], caDir[1100];
    UA_ByteString key = UA_BYTESTRING_NULL;
    fixture f;
    memset(&f, 0, sizeof(f));
    if(!CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK) ||
       !CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK))
        return CHECK_DONE();
    (void)unlink(db);
    if(open_ca(&f, caDir) && CHECK(gds_store_open(db, &f.store) == GDS_OK) &&
       CHECK(make_cert("CN=OpenGDS revoked test", "URI:" TEST_URI, &f.own)) &&
       CHECK(make_cert("CN=OpenGDS tokens", "URI:" TEST_URI "/AuthorizationService", &f.svc)) &&
       CHECK(make_cert("CN=Stranger", "URI:" TEST_URI ":stranger", &f.stranger)) &&
       CHECK(make_csr(TEST_URI, &key, &f.csr)))
        test_served(&f, argv[1]);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&f.csr);
    pair_clear(&f.own);
    pair_clear(&f.svc);
    pair_clear(&f.stranger);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
