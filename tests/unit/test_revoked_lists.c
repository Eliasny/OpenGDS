/* OpenGDS unit test: what a revocation does to the trust lists (OPC 10000-12
 * §7.9.6: "it shall be removed from any TrustLists that it is in and
 * TrustLists with the issuer Certificate shall be updated with the new CRL").
 *
 * LastUpdateTime of the DefaultApplicationGroup TrustList (§7.8.2.1, §7.6)
 * moves with everything that changes the list: a revocation, also two within
 * one second, the unregistration of an application, an administrator's
 * write, a new CA certificate. It stays the same when nothing changed and
 * after a restart, and it never goes back, whatever the clock did.
 *
 * The revoked certificate is taken out of the stored entries and out of a
 * plugin's trust list, which also gets the new CRL; no
 * TrustListUpdatedAuditEvent (§7.8.2.13) reports that. Adding it again is
 * Bad_CertificateRevoked. Entries revoked while nobody looked go at the next
 * start, or when a STANDBY becomes PRIMARY.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:revokedlists"
#define PLUGIN_NS TEST_URI ":plugin"
#define CA_PASS "revoked-lists-ca-passphrase"
#define GROUP UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP
#define TL UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST
#define TL_NODE(m) UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##m
#define KEPT 1200000 /* us: longer than the server keeps a CRL or a time */

typedef struct {
    char dir[1024], db[1100], caDir[1100], pki[1100];
    UA_ByteString cert, key; /* the server's */
    gds_store *st;
    gds_ca *ca;
    gds_server *s;
    UA_UInt16 plugin;
    UA_NodeId list; /* the plugin's TrustList */
} fixture;

/* An application and its certificates */
typedef struct {
    UA_NodeId id;
    UA_ByteString c[3];
} app;

static gds_session admin;

/* ---- calls ---- */

static UA_StatusCode call(fixture *f, UA_NodeId object, UA_NodeId method, size_t n, UA_Variant *in,
                          UA_Variant *first) {
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = object;
    req.methodId = method;
    req.inputArguments = in;
    req.inputArgumentsSize = n;
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(f->s), &req);
    UA_StatusCode r = res.statusCode;
    if(first) {
        UA_Variant_init(first);
        if(r == UA_STATUSCODE_GOOD && res.outputArgumentsSize > 0) {
            *first = res.outputArguments[0];
            UA_Variant_init(&res.outputArguments[0]);
        }
    }
    UA_CallMethodResult_clear(&res);
    return r;
}

static UA_StatusCode directory(fixture *f, UA_UInt32 method, size_t n, UA_Variant *in,
                               UA_Variant *first) {
    return call(f, UA_NODEID_NUMERIC(f->s->ns, UA_GDSID_DIRECTORY),
                UA_NODEID_NUMERIC(f->s->ns, method), n, in, first);
}

static bool register_app(fixture *f, const char *uri, UA_NodeId *id) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Revoked lists test");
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
    bool ok = CHECK_EQ_INT(directory(f, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, &out),
                           UA_STATUSCODE_GOOD) &&
              UA_NodeId_copy(out.data, id) == UA_STATUSCODE_GOOD;
    UA_Variant_clear(&out);
    return ok;
}

/* A request of the application uri; one key for all: only the certificates
 * count here. */
static bool make_csr(const char *uri, UA_ByteString *out) {
    static EVP_PKEY *key;
    if(!key)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    char san[512];
    int n = snprintf(san, sizeof(san), "URI:%s", uri);
    gds_buf der = {0};
    bool ok = n > 0 && (size_t)n < sizeof(san) && csr_make(key, san, &der) == GDS_OK &&
              UA_ByteString_allocBuffer(out, der.len) == UA_STATUSCODE_GOOD;
    if(ok)
        memcpy(out->data, der.data, der.len);
    gds_buf_free(&der);
    return ok;
}

static bool issue(fixture *f, const char *uri, const UA_NodeId *id, UA_ByteString *cert) {
    UA_ByteString csr = UA_BYTESTRING_NULL;
    if(!CHECK(make_csr(uri, &csr)))
        return false;
    UA_NodeId none = UA_NODEID_NULL;
    UA_Variant in[4], request, out;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)id, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &none, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_StatusCode r = directory(f, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, &request);
    UA_ByteString_clear(&csr);
    if(!CHECK_EQ_INT(r, UA_STATUSCODE_GOOD))
        return false;
    in[1] = request;
    r = UA_STATUSCODE_BADNOTHINGTODO;
    for(int i = 0; i < 500 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        r = directory(f, UA_GDSID_DIRECTORY_FINISHREQUEST, 2, in, &out);
        if(r == UA_STATUSCODE_GOOD)
            r = UA_ByteString_copy(out.data, cert);
        else
            (void)usleep(20000);
        UA_Variant_clear(&out);
    }
    UA_Variant_clear(&request);
    return CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
}

/* Registers an application with n certificates. */
static bool make_app(fixture *f, const char *uri, size_t n, app *a) {
    memset(a, 0, sizeof(*a));
    bool ok = register_app(f, uri, &a->id);
    for(size_t i = 0; ok && i < n; i++)
        ok = issue(f, uri, &a->id, &a->c[i]);
    return ok;
}

static void app_clear(app *a) {
    UA_NodeId_clear(&a->id);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(a->c); i++)
        UA_ByteString_clear(&a->c[i]);
}

static UA_StatusCode revoke_cert(fixture *f, const app *a, const UA_ByteString *cert) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)&a->id, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return directory(f, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, 2, in, NULL);
}

static UA_StatusCode unregister(fixture *f, const app *a) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)&a->id, &UA_TYPES[UA_TYPES_NODEID]);
    return directory(f, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, NULL);
}

/* ---- the trust lists ---- */

/* AddCertificate and CloseAndUpdate, on the GDS's list or the plugin's */
typedef struct {
    UA_NodeId object, open, write, closeAndUpdate, add, remove;
} tl_methods;

static tl_methods gds_list(const fixture *f) {
    UA_UInt16 ns = f->s->ns;
    return (tl_methods){
        UA_NODEID_NUMERIC(ns, TL),
        UA_NODEID_NUMERIC(ns, TL_NODE(OPEN)),
        UA_NODEID_NUMERIC(ns, TL_NODE(WRITE)),
        UA_NODEID_NUMERIC(ns, TL_NODE(CLOSEANDUPDATE)),
        UA_NODEID_NUMERIC(ns, TL_NODE(ADDCERTIFICATE)),
        UA_NODEID_NUMERIC(ns, TL_NODE(REMOVECERTIFICATE))};
}

static tl_methods plugin_list(const fixture *f) {
    return (tl_methods){f->list,
                        UA_NODEID_NUMERIC(0, UA_NS0ID_FILETYPE_OPEN),
                        UA_NODEID_NUMERIC(0, UA_NS0ID_FILETYPE_WRITE),
                        UA_NODEID_NUMERIC(0, UA_NS0ID_TRUSTLISTTYPE_CLOSEANDUPDATE),
                        UA_NODEID_NUMERIC(0, UA_NS0ID_TRUSTLISTTYPE_ADDCERTIFICATE),
                        UA_NODEID_NUMERIC(0, UA_NS0ID_TRUSTLISTTYPE_REMOVECERTIFICATE)};
}

static UA_StatusCode add_to(fixture *f, const tl_methods *m, const UA_ByteString *cert) {
    UA_Boolean trusted = true;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return call(f, m->object, m->add, 2, in, NULL);
}

static UA_StatusCode remove_from(fixture *f, const tl_methods *m, const UA_ByteString *cert) {
    unsigned char md[20];
    char hex[41];
    unsigned n = 0;
    CHECK(EVP_Digest(cert->data, cert->length, md, &n, EVP_sha1(), NULL) == 1 &&
          gds_hex(md, sizeof(md), hex, sizeof(hex)) == GDS_OK);
    UA_String thumb = UA_STRING(hex);
    UA_Boolean trusted = true;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &thumb, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return call(f, m->object, m->remove, 2, in, NULL);
}

static UA_StatusCode open_writer(fixture *f, const tl_methods *m, UA_UInt32 *h) {
    UA_Byte mode = 0x06; /* Write + EraseExisting */
    UA_Variant in, out;
    UA_Variant_setScalar(&in, &mode, &UA_TYPES[UA_TYPES_BYTE]);
    UA_StatusCode r = call(f, m->object, m->open, 1, &in, &out);
    if(out.data && UA_Variant_hasScalarType(&out, &UA_TYPES[UA_TYPES_UINT32]))
        *h = *(UA_UInt32 *)out.data;
    UA_Variant_clear(&out);
    return r;
}

/* Writes a list of these Trusted certificates and closes the handle. */
static UA_StatusCode write_and_close(fixture *f, const tl_methods *m, UA_UInt32 h,
                                     UA_ByteString *certs, size_t n) {
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    tl.trustedCertificates = certs;
    tl.trustedCertificatesSize = n;
    UA_ByteString enc = UA_BYTESTRING_NULL;
    UA_StatusCode r = UA_encodeBinary(&tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &enc, NULL);
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &h, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], &enc, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = call(f, m->object, m->write, 2, in, NULL);
    CHECK_EQ_INT(r, UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&enc);
    return call(f, m->object, m->closeAndUpdate, 1, in, NULL);
}

static UA_StatusCode write_to(fixture *f, const tl_methods *m, UA_ByteString *certs, size_t n) {
    UA_UInt32 h = 0;
    UA_StatusCode r = open_writer(f, m, &h);
    return r == UA_STATUSCODE_GOOD ? write_and_close(f, m, h, certs, n) : r;
}

static bool in_list(const UA_ByteString *list, size_t n, const UA_ByteString *der) {
    for(size_t i = 0; i < n; i++)
        if(UA_ByteString_equal(&list[i], der))
            return true;
    return false;
}

static UA_NodeId plugin_group(const fixture *f) {
    return UA_NODEID_STRING(f->plugin, "Targets");
}

/* The list of a group as an embedder reads it */
static bool get_list(fixture *f, bool plugins, UA_TrustListDataType *tl) {
    UA_NodeId g = plugins ? plugin_group(f) : UA_NODEID_NUMERIC(f->s->ns, GROUP);
    return CHECK(gds_server_get_trust_list(f->s, &g, tl) == GDS_OK);
}

static bool trusts(fixture *f, bool plugins, const UA_ByteString *cert) {
    UA_TrustListDataType tl;
    if(!get_list(f, plugins, &tl))
        return false;
    bool r = in_list(tl.trustedCertificates, tl.trustedCertificatesSize, cert);
    UA_TrustListDataType_clear(&tl);
    return r;
}

static UA_DateTime read_time(fixture *f, UA_NodeId n) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_DateTime t = -1;
    if(CHECK_EQ_INT(UA_Server_readValue(gds_server_ua(f->s), n, &v), UA_STATUSCODE_GOOD) &&
       CHECK(v.data && v.type && v.type->typeKind == UA_DATATYPEKIND_DATETIME))
        t = *(UA_DateTime *)v.data;
    UA_Variant_clear(&v);
    return t;
}

static UA_DateTime last_update(fixture *f) {
    return read_time(f, UA_NODEID_NUMERIC(f->s->ns, TL_NODE(LASTUPDATETIME)));
}

static UA_NodeId child_of(fixture *f, UA_NodeId parent, const char *name) {
    UA_QualifiedName qn = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)name);
    UA_BrowsePathResult bp =
        UA_Server_browseSimplifiedBrowsePath(gds_server_ua(f->s), parent, 1, &qn);
    UA_NodeId id = UA_NODEID_NULL;
    if(CHECK(bp.statusCode == UA_STATUSCODE_GOOD && bp.targetsSize == 1))
        CHECK(UA_NodeId_copy(&bp.targets[0].targetId.nodeId, &id) == UA_STATUSCODE_GOOD);
    UA_BrowsePathResult_clear(&bp);
    return id;
}

static UA_DateTime plugin_update(fixture *f) {
    UA_NodeId n = child_of(f, f->list, "LastUpdateTime");
    UA_DateTime t = read_time(f, n);
    UA_NodeId_clear(&n);
    return t;
}

/* ---- the CA's files ---- */

static UA_ByteString ca_cert(const fixture *f) {
    return (UA_ByteString){f->s->issuerCert[GDS_CA_ISSUER_RSA].len,
                           f->s->issuerCert[GDS_CA_ISSUER_RSA].data};
}

static X509_CRL *current_crl(fixture *f, gds_buf *der) {
    CHECK(gds_ca_get_crl(f->ca, der) == GDS_OK);
    const unsigned char *p = der->data;
    return der->data ? d2i_X509_CRL(NULL, &p, (long)der->len) : NULL;
}

static time_t crl_time(fixture *f) {
    gds_buf der = {0};
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    X509_CRL *crl = current_crl(f, &der);
    CHECK(crl && ASN1_TIME_to_tm(X509_CRL_get0_lastUpdate(crl), &tm) == 1);
    X509_CRL_free(crl);
    gds_buf_free(&der);
    return timegm(&tm);
}

static EVP_PKEY *load_ca_key(const fixture *f) {
    static char pass[] = CA_PASS;
    char path[1200];
    gds_buf pem = {0};
    EVP_PKEY *k = NULL;
    if(gds_path(path, sizeof(path), "%s/ca.key.pem", f->caDir) == GDS_OK &&
       gds_file_read(path, 65536, &pem) == GDS_OK) {
        BIO *b = BIO_new_mem_buf(pem.data, (int)pem.len);
        k = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, pass) : NULL;
        BIO_free(b);
    }
    gds_buf_free_secret(&pem);
    return k;
}

/* The CA is closed: gives its CRL the thisUpdate of a clock that runs a day
 * ahead. */
static bool crl_from_tomorrow(const fixture *f) {
    char path[1200];
    gds_buf old = {0};
    if(gds_path(path, sizeof(path), "%s/ca.crl", f->caDir) != GDS_OK ||
       gds_file_read(path, GDS_MAX_CRL_SIZE, &old) != GDS_OK)
        return false;
    const unsigned char *p = old.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)old.len);
    EVP_PKEY *key = load_ca_key(f);
    ASN1_TIME *from = ASN1_TIME_set(NULL, time(NULL) + 86400);
    unsigned char *der = NULL;
    int len = crl && key && from && X509_CRL_set1_lastUpdate(crl, from) == 1 &&
                      X509_CRL_sign(crl, key, EVP_sha256()) > 0
                  ? i2d_X509_CRL(crl, &der)
                  : -1;
    bool ok = len > 0 && gds_file_write_atomic(path, der, (size_t)len, 0644) == GDS_OK;
    OPENSSL_free(der);
    ASN1_TIME_free(from);
    EVP_PKEY_free(key);
    X509_CRL_free(crl);
    gds_buf_free(&old);
    return ok;
}

/* ---- the server ---- */

static void iterate(fixture *f) {
    for(int i = 0; i < 20; i++)
        (void)UA_Server_run_iterate(gds_server_ua(f->s), false);
}

static bool add_plugin_list(fixture *f) {
    UA_NodeId objects = UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER);
    static const UA_NodeId secAdmin = {0, UA_NODEIDTYPE_NUMERIC,
                                       {UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN}};
    if(!CHECK(gds_server_add_namespace(f->s, PLUGIN_NS, &f->plugin) == GDS_OK))
        return false;
    UA_NodeId obj = UA_NODEID_NUMERIC(f->plugin, 1);
    gds_trust_list_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.groupId = plugin_group(f);
    d.parentId = obj;
    d.name = "Targets";
    d.pkiDir = f->pki;
    d.roles = &secAdmin;
    d.rolesSize = 1;
    if(!CHECK(gds_server_add_object(f->s, &obj, &objects, "Plugin", NULL) == GDS_OK) ||
       !CHECK(gds_server_add_trust_list(f->s, &d) == GDS_OK))
        return false;
    f->list = child_of(f, d.groupId, "TrustList");
    return !UA_NodeId_isNull(&f->list);
}

/* Opens the CA and the store and starts a server on them: another node, or
 * this one after a restart. */
static bool up(fixture *f, gds_node_role role) {
    static gds_users users;
    static gds_buf pass = {(uint8_t *)(uintptr_t)CA_PASS, sizeof(CA_PASS) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = f->caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    if(!CHECK(gds_ca_openssl_open(&cc, &f->ca) == GDS_OK) ||
       !CHECK(gds_store_open(f->db, &f->st) == GDS_OK))
        return false;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS revoked lists test";
    cfg.ownCert = (gds_buf){f->cert.data, f->cert.length};
    cfg.ownKey = (gds_buf){f->key.data, f->key.length};
    cfg.store = f->st;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    if(!CHECK(gds_server_new(&cfg, &f->s) == GDS_OK))
        return false;
    UA_Server_setAdminSessionContext(gds_server_ua(f->s), &admin);
    UA_Byte level = role == GDS_NODE_STANDBY ? 100 : 255;
    if(!CHECK(gds_server_set_role(f->s, role, level, 0) == GDS_OK) || !add_plugin_list(f) ||
       !CHECK_EQ_INT(UA_Server_run_startup(gds_server_ua(f->s)), UA_STATUSCODE_GOOD))
        return false;
    iterate(f);
    return true;
}

static void down(fixture *f) {
    if(f->s) {
        (void)UA_Server_run_shutdown(gds_server_ua(f->s));
        UA_Server_setAdminSessionContext(gds_server_ua(f->s), NULL);
    }
    gds_server_delete(f->s);
    gds_store_close(f->st);
    gds_ca_close(f->ca);
    UA_NodeId_clear(&f->list);
    f->s = NULL;
    f->st = NULL;
    f->ca = NULL;
}

/* The stored entries as an older version left them: these Trusted
 * certificates, whether revoked or not. */
static void store_entries(fixture *f, UA_ByteString *certs, size_t n, UA_DateTime when) {
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    tl.trustedCertificates = certs;
    tl.trustedCertificatesSize = n;
    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(!CHECK(UA_encodeBinary(&tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &enc, NULL) ==
              UA_STATUSCODE_GOOD))
        return;
    gds_buf b = {enc.data, enc.length};
    gds_lock(f->s);
    CHECK(gds_store_tl_put(f->st, GROUP, &b, when) == GDS_OK);
    gds_unlock(f->s);
    UA_ByteString_clear(&enc);
}

/* ---- LastUpdateTime ---- */

/* Two revocations within one second. The clock can tick between them:
 * then once more. */
static void test_same_second(fixture *f, const char *uri) {
    app a;
    if(!make_app(f, uri, 3, &a)) {
        app_clear(&a);
        return;
    }
    bool same = false;
    for(int tries = 0; tries < 10 && !same; tries++) {
        time_t start = time(NULL);
        while(time(NULL) == start) /* from the beginning of a second */
            (void)usleep(1000);
        UA_DateTime t0 = last_update(f);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD);
        time_t first = crl_time(f);
        UA_DateTime t1 = last_update(f);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[1]), UA_STATUSCODE_GOOD);
        UA_DateTime t2 = last_update(f);
        same = crl_time(f) == first;
        CHECK(t0 < t1 && t1 < t2);
        for(size_t i = 0; !same && i < 2; i++) {
            UA_ByteString_clear(&a.c[i]);
            if(!issue(f, uri, &a.id, &a.c[i]))
                tries = 10;
        }
    }
    CHECK(same);
    app_clear(&a);
}

static void test_time(fixture *f) {
    app a, b, c;
    UA_DateTime t0 = last_update(f);
    CHECK(t0 > 0); /* nothing written yet, but the list holds the CAs' CRLs */
    bool ok = make_app(f, TEST_URI ":a", 2, &a);
    ok = make_app(f, TEST_URI ":b", 1, &b) && ok;
    ok = make_app(f, TEST_URI ":c", 0, &c) && ok;
    if(ok) {
        CHECK_EQ_INT(last_update(f), t0); /* a certificate issued is not in the list */
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD);
        UA_DateTime t1 = last_update(f);
        CHECK(t1 > t0);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD); /* again: no change */
        CHECK_EQ_INT(last_update(f), t1);
        (void)usleep(KEPT);
        CHECK_EQ_INT(last_update(f), t1);
        CHECK_EQ_INT(unregister(f, &b), UA_STATUSCODE_GOOD);
        UA_DateTime t2 = last_update(f);
        CHECK(t2 > t1);
        CHECK_EQ_INT(unregister(f, &c), UA_STATUSCODE_GOOD); /* it had no certificate */
        CHECK_EQ_INT(last_update(f), t2);
        tl_methods m = gds_list(f);
        CHECK_EQ_INT(add_to(f, &m, &a.c[1]), UA_STATUSCODE_GOOD);
        UA_DateTime t3 = last_update(f);
        CHECK(t3 > t2);
        /* a time stored ahead of this clock: still only forward */
        store_entries(f, &a.c[1], 1, t3 + UA_DATETIME_SEC * 3600);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[1]), UA_STATUSCODE_GOOD);
        UA_DateTime t4 = last_update(f);
        CHECK(t4 > t3 + UA_DATETIME_SEC * 3600);
        CHECK_EQ_INT(write_to(f, &m, NULL, 0), UA_STATUSCODE_GOOD);
        CHECK(last_update(f) > t4);
    }
    app_clear(&a);
    app_clear(&b);
    app_clear(&c);
}

/* A restart, or another node on the same store and CA, changes nothing; a
 * new CA certificate does. */
static bool test_restarts(fixture *f) {
    UA_DateTime t0 = last_update(f);
    down(f);
    if(!up(f, GDS_NODE_STANDALONE))
        return false;
    CHECK_EQ_INT(last_update(f), t0);
    down(f);
    if(!up(f, GDS_NODE_STANDBY))
        return false;
    CHECK_EQ_INT(last_update(f), t0);
    down(f);
    char path[1200];
    CHECK(gds_path(path, sizeof(path), "%s/ca.der", f->caDir) == GDS_OK && unlink(path) == 0);
    if(!up(f, GDS_NODE_STANDALONE))
        return false;
    CHECK(last_update(f) > t0);
    return true;
}

/* The clock ran a day ahead and was set back: the next CRL is dated before
 * the one it replaces, LastUpdateTime still moves on. */
static bool test_clock_set_back(fixture *f) {
    down(f);
    CHECK(crl_from_tomorrow(f));
    if(!up(f, GDS_NODE_STANDALONE))
        return false;
    store_entries(f, NULL, 0, 1); /* the stored time must not hide the CRL's */
    (void)usleep(KEPT);
    UA_DateTime t0 = last_update(f);
    CHECK(t0 > UA_DateTime_now() + UA_DATETIME_SEC * 80000);
    app a;
    if(make_app(f, TEST_URI ":clock", 1, &a)) {
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD);
        CHECK(crl_time(f) < time(NULL) + 80000);
        CHECK(last_update(f) > t0);
    }
    app_clear(&a);
    return true;
}

/* ---- the entries ---- */

static bool count_row(void *ctx, const gds_audit_row *row) {
    (void)row;
    (*(size_t *)ctx)++;
    return true;
}

static size_t audit_rows(fixture *f) {
    size_t n = 0;
    gds_lock(f->s);
    CHECK(gds_store_audit_scan(f->st, 0, count_row, &n) == GDS_OK);
    gds_unlock(f->s);
    return n;
}

typedef struct {
    gds_server *s;
    const UA_ByteString *cert;
    gds_status st;
    bool done;
} trust_call;

static void *trust_main(void *arg) {
    trust_call *t = arg;
    t->st = gds_server_trust_certificate(t->s, "test", t->cert, 10000);
    __atomic_store_n(&t->done, true, __ATOMIC_RELEASE);
    return NULL;
}

/* From another thread, while this one runs the server */
static gds_status trust_certificate(fixture *f, const UA_ByteString *cert) {
    trust_call t = {f->s, cert, GDS_EINVAL, false};
    pthread_t th;
    if(!CHECK(pthread_create(&th, NULL, trust_main, &t) == 0))
        return GDS_EINVAL;
    while(!__atomic_load_n(&t.done, __ATOMIC_ACQUIRE))
        (void)UA_Server_run_iterate(gds_server_ua(f->s), false);
    (void)pthread_join(th, NULL);
    return t.st;
}

/* The revoked one cannot come back, by any of the ways in. */
static void test_refused(fixture *f, UA_ByteString *revoked, UA_ByteString *good) {
    tl_methods m = gds_list(f);
    UA_DateTime t = last_update(f);
    UA_ByteString both[2] = {*good, *revoked};
    CHECK_EQ_INT(add_to(f, &m, revoked), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    CHECK_EQ_INT(write_to(f, &m, both, 2), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    CHECK(trust_certificate(f, revoked) == GDS_EINVAL); /* not a usable one */
    CHECK(!trusts(f, false, revoked) && trusts(f, false, good));
    CHECK_EQ_INT(last_update(f), t);
    CHECK(trust_certificate(f, good) == GDS_OK);
}

static void test_entries(fixture *f) {
    app a;
    tl_methods m = gds_list(f);
    if(make_app(f, TEST_URI ":entries", 3, &a) &&
       CHECK_EQ_INT(add_to(f, &m, &a.c[0]), UA_STATUSCODE_GOOD) &&
       CHECK_EQ_INT(add_to(f, &m, &a.c[1]), UA_STATUSCODE_GOOD)) {
        CHECK(trusts(f, false, &a.c[0]) && trusts(f, false, &a.c[1]));
        size_t rows = audit_rows(f);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(audit_rows(f), rows + 1); /* CertificateRevoked, nothing else */
        CHECK(!trusts(f, false, &a.c[0]) && trusts(f, false, &a.c[1]));
        test_refused(f, &a.c[0], &a.c[1]);
        /* an entry revoked long ago is in nobody's way */
        store_entries(f, a.c, 2, last_update(f) + 1);
        CHECK_EQ_INT(add_to(f, &m, &a.c[2]), UA_STATUSCODE_GOOD);
        CHECK(!trusts(f, false, &a.c[0]) && trusts(f, false, &a.c[1]) &&
              trusts(f, false, &a.c[2]));
        store_entries(f, a.c, 2, last_update(f) + 1);
        CHECK_EQ_INT(remove_from(f, &m, &a.c[0]), UA_STATUSCODE_GOOD);
        CHECK(!trusts(f, false, &a.c[0]) && trusts(f, false, &a.c[1]));
        /* and with the application every certificate goes */
        CHECK_EQ_INT(unregister(f, &a), UA_STATUSCODE_GOOD);
        CHECK(!trusts(f, false, &a.c[1]));
        CHECK_EQ_INT(add_to(f, &m, &a.c[1]), UA_STATUSCODE_BADCERTIFICATEREVOKED);
    }
    app_clear(&a);
}

/* gds_server_revoke_serial (the embedder's way) has the same effect. */
static void test_serial(fixture *f) {
    app a;
    tl_methods m = gds_list(f);
    if(make_app(f, TEST_URI ":serial", 1, &a) &&
       CHECK_EQ_INT(add_to(f, &m, &a.c[0]), UA_STATUSCODE_GOOD)) {
        gds_buf der = {a.c[0].data, a.c[0].length}, serial = {0};
        gds_lock(f->s);
        CHECK(gds_store_cert_revoke(f->st, &a.id.identifier.guid, &der, &serial) == GDS_OK);
        gds_unlock(f->s);
        UA_ByteString sn = {serial.len, serial.data};
        UA_DateTime t = last_update(f);
        CHECK(gds_server_revoke_serial(f->s, &sn, &a.c[0], NULL) == GDS_OK);
        CHECK(!trusts(f, false, &a.c[0]));
        CHECK(last_update(f) > t);
        gds_buf_free(&serial);
    }
    app_clear(&a);
}

/* As an older version, or a primary that stopped half way, left it: a->c[0]
 * is revoked and still in both lists. */
static void leave_over(fixture *f, app *a) {
    UA_NodeId group = plugin_group(f);
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    tl.trustedCertificates = a->c;
    tl.trustedCertificatesSize = 2;
    store_entries(f, a->c, 2, last_update(f) + 1);
    CHECK(gds_server_set_trust_list(f->s, &group, &tl) == GDS_OK);
}

static bool cleaned(fixture *f, const app *a) {
    return !trusts(f, false, &a->c[0]) && !trusts(f, true, &a->c[0]) &&
           trusts(f, false, &a->c[1]) && trusts(f, true, &a->c[1]);
}

/* A STANDBY changes nothing, until it becomes PRIMARY. */
static bool test_promotion(fixture *f, app *a) {
    leave_over(f, a);
    (void)usleep(KEPT);
    UA_DateTime t = last_update(f);
    down(f);
    if(!up(f, GDS_NODE_STANDBY))
        return false;
    CHECK(trusts(f, false, &a->c[0]) && trusts(f, true, &a->c[0]));
    CHECK_EQ_INT(last_update(f), t);
    CHECK(gds_server_set_role(f->s, GDS_NODE_PRIMARY, 255, 0) == GDS_OK);
    iterate(f);
    CHECK(cleaned(f, a));
    CHECK(last_update(f) > t);
    return true;
}

static bool test_left_over(fixture *f) {
    app a;
    bool ok = true;
    if(make_app(f, TEST_URI ":left", 2, &a) &&
       CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD)) {
        ok = test_promotion(f, &a);
        if(ok) {
            leave_over(f, &a);
            down(f);
            ok = up(f, GDS_NODE_STANDALONE);
            CHECK(!ok || cleaned(f, &a));
        }
    }
    app_clear(&a);
    return ok;
}

/* ---- a plugin's trust list ---- */

/* The plugin's list holds the CA's certificate as Trusted and as Issuer:
 * exactly the CA's CRL of now in both CRL lists. */
static bool has_only_crl(fixture *f) {
    gds_buf der = {0};
    X509_CRL_free(current_crl(f, &der));
    UA_ByteString now = {der.len, der.data};
    UA_TrustListDataType tl;
    bool ok = get_list(f, true, &tl);
    if(ok) {
        ok = tl.trustedCrlsSize == 1 && UA_ByteString_equal(&tl.trustedCrls[0], &now) &&
             tl.issuerCrlsSize == 1 && UA_ByteString_equal(&tl.issuerCrls[0], &now);
        UA_TrustListDataType_clear(&tl);
    }
    gds_buf_free(&der);
    return ok;
}

static bool test_plugin_list(fixture *f) {
    app a;
    tl_methods m = plugin_list(f);
    UA_NodeId group = plugin_group(f);
    UA_ByteString ca = ca_cert(f);
    gds_buf der = {0};
    X509_CRL_free(current_crl(f, &der));
    UA_ByteString crl = {der.len, der.data};
    bool ok = true;
    if(make_app(f, TEST_URI ":plugin", 3, &a)) {
        UA_ByteString trusted[3] = {a.c[0], ca, a.c[1]};
        UA_TrustListDataType tl;
        UA_TrustListDataType_init(&tl);
        tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
        tl.trustedCertificates = trusted;
        tl.trustedCertificatesSize = 3;
        tl.trustedCrls = tl.issuerCrls = &crl;
        tl.trustedCrlsSize = tl.issuerCrlsSize = 1;
        tl.issuerCertificates = &ca;
        tl.issuerCertificatesSize = 1;
        CHECK(gds_server_set_trust_list(f->s, &group, &tl) == GDS_OK);
        CHECK(has_only_crl(f));
        UA_DateTime t = plugin_update(f);
        UA_UInt32 h = 0;
        CHECK_EQ_INT(open_writer(f, &m, &h), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD);
        CHECK(!trusts(f, true, &a.c[0]) && trusts(f, true, &a.c[1]) && trusts(f, true, &ca));
        CHECK(has_only_crl(f)); /* the new one */
        CHECK(plugin_update(f) > t);
        /* a writer who opened the list before does not bring it back */
        CHECK_EQ_INT(write_and_close(f, &m, h, &a.c[1], 1), UA_STATUSCODE_BADINVALIDSTATE);
        CHECK_EQ_INT(add_to(f, &m, &a.c[0]), UA_STATUSCODE_BADCERTIFICATEREVOKED);
        CHECK_EQ_INT(write_to(f, &m, a.c, 2), UA_STATUSCODE_BADCERTIFICATEREVOKED);
        CHECK_EQ_INT(add_to(f, &m, &a.c[2]), UA_STATUSCODE_GOOD);
        t = plugin_update(f);
        CHECK_EQ_INT(revoke_cert(f, &a, &a.c[0]), UA_STATUSCODE_GOOD); /* nothing left to do */
        CHECK_EQ_INT(plugin_update(f), t);
        down(f); /* and it is saved */
        ok = up(f, GDS_NODE_STANDALONE);
        if(ok)
            CHECK(!trusts(f, true, &a.c[0]) && trusts(f, true, &a.c[1]) && has_only_crl(f));
    }
    gds_buf_free(&der);
    app_clear(&a);
    return ok;
}

/* ---- */

/* Remove what an earlier run left. */
static void fresh(const fixture *f) {
    static const char *const files[] = {"store.db", "ca/ca.der", "ca/ca.crl", "ca/ca.key.pem",
                                        "ca/nistP256/ca.der", "ca/nistP256/ca.crl",
                                        "ca/nistP256/ca.key.pem", "ca/nistP384/ca.der",
                                        "ca/nistP384/ca.crl", "ca/nistP384/ca.key.pem",
                                        "pki/trustlist.bin"};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(files); i++) {
        char path[1200];
        if(gds_path(path, sizeof(path), "%s/%s", f->dir, files[i]) == GDS_OK)
            (void)unlink(path);
    }
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    fixture f;
    memset(&f, 0, sizeof(f));
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    if(!CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK) ||
       !CHECK(gds_path(f.dir, sizeof(f.dir), "%s", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(f.db, sizeof(f.db), "%s/store.db", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(f.caDir, sizeof(f.caDir), "%s/ca", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(f.pki, sizeof(f.pki), "%s/pki", argv[1]) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &f.key, &f.cert) == UA_STATUSCODE_GOOD))
        return CHECK_DONE();
    fresh(&f);
    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN |
                  GDS_ROLE_SECURITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(admin.user, "caadmin", sizeof("caadmin"));
    if(up(&f, GDS_NODE_STANDALONE)) {
        test_time(&f);
        test_same_second(&f, TEST_URI ":second");
        test_entries(&f);
        test_serial(&f);
        if(test_plugin_list(&f) && test_left_over(&f) && test_restarts(&f))
            (void)test_clock_set_back(&f);
    }
    down(&f);
    UA_ByteString_clear(&f.cert);
    UA_ByteString_clear(&f.key);
    return CHECK_DONE();
}
