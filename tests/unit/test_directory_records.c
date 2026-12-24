/* OpenGDS unit test: what an ApplicationRecord may contain, who may change
 * it, and what comes back (OPC 10000-12 §6.5), over the wire.
 *
 * A DiscoveryAdmin registers records of applications with reverse connect
 * (§6.5.5, "rcp+" DiscoveryUrls) and records that break a rule. A second
 * ApplicationUri is Bad_EntryExists, a changed one Bad_WriteNotSupported.
 * The certificates the GDS builds from the records are read back.
 *
 * With certificates the GDS issued, applications update and unregister their
 * own records and no other (ApplicationSelfAdmin, §6.5.7, §6.5.8), and a
 * renewal waits for an administrator when the certificate would name more
 * than the one before (approval "renewals"). An application that is a push
 * target adds no name at all, and none joins a certificate the embedder's
 * approval hook is asked about.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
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
#include "common/buf.h"
#include "common/ids.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "client/gdsc_gds.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:records"
#define ADMIN_URI TEST_URI ":admin"
#define PASSWORD "records-pw-for-the-test"
#define B256 "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

#define MAX_LIST 4

typedef struct {
    UA_ByteString cert, key;
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    gds_server *s;
    pair own, stranger;
    UA_Client *admin;
    UA_UInt16 ns;
    char url[64];
    const char *const *locales; /* of the next session, NULL after the last */
} fixture;

/* ---- records ---- */

typedef struct {
    UA_ApplicationRecordDataType rec; /* borrows the arrays below */
    UA_LocalizedText names[MAX_LIST];
    UA_String urls[MAX_LIST], caps[MAX_LIST];
} record;

/* urls and caps: up to MAX_LIST, NULL after the last */
static void make_record(record *r, UA_ApplicationType type, const char *uri,
                        const char *const *urls, const char *const *caps) {
    memset(r, 0, sizeof(*r));
    r->rec.applicationType = type;
    r->rec.applicationUri = UA_STRING((char *)(uintptr_t)uri);
    r->rec.productUri = UA_STRING("urn:opengds:test:product");
    r->names[0] = UA_LOCALIZEDTEXT("en", "Record test");
    r->rec.applicationNames = r->names;
    r->rec.applicationNamesSize = 1;
    for(size_t i = 0; urls && i < MAX_LIST && urls[i]; i++) {
        r->urls[i] = UA_STRING((char *)(uintptr_t)urls[i]);
        r->rec.discoveryUrlsSize = i + 1;
    }
    r->rec.discoveryUrls = r->urls;
    for(size_t i = 0; caps && i < MAX_LIST && caps[i]; i++) {
        r->caps[i] = UA_STRING((char *)(uintptr_t)caps[i]);
        r->rec.serverCapabilitiesSize = i + 1;
    }
    r->rec.serverCapabilities = r->caps;
}

#define LIST(...) ((const char *const[MAX_LIST]){__VA_ARGS__})

/* ---- clients ---- */

static bool make_cert(const char *cn, const char *uri, pair *p) {
    char san[256];
    (void)snprintf(san, sizeof(san), "URI:%s", uri);
    UA_String subject[] = {UA_STRING((char *)(uintptr_t)cn), UA_STRING_STATIC("O=OpenGDS")};
    UA_String alt[] = {UA_STRING(san), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, alt, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                                &p->key, &p->cert) == UA_STATUSCODE_GOOD;
}

static void pair_clear(pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_clear(&p->key);
}

/* A SignAndEncrypt session; user NULL: the application alone. */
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
    cfg.timeout = 30000; /* a stalled disk can outlast the default 5 s */
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri = UA_STRING_ALLOC(B256);
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(appUri);
    size_t n = 0;
    while(f->locales && n < MAX_LIST && f->locales[n])
        n++;
    if(n > 0) {
        cfg.sessionLocaleIds = UA_Array_new(n, &UA_TYPES[UA_TYPES_STRING]);
        cfg.sessionLocaleIdsSize = cfg.sessionLocaleIds ? n : 0;
        for(size_t i = 0; i < cfg.sessionLocaleIdsSize; i++)
            cfg.sessionLocaleIds[i] = UA_STRING_ALLOC(f->locales[i]);
    }
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_StatusCode r = user ? UA_Client_connectUsername(c, f->url, user, PASSWORD)
                           : UA_Client_connect(c, f->url);
    UA_UInt16 ns = 0; /* lets the client decode the GDS DataTypes */
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_gds_bind(c, &ns);
    if(r == UA_STATUSCODE_GOOD) {
        f->ns = ns;
        return c;
    }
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

/* A Directory method; moves the output at pick to *out (when wanted). */
static UA_StatusCode directory(fixture *f, UA_Client *c, UA_UInt32 method, size_t n,
                               UA_Variant *in, size_t pick, UA_Variant *out) {
    size_t nOut = 0;
    UA_Variant *o = NULL;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_NUMERIC(f->ns, UA_GDSID_DIRECTORY),
                                     UA_NODEID_NUMERIC(f->ns, method), n, in, &nOut, &o);
    if(out) {
        UA_Variant_init(out);
        if(r == UA_STATUSCODE_GOOD && nOut > pick) {
            *out = o[pick];
            UA_Variant_init(&o[pick]);
        }
    }
    UA_Array_delete(o, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static const UA_DataType *record_type(void) {
    return &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE];
}

/* RegisterApplication; *id (when wanted) is the new ApplicationId */
static UA_StatusCode register_app(fixture *f, UA_Client *c, record *r, UA_NodeId *id) {
    UA_Variant in, out;
    UA_Variant_setScalar(&in, &r->rec, record_type());
    UA_StatusCode st =
        directory(f, c, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, 0, &out);
    if(st == UA_STATUSCODE_GOOD && CHECK(UA_Variant_hasScalarType(&out, &UA_TYPES[UA_TYPES_NODEID]))) {
        r->rec.applicationId = *(const UA_NodeId *)out.data; /* a GUID: no memory */
        if(id)
            *id = r->rec.applicationId;
    }
    UA_Variant_clear(&out);
    return st;
}

static UA_StatusCode update_app(fixture *f, UA_Client *c, record *r) {
    UA_Variant in;
    UA_Variant_setScalar(&in, &r->rec, record_type());
    return directory(f, c, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, 1, &in, 0, NULL);
}

/* FindApplications: *n records in out */
static UA_StatusCode find(fixture *f, UA_Client *c, const char *uri, UA_Variant *out, size_t *n) {
    UA_String u = UA_STRING((char *)(uintptr_t)uri);
    UA_Variant in;
    UA_Variant_setScalar(&in, &u, &UA_TYPES[UA_TYPES_STRING]);
    UA_StatusCode r = directory(f, c, UA_GDSID_DIRECTORY_FINDAPPLICATIONS, 1, &in, 0, out);
    *n = r == UA_STATUSCODE_GOOD ? out->arrayLength : 0;
    return r;
}

/* The stored record of uri has exactly these DiscoveryUrls */
static bool stored_urls(fixture *f, const char *uri, const char *const *urls) {
    UA_Variant v;
    size_t n = 0;
    bool ok = CHECK_EQ_INT(find(f, f->admin, uri, &v, &n), UA_STATUSCODE_GOOD) && CHECK(n == 1) &&
              CHECK(v.type == record_type());
    if(ok) {
        const UA_ApplicationRecordDataType *rec = v.data;
        size_t want = 0;
        while(want < MAX_LIST && urls[want])
            want++;
        ok = CHECK_EQ_INT(rec->discoveryUrlsSize, want);
        for(size_t i = 0; ok && i < want; i++) {
            UA_String u = UA_STRING((char *)(uintptr_t)urls[i]);
            ok = CHECK(UA_String_equal(&rec->discoveryUrls[i], &u));
        }
    }
    UA_Variant_clear(&v);
    return ok;
}

/* The DiscoveryUrls QueryApplications and QueryServers give for one record */
static size_t query_urls(fixture *f, const char *uri, bool servers, char out[MAX_LIST][128]) {
    UA_UInt32 start = 0, max = 0, mask = 0;
    UA_String empty = UA_STRING_NULL, u = UA_STRING((char *)(uintptr_t)uri);
    UA_Variant in[7], v;
    size_t i = 0;
    UA_Variant_setScalar(&in[i++], &start, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[i++], &max, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[i++], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[i++], &u, &UA_TYPES[UA_TYPES_STRING]);
    if(!servers)
        UA_Variant_setScalar(&in[i++], &mask, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[i++], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[i++], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_UInt32 method =
        servers ? UA_GDSID_DIRECTORY_QUERYSERVERS : UA_GDSID_DIRECTORY_QUERYAPPLICATIONS;
    if(!CHECK_EQ_INT(directory(f, f->admin, method, i, in, servers ? 1 : 2, &v),
                     UA_STATUSCODE_GOOD))
        return 0;
    size_t n = 0;
    if(servers) {
        const UA_ServerOnNetwork *o = v.data;
        for(size_t k = 0; k < v.arrayLength && n < MAX_LIST; k++, n++)
            (void)snprintf(out[n], 128, "%.*s", (int)o[k].discoveryUrl.length,
                           (const char *)o[k].discoveryUrl.data);
    } else if(CHECK(v.arrayLength == 1)) {
        const UA_ApplicationDescription *d = v.data;
        for(; n < d->discoveryUrlsSize && n < MAX_LIST; n++)
            (void)snprintf(out[n], 128, "%.*s", (int)d->discoveryUrls[n].length,
                           (const char *)d->discoveryUrls[n].data);
    }
    UA_Variant_clear(&v);
    return n;
}

/* ---- certificates ---- */

static bool to_bytes(const unsigned char *d, int len, UA_ByteString *out) {
    if(len <= 0 || UA_ByteString_allocBuffer(out, (size_t)len) != UA_STATUSCODE_GOOD)
        return false;
    memcpy(out->data, d, (size_t)len);
    return true;
}

/* A new RSA key and a CSR for it, both DER. */
static bool make_csr(UA_ByteString *keyDer, UA_ByteString *csr) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509_REQ *req = X509_REQ_new();
    unsigned char *k = NULL, *c = NULL;
    bool ok = key && req && X509_REQ_set_pubkey(req, key) == 1 &&
              X509_REQ_sign(req, key, EVP_sha256()) > 0;
    int kl = ok ? i2d_PrivateKey(key, &k) : -1, cl = ok ? i2d_X509_REQ(req, &c) : -1;
    ok = to_bytes(k, kl, keyDer) && to_bytes(c, cl, csr);
    OPENSSL_free(k);
    OPENSSL_free(c);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return ok;
}

/* A certificate for the record's application, issued as an embedder has it
 * signed (no approval asked). */
static bool issue(fixture *f, const UA_NodeId *app, pair *out) {
    UA_ByteString csr = UA_BYTESTRING_NULL, *issuers = NULL;
    size_t n = 0;
    bool ok = CHECK(make_csr(&out->key, &csr)) &&
              CHECK_EQ_INT(gds_server_sign_request(f->s, "records-test", app, NULL, NULL, &csr,
                                                   20000, &out->cert, &issuers, &n),
                           GDS_OK);
    UA_Array_delete(issuers, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_ByteString_clear(&csr);
    return ok;
}

/* The dNSName and iPAddress entries, such as "DNS:a.example IP:4" */
static bool cert_hosts(const UA_ByteString *cert, const char *want) {
    const unsigned char *p = cert->data;
    X509 *x = d2i_X509(NULL, &p, (long)cert->length);
    GENERAL_NAMES *gens = x ? X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL) : NULL;
    char got[512] = "";
    size_t len = 0;
    for(int i = 0; gens && i < sk_GENERAL_NAME_num(gens) && len < sizeof(got) - 1; i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(gens, i);
        int n = 0;
        if(g->type == GEN_DNS)
            n = snprintf(got + len, sizeof(got) - len, "%sDNS:%.*s", len ? " " : "",
                         g->d.ia5->length, (const char *)g->d.ia5->data);
        else if(g->type == GEN_IPADD)
            n = snprintf(got + len, sizeof(got) - len, "%sIP:%d", len ? " " : "",
                         g->d.ip->length);
        len += n > 0 ? (size_t)n : 0;
    }
    bool ok = CHECK(gens != NULL) && CHECK(strcmp(got, want) == 0);
    if(!ok)
        fprintf(stderr, "names: '%s', expected '%s'\n", got, want);
    GENERAL_NAMES_free(gens);
    X509_free(x);
    return ok;
}

/* ---- tests ---- */

/* §6.5.5: records of applications with reverse connect */
static void test_reverse_connect(fixture *f) {
    const char *uri = TEST_URI ":rcp:client";
    const char *const *one = LIST("rcp+opc.tcp://client.example:4840");
    record r;
    make_record(&r, UA_APPLICATIONTYPE_CLIENT, uri, one, LIST("RCP"));
    CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_GOOD);
    CHECK(stored_urls(f, uri, one));
    char got[MAX_LIST][128];
    CHECK(query_urls(f, uri, false, got) == 1 && strcmp(got[0], one[0]) == 0);
    CHECK_EQ_INT(query_urls(f, uri, true, got), 0); /* a Client is no Server */
    const char *const *two =
        LIST("rcp+opc.tcp://client.example:4840", "RCP+opc.wss://client.example/x");
    make_record(&r, UA_APPLICATIONTYPE_CLIENT, uri, two, LIST("RCP"));
    UA_Variant v;
    size_t n = 0;
    if(CHECK_EQ_INT(find(f, f->admin, uri, &v, &n), UA_STATUSCODE_GOOD) && CHECK(n == 1) &&
       CHECK(v.type == record_type()))
        r.rec.applicationId = ((const UA_ApplicationRecordDataType *)v.data)->applicationId;
    UA_Variant_clear(&v);
    CHECK_EQ_INT(update_app(f, f->admin, &r), UA_STATUSCODE_GOOD);
    CHECK(stored_urls(f, uri, two));

    /* a ClientAndServer: both forms of one URL */
    const char *const *both =
        LIST("opc.tcp://cas.example:4840", "rcp+opc.tcp://cas.example:4840");
    make_record(&r, UA_APPLICATIONTYPE_CLIENTANDSERVER, TEST_URI ":rcp:cas", both,
                LIST("DA", "RCP"));
    CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_GOOD);
    CHECK(stored_urls(f, TEST_URI ":rcp:cas", both));
    CHECK(query_urls(f, TEST_URI ":rcp:cas", true, got) == 2 && strcmp(got[0], both[0]) == 0 &&
          strcmp(got[1], both[1]) == 0);
    /* its certificate names the host behind "rcp+" */
    pair p = {0};
    if(issue(f, &r.rec.applicationId, &p))
        CHECK(cert_hosts(&p.cert, "DNS:cas.example"));
    pair_clear(&p);
    /* the text does not require RCP of it */
    make_record(&r, UA_APPLICATIONTYPE_CLIENTANDSERVER, TEST_URI ":rcp:cas2", both, NULL);
    CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_GOOD);

    static const struct {
        const char *url0, *url1, *cap;
    } refused[] = {
        {"rcp+opc.tcp://c.example:4840", NULL, NULL},                /* no RCP */
        {"rcp+opc.tcp://c.example:4840", "opc.tcp://c.example:4840", "RCP"}, /* one without */
        {"opc.tcp://c.example:4840", NULL, "RCP"},
        {"rcp+ftp://c.example", NULL, "RCP"},
        {"rcp+rcp+opc.tcp://c.example:4840", NULL, "RCP"},
        {"rcp+", NULL, "RCP"},
    };
    for(size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        make_record(&r, UA_APPLICATIONTYPE_CLIENT, TEST_URI ":rcp:no",
                    LIST(refused[i].url0, refused[i].url1), LIST(refused[i].cap));
        if(!CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_BADINVALIDARGUMENT))
            fprintf(stderr, "refused[%zu]\n", i);
    }
}

/* Annex D: the identifiers of a record */
static void test_capabilities(fixture *f) {
    static const struct {
        const char *a, *b;
        bool ok;
    } t[] = {
        {"NA", NULL, true},
        {"LDS", NULL, true},
        {"NA", "DA", false},
        {"DA", "NA", false},
        {"LDS", "DA", false},
        {"DA", "LDS", false},
        {"NA", "LDS", false},
        {"XYZ", "DA", true}, /* not in Annex D */
        {"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", NULL, true},   /* 32 */
        {"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456", NULL, false}, /* 33 */
        {"", NULL, false},
        {"D A", NULL, false},
        {"DA,HD", NULL, false},
        {"DA\t", NULL, false},
        {"DA\x7f", NULL, false},
        {"DA\xc2\x85", NULL, false}, /* U+0085, a control character */
    };
    for(size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char uri[128];
        (void)snprintf(uri, sizeof(uri), TEST_URI ":cap:%zu", i);
        record r;
        make_record(&r, UA_APPLICATIONTYPE_SERVER, uri, LIST("opc.tcp://cap.example:4840"),
                    LIST(t[i].a, t[i].b));
        if(!CHECK_EQ_INT(register_app(f, f->admin, &r, NULL),
                         t[i].ok ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINVALIDARGUMENT))
            fprintf(stderr, "capabilities[%zu]\n", i);
    }
}

/* §6.5.6 and §6.5.7: one record per ApplicationUri, which stays */
static void test_uri_rules(fixture *f) {
    const char *uri = TEST_URI ":uri:a";
    const char *const *urls = LIST("opc.tcp://a.example:4840");
    record r;
    make_record(&r, UA_APPLICATIONTYPE_SERVER, uri, urls, NULL);
    CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_GOOD);
    UA_NodeId id = r.rec.applicationId;
    CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_BADENTRYEXISTS);

    /* another URI, a valid one or not: nothing is stored */
    static const char *const other[] = {TEST_URI ":uri:b", "no uri", ""};
    for(size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        make_record(&r, UA_APPLICATIONTYPE_SERVER, other[i], LIST("opc.tcp://b.example:4840"),
                    NULL);
        r.rec.applicationId = id;
        CHECK_EQ_INT(update_app(f, f->admin, &r), UA_STATUSCODE_BADWRITENOTSUPPORTED);
    }
    CHECK(stored_urls(f, uri, urls));
    UA_Variant v;
    size_t n = 9;
    CHECK(find(f, f->admin, TEST_URI ":uri:b", &v, &n) == UA_STATUSCODE_GOOD && n == 0);
    UA_Variant_clear(&v);
    /* an id the GDS does not know */
    make_record(&r, UA_APPLICATIONTYPE_SERVER, uri, urls, NULL);
    r.rec.applicationId = UA_NODEID_GUID(f->ns, UA_GUID("01020304-0506-0708-090a-0b0c0d0e0f10"));
    CHECK_EQ_INT(update_app(f, f->admin, &r), UA_STATUSCODE_BADNOTFOUND);
}

/* §6.5.4: Bad_InvalidArgument for a string that is no ApplicationUri */
static void test_find(fixture *f) {
    static char tooLong[GDS_MAX_APPLICATION_URI + 2] = "urn:";
    memset(tooLong + 4, 'a', sizeof(tooLong) - 5);
    const char *const bad[] = {"", "nocolon", "urn:with space", tooLong};
    UA_Variant v;
    size_t n = 0;
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK_EQ_INT(find(f, f->admin, bad[i], &v, &n), UA_STATUSCODE_BADINVALIDARGUMENT);
        UA_Variant_clear(&v);
    }
    CHECK(find(f, f->admin, "urn:not:registered", &v, &n) == UA_STATUSCODE_GOOD && n == 0);
    UA_Variant_clear(&v);
}

/* ---- the preferred locales ---- */

/* The name QueryApplications and QueryServers give uri in a session with
 * these locales */
static bool named(fixture *f, const char *const *locales, const char *uri, const char *want) {
    f->locales = locales;
    UA_Client *c = connect_as(f, &f->stranger, ADMIN_URI, NULL);
    f->locales = NULL;
    if(!CHECK(c != NULL))
        return false;
    UA_UInt32 start = 0, max = 0, mask = 0;
    UA_String empty = UA_STRING_NULL, u = UA_STRING((char *)(uintptr_t)uri);
    UA_Variant in[7], v;
    UA_Variant_setScalar(&in[0], &start, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], &max, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[2], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[3], &u, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[4], &mask, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[5], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[6], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_String w = UA_STRING((char *)(uintptr_t)want);
    bool ok = CHECK_EQ_INT(directory(f, c, UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, 7, in, 2, &v),
                           UA_STATUSCODE_GOOD) &&
              CHECK(v.arrayLength == 1) &&
              CHECK(UA_String_equal(
                  &((const UA_ApplicationDescription *)v.data)->applicationName.text, &w));
    UA_Variant_clear(&v);
    /* QueryServers has no ApplicationType */
    in[4] = in[5];
    in[5] = in[6];
    ok = ok &&
         CHECK_EQ_INT(directory(f, c, UA_GDSID_DIRECTORY_QUERYSERVERS, 6, in, 1, &v),
                      UA_STATUSCODE_GOOD) &&
         CHECK(v.arrayLength == 1) &&
         CHECK(UA_String_equal(&((const UA_ServerOnNetwork *)v.data)->serverName, &w));
    UA_Variant_clear(&v);
    drop(c);
    if(!ok)
        fprintf(stderr, "locales %s: not '%s'\n", locales[0] ? locales[0] : "none", want);
    return ok;
}

static void test_locales(fixture *f) {
    const char *uri = TEST_URI ":locales";
    record r;
    make_record(&r, UA_APPLICATIONTYPE_SERVER, uri, LIST("opc.tcp://l.example:4840"), NULL);
    r.names[0] = UA_LOCALIZEDTEXT("en", "Press");
    r.names[1] = UA_LOCALIZEDTEXT("fr-FR", "Presse (fr)");
    r.names[2] = UA_LOCALIZEDTEXT("de-DE", "Presse");
    r.names[3] = UA_LOCALIZEDTEXT("de-CH", "Press'");
    r.rec.applicationNamesSize = 4;
    CHECK_EQ_INT(register_app(f, f->admin, &r, NULL), UA_STATUSCODE_GOOD);
    CHECK(named(f, LIST(NULL), uri, "Press"));
    CHECK(named(f, LIST("de-CH"), uri, "Press'"));
    CHECK(named(f, LIST("DE-ch"), uri, "Press'"));
    CHECK(named(f, LIST("de-AT"), uri, "Presse")); /* the first German one */
    CHECK(named(f, LIST("de"), uri, "Presse"));
    CHECK(named(f, LIST("fr"), uri, "Presse (fr)"));
    CHECK(named(f, LIST("en-GB"), uri, "Press"));
    /* an exact match of a later locale goes before a language */
    CHECK(named(f, LIST("de-AT", "en"), uri, "Press"));
    CHECK(named(f, LIST("ja", "fr-CA"), uri, "Presse (fr)"));
    CHECK(named(f, LIST("ja"), uri, "Press"));
}

/* ---- the application itself (ApplicationSelfAdmin) ---- */

static bool audit_count_cb(void *ctx, const gds_audit_row *row) {
    (void)row;
    (*(size_t *)ctx)++;
    return true;
}

static size_t audit_rows(fixture *f) {
    size_t n = 0;
    gds_lock(f->s);
    CHECK(gds_store_audit_scan(f->store, 0, audit_count_cb, &n) == GDS_OK);
    gds_unlock(f->s);
    return n;
}

static UA_StatusCode unregister_app(fixture *f, UA_Client *c, const UA_NodeId *id) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)id, &UA_TYPES[UA_TYPES_NODEID]);
    return directory(f, c, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, 0, NULL);
}

/* An application with its record and a certificate of the GDS */
typedef struct {
    char uri[128];
    record r;
    pair p;
} application;

/* url0 and url1 may be NULL; strings must outlive a */
static bool enrol(fixture *f, application *a, const char *name, UA_ApplicationType type,
                  const char *url0, const char *url1) {
    memset(a, 0, sizeof(*a));
    (void)snprintf(a->uri, sizeof(a->uri), TEST_URI ":app:%s", name);
    const char *const *urls = LIST(url0, url1);
    make_record(&a->r, type, a->uri, urls,
                type == UA_APPLICATIONTYPE_CLIENT ? NULL : LIST("DA"));
    UA_NodeId id = UA_NODEID_NULL;
    return CHECK_EQ_INT(register_app(f, f->admin, &a->r, &id), UA_STATUSCODE_GOOD) &&
           issue(f, &id, &a->p);
}

/* What an application may not do: nothing of it is stored or audited */
static void refused(fixture *f, UA_Client *c, application *own, application *other) {
    size_t before = audit_rows(f);
    record r = other->r; /* borrows other's strings */
    r.rec.applicationNames = r.names;
    r.rec.discoveryUrls = r.urls;
    r.rec.serverCapabilities = r.caps;
    r.rec.productUri = UA_STRING("urn:opengds:test:taken");
    CHECK_EQ_INT(update_app(f, c, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
    /* its own ApplicationUri does not open another's record */
    r.rec.applicationUri = own->r.rec.applicationUri;
    CHECK_EQ_INT(update_app(f, c, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(unregister_app(f, c, &other->r.rec.applicationId),
                 UA_STATUSCODE_BADUSERACCESSDENIED);
    UA_NodeId unknown =
        UA_NODEID_GUID(f->ns, UA_GUID("01020304-0506-0708-090a-0b0c0d0e0f10"));
    r.rec.applicationId = unknown;
    CHECK_EQ_INT(update_app(f, c, &r), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(unregister_app(f, c, &unknown), UA_STATUSCODE_BADUSERACCESSDENIED);
    record n;
    make_record(&n, UA_APPLICATIONTYPE_CLIENT, TEST_URI ":app:new", NULL, NULL);
    CHECK_EQ_INT(register_app(f, c, &n, NULL), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(audit_rows(f), before);
}

static void test_self(fixture *f) {
    application a, b;
    if(!enrol(f, &a, "a", UA_APPLICATIONTYPE_SERVER, "opc.tcp://a.example:4840", NULL) ||
       !enrol(f, &b, "b", UA_APPLICATIONTYPE_SERVER, "opc.tcp://b.example:4840", NULL))
        return;
    /* a certificate of one's own making that claims a's ApplicationUri */
    pair fake = {0};
    if(CHECK(make_cert("CN=Fake", a.uri, &fake))) {
        UA_Client *c = connect_as(f, &fake, a.uri, NULL);
        if(CHECK(c != NULL)) {
            CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_BADUSERACCESSDENIED);
            CHECK_EQ_INT(unregister_app(f, c, &a.r.rec.applicationId),
                         UA_STATUSCODE_BADUSERACCESSDENIED);
            refused(f, c, &a, &b);
        }
        drop(c);
    }
    pair_clear(&fake);

    UA_Client *c = connect_as(f, &a.p, a.uri, NULL);
    if(CHECK(c != NULL)) {
        refused(f, c, &a, &b);
        CHECK(stored_urls(f, b.uri, LIST("opc.tcp://b.example:4840")));
        /* its own record */
        size_t before = audit_rows(f);
        a.r.rec.productUri = UA_STRING("urn:opengds:test:product2");
        CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(audit_rows(f), before + 1);
        record r;
        make_record(&r, UA_APPLICATIONTYPE_SERVER, TEST_URI ":app:other",
                    LIST("opc.tcp://a.example:4840"), NULL);
        r.rec.applicationId = a.r.rec.applicationId;
        CHECK_EQ_INT(update_app(f, c, &r), UA_STATUSCODE_BADWRITENOTSUPPORTED);
        r.rec.applicationUri = a.r.rec.applicationUri;
        r.rec.applicationNamesSize = 0;
        CHECK_EQ_INT(update_app(f, c, &r), UA_STATUSCODE_BADINVALIDARGUMENT);
        /* a revoked certificate is no application any more */
        UA_Variant in[2];
        UA_Variant_setScalar(&in[0], &a.r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &a.p.cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
        CHECK_EQ_INT(directory(f, f->admin, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, 2, in, 0, NULL),
                     UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(unregister_app(f, c, &a.r.rec.applicationId),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
    }
    drop(c);

    UA_Client *d = connect_as(f, &b.p, b.uri, NULL);
    if(CHECK(d != NULL)) {
        CHECK_EQ_INT(unregister_app(f, d, &b.r.rec.applicationId), UA_STATUSCODE_GOOD);
        UA_Variant v;
        size_t n = 9;
        CHECK(find(f, f->admin, b.uri, &v, &n) == UA_STATUSCODE_GOOD && n == 0);
        UA_Variant_clear(&v);
    }
    drop(d);
    pair_clear(&a.p);
    pair_clear(&b.p);
}

/* ---- renewals ---- */

/* The application asks for a new certificate over a channel with the one it
 * has (StartSigningRequest). Approved on arrival: it gets it, and a->p is the
 * new one. Else the request waits. */
static bool renew(fixture *f, application *a, bool *approved) {
    *approved = false;
    pair neu = {0};
    UA_ByteString csr = UA_BYTESTRING_NULL;
    UA_Client *c = connect_as(f, &a->p, a->uri, NULL);
    bool ok = CHECK(c != NULL) && CHECK(make_csr(&neu.key, &csr));
    UA_Variant request, cert;
    UA_Variant_init(&request);
    if(ok) {
        UA_NodeId none = UA_NODEID_NULL;
        UA_Variant in[4];
        UA_Variant_setScalar(&in[0], &a->r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &none, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
        ok = CHECK_EQ_INT(directory(f, c, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, 0,
                                    &request),
                          UA_STATUSCODE_GOOD) &&
             CHECK(UA_Variant_hasScalarType(&request, &UA_TYPES[UA_TYPES_NODEID]));
    }
    gds_request q;
    memset(&q, 0, sizeof(q));
    if(ok) {
        const UA_NodeId *id = request.data;
        gds_lock(f->s);
        ok = CHECK(gds_store_req_get(f->store, &id->identifier.guid, &q) == GDS_OK);
        gds_unlock(f->s);
    }
    if(ok && q.state != GDS_REQ_PENDING) {
        UA_Variant in[2];
        UA_Variant_setScalar(&in[0], &a->r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        in[1] = request;
        UA_StatusCode r = UA_STATUSCODE_BADNOTHINGTODO;
        UA_Variant_init(&cert);
        for(int i = 0; i < 500 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
            r = directory(f, c, UA_GDSID_DIRECTORY_FINISHREQUEST, 2, in, 0, &cert);
            if(r == UA_STATUSCODE_BADNOTHINGTODO)
                (void)usleep(20000);
        }
        ok = CHECK_EQ_INT(r, UA_STATUSCODE_GOOD) &&
             CHECK(UA_ByteString_copy(cert.data, &neu.cert) == UA_STATUSCODE_GOOD);
        UA_Variant_clear(&cert);
        if(ok) {
            *approved = true;
            pair_clear(&a->p);
            a->p = neu;
            memset(&neu, 0, sizeof(neu));
        }
    }
    gds_request_clear(&q);
    UA_Variant_clear(&request);
    UA_ByteString_clear(&csr);
    pair_clear(&neu);
    drop(c);
    return ok;
}

static bool renews(fixture *f, application *a, bool want) {
    bool approved = false;
    return renew(f, a, &approved) && CHECK(approved == want);
}

/* The application itself writes its record */
static UA_StatusCode self_update(fixture *f, application *a) {
    UA_Client *c = connect_as(f, &a->p, a->uri, NULL);
    UA_StatusCode r = CHECK(c != NULL) ? update_app(f, c, &a->r) : UA_STATUSCODE_BADNOTCONNECTED;
    drop(c);
    return r;
}

static void set_url(application *a, size_t i, const char *url) {
    a->r.urls[i] = UA_STRING((char *)(uintptr_t)url);
    if(a->r.rec.discoveryUrlsSize <= i)
        a->r.rec.discoveryUrlsSize = i + 1;
}

static void test_renewals(fixture *f) {
    application a;
    /* nothing changes: on arrival, also with what no certificate shows */
    if(enrol(f, &a, "same", UA_APPLICATIONTYPE_SERVER, "opc.tcp://same.example:4840", NULL)) {
        CHECK(renews(f, &a, true));
        a.r.rec.productUri = UA_STRING("urn:opengds:test:product2");
        set_url(&a, 1, "opc.tcp://SAME.example:4841"); /* the same host */
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
        CHECK(renews(f, &a, true));
        CHECK(cert_hosts(&a.p.cert, "DNS:same.example"));
    }
    pair_clear(&a.p);

    /* one host more, added by the application itself */
    if(enrol(f, &a, "more", UA_APPLICATIONTYPE_SERVER, "opc.tcp://more.example:4840", NULL)) {
        set_url(&a, 1, "opc.tcp://bank.example:4840");
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
        CHECK(renews(f, &a, false));
    }
    pair_clear(&a.p);

    /* another host, an IP address; an administrator's change counts the same */
    if(enrol(f, &a, "other", UA_APPLICATIONTYPE_SERVER, "opc.tcp://other.example:4840", NULL)) {
        set_url(&a, 0, "opc.tcp://192.0.2.7:4840");
        CHECK_EQ_INT(update_app(f, f->admin, &a.r), UA_STATUSCODE_GOOD);
        CHECK(renews(f, &a, false));
    }
    pair_clear(&a.p);

    /* another name: another subject */
    if(enrol(f, &a, "name", UA_APPLICATIONTYPE_SERVER, "opc.tcp://name.example:4840", NULL)) {
        a.r.names[0] = UA_LOCALIZEDTEXT("en", "The plant's GDS");
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
        CHECK(renews(f, &a, false));
    }
    pair_clear(&a.p);

}

/* Renewals that name less than the prior certificate are approved on arrival */
static void test_renewals_with_less(fixture *f) {
    application a;
    /* hosts only disappear: on arrival */
    if(enrol(f, &a, "less", UA_APPLICATIONTYPE_SERVER, "opc.tcp://less.example:4840",
             "opc.tcp://192.0.2.1:4840")) {
        CHECK(cert_hosts(&a.p.cert, "DNS:less.example IP:4"));
        a.r.rec.discoveryUrlsSize = 1;
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
        CHECK(renews(f, &a, true));
        CHECK(cert_hosts(&a.p.cert, "DNS:less.example"));
    }
    pair_clear(&a.p);

    /* A Client with the certificate it got as a Server, as one issued before
     * Clients lost their DomainNames (§7.9.4): it loses them on arrival */
    if(enrol(f, &a, "client", UA_APPLICATIONTYPE_SERVER, "opc.tcp://client.example:4840",
             NULL)) {
        a.r.rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
        a.r.rec.serverCapabilitiesSize = 0;
        CHECK_EQ_INT(update_app(f, f->admin, &a.r), UA_STATUSCODE_GOOD);
        CHECK(cert_hosts(&a.p.cert, "DNS:client.example"));
        CHECK(renews(f, &a, true));
        CHECK(cert_hosts(&a.p.cert, ""));
        CHECK(renews(f, &a, true));
    }
    pair_clear(&a.p);
}

/* A certificate is built when it is signed, from the record of then. So an
 * application cannot add names while a request of its own is not finished. */
static void test_open_request(fixture *f) {
    application a;
    if(!enrol(f, &a, "open", UA_APPLICATIONTYPE_SERVER, "opc.tcp://open.example:4840", NULL)) {
        pair_clear(&a.p);
        return;
    }
    /* approved on arrival, not signed yet */
    gds_worker_stop(f->s);
    UA_ByteString key = UA_BYTESTRING_NULL, csr = UA_BYTESTRING_NULL;
    UA_Client *c = connect_as(f, &a.p, a.uri, NULL);
    if(CHECK(c != NULL) && CHECK(make_csr(&key, &csr))) {
        UA_NodeId none = UA_NODEID_NULL;
        UA_Variant in[4];
        UA_Variant_setScalar(&in[0], &a.r.rec.applicationId, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &none, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
        CHECK_EQ_INT(directory(f, c, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, 0, NULL),
                     UA_STATUSCODE_GOOD);
        set_url(&a, 1, "opc.tcp://bank.example:4840");
        CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_BADINVALIDSTATE);
        CHECK(stored_urls(f, a.uri, LIST("opc.tcp://open.example:4840")));
        /* what adds no name is taken */
        set_url(&a, 1, "opc.tcp://open.example:4841");
        CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_GOOD);
    }
    f->s->workStop = false;
    CHECK(gds_worker_start(f->s) == GDS_OK);
    drop(c);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&csr);
    pair_clear(&a.p);

    /* waiting for an administrator */
    if(enrol(f, &a, "waiting", UA_APPLICATIONTYPE_SERVER, "opc.tcp://w.example:4840", NULL)) {
        set_url(&a, 0, "opc.tcp://w2.example:4840");
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
        CHECK(renews(f, &a, false));
        set_url(&a, 0, "opc.tcp://bank.example:4840");
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_BADINVALIDSTATE);
        CHECK_EQ_INT(update_app(f, f->admin, &a.r), UA_STATUSCODE_GOOD);
    }
    pair_clear(&a.p);
}

/* A push target's certificate is signed from its record without anyone
 * asking (push_engine.c), so only a DiscoveryAdmin may give it a new name. */
static bool set_target(fixture *f, const application *a, bool on) {
    const UA_Guid *id = &a->r.rec.applicationId.identifier.guid;
    gds_lock(f->s);
    gds_status st = on ? gds_store_push_target_put(f->store, id, "opc.tcp://p.example:4840", true)
                       : gds_store_push_target_delete(f->store, id);
    gds_unlock(f->s);
    return CHECK(st == GDS_OK);
}

static void test_push_target(fixture *f) {
    application a;
    if(!enrol(f, &a, "push", UA_APPLICATIONTYPE_SERVER, "opc.tcp://push.example:4840",
              "opc.tcp://push2.example:4840") ||
       !set_target(f, &a, true)) {
        pair_clear(&a.p);
        return;
    }
    set_url(&a, 2, "opc.tcp://bank.example:4840");
    CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK(stored_urls(f, a.uri,
                      LIST("opc.tcp://push.example:4840", "opc.tcp://push2.example:4840")));
    /* what adds no name is taken */
    a.r.rec.discoveryUrlsSize = 1;
    a.r.caps[0] = UA_STRING("HD");
    CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
    CHECK(stored_urls(f, a.uri, LIST("opc.tcp://push.example:4840")));
    /* a DiscoveryAdmin adds the name */
    set_url(&a, 1, "opc.tcp://admin.example:4840");
    CHECK_EQ_INT(update_app(f, f->admin, &a.r), UA_STATUSCODE_GOOD);
    /* with policy "auto" nothing is held back */
    set_url(&a, 2, "opc.tcp://auto.example:4840");
    f->s->approval = GDS_APPROVE_ALL;
    CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
    f->s->approval = GDS_APPROVE_RENEWALS;
    /* no push target: it may, and the renewal waits (test_renewals) */
    if(set_target(f, &a, false)) {
        set_url(&a, 3, "opc.tcp://own.example:4840");
        CHECK_EQ_INT(self_update(f, &a), UA_STATUSCODE_GOOD);
    }
    pair_clear(&a.p);
}

/* ---- the embedder's approval hook ---- */

/* While hold is set, the hook waits for it to clear and then says yes;
 * otherwise it says no at once. */
static struct {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool hold, asked;
} hook = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, false, false};

static bool approve(void *ctx, const gds_caller *caller, const UA_NodeId *app) {
    (void)ctx, (void)caller, (void)app;
    pthread_mutex_lock(&hook.lock);
    bool yes = hook.hold;
    hook.asked = yes;
    pthread_cond_broadcast(&hook.changed);
    while(hook.hold)
        pthread_cond_wait(&hook.changed, &hook.lock);
    pthread_mutex_unlock(&hook.lock);
    return yes;
}

static void hook_hold(bool on) {
    pthread_mutex_lock(&hook.lock);
    hook.hold = on;
    pthread_cond_broadcast(&hook.changed);
    pthread_mutex_unlock(&hook.lock);
}

static bool hook_asked(void) {
    struct timespec until;
    if(clock_gettime(CLOCK_REALTIME, &until) != 0)
        return false;
    until.tv_sec += 20;
    int r = 0;
    pthread_mutex_lock(&hook.lock);
    while(!hook.asked && r == 0)
        r = pthread_cond_timedwait(&hook.changed, &hook.lock, &until);
    bool asked = hook.asked;
    pthread_mutex_unlock(&hook.lock);
    return asked;
}

typedef struct {
    fixture *f;
    application *a;
    bool ok, approved;
} renewal;

static void *renew_main(void *arg) {
    renewal *r = arg;
    r->ok = renew(r->f, r->a, &r->approved);
    return NULL;
}

/* The request the hook is asked about is not stored yet, and is signed from
 * the record as it is after the hook's yes. */
static void test_hook_request(fixture *f) {
    application a;
    if(!enrol(f, &a, "hook", UA_APPLICATIONTYPE_SERVER, "opc.tcp://hook.example:4840", NULL)) {
        pair_clear(&a.p);
        return;
    }
    set_url(&a, 0, "opc.tcp://hook2.example:4840");
    set_url(&a, 1, "opc.tcp://hook3.example:4840");
    CHECK_EQ_INT(update_app(f, f->admin, &a.r), UA_STATUSCODE_GOOD);
    UA_Client *c = connect_as(f, &a.p, a.uri, NULL);
    renewal r = {f, &a, false, false};
    pthread_t t;
    hook_hold(true);
    if(CHECK(c != NULL) && CHECK(pthread_create(&t, NULL, renew_main, &r) == 0)) {
        if(CHECK(hook_asked())) {
            a.r.rec.discoveryUrlsSize = 1;
            CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_GOOD);
            set_url(&a, 1, "opc.tcp://bank.example:4840");
            CHECK_EQ_INT(update_app(f, c, &a.r), UA_STATUSCODE_BADINVALIDSTATE);
        }
        hook_hold(false);
        (void)pthread_join(t, NULL);
        CHECK(r.ok && r.approved);
        CHECK(cert_hosts(&a.p.cert, "DNS:hook2.example"));
    }
    hook_hold(false);
    drop(c);
    pair_clear(&a.p);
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

static void serve(fixture *f, UA_UInt16 port) {
    pthread_t loop;
    if(!CHECK(pthread_create(&loop, NULL, loop_main, f->s) == 0))
        return;
    (void)snprintf(f->url, sizeof(f->url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    CHECK(wait_listening(port));
    f->admin = connect_as(f, &f->stranger, ADMIN_URI, "admin");
    if(CHECK(f->admin != NULL)) {
        test_reverse_connect(f);
        test_capabilities(f);
        test_uri_rules(f);
        test_find(f);
        test_locales(f);
        test_self(f);
        test_renewals(f);
        test_renewals_with_less(f);
        test_open_request(f);
        test_push_target(f);
        test_hook_request(f);
    }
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
    (void)snprintf(text, sizeof(text), "admin DiscoveryAdmin,CertificateAuthorityAdmin %s\n",
                   hash);
    return CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) &&
           CHECK(gds_file_write_atomic(path, text, strlen(text), 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, users) == GDS_OK);
}

static void test_served(fixture *f, const char *dir) {
    static gds_users users;
    if(!load_users(dir, &users))
        return;
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = (UA_UInt16)(10000 + getpid() % 1000);
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS record test";
    cfg.ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg.ownKey = (gds_buf){f->own.key.data, f->own.key.length};
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_RENEWALS;
    if(CHECK(gds_server_new(&cfg, &f->s) == GDS_OK) &&
       CHECK(gds_server_set_approval_hook(f->s, approve, NULL) == GDS_OK))
        serve(f, cfg.port);
    gds_server_delete(f->s);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1100], caDir[1100];
    static fixture f;
    static uint8_t pw[] = "records-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    if(!CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK) ||
       !CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK))
        return CHECK_DONE();
    (void)unlink(db);
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    if(CHECK(gds_ca_openssl_open(&cc, &f.ca) == GDS_OK) &&
       CHECK(gds_store_open(db, &f.store) == GDS_OK) &&
       CHECK(make_cert("CN=OpenGDS record test", TEST_URI, &f.own)) &&
       CHECK(make_cert("CN=Administrator", ADMIN_URI, &f.stranger)))
        test_served(&f, argv[1]);
    pair_clear(&f.own);
    pair_clear(&f.stranger);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
