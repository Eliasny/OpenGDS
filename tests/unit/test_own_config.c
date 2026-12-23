/* OpenGDS unit test: the GDS's own ServerConfiguration Object (OPC 10000-12
 * §7.10, src/server/gds_own_config.c), over the wire.
 *
 * On a server without and on one with a user certificate trust list: what is
 * below the Object is exactly the list in the source file, and every other
 * Method is gone, also for a SecurityAdmin who names the ObjectType's. With
 * the list a SecurityAdmin, and only one, manages it.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>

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
#include "gds_access.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:ownconfig"
#define CLIENT_URI "urn:opengds:test:ownconfig:client"
#define PASSWORD "own-config-pw-for-the-test"
#define TIMEOUT_MS 30000 /* the library's 5 s are short on a busy machine */

#define SC UA_NS0ID_SERVERCONFIGURATION
#define USER_GROUP UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP
#define USER_TL UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP_TRUSTLIST

/* ---- keys and certificates ---- */

typedef struct {
    UA_ByteString cert, keyDer;
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    pair own;      /* the server's */
    pair app;      /* the client application's */
    pair user;     /* a user certificate in the trust list */
    pair other;    /* one more, to be added */
    pair stranger; /* one that is never in it */
} fixture;

static bool make_pair(pair *p, const char *uri) {
    UA_String subject[] = {UA_STRING_STATIC("CN=own-config"), UA_STRING_STATIC("O=OpenGDS")};
    char name[256];
    (void)snprintf(name, sizeof(name), "URI:%s", uri);
    UA_String san[] = {UA_STRING(name), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                                &p->keyDer, &p->cert) == UA_STATUSCODE_GOOD;
}

static void pair_clear(pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_clear(&p->keyDer);
}

/* ---- clients ---- */

/* A SignAndEncrypt session that trusts the server's certificate, as a
 * password user, or with a user certificate when user is NULL. */
static UA_StatusCode sign_in(const char *url, const char *user, const pair *userCert,
                             const fixture *f, UA_Client **out) {
    *out = NULL;
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    UA_StatusCode r = UA_ClientConfig_setDefault(&cfg);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_ClientConfig_setDefaultEncryption(&cfg, f->app.cert, f->app.keyDer, &f->own.cert, 1,
                                                 NULL, 0);
    if(r == UA_STATUSCODE_GOOD && userCert)
        r = UA_ClientConfig_setAuthenticationCert(&cfg, userCert->cert, userCert->keyDer);
    if(r != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return r;
    }
    cfg.timeout = TIMEOUT_MS;
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri =
        UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    r = userCert ? UA_Client_connect(c, url) : UA_Client_connectUsername(c, url, user, PASSWORD);
    if(r == UA_STATUSCODE_GOOD)
        *out = c;
    else
        UA_Client_delete(c);
    return r;
}

static void sign_out(UA_Client *c) {
    if(!c)
        return;
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

static UA_Client *session(const char *url, const char *user, const fixture *f) {
    UA_Client *c = NULL;
    CHECK_EQ_INT(sign_in(url, user, NULL, f, &c), UA_STATUSCODE_GOOD);
    return c;
}

/* Does every endpoint still show the certificate the server started with? */
static bool shows_own(const char *url, const fixture *f) {
    UA_Client *c = UA_Client_new();
    if(!c)
        return false;
    size_t n = 0;
    UA_EndpointDescription *e = NULL;
    UA_ClientConfig *cfg = UA_Client_getConfig(c);
    bool ok = UA_ClientConfig_setDefault(cfg) == UA_STATUSCODE_GOOD;
    cfg->timeout = TIMEOUT_MS;
    ok = ok && UA_Client_getEndpoints(c, url, &n, &e) == UA_STATUSCODE_GOOD && n > 0;
    for(size_t i = 0; ok && i < n; i++)
        ok = UA_ByteString_equal(&e[i].serverCertificate, &f->own.cert);
    UA_Array_delete(e, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
    return ok;
}

static bool answers(UA_Client *c) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = UA_Client_readValueAttribute(
        c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE), &v);
    UA_Variant_clear(&v);
    return r == UA_STATUSCODE_GOOD;
}

/* One call, one expected result, and the server still answers. */
static bool expect(UA_Client *c, const char *what, UA_StatusCode got, UA_StatusCode want) {
    if(got != want)
        fprintf(stderr, "%s: %s, expected %s\n", what, UA_StatusCode_name(got),
                UA_StatusCode_name(want));
    bool ok = CHECK_EQ_INT(got, want);
    return CHECK(answers(c)) && ok;
}

/* The first output, if any, goes to *out. */
static UA_StatusCode call(UA_Client *c, UA_UInt32 object, UA_UInt32 method, size_t n,
                          const UA_Variant *in, UA_Variant *out) {
    size_t nOut = 0;
    UA_Variant *o = NULL;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_NUMERIC(0, object), UA_NODEID_NUMERIC(0, method),
                                     n, in, &nOut, &o);
    if(out) {
        UA_Variant_init(out);
        if(r == UA_STATUSCODE_GOOD && nOut > 0) {
            *out = o[0];
            UA_Variant_init(&o[0]);
        }
    }
    UA_Array_delete(o, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* Copies the scalar in v, if it is one of this type (without pointers). */
static bool scalar(const UA_Variant *v, const UA_DataType *type, void *out) {
    if(!UA_Variant_hasScalarType(v, type) || !v->data)
        return false;
    memcpy(out, v->data, type->memSize);
    return true;
}

static bool is_true(const UA_Variant *v) {
    UA_Boolean b = false;
    return scalar(v, &UA_TYPES[UA_TYPES_BOOLEAN], &b) && b;
}

/* ---- the Methods of ServerConfiguration ---- */

static UA_StatusCode apply_changes(UA_Client *c) {
    return call(c, SC, UA_NS0ID_SERVERCONFIGURATION_APPLYCHANGES, 0, NULL, NULL);
}

/* The number of certificates, and whether one is among them. */
static UA_StatusCode rejected(UA_Client *c, size_t *n, const UA_ByteString *cert, bool *found) {
    UA_Variant v;
    UA_StatusCode r = call(c, SC, UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST, 0, NULL, &v);
    *n = v.arrayLength;
    *found = false;
    const UA_ByteString *list = v.data;
    if(r == UA_STATUSCODE_GOOD && CHECK(v.type == &UA_TYPES[UA_TYPES_BYTESTRING]))
        for(size_t i = 0; cert && i < v.arrayLength; i++)
            *found = *found || UA_ByteString_equal(&list[i], cert);
    UA_Variant_clear(&v);
    return r;
}

/* The TrustList Methods (§7.8.2.1): the instances of the two groups, the one
 * of FileType or TrustListType, and the type of the argument after the
 * handle, or of the first one (§7.8.2.2 to §7.8.2.7, OPC 10000-20 §4.2). */
typedef enum {
    OPEN,
    OPENWITHMASKS,
    READ,
    WRITE,
    CLOSE,
    CLOSEANDUPDATE,
    GETPOSITION,
    SETPOSITION,
    ADDCERTIFICATE,
    REMOVECERTIFICATE,
    N_TL
} tl_method;
#define TL_ID(g, m) UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_##g##_TRUSTLIST_##m
#define TL(m, t, arg)                                                                    \
    [m] = {TL_ID(DEFAULTAPPLICATIONGROUP, m), TL_ID(DEFAULTUSERTOKENGROUP, m),           \
           UA_NS0ID_##t##_##m, UA_TYPES_##arg, #m}
static const struct {
    UA_UInt32 app, user, type;
    size_t arg;
    const char *name;
} tl[N_TL] = {
    TL(OPEN, FILETYPE, BYTE),
    TL(OPENWITHMASKS, TRUSTLISTTYPE, UINT32),
    TL(READ, FILETYPE, INT32),
    TL(WRITE, FILETYPE, BYTESTRING),
    TL(CLOSE, FILETYPE, BOOLEAN),
    TL(CLOSEANDUPDATE, TRUSTLISTTYPE, BOOLEAN),
    TL(GETPOSITION, FILETYPE, BOOLEAN),
    TL(SETPOSITION, FILETYPE, UINT64),
    TL(ADDCERTIFICATE, TRUSTLISTTYPE, BYTESTRING),
    TL(REMOVECERTIFICATE, TRUSTLISTTYPE, STRING),
};

/* Calls a Method of the DefaultUserTokenGroup list. */
static UA_StatusCode tl_call(UA_Client *c, tl_method m, UA_UInt32 handle, void *data,
                             UA_Variant *out) {
    UA_Boolean trusted = true;
    UA_Variant in[2];
    size_t n = data ? 2 : 1;
    UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
    if(m == OPEN || m == OPENWITHMASKS) {
        n = 1;
        UA_Variant_setScalar(&in[0], data, &UA_TYPES[tl[m].arg]);
    } else if(m == ADDCERTIFICATE || m == REMOVECERTIFICATE) {
        UA_Variant_setScalar(&in[0], data, &UA_TYPES[tl[m].arg]);
        UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
    } else if(data) {
        UA_Variant_setScalar(&in[1], data, &UA_TYPES[tl[m].arg]);
    }
    return call(c, USER_TL, tl[m].user, n, in, out);
}

/* ---- what is below the Object ---- */

/* The Objects and Methods that stay with a user certificate list, and the
 * first N_ALWAYS without one. UserManagement is a model of its own (OPC
 * 10000-18, unit_roles') and is not looked into. */
#define N_ALWAYS 2
static const UA_UInt32 kept[] = {
    UA_NS0ID_USERMANAGEMENT,
    UA_NS0ID_AUTHORIZATIONSERVICES,
    UA_NS0ID_SERVERCONFIGURATION_APPLYCHANGES,
    UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST,
    UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS,
    USER_GROUP,
    USER_TL,
#define U(m) TL_ID(DEFAULTUSERTOKENGROUP, m)
    U(OPEN),
    U(OPENWITHMASKS),
    U(READ),
    U(WRITE),
    U(CLOSE),
    U(CLOSEANDUPDATE),
    U(GETPOSITION),
    U(SETPOSITION),
    U(ADDCERTIFICATE),
    U(REMOVECERTIFICATE),
};

static bool is_kept(UA_UInt32 id, size_t want) {
    for(size_t i = 0; i < want; i++)
        if(kept[i] == id)
            return true;
    return false;
}

static void walk(UA_Client *admin, bool userList) {
    const size_t want = userList ? sizeof(kept) / sizeof(kept[0]) : N_ALWAYS;
    UA_UInt32 todo[64] = {SC};
    size_t n = 1;
    for(size_t i = 0; i < n; i++) {
        if(todo[i] == UA_NS0ID_USERMANAGEMENT)
            continue;
        UA_BrowseDescription d;
        UA_BrowseDescription_init(&d);
        d.nodeId = UA_NODEID_NUMERIC(0, todo[i]);
        d.browseDirection = UA_BROWSEDIRECTION_FORWARD;
        d.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
        d.includeSubtypes = true;
        d.nodeClassMask = UA_NODECLASS_METHOD | UA_NODECLASS_OBJECT;
        d.resultMask = UA_BROWSERESULTMASK_ALL;
        UA_BrowseResult b = UA_Client_browse(admin, NULL, 0, &d);
        CHECK(b.statusCode == UA_STATUSCODE_GOOD && b.continuationPoint.length == 0);
        for(size_t k = 0; k < b.referencesSize; k++) {
            const UA_ReferenceDescription *r = &b.references[k];
            UA_UInt32 id = r->nodeId.nodeId.identifier.numeric;
            if(!CHECK(is_kept(id, want)))
                fprintf(stderr, "below i=%u: %.*s (i=%u)\n", (unsigned)todo[i],
                        (int)r->browseName.name.length, (const char *)r->browseName.name.data,
                        (unsigned)id);
            else if(CHECK(n < sizeof(todo) / sizeof(todo[0])))
                todo[n++] = id;
        }
        UA_BrowseResult_clear(&b);
    }
    CHECK_EQ_INT(n - 1, want);

    /* §7.10.3: empty, not null */
    UA_Variant v;
    UA_Variant_init(&v);
    CHECK_EQ_INT(UA_Client_readValueAttribute(
                     admin,
                     UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_SUPPORTEDPRIVATEKEYFORMATS),
                     &v),
                 UA_STATUSCODE_GOOD);
    CHECK(v.type == &UA_TYPES[UA_TYPES_STRING] && v.arrayLength == 0 &&
          v.data == UA_EMPTY_ARRAY_SENTINEL);
    UA_Variant_clear(&v);
}

/* ---- what is gone ---- */

/* The Method node is gone, and a SecurityAdmin's Call fails with either
 * MethodId (OPC 10000-4 §5.12.2 allows the ObjectType's). */
static void gone(const char *url, UA_Client *admin, const fixture *f, const char *what,
                 UA_UInt32 instance, UA_UInt32 type) {
    UA_NodeClass nc;
    bool ok = CHECK_EQ_INT(
        UA_Client_readNodeClassAttribute(admin, UA_NODEID_NUMERIC(0, instance), &nc),
        UA_STATUSCODE_BADNODEIDUNKNOWN);
    ok = expect(admin, what, call(admin, SC, instance, 0, NULL, NULL),
                UA_STATUSCODE_BADMETHODINVALID) &&
         CHECK(shows_own(url, f)) && ok;
    ok = expect(admin, what, call(admin, SC, type, 0, NULL, NULL),
                UA_STATUSCODE_BADMETHODINVALID) &&
         CHECK(shows_own(url, f)) && ok;
    if(!ok)
        fprintf(stderr, "%s is not gone\n", what);
}

#define GONE(m)                                                                          \
    gone(url, admin, f, #m, UA_NS0ID_SERVERCONFIGURATION_##m,                            \
         UA_NS0ID_SERVERCONFIGURATIONTYPE_##m)

static void test_gone(const char *url, UA_Client *admin, const fixture *f, bool userList) {
    GONE(UPDATECERTIFICATE);
    GONE(CREATESIGNINGREQUEST);
    GONE(CANCELCHANGES);
    GONE(RESETTOSERVERDEFAULTS);
    if(!userList) {
        GONE(APPLYCHANGES);
        GONE(GETREJECTEDLIST);
    }
    gone(url, admin, f, "CreateCredential",
         UA_NS0ID_KEYCREDENTIALCONFIGURATION_CREATECREDENTIAL,
         UA_NS0ID_KEYCREDENTIALCONFIGURATIONFOLDERTYPE_CREATECREDENTIAL);
    for(size_t m = 0; m < N_TL; m++) {
        gone(url, admin, f, tl[m].name, tl[m].app, tl[m].type);
        if(!userList)
            gone(url, admin, f, tl[m].name, tl[m].user, tl[m].type);
    }
}

/* ---- the DefaultUserTokenGroup list, with userPkiDir ---- */

/* Reads an open file in one piece. */
static bool read_file(UA_Client *c, UA_UInt32 handle, UA_ByteString *out) {
    UA_Int32 length = 1 << 20;
    UA_Variant v;
    bool ok = expect(c, "Read", tl_call(c, READ, handle, &length, &v), UA_STATUSCODE_GOOD) &&
              UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BYTESTRING]) &&
              UA_ByteString_copy(v.data, out) == UA_STATUSCODE_GOOD;
    UA_Variant_clear(&v);
    return ok;
}

static UA_UInt32 open_file(UA_Client *c, tl_method how, void *data) {
    UA_Variant v;
    UA_UInt32 handle = 0;
    expect(c, tl[how].name, tl_call(c, how, 0, data, &v), UA_STATUSCODE_GOOD);
    CHECK(scalar(&v, &UA_TYPES[UA_TYPES_UINT32], &handle));
    UA_Variant_clear(&v);
    return handle;
}

/* The trusted certificates of the list: exactly these. */
static void trusts(UA_Client *c, const UA_ByteString *a, const UA_ByteString *b) {
    UA_UInt32 masks = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    UA_UInt32 handle = open_file(c, OPENWITHMASKS, &masks);
    UA_ByteString file = UA_BYTESTRING_NULL;
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    if(CHECK(read_file(c, handle, &file)) &&
       CHECK(UA_decodeBinary(&file, &list, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], NULL) ==
             UA_STATUSCODE_GOOD)) {
        size_t hits = 0;
        for(size_t i = 0; i < list.trustedCertificatesSize; i++)
            hits += UA_ByteString_equal(&list.trustedCertificates[i], a) ||
                    (b && UA_ByteString_equal(&list.trustedCertificates[i], b));
        CHECK_EQ_INT(list.trustedCertificatesSize, b ? 2 : 1);
        CHECK_EQ_INT(hits, b ? 2 : 1);
    }
    UA_TrustListDataType_clear(&list);
    UA_ByteString_clear(&file);
    expect(c, "Close", tl_call(c, CLOSE, handle, NULL, NULL), UA_STATUSCODE_GOOD);
}

static void test_user_list_write(UA_Client *admin, fixture *f) {
    UA_ByteString certs[2] = {f->user.cert, f->other.cert};
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    list.trustedCertificates = certs;
    list.trustedCertificatesSize = 2;
    UA_ByteString file = UA_BYTESTRING_NULL;
    if(!CHECK(UA_encodeBinary(&list, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &file, NULL) ==
              UA_STATUSCODE_GOOD))
        return;
    UA_Byte mode = 6; /* Write | EraseExisting */
    UA_UInt32 handle = open_file(admin, OPEN, &mode);
    expect(admin, "Write", tl_call(admin, WRITE, handle, &file, NULL), UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&file);
    UA_Variant v;
    expect(admin, "CloseAndUpdate", tl_call(admin, CLOSEANDUPDATE, handle, NULL, &v),
           UA_STATUSCODE_GOOD);
    CHECK(is_true(&v)); /* ApplyChangesRequired */
    UA_Variant_clear(&v);
    expect(admin, "ApplyChanges", apply_changes(admin), UA_STATUSCODE_GOOD);
    trusts(admin, &f->user.cert, &f->other.cert);
}

static bool thumbprint(const UA_ByteString *der, char out[41]) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    return EVP_Digest(der->data, der->length, md, &n, EVP_sha1(), NULL) == 1 &&
           gds_hex(md, n, out, 41) == GDS_OK;
}

/* Every Method of the list is refused to a session without SecurityAdmin,
 * before its arguments are looked at. */
static void test_refused(UA_Client *plain) {
    for(int m = 0; m < N_TL; m++)
        expect(plain, tl[m].name, call(plain, USER_TL, tl[m].user, 0, NULL, NULL),
               UA_STATUSCODE_BADUSERACCESSDENIED);
    size_t n = 0;
    bool found = false;
    expect(plain, "plain: ApplyChanges", apply_changes(plain), UA_STATUSCODE_BADUSERACCESSDENIED);
    expect(plain, "plain: GetRejectedList", rejected(plain, &n, NULL, &found),
           UA_STATUSCODE_BADUSERACCESSDENIED);
}

static void test_user_list(const char *url, UA_Client *admin, fixture *f) {
    trusts(admin, &f->user.cert, NULL);
    test_user_list_write(admin, f);

    /* open62541 applies these two itself */
    char hex[41] = "";
    CHECK(thumbprint(&f->other.cert, hex));
    UA_String t = UA_STRING(hex);
    expect(admin, "RemoveCertificate", tl_call(admin, REMOVECERTIFICATE, 0, &t, NULL),
           UA_STATUSCODE_GOOD);
    trusts(admin, &f->user.cert, NULL);
    expect(admin, "AddCertificate", tl_call(admin, ADDCERTIFICATE, 0, &f->other.cert, NULL),
           UA_STATUSCODE_GOOD);
    trusts(admin, &f->user.cert, &f->other.cert);

    /* a user certificate that is not in the list is refused, and
     * GetRejectedList shows it */
    UA_Client *c = NULL;
    size_t n = 0;
    bool found = false;
    CHECK(sign_in(url, NULL, &f->stranger, f, &c) !=
          UA_STATUSCODE_GOOD);
    sign_out(c);
    expect(admin, "GetRejectedList", rejected(admin, &n, &f->stranger.cert, &found),
           UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(n, 1);
    CHECK(found);
}

/* ---- the servers ---- */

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

static void test_calls(const char *url, fixture *f, bool userList) {
    UA_Client *admin = session(url, "admin", f);
    UA_Client *plain = session(url, "plain", f);
    if(admin && plain) {
        walk(admin, userList);
        test_gone(url, admin, f, userList);
        if(userList) {
            test_user_list(url, admin, f);
            test_refused(plain);
        }
    }
    sign_out(plain);
    sign_out(admin);
}

/* The accept-all group has no store, and every function open62541 can call. */
static void test_accept_all(UA_CertificateGroup *g, const fixture *f) {
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    UA_ByteString *certs = NULL;
    size_t n = 1;
    if(!CHECK(g->getRejectedList && g->getTrustList && g->setTrustList && g->addToTrustList &&
              g->removeFromTrustList && g->getCertificateCrls))
        return;
    CHECK(g->verifyCertificate(g, &f->stranger.cert) == UA_STATUSCODE_GOOD);
    CHECK(g->getRejectedList(g, &certs, &n) == UA_STATUSCODE_GOOD && n == 0 && !certs);
    CHECK(g->getTrustList(g, &list) == UA_STATUSCODE_BADNOTSUPPORTED);
    CHECK(g->setTrustList(g, &list) == UA_STATUSCODE_BADNOTSUPPORTED);
    CHECK(g->addToTrustList(g, &list) == UA_STATUSCODE_BADNOTSUPPORTED);
    CHECK(g->removeFromTrustList(g, &list) == UA_STATUSCODE_BADNOTSUPPORTED);
    CHECK(g->getCertificateCrls(g, &f->own.cert, true, &certs, &n) ==
          UA_STATUSCODE_BADNOTSUPPORTED);
}

static void serve(fixture *f, gds_users *users, UA_UInt16 port, const char *pki) {
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS own ServerConfiguration test";
    cfg.ownCert = (gds_buf){f->own.cert.data, f->own.cert.length};
    cfg.ownKey = (gds_buf){f->own.keyDer.data, f->own.keyDer.length};
    cfg.userPkiDir = pki;
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = users;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(&cfg, &s) == GDS_OK))
        return;
    UA_ServerConfig *c = UA_Server_getConfig(gds_server_ua(s));
    test_accept_all(&c->secureChannelPKI, f);
    if(!pki)
        test_accept_all(&c->sessionPKI, f);
    pthread_t loop;
    running = true;
    if(CHECK(pthread_create(&loop, NULL, loop_main, s) == 0)) {
        char url[64];
        (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
        if(CHECK(wait_listening(port)))
            test_calls(url, f, pki != NULL);
        (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                         UA_DateTime_nowMonotonic(), NULL);
        (void)pthread_join(loop, NULL);
    }
    gds_server_delete(s);
}

static bool write_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], text[1024];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(text, sizeof(text), "admin SecurityAdmin %s\nplain - %s\n", cred, cred);
    return CHECK(n > 0 && (size_t)n < sizeof(text)) &&
           CHECK(gds_file_write_atomic(path, text, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

/* A PKI folder that trusts one user certificate; a fresh one per run,
 * because the list persists. */
static bool make_pki(const char *dir, const fixture *f, char *pki, size_t pkiLen) {
    char certs[1024], path[1024];
    return CHECK(gds_path(pki, pkiLen, "%s/pki-%ld", dir, (long)getpid()) == GDS_OK) &&
           CHECK(gds_path(certs, sizeof(certs), "%s/UserTokenCerts/trusted/certs", pki) ==
                 GDS_OK) &&
           CHECK(gds_mkdirs(certs, 0700) == GDS_OK) &&
           CHECK(gds_path(path, sizeof(path), "%s/user.der", certs) == GDS_OK) &&
           CHECK(gds_file_write_atomic(path, f->user.cert.data, f->user.cert.length, 0600) ==
                 GDS_OK);
}

static bool make_fixture(fixture *f, const char *dir) {
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(dir, 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", dir) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", dir) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "own-config-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    return CHECK(gds_ca_openssl_open(&cc, &f->ca) == GDS_OK) &&
           CHECK(gds_store_open(db, &f->store) == GDS_OK) &&
           CHECK(make_pair(&f->own, TEST_URI)) && CHECK(make_pair(&f->app, CLIENT_URI)) &&
           CHECK(make_pair(&f->user, "urn:opengds:test:ownconfig:user")) &&
           CHECK(make_pair(&f->other, "urn:opengds:test:ownconfig:other")) &&
           CHECK(make_pair(&f->stranger, "urn:opengds:test:ownconfig:stranger"));
}

static void fixture_clear(fixture *f) {
    pair *pairs[] = {&f->own, &f->app, &f->user, &f->other, &f->stranger};
    for(size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++)
        pair_clear(pairs[i]);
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
    char pki[1024];
    if(make_fixture(&f, argv[1]) && write_users(argv[1], &users) &&
       make_pki(argv[1], &f, pki, sizeof(pki))) {
        serve(&f, &users, (UA_UInt16)(53000 + getpid() % 1000), NULL);
        serve(&f, &users, (UA_UInt16)(54000 + getpid() % 1000), pki);
    }
    fixture_clear(&f);
    return CHECK_DONE();
}
