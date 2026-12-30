/* OpenGDS tests: a GDS that misbehaves on request (see fault_gds.h).
 *
 * The GDS is the real one (gds_server) with its Methods wrapped. The relay
 * passes one connection at a time, which is all these clients need. When
 * FinishRequest asks for it, the relay drops what the GDS sends next and closes
 * both ends: the certificate is delivered as far as the GDS knows, and the
 * client gets no answer. No timing is involved.
 * SPDX-License-Identifier: MPL-2.0 */
#include "fault_gds.h"

#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/types_gds_generated.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ca.h"
#include "gds_access.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TL(m) UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST##m
/* The parameters of a UA_MethodCallback, and passing them on */
#define METHOD_PARAMS                                                                       \
    UA_Server *ua, const UA_NodeId *sessionId, void *sessionContext,                        \
        const UA_NodeId *methodId, void *methodContext, const UA_NodeId *objectId,          \
        void *objectContext, size_t inputSize, const UA_Variant *input, size_t outputSize,  \
        UA_Variant *output
#define METHOD_ARGS                                                                         \
    ua, sessionId, sessionContext, methodId, methodContext, objectId, objectContext,        \
        inputSize, input, outputSize, output

static struct {
    gds_store *store;
    gds_ca *ca;
    gds_users users;
    gds_server *server;
    UA_UInt16 ns, port;
    char url[64], caKey[GDS_MAX_PATH];
    gds_buf cert, key, caCert;
    pthread_t loop, relay;
    bool loopUp, relayUp;
    int listener;
    UA_Boolean running; /* written on the server thread only, after the start */
    /* the GDS's own Methods */
    UA_MethodCallback start, finish, getCertificates, status, open, read, find, reg;
    UA_ByteString emptyList; /* an encoded TrustListDataType */
} G = {.listener = -1};

/* Shared by the test, the server thread and the relay */
static struct {
    pthread_mutex_t lock;
    gds_faults f;
    gds_calls n;
    UA_NodeId finished; /* the last RequestId that was delivered */
    gds_buf csr;
    bool emptySent; /* emptyList: the content went out, the end is next */
    bool cut;       /* the relay drops the connection at the GDS's next byte */
    bool stop;      /* the relay ends */
    UA_DateTime listTime; /* fault_gds_list_time */
} S = {.lock = PTHREAD_MUTEX_INITIALIZER};

static bool fail(const char *what) {
    fprintf(stderr, "fault_gds: %s failed\n", what);
    return false;
}

/* ---- the wrapped Methods, on the server thread ---- */

/* The relay drops the connection instead of passing on the next answer */
static void cut_connection(void) {
    pthread_mutex_lock(&S.lock);
    S.cut = true;
    pthread_mutex_unlock(&S.lock);
}

static gds_faults called(int *counter) {
    pthread_mutex_lock(&S.lock);
    (*counter)++;
    gds_faults f = S.f;
    pthread_mutex_unlock(&S.lock);
    return f;
}

static UA_StatusCode start_signing(METHOD_PARAMS) {
    const gds_faults f = called(&S.n.start);
    if(f.start != UA_STATUSCODE_GOOD)
        return f.start;
    if(inputSize == 4 && UA_Variant_hasScalarType(&input[3], &UA_TYPES[UA_TYPES_BYTESTRING])) {
        const UA_ByteString *csr = input[3].data;
        pthread_mutex_lock(&S.lock);
        gds_buf_free(&S.csr);
        if(gds_buf_dup(csr->data, csr->length, &S.csr) != GDS_OK)
            (void)fail("keeping the CSR");
        pthread_mutex_unlock(&S.lock);
    }
    if(f.slowStartMs)
        (void)usleep(f.slowStartMs * 1000u);
    if(f.cutStart)
        cut_connection();
    return G.start(METHOD_ARGS);
}

/* This ByteString instead of what the GDS answered */
static UA_StatusCode replace_output(UA_Variant *output, const gds_buf *with) {
    const UA_ByteString bs = {with->len, with->data};
    UA_Variant_clear(output);
    return UA_Variant_setScalarCopy(output, &bs, &UA_TYPES[UA_TYPES_BYTESTRING]);
}

static UA_StatusCode finish(METHOD_PARAMS) {
    const gds_faults f = called(&S.n.finish);
    if(f.finish != UA_STATUSCODE_GOOD)
        return f.finish;
    if(f.slowFinishMs)
        (void)usleep(f.slowFinishMs * 1000u);
    const UA_NodeId none = UA_NODEID_NULL;
    const UA_NodeId *id = inputSize == 2 &&
                                  UA_Variant_hasScalarType(&input[1], &UA_TYPES[UA_TYPES_NODEID])
                              ? input[1].data
                              : &none;
    pthread_mutex_lock(&S.lock);
    const bool gone = f.forgetFinished && UA_NodeId_equal(id, &S.finished);
    pthread_mutex_unlock(&S.lock);
    if(gone)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_StatusCode r = G.finish(METHOD_ARGS);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(f.noIssuers) {
        UA_Variant_clear(&output[2]);
        UA_Variant_setArray(&output[2], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    if(f.otherCert)
        r = replace_output(&output[0], &G.cert);
    if(f.answer)
        r = f.answer(output);
    if(f.nullKey)
        UA_Variant_clear(&output[1]);
    pthread_mutex_lock(&S.lock);
    UA_NodeId_clear(&S.finished);
    if(UA_NodeId_copy(id, &S.finished) != UA_STATUSCODE_GOOD)
        (void)fail("keeping the RequestId");
    S.cut = S.cut || f.cutFinish;
    pthread_mutex_unlock(&S.lock);
    return r;
}

static UA_StatusCode get_certificates(METHOD_PARAMS) {
    const gds_faults f = called(&S.n.getCertificates);
    if(f.getCertificates != UA_STATUSCODE_GOOD)
        return f.getCertificates;
    if(f.cutGetCerts)
        cut_connection();
    return G.getCertificates(METHOD_ARGS);
}

static UA_StatusCode get_status(METHOD_PARAMS) {
    const gds_faults f = called(&S.n.status);
    UA_StatusCode r = G.status(METHOD_ARGS);
    if(r == UA_STATUSCODE_GOOD && f.updateRequired) {
        const UA_Boolean required = true;
        UA_Variant_clear(&output[0]);
        r = UA_Variant_setScalarCopy(&output[0], &required, &UA_TYPES[UA_TYPES_BOOLEAN]);
    }
    return r;
}

/* The one record of output twice */
static UA_StatusCode twice(UA_Variant *output) {
    if(output->arrayLength != 1)
        return UA_STATUSCODE_GOOD;
    void *copy = NULL;
    const UA_DataType *type = output->type;
    UA_StatusCode r = UA_Array_copy(output->data, 1, &copy, type);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Array_appendCopy(&output->data, &output->arrayLength, copy, type);
    UA_Array_delete(copy, copy ? 1 : 0, type);
    return r;
}

static UA_StatusCode find_applications(METHOD_PARAMS) {
    pthread_mutex_lock(&S.lock);
    S.n.find++;
    const gds_faults f = S.f;
    if(S.f.hideFinds > 0)
        S.f.hideFinds--;
    pthread_mutex_unlock(&S.lock);
    if(f.find != UA_STATUSCODE_GOOD)
        return f.find;
    if(f.cutFind)
        cut_connection();
    UA_StatusCode r = G.find(METHOD_ARGS);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(f.badFind) {
        const UA_String text = UA_STRING_STATIC("no records");
        UA_Variant_clear(&output[0]);
        return UA_Variant_setScalarCopy(&output[0], &text, &UA_TYPES[UA_TYPES_STRING]);
    }
    if(f.hideFinds > 0) {
        const UA_DataType *type = output[0].type;
        UA_Variant_clear(&output[0]);
        UA_Variant_setArray(&output[0], UA_EMPTY_ARRAY_SENTINEL, 0, type);
        return UA_STATUSCODE_GOOD;
    }
    if(f.otherUri && output[0].arrayLength > 0) {
        UA_ApplicationRecordDataType *rec = output[0].data;
        rec->applicationUri.data[0] ^= 0x20; /* the scheme's first letter */
    }
    if(f.twoRecords)
        return twice(&output[0]);
    return f.findBits != UA_STATUSCODE_GOOD ? f.findBits : r;
}

static UA_StatusCode register_application(METHOD_PARAMS) {
    (void)called(&S.n.reg);
    return G.reg(METHOD_ARGS);
}

static UA_StatusCode tl_open(METHOD_PARAMS) {
    (void)called(&S.n.open);
    pthread_mutex_lock(&S.lock);
    S.emptySent = false;
    pthread_mutex_unlock(&S.lock);
    return G.open(METHOD_ARGS);
}

/* n zero bytes, which are no TrustList */
static UA_StatusCode zeros(size_t n, UA_Variant *output) {
    UA_ByteString bs;
    UA_StatusCode r = UA_ByteString_allocBuffer(&bs, n);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    memset(bs.data, 0, n);
    r = UA_Variant_setScalarCopy(output, &bs, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_ByteString_clear(&bs);
    return r;
}

static UA_StatusCode tl_read(METHOD_PARAMS) {
    const gds_faults f = called(&S.n.read);
    if(inputSize != 2 || !UA_Variant_hasScalarType(&input[1], &UA_TYPES[UA_TYPES_INT32]))
        return G.read(METHOD_ARGS);
    UA_Int32 len = *(const UA_Int32 *)input[1].data;
    if(f.readEndless)
        return zeros(1, output);
    if(f.cutRead)
        cut_connection();
    if(f.nullEnd) {
        const UA_StatusCode r = G.read(METHOD_ARGS);
        if(r == UA_STATUSCODE_GOOD &&
           UA_Variant_hasScalarType(output, &UA_TYPES[UA_TYPES_BYTESTRING]) &&
           ((const UA_ByteString *)output->data)->length == 0)
            UA_Variant_clear(output);
        return r;
    }
    if(f.readTooMuch)
        return zeros((size_t)len + 1, output);
    if(f.emptyList || f.list) {
        pthread_mutex_lock(&S.lock);
        const bool end = S.emptySent;
        S.emptySent = true;
        pthread_mutex_unlock(&S.lock);
        const UA_ByteString none = UA_BYTESTRING_NULL;
        const UA_ByteString *content = f.list ? f.list : &G.emptyList;
        return UA_Variant_setScalarCopy(output, end ? &none : content,
                                        &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    if(f.readMax <= 0 || len <= f.readMax)
        return G.read(METHOD_ARGS);
    len = f.readMax;
    UA_Variant in[2] = {input[0], input[1]}; /* borrowed */
    in[1].data = &len;
    return G.read(ua, sessionId, sessionContext, methodId, methodContext, objectId, objectContext,
                  2, in, outputSize, output);
}

static bool wrap(UA_UInt32 id, UA_MethodCallback with, UA_MethodCallback *own) {
    UA_Server *ua = gds_server_ua(G.server);
    const UA_NodeId m = UA_NODEID_NUMERIC(G.ns, id);
    return UA_Server_getMethodNodeCallback(ua, m, own) == UA_STATUSCODE_GOOD && *own &&
           UA_Server_setMethodNodeCallback(ua, m, with) == UA_STATUSCODE_GOOD;
}

static bool wrap_all(void) {
    size_t ns = 0;
    if(UA_Server_getNamespaceByName(gds_server_ua(G.server),
                                    UA_STRING("http://opcfoundation.org/UA/GDS/"),
                                    &ns) != UA_STATUSCODE_GOOD)
        return false;
    G.ns = (UA_UInt16)ns;
    return wrap(UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, start_signing, &G.start) &&
           wrap(UA_GDSID_DIRECTORY_FINISHREQUEST, finish, &G.finish) &&
           wrap(UA_GDSID_DIRECTORY_GETCERTIFICATES, get_certificates, &G.getCertificates) &&
           wrap(UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, get_status, &G.status) &&
           wrap(TL(_OPEN), tl_open, &G.open) && wrap(TL(_READ), tl_read, &G.read) &&
           wrap(UA_GDSID_DIRECTORY_FINDAPPLICATIONS, find_applications, &G.find) &&
           wrap(UA_GDSID_DIRECTORY_REGISTERAPPLICATION, register_application, &G.reg);
}

/* ---- the relay ---- */

static bool flag(const bool *b) {
    pthread_mutex_lock(&S.lock);
    const bool v = *b;
    pthread_mutex_unlock(&S.lock);
    return v;
}

static int connect_to(UA_UInt16 port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        (void)close(fd);
        fd = -1;
    }
    return fd;
}

/* What is there to read goes to the other side. false: this side is done. */
static bool pass_on(int from, int to) {
    char b[16384];
    ssize_t n = recv(from, b, sizeof(b), 0);
    for(ssize_t off = 0; n > 0 && off < n;) {
        ssize_t w = send(to, b + off, (size_t)(n - off), MSG_NOSIGNAL);
        if(w <= 0)
            return false;
        off += w;
    }
    return n > 0;
}

static void relay_connection(int client, int gds) {
    struct pollfd p[2] = {{.fd = client, .events = POLLIN}, {.fd = gds, .events = POLLIN}};
    bool up = true;
    while(up && !flag(&S.stop)) {
        if(poll(p, 2, 100) <= 0)
            continue;
        if(p[0].revents)
            up = pass_on(client, gds);
        if(up && p[1].revents)
            up = !flag(&S.cut) && pass_on(gds, client);
    }
    pthread_mutex_lock(&S.lock);
    S.cut = false;
    pthread_mutex_unlock(&S.lock);
}

static void *relay_main(void *arg) {
    (void)arg;
    while(!flag(&S.stop)) {
        struct pollfd p = {.fd = G.listener, .events = POLLIN};
        if(poll(&p, 1, 100) <= 0)
            continue;
        int client = accept(G.listener, NULL, NULL);
        int gds = client >= 0 ? connect_to(G.port) : -1;
        if(gds >= 0)
            relay_connection(client, gds);
        if(gds >= 0)
            (void)close(gds);
        if(client >= 0)
            (void)close(client);
    }
    return NULL;
}

static bool start_relay(void) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((UA_UInt16)(G.port + 1));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int on = 1;
    G.listener = socket(AF_INET, SOCK_STREAM, 0);
    if(G.listener < 0 ||
       setsockopt(G.listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
       bind(G.listener, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(G.listener, 8) != 0)
        return false;
    (void)snprintf(G.url, sizeof(G.url), "opc.tcp://127.0.0.1:%u", (unsigned)G.port + 1u);
    G.relayUp = pthread_create(&G.relay, NULL, relay_main, NULL) == 0;
    return G.relayUp;
}

/* ---- the GDS ---- */

static void *loop_main(void *arg) {
    (void)arg;
    if(gds_server_run(G.server, &G.running) != GDS_OK)
        (void)fail("the GDS's loop");
    return NULL;
}

/* The loop reads the flag without atomics: clear it on its own thread */
static void stop_cb(UA_Server *ua, void *data) {
    (void)ua, (void)data;
    G.running = false;
}

static bool wait_listening(void) {
    for(int i = 0; i < 200; i++) {
        int fd = connect_to(G.port);
        if(fd >= 0) {
            (void)close(fd);
            return true;
        }
        (void)usleep(50000);
    }
    return false;
}

static bool make_identity(void) {
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS fault GDS"), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING_STATIC("URI:" FAULT_GDS_URI), UA_STRING_STATIC("DNS:localhost"),
                       UA_STRING_STATIC("IP:127.0.0.1")};
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    bool ok = UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 3, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD &&
              gds_buf_dup(cert.data, cert.length, &G.cert) == GDS_OK &&
              gds_buf_dup(key.data, key.length, &G.key) == GDS_OK;
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&cert);
    return ok;
}

#define CA_PASSPHRASE "fault-gds-ca-passphrase"

static bool open_store_and_ca(const char *dir) {
    static uint8_t pw[] = CA_PASSPHRASE;
    static const gds_buf pass = {pw, sizeof(pw) - 1};
    static const uint8_t userPw[] = FAULT_GDS_PASSWORD;
    char db[GDS_MAX_PATH], ca[GDS_MAX_PATH], users[GDS_MAX_PATH], cred[256], line[400];
    if(gds_mkdirs(dir, 0700) != GDS_OK || gds_path(db, sizeof(db), "%s/store.db", dir) != GDS_OK ||
       gds_path(ca, sizeof(ca), "%s/ca", dir) != GDS_OK ||
       gds_path(users, sizeof(users), "%s/users", dir) != GDS_OK ||
       gds_path(G.caKey, sizeof(G.caKey), "%s/ca.key.pem", ca) != GDS_OK)
        return false;
    (void)unlink(db);
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = ca;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    if(gds_ca_openssl_open(&cc, &G.ca) != GDS_OK || gds_store_open(db, &G.store) != GDS_OK ||
       gds_ca_get_ca_cert(G.ca, &G.caCert) != GDS_OK ||
       gds_password_hash(userPw, sizeof(userPw) - 1, 10000, cred, sizeof(cred)) != GDS_OK)
        return false;
    int n = snprintf(line, sizeof(line),
                     FAULT_GDS_USER " DiscoveryAdmin,CertificateAuthorityAdmin %s\n", cred);
    return n > 0 && (size_t)n < sizeof(line) &&
           gds_file_write_atomic(users, line, (size_t)n, 0600) == GDS_OK &&
           gds_users_load(users, &G.users) == GDS_OK;
}

static bool encode_empty_list(void) {
    UA_TrustListDataType t;
    UA_TrustListDataType_init(&t);
    t.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    return UA_encodeBinary(&t, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &G.emptyList, NULL) ==
           UA_STATUSCODE_GOOD;
}

static bool start_gds(void) {
    gds_server_config cfg = {0};
    cfg.port = G.port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = FAULT_GDS_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS fault GDS";
    cfg.ownCert = G.cert;
    cfg.ownKey = G.key;
    cfg.store = G.store;
    cfg.ca = G.ca;
    cfg.users = &G.users;
    cfg.approval = GDS_APPROVE_ALL;
    if(gds_server_new(&cfg, &G.server) != GDS_OK)
        return fail("gds_server_new");
    if(!wrap_all())
        return fail("wrapping the Methods");
    G.running = true;
    G.loopUp = pthread_create(&G.loop, NULL, loop_main, NULL) == 0;
    return G.loopUp && wait_listening();
}

bool fault_gds_start(const char *dir, UA_UInt16 port) {
    G.port = port;
    if(!open_store_and_ca(dir) || !make_identity() || !encode_empty_list())
        return fail("the GDS's files");
    if(!start_gds())
        return fail("the GDS's start");
    return start_relay() || fail("the relay's start");
}

void fault_gds_stop(void) {
    pthread_mutex_lock(&S.lock);
    S.stop = true;
    pthread_mutex_unlock(&S.lock);
    if(G.relayUp)
        (void)pthread_join(G.relay, NULL);
    if(G.listener >= 0)
        (void)close(G.listener);
    if(G.loopUp) {
        if(UA_Server_addTimedCallback(gds_server_ua(G.server), stop_cb, NULL,
                                      UA_DateTime_nowMonotonic(), NULL) != UA_STATUSCODE_GOOD)
            (void)fail("stopping the GDS");
        (void)pthread_join(G.loop, NULL);
    }
    gds_server_delete(G.server);
    gds_store_close(G.store);
    gds_ca_close(G.ca);
    gds_buf_free(&G.cert);
    gds_buf_free_secret(&G.key);
    gds_buf_free(&G.caCert);
    UA_ByteString_clear(&G.emptyList);
    UA_NodeId_clear(&S.finished);
    gds_buf_free(&S.csr);
}

const char *fault_gds_url(void) {
    return G.url;
}

const gds_buf *fault_gds_cert(void) {
    return &G.cert;
}

const gds_buf *fault_gds_ca(void) {
    return &G.caCert;
}

const char *fault_gds_ca_key(const char **passphrase) {
    *passphrase = CA_PASSPHRASE;
    return G.caKey;
}

UA_NodeId fault_gds_trust_list(void) {
    return UA_NODEID_NUMERIC(G.ns, TL());
}

void fault_gds_set(gds_faults f) {
    pthread_mutex_lock(&S.lock);
    S.f = f;
    memset(&S.n, 0, sizeof(S.n));
    pthread_mutex_unlock(&S.lock);
}

gds_calls fault_gds_calls(void) {
    pthread_mutex_lock(&S.lock);
    gds_calls n = S.n;
    pthread_mutex_unlock(&S.lock);
    return n;
}

bool fault_gds_last_csr(gds_buf *out) {
    pthread_mutex_lock(&S.lock);
    gds_status s = gds_buf_dup(S.csr.data, S.csr.len, out);
    pthread_mutex_unlock(&S.lock);
    return s == GDS_OK && out->len > 0;
}

static UA_StatusCode read_list_time(UA_Server *server, const UA_NodeId *sessionId,
                                    void *sessionContext, const UA_NodeId *nodeId,
                                    void *nodeContext, UA_Boolean includeSourceTimeStamp,
                                    const UA_NumericRange *range, UA_DataValue *value) {
    (void)server, (void)sessionId, (void)sessionContext, (void)nodeId, (void)nodeContext;
    (void)includeSourceTimeStamp, (void)range;
    pthread_mutex_lock(&S.lock);
    UA_DateTime t = S.listTime;
    pthread_mutex_unlock(&S.lock);
    UA_StatusCode r = UA_Variant_setScalarCopy(&value->value, &t, &UA_TYPES[UA_TYPES_DATETIME]);
    value->hasValue = r == UA_STATUSCODE_GOOD;
    return r;
}

/* The GDS works the time out at every read (gds_trustlist.c) and takes no
 * other one, so the first call puts this source in place of the GDS's. */
bool fault_gds_list_time(UA_DateTime t) {
    pthread_mutex_lock(&S.lock);
    S.listTime = t;
    pthread_mutex_unlock(&S.lock);
    UA_CallbackValueSource src = {read_list_time, NULL};
    return UA_Server_setVariableNode_callbackValueSource(
               gds_server_ua(G.server), UA_NODEID_NUMERIC(G.ns, TL(_LASTUPDATETIME)), src) ==
           UA_STATUSCODE_GOOD;
}
