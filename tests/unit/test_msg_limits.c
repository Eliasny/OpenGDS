/* OpenGDS unit test: the limits on a message (common/limits.h) and the answers
 * that the GDS cuts to fit into one.
 * - the Acknowledge, and a peer that sends too many chunks or too much
 * - QueryApplications pages, QueryServers, HistoryRead pages, Publish
 *   answers, TrustList blocks and GetRejectedList with the largest items
 * - a server whose program set a smaller limit
 * - an OpenGDS client against a server that answers with more
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server_config_default.h>
#include <open62541/types_gds_generated.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client/gdsc_session.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "common/limits.h"
#include "common/ua_limits.h"
#include "gds_access.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:msg"
#define CLIENT_URI "urn:opengds:test:msg:client"
#define PASSWORD "message-limits-pw"
#define APPS 40
#define URLS 15
#define LONG_TEXT 4000
#define POLICY_NONE "http://opcfoundation.org/UA/SecurityPolicy#None"
/* OPC 10000-6 §7.1.5 Bad_TcpMessageTooLarge */
#define TCP_TOO_LARGE 0x80800000u

static UA_DataTypeArray gdsTypes = {NULL, UA_TYPES_GDS_COUNT, UA_TYPES_GDS, false};

/* ---- the server's loop ---- */

static volatile int running;

static void *loop_main(void *arg) {
    UA_Server *ua = arg;
    while(__atomic_load_n(&running, __ATOMIC_SEQ_CST))
        (void)UA_Server_run_iterate(ua, true);
    return NULL;
}

static bool start(UA_Server *ua, pthread_t *loop) {
    __atomic_store_n(&running, 1, __ATOMIC_SEQ_CST);
    return CHECK(UA_Server_run_startup(ua) == UA_STATUSCODE_GOOD) &&
           CHECK(pthread_create(loop, NULL, loop_main, ua) == 0);
}

static void stop(UA_Server *ua, pthread_t loop) {
    __atomic_store_n(&running, 0, __ATOMIC_SEQ_CST);
    (void)pthread_join(loop, NULL);
    (void)UA_Server_run_shutdown(ua);
}

/* ---- certificates and clients ---- */

/* sans: DNS names of 200 characters, to make a large certificate */
static bool make_cert(const char *uri, size_t sans, UA_ByteString *cert, UA_ByteString *key) {
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS msg limits"),
                           UA_STRING_STATIC("O=OpenGDS")};
    static char dns[256];
    static UA_String san[80];
    (void)snprintf(dns, sizeof(dns), "DNS:%0200d.invalid", 0);
    san[0] = UA_STRING((char *)(uintptr_t)uri);
    static char localhost[] = "DNS:localhost";
    san[1] = UA_STRING(localhost);
    for(size_t i = 0; i < sans && i + 2 < sizeof(san) / sizeof(san[0]); i++)
        san[i + 2] = UA_STRING(dns);
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, sans + 2,
                                UA_CERTIFICATEFORMAT_DER, NULL, key, cert) ==
           UA_STATUSCODE_GOOD;
}

static UA_ByteString clientCert, clientKey, serverCert, serverKey;

static char *url_of(char *url, size_t cap, UA_UInt16 port) {
    (void)snprintf(url, cap, "opc.tcp://127.0.0.1:%u", (unsigned)port);
    return url;
}

/* A client signed in as user, with the limits of an OpenGDS client if asked */
static UA_Client *signed_in(const char *url, const char *user, bool limited) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       UA_ClientConfig_setDefaultEncryption(&cfg, clientCert, clientKey, &serverCert, 1, NULL,
                                            0) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
    cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cfg.securityPolicyUri);
    cfg.securityPolicyUri =
        UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
    UA_String_clear(&cfg.clientDescription.applicationUri);
    cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    cfg.customDataTypes = &gdsTypes;
    if(limited)
        gds_ua_limits_client(&cfg);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    if(!CHECK(UA_Client_connectUsername(c, url, user, PASSWORD) == UA_STATUSCODE_GOOD)) {
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

/* A client with the library's own limits and no encryption */
static UA_Client *plain_client(bool limited) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    if(UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.timeout = CLIENT_TIMEOUT_MS;
    if(limited)
        gds_ua_limits_client(&cfg);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

static void drop(UA_Client *c) {
    if(c)
        (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

/* ---- a peer without the library's sender: its own bytes ---- */

static int raw_connect(UA_UInt16 port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd < 0)
        return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void put32(uint8_t *p, uint32_t v) {
    for(int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void put_bytes(uint8_t *to, const char *from, size_t n) {
    for(size_t i = 0; i < n; i++)
        to[i] = (uint8_t)from[i];
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static bool send_all(int fd, const uint8_t *p, size_t n) {
    while(n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if(w <= 0)
            return false;
        p += w;
        n -= (size_t)w;
    }
    return true;
}

static bool recv_all(int fd, uint8_t *p, size_t n) {
    while(n > 0) {
        struct pollfd pf = {fd, POLLIN, 0};
        if(poll(&pf, 1, CLIENT_TIMEOUT_MS) != 1)
            return false;
        ssize_t r = recv(fd, p, n, 0);
        if(r <= 0)
            return false;
        p += r;
        n -= (size_t)r;
    }
    return true;
}

/* One message from the server: its three letters and its body */
static bool recv_message(int fd, char type[4], uint8_t *body, size_t cap, size_t *n) {
    uint8_t h[8];
    if(!recv_all(fd, h, sizeof(h)))
        return false;
    memcpy(type, h, 3);
    type[3] = '\0';
    const uint32_t size = get32(h + 4);
    if(size < 8 || size - 8 > cap)
        return false;
    *n = size - 8;
    return recv_all(fd, body, *n);
}

/* Hello with buffers of 16 MiB and no limit of its own; the Acknowledge */
static bool hello(int fd, uint16_t port, uint32_t ack[5]) {
    char url[64];
    (void)url_of(url, sizeof(url), port);
    uint8_t m[128];
    const size_t len = strlen(url);
    put_bytes(m, "HELF", 4);
    put32(m + 4, (uint32_t)(32 + len));
    const uint32_t v[6] = {0, 16u << 20, 16u << 20, 0, 0, (uint32_t)len};
    for(size_t i = 0; i < 6; i++)
        put32(m + 8 + 4 * i, v[i]);
    put_bytes(m + 32, url, len);
    uint8_t body[64];
    char type[4];
    size_t n = 0;
    if(!send_all(fd, m, 32 + len) || !recv_message(fd, type, body, sizeof(body), &n) ||
       strcmp(type, "ACK") != 0 || n != 20)
        return false;
    for(size_t i = 0; i < 5; i++)
        ack[i] = get32(body + 4 * i);
    return true;
}

typedef struct {
    int fd;
    uint32_t channel, token, seq;
} raw_channel;

static bool open_channel(raw_channel *ch) {
    UA_OpenSecureChannelRequest req;
    UA_OpenSecureChannelRequest_init(&req);
    req.requestType = UA_SECURITYTOKENREQUESTTYPE_ISSUE;
    req.securityMode = UA_MESSAGESECURITYMODE_NONE;
    req.requestedLifetime = 600000;
    const UA_DataType *t = &UA_TYPES[UA_TYPES_OPENSECURECHANNELREQUEST];
    uint8_t m[512];
    put_bytes(m, "OPNF", 4);
    put32(m + 8, 0);
    const size_t pl = strlen(POLICY_NONE);
    uint8_t *p = m + 12;
    put32(p, (uint32_t)pl);
    put_bytes(p + 4, POLICY_NONE, pl);
    p += 4 + pl;
    put32(p, UINT32_MAX);     /* no SenderCertificate */
    put32(p + 4, UINT32_MAX); /* no ReceiverCertificateThumbprint */
    put32(p + 8, 1);          /* SequenceNumber */
    put32(p + 12, 1);         /* RequestId */
    p += 16;
    UA_ByteString id = {(size_t)(m + sizeof(m) - p), p};
    if(UA_encodeBinary(&t->binaryEncodingId, &UA_TYPES[UA_TYPES_NODEID], &id, NULL) !=
       UA_STATUSCODE_GOOD)
        return false;
    p += id.length;
    UA_ByteString body = {(size_t)(m + sizeof(m) - p), p};
    if(UA_encodeBinary(&req, t, &body, NULL) != UA_STATUSCODE_GOOD)
        return false;
    p += body.length;
    put32(m + 4, (uint32_t)(p - m));
    static uint8_t in[8192];
    char type[4];
    size_t n = 0;
    if(!send_all(ch->fd, m, (size_t)(p - m)) ||
       !recv_message(ch->fd, type, in, sizeof(in), &n) || strcmp(type, "OPN") != 0 || n < 16)
        return false;
    /* channel id, the security header (policy and two null fields), the
     * sequence header, the type and the response */
    size_t at = 4 + 4 + get32(in + 4) + 8 + 8;
    if(at >= n)
        return false;
    UA_NodeId type_id;
    UA_ByteString rest = {n - at, in + at};
    UA_DecodeBinaryOptions o;
    memset(&o, 0, sizeof(o));
    if(UA_decodeBinary(&rest, &type_id, &UA_TYPES[UA_TYPES_NODEID], &o) != UA_STATUSCODE_GOOD)
        return false;
    UA_NodeId_clear(&type_id);
    rest.data += o.decodedLength;
    rest.length -= o.decodedLength;
    UA_OpenSecureChannelResponse res;
    if(UA_decodeBinary(&rest, &res, &UA_TYPES[UA_TYPES_OPENSECURECHANNELRESPONSE], NULL) !=
       UA_STATUSCODE_GOOD)
        return false;
    ch->channel = res.securityToken.channelId;
    ch->token = res.securityToken.tokenId;
    ch->seq = 2;
    UA_OpenSecureChannelResponse_clear(&res);
    return true;
}

/* Is there something to read within ms? */
static bool readable(int fd, int ms) {
    struct pollfd pf = {fd, POLLIN, 0};
    return poll(&pf, 1, ms) == 1;
}

/* Intermediate chunks of one request, with body bytes each: `taken` are
 * sent and answered by nothing, the next is answered by an Error message and
 * the end of the connection */
static void chunks_are_limited(UA_UInt16 port, size_t bodyLen, size_t taken) {
    raw_channel ch = {raw_connect(port), 0, 0, 0};
    uint32_t ack[5];
    static uint8_t m[65536];
    if(!CHECK(ch.fd >= 0) || !CHECK(hello(ch.fd, port, ack)) || !CHECK(open_channel(&ch))) {
        (void)close(ch.fd);
        return;
    }
    memset(m, 0, sizeof(m));
    put_bytes(m, "MSGC", 4);
    put32(m + 4, (uint32_t)(24 + bodyLen));
    put32(m + 8, ch.channel);
    put32(m + 12, ch.token);
    put32(m + 20, 2); /* RequestId */
    size_t sent = 0;
    for(; sent < taken; sent++) {
        put32(m + 16, ch.seq++);
        if(!send_all(ch.fd, m, 24 + bodyLen))
            break;
    }
    CHECK_EQ_INT(sent, taken);
    CHECK(!readable(ch.fd, 500));
    put32(m + 16, ch.seq++);
    char type[4] = "";
    uint8_t body[512];
    size_t n = 0;
    CHECK(send_all(ch.fd, m, 24 + bodyLen));
    CHECK(recv_message(ch.fd, type, body, sizeof(body), &n) && strcmp(type, "ERR") == 0 &&
          n >= 4 && get32(body) == TCP_TOO_LARGE);
    CHECK(readable(ch.fd, CLIENT_TIMEOUT_MS) && recv(ch.fd, body, sizeof(body), 0) <= 0);
    (void)close(ch.fd);
}

static void test_raw(UA_UInt16 port) {
    int fd = raw_connect(port);
    uint32_t ack[5] = {0};
    if(CHECK(fd >= 0) && CHECK(hello(fd, port, ack))) {
        CHECK_EQ_INT(ack[1], 65536);   /* ReceiveBufferSize */
        CHECK_EQ_INT(ack[2], 65536);   /* SendBufferSize */
        CHECK_EQ_INT(ack[3], 1310720); /* MaxMessageSize */
        CHECK_EQ_INT(ack[4], 320);     /* MaxChunkCount */
    }
    (void)close(fd);
    chunks_are_limited(port, 64, 320);
    chunks_are_limited(port, 65000, 20);
}

/* A request above the limit from a client with no limit of its own */
static void test_large_request(const char *url) {
    UA_Client *c = plain_client(false);
    static char text[] = "urn:opengds:test:msg:a-server-uri-of-fifty-bytes-x";
    static UA_String uris[30000];
    for(size_t i = 0; i < 30000; i++)
        uris[i] = UA_STRING(text);
    size_t n = 0;
    UA_ApplicationDescription *found = NULL;
    if(CHECK(c != NULL))
        CHECK(UA_Client_findServers(c, url, 30000, uris, 0, NULL, &n, &found) !=
              UA_STATUSCODE_GOOD);
    UA_Array_delete(found, n, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
    UA_Client_delete(c);
    c = plain_client(false);
    n = 0;
    found = NULL;
    if(CHECK(c != NULL))
        CHECK(UA_Client_findServers(c, url, 0, NULL, 0, NULL, &n, &found) ==
              UA_STATUSCODE_GOOD);
    UA_Array_delete(found, n, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
    UA_Client_delete(c);
}

/* ---- large records ---- */

static UA_UInt16 gdsNs;

static void long_text(char *out, const char *head, size_t total) {
    const size_t h = strlen(head);
    memcpy(out, head, h);
    memset(out + h, 'a', total - h);
    out[total] = '\0';
}

/* Record i: URLS DiscoveryUrls and a name of LONG_TEXT characters, about
 * 64 KiB, so that its audit record is not shortened */
static void make_record(unsigned i, UA_ApplicationRecordDataType *rec) {
    static char uri[64], url[URLS][LONG_TEXT + 1], name[LONG_TEXT + 1];
    static UA_String urls[URLS];
    static UA_LocalizedText names[1];
    static UA_String cap = UA_STRING_STATIC("DA");
    UA_ApplicationRecordDataType_init(rec);
    (void)snprintf(uri, sizeof(uri), "urn:opengds:test:msg:app-%02u", i);
    for(unsigned k = 0; k < URLS; k++) {
        char head[64];
        (void)snprintf(head, sizeof(head), "opc.tcp://h%u.invalid:4840/", k);
        long_text(url[k], head, LONG_TEXT);
        urls[k] = UA_STRING(url[k]);
    }
    long_text(name, "app ", LONG_TEXT);
    names[0] = UA_LOCALIZEDTEXT("en", name);
    rec->applicationUri = UA_STRING(uri);
    rec->applicationType = UA_APPLICATIONTYPE_SERVER;
    rec->productUri = UA_STRING("urn:opengds:test:msg:product");
    rec->applicationNames = names;
    rec->applicationNamesSize = 1;
    rec->discoveryUrls = urls;
    rec->discoveryUrlsSize = URLS;
    rec->serverCapabilities = &cap;
    rec->serverCapabilitiesSize = 1;
}

static UA_NodeId appIds[APPS];

static UA_StatusCode directory(UA_Client *c, UA_UInt32 method, UA_Variant *in, size_t n,
                               UA_Variant **out, size_t *outN) {
    return UA_Client_call(c, UA_NODEID_NUMERIC(gdsNs, UA_GDSID_DIRECTORY),
                          UA_NODEID_NUMERIC(gdsNs, method), n, in, outN, out);
}

static void register_apps(UA_Client *reg) {
    for(unsigned i = 0; i < APPS; i++) {
        UA_ApplicationRecordDataType rec;
        make_record(i, &rec);
        UA_Variant in;
        UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
        UA_Variant *out = NULL;
        size_t outN = 0;
        CHECK(directory(reg, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1, &out, &outN) ==
              UA_STATUSCODE_GOOD);
        if(outN == 1 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_NODEID]))
            (void)UA_NodeId_copy(out[0].data, &appIds[i]);
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    }
}

/* The encoded size of the outputs: what the answer is made of */
static size_t answer_size(const UA_Variant *out, size_t n) {
    size_t size = 0;
    for(size_t i = 0; i < n; i++)
        size += UA_calcSizeBinary(&out[i], &UA_TYPES[UA_TYPES_VARIANT], NULL);
    return size;
}

/* StartingRecordId, MaxRecordsToReturn and no filter */
static size_t query_inputs(UA_Variant *in, UA_UInt32 *start, UA_UInt32 *max, bool apps) {
    static UA_String empty = {0, NULL};
    static UA_UInt32 mask = 0;
    UA_Variant_setScalar(&in[0], start, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], max, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[2], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[3], &empty, &UA_TYPES[UA_TYPES_STRING]);
    size_t i = 4;
    if(apps)
        UA_Variant_setScalar(&in[i++], &mask, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[i++], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[i++], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    return i;
}

static int app_number(const UA_String *uri) {
    static const char head[] = "urn:opengds:test:msg:app-";
    const size_t h = sizeof(head) - 1;
    if(uri->length != h + 2 || memcmp(uri->data, head, h) != 0)
        return -1;
    return (uri->data[h] - '0') * 10 + (uri->data[h + 1] - '0');
}

static void test_query_applications(UA_Client *reg) {
    UA_UInt32 start = 0, max = 0;
    int next = 0;
    size_t pages = 0;
    for(;;) {
        UA_Variant in[7], *out = NULL;
        size_t outN = 0;
        const size_t n = query_inputs(in, &start, &max, true);
        const UA_StatusCode r =
            directory(reg, UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, in, n, &out, &outN);
        if(!CHECK(r == UA_STATUSCODE_GOOD && outN == 3)) {
            UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
            break;
        }
        CHECK(answer_size(out, outN) <= GDS_MAX_PAGE_BYTES);
        const UA_ApplicationDescription *d = out[2].data;
        for(size_t i = 0; i < out[2].arrayLength; i++)
            if(app_number(&d[i].applicationUri) >= 0)
                CHECK_EQ_INT(app_number(&d[i].applicationUri), next++);
        pages++;
        start = *(UA_UInt32 *)out[1].data;
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        if(start == 0 || pages > APPS)
            break;
    }
    CHECK_EQ_INT(next, APPS);
    CHECK(pages >= 3);
}

static void test_query_servers(UA_Client *reg) {
    UA_UInt32 start = 0, max = 0;
    UA_Variant in[7], *out = NULL;
    size_t outN = 0;
    size_t n = query_inputs(in, &start, &max, false);
    /* every entry at once is more than a page: said, not cut */
    CHECK(directory(reg, UA_GDSID_DIRECTORY_QUERYSERVERS, in, n, &out, &outN) ==
          UA_STATUSCODE_BADRESPONSETOOLARGE);
    /* OpenGDS's own refusal: one of the library would close the channel */
    UA_SecureChannelState channel = UA_SECURECHANNELSTATE_CLOSED;
    UA_Client_getState(reg, &channel, NULL, NULL);
    CHECK(channel == UA_SECURECHANNELSTATE_OPEN);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    size_t entries = 0, calls = 0;
    max = 100; /* entries that fit whatever the records are like */
    for(;;) {
        out = NULL;
        outN = 0;
        const UA_StatusCode r =
            directory(reg, UA_GDSID_DIRECTORY_QUERYSERVERS, in, n, &out, &outN);
        if(!CHECK(r == UA_STATUSCODE_GOOD && outN == 2)) {
            UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
            break;
        }
        CHECK(answer_size(out, outN) <= GDS_MAX_PAGE_BYTES);
        const size_t got = out[1].arrayLength;
        if(got > 0)
            start = ((const UA_ServerOnNetwork *)out[1].data)[got - 1].recordId;
        entries += got;
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        if(got == 0 || ++calls > APPS)
            break;
    }
    CHECK_EQ_INT(entries, APPS * URLS);
}

/* ---- the audit events of the registrations ---- */

/* InputArguments of a registration: the record as it was sent, not the note
 * of a shortened one. Returns the application's number, or -1. */
static int event_app(const UA_Variant *v) {
    if(!UA_Variant_hasArrayType(v, &UA_TYPES[UA_TYPES_VARIANT]) || v->arrayLength < 1)
        return -1;
    UA_ByteString b = UA_BYTESTRING_NULL;
    if(UA_encodeBinary(v, &UA_TYPES[UA_TYPES_VARIANT], &b, NULL) != UA_STATUSCODE_GOOD)
        return -1;
    static const char head[] = "urn:opengds:test:msg:app-";
    const size_t h = sizeof(head) - 1;
    int found = -1;
    for(size_t i = 0; b.length > 60000 && found < 0 && i + h + 2 <= b.length; i++)
        if(memcmp(b.data + i, head, h) == 0)
            found = (b.data[i + h] - '0') * 10 + (b.data[i + h + 1] - '0');
    UA_ByteString_clear(&b);
    return found;
}

typedef struct {
    UA_QualifiedName name[2];
    UA_SimpleAttributeOperand op[2];
    UA_EventFilter filter;
    UA_ContentFilterElement where;
    UA_LiteralOperand literal;
    UA_NodeId type;
    UA_ExtensionObject operand;
} event_filter;

/* InputArguments and Message of the registration events */
static void make_filter(event_filter *f) {
    memset(f, 0, sizeof(*f));
    f->name[0] = UA_QUALIFIEDNAME(0, "InputArguments");
    f->name[1] = UA_QUALIFIEDNAME(0, "Message");
    for(int i = 0; i < 2; i++) {
        UA_SimpleAttributeOperand_init(&f->op[i]);
        f->op[i].typeDefinitionId = UA_NODEID_NUMERIC(
            0, i == 0 ? UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE : UA_NS0ID_BASEEVENTTYPE);
        f->op[i].browsePath = &f->name[i];
        f->op[i].browsePathSize = 1;
        f->op[i].attributeId = UA_ATTRIBUTEID_VALUE;
    }
    f->filter.selectClauses = f->op;
    f->filter.selectClausesSize = 2;
    f->type = UA_NODEID_NUMERIC(gdsNs, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE);
    UA_LiteralOperand_init(&f->literal);
    UA_Variant_setScalar(&f->literal.value, &f->type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_ExtensionObject_setValueNoDelete(&f->operand, &f->literal,
                                        &UA_TYPES[UA_TYPES_LITERALOPERAND]);
    UA_ContentFilterElement_init(&f->where);
    f->where.filterOperator = UA_FILTEROPERATOR_OFTYPE;
    f->where.filterOperands = &f->operand;
    f->where.filterOperandsSize = 1;
    f->filter.whereClause.elements = &f->where;
    f->filter.whereClause.elementsSize = 1;
}

/* One HistoryRead; appends the applications of its events to apps[] and
 * leaves the continuation point in *cp */
static bool history_page(UA_Client *sec, bool backward, UA_ByteString *cp, int *apps, size_t *n) {
    event_filter f;
    make_filter(&f);
    UA_ReadEventDetails det;
    UA_ReadEventDetails_init(&det);
    const UA_DateTime now = UA_DateTime_now(), hour = 3600 * UA_DATETIME_SEC;
    det.startTime = backward ? now + hour : now - hour;
    det.endTime = backward ? now - hour : now + hour;
    det.filter = f.filter;
    UA_HistoryReadValueId id;
    UA_HistoryReadValueId_init(&id);
    id.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    id.continuationPoint = *cp;
    UA_HistoryReadRequest req;
    UA_HistoryReadRequest_init(&req);
    UA_ExtensionObject_setValueNoDelete(&req.historyReadDetails, &det,
                                        &UA_TYPES[UA_TYPES_READEVENTDETAILS]);
    req.timestampsToReturn = UA_TIMESTAMPSTORETURN_NEITHER;
    req.nodesToRead = &id;
    req.nodesToReadSize = 1;
    UA_HistoryReadResponse res = UA_Client_Service_historyRead(sec, req);
    UA_ByteString_clear(cp);
    bool ok = res.responseHeader.serviceResult == UA_STATUSCODE_GOOD && res.resultsSize == 1 &&
              res.results[0].statusCode == UA_STATUSCODE_GOOD &&
              res.results[0].historyData.content.decoded.type ==
                  &UA_TYPES[UA_TYPES_HISTORYEVENT];
    if(ok) {
        CHECK(UA_calcSizeBinary(&res, &UA_TYPES[UA_TYPES_HISTORYREADRESPONSE], NULL) <=
              GDS_MAX_PAGE_BYTES + 4096);
        (void)UA_ByteString_copy(&res.results[0].continuationPoint, cp);
        const UA_HistoryEvent *he = res.results[0].historyData.content.decoded.data;
        for(size_t i = 0; i < he->eventsSize && *n < APPS; i++)
            apps[(*n)++] = he->events[i].eventFieldsSize == 2
                               ? event_app(&he->events[i].eventFields[0])
                               : -1;
    }
    UA_HistoryReadResponse_clear(&res);
    return ok;
}

static void test_history(UA_Client *sec, bool backward) {
    int apps[APPS];
    size_t n = 0, pages = 0;
    UA_ByteString cp = UA_BYTESTRING_NULL;
    do {
        if(!CHECK(history_page(sec, backward, &cp, apps, &n)))
            break;
    } while(cp.length > 0 && ++pages <= APPS);
    UA_ByteString_clear(&cp);
    CHECK(pages >= 2);
    CHECK_EQ_INT(n, APPS);
    for(size_t i = 0; i < n; i++)
        CHECK_EQ_INT(apps[i], backward ? APPS - 1 - (int)i : (int)i);
}

static size_t delivered;
static bool seen[APPS];

static void on_event(UA_Client *c, UA_UInt32 subId, void *subCtx, UA_UInt32 monId, void *monCtx,
                     const UA_KeyValueMap fields) {
    (void)c, (void)subId, (void)subCtx, (void)monId, (void)monCtx;
    if(fields.mapSize != 2)
        return;
    const int i = event_app(&fields.map[0].value);
    if(i >= 0 && i < APPS && !seen[i]) {
        seen[i] = true;
        delivered++;
    }
}

static size_t answered;

static void on_update(UA_Client *c, void *data, UA_UInt32 requestId, UA_CallResponse *res) {
    (void)c, (void)data, (void)requestId;
    if(res->responseHeader.serviceResult == UA_STATUSCODE_GOOD && res->resultsSize == 1 &&
       res->results[0].statusCode == UA_STATUSCODE_GOOD)
        answered++;
}

/* All APPS records are updated at once; their events are more than one
 * message holds */
static void update_apps(UA_Client *reg) {
    for(unsigned i = 0; i < APPS; i++) {
        UA_ApplicationRecordDataType rec;
        make_record(i, &rec);
        rec.applicationId = appIds[i];
        UA_Variant in;
        UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
        CHECK(UA_Client_call_async(reg, UA_NODEID_NUMERIC(gdsNs, UA_GDSID_DIRECTORY),
                                   UA_NODEID_NUMERIC(gdsNs,
                                                     UA_GDSID_DIRECTORY_UPDATEAPPLICATION),
                                   1, &in, on_update, NULL, NULL) == UA_STATUSCODE_GOOD);
    }
}

static void test_publish(const char *url, UA_Client *reg) {
    UA_Client *sec = signed_in(url, "sec", true);
    if(!CHECK(sec != NULL))
        return;
    UA_CreateSubscriptionRequest sr = UA_CreateSubscriptionRequest_default();
    sr.requestedPublishingInterval = 2000;
    UA_CreateSubscriptionResponse sub =
        UA_Client_Subscriptions_create(sec, sr, NULL, NULL, NULL);
    event_filter f;
    make_filter(&f);
    UA_MonitoredItemCreateRequest item;
    UA_MonitoredItemCreateRequest_init(&item);
    item.itemToMonitor.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    item.itemToMonitor.attributeId = UA_ATTRIBUTEID_EVENTNOTIFIER;
    item.monitoringMode = UA_MONITORINGMODE_REPORTING;
    item.requestedParameters.queueSize = 100;
    item.requestedParameters.discardOldest = true;
    UA_ExtensionObject_setValueNoDelete(&item.requestedParameters.filter, &f.filter,
                                        &UA_TYPES[UA_TYPES_EVENTFILTER]);
    UA_MonitoredItemCreateResult mr = UA_Client_MonitoredItems_createEvent(
        sec, sub.subscriptionId, UA_TIMESTAMPSTORETURN_BOTH, item, NULL, on_event, NULL);
    CHECK(mr.statusCode == UA_STATUSCODE_GOOD);
    (void)UA_Client_run_iterate(sec, 100);
    update_apps(reg);
    for(int i = 0; i < 600 && (delivered < APPS || answered < APPS); i++) {
        (void)UA_Client_run_iterate(reg, 10);
        (void)UA_Client_run_iterate(sec, 100);
    }
    CHECK_EQ_INT(answered, APPS);
    CHECK_EQ_INT(delivered, APPS);
    /* the connection is still good */
    UA_Variant v;
    UA_Variant_init(&v);
    CHECK(UA_Client_readValueAttribute(sec, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVICELEVEL),
                                       &v) == UA_STATUSCODE_GOOD);
    UA_Variant_clear(&v);
    UA_MonitoredItemCreateResult_clear(&mr);
    UA_CreateSubscriptionResponse_clear(&sub);
    drop(sec);
}

/* The record of the largest size that the store takes */
static void test_largest_record(UA_Client *reg) {
    static char uri[] = "urn:opengds:test:msg:largest";
    static char url[32][GDS_MAX_STRING + 1], name[31][LONG_TEXT + 1];
    static UA_String urls[32];
    static UA_LocalizedText names[31];
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    for(size_t i = 0; i < 32; i++) {
        long_text(url[i], "opc.tcp://largest.invalid:4840/", GDS_MAX_STRING);
        urls[i] = UA_STRING(url[i]);
    }
    for(size_t i = 0; i < 31; i++) {
        long_text(name[i], "n", LONG_TEXT);
        names[i] = UA_LOCALIZEDTEXT("en", name[i]);
    }
    rec.applicationUri = UA_STRING(uri);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.applicationNames = names;
    rec.applicationNamesSize = 31;
    rec.discoveryUrls = urls;
    rec.discoveryUrlsSize = 32;
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    CHECK(UA_calcSizeBinary(&rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE], NULL) >
          GDS_MAX_RECORD_SIZE - 8192);
    CHECK(directory(reg, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1, &out, &outN) ==
          UA_STATUSCODE_GOOD);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    out = NULL;
    outN = 0;
    UA_Variant_setScalar(&in, &rec.applicationUri, &UA_TYPES[UA_TYPES_STRING]);
    CHECK(directory(reg, UA_GDSID_DIRECTORY_FINDAPPLICATIONS, &in, 1, &out, &outN) ==
          UA_STATUSCODE_GOOD);
    CHECK(outN == 1 && out[0].arrayLength == 1 &&
          answer_size(out, outN) <= GDS_MAX_PAGE_BYTES);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
}

/* ---- the GDS's TrustList and rejected list ---- */

#define TL_NODE(m) UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST##m
#define LARGE_CERTS 80
#define REJECTED 100

static UA_StatusCode tl_call(UA_Client *c, UA_UInt32 method, UA_Variant *in, size_t n,
                             UA_Variant **out, size_t *outN) {
    return UA_Client_call(c, UA_NODEID_NUMERIC(gdsNs, TL_NODE()),
                          UA_NODEID_NUMERIC(0, method), n, in, outN, out);
}

/* Certificates of about 14 KiB, so that the TrustList is above 1 MiB */
static void fill_trust_list(UA_Client *sec) {
    for(unsigned i = 0; i < LARGE_CERTS; i++) {
        UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
        char uri[64];
        (void)snprintf(uri, sizeof(uri), "URI:urn:opengds:test:msg:trusted-%u", i);
        CHECK(make_cert(uri, 66, &cert, &key));
        UA_Boolean trusted = true;
        UA_Variant in[2];
        UA_Variant_setScalar(&in[0], &cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
        UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
        UA_Variant *out = NULL;
        size_t outN = 0;
        CHECK(UA_Client_call(sec, UA_NODEID_NUMERIC(gdsNs, TL_NODE()),
                             UA_NODEID_NUMERIC(gdsNs, TL_NODE(_ADDCERTIFICATE)), 2, in, &outN,
                             &out) == UA_STATUSCODE_GOOD);
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        UA_ByteString_clear(&cert);
        UA_ByteString_clear(&key);
    }
}

/* Reads the TrustList asking for `ask` bytes each time: the largest answer,
 * the bytes of all, and in whole (if given) the file itself */
static void read_blocks(UA_Client *c, UA_Int32 ask, size_t *largest, size_t *total,
                        size_t *first, UA_ByteString *whole) {
    *largest = *total = *first = 0;
    UA_UInt32 handle = 0;
    UA_Byte mode = 1;
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], &mode, &UA_TYPES[UA_TYPES_BYTE]);
    if(!CHECK(tl_call(c, UA_NS0ID_FILETYPE_OPEN, in, 1, &out, &outN) == UA_STATUSCODE_GOOD &&
              outN == 1))
        return;
    handle = *(UA_UInt32 *)out[0].data;
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    for(int i = 0; i < 100; i++) {
        out = NULL;
        outN = 0;
        UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
        UA_Variant_setScalar(&in[1], &ask, &UA_TYPES[UA_TYPES_INT32]);
        if(!CHECK(tl_call(c, UA_NS0ID_FILETYPE_READ, in, 2, &out, &outN) ==
                      UA_STATUSCODE_GOOD &&
                  outN == 1))
            break;
        const size_t n = ((const UA_ByteString *)out[0].data)->length;
        if(whole && n) {
            uint8_t *more = UA_realloc(whole->data, whole->length + n);
            if(CHECK(more != NULL)) {
                memcpy(more + whole->length, ((const UA_ByteString *)out[0].data)->data, n);
                whole->data = more;
                whole->length += n;
            }
        }
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        if(i == 0)
            *first = n;
        *largest = n > *largest ? n : *largest;
        *total += n;
        if(n == 0)
            break;
    }
    out = NULL;
    outN = 0;
    UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
    CHECK(tl_call(c, UA_NS0ID_FILETYPE_CLOSE, in, 1, &out, &outN) == UA_STATUSCODE_GOOD);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
}

/* The rejected list of the user certificates, filled with more than a message
 * holds: the newest that fit are returned */
static void test_rejected(gds_server *s, UA_Client *sec) {
    UA_CertificateGroup *g = &UA_Server_getConfig(gds_server_ua(s))->sessionPKI;
    static UA_ByteString last;
    size_t made = 0;
    for(unsigned i = 0; i < REJECTED; i++) {
        UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
        char uri[64];
        (void)snprintf(uri, sizeof(uri), "URI:urn:opengds:test:msg:stranger-%u", i);
        if(make_cert(uri, 66, &cert, &key) &&
           g->verifyCertificate(g, &cert) != UA_STATUSCODE_GOOD)
            made += cert.length;
        UA_ByteString_clear(&last);
        last = cert;
        UA_ByteString_clear(&key);
    }
    CHECK(made > (size_t)GDS_MSG_MAX_SIZE);
    UA_Variant *out = NULL;
    size_t outN = 0;
    CHECK(UA_Client_call(sec, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION),
                         UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST), 0,
                         NULL, &outN, &out) == UA_STATUSCODE_GOOD);
    if(CHECK(outN == 1 && out[0].arrayLength > 10 && out[0].arrayLength < REJECTED)) {
        CHECK(answer_size(out, outN) <= GDS_MAX_PAGE_BYTES);
        const UA_ByteString *a = out[0].data;
        CHECK(UA_ByteString_equal(&a[out[0].arrayLength - 1], &last));
    }
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_ByteString_clear(&last);
}

/* ---- servers ---- */

static bool load_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], line[1024];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(line, sizeof(line),
                     "sec SecurityAdmin,CertificateAuthorityAdmin %s\nreg DiscoveryAdmin %s\n",
                     cred, cred);
    return CHECK(n > 0 && (size_t)n < sizeof(line)) &&
           CHECK(gds_file_write_atomic(path, line, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

typedef struct {
    gds_ca *ca;
    gds_store *store;
    gds_users users;
    char pki[1024];
} fixture;

static gds_server *new_server(const fixture *f, UA_UInt16 port) {
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS message limits test";
    cfg.ownCert = (gds_buf){serverCert.data, serverCert.length};
    cfg.ownKey = (gds_buf){serverKey.data, serverKey.length};
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &f->users;
    cfg.userPkiDir = f->pki;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    return CHECK(gds_server_new(&cfg, &s) == GDS_OK) ? s : NULL;
}

static void serve_main(const fixture *f, UA_UInt16 port) {
    gds_server *s = new_server(f, port);
    pthread_t loop;
    if(!s || !start(gds_server_ua(s), &loop)) {
        gds_server_delete(s);
        return;
    }
    size_t at = 0;
    const UA_String gds = UA_STRING_STATIC("http://opcfoundation.org/UA/GDS/");
    CHECK(UA_Server_getNamespaceByName(gds_server_ua(s), gds, &at) == UA_STATUSCODE_GOOD);
    gdsNs = (UA_UInt16)at;
    char url[64];
    (void)url_of(url, sizeof(url), port);
    test_raw(port);
    test_large_request(url);
    UA_Client *reg = signed_in(url, "reg", false);
    UA_Client *sec = signed_in(url, "sec", false);
    if(CHECK(reg && sec)) {
        register_apps(reg);
        test_query_applications(reg);
        test_query_servers(reg);
        test_history(sec, false);
        test_history(sec, true);
        test_publish(url, reg);
        test_largest_record(reg);
        fill_trust_list(sec);
        size_t largest = 0, total = 0, first = 0;
        UA_ByteString cut = UA_BYTESTRING_NULL, parts = UA_BYTESTRING_NULL;
        read_blocks(sec, INT32_MAX, &largest, &total, &first, &cut);
        CHECK_EQ_INT(first, GDS_MAX_PAGE_BYTES);
        CHECK_EQ_INT(largest, GDS_MAX_PAGE_BYTES);
        CHECK(total > GDS_MAX_PAGE_BYTES && cut.length == total);
        /* the same file in blocks that nothing cuts */
        read_blocks(sec, 65536, &largest, &total, &first, &parts);
        CHECK(UA_ByteString_equal(&cut, &parts));
        UA_ByteString_clear(&cut);
        UA_ByteString_clear(&parts);
        test_rejected(s, sec);
    }
    drop(reg);
    drop(sec);
    stop(gds_server_ua(s), loop);
    gds_server_delete(s);
}

/* A program that embeds the server and sets a smaller limit */
static void serve_smaller(const fixture *f, UA_UInt16 port) {
    gds_server *s = new_server(f, port);
    if(!s)
        return;
    UA_Server_getConfig(gds_server_ua(s))->tcpMaxMsgSize = 131072;
    pthread_t loop;
    char url[64];
    (void)url_of(url, sizeof(url), port);
    if(start(gds_server_ua(s), &loop)) {
        UA_Client *sec = signed_in(url, "sec", false);
        if(CHECK(sec != NULL)) {
            size_t largest = 0, total = 0, first = 0;
            read_blocks(sec, 1048576, &largest, &total, &first, NULL);
            CHECK_EQ_INT(first, 104856);
            CHECK_EQ_INT(largest, 104856);
            CHECK(total > 200000);
        }
        drop(sec);
        stop(gds_server_ua(s), loop);
    }
    gds_server_delete(s);
}

/* ---- an OpenGDS client against a server that answers with more ---- */

static bool add_bytes(UA_Server *ua, const char *name, size_t n) {
    UA_ByteString b = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&b, n) != UA_STATUSCODE_GOOD)
        return false;
    memset(b.data, 'x', n);
    UA_VariableAttributes a = UA_VariableAttributes_default;
    UA_Variant_setScalar(&a.value, &b, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_StatusCode r = UA_Server_addVariableNode(
        ua, UA_NODEID_STRING(1, (char *)(uintptr_t)name),
        UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER), UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT),
        UA_QUALIFIEDNAME(1, (char *)(uintptr_t)name),
        UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE), a, NULL, NULL);
    UA_ByteString_clear(&b);
    return r == UA_STATUSCODE_GOOD;
}

static UA_StatusCode read_bytes(UA_Client *c, const char *name) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r =
        UA_Client_readValueAttribute(c, UA_NODEID_STRING(1, (char *)(uintptr_t)name), &v);
    UA_Variant_clear(&v);
    return r;
}

/* A folder with n variables */
static bool add_folder(UA_Server *ua, UA_UInt32 id, char *name, UA_UInt32 n) {
    UA_ObjectAttributes o = UA_ObjectAttributes_default;
    const UA_NodeId folder = UA_NODEID_NUMERIC(1, id);
    if(UA_Server_addObjectNode(ua, folder, UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER),
                               UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES), UA_QUALIFIEDNAME(1, name),
                               UA_NODEID_NUMERIC(0, UA_NS0ID_FOLDERTYPE), o, NULL,
                               NULL) != UA_STATUSCODE_GOOD)
        return false;
    for(UA_UInt32 i = 0; i < n; i++) {
        UA_VariableAttributes a = UA_VariableAttributes_default;
        char child[16];
        (void)snprintf(child, sizeof(child), "v%u", (unsigned)i);
        if(UA_Server_addVariableNode(ua, UA_NODEID_NUMERIC(1, 0), folder,
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT),
                                     UA_QUALIFIEDNAME(1, child),
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE), a, NULL,
                                     NULL) != UA_STATUSCODE_GOOD)
            return false;
    }
    return true;
}

static UA_BrowseDescription folder_of(UA_UInt32 id) {
    UA_BrowseDescription d;
    UA_BrowseDescription_init(&d);
    d.nodeId = UA_NODEID_NUMERIC(1, id);
    d.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    d.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    d.resultMask = UA_BROWSERESULTMASK_BROWSENAME;
    return d;
}

static UA_StatusCode browse_folder(UA_Client *c, UA_UInt32 id, size_t *n) {
    const UA_BrowseDescription d = folder_of(id);
    UA_BrowseResult out;
    const UA_StatusCode r = gdsc_browse_all(c, &d, &out);
    *n = out.referencesSize;
    UA_BrowseResult_clear(&out);
    return r;
}

/* gdsc_browse_all: all parts, and no continuation point left behind when there
 * are more references than it takes */
static void test_browse_all(UA_Client *c) {
    size_t n = 0;
    CHECK(browse_folder(c, 5001, &n) == UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(n, 1200);
    /* a continuation point of the caller's own, held over what follows: a
     * full Session of the library gives up its oldest one for a new one */
    UA_BrowseDescription d = folder_of(5001);
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.requestedMaxReferencesPerNode = 100;
    req.nodesToBrowse = &d;
    req.nodesToBrowseSize = 1;
    UA_BrowseResponse held = UA_Client_Service_browse(c, req);
    if(!CHECK(held.resultsSize == 1 && held.results[0].continuationPoint.length > 0)) {
        UA_BrowseResponse_clear(&held);
        return;
    }
    /* more often than a Session holds continuation points (32 in the library,
     * UA_MAXCONTINUATIONPOINTS) */
    UA_StatusCode r = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
    for(int i = 0; i < 40 && r == UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED; i++)
        r = browse_folder(c, 5002, &n);
    CHECK_EQ_INT(r, UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED);
    CHECK(browse_folder(c, 5001, &n) == UA_STATUSCODE_GOOD);
    UA_BrowseNextRequest next;
    UA_BrowseNextRequest_init(&next);
    next.continuationPoints = &held.results[0].continuationPoint;
    next.continuationPointsSize = 1;
    UA_BrowseNextResponse more = UA_Client_Service_browseNext(c, next);
    CHECK(more.resultsSize == 1 && more.results[0].statusCode == UA_STATUSCODE_GOOD);
    UA_BrowseNextResponse_clear(&more);
    UA_BrowseResponse_clear(&held);
}

static void test_client_limit(UA_UInt16 port) {
    UA_ServerConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    if(!CHECK(UA_ServerConfig_setMinimal(&cfg, port, NULL) == UA_STATUSCODE_GOOD))
        return;
    UA_Server *ua = UA_Server_newWithConfig(&cfg);
    pthread_t loop;
    if(!CHECK(ua != NULL) || !CHECK(add_bytes(ua, "one", 1u << 20)) ||
       !CHECK(add_bytes(ua, "two", 2u << 20)) ||
       !CHECK(add_folder(ua, 5001, "parts", 1200)) ||
       !CHECK(add_folder(ua, 5002, "many", 12000)) || !start(ua, &loop)) {
        UA_Server_delete(ua);
        return;
    }
    char url[64];
    (void)url_of(url, sizeof(url), port);
    UA_Client *c = plain_client(true);
    if(CHECK(c && UA_Client_connect(c, url) == UA_STATUSCODE_GOOD)) {
        CHECK(read_bytes(c, "one") == UA_STATUSCODE_GOOD);
        CHECK(read_bytes(c, "two") == UA_STATUSCODE_BADSECURECHANNELCLOSED);
        CHECK(read_bytes(c, "one") == UA_STATUSCODE_GOOD);
        test_browse_all(c);
    }
    drop(c);
    stop(ua, loop);
    (void)UA_Server_delete(ua);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    static fixture f;
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    CHECK(gds_path(f.pki, sizeof(f.pki), "%s/user-pki", argv[1]) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "msg-limits-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    if(!CHECK(gds_ca_openssl_open(&cc, &f.ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &f.store) == GDS_OK) ||
       !CHECK(make_cert("URI:" TEST_URI, 0, &serverCert, &serverKey)) ||
       !CHECK(make_cert("URI:" CLIENT_URI, 0, &clientCert, &clientKey)) ||
       !load_users(argv[1], &f.users))
        return CHECK_DONE();
    const UA_UInt16 port = (UA_UInt16)(4600 + getpid() % 100);
    const UA_UInt16 other = (UA_UInt16)(4700 + getpid() % 100);
    serve_main(&f, port);
    serve_smaller(&f, other);
    test_client_limit(other);
    UA_ByteString_clear(&serverCert);
    UA_ByteString_clear(&serverKey);
    UA_ByteString_clear(&clientCert);
    UA_ByteString_clear(&clientKey);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
