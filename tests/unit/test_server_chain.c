/* OpenGDS unit test: the GDS sends its CA certificate after its own in the
 * OpenSecureChannel answer only (OPC 10000-6 §6.7.2.3), and libgdsclient reads
 * it there (gdsc_fetch_server_chain):
 *   - which certificates are sent: the helper that finds the first DER
 *     certificate and the one that builds the chain, with certificates made at
 *     run time; what gds_server_new refuses
 *   - against a server with a CA-issued certificate, configured with and
 *     without its CA: GetEndpoints shows the certificate alone, the fetch
 *     returns both, and a client that trusts the certificate alone needs the
 *     CA as an issuer
 *   - through a relay that reads and changes the server's answers: where the
 *     CA certificate travels, and that a changed answer is refused
 * Usage: test_server_chain <dir>
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client/gdsc_session.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "common/der_first.h"
#include "common/ids.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI   "urn:opengds:test:server-chain"
#define CLIENT_URI "urn:opengds:test:server-chain:client"
#define POLICY(n)  "http://opcfoundation.org/UA/SecurityPolicy#" n

typedef struct {
    gds_buf cert, key;
} pair;

typedef struct {
    gds_store *store;
    gds_ca *ca;
    gds_buf caCert, caCrl;
    pair gds, app;
    UA_UInt16 port;
    char url[64];
} fixture;

static bool same(const gds_buf *a, const uint8_t *d, size_t len) {
    return a->len == len && len && memcmp(a->data, d, len) == 0;
}

/* a followed by b */
static bool joined(const gds_buf *all, const gds_buf *a, const gds_buf *b) {
    return all->len == a->len + b->len && memcmp(all->data, a->data, a->len) == 0 &&
           memcmp(all->data + a->len, b->data, b->len) == 0;
}

/* ---- certificates made here ---- */

typedef struct {
    X509 *x;
    EVP_PKEY *key;
    gds_buf der;
} made;

static void made_free(made *m) {
    X509_free(m->x);
    EVP_PKEY_free(m->key);
    gds_buf_free(&m->der);
    memset(m, 0, sizeof(*m));
}

static bool add_ext(X509 *x, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    bool ok = e && X509_add_ext(x, e, -1) == 1;
    X509_EXTENSION_free(e);
    return ok;
}

/* A certificate with a comment of commentLen bytes, self-signed for issuer NULL */
static bool make(made *m, const char *cn, const made *issuer, bool ca, size_t commentLen) {
    static char comment[4096];
    static long serial = 1;
    unsigned char *der = NULL;
    m->key = EVP_RSA_gen(2048);
    m->x = X509_new();
    if(!m->key || !m->x || commentLen >= sizeof(comment))
        return false;
    memset(comment, 'x', commentLen);
    comment[commentLen] = '\0';
    X509 *up = issuer ? issuer->x : m->x;
    X509_NAME *name = X509_get_subject_name(m->x);
    bool ok = X509_set_version(m->x, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(m->x), serial++) == 1 &&
              X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1,
                                         -1, 0) == 1 &&
              X509_set_issuer_name(m->x, X509_get_subject_name(up)) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(m->x), -3600) &&
              X509_gmtime_adj(X509_getm_notAfter(m->x), 86400) &&
              X509_set_pubkey(m->x, m->key) == 1 &&
              add_ext(m->x, up, NID_basic_constraints, ca ? "critical,CA:TRUE" : "CA:FALSE") &&
              add_ext(m->x, up, NID_subject_key_identifier, "hash") &&
              (!commentLen || add_ext(m->x, up, NID_netscape_comment, comment)) &&
              X509_sign(m->x, issuer ? issuer->key : m->key, EVP_sha256()) > 0;
    int n = ok ? i2d_X509(m->x, &der) : -1;
    ok = n > 0 && gds_buf_dup(der, (size_t)n, &m->der) == GDS_OK;
    OPENSSL_free(der);
    return ok;
}

/* A CA with the name and the subject key identifier of `real`, and a key of
 * its own */
static bool make_twin(made *m, const char *cn, const made *issuer, const made *real) {
    unsigned char *der = NULL;
    if(!make(m, cn, issuer, true, 0))
        return false;
    const int mine = X509_get_ext_by_NID(m->x, NID_subject_key_identifier, -1);
    const int theirs = X509_get_ext_by_NID(real->x, NID_subject_key_identifier, -1);
    if(mine < 0 || theirs < 0)
        return false;
    X509_EXTENSION_free(X509_delete_ext(m->x, mine));
    bool ok = X509_add_ext(m->x, X509_get_ext(real->x, theirs), -1) == 1 &&
              X509_sign(m->x, issuer->key, EVP_sha256()) > 0;
    const int n = ok ? i2d_X509(m->x, &der) : -1;
    gds_buf_free(&m->der);
    ok = n > 0 && gds_buf_dup(der, (size_t)n, &m->der) == GDS_OK;
    OPENSSL_free(der);
    return ok;
}

static void test_der_first(const made *m) {
    const size_t n = m->der.len;
    CHECK_EQ_INT(gds_der_first_len(m->der.data, n), n);
    CHECK_EQ_INT(gds_der_first_len(m->der.data, n + 100), n); /* more may follow */
    CHECK_EQ_INT(gds_der_first_len(m->der.data, n - 1), 0);
    static uint8_t big[GDS_MAX_CERT_SIZE + 8];
    const size_t body = GDS_MAX_CERT_SIZE + 1 - 4;
    big[0] = 0x30;
    big[1] = 0x82;
    big[2] = (uint8_t)(body >> 8);
    big[3] = (uint8_t)body;
    CHECK_EQ_INT(gds_der_first_len(big, sizeof(big)), 0);
    static const uint8_t indefinite[] = {0x30, 0x80, 0x00, 0x00};
    CHECK_EQ_INT(gds_der_first_len(indefinite, sizeof(indefinite)), 0);
}

static gds_status issuers_of(const made *leaf, const made *const *extra, size_t nExtra,
                             size_t trail, const made *ca, gds_buf *out, bool *complete) {
    static uint8_t junk[] = {1, 2, 3};
    gds_buf all = {0};
    bool ok = true;
    for(size_t i = 0; i < nExtra; i++)
        ok = ok && gds_buf_append(&all, extra[i]->der.data, extra[i]->der.len,
                                  GDS_MAX_CERT_SIZE * 2) == GDS_OK;
    ok = ok && gds_buf_append(&all, junk, trail, GDS_MAX_CERT_SIZE * 2) == GDS_OK;
    const gds_buf cas[1] = {ca ? ca->der : (gds_buf){0}};
    gds_status st = ok ? gds_own_issuers(&leaf->der, &all, cas, 1, out, complete) : GDS_ENOMEM;
    gds_buf_free(&all);
    return st;
}

static void test_own_issuers(void) {
    made self = {0}, root = {0}, sub = {0}, leaf = {0}, other = {0};
    made wideRoot = {0}, wideSub = {0}, wideLeaf = {0}, twin = {0};
    if(!CHECK(make(&self, "self", NULL, false, 0) && make(&root, "root", NULL, true, 0) &&
              make(&sub, "sub", &root, true, 0) && make(&leaf, "leaf", &sub, false, 0) &&
              make(&other, "other", NULL, true, 0) && make(&wideRoot, "wroot", NULL, true, 3000) &&
              make(&wideSub, "wsub", &wideRoot, true, 3000) &&
              make(&wideLeaf, "wleaf", &wideSub, false, 0) &&
              make_twin(&twin, "sub", &root, &sub)))
        goto done;
    test_der_first(&leaf);
    gds_buf out = {0};
    bool complete = false;
    CHECK_EQ_INT(issuers_of(&self, NULL, 0, 0, &root, &out, &complete), GDS_OK);
    CHECK(out.len == 0 && complete);
    gds_buf_free(&out);
    const made *chain[] = {&sub, &root};
    CHECK_EQ_INT(issuers_of(&leaf, chain, 2, 0, NULL, &out, &complete), GDS_OK);
    CHECK(joined(&out, &sub.der, &root.der) && complete);
    gds_buf_free(&out);
    CHECK_EQ_INT(issuers_of(&leaf, NULL, 0, 0, &sub, &out, &complete), GDS_OK);
    CHECK(same(&out, sub.der.data, sub.der.len) && !complete);
    gds_buf_free(&out);
    /* the root does not fit any more: the sub CA alone, and no error */
    const made *wide[] = {&wideSub, &wideRoot};
    CHECK(wideLeaf.der.len + wideSub.der.len <= GDS_MAX_SENT_CHAIN_BYTES &&
          wideLeaf.der.len + wideSub.der.len + wideRoot.der.len > GDS_MAX_SENT_CHAIN_BYTES);
    CHECK_EQ_INT(issuers_of(&wideLeaf, wide, 2, 0, NULL, &out, &complete), GDS_OK);
    CHECK(same(&out, wideSub.der.data, wideSub.der.len) && !complete);
    gds_buf_free(&out);
    /* what is not the leaf's chain */
    const made *stray[] = {&other};
    CHECK_EQ_INT(issuers_of(&leaf, stray, 1, 0, &sub, &out, &complete), GDS_EINVAL);
    /* only the signature tells it from the issuer */
    const made *posing[] = {&twin};
    CHECK_EQ_INT(issuers_of(&leaf, posing, 1, 0, NULL, &out, &complete), GDS_EINVAL);
    const made *eight[] = {&sub, &root, &sub, &root, &sub, &root, &sub, &root};
    CHECK_EQ_INT(issuers_of(&leaf, eight, 8, 0, NULL, &out, &complete), GDS_EINVAL);
    CHECK_EQ_INT(issuers_of(&leaf, chain, 2, 3, NULL, &out, &complete), GDS_EINVAL);
    CHECK(out.len == 0);
done:
    made_free(&self);
    made_free(&root);
    made_free(&sub);
    made_free(&leaf);
    made_free(&other);
    made_free(&wideRoot);
    made_free(&wideSub);
    made_free(&wideLeaf);
    made_free(&twin);
}

/* ---- the GDS's certificates, from its own CA ---- */

static bool insert_app(gds_store *st, const char *uri, UA_ApplicationType type, UA_Guid *id) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)uri);
    UA_String durl = UA_STRING("opc.tcp://127.0.0.1:4840");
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

/* A new key and its certificate from the CA for the record of app */
static bool issue(fixture *f, const UA_Guid *app, pair *out) {
    EVP_PKEY *key = EVP_RSA_gen(2048);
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
        ok = gds_ca_sign_csr(f->ca, &subj, &q.csr, &is) == GDS_OK &&
             gds_buf_dup(is.der.data, is.der.len, &out->cert) == GDS_OK &&
             gds_buf_dup(k, (size_t)kl, &out->key) == GDS_OK;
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

/* ---- the server ---- */

static UA_Boolean running;

static void *loop_main(void *arg) {
    CHECK(gds_server_run(arg, &running) == GDS_OK);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

static int tcp_connect(UA_UInt16 port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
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

static gds_server *new_server(fixture *f, const gds_buf *ownCert, gds_status want) {
    static gds_users users;
    gds_server_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = f->port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS server chain test";
    cfg.ownCert = *ownCert;
    cfg.ownKey = f->gds.key;
    cfg.store = f->store;
    cfg.ca = f->ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;
    gds_server *s = NULL;
    CHECK_EQ_INT(gds_server_new(&cfg, &s), want);
    return s;
}

/* What gds_server_new does not take */
static void test_refused(fixture *f) {
    made other = {0};
    BIO *b = BIO_new(BIO_s_mem());
    const unsigned char *p = f->gds.cert.data;
    X509 *x = d2i_X509(NULL, &p, (long)f->gds.cert.len);
    char *pem = NULL;
    long n = b && x && PEM_write_bio_X509(b, x) == 1 ? BIO_get_mem_data(b, &pem) : 0;
    if(CHECK(n > 0)) {
        const gds_buf text = {(uint8_t *)pem, (size_t)n};
        CHECK(new_server(f, &text, GDS_EINVAL) == NULL);
    }
    gds_buf two = {0};
    if(CHECK(make(&other, "other", NULL, true, 0)) &&
       CHECK(gds_buf_append(&two, f->gds.cert.data, f->gds.cert.len, GDS_MAX_CERT_SIZE) ==
             GDS_OK) &&
       CHECK(gds_buf_append(&two, other.der.data, other.der.len, GDS_MAX_CERT_SIZE) == GDS_OK))
        CHECK(new_server(f, &two, GDS_EINVAL) == NULL);
    gds_buf_free(&two);
    made_free(&other);
    X509_free(x);
    BIO_free(b);
}

/* ---- the clients ---- */

static UA_StatusCode open_session(const fixture *f, const char *url, const gds_buf *trust,
                                  const gds_buf *issuers, const gds_buf *crl,
                                  gdsc_session **out) {
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = url;
    c.cert = &f->app.cert;
    c.key = &f->app.key;
    c.trust = trust;
    c.trustN = 1;
    c.issuers = issuers;
    c.issuerN = issuers ? 1 : 0;
    c.crls = crl;
    c.crlN = crl ? 1 : 0;
    c.hostCheck = GDSC_HOST_ENFORCE;
    c.timeoutMs = CLIENT_TIMEOUT_MS;
    return gdsc_session_open(&c, out);
}

/* The SignAndEncrypt endpoint of the Basic256Sha256 policy, and every
 * endpoint's certificate is cert alone */
static bool endpoint_of(const fixture *f, const gds_buf *cert, UA_EndpointDescription *out) {
    UA_Client *c = UA_Client_new();
    if(!c)
        return false;
    UA_Client_getConfig(c)->timeout = CLIENT_TIMEOUT_MS;
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    const UA_String policy = UA_STRING(POLICY("Basic256Sha256"));
    bool found = false;
    bool ok = UA_Client_getEndpoints(c, f->url, &n, &eps) == UA_STATUSCODE_GOOD && n == 4;
    for(size_t i = 0; ok && i < n; i++) {
        ok = same(cert, eps[i].serverCertificate.data, eps[i].serverCertificate.length);
        if(ok && !found && UA_String_equal(&eps[i].securityPolicyUri, &policy))
            found = UA_EndpointDescription_copy(&eps[i], out) == UA_STATUSCODE_GOOD;
    }
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
    return ok && found;
}

static UA_StatusCode find_applications(UA_Client *c) {
    UA_UInt16 ns = 0;
    UA_StatusCode r = UA_Client_getNamespaceIndex(
        c, UA_STRING("http://opcfoundation.org/UA/GDS/"), &ns);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_String uri = UA_STRING(TEST_URI);
    UA_Variant in;
    UA_Variant_setScalar(&in, &uri, &UA_TYPES[UA_TYPES_STRING]);
    size_t n = 0;
    UA_Variant *out = NULL;
    r = UA_Client_call(c, UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY),
                       UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_FINDAPPLICATIONS), 1, &in, &n,
                       &out);
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static void test_fetch_and_trust(fixture *f, const UA_EndpointDescription *ep) {
    gds_buf chain = {0};
    CHECK_EQ_INT(gdsc_fetch_server_chain(f->url, ep, &f->app.cert, &f->app.key,
                                         CLIENT_TIMEOUT_MS, &chain),
                 UA_STATUSCODE_GOOD);
    if(!CHECK(joined(&chain, &f->gds.cert, &f->caCert))) {
        gds_buf_free(&chain);
        return;
    }
    const gds_buf rest = {chain.data + f->gds.cert.len, chain.len - f->gds.cert.len};
    gdsc_session *s = NULL;
    CHECK_EQ_INT(open_session(f, f->url, &f->gds.cert, &rest, NULL, &s), UA_STATUSCODE_GOOD);
    if(s) {
        gds_buf seen = {0};
        CHECK(gdsc_session_server_cert(s, &seen) == GDS_OK &&
              same(&seen, f->gds.cert.data, f->gds.cert.len));
        gds_buf_free(&seen);
    }
    gdsc_session_close(s);
    s = NULL;
    CHECK_EQ_INT(open_session(f, f->url, &f->gds.cert, NULL, NULL, &s),
                 UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE);
    gdsc_session_close(s);
    s = NULL;
    CHECK_EQ_INT(open_session(f, f->url, &f->caCert, NULL, &f->caCrl, &s), UA_STATUSCODE_GOOD);
    gdsc_session_close(s);
    gds_buf_free(&chain);

    /* a policy this program does not have */
    UA_EndpointDescription ecc = *ep; /* borrows all but the policy */
    ecc.securityPolicyUri = UA_STRING(POLICY("ECC_nistP256"));
    gds_buf none = {0};
    CHECK_EQ_INT(gdsc_fetch_server_chain(f->url, &ecc, &f->app.cert, &f->app.key,
                                         CLIENT_TIMEOUT_MS, &none),
                 UA_STATUSCODE_BADSECURITYPOLICYREJECTED);
    CHECK(none.data == NULL && none.len == 0);
}

/* ---- the relay ---- */

#define KEPT 8
#define KEEP ((size_t)16 * 1024)
#define MESSAGE (64u * 1024u)

static struct {
    int listen;
    UA_UInt16 port, to;
    int stop[2];
    pthread_mutex_t lock;
    const gds_buf *change; /* the last byte of this, where it shows up */
    size_t changed;        /* messages changed */
    size_t n;              /* connections kept */
    size_t len[KEPT];
    uint8_t kept[KEPT][KEEP]; /* what the server sent first */
    uint8_t in[MESSAGE];      /* the server's message being read */
} relay;

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static bool send_all(int fd, const uint8_t *d, size_t len) {
    for(size_t off = 0; off < len;) {
        ssize_t n = send(fd, d + off, len - off, MSG_NOSIGNAL);
        if(n <= 0)
            return false;
        off += (size_t)n;
    }
    return true;
}

static void change(uint8_t *m, size_t len) {
    (void)pthread_mutex_lock(&relay.lock);
    const gds_buf *w = relay.change;
    for(size_t i = 0; w && len >= w->len && i <= len - w->len; i++) {
        if(memcmp(m + i, w->data, w->len) == 0) {
            m[i + w->len - 1] ^= 1;
            relay.changed++;
            break;
        }
    }
    (void)pthread_mutex_unlock(&relay.lock);
}

/* The server's bytes, one whole message at a time */
static bool from_server(int server, int client, size_t *have, size_t slot) {
    ssize_t n = recv(server, relay.in + *have, sizeof(relay.in) - *have, 0);
    if(n <= 0)
        return false;
    if(slot < KEPT) {
        (void)pthread_mutex_lock(&relay.lock);
        const size_t room = KEEP - relay.len[slot];
        const size_t take = (size_t)n < room ? (size_t)n : room;
        memcpy(relay.kept[slot] + relay.len[slot], relay.in + *have, take);
        relay.len[slot] += take;
        (void)pthread_mutex_unlock(&relay.lock);
    }
    *have += (size_t)n;
    while(*have >= 8) {
        const size_t size = get32(relay.in + 4);
        if(size < 8 || size > sizeof(relay.in))
            return false;
        if(size > *have)
            break;
        if(memcmp(relay.in, "OPN", 3) == 0)
            change(relay.in, size);
        if(!send_all(client, relay.in, size))
            return false;
        memmove(relay.in, relay.in + size, *have - size);
        *have -= size;
    }
    return true;
}

static bool from_client(int client, int server) {
    uint8_t b[4096];
    ssize_t n = recv(client, b, sizeof(b), 0);
    return n > 0 && send_all(server, b, (size_t)n);
}

static void carry(int client, size_t slot) {
    int server = tcp_connect(relay.to);
    size_t have = 0;
    struct pollfd p[3] = {{relay.stop[0], POLLIN, 0}, {client, POLLIN, 0}, {server, POLLIN, 0}};
    while(server >= 0 && poll(p, 3, -1) > 0 && !p[0].revents) {
        if(p[1].revents && !from_client(client, server))
            break;
        if(p[2].revents && !from_server(server, client, &have, slot))
            break;
    }
    if(server >= 0)
        (void)close(server);
}

static void *relay_main(void *arg) {
    (void)arg;
    struct pollfd p[2] = {{relay.stop[0], POLLIN, 0}, {relay.listen, POLLIN, 0}};
    while(poll(p, 2, -1) > 0 && !p[0].revents) {
        int client = accept(relay.listen, NULL, NULL);
        if(client < 0)
            break;
        (void)pthread_mutex_lock(&relay.lock);
        const size_t slot = relay.n < KEPT ? relay.n++ : KEPT;
        (void)pthread_mutex_unlock(&relay.lock);
        carry(client, slot);
        (void)close(client);
    }
    return NULL;
}

/* A listening socket on a port the system chooses */
static int listener(UA_UInt16 *port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd >= 0 && (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0 ||
                   getsockname(fd, (struct sockaddr *)&a, &len) != 0)) {
        (void)close(fd);
        return -1;
    }
    *port = ntohs(a.sin_port);
    return fd;
}

/* The asymmetric header follows the 12 bytes of the message header: the
 * policy URI and the SenderCertificate, each with its length. Counts the OPN
 * messages of a policy other than None; *whole: those that hold want */
static size_t encrypted_opens(const gds_buf *want, size_t *whole) {
    size_t found = 0;
    *whole = 0;
    for(size_t c = 0; c < relay.n; c++) {
        const uint8_t *d = relay.kept[c];
        size_t at = 0;
        while(relay.len[c] - at >= 8) {
            const size_t size = get32(d + at + 4);
            if(size < 8 || size > relay.len[c] - at)
                break;
            const uint8_t *m = d + at;
            at += size;
            if(memcmp(m, "OPN", 3) != 0 || size < 20)
                continue;
            const size_t uri = get32(m + 12);
            if(uri < 5 || uri > size - 20 || memcmp(m + 16 + uri - 5, "#None", 5) == 0)
                continue;
            const size_t n = get32(m + 16 + uri);
            found++;
            if(n <= size - 20 - uri && same(want, m + 20 + uri, n))
                (*whole)++;
        }
    }
    return found;
}

static void test_relay(fixture *f, const UA_EndpointDescription *ep) {
    pthread_t t;
    relay.to = f->port;
    relay.listen = listener(&relay.port);
    (void)pthread_mutex_init(&relay.lock, NULL);
    if(!CHECK(relay.listen >= 0 && pipe(relay.stop) == 0 &&
              pthread_create(&t, NULL, relay_main, NULL) == 0))
        return;
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)relay.port);

    /* (a) the CA certificate follows the server's in every encrypted
     * channel's answer (the library opens one more before the session's) */
    gds_buf want = {0};
    if(!CHECK(gds_buf_append(&want, f->gds.cert.data, f->gds.cert.len, GDS_MAX_CERT_SIZE) ==
                  GDS_OK &&
              gds_buf_append(&want, f->caCert.data, f->caCert.len, GDS_MAX_CERT_SIZE) == GDS_OK))
        return;
    gdsc_session *s = NULL;
    CHECK_EQ_INT(open_session(f, url, &f->caCert, NULL, &f->caCrl, &s), UA_STATUSCODE_GOOD);
    if(s)
        CHECK_EQ_INT(find_applications(gdsc_session_client(s)), UA_STATUSCODE_GOOD);
    gdsc_session_close(s);
    (void)pthread_mutex_lock(&relay.lock);
    size_t whole = 0;
    const size_t opens = encrypted_opens(&want, &whole);
    CHECK(opens > 0);
    CHECK_EQ_INT(whole, opens);
    (void)pthread_mutex_unlock(&relay.lock);
    gds_buf through = {0};
    CHECK_EQ_INT(gdsc_fetch_server_chain(url, ep, &f->app.cert, &f->app.key, CLIENT_TIMEOUT_MS,
                                         &through),
                 UA_STATUSCODE_GOOD);
    CHECK(same(&want, through.data, through.len));
    gds_buf_free(&through);
    gds_buf_free(&want);

    /* (b), (c) one byte of the server's certificate or of the CA's changed:
     * the answer's signature covers both */
    const gds_buf *parts[] = {&f->gds.cert, &f->caCert};
    for(size_t i = 0; i < 2; i++) {
        (void)pthread_mutex_lock(&relay.lock);
        relay.change = parts[i];
        relay.changed = 0;
        relay.n = 0;
        memset(relay.len, 0, sizeof(relay.len));
        (void)pthread_mutex_unlock(&relay.lock);
        gds_buf out = {0};
        CHECK(gdsc_fetch_server_chain(url, ep, &f->app.cert, &f->app.key, CLIENT_TIMEOUT_MS,
                                      &out) != UA_STATUSCODE_GOOD);
        CHECK(out.data == NULL && out.len == 0);
        (void)pthread_mutex_lock(&relay.lock);
        CHECK_EQ_INT(relay.n, 1);
        CHECK_EQ_INT(relay.changed, 1);
        (void)pthread_mutex_unlock(&relay.lock);
    }

    /* (d) a server that takes the connection and says nothing */
    UA_UInt16 quietPort = 0;
    int quiet = listener(&quietPort);
    if(CHECK(quiet >= 0)) {
        (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)quietPort);
        gds_buf out = {0};
        const UA_DateTime before = UA_DateTime_nowMonotonic();
        UA_StatusCode r =
            gdsc_fetch_server_chain(url, ep, &f->app.cert, &f->app.key, 3000, &out);
        CHECK(r != UA_STATUSCODE_GOOD);
        CHECK(UA_DateTime_nowMonotonic() - before <= 5000 * UA_DATETIME_MSEC);
        CHECK(out.data == NULL && out.len == 0);
        (void)close(quiet);
    }
    CHECK(write(relay.stop[1], "s", 1) == 1);
    (void)pthread_join(t, NULL);
    (void)close(relay.listen);
    (void)close(relay.stop[0]);
    (void)close(relay.stop[1]);
}

/* The server configured with its certificate alone, then with its CA after
 * it: the CA certificate is sent once either way */
static void test_served(fixture *f, const gds_buf *ownCert, bool relayed) {
    gds_server *s = new_server(f, ownCert, GDS_OK);
    pthread_t loop;
    running = true;
    if(!s || !CHECK(pthread_create(&loop, NULL, loop_main, s) == 0)) {
        gds_server_delete(s);
        return;
    }
    CHECK(wait_listening(f->port));
    UA_EndpointDescription ep;
    UA_EndpointDescription_init(&ep);
    if(CHECK(endpoint_of(f, &f->gds.cert, &ep))) {
        test_fetch_and_trust(f, &ep);
        if(relayed)
            test_relay(f, &ep);
    }
    UA_EndpointDescription_clear(&ep);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(loop, NULL);
    gds_server_delete(s);
}

static bool make_pki(fixture *f) {
    UA_Guid gds, client;
    return gds_ca_get_ca_cert(f->ca, &f->caCert) == GDS_OK &&
           gds_ca_get_crl(f->ca, &f->caCrl) == GDS_OK &&
           insert_app(f->store, TEST_URI, UA_APPLICATIONTYPE_DISCOVERYSERVER, &gds) &&
           insert_app(f->store, CLIENT_URI, UA_APPLICATIONTYPE_CLIENT, &client) &&
           issue(f, &gds, &f->gds) && issue(f, &client, &f->app);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    test_own_issuers();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "server-chain-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    fixture f;
    memset(&f, 0, sizeof(f));
    f.port = (UA_UInt16)(6300 + getpid() % 100);
    (void)snprintf(f.url, sizeof(f.url), "opc.tcp://127.0.0.1:%u", (unsigned)f.port);
    if(CHECK(gds_ca_openssl_open(&cc, &f.ca) == GDS_OK) &&
       CHECK(gds_store_open(db, &f.store) == GDS_OK) && CHECK(make_pki(&f))) {
        test_refused(&f);
        test_served(&f, &f.gds.cert, true);
        gds_buf both = {0};
        if(CHECK(gds_buf_append(&both, f.gds.cert.data, f.gds.cert.len, GDS_MAX_CERT_SIZE) ==
                 GDS_OK) &&
           CHECK(gds_buf_append(&both, f.caCert.data, f.caCert.len, GDS_MAX_CERT_SIZE) == GDS_OK))
            test_served(&f, &both, false);
        gds_buf_free(&both);
    }
    gds_buf *all[] = {&f.caCert, &f.caCrl, &f.gds.cert, &f.gds.key, &f.app.cert, &f.app.key};
    for(size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        gds_buf_free(all[i]);
    gds_store_close(f.store);
    gds_ca_close(f.ca);
    return CHECK_DONE();
}
