/* OpenGDS unit test: when a certificate is due for renewal (common/renew.h),
 * and that the GDS's own certificate is renewed at start by that rule and when
 * the configuration changes, and what opengdsd says when the signer does not
 * answer in time.
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ca.h"
#include "ca_ipc.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "common/renew.h"
#include "own_cert.h"
#include "store.h"
#include "common/banned.h"

#define HOUR 3600LL
#define DAY 86400LL
#define T0 1800000000LL

static void test_rule(void) {
    static const struct {
        int64_t notBefore, notAfter;
        uint32_t lead;
        int64_t due;
    } t[] = {
        {T0, T0 + 365 * DAY, 30, T0 + 335 * DAY},
        {T0, T0 + 90 * DAY, 30, T0 + 60 * DAY}, /* both parts agree */
        {T0, T0 + 45 * DAY, 30, T0 + 30 * DAY}, /* two thirds from here down */
        {T0, T0 + 30 * DAY, 30, T0 + 20 * DAY},
        {T0, T0 + 7 * DAY, 30, T0 + 7 * DAY * 2 / 3},
        {T0, T0 + HOUR, 30, T0 + 2400},
        {T0, T0 + 1, 30, T0},
        {T0, T0 + 2, 30, T0 + 1},
        {T0, T0, 30, T0}, /* broken: at once */
        {T0, T0 - DAY, 30, T0},
        {T0, T0 + 365 * DAY, 3650, T0 + 365 * DAY * 2 / 3},
        {T0, T0 + 365 * DAY, 0, T0 + 365 * DAY},
        {T0, T0 + 365 * DAY, UINT32_MAX, T0 + 365 * DAY * 2 / 3},
        /* the whole range: the lifetime is 2^64 - 1 */
        {INT64_MIN, INT64_MAX, 0, INT64_MAX},
        {INT64_MIN, INT64_MAX, UINT32_MAX, INT64_MAX - (int64_t)UINT32_MAX * DAY},
        {INT64_MIN, INT64_MIN + 3, UINT32_MAX, INT64_MIN + 2},
        {INT64_MAX - 3, INT64_MAX, UINT32_MAX, INT64_MAX - 1},
        {INT64_MAX, INT64_MIN, 30, INT64_MAX},
    };
    for(size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if(!CHECK_EQ_INT(gds_renew_at(t[i].notBefore, t[i].notAfter, t[i].lead), t[i].due))
            fprintf(stderr, "  row %zu\n", i);
}

static const char *caKeyPath; /* of the test's CA */
static char caPassphrase[] = "renew-test-passphrase";

static EVP_PKEY *ca_key(void) {
    FILE *f = fopen(caKeyPath, "r");
    EVP_PKEY *k = f ? PEM_read_PrivateKey(f, NULL, NULL, caPassphrase) : NULL;
    if(f)
        (void)fclose(f);
    return k;
}

/* Replace data/own/cert.der by the same certificate of the same CA, valid from
 * now + from to now + to (seconds), and return it. */
static bool redate_own(const char *certPath, long long from, long long to, gds_buf *out) {
    gds_buf cert = {0};
    if(!CHECK(gds_file_read(certPath, 65536, &cert) == GDS_OK))
        return false;
    const unsigned char *pc = cert.data;
    X509 *x = d2i_X509(NULL, &pc, (long)cert.len);
    EVP_PKEY *k = ca_key();
    unsigned char *der = NULL;
    int n = -1;
    if(x && k && X509_gmtime_adj(X509_getm_notBefore(x), (long)from) &&
       X509_gmtime_adj(X509_getm_notAfter(x), (long)to) && X509_sign(x, k, EVP_sha256()) > 0)
        n = i2d_X509(x, &der);
    bool ok = CHECK(n > 0) && CHECK(gds_buf_dup(der, (size_t)n, out) == GDS_OK) &&
              CHECK(gds_file_write_atomic(certPath, out->data, out->len, 0644) == GDS_OK);
    OPENSSL_free(der);
    X509_free(x);
    EVP_PKEY_free(k);
    gds_buf_free(&cert);
    return ok;
}

/* The start of opengdsd with this certificate: is it renewed? */
static void start_with(const gdsd_own_params *p, gds_store *st, gds_ca *ca, const char *certPath,
                       long long from, long long to, bool renewed) {
    gds_buf had = {0}, cert = {0}, key = {0};
    if(redate_own(certPath, from, to, &had) &&
       CHECK(gdsd_own_cert(p, st, ca, &cert, &key, NULL) == GDS_OK) &&
       !CHECK((cert.len != had.len || memcmp(cert.data, had.data, cert.len) != 0) == renewed))
        fprintf(stderr, "  from %lld to %lld, lead %u\n", from, to, p->renewBeforeDays);
    gds_buf_free(&had);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
}

static bool names(const char *certPath, const char *host) {
    gds_buf cert = {0};
    const bool ok = gds_file_read(certPath, GDS_MAX_CERT_SIZE, &cert) == GDS_OK &&
                    gds_cert_names_host(cert.data, cert.len, host, false);
    gds_buf_free(&cert);
    return ok;
}

/* A data directory whose certificate names one host, started with more: a new
 * one long before it is due, which names them all (OPC 10000-4 §5.5.1) */
static void test_more_names(gdsd_own_params p, gds_store *st, gds_ca *ca,
                            const char *certPath) {
    p.renewBeforeDays = 0;
    /* only the loopback: both of its names */
    CHECK(names(certPath, "localhost") && names(certPath, "127.0.0.1"));
    CHECK(!names(certPath, "gds.example"));
    static const char more[2][GDS_MAX_HOST + 1] = {"gds.example", "192.0.2.7"};
    p.moreHosts = more;
    p.moreHostsN = 2;
    start_with(&p, st, ca, certPath, -HOUR, 365 * DAY, true);
    CHECK(names(certPath, "localhost") && names(certPath, "127.0.0.1") &&
          names(certPath, "gds.example") && names(certPath, "192.0.2.7"));
    start_with(&p, st, ca, certPath, -HOUR, 365 * DAY, false);
    p.moreHostsN = 0; /* a name less is no reason */
    start_with(&p, st, ca, certPath, -HOUR, 365 * DAY, false);
}

static bool same(const gds_buf *a, const gds_buf *b) {
    return a->len == b->len && a->len > 0 && memcmp(a->data, b->data, a->len) == 0;
}

/* ---- what the configuration changes ---- */

static const char *const otherUri = "carries another ApplicationUri than the configuration";
static const char *const formerName = "application_uri has changed. The record of the former";
static const char *const newOne = "opengdsd: the GDS has a new certificate. A client that";
static const char *const command = "gdsadm apps unregister";

static size_t times(const gds_buf *said, const char *line) {
    size_t n = 0;
    for(const char *at = (const char *)said->data; at && (at = strstr(at, line)); at++)
        n++;
    return n;
}

/* gdsd_own_cert; said: what went to stderr, a string */
static bool own_start(const char *dir, const gdsd_own_params *p, gds_store *st, gds_ca *ca,
                      gds_buf *cert, gds_buf *said) {
    char err[1100];
    gds_buf key = {0};
    gds_buf_free(cert);
    gds_buf_free(said);
    if(!CHECK(gds_path(err, sizeof(err), "%s/stderr", dir) == GDS_OK))
        return false;
    int fd = open(err, O_WRONLY | O_CREAT | O_TRUNC, 0600), was = dup(2);
    if(!CHECK(fd >= 0 && was >= 0 && dup2(fd, 2) == 2))
        return false;
    gds_status r = gdsd_own_cert(p, st, ca, cert, &key, NULL);
    CHECK(dup2(was, 2) == 2);
    (void)close(was);
    (void)close(fd);
    gds_buf_free_secret(&key);
    bool ok = CHECK(gds_file_read(err, 65536, said) == GDS_OK &&
                    gds_buf_append(said, "", 1, 65537) == GDS_OK);
    if(ok)
        fputs((const char *)said->data, stderr);
    return CHECK_EQ_INT(r, GDS_OK) && ok;
}

/* The parameters of a GDS with an empty data directory of its own */
static bool own_dir(const char *dir, const char *name, const char *uri, const char *host,
                    char data[1024], gdsd_own_params *p) {
    char path[1100];
    if(!CHECK(gds_path(data, 1024, "%s/%s", dir, name) == GDS_OK) ||
       !CHECK(gds_mkdirs(data, 0700) == GDS_OK) ||
       !CHECK(gds_path(path, sizeof(path), "%s/own/cert.der", data) == GDS_OK))
        return false;
    (void)unlink(path); /* of an earlier run */
    *p = (gdsd_own_params){data, uri,  "OpenGDS renew test", "urn:opengds:test",
                           host, 4840, 0,                    NULL,
                           0,    false};
    return true;
}

/* Is uri an entry of the certificate's subjectAltName? */
static bool carries(const gds_buf *cert, const char *uri) {
    const unsigned char *pc = cert->data;
    X509 *x = d2i_X509(NULL, &pc, (long)cert->len);
    GENERAL_NAMES *names = x ? X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL) : NULL;
    bool found = false;
    for(int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
        found = found || (g->type == GEN_URI &&
                          (size_t)ASN1_STRING_length(g->d.ia5) == strlen(uri) &&
                          memcmp(ASN1_STRING_get0_data(g->d.ia5), uri, strlen(uri)) == 0);
    }
    GENERAL_NAMES_free(names);
    X509_free(x);
    return found;
}

/* The record of uri has this one DiscoveryUrl; url NULL: there is a record */
static bool record_has(gds_store *st, const char *uri, const char *url) {
    UA_String u = UA_STRING((char *)(uintptr_t)uri);
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    bool ok = gds_store_app_find_uri(st, &u, 1, &found, &n) == GDS_OK && n == 1;
    if(ok && url) {
        const UA_String want = UA_STRING((char *)(uintptr_t)url);
        ok = found[0].discoveryUrlsSize == 1 && UA_String_equal(&found[0].discoveryUrls[0], &want);
    }
    UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    return ok;
}

static void test_changed_uri(const char *dir, gds_store *st, gds_ca *ca) {
    static const char a[] = "urn:opengds:test:name-a", b[] = "urn:opengds:test:name-b";
    char data[1024];
    gdsd_own_params p;
    gds_buf first = {0}, cert = {0}, said = {0};
    if(!own_dir(dir, "changed-uri", a, "gds.example", data, &p))
        return;
    if(own_start(data, &p, st, ca, &first, &said)) {
        CHECK(carries(&first, a));
        CHECK(!times(&said, otherUri) && !times(&said, formerName) && !times(&said, newOne));
    }
    p.applicationUri = b;
    if(own_start(data, &p, st, ca, &cert, &said)) {
        CHECK(!same(&cert, &first));
        CHECK(carries(&cert, b) && !carries(&cert, a));
        CHECK(record_has(st, a, NULL) && record_has(st, b, NULL));
        CHECK_EQ_INT(times(&said, otherUri), 1);
        CHECK_EQ_INT(times(&said, formerName), 1);
        CHECK_EQ_INT(times(&said, "name, urn:opengds:test:name-a, stays registered"), 1);
        CHECK_EQ_INT(times(&said, "gdsadm apps unregister 'urn:opengds:test:name-a' "
                                  "CONNECTION\n"), 1);
        CHECK_EQ_INT(times(&said, newOne), 1);
    }
    gds_buf_free(&first);
    if(CHECK(gds_buf_dup(cert.data, cert.len, &first) == GDS_OK) &&
       own_start(data, &p, st, ca, &cert, &said)) {
        CHECK(same(&cert, &first));
        CHECK(!times(&said, otherUri) && !times(&said, formerName) && !times(&said, newOne));
    }
    gds_buf_free(&first);
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

/* A CA that gives out its certificate and refuses to sign */
static gds_status refuse_csr(void *ctx, const gds_ca_subject *subj, const gds_buf *csrDer,
                             gds_ca_issued *out) {
    (void)ctx, (void)subj, (void)csrDer, (void)out;
    return GDS_ESTATE;
}
static gds_status real_ca_cert(void *ctx, gds_buf *out) {
    return gds_ca_get_ca_cert(ctx, out);
}
static gds_status real_crl(void *ctx, gds_buf *out) {
    return gds_ca_get_crl(ctx, out);
}
static void keep_ca(void *ctx) {
    (void)ctx;
}

/* Issuing fails after application_uri changed: nothing about the former
 * record, whose certificate stays in use. The start that can issue says it. */
static void test_issue_fails(const char *dir, gds_store *st, gds_ca *ca) {
    static const char a[] = "urn:opengds:test:fails-a", b[] = "urn:opengds:test:fails-b";
    static const gds_ca_backend refusing = {.abiVersion = GDS_CA_ABI_VERSION,
                                            .sign_csr = refuse_csr,
                                            .get_ca_cert = real_ca_cert,
                                            .get_crl = real_crl,
                                            .destroy = keep_ca};
    char data[1024];
    gdsd_own_params p;
    gds_buf first = {0}, cert = {0}, said = {0};
    gds_ca *noSign = NULL;
    if(own_dir(dir, "issue-fails", a, "gds.example", data, &p) &&
       CHECK(gds_ca_wrap(&refusing, ca, &noSign) == GDS_OK) &&
       own_start(data, &p, st, ca, &first, &said)) {
        p.applicationUri = b;
        if(own_start(data, &p, st, noSign, &cert, &said)) {
            CHECK(same(&cert, &first));
            CHECK_EQ_INT(times(&said, "going on with the present one"), 1);
            CHECK(!times(&said, formerName) && !times(&said, command) && !times(&said, newOne));
        }
        if(own_start(data, &p, st, ca, &cert, &said)) {
            CHECK(!same(&cert, &first));
            CHECK_EQ_INT(times(&said, formerName), 1);
            CHECK_EQ_INT(times(&said, command), 1);
            CHECK_EQ_INT(times(&said, newOne), 1);
        }
    }
    gds_ca_close(noSign);
    gds_buf_free(&first);
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

/* A former name in quotes for the shell; one with a quote: no command */
static void test_quoted_former(const char *dir, gds_store *st, gds_ca *ca) {
    static const struct {
        const char *dir, *former, *line;
        size_t commands;
    } t[] = {
        {"amp-uri", "urn:host:R&D:gds",
         "gdsadm apps unregister 'urn:host:R&D:gds' CONNECTION\n", 1},
        {"quote-uri", "urn:host:o'brien:gds",
         "name, urn:host:o'brien:gds, stays registered with its certificate.\n", 0},
    };
    for(size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char data[1024];
        gdsd_own_params p;
        gds_buf cert = {0}, said = {0};
        if(own_dir(dir, t[i].dir, t[i].former, "gds.example", data, &p) &&
           own_start(data, &p, st, ca, &cert, &said)) {
            p.applicationUri = t[i].commands ? "urn:opengds:test:after-amp"
                                             : "urn:opengds:test:after-quote";
            if(own_start(data, &p, st, ca, &cert, &said)) {
                CHECK_EQ_INT(times(&said, t[i].line), 1);
                CHECK_EQ_INT(times(&said, command), t[i].commands);
            }
        }
        gds_buf_free(&cert);
        gds_buf_free(&said);
    }
}

/* A former name that is no URI: the command names the record by its id */
static void test_no_uri_former(const char *dir, gds_store *st, gds_ca *ca) {
    char data[1024], line[256];
    gdsd_own_params p;
    gds_buf cert = {0}, said = {0};
    if(own_dir(dir, "no-uri", "mygds", "gds.example", data, &p) &&
       own_start(data, &p, st, ca, &cert, &said)) {
        p.applicationUri = "urn:opengds:test:after-mygds";
        if(own_start(data, &p, st, ca, &cert, &said)) {
            UA_String u = UA_STRING((char *)(uintptr_t)"mygds"), id = UA_STRING_NULL;
            UA_ApplicationRecordDataType *found = NULL;
            size_t n = 0;
            if(CHECK(gds_store_app_find_uri(st, &u, 1, &found, &n) == GDS_OK && n == 1) &&
               CHECK(UA_NodeId_print(&found[0].applicationId, &id) == UA_STATUSCODE_GOOD)) {
                int len = snprintf(line, sizeof(line),
                                   "gdsadm apps unregister --id "
                                   "'nsu=http://opcfoundation.org/UA/GDS/;%.*s' CONNECTION\n",
                                   (int)id.length, (const char *)id.data);
                if(CHECK(len > 0 && (size_t)len < sizeof(line)))
                    CHECK_EQ_INT(times(&said, line), 1);
            }
            CHECK_EQ_INT(times(&said, "name, mygds, stays registered"), 1);
            CHECK_EQ_INT(times(&said, command), 1);
            UA_String_clear(&id);
            UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
        }
    }
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

/* The certificate at certPath with uri as its only subjectAltName entry,
 * signed by the CA again */
static bool rename_own(const char *certPath, const char *uri) {
    gds_buf cert = {0};
    if(!CHECK(gds_file_read(certPath, 65536, &cert) == GDS_OK))
        return false;
    const unsigned char *pc = cert.data;
    X509 *x = d2i_X509(NULL, &pc, (long)cert.len);
    EVP_PKEY *k = ca_key();
    GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
    GENERAL_NAME *g = GENERAL_NAME_new();
    ASN1_IA5STRING *v = ASN1_IA5STRING_new();
    unsigned char *der = NULL;
    int n = -1;
    if(x && k && names && g && v && ASN1_STRING_set(v, uri, -1) == 1) {
        GENERAL_NAME_set0_value(g, GEN_URI, v);
        v = NULL;
        if(sk_GENERAL_NAME_push(names, g) > 0) {
            g = NULL;
            if(X509_add1_ext_i2d(x, NID_subject_alt_name, names, 0, X509V3_ADD_REPLACE) == 1 &&
               X509_sign(x, k, EVP_sha256()) > 0)
                n = i2d_X509(x, &der);
        }
    }
    bool ok = CHECK(n > 0) &&
              CHECK(gds_file_write_atomic(certPath, der, (size_t)n, 0644) == GDS_OK);
    OPENSSL_free(der);
    ASN1_IA5STRING_free(v);
    GENERAL_NAME_free(g);
    GENERAL_NAMES_free(names);
    X509_free(x);
    EVP_PKEY_free(k);
    gds_buf_free(&cert);
    return ok;
}

/* A former name that is not fit for the log: neither it nor the command */
static void test_unprintable_former(const char *dir, gds_store *st, gds_ca *ca) {
    static char odd[] = "urn:opengds:test:odd\nname";
    char data[1024], certPath[1100];
    gdsd_own_params p;
    gds_buf cert = {0}, said = {0};
    if(!own_dir(dir, "odd-uri", "urn:opengds:test:plain", "gds.example", data, &p) ||
       !CHECK(gds_path(certPath, sizeof(certPath), "%s/own/cert.der", data) == GDS_OK))
        return;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(odd);
    rec.applicationType = UA_APPLICATIONTYPE_DISCOVERYSERVER;
    UA_Guid id;
    if(own_start(data, &p, st, ca, &cert, &said) && rename_own(certPath, odd) &&
       CHECK(gds_guid_random(&id) == GDS_OK) &&
       CHECK(gds_store_app_insert(st, &id, &rec) == GDS_OK) &&
       own_start(data, &p, st, ca, &cert, &said)) {
        /* no URI: the name is left out, the command by the id is not */
        CHECK_EQ_INT(times(&said, "record of the former name stays registered with its "
                                  "certificate. When no client needs it"), 1);
        CHECK(!times(&said, "test:odd"));
        CHECK_EQ_INT(times(&said, "gdsadm apps unregister --id 'nsu="), 1);
    }
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

static void test_changed_host(const char *dir, gds_store *st, gds_ca *ca) {
    static const char uri[] = "urn:opengds:test:host";
    char data[1024];
    gdsd_own_params p;
    gds_buf cert = {0}, said = {0};
    if(own_dir(dir, "changed-host", uri, "h1.example", data, &p) &&
       own_start(data, &p, st, ca, &cert, &said)) {
        CHECK(record_has(st, uri, "opc.tcp://h1.example:4840"));
        p.host = "h2.example";
        if(own_start(data, &p, st, ca, &cert, &said)) {
            CHECK(record_has(st, uri, "opc.tcp://h2.example:4840"));
            CHECK_EQ_INT(times(&said, newOne), 1);
            CHECK(!times(&said, otherUri) && !times(&said, formerName));
        }
    }
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

static void test_changed_port(const char *dir, gds_store *st, gds_ca *ca) {
    static const char uri[] = "urn:opengds:test:port";
    char data[1024];
    gdsd_own_params p;
    gds_buf first = {0}, cert = {0}, said = {0};
    if(own_dir(dir, "changed-port", uri, "gds.example", data, &p) &&
       own_start(data, &p, st, ca, &first, &said)) {
        p.port = 4841;
        if(own_start(data, &p, st, ca, &cert, &said)) {
            CHECK(record_has(st, uri, "opc.tcp://gds.example:4841"));
            CHECK(same(&cert, &first) && !times(&said, newOne));
        }
    }
    gds_buf_free(&first);
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

/* Another spelling of the same host name is no change */
static void test_host_spelling(const char *dir, gds_store *st, gds_ca *ca) {
    static const char *const hosts[] = {"Example.ORG", "Example.ORG."};
    char data[1024];
    gdsd_own_params p;
    gds_buf first = {0}, cert = {0}, said = {0};
    if(own_dir(dir, "spelling", "urn:opengds:test:spelling", "example.org", data, &p) &&
       own_start(data, &p, st, ca, &first, &said)) {
        for(size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); i++) {
            p.host = hosts[i];
            if(own_start(data, &p, st, ca, &cert, &said))
                CHECK(same(&cert, &first) && !times(&said, newOne));
        }
    }
    gds_buf_free(&first);
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

/* URIs are compared as they are */
static void test_uri_case(const char *dir, gds_store *st, gds_ca *ca) {
    char data[1024];
    gdsd_own_params p;
    gds_buf first = {0}, cert = {0}, said = {0};
    if(own_dir(dir, "uri-case", "urn:x:GDS", "gds.example", data, &p) &&
       own_start(data, &p, st, ca, &first, &said)) {
        p.applicationUri = "urn:x:gds";
        if(own_start(data, &p, st, ca, &cert, &said)) {
            CHECK(!same(&cert, &first));
            CHECK(carries(&cert, "urn:x:gds") && !carries(&cert, "urn:x:GDS"));
        }
    }
    gds_buf_free(&first);
    gds_buf_free(&cert);
    gds_buf_free(&said);
}

/* ---- the write of a new pair ---- */

typedef struct {
    char cert[1100], key[1100], newCert[1100], newKey[1100], tmpCert[1100];
    gds_buf c[2], k[2]; /* the present pair and a new one */
} pairs;

static bool load(const char *certPath, const char *keyPath, gds_buf *cert, gds_buf *key) {
    return CHECK(gds_file_read(certPath, GDS_MAX_CERT_SIZE, cert) == GDS_OK) &&
           CHECK(gds_file_read(keyPath, GDS_MAX_CERT_SIZE, key) == GDS_OK);
}

static bool put(const char *path, const gds_buf *b) {
    return CHECK(gds_file_write_atomic(path, b->data, b->len, 0600) == GDS_OK);
}

/* The files in place are pair i, and no new one is left */
static bool in_place(const pairs *f, int i) {
    gds_buf cert = {0}, key = {0};
    bool ok = load(f->cert, f->key, &cert, &key) && same(&cert, &f->c[i]) && same(&key, &f->k[i]) &&
              access(f->newCert, F_OK) != 0 && access(f->newKey, F_OK) != 0;
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    return ok;
}

/* The start of opengdsd finds this: it takes pair want */
static void start_after(const gdsd_own_params *p, gds_store *st, gds_ca *ca, const pairs *f,
                        int want, const char *state) {
    gds_buf cert = {0}, key = {0};
    if(!CHECK(gdsd_own_cert(p, st, ca, &cert, &key, NULL) == GDS_OK) ||
       !CHECK(same(&cert, &f->c[want]) && same(&key, &f->k[want]) && in_place(f, want)))
        fprintf(stderr, "  with %s\n", state);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
}

/* Starts after a write that the program's stop interrupted */
static void test_interrupted(const gdsd_own_params *p, gds_store *st, gds_ca *ca,
                             const pairs *f) {
    if(put(f->cert, &f->c[0]) && put(f->key, &f->k[0]) && put(f->newKey, &f->k[1]) &&
       put(f->newCert, &f->c[1]))
        start_after(p, st, ca, f, 1, "both new files");
    if(put(f->cert, &f->c[0]) && put(f->key, &f->k[1]) && put(f->newCert, &f->c[1]))
        start_after(p, st, ca, f, 1, "cert.der.new beside the new key");
    if(put(f->cert, &f->c[0]) && put(f->key, &f->k[0]) && put(f->newKey, &f->k[1]))
        start_after(p, st, ca, f, 0, "key.der.new alone");
    /* a stop inside one of the two writes: its part goes, and one held a key */
    char part[2][1200];
    if(CHECK(gds_path(part[0], sizeof(part[0]), "%s.tmp", f->newKey) == GDS_OK) &&
       CHECK(gds_path(part[1], sizeof(part[1]), "%s.tmp", f->newCert) == GDS_OK) &&
       put(f->cert, &f->c[0]) && put(f->key, &f->k[0]) && put(part[0], &f->k[1]) &&
       put(part[1], &f->c[1])) {
        start_after(p, st, ca, f, 0, "parts of a write");
        CHECK(access(part[0], F_OK) != 0 && access(part[1], F_OK) != 0);
    }
}

static void test_write(const gdsd_own_params *p, gds_store *st, gds_ca *ca) {
    pairs f;
    memset(&f, 0, sizeof(f));
    if(!CHECK(gds_path(f.cert, sizeof(f.cert), "%s/own/cert.der", p->dataDir) == GDS_OK) ||
       !CHECK(gds_path(f.key, sizeof(f.key), "%s/own/key.der", p->dataDir) == GDS_OK) ||
       !CHECK(gds_path(f.newCert, sizeof(f.newCert), "%s.new", f.cert) == GDS_OK) ||
       !CHECK(gds_path(f.newKey, sizeof(f.newKey), "%s.new", f.key) == GDS_OK) ||
       !CHECK(gds_path(f.tmpCert, sizeof(f.tmpCert), "%s.tmp", f.newCert) == GDS_OK))
        return;
    (void)rmdir(f.tmpCert); /* of an earlier run */
    /* two pairs that serve: the present one, and the one a renewal made */
    gds_buf had = {0}, cert = {0}, key = {0};
    bool ok = load(f.cert, f.key, &f.c[0], &f.k[0]) &&
              redate_own(f.cert, -336 * DAY, 29 * DAY, &had) &&
              CHECK(gdsd_own_cert(p, st, ca, &cert, &key, NULL) == GDS_OK) &&
              load(f.cert, f.key, &f.c[1], &f.k[1]) && CHECK(!same(&f.k[0], &f.k[1]));
    gds_buf_free(&had);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);

    /* the certificate's file cannot be written: the old pair stays */
    if(ok && put(f.cert, &f.c[0]) && put(f.key, &f.k[0]) && CHECK(mkdir(f.tmpCert, 0700) == 0)) {
        CHECK(gdsd_own_write(p, &f.c[1], &f.k[1]) != GDS_OK);
        CHECK(in_place(&f, 0));
        CHECK(rmdir(f.tmpCert) == 0);
        CHECK(gdsd_own_write(p, &f.c[1], &f.k[1]) == GDS_OK);
        CHECK(in_place(&f, 1));
    }
    if(ok)
        test_interrupted(p, st, ca, &f);
    for(int i = 0; i < 2; i++) {
        gds_buf_free(&f.c[i]);
        gds_buf_free_secret(&f.k[i]);
    }
}

static void test_own_cert(const char *dir, gds_store *st, gds_ca *ca) {
    char data[1024], certPath[1100];
    static char caKey[1100]; /* caKeyPath outlives this function */
    if(!CHECK(gds_path(data, sizeof(data), "%s/data", dir) == GDS_OK) ||
       !CHECK(gds_path(certPath, sizeof(certPath), "%s/own/cert.der", data) == GDS_OK) ||
       !CHECK(gds_path(caKey, sizeof(caKey), "%s/ca/ca.key.pem", dir) == GDS_OK))
        return;
    caKeyPath = caKey;
    (void)unlink(certPath); /* of an earlier run */
    gdsd_own_params p = {data, "urn:opengds:test:renew", "OpenGDS renew test",
                         "urn:opengds:test", "localhost", 4840, 0, NULL, 0, true};
    gds_buf cert = {0}, key = {0};
    bool issued = CHECK(gdsd_own_cert(&p, st, ca, &cert, &key, NULL) == GDS_OK);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    if(!issued)
        return;
    start_with(&p, st, ca, certPath, -334 * DAY, 31 * DAY, false);
    start_with(&p, st, ca, certPath, -336 * DAY, 29 * DAY, true);
    start_with(&p, st, ca, certPath, -HOUR, 20 * DAY - HOUR, false);
    start_with(&p, st, ca, certPath, -14 * DAY, 6 * DAY, true);
    start_with(&p, st, ca, certPath, HOUR, 365 * DAY, true); /* not yet valid */
    p.renewBeforeDays = 20;
    start_with(&p, st, ca, certPath, -336 * DAY, 29 * DAY, false);
    p.renewBeforeDays = 60;
    start_with(&p, st, ca, certPath, -306 * DAY, 59 * DAY, true);
    test_more_names(p, st, ca, certPath);
    p.renewBeforeDays = 0;
    test_write(&p, st, ca);
}

/* The start with a signer that is a socket and nothing behind it: *said is
 * what goes to stderr. ends: the signer has ended; else it is just silent. */
static void start_without_signer(const char *dir, gds_store *st, bool ends, gds_buf *said) {
    char data[1024], err[1024];
    int sv[2] = {-1, -1};
    gds_ca *ca = NULL;
    if(!CHECK(gds_path(data, sizeof(data), "%s/no-signer-%d", dir, (int)ends) == GDS_OK) ||
       !CHECK(gds_path(err, sizeof(err), "%s/stderr", dir) == GDS_OK) ||
       !CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0) ||
       !CHECK(gds_ca_ipc_open(sv[0], 1000, &ca) == GDS_OK))
        return;
    if(ends) {
        (void)close(sv[1]);
        sv[1] = -1;
    }
    gdsd_own_params p = {data, "urn:opengds:test:renew", "OpenGDS renew test",
                         "urn:opengds:test", "localhost", 4840, 0, NULL, 0, false};
    gds_buf cert = {0}, key = {0};
    char path[1100];
    CHECK(gds_path(path, sizeof(path), "%s/own/cert.der", data) == GDS_OK);
    (void)unlink(path);
    int fd = open(err, O_WRONLY | O_CREAT | O_TRUNC, 0600), was = dup(2);
    CHECK(fd >= 0 && was >= 0 && dup2(fd, 2) == 2);
    gds_status r = gdsd_start_own_cert(&p, st, ca, 1000, &cert, &key, NULL);
    CHECK(dup2(was, 2) == 2);
    CHECK_EQ_INT(r, GDS_EREMOTE);
    (void)close(was);
    (void)close(fd);
    CHECK(gds_file_read(err, 65536, said) == GDS_OK &&
          gds_buf_append(said, "", 1, 65537) == GDS_OK);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    gds_ca_close(ca);
    if(sv[1] >= 0)
        (void)close(sv[1]);
}

static void test_no_signer(const char *dir, gds_store *st) {
    static const char *const late = "opengdsd: the signer did not answer within 1 s. At the "
                                    "first start it makes the keys of the CA";
    gds_buf said = {0};
    start_without_signer(dir, st, false, &said);
    CHECK(said.data && strstr((const char *)said.data, late));
    CHECK(said.data && !strstr((const char *)said.data, "own certificate: "));
    gds_buf_free(&said);
    start_without_signer(dir, st, true, &said);
    CHECK(said.data && !strstr((const char *)said.data, late));
    CHECK(said.data && strstr((const char *)said.data, "opengdsd: own certificate: "));
    gds_buf_free(&said);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    test_rule();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);
    static uint8_t pw[] = "renew-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    if(CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) && CHECK(gds_store_open(db, &st) == GDS_OK)) {
        test_own_cert(argv[1], st, ca);
        test_changed_uri(argv[1], st, ca);
        test_unprintable_former(argv[1], st, ca);
        test_issue_fails(argv[1], st, ca);
        test_quoted_former(argv[1], st, ca);
        test_no_uri_former(argv[1], st, ca);
        test_changed_host(argv[1], st, ca);
        test_changed_port(argv[1], st, ca);
        test_host_spelling(argv[1], st, ca);
        test_uri_case(argv[1], st, ca);
    }
    if(st)
        test_no_signer(argv[1], st);
    gds_store_close(st);
    gds_ca_close(ca);
    return CHECK_DONE();
}
