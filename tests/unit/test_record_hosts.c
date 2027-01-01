/* OpenGDS unit test: gds_uri_text_ok, gds_endpoint_url, and
 * gds_record_names_host (all src/common/url_host.c). The last one the push
 * engine asks before a renewal; it is held against what it stands for: the CA
 * issues a certificate from the record (src/ca/ca_x509.c) and gds_cert_names_host
 * looks at it. Both have to answer the same for every host.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "common/limits.h"
#include "common/url_host.h"
#include "common/banned.h"

/* The hosts an endpoint may be dialled by */
static const char *const hosts[] = {
    "press.example",      "PRESS.Example",   "press.example.",  "press.example..",
    "press",              "press.example.local", "other.example", "dotted.example",
    "dotted.example.",    "reverse.example", "web.example",     "192.0.2.7",
    "192.0.2.07",         "192.0.2.8",       "10.0.0.1",        "010.0.0.1",
    "2001:db8::1",        "2001:DB8:0:0:0:0:0:1",               "2001:db8::2",
    "::ffff:192.0.2.9",   "192.0.2.9",       "localhost",
};
#define HOSTS (sizeof(hosts) / sizeof(hosts[0]))
#define MAX_URLS 6

typedef struct {
    UA_ApplicationType type;
    const char *urls[MAX_URLS];
    const char *named; /* the hosts above the certificate names, each in <> */
} row;

static const row rows[] = {
    {UA_APPLICATIONTYPE_SERVER,
     {"opc.tcp://press.example:4840/ua", "opc.tcp://Press.Example:4841",
      "opc.tcp://192.0.2.7:4840", "opc.https://[2001:db8::1]:443/"},
     "<press.example><PRESS.Example><press.example.><192.0.2.7><2001:db8::1>"
     "<2001:DB8:0:0:0:0:0:1>"},
    {UA_APPLICATIONTYPE_SERVER,
     {"opc.tcp://dotted.example.:4840", "rcp+opc.tcp://reverse.example:4840",
      "RCP+opc.tcp://web.example:4840"},
     "<dotted.example><dotted.example.><reverse.example><web.example>"},
    /* an address in another spelling, and one mapped into IPv6 */
    {UA_APPLICATIONTYPE_CLIENTANDSERVER,
     {"opc.tcp://010.0.0.1:4840", "opc.tcp://[::ffff:192.0.2.9]:4840"},
     NULL},
    {UA_APPLICATIONTYPE_DISCOVERYSERVER, {"opc.tcp://localhost"}, "<localhost>"},
    {UA_APPLICATIONTYPE_CLIENT, {"opc.tcp://press.example:4840"}, ""},
    {UA_APPLICATIONTYPE_CLIENT, {"not a URL"}, ""},
    {UA_APPLICATIONTYPE_SERVER, {NULL}, ""},
};

static void make_record(const row *r, UA_ApplicationRecordDataType *rec, UA_LocalizedText *name,
                        UA_String urls[MAX_URLS]) {
    UA_ApplicationRecordDataType_init(rec);
    rec->applicationUri = UA_STRING("urn:opengds:test:record-hosts");
    rec->applicationType = r->type;
    *name = UA_LOCALIZEDTEXT("en", "Record hosts");
    rec->applicationNames = name;
    rec->applicationNamesSize = 1;
    size_t n = 0;
    for(; n < MAX_URLS && r->urls[n]; n++)
        urls[n] = UA_STRING((char *)(uintptr_t)r->urls[n]);
    rec->discoveryUrls = urls;
    rec->discoveryUrlsSize = n;
}

static bool make_csr(EVP_PKEY *key, gds_buf *out) {
    X509_REQ *req = X509_REQ_new();
    unsigned char *der = NULL;
    int len = -1;
    if(req && X509_REQ_set_pubkey(req, key) == 1 && X509_REQ_sign(req, key, EVP_sha256()) > 0)
        len = i2d_X509_REQ(req, &der);
    bool ok = len > 0 && gds_buf_dup(der, (size_t)len, out) == GDS_OK;
    OPENSSL_free(der);
    X509_REQ_free(req);
    return ok;
}

static bool expected(const row *r, const char *host) {
    char mark[64];
    (void)snprintf(mark, sizeof(mark), "<%s>", host);
    return strstr(r->named, mark) != NULL;
}

static void check_row(gds_ca *ca, const gds_buf *csr, const row *r, size_t at) {
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String urls[MAX_URLS];
    make_record(r, &rec, &name, urls);
    UA_Guid id;
    CHECK(gds_guid_random(&id) == GDS_OK);
    gds_ca_subject subj = {&id, &rec, 615, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE};
    gds_ca_issued cert;
    if(!CHECK(gds_ca_sign_csr(ca, &subj, csr, &cert) == GDS_OK))
        return;
    char inCert[512];
    gds_cert_host_list(cert.der.data, cert.der.len, inCert, sizeof(inCert));
    for(size_t i = 0; i < HOSTS; i++) {
        bool named = false;
        char list[512];
        CHECK(gds_record_names_host(&rec, hosts[i], &named, list, sizeof(list)) == GDS_OK);
        CHECK(strcmp(list, inCert) == 0);
        const bool byCert = gds_cert_names_host(cert.der.data, cert.der.len, hosts[i], false);
        const bool want = r->named ? expected(r, hosts[i]) : byCert;
        if(!CHECK(named == byCert && byCert == want))
            fprintf(stderr, "row %zu, host %s: record %d, certificate %d\n", at, hosts[i], named,
                    byCert);
    }
    gds_ca_issued_clear(&cert);
}

/* A URL without a host: no certificate, and the function says so */
static void check_refused(gds_ca *ca, const gds_buf *csr) {
    static const row bad = {
        UA_APPLICATIONTYPE_SERVER, {"opc.tcp://press.example", "not a URL"}, ""};
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String urls[MAX_URLS];
    make_record(&bad, &rec, &name, urls);
    UA_Guid id;
    CHECK(gds_guid_random(&id) == GDS_OK);
    gds_ca_subject subj = {&id, &rec, 615, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE};
    gds_ca_issued cert;
    CHECK(gds_ca_sign_csr(ca, &subj, csr, &cert) == GDS_EINVAL);
    bool named = true;
    char list[64];
    CHECK(gds_record_names_host(&rec, "press.example", &named, list, sizeof(list)) == GDS_EINVAL);
    CHECK(!named && list[0] == '\0');
}

/* gds_endpoint_url: URL, the one spelling, NULL if it is none */
static void check_endpoint_urls(void) {
    static const struct {
        const char *url, *out;
        bool path;
    } v[] = {
        {"opc.tcp://gds.example:58810", "opc.tcp://gds.example:58810", false},
        {"OPC.TCP://GDS.Example.:58810/", "opc.tcp://gds.example:58810", false},
        {"opc.tcp://gds.example", "opc.tcp://gds.example:4840", false},
        {"opc.tcp://gds.example:04840", "opc.tcp://gds.example:4840", false},
        {"opc.tcp://[2001:DB8:0:0:0:0:0:1]:4840", "opc.tcp://[2001:db8::1]:4840", false},
        {"opc.tcp://192.0.2.7:1/x", "opc.tcp://192.0.2.7:1", true},
        {"", NULL, false},
        {"opc.tcp://:4840", NULL, false},
        {"opc.https://gds.example:443", NULL, false},
        {"gds.example:4840", NULL, false},
        {"opc.tcp://.:4840", NULL, false},
        {"opc.tcp://gds.example:", NULL, false},
        {"opc.tcp://gds.example:0", NULL, false},
        {"opc.tcp://gds.example:65536", NULL, false},
        {"opc.tcp://gds.example:4840x", NULL, false},
        {"opc.tcp://user@gds.example", NULL, false},
        {"opc.tcp://[2001:db8::1", NULL, false},
    };
    char out[GDS_ENDPOINT_URL_LEN];
    bool path = false;
    for(size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        UA_String url = UA_STRING((char *)(uintptr_t)v[i].url);
        gds_status st = gds_endpoint_url(&url, out, sizeof(out), &path);
        if(!CHECK(st == (v[i].out ? GDS_OK : GDS_EINVAL) &&
                  strcmp(out, v[i].out ? v[i].out : "") == 0 && path == v[i].path))
            fprintf(stderr, "  \"%s\": \"%s\"\n", v[i].url, out);
    }
    /* 253 letters fit, 254 do not */
    char text[10 + 254 + 1] = "opc.tcp://";
    memset(text + 10, 'a', 254);
    UA_String url = {10 + 253, (UA_Byte *)text};
    CHECK(gds_endpoint_url(&url, out, sizeof(out), &path) == GDS_OK);
    CHECK(gds_endpoint_url(&url, out, 20, &path) == GDS_EINVAL && out[0] == '\0');
    url.length++;
    CHECK(gds_endpoint_url(&url, out, sizeof(out), &path) == GDS_EINVAL);
}

static void check_uri_texts(void) {
    static const char *const good[] = {"urn:plant:gds", "https://gds.example/ua", "a:", "!:~"};
    static const char *const bad[] = {"", "mygds", "urn:a b", "urn:a\tb", "urn:a\x7f",
                                      "urn:\xc3\xa4"};
    for(size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++)
        CHECK(gds_uri_text_ok(good[i], strlen(good[i])));
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(!gds_uri_text_ok(bad[i], strlen(bad[i])));
    /* only the n bytes count */
    CHECK(!gds_uri_text_ok("urn:a", 3));
    CHECK(!gds_uri_text_ok("urn:a\0b", 7));
    CHECK(!gds_uri_text_ok(NULL, 0));
    char longest[GDS_MAX_APPLICATION_URI + 1];
    memset(longest, 'a', sizeof(longest));
    longest[1] = ':';
    CHECK(gds_uri_text_ok(longest, GDS_MAX_APPLICATION_URI));
    CHECK(!gds_uri_text_ok(longest, GDS_MAX_APPLICATION_URI + 1));
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    check_uri_texts();
    check_endpoint_urls();
    static const char *const files[] = {"ca.key.pem", "ca.der", "ca.crl"};
    for(size_t i = 0; i < 3; i++) {
        char f[1024];
        if(CHECK(gds_path(f, sizeof(f), "%s/%s", argv[1], files[i]) == GDS_OK))
            (void)unlink(f);
    }
    gds_ca_config cfg;
    gds_ca_config_init(&cfg);
    cfg.dir = argv[1];
    cfg.caKeyBits = 2048; /* fast test */
    uint8_t pw[] = "unit-test-passphrase";
    gds_buf pass = {pw, sizeof(pw) - 1};
    cfg.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    gds_buf csr = {0};
    if(CHECK(gds_ca_openssl_open(&cfg, &ca) == GDS_OK) && CHECK(key && make_csr(key, &csr))) {
        for(size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
            check_row(ca, &csr, &rows[i], i);
        check_refused(ca, &csr);
    }
    gds_ca_close(ca);
    gds_buf_free(&csr);
    EVP_PKEY_free(key);
    return CHECK_DONE();
}
