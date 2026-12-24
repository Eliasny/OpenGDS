/* OpenGDS integration test: what a running opengdsd (with opengds-signer)
 * answers to certificate requests, OPC 10000-12 v1.05.07 §7.9. The cases one
 * by one are in tests/unit/test_cert_requests.c; here they go over the wire,
 * on two SecureChannels of the same administrator: gdsc_admin_connect makes
 * a new client certificate for every channel, so FinishRequest has to tell
 * them apart (§7.9.5).
 *
 * Usage: test_cert_rules <url> <ca.der> <ca.crl> <user> <password-file>
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "client/gdsc_connect.h"
#include "client/gdsc_gds.h"
#include "client/gdsc_pull_agent.h"
#include "client/gdsc_push.h"
#include "common/buf.h"
#include "common/limits.h"
#include "common/banned.h"

#define APP_URI "urn:opengds:test:cert-rules"

static int failures;

static bool expect(const char *what, UA_StatusCode got, UA_StatusCode want) {
    printf("%s %s: %s", got == want ? "ok" : "not ok", what, UA_StatusCode_name(got));
    if(got != want) {
        failures++;
        printf(", expected %s", UA_StatusCode_name(want));
    }
    printf("\n");
    fflush(stdout);
    return got == want;
}

static void check(const char *what, bool ok) {
    printf("%s %s\n", ok ? "ok" : "not ok", what);
    fflush(stdout);
    if(!ok)
        failures++;
}

typedef struct {
    UA_Client *c[2]; /* the same user, two client certificates */
    UA_UInt16 ns;
    UA_NodeId app, group, type;
} rig;

static bool register_app(rig *g) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Certificate rules");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(APP_URI);
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    return expect("RegisterApplication",
                  gdsc_register_application(g->c[0], g->ns, &rec, &g->app), UA_STATUSCODE_GOOD);
}

/* StartSigningRequest on the first channel, as an RsaSha256 certificate: a
 * new key of the kind keyType wants, and a CSR that names uri */
static UA_StatusCode start(const rig *g, UA_NodeId keyType, const char *uri, UA_NodeId *req) {
    gds_buf key = {0}, csr = {0};
    UA_NodeId_init(req);
    if(gdsc_make_csr(&keyType, uri, "Certificate rules", &key, &csr) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_StatusCode r =
        gdsc_start_signing_request(g->c[0], g->ns, &g->app, &g->group, &g->type, &csr, req);
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
    return r;
}

/* FinishRequest: the certificate (and whether a private key) came back */
typedef struct {
    gds_buf cert;
    bool key;
} finished;

static UA_StatusCode finish_once(const rig *g, size_t channel, const UA_NodeId *app,
                                 const UA_NodeId *req, finished *f) {
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)req, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = UA_Client_call(g->c[channel], UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY),
                                     UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY_FINISHREQUEST), 2,
                                     in, &outN, &out);
    if(r == UA_STATUSCODE_GOOD) {
        const UA_DataType *bytes = &UA_TYPES[UA_TYPES_BYTESTRING];
        if(outN == 3 && UA_Variant_hasScalarType(&out[0], bytes) &&
           UA_Variant_hasScalarType(&out[1], bytes)) {
            const UA_ByteString *cert = out[0].data, *key = out[1].data;
            gds_buf_free(&f->cert);
            if(cert->length == 0 || gds_buf_dup(cert->data, cert->length, &f->cert) != GDS_OK)
                r = UA_STATUSCODE_BADUNEXPECTEDERROR;
            f->key = key->length > 0;
        } else {
            r = UA_STATUSCODE_BADUNEXPECTEDERROR;
        }
    }
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* ... until the request is not pending any more (up to 20 s) */
static UA_StatusCode finish(const rig *g, size_t channel, const UA_NodeId *req, finished *f) {
    const struct timespec step = {0, 100L * 1000L * 1000L};
    UA_StatusCode r = finish_once(g, channel, &g->app, req, f);
    for(int i = 0; i < 200 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        nanosleep(&step, NULL);
        r = finish_once(g, channel, &g->app, req, f);
    }
    return r;
}

/* StartNewKeyPairRequest for a PEM key without a password */
static UA_StatusCode start_key_pair(const rig *g, UA_String *domains, size_t n, UA_NodeId *req) {
    UA_String subject = UA_STRING_NULL, format = UA_STRING("PEM"), password = UA_STRING_NULL;
    UA_Variant in[7], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)&g->app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)&g->group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], (void *)(uintptr_t)&g->type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[4], domains, n, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[5], &format, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[6], &password, &UA_TYPES[UA_TYPES_STRING]);
    UA_NodeId_init(req);
    UA_StatusCode r =
        UA_Client_call(g->c[0], UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY),
                       UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST), 7, in,
                       &outN, &out);
    if(r == UA_STATUSCODE_GOOD)
        r = outN == 1 && UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_NODEID])
                ? UA_NodeId_copy(out[0].data, req)
                : UA_STATUSCODE_BADUNEXPECTEDERROR;
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* GetCertificateStatus of the group: Good, and UpdateRequired as wanted */
static void expect_update(const rig *g, const char *what, UA_UInt32 group, bool want) {
    UA_NodeId id = UA_NODEID_NUMERIC(g->ns, group);
    bool update = !want;
    if(expect(what, gdsc_get_certificate_status(g->c[0], g->ns, &g->app, &id, &g->type, &update),
              UA_STATUSCODE_GOOD))
        check(want ? "  UpdateRequired is TRUE" : "  UpdateRequired is FALSE", update == want);
}

/* §7.9.3: the request is judged when it arrives. */
static void test_start(const rig *g) {
    UA_NodeId req;
    expect("StartSigningRequest, a CSR with another application's URI",
           start(g, g->type, "urn:opengds:test:someone-else", &req),
           UA_STATUSCODE_BADCERTIFICATEURIINVALID);
    expect("StartSigningRequest, a P-256 key for an RsaSha256 certificate",
           start(g, UA_NODEID_NUMERIC(0, UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE), APP_URI,
                 &req),
           UA_STATUSCODE_BADNOTSUPPORTED);
}

/* §7.9.5 for a signing request; its certificate in *f */
static void test_finish(const rig *g, finished *f) {
    UA_NodeId req;
    if(!expect("StartSigningRequest", start(g, g->type, APP_URI, &req), UA_STATUSCODE_GOOD))
        return;
    UA_NodeId unknown = UA_NODEID_GUID(g->ns, UA_Guid_random());
    expect("FinishRequest, another client certificate", finish(g, 1, &req, f),
           UA_STATUSCODE_BADUSERACCESSDENIED);
    expect("FinishRequest", finish(g, 0, &req, f), UA_STATUSCODE_GOOD);
    check("  a certificate and no private key", f->cert.len > 0 && !f->key);
    expect("FinishRequest again, another client certificate", finish(g, 1, &req, f),
           UA_STATUSCODE_BADUSERACCESSDENIED);
    finished again = {{0}, false};
    expect("FinishRequest again (the answer was lost)", finish(g, 0, &req, &again),
           UA_STATUSCODE_GOOD);
    check("  the same certificate", again.cert.len == f->cert.len && f->cert.len > 0 &&
                                        memcmp(again.cert.data, f->cert.data, f->cert.len) == 0);
    gds_buf_free(&again.cert);
    expect("FinishRequest, an unknown RequestId", finish_once(g, 0, &g->app, &unknown, f),
           UA_STATUSCODE_BADINVALIDARGUMENT);
    expect("FinishRequest, an unknown ApplicationId", finish_once(g, 0, &unknown, &req, f),
           UA_STATUSCODE_BADNOTFOUND);
    UA_NodeId_clear(&req);
}

/* §7.9.5 for a key pair: handed over once */
static void test_key_pair(const rig *g) {
    static char longName[GDS_MAX_DOMAIN_NAME + 2];
    memset(longName, 'd', sizeof(longName) - 1);
    UA_String domain = UA_STRING(longName);
    UA_NodeId req;
    finished f = {{0}, false};
    expect("StartNewKeyPairRequest, a DomainName longer than a DNS name",
           start_key_pair(g, &domain, 1, &req), UA_STATUSCODE_BADINVALIDARGUMENT);
    if(!expect("StartNewKeyPairRequest", start_key_pair(g, NULL, 0, &req), UA_STATUSCODE_GOOD))
        return;
    expect("FinishRequest, another client certificate", finish(g, 1, &req, &f),
           UA_STATUSCODE_BADUSERACCESSDENIED);
    expect("FinishRequest", finish(g, 0, &req, &f), UA_STATUSCODE_GOOD);
    check("  a certificate and its private key", f.cert.len > 0 && f.key);
    expect("FinishRequest again", finish(g, 0, &req, &f), UA_STATUSCODE_BADINVALIDARGUMENT);
    gds_buf_free(&f.cert);
    UA_NodeId_clear(&req);
}

/* §7.9.10, with the certificate of test_finish older than the key pair's */
static void test_status(const rig *g) {
    expect_update(g, "GetCertificateStatus",
                  UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP, false);
    expect_update(g, "GetCertificateStatus, a group the application is not in",
                  UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTHTTPSGROUP, true);
    UA_NodeId none = UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY);
    bool update = false;
    expect("GetCertificateStatus, no CertificateGroup",
           gdsc_get_certificate_status(g->c[0], g->ns, &g->app, &none, &g->type, &update),
           UA_STATUSCODE_BADINVALIDARGUMENT);
    /* the newest certificate revoked, an older one still valid */
    UA_NodeId req;
    finished f = {{0}, false};
    if(expect("StartSigningRequest", start(g, g->type, APP_URI, &req), UA_STATUSCODE_GOOD) &&
       expect("FinishRequest", finish(g, 0, &req, &f), UA_STATUSCODE_GOOD)) {
        expect("RevokeCertificate", gdsc_revoke_certificate(g->c[0], g->ns, &g->app, &f.cert),
               UA_STATUSCODE_GOOD);
        expect_update(g, "GetCertificateStatus after the revocation",
                      UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP, true);
    }
    gds_buf_free(&f.cert);
    UA_NodeId_clear(&req);
}

static void run(rig *g) {
    finished f = {{0}, false};
    if(!register_app(g))
        return;
    test_start(g);
    test_finish(g, &f);
    test_key_pair(g);
    test_status(g);
    expect("UnregisterApplication", gdsc_unregister_application(g->c[0], g->ns, &g->app),
           UA_STATUSCODE_GOOD);
    gds_buf_free(&f.cert);
    UA_NodeId_clear(&g->app);
}

int main(int argc, char **argv) {
    if(argc != 6) {
        fprintf(stderr, "usage: %s <url> <ca.der> <ca.crl> <user> <password-file>\n", argv[0]);
        return 2;
    }
    gds_buf ca = {0}, crl = {0}, password = {0};
    rig g;
    memset(&g, 0, sizeof(g));
    if(gds_file_read(argv[2], GDS_MAX_CERT_SIZE, &ca) != GDS_OK ||
       gds_file_read(argv[3], GDS_MAX_CRL_SIZE, &crl) != GDS_OK ||
       gds_file_read(argv[5], GDS_MAX_CERT_SIZE, &password) != GDS_OK) {
        fprintf(stderr, "cannot read the CA, its CRL or the password\n");
        failures++;
    }
    while(password.len > 0 && password.data[password.len - 1] == '\n')
        password.len--;
    gdsc_admin_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.url = argv[1];
    cfg.hostCheck = GDSC_HOST_ENFORCE;
    cfg.user = argv[4];
    cfg.password = &password;
    cfg.trust = &ca;
    cfg.trustN = 1;
    cfg.crls = &crl;
    cfg.crlN = 1;
    bool up = failures == 0;
    for(size_t i = 0; i < 2 && up; i++)
        up = expect("connect", gdsc_admin_connect(&cfg, &g.c[i]), UA_STATUSCODE_GOOD) &&
             expect("GDS namespace", gdsc_gds_bind(g.c[i], &g.ns), UA_STATUSCODE_GOOD);
    if(up) {
        g.group = gdsc_gds_default_group(g.ns);
        g.type = GDSC_RSA_SHA256_APP_CERT;
        run(&g);
    }
    for(size_t i = 0; i < 2; i++)
        gdsc_admin_close(g.c[i]);
    gds_buf_free(&ca);
    gds_buf_free(&crl);
    gds_buf_free_secret(&password);
    if(failures) {
        printf("%d CHECK(S) FAILED\n", failures);
        return 1;
    }
    printf("CERTIFICATE RULES PASSED\n");
    return 0;
}
