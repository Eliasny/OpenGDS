/* OpenGDS integration test - the certificate of opengdsd itself (own_cert.c,
 * own_renew.c), with opengds-signer.
 *   renew       a certificate that is due 30 s after the start is replaced
 *               while the program runs: endpoints, files, store, log and the
 *               hosts it names; the process stays and a client signs in. The
 *               push engine's next jobs present it to a device
 *               (push_test_server), which lets the certificate it is started
 *               with be SecurityAdmin and names no other
 *   mismatch    a key in data_dir/own/ that is not the certificate's: a new
 *               certificate at start
 *   other-ca    started with another CA directory: a new certificate
 *   refused     a signer that refuses, and a certificate that lacks a name:
 *               opengdsd starts with it and says so
 *   refused-due the same signer when the certificate becomes due while the
 *               program runs: said once, and the old one stays in use
 *   expired     the same signer and an expired certificate: no start
 * Usage: test_own_renew <opengdsd> <opengds-signer> <push_test_server>
 *        <work-dir> <port>    (the device listens on port + 1)
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "client/gdsc_session.h"
#include "common/buf.h"
#include "common/safeint.h"
#include "common/url_host.h"
#include "gds_access.h"
#include "store.h"
#include "common/banned.h"

extern char **environ;

#define GDS_URI "urn:opengds:test:own-renew"
#define CLIENT_URI "urn:opengds:test:own-renew:admin"
#define PASSWORD "own-renew-test-pw"
#define CA_PASSPHRASE "own-renew-ca-passphrase"
#define MAX_LOG (1u << 20)
#define RENEWED "the GDS's own certificate was renewed; valid until "
#define DEV_URI "urn:opengds:test:pushserver" /* push_test_server's */
#define PINNED "A client that trusted the old certificate itself, and not the CA, has to " \
    "trust the new one."
#define ADMITTED "SecurityAdmin=yes (GDS application certificate)"
#define HOSTS "localhost, 127.0.0.1"

static int failures = 0;

static bool result(const char *name, bool ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "ok" : "not ok", name, detail ? " # " : "", detail ? detail : "");
    fflush(stdout);
    if(!ok)
        failures++;
    return ok;
}

static struct {
    const char *gdsd, *signer, *device;
    char work[PATH_MAX], url[64], devUrl[64];
    long port;
    pid_t pid, devPid;
    gds_buf clientCert, clientKey;
} F;

/* <work>/<name> */
static const char *in_work(const char *name) {
    static char p[4][GDS_MAX_PATH];
    static unsigned i;
    char *out = p[i++ % 4];
    if(gds_path(out, GDS_MAX_PATH, "%s/%s", F.work, name) != GDS_OK)
        out[0] = '\0';
    return out;
}

static bool write_text(const char *name, const char *text, mode_t mode) {
    return gds_file_write_atomic(in_work(name), text, strlen(text), mode) == GDS_OK;
}

static void nap_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    (void)nanosleep(&t, NULL);
}

/* ---- the program ---- */

static bool configure(const char *hostname, const char *caDir, const char *signer,
                      const char *more) {
    char text[4096];
    return gds_path(text, sizeof(text),
                    "application_uri = " GDS_URI "\nport = %ld\nhostname = %s\n"
                    "data_dir = %s/data\nusers_file = %s/users\nca_dir = %s/%s\n"
                    "signer = %s\nca_passphrase_file = %s/ca.pw\n%s",
                    F.port, hostname, F.work, F.work, F.work, caDir, signer, F.work,
                    more) == GDS_OK &&
           write_text("opengds.conf", text, 0600);
}

/* stderr and stdout to <work>/gds.log, anew */
static bool spawn_gds(void) {
    char *argv[] = {(char *)(uintptr_t)F.gdsd, "--config",
                    (char *)(uintptr_t)in_work("opengds.conf"), NULL};
    posix_spawn_file_actions_t fa;
    if(posix_spawn_file_actions_init(&fa) != 0)
        return false;
    int rc = posix_spawn_file_actions_addopen(&fa, 1, in_work("gds.log"),
                                              O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if(rc == 0)
        rc = posix_spawn_file_actions_adddup2(&fa, 1, 2);
    if(rc == 0)
        rc = posix_spawn(&F.pid, F.gdsd, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    return rc == 0;
}

static bool alive(void) {
    if(F.pid > 0 && waitpid(F.pid, NULL, WNOHANG) != 0)
        F.pid = 0;
    return F.pid > 0;
}

/* The certificate of the endpoints of url */
static bool presented_at(const char *url, gds_buf *out) {
    /* the logger first: one that replaces the default's leaves that one behind */
    UA_ClientConfig cc;
    memset(&cc, 0, sizeof(cc));
    cc.logging = UA_Log_Stdout_new(UA_LOGLEVEL_FATAL);
    UA_Client *c = NULL;
    if(UA_ClientConfig_setDefault(&cc) == UA_STATUSCODE_GOOD)
        c = UA_Client_newWithConfig(&cc);
    if(!c) {
        UA_ClientConfig_clear(&cc);
        return false;
    }
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    bool ok = UA_Client_getEndpoints(c, url, &n, &eps) == UA_STATUSCODE_GOOD && n > 0 &&
              gds_buf_dup(eps[0].serverCertificate.data, eps[0].serverCertificate.length, out) ==
                  GDS_OK;
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
    return ok;
}

static bool presented(gds_buf *out) {
    return presented_at(F.url, out);
}

static bool start_gds(void) {
    if(!spawn_gds())
        return false;
    for(int i = 0; i < 600 && alive(); i++) {
        gds_buf cert = {0};
        const bool up = presented(&cert);
        gds_buf_free(&cert);
        if(up)
            return true;
        nap_ms(100);
    }
    return false;
}

static bool stop_gds(void) {
    int status = 1;
    bool ok = alive() && kill(F.pid, SIGTERM) == 0 && waitpid(F.pid, &status, 0) == F.pid &&
              WIFEXITED(status) && WEXITSTATUS(status) == 0;
    F.pid = 0;
    return ok;
}

/* How often words stand in <work>/<name> */
static size_t count_in(const char *name, const char *words) {
    gds_buf log = {0};
    size_t n = 0;
    if(gds_file_read(in_work(name), MAX_LOG, &log) == GDS_OK &&
       gds_buf_append(&log, "", 1, MAX_LOG + 1) == GDS_OK)
        for(const char *p = strstr((const char *)log.data, words); p;
            p = strstr(p + 1, words))
            n++;
    gds_buf_free(&log);
    return n;
}

static bool log_has(const char *words) {
    return count_in("gds.log", words) > 0;
}

static void show_log(void) {
    gds_buf log = {0};
    if(gds_file_read(in_work("gds.log"), MAX_LOG, &log) == GDS_OK)
        (void)fwrite(log.data, 1, log.len, stdout);
    gds_buf_free(&log);
}

/* ---- the device of the push engine ---- */

/* push_test_server with the GDS certificate that is in data/own/ now as its
 * SecurityAdmin; its output to <work>/device.log, anew */
static bool start_device(void) {
    char port[16], caDer[GDS_MAX_PATH], crl[GDS_MAX_PATH], pki[GDS_MAX_PATH],
        admin[GDS_MAX_PATH];
    if(gds_path(port, sizeof(port), "%ld", F.port + 1) != GDS_OK ||
       gds_path(caDer, sizeof(caDer), "%s", in_work("ca/ca.der")) != GDS_OK ||
       gds_path(crl, sizeof(crl), "%s", in_work("ca/ca.crl")) != GDS_OK ||
       gds_path(pki, sizeof(pki), "%s", in_work("pki-dev")) != GDS_OK ||
       gds_path(admin, sizeof(admin), "%s", in_work("data/own/cert.der")) != GDS_OK)
        return false;
    char *argv[] = {(char *)(uintptr_t)F.device, "--port", port, "--pki", pki, "--trust", caDer,
                    "--crl", crl, "--admin-cert", admin, NULL};
    posix_spawn_file_actions_t fa;
    if(posix_spawn_file_actions_init(&fa) != 0)
        return false;
    int rc = posix_spawn_file_actions_addopen(&fa, 1, in_work("device.log"),
                                              O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if(rc == 0)
        rc = posix_spawn_file_actions_adddup2(&fa, 1, 2);
    if(rc == 0)
        rc = posix_spawn(&F.devPid, F.device, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    bool up = false;
    for(int i = 0; rc == 0 && i < 300 && !up; i++) {
        gds_buf cert = {0};
        up = presented_at(F.devUrl, &cert);
        gds_buf_free(&cert);
        if(!up)
            nap_ms(100);
    }
    return up;
}

static void stop_device(void) {
    if(F.devPid > 0) {
        (void)kill(F.devPid, SIGTERM);
        (void)waitpid(F.devPid, NULL, 0);
    }
    F.devPid = 0;
}

/* Has a session of the engine been taken for the GDS's, within 60 s? */
static bool admitted(void) {
    for(int i = 0; i < 600 && count_in("device.log", ADMITTED) == 0; i++)
        nap_ms(100);
    return count_in("device.log", ADMITTED) > 0;
}

/* The device's first certificate, which is self-signed */
static bool device_self(gds_buf *out) {
    char p[GDS_MAX_PATH];
    const char *dir = in_work("pki-dev/ApplCerts/own/certs");
    DIR *d = opendir(dir);
    bool ok = false;
    const struct dirent *e;
    while(d && !ok && (e = readdir(d)))
        ok = strncmp(e->d_name, "selfsigned", 10) == 0 &&
             gds_path(p, sizeof(p), "%s/%s", dir, e->d_name) == GDS_OK &&
             gds_file_read(p, GDS_MAX_CERT_SIZE, out) == GDS_OK;
    if(d)
        (void)closedir(d);
    return ok;
}

/* The device in the stopped GDS's store: its record, the push target, and its
 * self-signed certificate in the trust list, so that the engine accepts it */
static bool add_target(void) {
    gds_buf self = {0};
    gds_store *st = NULL;
    if(!device_self(&self) || gds_store_open(in_work("data/opengds.db"), &st) != GDS_OK) {
        gds_buf_free(&self);
        return false;
    }
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Renewal test device");
    UA_String url = UA_STRING(F.devUrl), one = {self.len, self.data};
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(DEV_URI);
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &url;
    rec.discoveryUrlsSize = 1;
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    tl.trustedCertificates = &one;
    tl.trustedCertificatesSize = 1;
    UA_ByteString enc = UA_BYTESTRING_NULL;
    UA_Guid id = {0x6f776e72u, 1, 1, {0, 0, 0, 0, 0, 0, 0, 1}};
    bool ok = UA_encodeBinary(&tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &enc, NULL) ==
              UA_STATUSCODE_GOOD;
    const gds_buf list = {enc.data, enc.length};
    ok = ok && gds_store_app_insert(st, &id, &rec) == GDS_OK &&
         gds_store_push_target_put(st, &id, F.devUrl, true) == GDS_OK &&
         gds_store_tl_put(st, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP, &list,
                          UA_DateTime_now()) == GDS_OK;
    UA_ByteString_clear(&enc);
    gds_store_close(st);
    gds_buf_free(&self);
    return ok;
}

/* ---- certificates ---- */

static X509 *parse(const gds_buf *der) {
    const unsigned char *p = der->data;
    return d2i_X509(NULL, &p, (long)der->len);
}

static bool same(const gds_buf *a, const gds_buf *b) {
    return a->len == b->len && a->len > 0 && memcmp(a->data, b->data, a->len) == 0;
}

static bool file_is(const char *name, const gds_buf *want) {
    gds_buf have = {0};
    bool ok = gds_file_read(in_work(name), GDS_MAX_CERT_SIZE, &have) == GDS_OK &&
              same(&have, want);
    gds_buf_free(&have);
    return ok;
}

static bool key_fits(const gds_buf *cert) {
    gds_buf key = {0};
    if(gds_file_read(in_work("data/own/key.der"), GDS_MAX_CERT_SIZE, &key) != GDS_OK)
        return false;
    const unsigned char *p = key.data;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)key.len);
    X509 *x = parse(cert);
    bool ok = x && k && X509_check_private_key(x, k) == 1;
    X509_free(x);
    EVP_PKEY_free(k);
    gds_buf_free_secret(&key);
    return ok;
}

static bool signed_by(const gds_buf *cert, const char *caDer) {
    gds_buf der = {0};
    if(gds_file_read(in_work(caDer), GDS_MAX_CERT_SIZE, &der) != GDS_OK)
        return false;
    X509 *ca = parse(&der), *x = parse(cert);
    bool ok = ca && x && X509_verify(x, X509_get0_pubkey(ca)) == 1;
    X509_free(x);
    X509_free(ca);
    gds_buf_free(&der);
    return ok;
}

/* data/own/cert.der again, for the same key and of the CA in caDir, valid from
 * now + from to now + to (seconds); out: it */
static bool redate(const char *caDir, long from, long to, gds_buf *out) {
    char keyName[64];
    gds_buf cert = {0};
    static char pass[] = CA_PASSPHRASE;
    if(gds_path(keyName, sizeof(keyName), "%s/ca.key.pem", caDir) != GDS_OK ||
       gds_file_read(in_work("data/own/cert.der"), GDS_MAX_CERT_SIZE, &cert) != GDS_OK)
        return false;
    FILE *f = fopen(in_work(keyName), "r");
    EVP_PKEY *k = f ? PEM_read_PrivateKey(f, NULL, NULL, pass) : NULL;
    if(f)
        (void)fclose(f);
    X509 *x = parse(&cert);
    unsigned char *der = NULL;
    int n = -1;
    if(x && k && X509_gmtime_adj(X509_getm_notBefore(x), from) &&
       X509_gmtime_adj(X509_getm_notAfter(x), to) && X509_sign(x, k, EVP_sha256()) > 0)
        n = i2d_X509(x, &der);
    bool ok = n > 0 && gds_buf_dup(der, (size_t)n, out) == GDS_OK &&
              gds_file_write_atomic(in_work("data/own/cert.der"), out->data, out->len, 0640) ==
                  GDS_OK;
    OPENSSL_free(der);
    X509_free(x);
    EVP_PKEY_free(k);
    gds_buf_free(&cert);
    return ok;
}

/* Is cert what the store has as the newest certificate of the GDS? */
static bool in_store(const gds_buf *cert) {
    gds_store *st = NULL;
    if(gds_store_open(in_work("data/opengds.db"), &st) != GDS_OK)
        return false;
    UA_String uri = UA_STRING(GDS_URI);
    UA_ApplicationRecordDataType *found = NULL;
    size_t n = 0;
    gds_buf der = {0};
    int64_t notAfter = 0;
    bool ok = gds_store_app_find_uri(st, &uri, 1, &found, &n) == GDS_OK && n == 1 &&
              gds_store_cert_latest(st, &found[0].applicationId.identifier.guid,
                                    UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
                                    UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, &der,
                                    &notAfter) == GDS_OK &&
              same(&der, cert);
    UA_Array_delete(found, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    gds_buf_free(&der);
    gds_store_close(st);
    return ok;
}

/* The administrator signs in; the CA of caDir vouches for the GDS */
static bool signs_in(const char *caDir) {
    char ca[64], crlName[64];
    gds_buf trust = {0}, crl = {0};
    static uint8_t pw[] = PASSWORD;
    static gds_buf password = {pw, sizeof(pw) - 1};
    bool ok = gds_path(ca, sizeof(ca), "%s/ca.der", caDir) == GDS_OK &&
              gds_path(crlName, sizeof(crlName), "%s/ca.crl", caDir) == GDS_OK &&
              gds_file_read(in_work(ca), GDS_MAX_CERT_SIZE, &trust) == GDS_OK &&
              gds_file_read(in_work(crlName), MAX_LOG, &crl) == GDS_OK;
    if(ok) {
        gdsc_session_cfg c;
        memset(&c, 0, sizeof(c));
        c.endpointUrl = F.url;
        c.serverUri = GDS_URI;
        c.cert = &F.clientCert;
        c.key = &F.clientKey;
        c.trust = &trust;
        c.trustN = 1;
        c.crls = &crl;
        c.crlN = 1;
        c.identity = GDSC_IDENTITY_USERNAME;
        c.userName = "admin";
        c.password = &password;
        c.timeoutMs = 30000;
        c.hostCheck = GDSC_HOST_ENFORCE;
        gdsc_session *s = NULL;
        ok = gdsc_session_open(&c, &s) == UA_STATUSCODE_GOOD;
        gdsc_session_close(s);
    }
    gds_buf_free(&trust);
    gds_buf_free(&crl);
    return ok;
}

/* ---- set-up ---- */

static bool make_client(void) {
    UA_String subject[] = {UA_STRING_STATIC("CN=own renew test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" CLIENT_URI), UA_STRING_STATIC("DNS:localhost")};
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    bool ok = UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD &&
              gds_buf_dup(cert.data, cert.length, &F.clientCert) == GDS_OK &&
              gds_buf_dup(key.data, key.length, &F.clientKey) == GDS_OK;
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    return ok;
}

/* <work>/refusing-signer: opengds-signer with a store of its own, which holds
 * no request, so it signs none */
static bool make_refusing_signer(void) {
    char text[4096];
    gds_store *st = NULL;
    if(gds_store_open(in_work("signer-empty.db"), &st) != GDS_OK)
        return false;
    gds_store_close(st);
    return gds_path(text, sizeof(text),
                    "#!/bin/sh\nfd=$2\nshift 4\n"
                    "exec '%s' --fd \"$fd\" --store '%s/signer-empty.db' \"$@\"\n",
                    F.signer, F.work) == GDS_OK &&
           write_text("refusing-signer", text, 0700) &&
           chmod(in_work("refusing-signer"), 0700) == 0;
}

/* The device's directory of an earlier run holds certificates of its CA */
static bool forget_device(void) {
    char pki[GDS_MAX_PATH];
    if(gds_path(pki, sizeof(pki), "%s", in_work("pki-dev")) != GDS_OK)
        return false;
    char *argv[] = {"rm", "-rf", pki, NULL};
    pid_t pid = 0;
    int status = 1;
    return posix_spawn(&pid, "/bin/rm", NULL, NULL, argv, environ) == 0 &&
           waitpid(pid, &status, 0) == pid && status == 0;
}

static bool setup(const char *work) {
    char cred[256], users[512];
    if(gds_mkdirs(work, 0700) != GDS_OK || !realpath(work, F.work))
        return false;
    (void)snprintf(F.url, sizeof(F.url), "opc.tcp://localhost:%ld", F.port);
    (void)snprintf(F.devUrl, sizeof(F.devUrl), "opc.tcp://localhost:%ld", F.port + 1);
    return gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, cred,
                             sizeof(cred)) == GDS_OK &&
           gds_path(users, sizeof(users), "admin DiscoveryAdmin,SecurityAdmin %s\n", cred) ==
               GDS_OK &&
           write_text("users", users, 0600) && write_text("ca.pw", CA_PASSPHRASE "\n", 0600) &&
           make_client() && make_refusing_signer();
}

/* ---- the cases ---- */

static bool case_first(void) {
    return result("first-start",
                  configure(HOSTS, "ca", F.signer, "") && start_gds() && signs_in("ca") &&
                      stop_gds(),
                  NULL);
}

static bool case_renew(void) {
    gds_buf due = {0}, at = {0}, now = {0};
    static const char push[] = "push = true\npush_interval = 1\npush_jitter = 0\n"
                               "push_backoff_min = 1\npush_backoff_max = 2\n"
                               "push_rejected_interval = 2\n";
    /* two thirds of the 90 s are over 30 s from now */
    bool ok = redate("ca", -30, 60, &due) && configure(HOSTS, "ca", F.signer, push) &&
              start_device() && add_target() && start_gds() && presented(&at);
    if(!result("renew-not-at-start", ok && same(&at, &due),
               ok && !same(&at, &due) ? "renewed at start: the machine was too slow for this test"
                                      : NULL))
        ok = false;
    const pid_t pid = F.pid;
    bool changed = false;
    for(int i = 0; ok && i < 600 && !changed; i++) {
        nap_ms(100);
        gds_buf_free(&now);
        changed = presented(&now) && !same(&now, &due);
    }
    result("renew-endpoints", ok && changed, NULL);
    result("renew-names",
           changed && gds_cert_names_host(now.data, now.len, "localhost", false) &&
               gds_cert_names_host(now.data, now.len, "127.0.0.1", false),
           NULL);
    /* the line comes after the exchange */
    for(int i = 0; changed && i < 100 && !log_has(RENEWED); i++)
        nap_ms(100);
    result("renew-log", changed && log_has(RENEWED), NULL);
    for(int i = 0; changed && i < 100 && !log_has(PINNED); i++)
        nap_ms(100);
    result("renew-log-pinned",
           changed && count_in("gds.log", PINNED) == 1 && !log_has("application_uri has changed"),
           NULL);
    result("renew-files", changed && file_is("data/own/cert.der", &now) && key_fits(&now) &&
                              signed_by(&now, "ca/ca.der"), NULL);
    result("renew-store", changed && in_store(&now), NULL);
    result("renew-same-process", changed && alive() && F.pid == pid && signs_in("ca"), NULL);
    /* the engine presented the old one; the device, started again, knows only
     * the new one */
    const bool before = changed && admitted();
    stop_device();
    result("renew-push", before && start_device() && admitted(), NULL);
    stop_device();
    ok = result("renew-stop", stop_gds(), NULL) && changed;
    gds_buf_free(&due);
    gds_buf_free(&at);
    gds_buf_free(&now);
    return ok;
}

/* Start as configured: a new certificate of the CA in caDir, and words in
 * the log */
static bool case_replaced(const char *name, const char *caDir, const char *words) {
    char caDer[64];
    gds_buf before = {0}, now = {0};
    bool ok = gds_file_read(in_work("data/own/cert.der"), GDS_MAX_CERT_SIZE, &before) == GDS_OK &&
              gds_path(caDer, sizeof(caDer), "%s/ca.der", caDir) == GDS_OK && start_gds() &&
              presented(&now);
    ok = ok && !same(&now, &before) && log_has(words) && file_is("data/own/cert.der", &now) &&
         key_fits(&now) && signed_by(&now, caDer) && signs_in(caDir);
    ok = stop_gds() && ok;
    gds_buf_free(&before);
    gds_buf_free(&now);
    return result(name, ok, NULL);
}

static bool case_mismatch(void) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    unsigned char *der = NULL;
    const int n = k ? i2d_PrivateKey(k, &der) : -1;
    bool ok = n > 0 && gds_file_write_atomic(in_work("data/own/key.der"), der, (size_t)n, 0600) ==
                           GDS_OK;
    OPENSSL_free(der);
    EVP_PKEY_free(k);
    return ok && case_replaced("mismatch", "ca", "is not the certificate's");
}

static bool case_other_ca(void) {
    return configure("localhost", "ca2", F.signer, "") &&
           case_replaced("other-ca", "ca2", "is not signed by this CA");
}

static bool case_refused(void) {
    gds_buf before = {0}, now = {0};
    bool ok = configure(HOSTS ", gds.example", "ca2", in_work("refusing-signer"), "") &&
              gds_file_read(in_work("data/own/cert.der"), GDS_MAX_CERT_SIZE, &before) == GDS_OK &&
              start_gds() && presented(&now);
    ok = ok && same(&now, &before) && log_has("does not name every host") &&
         log_has("going on with the present one") && file_is("data/own/cert.der", &before) &&
         key_fits(&before) && signs_in("ca2");
    ok = stop_gds() && ok;
    gds_buf_free(&before);
    gds_buf_free(&now);
    return result("refused", ok, NULL);
}

static bool case_refused_due(void) {
    static const char words[] = "renewing the GDS's own certificate: signing: ";
    gds_buf due = {0}, now = {0};
    /* the hosts that the certificate in place names */
    bool ok = configure("localhost", "ca2", in_work("refusing-signer"), "") &&
              redate("ca2", -30, 60, &due) && start_gds() && presented(&now) && same(&now, &due) &&
              !log_has(words);
    for(int i = 0; ok && i < 600 && !log_has(words); i++)
        nap_ms(100);
    gds_buf_free(&now);
    nap_ms(5000); /* the next try is in an hour, not at once */
    ok = ok && count_in("gds.log", words) == 1 && log_has("the old certificate stays in use") && presented(&now) &&
         same(&now, &due) && file_is("data/own/cert.der", &due) && key_fits(&due) &&
         signs_in("ca2");
    ok = stop_gds() && ok;
    gds_buf_free(&due);
    gds_buf_free(&now);
    return result("refused-due", ok, NULL);
}

static bool case_expired(void) {
    gds_buf old = {0};
    int status = 0;
    bool ok = redate("ca2", -100, -10, &old) && spawn_gds();
    bool ended = false;
    for(int i = 0; ok && i < 600 && !ended; i++) {
        ended = waitpid(F.pid, &status, WNOHANG) == F.pid;
        if(!ended)
            nap_ms(100);
    }
    if(ended)
        F.pid = 0;
    ok = ok && ended && WIFEXITED(status) && WEXITSTATUS(status) == 1 &&
         log_has("opengdsd: own certificate: ");
    gds_buf_free(&old);
    return result("expired", ok, NULL);
}

int main(int argc, char **argv) {
    if(argc != 6 || !gds_parse_long(argv[5], 1, 65534, &F.port)) {
        fprintf(stderr, "usage: %s <opengdsd> <opengds-signer> <push_test_server> <work-dir> "
                        "<port>\n", argv[0]);
        return 2;
    }
    F.gdsd = argv[1];
    F.signer = argv[2];
    F.device = argv[3];
    static const char *const old[] = {"data/own/cert.der", "data/own/key.der", "data/opengds.db",
                                      "data/opengds.db-wal", "data/opengds.db-shm",
                                      "signer-empty.db"};
    if(gds_mkdirs(argv[4], 0700) == GDS_OK && realpath(argv[4], F.work))
        for(size_t i = 0; i < sizeof(old) / sizeof(old[0]); i++)
            (void)unlink(in_work(old[i])); /* of an earlier run */
    if(!result("setup", setup(argv[4]) && forget_device(), NULL))
        return 1;
    bool ok = case_first() && case_renew() && case_mismatch() && case_other_ca() &&
              case_refused() && case_refused_due() && case_expired();
    if(!ok)
        show_log();
    if(alive()) {
        (void)kill(F.pid, SIGKILL);
        (void)waitpid(F.pid, NULL, 0);
    }
    stop_device();
    gds_buf_free(&F.clientCert);
    gds_buf_free_secret(&F.clientKey);
    printf("%d failure(s)\n", failures);
    return ok && failures == 0 ? 0 : 1;
}
