/* OpenGDS Auditor - command line (Auditor plan cli/main.c).
 *
 *   gdsaudit gds --url opc.tcp://host:4840 --trust ca.der [--trust ...]
 *                [--crl ca.crl] [--user admin --password-file FILE]
 *                [--outsider-user NAME --outsider-password-file FILE]
 *                [--work DIR] [--allow-changes] [--only PREFIX[,PREFIX...]]
 *                [--expect FILE.csv] [--poll-seconds N] [--list|--list-tsv]
 *
 *   gdsaudit client [options] -- TRIGGER ARGV...   (profile_client/client_main.c)
 *
 *   gdsaudit run PLAN.toml [options]   a plan file (gdsaudit/plan.h): the
 *                profile and options it holds, then the options given here
 *                (which win where an option takes one value)
 *
 *   gdsaudit server --url opc.tcp://host:4840 (--server-cert srv.der | --tofu)
 *                [--admin-cert C --admin-key K | --admin-user U --admin-password-file F]
 *                [--user U --user-password-file F] [--work DIR]
 *                [--allow-changes] [--only PREFIX[,PREFIX...]] [--expect FILE.csv] [--list|--list-tsv]
 *                [--settle-timeout S] [--request-timeout S]
 *                [--restart-cmd CMD] [--setup-cmd CMD] [--allow-reset]
 *
 *   gdsaudit --help | --version   the usage, or "gdsaudit <version>"
 *
 * Every subcommand also takes, before any "--":
 *   --events FILE  the engine's event stream as JSON Lines (engine.h)
 *   --report DIR   DIR/report.html, junit.xml, report.json and report.tap at
 *                  the end of the run
 *   --prompts FILE operator answers, one line per prompt (prompts.h)
 * SIGINT and SIGTERM abort the run: later tests are Not tested and the
 * server profile still restores the target; a second signal kills.
 * SIGUSR1 pauses before the next test, SIGUSR2 resumes. Windows has no
 * such signals: there the desktop UI passes --control NAME, three named
 * events NAME-paused, NAME-changed and NAME-abort, and gives --events and
 * --prompts as named pipes (\\.\pipe\...).
 *
 * gds runs the GDS profile (the T0 spec tests) against a GDS; server runs
 * the server profile (docs/auditor/server-profile.md) against a push-managed
 * Server, playing its CertificateManager. Both print TAP.
 * Exit codes: 0 all passed, 1 a test failed (or, with --expect, a verdict
 * differs from the file), 2 the run could not be done, 3 some Not tested.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "common/limits.h"
#include "common/no_prompt.h"
#include "common/platform.h"
#include "common/safeint.h"
#include "client_profile.h"
#include "discover.h"
#include "gdsaudit/plan.h"
#include "prompts.h"
#include "gds_target.h"
#include "results.h"
#include "spec_tests.h"
#include "srv_target.h"
#include "srv_tests.h"
#include "common/banned.h"

#define APP_URI "urn:opengds:auditor"
#define MAX_TESTS 160
#define MAX_SERVER_TESTS 128

static void print_usage(FILE *stream, const char *argv0) {
    fprintf(stream,
            "usage: %s gds --url URL --trust CA.der [--trust ...] [--crl CRL] [--user U\n"
            "       --password-file F] [--outsider-user U --outsider-password-file F]\n"
            "       [--work DIR] [--allow-changes] [--only PREFIX[,PREFIX...]]\n"
            "       [--expect FILE.csv] [--poll-seconds N] [--list|--list-tsv]\n"
            "       Trust the Auditor's certificate (DIR/own/cert.der) in the GDS, but give it no\n"
            "       Role and no Privilege: the rights belong to --user. --outsider-user is a user\n"
            "       without any (default: Anonymous), for the tests of what others must not do.\n"
            "   or: %s server --url URL (--server-cert SRV.der | --tofu)\n"
            "       [--admin-cert C --admin-key K | --admin-user U --admin-password-file F]\n"
            "       [--user U --user-password-file F] [--work DIR] [--allow-changes] [--only PREFIX[,PREFIX...]]\n"
            "       [--target-trust CA.der]... [--target-crl CRL]...\n"
            "       [--expect FILE.csv] [--list|--list-tsv] [--init-only] [--slow] [--stop-after ID]\n"
            "       [--settle-timeout S] [--request-timeout S] [--restart-cmd CMD]\n"
            "       [--setup-cmd CMD] [--allow-reset]\n"
            "       %s client --help\n"
            "       %s discover --url URL [--network] [--certs DIR]\n"
            "       %s run PLAN.toml [options]   (docs/auditor/plan-files.md)\n"
            "       %s --help | --version\n"
            "Every subcommand also takes --events FILE (JSON Lines), --report DIR and\n"
            "--prompts FILE (operator answers: \"<n> done|skip|fail [note]\" per line).\n",
            argv0, argv0, argv0, argv0, argv0, argv0);
}

static int usage(const char *argv0) {
    print_usage(stderr, argv0);
    return 2;
}

static gds_status read_password(const char *path, char *out, size_t outLen) {
    gds_buf b = {0};
    gds_status r = gds_file_read(path, outLen - 1, &b);
    if(r != GDS_OK)
        return r;
    size_t n = b.len;
    while(n > 0 && (b.data[n - 1] == '\n' || b.data[n - 1] == '\r'))
        n--;
    if(n == 0 || memchr(b.data, '\0', n)) {
        gds_buf_free_secret(&b);
        return GDS_EINVAL;
    }
    memcpy(out, b.data, n);
    out[n] = '\0';
    gds_buf_free_secret(&b);
    return GDS_OK;
}

/* The Auditor's own application identity: self-signed, kept in DIR/own so
 * the operator can add it to the GDS trust list once. */
static gds_status load_identity(const char *dir, gds_buf *cert, gds_buf *key) {
    char cp[GDS_MAX_PATH], kp[GDS_MAX_PATH], own[GDS_MAX_PATH];
    gds_status r;
    if((r = gds_path(own, sizeof(own), "%s/own", dir)) != GDS_OK ||
       (r = gds_path(cp, sizeof(cp), "%s/cert.der", own)) != GDS_OK ||
       (r = gds_path(kp, sizeof(kp), "%s/key.der", own)) != GDS_OK)
        return r;
    if(gds_file_read(cp, GDS_MAX_CERT_SIZE, cert) == GDS_OK &&
       gds_file_read(kp, GDS_MAX_KEY_SIZE, key) == GDS_OK && x509_key_matches(cert, key))
        return GDS_OK;
    gds_buf_free(cert);
    gds_buf_free_secret(key);
    UA_String subject[2] = {UA_STRING_STATIC("O=OpenGDS Auditor"),
                            UA_STRING_STATIC("CN=OpenGDS Auditor")};
    UA_String san[2] = {UA_STRING_STATIC("URI:" APP_URI), UA_STRING_STATIC("DNS:localhost")};
    UA_ByteString c = UA_BYTESTRING_NULL, k = UA_BYTESTRING_NULL;
    if(UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                            &k, &c) != UA_STATUSCODE_GOOD)
        return GDS_ECRYPTO;
    cert->data = c.data;
    cert->len = c.length;
    key->data = k.data;
    key->len = k.length;
    if((r = gds_mkdirs(own, 0700)) != GDS_OK ||
       (r = gds_file_write_atomic(kp, key->data, key->len, 0600)) != GDS_OK ||
       (r = gds_file_write_atomic(cp, cert->data, cert->len, 0644)) != GDS_OK) {
        gds_buf_free(cert);
        gds_buf_free_secret(key);
        return r;
    }
    fprintf(stderr, "created the Auditor identity %s (add it to the GDS trust list)\n", cp);
    return GDS_OK;
}

/* A target refuses a certificate outside its validity period, and the report
 * would blame the target: false stops the run before the first connection. */
static bool cert_current(const gds_buf *cert, const char *what, const char *path,
                         const char *remedy) {
    x509_period p;
    if(x509_validity(cert, &p) != GDS_OK) {
        fprintf(stderr, "%s %s: its validity period cannot be read\n", what, path);
        return false;
    }
    if(p.expired) {
        fprintf(stderr, "%s %s expired on %s: %s\n", what, path, p.notAfter, remedy);
        return false;
    }
    if(p.early) {
        fprintf(stderr, "%s %s is not valid before %s: check this computer's clock, or %s\n",
                what, path, p.notBefore, remedy);
        return false;
    }
    if(p.daysLeft < 30)
        printf("# %s %s expires on %s\n", what, path, p.notAfter);
    return true;
}

/* cert_current for the identity load_identity keeps under dir */
static bool identity_current(const char *dir, const gds_buf *cert) {
    char path[GDS_MAX_PATH], remedy[GDS_MAX_PATH + 128];
    if(gds_path(path, sizeof(path), "%s/own/cert.der", dir) != GDS_OK ||
       gds_path(remedy, sizeof(remedy), "delete %s/own, run gdsaudit again and put the new "
                "certificate on the target's trust list", dir) != GDS_OK) {
        fprintf(stderr, "Auditor identity in %s: the path is too long\n", dir);
        return false;
    }
    return cert_current(cert, "the Auditor's certificate", path, remedy);
}

static size_t collect(ga_test *all) {
    const struct {
        const ga_test *t;
        size_t n;
    } sets[] = {{spec_access_tests, spec_access_count},
                {spec_directory_tests, spec_directory_count},
                {spec_certmgr_tests, spec_certmgr_count},
                {spec_trustlist_tests, spec_trustlist_count},
                {spec_query_tests, spec_query_count},
                {spec_revoke_tests, spec_revoke_count},
                {spec_keypair_tests, spec_keypair_count},
                {spec_tlwrite_tests, spec_tlwrite_count},
                {spec_keycred_tests, spec_keycred_count},
                {spec_authz_tests, spec_authz_count},
                {spec_events_tests, spec_events_count},
                {spec_roles_tests, spec_roles_count},
                {spec_part18_tests, spec_part18_count},
                {spec_model_tests, spec_model_count}};
    size_t n = 0;
    for(size_t s = 0; s < GDS_ARRAY_SIZE(sets); s++)
        for(size_t i = 0; i < sets[s].n && n < MAX_TESTS; i++)
            all[n++] = sets[s].t[i];
    return n;
}

static gds_status load_file(const char *path, size_t max, gds_buf *list, size_t *n) {
    if(*n >= GT_MAX_TRUST)
        return GDS_ETOOBIG;
    gds_status r = gds_file_read(path, max, &list[*n]);
    if(r == GDS_OK)
        (*n)++;
    return r;
}

/* Asked once before a run: without an answer to GetEndpoints every test would
 * only say that it could not connect, so the run is not done (exit code 2). */
static bool target_answers(const char *url) {
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    if(uac_answers(url, &r))
        return true;
    fprintf(stderr, "target %s: no answer to GetEndpoints -> %s\n", url, UA_StatusCode_name(r));
    return false;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat option parsing
static int gds_main(int argc, char **argv) {
    static ga_test all[MAX_TESTS];
    size_t nTests = collect(all);
    static gds_target t; /* zeroed */
    t.appUri = APP_URI;
    t.pollSeconds = 30;
    const char *work = "./gdsaudit-work", *passwordFile = NULL, *outsiderFile = NULL;
    ga_run_options opt = {.ready = gt_ready};
    int rc = 2;
    for(int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if(!strcmp(a, "--allow-changes")) {
            opt.allowChanges = true;
            continue;
        }
        if(!strcmp(a, "--list-tsv")) {
            ga_list_tsv(stdout, all, nTests);
            return 0;
        }
        if(!strcmp(a, "--list")) {
            for(size_t k = 0; k < nTests; k++)
                printf("%-32s %-28s %s%s\n", all[k].id, all[k].clause, all[k].title,
                       all[k].needsWrite ? " [changes]" : "");
            return 0;
        }
        if(i + 1 >= argc)
            return usage(argv[0]);
        const char *v = argv[++i];
        long n = 0;
        gds_status s = GDS_OK;
        if(!strcmp(a, "--url")) t.url = v;
        else if(!strcmp(a, "--user")) t.user = v;
        else if(!strcmp(a, "--password-file")) passwordFile = v;
        else if(!strcmp(a, "--outsider-user")) t.outsiderUser = v;
        else if(!strcmp(a, "--outsider-password-file")) outsiderFile = v;
        else if(!strcmp(a, "--work")) work = v;
        else if(!strcmp(a, "--only")) opt.only = v;
        else if(!strcmp(a, "--expect")) opt.expectCsv = v;
        else if(!strcmp(a, "--trust")) s = load_file(v, GDS_MAX_CERT_SIZE, t.trust, &t.trustN);
        else if(!strcmp(a, "--crl")) s = load_file(v, GDS_MAX_CRL_SIZE, t.crls, &t.crlN);
        else if(!strcmp(a, "--poll-seconds") && gds_parse_long(v, 0, 3600, &n)) t.pollSeconds = (unsigned)n;
        else return usage(argv[0]);
        if(s != GDS_OK) {
            fprintf(stderr, "%s %s: %s\n", a, v, gds_status_name(s));
            goto cleanup;
        }
    }
    if(!t.url || t.trustN == 0) {
        fprintf(stderr, "--url and at least one --trust are needed: the GDS is trusted explicitly\n");
        goto cleanup;
    }
    if(t.user && (!passwordFile || read_password(passwordFile, t.password, sizeof(t.password)) != GDS_OK)) {
        fprintf(stderr, "--user needs a readable, non-empty --password-file\n");
        goto cleanup;
    }
    if(t.outsiderUser && (!outsiderFile || read_password(outsiderFile, t.outsiderPassword,
                                                         sizeof(t.outsiderPassword)) != GDS_OK)) {
        fprintf(stderr, "--outsider-user needs a readable, non-empty --outsider-password-file\n");
        goto cleanup;
    }
    if(t.outsiderUser && t.user && strcmp(t.outsiderUser, t.user) == 0) {
        fprintf(stderr, "--outsider-user must be another user than --user: one without rights\n");
        goto cleanup;
    }
    t.allowChanges = opt.allowChanges;
    unsigned char tag[8];
    if(RAND_bytes(tag, sizeof(tag)) != 1 || gds_hex(tag, sizeof(tag), t.runTag, sizeof(t.runTag)) != GDS_OK) {
        fprintf(stderr, "no random run tag\n");
        goto cleanup;
    }
    gds_status s = load_identity(work, &t.cert, &t.key);
    if(s != GDS_OK) {
        fprintf(stderr, "Auditor identity in %s: %s\n", work, gds_status_name(s));
        goto cleanup;
    }
    if(!identity_current(work, &t.cert))
        goto cleanup;
    uac_set_quiet(true);
    if(!target_answers(t.url))
        goto cleanup;
    printf("# target %s, run tag %s%s\n", t.url, t.runTag,
           opt.allowChanges ? "" : " (read-only: tests that change the target are Not tested)");
    rc = ga_run(all, nTests, &t, &opt);
cleanup:
    gt_clear(&t);
    return rc;
}

static size_t collect_server(ga_test *all) {
    const struct {
        const ga_test *t;
        size_t n;
    } sets[] = {{srv_security_tests, srv_security_count},
                {srv_capabilities_tests, srv_capabilities_count},
                {srv_trustlist_tests, srv_trustlist_count},
                {srv_csr_tests, srv_csr_count},
                {srv_update_tests, srv_update_count},
                {srv_transaction_tests, srv_transaction_count},
                {srv_wire_tests, srv_wire_count},
                {srv_rejected_tests, srv_rejected_count},
                {srv_persistence_tests, srv_persistence_count},
                {srv_audit_tests, srv_audit_count},
                {srv_keycred_tests, srv_keycred_count},
                {srv_setup_tests, srv_setup_count}, /* only with --only SRV-SET */
                {srv_restore_tests, srv_restore_count}}; /* restore stays last */
    size_t n = 0;
    for(size_t s = 0; s < GDS_ARRAY_SIZE(sets); s++)
        for(size_t i = 0; i < sets[s].n && n < MAX_SERVER_TESTS; i++)
            all[n++] = sets[s].t[i];
    return n;
}

/* The run's test PKI: ca (with CRL) and peer-good, under DIR/ca. */
static gds_status load_test_pki(srv_target *t, const char *work) {
    char dir[GDS_MAX_PATH];
    gds_status r = gds_path(dir, sizeof(dir), "%s/ca", work);
    if(r == GDS_OK)
        r = testca_load_or_create(&t->ca, dir, "OpenGDS Auditor TEST CA");
    if(r == GDS_OK)
        r = testca_cert_der(&t->ca, &t->caDer);
    if(r == GDS_OK)
        r = testca_crl_der(&t->ca, &t->caCrl);
    if(r == GDS_OK)
        r = testca_identity(&t->ca, dir, "peer-good", "OpenGDS Auditor TEST peer",
                            "urn:opengds:auditor:peer-good", &t->peerCert, &t->peerKey);
    return r;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): flat option parsing
static int server_main(int argc, char **argv) {
    static ga_test all[MAX_SERVER_TESTS];
    size_t nTests = collect_server(all);
    static srv_target t; /* zeroed */
    t.appUri = APP_URI;
    const char *work = "./gdsaudit-work", *adminPwFile = NULL, *userPwFile = NULL;
    const char *serverCert = NULL, *adminCert = NULL, *adminKey = NULL;
    bool tofu = false, initOnly = false;
    ga_run_options opt = {0};
    int rc = 2;
    for(int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if(!strcmp(a, "--allow-changes")) {
            opt.allowChanges = true;
            continue;
        }
        if(!strcmp(a, "--tofu")) {
            tofu = true;
            continue;
        }
        if(!strcmp(a, "--allow-reset")) { /* SRV-SET-06 may call ResetToServerDefaults */
            t.allowReset = true;
            continue;
        }
        if(!strcmp(a, "--slow")) { /* run the tests flagged slow (catalogue Flags) */
            t.slow = true;
            continue;
        }
        if(!strcmp(a, "--init-only")) { /* create the identity and test PKI, then stop */
            initOnly = true;
            continue;
        }
        if(!strcmp(a, "--list-tsv")) {
            ga_list_tsv(stdout, all, nTests);
            return 0;
        }
        if(!strcmp(a, "--list")) {
            for(size_t k = 0; k < nTests; k++)
                printf("%-14s %-34s %s%s\n", all[k].id, all[k].clause, all[k].title,
                       all[k].needsWrite ? " [changes]" : "");
            return 0;
        }
        if(i + 1 >= argc)
            return usage(argv[0]);
        const char *v = argv[++i];
        if(!strcmp(a, "--url")) t.url = v;
        else if(!strcmp(a, "--admin-user")) t.adminUser = v;
        else if(!strcmp(a, "--admin-password-file")) adminPwFile = v;
        else if(!strcmp(a, "--admin-cert")) adminCert = v;
        else if(!strcmp(a, "--admin-key")) adminKey = v;
        else if(!strcmp(a, "--user")) t.userName = v;
        else if(!strcmp(a, "--user-password-file")) userPwFile = v;
        else if(!strcmp(a, "--server-cert")) serverCert = v;
        else if(!strcmp(a, "--target-trust") || !strcmp(a, "--target-crl")) {
            bool crl = !strcmp(a, "--target-crl");
            gds_buf *list = crl ? t.targetCrl : t.targetTrust;
            size_t *n = crl ? &t.targetCrlN : &t.targetTrustN;
            if(*n >= ST_MAX_TARGET_TRUST ||
               gds_file_read(v, crl ? GDS_MAX_CRL_SIZE : GDS_MAX_CERT_SIZE, &list[*n]) != GDS_OK) {
                fprintf(stderr, "%s %s: cannot read (at most %d)\n", a, v, ST_MAX_TARGET_TRUST);
                goto cleanup;
            }
            (*n)++;
        }
        else if(!strcmp(a, "--work")) work = v;
        else if(!strcmp(a, "--only")) opt.only = t.only = v;
        else if(!strcmp(a, "--expect")) opt.expectCsv = v;
        else if(!strcmp(a, "--stop-after")) { /* the self-test's mutant runs */
            size_t k = 0;
            while(k < nTests && strcmp(all[k].id, v) != 0)
                k++;
            if(k == nTests)
                return usage(argv[0]);
            nTests = k + 1;
        } else if(!strcmp(a, "--settle-timeout")) {
            char *end = NULL;
            long sec = strtol(v, &end, 10);
            if(!end || *end || sec < 1 || sec > 3600)
                return usage(argv[0]);
            t.settleSec = sec;
        } else if(!strcmp(a, "--request-timeout")) {
            char *end = NULL;
            long sec = strtol(v, &end, 10);
            if(!end || *end || sec < 1 || sec > 600)
                return usage(argv[0]);
            t.requestSec = sec;
        } else if(!strcmp(a, "--restart-cmd")) t.restartCmd = v; /* SRV-PER-* */
        else if(!strcmp(a, "--setup-cmd")) t.setupCmd = v; /* SRV-SET-* */
        else return usage(argv[0]);
    }
    if(t.settleSec == 0)
        t.settleSec = 300;
    if(t.requestSec == 0)
        t.requestSec = 30;
    /* the setup tests (O) need the target reset: by --setup-cmd or a person */
    opt.operatorAvailable = t.setupCmd || isatty(STDIN_FILENO);
    if(!initOnly && (!t.url || (!serverCert == !tofu))) {
        fprintf(stderr, "--url and one of --server-cert or --tofu (test setups only) are needed\n");
        goto cleanup;
    }
    if(t.adminUser && (!adminPwFile ||
                       read_password(adminPwFile, t.adminPassword, sizeof(t.adminPassword)) != GDS_OK)) {
        fprintf(stderr, "--admin-user needs a readable, non-empty --admin-password-file\n");
        goto cleanup;
    }
    if(t.userName && (!userPwFile ||
                      read_password(userPwFile, t.userPassword, sizeof(t.userPassword)) != GDS_OK)) {
        fprintf(stderr, "--user needs a readable, non-empty --user-password-file\n");
        goto cleanup;
    }
    if(!adminCert != !adminKey) {
        fprintf(stderr, "--admin-cert and --admin-key go together\n");
        goto cleanup;
    }
    gds_status s = load_identity(work, &t.cert, &t.key);
    if(s != GDS_OK) {
        fprintf(stderr, "Auditor identity in %s: %s\n", work, gds_status_name(s));
        goto cleanup;
    }
    if(!identity_current(work, &t.cert))
        goto cleanup;
    char adminDir[GDS_MAX_PATH] = "";
    if(adminCert) {
        s = gds_file_read(adminCert, GDS_MAX_CERT_SIZE, &t.adminCert);
        if(s == GDS_OK)
            s = gds_file_read(adminKey, GDS_MAX_KEY_SIZE, &t.adminKey);
        if(s == GDS_OK && !x509_key_matches(&t.adminCert, &t.adminKey))
            s = GDS_EINVAL;
    } else {
        /* <work>/admin/own: the identity the target maps to SecurityAdmin */
        s = gds_path(adminDir, sizeof(adminDir), "%s/admin", work);
        if(s == GDS_OK)
            s = load_identity(adminDir, &t.adminCert, &t.adminKey);
    }
    if(s != GDS_OK) {
        fprintf(stderr, "admin identity: %s\n", gds_status_name(s));
        goto cleanup;
    }
    /* with --admin-user the admin certificate is not used */
    if(!t.adminUser &&
       !(adminCert ? cert_current(&t.adminCert, "the certificate given with --admin-cert",
                                  adminCert, "give a valid one with --admin-cert and --admin-key "
                                  "and put it on the target's trust list")
                   : identity_current(adminDir, &t.adminCert)))
        goto cleanup;
    if((s = load_test_pki(&t, work)) != GDS_OK) {
        fprintf(stderr, "test PKI in %s/ca: %s\n", work, gds_status_name(s));
        goto cleanup;
    }
    if(initOnly) {
        printf("Auditor identity %s/own/cert.der, admin identity %s/admin/own/cert.der and "
               "test PKI %s/ca ready\n", work, work, work);
        rc = 0;
        goto cleanup;
    }
    uac_set_quiet(true);
    /* --setup-cmd may be what starts the target */
    if(!t.setupCmd && !target_answers(t.url))
        goto cleanup;
    if(serverCert) {
        s = gds_file_read(serverCert, GDS_MAX_CERT_SIZE, &t.pinned);
    } else {
        UA_ByteString b = UA_BYTESTRING_NULL;
        s = uac_fetch_server_cert(t.url, &b) == UA_STATUSCODE_GOOD ? GDS_OK : GDS_ENOTFOUND;
        t.pinned.data = b.data;
        t.pinned.len = b.length;
    }
    if(s != GDS_OK) {
        fprintf(stderr, "target certificate: %s\n", gds_status_name(s));
        goto cleanup;
    }
    char uri[GDS_MAX_APPLICATION_URI + 1];
    if(adminCert && !t.adminUser && x509_san_uri(&t.adminCert, uri, sizeof(uri)) == GDS_ENOTFOUND)
        printf("# the certificate given with --admin-cert names no ApplicationUri; "
               "a server may refuse it\n");
    printf("# target %s%s%s\n", t.url, tofu ? " (trusted on first use: test setups only)" : "",
           opt.allowChanges ? "" : " (read-only: tests that change the target are Not tested)");
    opt.unanswered = st_unanswered;
    rc = ga_run(all, nTests, &t, &opt);
    /* --only can leave SRV-RESTORE out: never leave the target changed */
    if(t.snapTaken && !t.restored) {
        char why[384];
        if(st_restore(&t, why, sizeof(why)) == UA_STATUSCODE_GOOD) {
            printf("# restore: %s\n", why[0] ? why : "snapshot pushed back and applied");
        } else {
            printf("# restore FAILED: %s\n", why);
            rc = 1;
        }
    }
    const char *calls = NULL;
    size_t lost = st_lost(&calls);
    if(lost)
        printf("# %zu test(s) Not tested because the connection was lost or a call was not "
               "answered: %s\n",
               lost, calls);
cleanup:
    st_clear(&t);
    return rc;
}

/* Front-end options every subcommand takes (engine.h): taken out of argv
 * before the subcommand parses the rest. */
typedef struct {
    const char *events, *report, *target, *prompts, *control;
    FILE *eventsFile;
    ga_results results;
    char clientTarget[64];
} front_end;

/* Where the value of front-end option a goes, or NULL if a is not one */
static const char **front_end_slot(front_end *fe, const char *a) {
    if(!strcmp(a, "--events"))
        return &fe->events;
    if(!strcmp(a, "--report"))
        return &fe->report;
    if(!strcmp(a, "--prompts"))
        return &fe->prompts;
#ifdef _WIN32
    if(!strcmp(a, "--control"))
        return &fe->control;
#endif
    return NULL;
}

static bool take_front_end_options(int *argc, char **argv, front_end *fe) {
    int out = 1;
    bool ok = true, rest = false;
    for(int i = 1; i < *argc; i++) {
        const char *a = argv[i];
        if(rest || !strcmp(a, "--")) {
            rest = true;
            argv[out++] = argv[i];
            continue;
        }
        const char **slot = front_end_slot(fe, a);
        if(slot) {
            if(i + 1 >= *argc) {
                fprintf(stderr, "%s needs a value\n", a);
                ok = false;
                break;
            }
            *slot = argv[++i];
            continue;
        }
        if((!strcmp(a, "--url") || !strcmp(a, "--listen")) && i + 1 < *argc)
            fe->target = argv[i + 1];
        argv[out++] = argv[i];
    }
    argv[out] = NULL;
    *argc = out;
    return ok;
}

static void on_signal(int sig) {
#ifdef SIGUSR1
    if(sig == SIGUSR1) {
        ga_request_pause(true);
        return;
    }
    if(sig == SIGUSR2) {
        ga_request_pause(false);
        return;
    }
#else
    (void)sig;
#endif
    ga_request_abort();
}

#ifdef _WIN32
/* Ctrl-C, Ctrl-Break and SIGTERM abort; the handler resets to the default
 * after one signal, so a second one kills. No pause signals on Windows. */
static void install_abort_handler(void) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGBREAK, on_signal);
}

/* --control NAME: events the desktop UI created, used where Linux would
 * send SIGUSR1, SIGUSR2 or SIGINT. NAME-paused (manual reset) holds the
 * pause state; the UI sets or resets it, then sets NAME-changed, and the
 * state is read after each wake, so the last click wins however fast they
 * come. NAME-abort aborts. The UI also closes the answer pipe on abort, so
 * a prompt waiting in read() ends. */
static HANDLE controlEvents[3]; /* changed, abort, paused */

static DWORD WINAPI control_thread(LPVOID arg) {
    (void)arg;
    for(;;) {
        DWORD w = WaitForMultipleObjects(2, controlEvents, FALSE, INFINITE);
        if(w == WAIT_OBJECT_0)
            ga_request_pause(WaitForSingleObject(controlEvents[2], 0) == WAIT_OBJECT_0);
        else if(w == WAIT_OBJECT_0 + 1)
            ga_request_abort();
        else
            return 0;
    }
}

static bool start_control(const char *name) {
    static const char *const suffix[3] = {"-changed", "-abort", "-paused"};
    for(int i = 0; i < 3; i++) {
        char n[256];
        if(snprintf(n, sizeof(n), "%s%s", name, suffix[i]) >= (int)sizeof(n) ||
           !(controlEvents[i] = OpenEventA(SYNCHRONIZE, FALSE, n))) {
            fprintf(stderr, "--control: cannot open the event %s\n", n);
            return false;
        }
    }
    HANDLE t = CreateThread(NULL, 0, control_thread, NULL, 0, NULL);
    if(!t) {
        fprintf(stderr, "--control: cannot start its thread\n");
        return false;
    }
    CloseHandle(t); /* it runs until the process exits */
    return true;
}
#else
static void install_abort_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = (int)SA_RESETHAND; /* a second signal kills */
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_flags = 0; /* pause and resume may come many times */
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR2, &sa, NULL);
}
#endif

static bool start_front_end(front_end *fe, const char *profile) {
    const char *target = fe->target;
    if(!strcmp(profile, "client")) {
        snprintf(fe->clientTarget, sizeof(fe->clientTarget), "fake GDS on port %s",
                 target ? target : "4850");
        target = fe->clientTarget;
    }
    ga_set_run_info(profile, target);
    if(fe->events) {
        /* the events file's folder is created, as --report's is */
        const char *slash = strrchr(fe->events, '/');
        char dir[GDS_MAX_PATH];
        size_t dl = slash ? (size_t)(slash - fe->events) : 0;
        if(dl > 0 && dl < sizeof(dir)) {
            memcpy(dir, fe->events, dl);
            dir[dl] = '\0';
            if(gds_mkdirs(dir, 0755) != GDS_OK)
                fprintf(stderr, "cannot create %s\n", dir); /* fopen reports it */
        }
#ifdef _WIN32
        int pipeFd = gds_open_pipe(fe->events, true);
        if(pipeFd != -2)
            fe->eventsFile = pipeFd >= 0 ? _fdopen(pipeFd, "wb") : NULL;
        else
#endif
            fe->eventsFile = fopen(fe->events, GDS_FOPEN_WRITE_CLOEXEC); /* not inherited by triggers */
        if(!fe->eventsFile) {
            perror(fe->events);
            return false;
        }
        (void)ga_add_event_sink(ga_jsonl_sink, fe->eventsFile);
    }
    if(fe->report)
        (void)ga_add_event_sink(ga_results_sink, &fe->results);
    if(fe->prompts && !prompts_open(fe->prompts))
        return false;
#ifdef _WIN32
    if(fe->control && !start_control(fe->control))
        return false;
#endif
    install_abort_handler();
    return true;
}

/* Reports after the run; a failed report makes the run unfinished (2). */
static int finish_front_end(front_end *fe, int rc) {
    if(fe->prompts)
        prompts_close();
    if(fe->eventsFile && fclose(fe->eventsFile) != 0) {
        fprintf(stderr, "%s: write failed\n", fe->events);
        rc = 2;
    }
    if(fe->report && fe->results.profile) {
        char err[512];
        if(ga_report_write_dir(fe->report, &fe->results, err, sizeof(err)))
            printf("# report: %s/{report.html,junit.xml,report.json,report.tap}\n", fe->report);
        else {
            fprintf(stderr, "report: %s\n", err);
            rc = 2;
        }
    }
    ga_results_free(&fe->results);
    ga_clear_event_sinks();
    return rc;
}

/* gdsaudit run PLAN [options]: the plan's command line (relative paths
 * joined to the plan's folder), then the options given after PLAN, both
 * before the client's "--" trigger. *out is one allocation: free(*out). */
static bool plan_command_line(int argc, char **argv, char ***out, int *outc) {
    if(argc < 3) {
        fprintf(stderr, "usage: %s run PLAN.toml [options]\n", argv[0]);
        return false;
    }
    char err[512];
    ga_plan *plan = ga_plan_load(argv[2], err, sizeof(err));
    if(!plan) {
        fprintf(stderr, "plan: %s\n", err);
        return false;
    }
    char dir[GDS_MAX_PATH];
    const char *slash = strrchr(argv[2], '/');
#ifdef _WIN32
    const char *bs = strrchr(argv[2], '\\');
    if(bs && (!slash || bs > slash))
        slash = bs;
#endif
    size_t dl = slash ? (size_t)(slash - argv[2]) : 0;
    if(dl >= sizeof(dir)) {
        ga_plan_free(plan);
        fprintf(stderr, "plan: path too long\n");
        return false;
    }
    memcpy(dir, argv[2], dl);
    dir[dl] = '\0';
    if(slash && dl == 0) /* a plan in / */
        memcpy(dir, "/", 2);
    int pc = 0;
    char **pv = ga_plan_argv(plan, slash ? dir : NULL, &pc);
    ga_plan_free(plan);
    if(!pv || pc < 1 || !pv[0]) { /* the profile is always first */
        fprintf(stderr, "plan: out of memory\n");
        free((void *)pv);
        return false;
    }
    int extra = argc - 3, split = 0;
    while(split < pc && strcmp(pv[split], "--") != 0)
        split++;
    char **v = (char **)calloc((size_t)pc + (size_t)extra + 2, sizeof(char *));
    if(!v) {
        free((void *)pv);
        return false;
    }
    int n = 0;
    v[n++] = argv[0];
    for(int i = 0; i < split; i++)
        v[n++] = pv[i];
    for(int i = 0; i < extra; i++)
        v[n++] = argv[3 + i];
    for(int i = split; i < pc; i++)
        v[n++] = pv[i];
    v[n] = NULL;
    printf("# plan %s:", argv[2]);
    for(int i = 1; i < n; i++)
        printf(" %s", v[i]);
    printf("\n");
    /* pv's strings live in pv: keep it with v (freed at exit) */
    out[0] = v;
    out[1] = (char **)pv;
    *outc = n;
    return true;
}

int main(int argc, char **argv) {
    static front_end fe;
    static char **planArgs[2]; /* static: still reachable on early returns */
    gds_no_prompt();
    if(argc < 2)
        return usage(argv[0]);
    if(strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout, argv[0]);
        return 0;
    }
    if(strcmp(argv[1], "--version") == 0) {
        printf("gdsaudit %s\n", OPENGDS_VERSION); /* the project's, from CMake */
        return 0;
    }
    if(strcmp(argv[1], "run") == 0) {
        if(!plan_command_line(argc, argv, planArgs, &argc))
            return 2;
        argv = planArgs[0];
    }
    const char *profile = argv[1];
    if(strcmp(profile, "discover") == 0)
        return discover_main(argc - 1, argv + 1);
    if(strcmp(profile, "client") != 0 && strcmp(profile, "gds") != 0 &&
       strcmp(profile, "server") != 0)
        return usage(argv[0]);
    if(!take_front_end_options(&argc, argv, &fe) || !start_front_end(&fe, profile))
        return 2;
    int rc;
    if(strcmp(profile, "client") == 0)
        rc = gdsaudit_client_main(argc - 1, argv + 1);
    else if(strcmp(profile, "gds") == 0)
        rc = gds_main(argc, argv);
    else
        rc = server_main(argc, argv);
    rc = finish_front_end(&fe, rc);
    free((void *)planArgs[0]);
    free((void *)planArgs[1]);
    return rc;
}
