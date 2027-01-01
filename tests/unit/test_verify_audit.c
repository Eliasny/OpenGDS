/* OpenGDS unit test: gdsctl verify-audit, one store against two signer
 * journals (UASM ask A8, issue #19). Two nodes each journal what their
 * signer issued; the shared store holds what was committed. One signature
 * never reached the store and must be reported as "signed, not committed".
 *
 * The second part uses the CA code: a certificate that UnregisterApplication
 * revoked and removed is on a CRL of the CA directory and is no finding.
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "journal.h"
#include "store.h"
#include "verify_audit.h"
#include "common/banned.h"

extern char **environ;

typedef struct {
    int count[GDS_VA_SIGNED_NOT_COMMITTED + 1];
    gds_va_finding last[GDS_VA_SIGNED_NOT_COMMITTED + 1];
} seen;

static void collect(void *ctx, const gds_va_finding *f) {
    seen *s = ctx;
    s->count[f->kind]++;
    s->last[f->kind] = *f;
    s->last[f->kind].serial = NULL; /* only valid during the call */
}

/* A fake certificate: the serial byte and a body; the store and the
 * journal treat the DER as opaque bytes. */
typedef struct {
    uint8_t serial[1];
    uint8_t der[16];
    gds_ca_issued issued;
} fake;

static void make(fake *f, uint8_t serial, char variant) {
    f->serial[0] = serial;
    memset(f->der, variant, sizeof(f->der));
    f->der[0] = serial;
    f->issued.serial = (gds_buf){f->serial, sizeof(f->serial)};
    f->issued.der = (gds_buf){f->der, sizeof(f->der)};
    f->issued.notBefore = 1;
    f->issued.notAfter = 2;
}

static void issue(gds_journal *j, uint8_t serial) {
    fake f;
    make(&f, serial, 'a');
    UA_Guid req;
    CHECK(gds_guid_random(&req) == GDS_OK);
    CHECK(gds_journal_issued(j, &req, &f.issued) == GDS_OK);
}

static void commit(gds_store *st, const UA_Guid *app, uint8_t serial, char variant) {
    fake f;
    make(&f, serial, variant);
    CHECK(gds_store_cert_add(st, app, 615, 12557, &f.issued.serial, &f.issued.der, 1, 2) ==
          GDS_OK);
}

static void seed_app(gds_store *st, UA_Guid *app) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Audited");
    rec.applicationUri = UA_STRING("urn:opengds:test:audited");
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    CHECK(gds_guid_random(app) == GDS_OK);
    CHECK(gds_store_app_insert(st, app, &rec) == GDS_OK);
    uint8_t body[] = "register";
    gds_buf b = {body, sizeof(body) - 1};
    int64_t seq = 0;
    CHECK(gds_store_audit_append(st, 1, &b, &seq) == GDS_OK);
}

static int run_gdsctl(const char *gdsctl, const char *db, const char *j1, const char *j2) {
    char *argv[] = {(char *)(uintptr_t)gdsctl, (char *)(uintptr_t)"verify-audit",
                    (char *)(uintptr_t)"--store", (char *)(uintptr_t)db,
                    (char *)(uintptr_t)"--journal", (char *)(uintptr_t)j1,
                    (char *)(uintptr_t)"--journal", (char *)(uintptr_t)j2, NULL};
    pid_t pid = 0;
    int status = 0;
    if(posix_spawn(&pid, gdsctl, NULL, NULL, argv, environ) != 0 ||
       waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static void verify(gds_store *st, const char *const *js, seen *s, gds_va_summary *sum) {
    memset(s, 0, sizeof(*s));
    CHECK(gds_verify_audit(st, js, 2, collect, s, sum) == GDS_OK);
}

/* Flip one hex digit of the hash in line `n` (1-based) of a journal. */
static void tamper(const char *path, int n) {
    gds_buf b = {0};
    if(!CHECK(gds_file_read(path, 1 << 20, &b) == GDS_OK))
        return;
    int line = 1;
    for(size_t i = 0; i < b.len; i++) {
        if(line == n && b.data[i] == '\n') {
            b.data[i - 1] = b.data[i - 1] == '0' ? '1' : '0';
            break;
        }
        line += b.data[i] == '\n';
    }
    CHECK(gds_file_write_atomic(path, b.data, b.len, 0600) == GDS_OK);
    gds_buf_free(&b);
}

/* ---- revoked certificates whose record is gone ---- */

#define ISSUERS GDS_CA_ISSUERS
#define RSA_TYPE UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE

static const char *const crlFiles[ISSUERS] = {
    "ca.crl", "nistP256/ca.crl", "nistP384/ca.crl", "brainpoolP256r1/ca.crl",
    "brainpoolP384r1/ca.crl", "curve25519/ca.crl", "curve448/ca.crl"};
static const char *const certFiles[ISSUERS] = {
    "ca.der", "nistP256/ca.der", "nistP384/ca.der", "brainpoolP256r1/ca.der",
    "brainpoolP384r1/ca.der", "curve25519/ca.der", "curve448/ca.der"};
static uint8_t caPassBytes[] = "the CA key passphrase";
static const gds_buf caPass = {caPassBytes, sizeof(caPassBytes) - 1};

typedef char path[1024];

static const char *in(path out, const char *dir, const char *name) {
    CHECK(gds_path(out, sizeof(path), "%s/%s", dir, name) == GDS_OK);
    return out;
}

static gds_ca *open_ca(const char *dir) {
    gds_ca_config cfg;
    gds_ca_config_init(&cfg);
    cfg.dir = dir;
    cfg.caSubjectCN = "Audit Test CA";
    cfg.caKeyBits = 2048; /* fast test; the default is 3072 */
    cfg.keyPassphrase = &caPass;
    gds_ca *ca = NULL;
    return CHECK(gds_ca_openssl_open(&cfg, &ca) == GDS_OK) ? ca : NULL;
}

/* A CSR with a new key for the issuer. */
static bool make_csr(unsigned issuer, gds_buf *out) {
    static const char *const alg[ISSUERS] = {"RSA", "EC",      "EC",   "EC",
                                             "EC",  "ED25519", "ED448"};
    static const char *const curve[ISSUERS] = {
        NULL, "P-256", "P-384", "brainpoolP256r1", "brainpoolP384r1", NULL, NULL};
    bool eddsa = issuer == GDS_CA_ISSUER_ED25519 || issuer == GDS_CA_ISSUER_ED448;
    EVP_PKEY *key = issuer == GDS_CA_ISSUER_RSA ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048)
                    : curve[issuer] ? EVP_PKEY_Q_keygen(NULL, NULL, alg[issuer], curve[issuer])
                                    : EVP_PKEY_Q_keygen(NULL, NULL, alg[issuer]);
    X509_REQ *req = X509_REQ_new();
    unsigned char *der = NULL;
    int len = key && req && X509_REQ_set_pubkey(req, key) == 1 &&
                      X509_REQ_sign(req, key, eddsa ? NULL : EVP_sha256()) > 0
                  ? i2d_X509_REQ(req, &der)
                  : 0;
    bool ok = len > 0 && gds_buf_dup(der, (size_t)len, out) == GDS_OK;
    OPENSSL_free(der);
    X509_REQ_free(req);
    EVP_PKEY_free(key);
    return ok;
}

/* What the signer does: issue from the record and journal it. The caller
 * clears *out. */
static bool sign(gds_ca *ca, gds_journal *j, unsigned issuer, gds_ca_issued *out) {
    static const UA_UInt32 types[ISSUERS] = {RSA_TYPE,
                                             UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE,
                                             UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE,
                                             UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE,
                                             UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE,
                                             UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE,
                                             UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE};
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Audited");
    rec.applicationUri = UA_STRING("urn:opengds:test:audited");
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    UA_Guid req;
    gds_buf csr = {0};
    memset(out, 0, sizeof(*out));
    bool ok = CHECK(gds_guid_random(&req) == GDS_OK) && CHECK(make_csr(issuer, &csr));
    gds_ca_subject subj = {&req, &rec, 615, types[issuer]};
    ok = ok && CHECK(gds_ca_sign_csr(ca, &subj, &csr, out) == GDS_OK) &&
         CHECK(gds_journal_issued(j, &req, out) == GDS_OK);
    gds_buf_free(&csr);
    return ok;
}

static void store_cert(gds_store *st, const UA_Guid *app, const gds_ca_issued *c) {
    CHECK(gds_store_cert_add(st, app, 615, RSA_TYPE, &c->serial, &c->der, c->notBefore,
                             c->notAfter) == GDS_OK);
}

static bool copy(const char *fromDir, const char *toDir, const char *name) {
    path from, to;
    gds_buf b = {0};
    bool ok = CHECK(gds_file_read(in(from, fromDir, name), 1 << 20, &b) == GDS_OK) &&
              CHECK(gds_file_write_atomic(in(to, toDir, name), b.data, b.len, 0600) == GDS_OK);
    gds_buf_free(&b);
    return ok;
}

/* The directories of the issuers beside RSA's: the CAs of the last four are
 * made where theirs is there. */
static void ca_dirs(const char *dir) {
    for(unsigned i = GDS_CA_ISSUER_P256; i < ISSUERS; i++) {
        path d;
        CHECK(gds_mkdirs(in(d, dir, gds_ca_issuer_dir((gds_ca_issuer)i)), 0700) == GDS_OK);
    }
}

/* A directory with the journal and these files of the CA directory. */
static void copy_ca(const char *from, const char *to, bool certs, bool crls) {
    path d;
    ca_dirs(to);
    (void)copy(from, to, GDS_JOURNAL_FILE);
    for(unsigned i = 0; i < ISSUERS; i++) {
        (void)unlink(in(d, to, certFiles[i]));
        (void)unlink(in(d, to, crlFiles[i]));
        if(certs)
            (void)copy(from, to, certFiles[i]);
        if(crls)
            (void)copy(from, to, crlFiles[i]);
    }
}

/* Signs the RSA issuer's CRL in file again, with its own key: past its
 * nextUpdate, or under another issuer name. */
static void resign_crl(const char *caDir, const char *file, bool expired, bool otherName) {
    path keyFile;
    gds_buf b = {0};
    FILE *f = fopen(in(keyFile, caDir, "ca.key.pem"), "re");
    EVP_PKEY *key = f ? PEM_read_PrivateKey(f, NULL, NULL, caPassBytes) : NULL;
    if(f)
        (void)fclose(f);
    CHECK(gds_file_read(file, 1 << 20, &b) == GDS_OK);
    const unsigned char *p = b.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)b.len);
    ASN1_TIME *past = ASN1_TIME_set(NULL, time(NULL) - 3600);
    X509_NAME *name = X509_NAME_new();
    bool ok = key && crl && past && name;
    if(ok && expired)
        ok = X509_CRL_set1_nextUpdate(crl, past) == 1;
    if(ok && otherName)
        ok = X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                        (const unsigned char *)"another name", -1, -1, 0) == 1 &&
             X509_CRL_set_issuer_name(crl, name) == 1;
    unsigned char *der = NULL;
    int len = ok && X509_CRL_sign(crl, key, EVP_sha256()) > 0 ? i2d_X509_CRL(crl, &der) : 0;
    CHECK(len > 0 && gds_file_write_atomic(file, der, (size_t)len, 0600) == GDS_OK);
    OPENSSL_free(der);
    X509_NAME_free(name);
    ASN1_TIME_free(past);
    X509_CRL_free(crl);
    EVP_PKEY_free(key);
    gds_buf_free(&b);
}

/* gdsctl verify-audit with these further arguments: the exit status, or -1.
 * Its output, stdout and stderr, is left in out. */
static int audit(const char *gdsctl, const char *db, const char *const *more, const char *out) {
    char *argv[40] = {(char *)(uintptr_t)gdsctl, (char *)(uintptr_t)"verify-audit",
                      (char *)(uintptr_t)"--store", (char *)(uintptr_t)db};
    size_t n = 4;
    for(size_t i = 0; more[i] && n < 39; i++)
        argv[n++] = (char *)(uintptr_t)more[i];
    posix_spawn_file_actions_t fa;
    pid_t pid = 0;
    int status = 0;
    if(posix_spawn_file_actions_init(&fa) != 0)
        return -1;
    bool ok = posix_spawn_file_actions_addopen(&fa, 1, out, O_WRONLY | O_CREAT | O_TRUNC,
                                               0600) == 0 &&
              posix_spawn_file_actions_adddup2(&fa, 1, 2) == 0 &&
              posix_spawn(&pid, gdsctl, &fa, NULL, argv, environ) == 0 &&
              waitpid(pid, &status, 0) == pid && WIFEXITED(status);
    (void)posix_spawn_file_actions_destroy(&fa);
    return ok ? WEXITSTATUS(status) : -1;
}

static bool says(const char *file, const char *what) {
    gds_buf b = {0};
    bool yes = gds_file_read(file, 1 << 16, &b) == GDS_OK &&
               gds_buf_append(&b, "", 1, 1 << 17) == GDS_OK &&
               strstr((const char *)b.data, what) != NULL;
    if(!yes)
        fprintf(stderr, "not found: %s\nin: %.*s\n", what, (int)b.len, (const char *)b.data);
    gds_buf_free(&b);
    return yes;
}

/* The check with the CRLs beside the journal. */
static gds_status with_crls(gds_store *st, const char *journal, seen *s, gds_va_summary *sum,
                            gds_va_crl_result *res) {
    const char *const js[] = {journal};
    const gds_va_crl_files files = {.besideJournals = true};
    memset(s, 0, sizeof(*s));
    return gds_verify_audit_crl(st, js, 1, &files, collect, s, sum, res);
}

typedef struct {
    path dir, caDir, otherDir, copyDir, db, journal, copied, out;
    const char *gdsctl;
    gds_store *st;
    gds_journal *j;
    gds_ca *ca, *other;
} fixture;

/* New CAs, store and journal on every run. */
static bool setup(fixture *x, const char *top, const char *gdsctl) {
    memset(x, 0, sizeof(*x));
    x->gdsctl = gdsctl;
    CHECK(gds_path(x->dir, sizeof(x->dir), "%s/crl", top) == GDS_OK);
    in(x->caDir, x->dir, "ca");
    in(x->otherDir, x->dir, "other");
    in(x->copyDir, x->dir, "copy");
    in(x->db, x->dir, "store.db");
    in(x->out, x->dir, "out");
    in(x->journal, x->caDir, GDS_JOURNAL_FILE);
    in(x->copied, x->copyDir, GDS_JOURNAL_FILE);
    CHECK(gds_mkdirs(x->caDir, 0700) == GDS_OK);
    CHECK(gds_mkdirs(x->otherDir, 0700) == GDS_OK);
    (void)unlink(x->db);
    (void)unlink(x->journal);
    static const char *const made[] = {"ca.der", "ca.crl", "ca.key.pem"};
    static const char *const sub[ISSUERS] = {
        "",           "nistP256/", "nistP384/", "brainpoolP256r1/", "brainpoolP384r1/",
        "curve25519/", "curve448/"};
    const char *const dirs[] = {x->caDir, x->otherDir};
    for(unsigned i = 0; i < (size_t)2 * ISSUERS * GDS_ARRAY_SIZE(made); i++) {
        path name, file;
        CHECK(gds_path(name, sizeof(name), "%s%s", sub[i / 2 % ISSUERS],
                       made[i / 2 / ISSUERS]) == GDS_OK);
        (void)unlink(in(file, dirs[i % 2], name));
    }
    ca_dirs(x->caDir);
    ca_dirs(x->otherDir);
    x->ca = open_ca(x->caDir);
    x->other = open_ca(x->otherDir);
    return x->ca && x->other && CHECK(gds_store_open(x->db, &x->st) == GDS_OK) &&
           CHECK(gds_journal_open(x->journal, &x->j) == GDS_OK);
}

static void teardown(fixture *x) {
    gds_journal_close(x->j);
    gds_ca_close(x->ca);
    gds_ca_close(x->other);
    gds_store_close(x->st);
}

/* One certificate of each issuer, unregistered; one that RevokeCertificate
 * revoked, whose record stays. */
static void unregistered(fixture *x) {
    UA_Guid gone, stays;
    seed_app(x->st, &gone);
    CHECK(gds_guid_random(&stays) == GDS_OK);
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Stays");
    rec.applicationUri = UA_STRING("urn:opengds:test:stays");
    rec.applicationType = UA_APPLICATIONTYPE_CLIENT;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    CHECK(gds_store_app_insert(x->st, &stays, &rec) == GDS_OK);

    gds_ca_issued c[ISSUERS], kept;
    for(unsigned i = 0; i < ISSUERS; i++)
        if(sign(x->ca, x->j, i, &c[i]))
            store_cert(x->st, &gone, &c[i]);
    if(sign(x->ca, x->j, GDS_CA_ISSUER_RSA, &kept))
        store_cert(x->st, &stays, &kept);
    /* RevokeCertificate (OPC 10000-12 §7.9.6): the row stays, and matches */
    gds_buf serial = {0};
    CHECK(gds_store_cert_revoke(x->st, &stays, &kept.der, &serial) == GDS_OK);
    CHECK(gds_ca_revoke_issuer(x->ca, GDS_CA_ISSUER_RSA, &serial) == GDS_OK);
    gds_buf_free(&serial);
    seen s;
    gds_va_summary sum;
    gds_va_crl_result res;
    CHECK(with_crls(x->st, x->journal, &s, &sum, &res) == GDS_OK);
    CHECK_EQ_INT(sum.certificates, ISSUERS + 1);
    CHECK_EQ_INT(sum.findings, 0);
    CHECK_EQ_INT(res.crls, ISSUERS);
    CHECK_EQ_INT(res.revoked, 0);

    /* UnregisterApplication (§6.5.8): revoked, then removed with the rows */
    for(unsigned i = 0; i < ISSUERS; i++)
        CHECK(gds_ca_revoke_issuer(x->ca, (gds_ca_issuer)i, &c[i].serial) == GDS_OK);
    CHECK(gds_store_app_delete(x->st, &gone) == GDS_OK);
    for(unsigned i = 0; i < ISSUERS; i++)
        gds_ca_issued_clear(&c[i]);
    gds_ca_issued_clear(&kept);
}

static void removed_is_no_finding(fixture *x) {
    seen s;
    gds_va_summary sum;
    gds_va_crl_result res;
    CHECK(with_crls(x->st, x->journal, &s, &sum, &res) == GDS_OK);
    CHECK_EQ_INT(sum.certificates, 1);
    CHECK_EQ_INT(sum.issued, ISSUERS + 1);
    CHECK_EQ_INT(sum.findings, 0);
    CHECK_EQ_INT(res.revoked, ISSUERS);
    const char *const js[] = {x->journal};
    memset(&s, 0, sizeof(s));
    CHECK(gds_verify_audit(x->st, js, 1, collect, &s, &sum) == GDS_OK); /* as before */
    CHECK_EQ_INT(sum.findings, ISSUERS);
    CHECK_EQ_INT(s.count[GDS_VA_SIGNED_NOT_COMMITTED], ISSUERS);
    const char *const plain[] = {"--journal", x->journal, NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, plain, x->out), 0);
    CHECK(says(x->out, "8 issued entries, 7 revoked, record removed\n"));
    CHECK(says(x->out, "findings: 0\n"));
}

/* The journal alone, as copied from another node. */
static void copied_journal(fixture *x) {
    path crl[ISSUERS], cert[ISSUERS], f;
    for(unsigned i = 0; i < ISSUERS; i++) {
        in(crl[i], x->caDir, crlFiles[i]);
        in(cert[i], x->caDir, certFiles[i]);
    }
    copy_ca(x->caDir, x->copyDir, false, false);
    const char *const bare[] = {"--journal", x->copied, NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, bare, x->out), 1);
    CHECK(says(x->out, "\nno CRL: "));
    CHECK(says(x->out, "findings: 7\n"));
    const char *const unverified[] = {"--journal", x->copied, "--crl", crl[0], NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, unverified, x->out), 2);
    CHECK(says(x->out, "/ca/ca.crl: no CA certificate verifies this CRL\n"));
    const char *named[3 + 4 * ISSUERS] = {"--journal", x->copied};
    for(unsigned i = 0; i < ISSUERS; i++) {
        named[2 + 4 * i] = "--crl";
        named[3 + 4 * i] = crl[i];
        named[4 + 4 * i] = "--ca-cert";
        named[5 + 4 * i] = cert[i];
    }
    CHECK_EQ_INT(audit(x->gdsctl, x->db, named, x->out), 0);
    CHECK(says(x->out, "7 revoked, record removed\n"));
    /* the CA certificates beside a journal verify a CRL that is named */
    copy_ca(x->caDir, x->copyDir, true, false);
    const char *const beside[] = {"--journal", x->copied, "--crl", crl[0], NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, beside, x->out), 1);
    CHECK(says(x->out, "1 revoked, record removed\n")); /* the RSA CRL only */

    /* an expired CRL still proves the revocation */
    copy_ca(x->caDir, x->copyDir, true, true);
    resign_crl(x->caDir, in(f, x->copyDir, "ca.crl"), true, false);
    CHECK_EQ_INT(audit(x->gdsctl, x->db, bare, x->out), 0);
    CHECK(says(x->out, "7 revoked, record removed\n"));
}

/* Signed and never stored, and not revoked: still a finding, whatever
 * another CA says about that serial. */
static void never_stored(fixture *x) {
    gds_ca_issued lost;
    CHECK(sign(x->ca, x->j, GDS_CA_ISSUER_RSA, &lost));
    seen s;
    gds_va_summary sum;
    gds_va_crl_result res;
    CHECK(with_crls(x->st, x->journal, &s, &sum, &res) == GDS_OK);
    CHECK_EQ_INT(sum.findings, 1);
    CHECK_EQ_INT(res.revoked, ISSUERS);
    CHECK_EQ_INT(s.count[GDS_VA_SIGNED_NOT_COMMITTED], 1);
    const char *const plain[] = {"--journal", x->journal, NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, plain, x->out), 1);
    CHECK(says(x->out, "signed, not committed:"));

    /* another CA, of the same name, with that serial on its CRL */
    CHECK(gds_ca_revoke_issuer(x->other, GDS_CA_ISSUER_RSA, &lost.serial) == GDS_OK);
    gds_ca_issued_clear(&lost);
    path f;
    const char *const foreign[] = {"--journal", x->journal, "--crl",
                                   in(f, x->otherDir, "ca.crl"), NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, foreign, x->out), 2);
    CHECK(says(x->out, "/other/ca.crl: no CA certificate verifies this CRL\n"));
    /* and in place of the CA's own */
    copy_ca(x->caDir, x->copyDir, true, true);
    (void)copy(x->otherDir, x->copyDir, "ca.crl");
    CHECK(with_crls(x->st, x->copied, &s, &sum, &res) == GDS_ECRYPTO);
    CHECK_EQ_INT(sum.findings, 0); /* nothing was checked */
}

/* A certificate that is nobody's CA: self-signed, without basicConstraints. */
static bool plain_cert(gds_buf *out) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *c = X509_new();
    unsigned char *der = NULL;
    int len = 0;
    bool ok = key && c && X509_set_version(c, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(c), 7) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(c), -3600) != NULL &&
              X509_gmtime_adj(X509_getm_notAfter(c), 3600) != NULL &&
              X509_NAME_add_entry_by_txt(X509_get_subject_name(c), "CN", MBSTRING_ASC,
                                         (const unsigned char *)"not a CA", -1, -1, 0) == 1 &&
              X509_set_issuer_name(c, X509_get_subject_name(c)) == 1 &&
              X509_set_pubkey(c, key) == 1 && X509_sign(c, key, EVP_sha256()) > 0;
    if(ok)
        len = i2d_X509(c, &der);
    ok = ok && len > 0 && gds_buf_dup(der, (size_t)len, out) == GDS_OK;
    OPENSSL_free(der);
    X509_free(c);
    EVP_PKEY_free(key);
    return ok;
}

/* verify-audit on the copied journal cannot check, and says why. */
static void refused(fixture *x, const char *why) {
    const char *const bare[] = {"--journal", x->copied, NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, bare, x->out), 2);
    CHECK(says(x->out, why));
}

static void damaged_files(fixture *x) {
    path f;
    /* a changed signature */
    copy_ca(x->caDir, x->copyDir, true, true);
    gds_buf b = {0};
    if(CHECK(gds_file_read(in(f, x->copyDir, "nistP384/ca.crl"), 1 << 20, &b) == GDS_OK)) {
        b.data[b.len - 4] ^= 1;
        CHECK(gds_file_write_atomic(f, b.data, b.len, 0600) == GDS_OK);
    }
    gds_buf_free(&b);
    refused(x, "/nistP384/ca.crl: no CA certificate verifies this CRL\n");

    /* the CA's signature, but not its name */
    copy_ca(x->caDir, x->copyDir, true, true);
    resign_crl(x->caDir, in(f, x->copyDir, "ca.crl"), false, true);
    refused(x, "/copy/ca.crl: no CA certificate verifies this CRL\n");

    /* files that are not what they are named */
    CHECK(gds_file_write_atomic(f, "not a CRL", 9, 0600) == GDS_OK);
    refused(x, "/copy/ca.crl: not a CRL in DER\n");
    copy_ca(x->caDir, x->copyDir, true, true);
    CHECK(gds_file_write_atomic(in(f, x->copyDir, "ca.der"), "junk", 4, 0600) == GDS_OK);
    refused(x, "/copy/ca.der: not a certificate in DER\n");
    /* a certificate that is no CA's proves no CRL */
    gds_buf plain = {0};
    if(CHECK(plain_cert(&plain)))
        CHECK(gds_file_write_atomic(f, plain.data, plain.len, 0600) == GDS_OK);
    gds_buf_free(&plain);
    refused(x, "/copy/ca.der: not a CA certificate that may sign CRLs\n");
    /* and a file that is none is not opened: a FIFO would wait for ever */
    copy_ca(x->caDir, x->copyDir, true, true);
    CHECK(unlink(in(f, x->copyDir, "ca.crl")) == 0 && mkfifo(f, 0600) == 0);
    refused(x, "/copy/ca.crl: not a regular file (a link is not followed)\n");
    CHECK(unlink(f) == 0);
    const char *const missing[] = {"--journal", x->journal, "--crl", in(f, x->dir, "none.crl"),
                                   NULL};
    CHECK_EQ_INT(audit(x->gdsctl, x->db, missing, x->out), 2);
    CHECK(says(x->out, "/none.crl: no such file\n"));
}

static void test_revoked(const char *top, const char *gdsctl) {
    fixture x;
    if(setup(&x, top, gdsctl)) {
        unregistered(&x);
        removed_is_no_finding(&x);
        copied_journal(&x);
        never_stored(&x);
        damaged_files(&x);
    }
    teardown(&x);
}

int main(int argc, char **argv) {
    if(argc < 3) {
        fprintf(stderr, "usage: %s <dir> <gdsctl>\n", argv[0]);
        return 2;
    }
    char db[1024], j1[1024], j2[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(j1, sizeof(j1), "%s/node1.journal", argv[1]) == GDS_OK);
    CHECK(gds_path(j2, sizeof(j2), "%s/node2.journal", argv[1]) == GDS_OK);
    (void)unlink(db);
    (void)unlink(j1);
    (void)unlink(j2);
    const char *const js[] = {j1, j2};

    gds_store *st = NULL;
    gds_journal *n1 = NULL, *n2 = NULL;
    if(!CHECK(gds_store_open(db, &st) == GDS_OK) || !CHECK(gds_journal_open(j1, &n1) == GDS_OK) ||
       !CHECK(gds_journal_open(j2, &n2) == GDS_OK))
        return CHECK_DONE();
    UA_Guid app;
    seed_app(st, &app);

    /* node 1 was primary for serials 1-3, then node 2 for 4-5. Serial 3
     * was signed, but the store write was lost in the failover. */
    for(uint8_t i = 1; i <= 3; i++)
        issue(n1, i);
    for(uint8_t i = 4; i <= 5; i++)
        issue(n2, i);
    commit(st, &app, 1, 'a');
    commit(st, &app, 2, 'a');
    commit(st, &app, 4, 'a');
    commit(st, &app, 5, 'a');

    seen s;
    gds_va_summary sum;
    verify(st, js, &s, &sum);
    CHECK_EQ_INT(sum.certificates, 4);
    CHECK_EQ_INT(sum.auditRows, 1);
    CHECK_EQ_INT(sum.issued, 5);
    CHECK_EQ_INT(sum.findings, 1);
    CHECK_EQ_INT(s.count[GDS_VA_SIGNED_NOT_COMMITTED], 1);
    CHECK(s.last[GDS_VA_SIGNED_NOT_COMMITTED].journal == 0 &&
          s.last[GDS_VA_SIGNED_NOT_COMMITTED].seq == 3);
    CHECK_EQ_INT(run_gdsctl(argv[2], db, j1, j2), 1);

    /* committed after all: clean */
    commit(st, &app, 3, 'a');
    verify(st, js, &s, &sum);
    CHECK_EQ_INT(sum.findings, 0);
    CHECK_EQ_INT(run_gdsctl(argv[2], db, j1, j2), 0);

    /* a certificate no signer journalled, one in both journals, and one
     * whose stored DER is not what the signer issued */
    commit(st, &app, 6, 'a');
    issue(n2, 1);
    issue(n1, 7);
    commit(st, &app, 7, 'b');
    verify(st, js, &s, &sum);
    CHECK_EQ_INT(s.count[GDS_VA_NOT_JOURNALLED], 1);
    CHECK(UA_Guid_equal(&s.last[GDS_VA_NOT_JOURNALLED].appId, &app));
    CHECK_EQ_INT(s.count[GDS_VA_SEVERAL_ENTRIES], 2);
    CHECK_EQ_INT(s.count[GDS_VA_DIGEST_MISMATCH], 1);
    CHECK_EQ_INT(s.count[GDS_VA_SIGNED_NOT_COMMITTED], 0);
    CHECK_EQ_INT(sum.findings, 4);

    /* a changed journal line breaks its chain */
    gds_journal_close(n2);
    n2 = NULL;
    tamper(j2, 2);
    verify(st, js, &s, &sum);
    CHECK_EQ_INT(s.count[GDS_VA_JOURNAL_BROKEN], 1);
    CHECK(s.last[GDS_VA_JOURNAL_BROKEN].journal == 1 && s.last[GDS_VA_JOURNAL_BROKEN].seq == 2);
    CHECK(gds_journal_open(j2, &n2) == GDS_ESTATE); /* a signer will not extend it */
    CHECK_EQ_INT(run_gdsctl(argv[2], db, j1, j2), 1);

    gds_journal_close(n1);
    gds_journal_close(n2);
    gds_store_close(st);
    test_revoked(argv[1], argv[2]);
    return CHECK_DONE();
}
