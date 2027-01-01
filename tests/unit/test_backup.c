/* OpenGDS unit test: gdsctl backup and restore. One encrypted archive holds
 * a snapshot of the store and the CA directory with its sub-directories,
 * including the signer's issuance journal. Restore puts them in place only
 * after the archive decrypts and authenticates, and only when the store's
 * audit chain and the journals verify.
 *
 * The CA directory of the main case is made by the CA code itself (the ECC
 * CAs in nistP256/ and nistP384/, the token key in token/), so the backup
 * is tested against the layout the CA really writes.
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <sqlite3.h>

#include <dirent.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "backup.h"
#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "common/ids.h"
#include "journal.h"
#include "migrate.h"
#include "store.h"
#include "common/banned.h"

extern char **environ;

#define COST 10 /* scrypt cost for the test; gdsctl defaults to 17 */
#define MAX_ARCHIVE ((size_t)1 << 24)
#define TORN "4 1 ISSUED 0" /* a journal line the signer was still writing */
#define SERVICE_URI "urn:opengds:test:backup/AuthorizationService"

static const uint8_t keyPem[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nnot a real key\n";
static const uint8_t caDer[] = {0x30, 0x82, 0x01, 0x02, 0xca};
static uint8_t passBytes[] = "correct horse battery staple";
static uint8_t wrongBytes[] = "correct horse battery stapler";
static uint8_t caPassBytes[] = "the CA key passphrase";
static const gds_buf pass = {passBytes, sizeof(passBytes) - 1};
static const gds_buf wrong = {wrongBytes, sizeof(wrongBytes) - 1};
static const gds_buf caPass = {caPassBytes, sizeof(caPassBytes) - 1};

/* ---- a store and a journal, as in test_verify_audit.c ---- */

typedef struct {
    uint8_t serial[1];
    uint8_t der[16];
    gds_ca_issued issued;
} fake;

static void make(fake *f, uint8_t serial) {
    f->serial[0] = serial;
    memset(f->der, 'a', sizeof(f->der));
    f->der[0] = serial;
    f->issued.serial = (gds_buf){f->serial, sizeof(f->serial)};
    f->issued.der = (gds_buf){f->der, sizeof(f->der)};
    f->issued.notBefore = 1;
    f->issued.notAfter = 2;
}

static void issue(gds_journal *j, uint8_t serial) {
    fake f;
    make(&f, serial);
    UA_Guid req;
    CHECK(gds_guid_random(&req) == GDS_OK);
    CHECK(gds_journal_issued(j, &req, &f.issued) == GDS_OK);
}

static void commit(gds_store *st, const UA_Guid *app, uint8_t serial) {
    fake f;
    make(&f, serial);
    CHECK(gds_store_cert_add(st, app, 615, 12557, &f.issued.serial, &f.issued.der, 1, 2) ==
          GDS_OK);
}

static void seed_app(gds_store *st, UA_Guid *app) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Backed up");
    rec.applicationUri = UA_STRING("urn:opengds:test:backup");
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

/* A store with one application and the certificates 1 and 2, and a journal
 * that issued 1, 2 and 3: serial 3 was signed, but the store never got it. */
static void seed(const char *db, const char *journal, gds_store **st, UA_Guid *app) {
    gds_journal *j = NULL;
    if(!CHECK(gds_store_open(db, st) == GDS_OK) ||
       !CHECK(gds_journal_open(journal, &j) == GDS_OK))
        return;
    seed_app(*st, app);
    for(uint8_t i = 1; i <= 3; i++)
        issue(j, i);
    commit(*st, app, 1);
    commit(*st, app, 2);
    gds_journal_close(j);
}

/* ---- helpers ---- */

typedef char path[1024];

typedef struct {
    path dir, db, ca, journal, other, dest;
    const char *gdsctl;
} paths;

/* a followed by b; out must be neither of them. */
static const char *join(path out, const char *a, const char *b) {
    CHECK(gds_path(out, sizeof(path), "%s%s", a, b) == GDS_OK);
    return out;
}

/* The entry `name` of the directory. */
static const char *in(path out, const char *dir, const char *name) {
    CHECK(gds_path(out, sizeof(path), "%s/%s", dir, name) == GDS_OK);
    return out;
}

static bool same_file(const char *a, const char *b, size_t *len) {
    gds_buf x = {0}, y = {0};
    bool eq = gds_file_read(a, 1 << 20, &x) == GDS_OK && gds_file_read(b, 1 << 20, &y) == GDS_OK &&
              x.len == y.len && memcmp(x.data, y.data, x.len) == 0;
    if(len)
        *len = x.len;
    gds_buf_free(&x);
    gds_buf_free(&y);
    return eq;
}

static bool exists(const char *p) {
    struct stat sb;
    return lstat(p, &sb) == 0;
}

/* The permission bits, or -1. */
static int mode_of(const char *p) {
    struct stat sb;
    return lstat(p, &sb) == 0 ? (int)(sb.st_mode & 07777) : -1;
}

static void put_file(const char *p, const void *data, size_t len) {
    CHECK(gds_file_write_atomic(p, data, len, 0600) == GDS_OK);
}

/* How many entries the directory has; -1 when it cannot be read. */
static int entries_in(const char *dir) {
    DIR *d = opendir(dir);
    if(!d)
        return -1;
    int n = 0;
    const struct dirent *e;
    while((e = readdir(d)) != NULL)
        if(strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            n++;
    (void)closedir(d);
    return n;
}

/* Removes the directory with its files and empty directories. */
static void rm_files(const char *dir) {
    DIR *d = opendir(dir);
    const struct dirent *e;
    while(d && (e = readdir(d)) != NULL) {
        path p;
        if(strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0 ||
           gds_path(p, sizeof(p), "%s/%s", dir, e->d_name) != GDS_OK)
            continue;
        if(unlink(p) != 0)
            (void)rmdir(p);
    }
    if(d)
        (void)closedir(d);
    (void)rmdir(dir);
}

/* Removes a directory like a CA directory: files and sub-directories. */
static void rm_tree(const char *dir) {
    DIR *d = opendir(dir);
    const struct dirent *e;
    while(d && (e = readdir(d)) != NULL) {
        path p;
        if(strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0 ||
           gds_path(p, sizeof(p), "%s/%s", dir, e->d_name) != GDS_OK)
            continue;
        if(unlink(p) != 0)
            rm_files(p);
    }
    if(d)
        (void)closedir(d);
    (void)rmdir(dir);
}

/* Removes a directory of files and of directories like CA directories. */
static void rm_trees(const char *dir) {
    DIR *d = opendir(dir);
    const struct dirent *e;
    while(d && (e = readdir(d)) != NULL) {
        path p;
        if(strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0 ||
           gds_path(p, sizeof(p), "%s/%s", dir, e->d_name) != GDS_OK)
            continue;
        if(unlink(p) != 0)
            rm_tree(p);
    }
    if(d)
        (void)closedir(d);
    (void)rmdir(dir);
}

static void clean(const char *db, const char *ca) {
    rm_tree(ca);
    (void)unlink(db);
}

/* Nothing of a failed restore is left behind. */
static void nothing_left(const char *db, const char *ca) {
    static const char *const made[] = {"", "-wal", "-shm", "-journal", ".restoring",
                                       ".restoring-wal", ".restoring-shm", ".restoring-journal",
                                       ".restoring-plain"};
    path p;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(made); i++)
        CHECK(!exists(join(p, db, made[i])));
    CHECK(!exists(ca));
    CHECK(!exists(join(p, ca, ".restoring")));
}

/* Nothing of a failed backup is left behind. */
static void no_archive(const char *archive) {
    path p;
    CHECK(!exists(archive));
    CHECK(!exists(join(p, archive, ".partial")));
    CHECK(!exists(join(p, archive, ".store")));
}

/* The program's exit status, or -1. errTo: the file its stderr goes to, or
 * NULL. */
static int run_to(char *const argv[], const char *errTo) {
    posix_spawn_file_actions_t fa;
    pid_t pid = 0;
    int status = 0;
    if(posix_spawn_file_actions_init(&fa) != 0)
        return -1;
    bool ok = (!errTo || posix_spawn_file_actions_addopen(
                             &fa, 2, errTo, O_WRONLY | O_CREAT | O_TRUNC, 0600) == 0) &&
              posix_spawn(&pid, argv[0], &fa, NULL, argv, environ) == 0 &&
              waitpid(pid, &status, 0) == pid && WIFEXITED(status);
    (void)posix_spawn_file_actions_destroy(&fa);
    return ok ? WEXITSTATUS(status) : -1;
}

static int run(char *const argv[]) {
    return run_to(argv, NULL);
}

/* Does the text file hold this path, followed by this? */
static bool says(const char *file, const char *p, const char *what) {
    path want;
    gds_buf b = {0};
    bool yes = gds_path(want, sizeof(want), "%s%s", p, what) == GDS_OK &&
               gds_file_read(file, 1 << 16, &b) == GDS_OK &&
               gds_buf_append(&b, "", 1, 1 << 17) == GDS_OK &&
               strstr((const char *)b.data, want) != NULL;
    gds_buf_free(&b);
    return yes;
}

#define ARG(s) ((char *)(uintptr_t)(s))

/* ---- the archive format from outside: backup.h, written again here ----
 * So an archive made by this file restores (the format did not move), and
 * archives that authenticate but hold what gdsctl never writes can be made. */

#define HDR 40 /* magic 8, scrypt id and parameters 4, salt 16, nonce 12 */
#define TAG 16
#define T_STORE 1
#define T_CA 2

static const uint8_t magic[8] = {'O', 'G', 'D', 'S', 'B', 'A', 'K', '1'};

static bool archive_key(const uint8_t *header, uint8_t key[32]) {
    return EVP_PBE_scrypt((const char *)pass.data, pass.len, header + 12, 16,
                          (uint64_t)1 << header[9], header[10], header[11], 0, key, 32) == 1;
}

/* AES-256-GCM over in, the header as additional data; the tag is read
 * (decrypt) or written (encrypt). */
static bool archive_crypt(bool enc, const uint8_t *header, const uint8_t *in, size_t n,
                          uint8_t *out, uint8_t *tag) {
    uint8_t key[32];
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len = 0, last = 0;
    bool ok = c && archive_key(header, key) &&
              EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL, enc) == 1 &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
              EVP_CipherInit_ex(c, NULL, NULL, key, header + 28, enc) == 1 &&
              EVP_CipherUpdate(c, NULL, &len, header, HDR) == 1 &&
              EVP_CipherUpdate(c, out, &len, in, (int)n) == 1 && (size_t)len == n;
    if(ok && !enc)
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG, tag) == 1;
    ok = ok && EVP_CipherFinal_ex(c, out + len, &last) == 1 && last == 0;
    if(ok && enc)
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* The entry stream of an archive. */
static bool archive_read(const char *file, gds_buf *stream) {
    gds_buf a = {0};
    stream->data = NULL;
    stream->len = 0;
    bool ok = gds_file_read(file, MAX_ARCHIVE, &a) == GDS_OK && a.len > HDR + TAG &&
              memcmp(a.data, magic, sizeof(magic)) == 0;
    size_t n = ok ? a.len - HDR - TAG : 0;
    if(ok)
        ok = (stream->data = malloc(n)) != NULL &&
             archive_crypt(false, a.data, a.data + HDR, n, stream->data, a.data + HDR + n);
    stream->len = n;
    if(!ok)
        gds_buf_free(stream);
    gds_buf_free(&a);
    return ok;
}

/* A new archive with this entry stream. */
static bool archive_write(const char *file, const gds_buf *stream) {
    uint8_t *a = malloc(HDR + stream->len + TAG);
    if(!a)
        return false;
    memcpy(a, magic, sizeof(magic));
    a[8] = 1; /* scrypt */
    a[9] = COST;
    a[10] = 8;
    a[11] = 1;
    bool ok = RAND_bytes(a + 12, 28) == 1 &&
              archive_crypt(true, a, stream->data, stream->len, a + HDR, a + HDR + stream->len) &&
              gds_file_write_atomic(file, a, HDR + stream->len + TAG, 0600) == GDS_OK;
    free(a);
    return ok;
}

static void put(gds_buf *b, const void *p, size_t n) {
    CHECK(gds_buf_append(b, p, n, MAX_ARCHIVE) == GDS_OK);
}

/* One entry whose head says `size` bytes follow; dataLen bytes do. */
static void put_entry(gds_buf *b, uint8_t type, const void *name, size_t nameLen, uint64_t size,
                      const void *data, size_t dataLen) {
    uint8_t h[11] = {type, (uint8_t)(nameLen >> 8), (uint8_t)nameLen};
    for(size_t i = 0; i < 8; i++)
        h[3 + i] = (uint8_t)(size >> (8 * (7 - i)));
    put(b, h, 3);
    put(b, name, nameLen);
    put(b, h + 3, 8);
    put(b, data, dataLen);
}

/* A CA entry with a few bytes of content. */
static void put_ca(gds_buf *b, const char *name) {
    put_entry(b, T_CA, name, strlen(name), 7, "content", 7);
}

static void put_end(gds_buf *b) {
    put(b, "", 1);
}

/* The entry at *at: false at the end marker or when the stream is cut. */
static bool next_entry(const gds_buf *s, size_t *at, uint8_t *type, char name[256],
                       const uint8_t **data, size_t *size) {
    if(*at + 3 > s->len || s->data[*at] == 0)
        return false;
    size_t nameLen = (size_t)s->data[*at + 1] << 8 | s->data[*at + 2];
    if(nameLen > 255 || *at + 3 + nameLen + 8 > s->len)
        return false;
    *type = s->data[*at];
    memcpy(name, s->data + *at + 3, nameLen);
    name[nameLen] = '\0';
    uint64_t sz = 0;
    for(size_t i = 0; i < 8; i++)
        sz = sz << 8 | s->data[*at + 3 + nameLen + i];
    *data = s->data + *at + 3 + nameLen + 8;
    if(sz > s->len - (*at + 3 + nameLen + 8))
        return false;
    *size = (size_t)sz;
    *at += 3 + nameLen + 8 + *size;
    return true;
}

/* The archive's entries are the store and then exactly these CA files. */
static void check_entries(const char *archive, const char *const *names, size_t n) {
    gds_buf s = {0};
    if(!CHECK(archive_read(archive, &s)))
        return;
    size_t at = 0, size = 0, i = 0;
    uint8_t type = 0;
    char name[256];
    const uint8_t *data = NULL;
    CHECK(next_entry(&s, &at, &type, name, &data, &size) && type == T_STORE &&
          strcmp(name, "store.db") == 0);
    for(; next_entry(&s, &at, &type, name, &data, &size); i++)
        CHECK(i < n && type == T_CA && strcmp(name, names[i]) == 0);
    CHECK_EQ_INT(i, n);
    CHECK(at + 1 == s.len); /* the end marker, and nothing after it */
    gds_buf_free(&s);
}

/* ---- a CA directory without sub-directories ---- */

static const char *const flatFiles[] = {"ca.der", "ca.key.pem", GDS_JOURNAL_FILE};

static void setup(const paths *p, gds_store **st, UA_Guid *app) {
    CHECK(gds_mkdirs(p->ca, 0700) == GDS_OK);
    path f;
    CHECK(gds_file_write_atomic(in(f, p->ca, "ca.key.pem"), keyPem, sizeof(keyPem) - 1, 0600) ==
          GDS_OK);
    CHECK(gds_file_write_atomic(in(f, p->ca, "ca.der"), caDer, sizeof(caDer), 0644) == GDS_OK);
    seed(p->db, p->journal, st, app);
    gds_buf j = {0};
    CHECK(gds_file_read(p->journal, MAX_ARCHIVE, &j) == GDS_OK);
    put(&j, TORN, strlen(TORN));
    put_file(p->journal, j.data, j.len);
    gds_buf_free(&j);
}

static void test_round_trip(const paths *p, const char *archive) {
    path db, ca, a, b;
    join(db, p->dest, "/restored.db");
    join(ca, p->dest, "/restored-ca");
    gds_restore_summary sum;
    check_entries(archive, flatFiles, 3); /* as before there were sub-directories */

    CHECK(gds_backup_restore(archive, &wrong, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_ECRYPTO);
    nothing_left(db, ca);

    mode_t old = umask(0); /* the modes do not come from the umask */
    gds_status r = gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum);
    (void)umask(old);
    if(!CHECK(r == GDS_OK))
        return;
    CHECK_EQ_INT(sum.entries, 4); /* the store and three CA files */
    CHECK_EQ_INT(sum.va.certificates, 2);
    CHECK_EQ_INT(sum.va.auditRows, 1);
    CHECK_EQ_INT(sum.va.issued, 3);
    CHECK_EQ_INT(sum.va.findings, 1); /* serial 3: signed, not committed */
    CHECK_EQ_INT(sum.blocking, 0);
    for(size_t i = 0; i < 2; i++) {
        CHECK(same_file(in(a, p->ca, flatFiles[i]), in(b, ca, flatFiles[i]), NULL));
        CHECK_EQ_INT(mode_of(b), 0600);
    }
    /* the journal up to its last complete line */
    in(b, ca, GDS_JOURNAL_FILE);
    size_t full = 0, cut = 0;
    CHECK(!same_file(p->journal, b, &full));
    (void)same_file(b, b, &cut);
    CHECK_EQ_INT(full, cut + strlen(TORN));
    gds_journal *j = NULL;
    CHECK(gds_journal_open(b, &j) == GDS_OK); /* a signer can go on with it */
    gds_journal_close(j);
    CHECK_EQ_INT(mode_of(ca), 0700);
    CHECK_EQ_INT(mode_of(db), 0600);
    CHECK_EQ_INT(entries_in(ca), 3);
    gds_store *st = NULL;
    int64_t rows = 0, bad = 0;
    if(CHECK(gds_store_open(db, &st) == GDS_OK)) /* the daemon opens it read-write */
        CHECK(gds_store_audit_verify(st, &rows, &bad) == GDS_OK && rows == 1 && bad == 0);
    gds_store_close(st);

    /* never over existing files */
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_EEXISTS);
    clean(db, ca);
    (void)unlink(join(a, db, "-wal")); /* the store was opened read-write above */
    (void)unlink(join(a, db, "-shm"));
}

/* A changed byte anywhere: nothing is restored, the second time as the
 * first. */
static void test_tampered(const char *archive, const char *dest) {
    path copy, db, ca;
    join(copy, dest, "/tampered.ogdsbak");
    join(db, dest, "/t.db");
    join(ca, dest, "/t-ca");
    gds_buf b = {0};
    if(!CHECK(gds_file_read(archive, MAX_ARCHIVE, &b) == GDS_OK) || !CHECK(b.len > 200))
        return;
    size_t at[] = {9, 40, b.len / 2, b.len - 1};
    for(size_t i = 0; i < 4; i++) {
        b.data[at[i]] ^= 0x01;
        CHECK(gds_file_write_atomic(copy, b.data, b.len, 0600) == GDS_OK);
        gds_restore_summary sum;
        gds_status r = gds_backup_restore(copy, &pass, db, ca, NULL, 0, NULL, NULL, &sum);
        CHECK(r == GDS_ECRYPTO || r == GDS_EINVAL);
        nothing_left(db, ca);
        CHECK(gds_backup_restore(copy, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == r);
        nothing_left(db, ca);
        b.data[at[i]] ^= 0x01;
    }
    gds_buf_free(&b);
    (void)unlink(copy);
}

/* ---- what is in the way of a restore or a backup ---- */

/* A restore that must stop with GDS_EEXISTS because of `blocker`, which it
 * must leave as it is. */
static void blocked_by(const char *archive, const char *db, const char *ca, const char *blocker) {
    gds_restore_summary sum;
    put_file(blocker, "x", 1);
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_EEXISTS);
    size_t len = 0;
    CHECK(same_file(blocker, blocker, &len) && len == 1);
    CHECK(unlink(blocker) == 0);
    nothing_left(db, ca);
}

typedef struct {
    const char *file; /* made when the check reports its first finding */
    const char *dir;
} appear;

static void appears(void *ctx, const gds_va_finding *f) {
    const appear *a = ctx;
    (void)f;
    if(a->file && !exists(a->file))
        put_file(a->file, "x", 1);
    if(a->dir && !exists(a->dir))
        CHECK(mkdir(a->dir, 0700) == 0);
}

static void test_in_the_way(const char *archive, const char *dest) {
    path db, ca, p, q;
    join(db, dest, "/w.db");
    join(ca, dest, "/w-ca");
    gds_restore_summary sum;
    /* side files of an earlier store: SQLite would apply them to the
     * restored one */
    blocked_by(archive, db, ca, join(p, db, "-wal"));
    blocked_by(archive, db, ca, join(p, db, "-shm"));
    blocked_by(archive, db, ca, join(p, db, "-journal"));
    /* what an interrupted restore left */
    blocked_by(archive, db, ca, join(p, db, ".restoring"));
    blocked_by(archive, db, ca, join(p, db, ".restoring-plain"));
    blocked_by(archive, db, ca, join(p, db, ".restoring-wal"));
    join(p, ca, ".restoring");
    CHECK(mkdir(p, 0700) == 0);
    put_file(join(q, p, "/left"), "x", 1);
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_EEXISTS);
    CHECK(exists(q)); /* not this restore's: left alone */
    rm_tree(p);
    nothing_left(db, ca);

    /* a target that appears while the check runs is not replaced */
    appear a = {db, NULL};
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, appears, &a, &sum) == GDS_EEXISTS);
    size_t len = 0;
    CHECK(same_file(db, db, &len) && len == 1);
    CHECK(unlink(db) == 0);
    nothing_left(db, ca);
    a = (appear){NULL, ca};
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, appears, &a, &sum) == GDS_EEXISTS);
    CHECK_EQ_INT(entries_in(ca), 0);
    CHECK(rmdir(ca) == 0);
    nothing_left(db, ca);
}

static void test_backup_in_the_way(const paths *p) {
    path archive, q;
    join(archive, p->dest, "/w.ogdsbak");
    static const char *const made[] = {".partial", ".store"};
    for(size_t i = 0; i < 2; i++) {
        put_file(join(q, archive, made[i]), "x", 1);
        CHECK(gds_backup_create(p->db, p->ca, archive, &pass, COST) == GDS_EEXISTS);
        size_t len = 0;
        CHECK(same_file(q, q, &len) && len == 1);
        CHECK(unlink(q) == 0);
        no_archive(archive);
    }
}

/* ---- what a CA directory may hold ---- */

/* The backup of p->db and ca is refused with `want`, and leaves nothing. */
static void refused(const paths *p, const char *ca, gds_status want) {
    path archive;
    join(archive, p->dest, "/odd.ogdsbak");
    int before = entries_in(p->dest);
    (void)alarm(120); /* a backup that waits on a FIFO would wait for ever */
    CHECK(gds_backup_create(p->db, ca, archive, &pass, COST) == want);
    (void)alarm(0);
    no_archive(archive);
    CHECK_EQ_INT(entries_in(p->dest), before);
}

static void copy_file(const char *from, const char *to) {
    gds_buf b = {0};
    if(CHECK(gds_file_read(from, 1 << 20, &b) == GDS_OK))
        put_file(to, b.data, b.len);
    gds_buf_free(&b);
}

/* Links, FIFOs and directories two levels down are refused: the backup
 * copies regular files only and follows no link below the CA directory. */
static void test_refusals(const paths *p, const char *odd) {
    path a, b;
    CHECK(symlink("ca.der", join(a, odd, "/link")) == 0);
    refused(p, odd, GDS_EINVAL);
    CHECK(unlink(a) == 0);
    CHECK(symlink("sub", join(a, odd, "/dirlink")) == 0);
    refused(p, odd, GDS_EINVAL);
    CHECK(unlink(a) == 0);
    CHECK(symlink("../ca.der", join(a, odd, "/sub/link")) == 0);
    refused(p, odd, GDS_EINVAL);
    CHECK(unlink(a) == 0);
    CHECK(mkdir(join(a, odd, "/sub/deep"), 0700) == 0);
    refused(p, odd, GDS_EINVAL);
    CHECK(rmdir(a) == 0);
    CHECK(mkfifo(join(a, odd, "/fifo"), 0600) == 0);
    refused(p, odd, GDS_EINVAL);
    CHECK(unlink(a) == 0);
    CHECK(mkfifo(join(a, odd, "/sub/fifo"), 0600) == 0);
    refused(p, odd, GDS_EINVAL);
    CHECK(unlink(a) == 0);
    if(geteuid() != 0) { /* root can read every file */
        put_file(join(a, odd, "/sub/secret"), "x", 1);
        CHECK(chmod(a, 0) == 0);
        refused(p, odd, GDS_EIO);
        CHECK(unlink(a) == 0);
    }

    /* limits: 255 bytes for a name below the CA directory, 64 files */
    char longName[201];
    memset(longName, 'n', sizeof(longName) - 1);
    longName[sizeof(longName) - 1] = '\0';
    CHECK(mkdir(in(a, odd, longName), 0700) == 0);
    put_file(in(b, a, longName), "x", 1); /* 200 + 1 + 200 bytes */
    refused(p, odd, GDS_ETOOBIG);
    rm_files(a);
    CHECK(mkdir(join(a, odd, "/many"), 0700) == 0);
    for(int i = 0; i < GDS_BACKUP_MAX_FILES; i++) {
        CHECK(gds_path(b, sizeof(b), "%s/%d", a, i) == GDS_OK);
        put_file(b, "x", 1);
    }
    refused(p, odd, GDS_ETOOBIG);
    rm_files(a);
}

/* A hand-made CA directory with sub-directories: what is refused, an empty
 * sub-directory, and a file named like the journal that is not the journal. */
static void test_odd_dir(const paths *p) {
    path odd, a, b, archive, db, ca;
    static const uint8_t junk[] = "not a journal, and no line end";
    join(odd, p->dir, "/odd-ca");
    join(archive, p->dest, "/odd.ogdsbak");
    join(db, p->dest, "/o.db");
    join(ca, p->dest, "/o-ca");
    CHECK(gds_mkdirs(join(a, odd, "/sub"), 0700) == GDS_OK);
    CHECK(mkdir(join(a, odd, "/empty"), 0700) == 0);
    for(size_t i = 0; i < 3; i++)
        copy_file(in(a, p->ca, flatFiles[i]), in(b, odd, flatFiles[i]));
    put_file(join(a, odd, "/sub/" GDS_JOURNAL_FILE), junk, sizeof(junk) - 1);
    put_file(join(a, odd, "/sub/x"), "x", 1);
    test_refusals(p, odd);

    if(!CHECK(gds_backup_create(p->db, odd, archive, &pass, COST) == GDS_OK))
        return;
    static const char *const names[] = {"ca.der", "ca.key.pem", GDS_JOURNAL_FILE,
                                        ("sub/" GDS_JOURNAL_FILE), "sub/x"};
    check_entries(archive, names, 5);
    gds_restore_summary sum;
    if(!CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_OK))
        return;
    CHECK_EQ_INT(sum.entries, 6);
    CHECK_EQ_INT(sum.va.issued, 3);   /* read from the journal at the top only */
    CHECK_EQ_INT(sum.va.findings, 1); /* and no "journal broken" for the other */
    /* the journal is cut to whole lines, the file of that name below is not */
    size_t full = 0, cut = 0;
    CHECK(!same_file(join(a, odd, "/" GDS_JOURNAL_FILE), join(b, ca, "/" GDS_JOURNAL_FILE), &full));
    (void)same_file(b, b, &cut);
    CHECK_EQ_INT(full, cut + strlen(TORN));
    CHECK(same_file(join(a, odd, "/sub/" GDS_JOURNAL_FILE), join(b, ca, "/sub/" GDS_JOURNAL_FILE),
                    NULL));
    CHECK(same_file(join(a, odd, "/sub/x"), join(b, ca, "/sub/x"), NULL));
    CHECK_EQ_INT(mode_of(join(b, ca, "/sub")), 0700);
    CHECK(!exists(join(b, ca, "/empty"))); /* nothing to restore in it */
    CHECK_EQ_INT(entries_in(ca), 4);
    clean(db, ca);
    (void)unlink(archive);

    /* what the user names may be a link: the CA directory, and the
     * directory the archive goes to */
    join(a, p->dir, "/odd-link");
    join(b, p->dir, "/dest-link");
    CHECK(symlink("odd-ca", a) == 0);
    CHECK(symlink("dest", b) == 0);
    CHECK(gds_backup_create(p->db, a, join(db, b, "/odd.ogdsbak"), &pass, COST) == GDS_OK);
    check_entries(archive, names, 5);
    CHECK_EQ_INT(mode_of(archive), 0600);
    CHECK(unlink(a) == 0);
    CHECK(unlink(b) == 0);
    (void)unlink(archive);
}

/* ---- archives that authenticate but hold what gdsctl never writes ---- */

typedef struct {
    const paths *p;
    gds_buf good;    /* the entries of a good flat archive, without the end marker */
    size_t caAt;     /* where its CA entries start */
    const uint8_t *store;
    size_t storeLen;
    path archive, db, ca;
} bench;

/* Restores an archive with this entry stream. A refusal leaves nothing, in
 * the place of the restore or anywhere near it. */
static gds_status restore_stream(const bench *b, const gds_buf *stream, gds_restore_summary *sum) {
    memset(sum, 0, sizeof(*sum));
    if(!CHECK(archive_write(b->archive, stream)))
        return GDS_EIO;
    int inDest = entries_in(b->p->dest), inDir = entries_in(b->p->dir);
    gds_status r = gds_backup_restore(b->archive, &pass, b->db, b->ca, NULL, 0, NULL, NULL, sum);
    if(r != GDS_OK) {
        nothing_left(b->db, b->ca);
        CHECK_EQ_INT(entries_in(b->p->dest), inDest);
        CHECK_EQ_INT(entries_in(b->p->dir), inDir);
    }
    CHECK(unlink(b->archive) == 0);
    return r;
}

/* The good entries, then the CA entries given (names with their lengths),
 * then the end marker: restore must answer `want`. */
static void with_names(const bench *b, const char *const *names, const size_t *lens, size_t n,
                       gds_status want) {
    gds_buf s = {0};
    put(&s, b->good.data, b->good.len);
    for(size_t i = 0; i < n; i++)
        put_entry(&s, T_CA, names[i], lens[i], 7, "content", 7);
    put_end(&s);
    gds_restore_summary sum;
    gds_status r = restore_stream(b, &s, &sum);
    if(!CHECK(r == want))
        fprintf(stderr, "  entry \"%s\" (%zu bytes): %s\n", names[0], lens[0], gds_status_name(r));
    if(r == GDS_OK)
        clean(b->db, b->ca);
    gds_buf_free(&s);
}

static void with_name(const bench *b, const char *name, size_t len) {
    with_names(b, &name, &len, 1, GDS_EINVAL);
}

static void with_pair(const bench *b, const char *first, const char *second) {
    const char *names[] = {first, second};
    size_t lens[] = {strlen(first), strlen(second)};
    with_names(b, names, lens, 2, GDS_EINVAL);
}

/* Names that would leave the staging directory, or go deeper than one
 * sub-directory. */
static void test_hostile_names(const bench *b) {
    static const struct {
        const char *name;
        size_t len;
    } bad[] = {{"..", 2},    {".", 1},   {"../x", 4},  {"a/..", 4},  {"a/.", 3},
               {"a/../b", 6}, {"./x", 3}, {"/abs", 4},  {"a//b", 4},  {"a/", 2},
               {"a/b/c", 5},  {"a\0b", 3}, {"a/b\0", 4}, {"", 0},      {"/", 1}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(bad); i++)
        with_name(b, bad[i].name, bad[i].len);
    char longName[257];
    memset(longName, 'n', sizeof(longName) - 1);
    longName[sizeof(longName) - 1] = '\0';
    with_name(b, longName, 256);
    path outside; /* an absolute path to a place this test could write */
    join(outside, b->p->dest, "/outside");
    with_name(b, outside, strlen(outside));
    CHECK(!exists(outside));
    CHECK(!exists(join(outside, b->p->dest, "/x"))); /* "../x" from the staging directory */
}

/* The same entry twice, a file and a directory of one name, and streams
 * that are not one store and then CA files up to the end marker. */
static void test_hostile_structure(const bench *b) {
    with_pair(b, "x", "x");
    with_pair(b, "d/x", "d/x");
    with_pair(b, "a", "a/b");
    with_pair(b, "a/b", "a");
    with_pair(b, GDS_JOURNAL_FILE, "x"); /* the good entries have a journal already */

    gds_buf s = {0};
    gds_restore_summary sum;
    put(&s, b->good.data, b->good.len); /* a second store */
    put_entry(&s, T_STORE, "store.db", 8, b->storeLen, b->store, b->storeLen);
    put_end(&s);
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);

    put_entry(&s, T_STORE, "store.bak", 9, b->storeLen, b->store, b->storeLen); /* its name */
    put(&s, b->good.data + b->caAt, b->good.len - b->caAt);
    put_end(&s);
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);

    put(&s, b->good.data + b->caAt, b->good.len - b->caAt); /* no store */
    put_end(&s);
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);

    put(&s, b->good.data, b->good.len); /* a type that does not exist */
    put_entry(&s, 3, "x", 1, 7, "content", 7);
    put_end(&s);
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);

    put(&s, b->good.data, b->good.len); /* bytes after the end marker */
    put_end(&s);
    put(&s, "x", 1);
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);

    put(&s, b->good.data, b->good.len); /* no end marker */
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);

    put(&s, b->good.data, b->good.len); /* a size beyond the data */
    put_entry(&s, T_CA, "x", 1, 1000, "content", 7);
    put_end(&s);
    CHECK(restore_stream(b, &s, &sum) == GDS_EINVAL);
    gds_buf_free(&s);
}

/* The good entries and `more` CA files beside them. */
static gds_status with_files(const bench *b, int more, gds_restore_summary *sum) {
    gds_buf s = {0};
    put(&s, b->good.data, b->good.len);
    for(int i = 0; i < more; i++) {
        char name[32];
        CHECK(gds_path(name, sizeof(name), "many/%d", i) == GDS_OK);
        put_ca(&s, name);
    }
    put_end(&s);
    gds_status r = restore_stream(b, &s, sum);
    gds_buf_free(&s);
    return r;
}

/* What the same writer makes and restore accepts: an archive from before
 * sub-directories were copied, names in one sub-directory, the longest name,
 * the most files, and a store in WAL mode. */
static void test_accepted(const bench *b) {
    gds_buf s = {0};
    gds_restore_summary sum;
    path f;
    put(&s, b->good.data, b->good.len); /* flat names only: the old archive */
    put_end(&s);
    CHECK(restore_stream(b, &s, &sum) == GDS_OK);
    CHECK_EQ_INT(sum.entries, 4);
    CHECK_EQ_INT(entries_in(b->ca), 3);
    clean(b->db, b->ca);
    gds_buf_free(&s);

    char longName[256]; /* 100 + 1 + 154 = 255 bytes */
    memset(longName, 'n', sizeof(longName) - 1);
    longName[100] = '/';
    longName[sizeof(longName) - 1] = '\0';
    put(&s, b->good.data, b->good.len);
    put_ca(&s, "x");
    put_ca(&s, "d/x");
    put_ca(&s, "d/y");
    put_ca(&s, longName);
    put_end(&s);
    if(CHECK(restore_stream(b, &s, &sum) == GDS_OK)) {
        size_t len = 0;
        CHECK_EQ_INT(sum.entries, 8);
        CHECK(same_file(join(f, b->ca, "/x"), f, &len) && len == 7);
        CHECK(same_file(join(f, b->ca, "/d/y"), f, &len) && len == 7);
        CHECK_EQ_INT(mode_of(f), 0600);
        CHECK_EQ_INT(mode_of(join(f, b->ca, "/d")), 0700);
        CHECK_EQ_INT(entries_in(f), 2);
        CHECK(same_file(in(f, b->ca, longName), f, &len) && len == 7);
    }
    clean(b->db, b->ca);
    gds_buf_free(&s);

    CHECK(with_files(b, GDS_BACKUP_MAX_FILES - 3, &sum) == GDS_OK); /* 64 with the good three */
    CHECK_EQ_INT(sum.entries, GDS_BACKUP_MAX_FILES + 1);
    clean(b->db, b->ca);
    CHECK(with_files(b, GDS_BACKUP_MAX_FILES - 2, &sum) == GDS_ETOOBIG);

    /* A store in WAL mode (bytes 18 and 19 of the SQLite header are 2):
     * gdsctl does not write one, and SQLite makes side files to read it.
     * None is left beside the staging name or the store. */
    uint8_t *wal = malloc(b->storeLen);
    if(CHECK(wal) && CHECK(b->storeLen > 100)) {
        memcpy(wal, b->store, b->storeLen);
        wal[18] = 2;
        wal[19] = 2;
        put_entry(&s, T_STORE, "store.db", 8, b->storeLen, wal, b->storeLen);
        put(&s, b->good.data + b->caAt, b->good.len - b->caAt);
        put_end(&s);
        CHECK(restore_stream(b, &s, &sum) == GDS_OK);
        CHECK(exists(b->db) && exists(b->ca));
        (void)unlink(b->db);
        rm_tree(b->ca);
        nothing_left(b->db, b->ca);
        gds_buf_free(&s);
    }
    free(wal);
}

static void test_hostile(const paths *p, const char *archive) {
    bench b;
    memset(&b, 0, sizeof(b));
    b.p = p;
    join(b.archive, p->dest, "/made.ogdsbak");
    join(b.db, p->dest, "/h.db");
    join(b.ca, p->dest, "/h-ca");
    if(!CHECK(archive_read(archive, &b.good)) || !CHECK(b.good.len > 1) ||
       !CHECK(b.good.data[b.good.len - 1] == 0))
        return;
    b.good.len--; /* the end marker */
    size_t at = 0;
    uint8_t type = 0;
    char name[256];
    if(CHECK(next_entry(&b.good, &at, &type, name, &b.store, &b.storeLen) && type == T_STORE)) {
        b.caAt = at;
        test_hostile_names(&b);
        test_hostile_structure(&b);
        test_accepted(&b);
    }
    gds_buf_free(&b.good);
}

typedef struct {
    int notJournalled;
    size_t journal;
} seen;

static void collect(void *ctx, const gds_va_finding *f) {
    seen *s = ctx;
    if(f->kind == GDS_VA_NOT_JOURNALLED)
        s->notJournalled++;
    s->journal = f->journal;
}

/* A certificate no journal in the archive knows blocks the restore,
 * unless the other node's journal has it. */
static void test_blocking(const paths *p, gds_store *st, const UA_Guid *app) {
    commit(st, app, 6); /* issued by the other node */
    gds_journal *j = NULL;
    if(CHECK(gds_journal_open(p->other, &j) == GDS_OK))
        issue(j, 6);
    gds_journal_close(j);
    path archive, db, ca;
    join(archive, p->dest, "/second.ogdsbak");
    join(db, p->dest, "/b.db");
    join(ca, p->dest, "/b-ca");
    if(!CHECK(gds_backup_create(p->db, p->ca, archive, &pass, COST) == GDS_OK))
        return;
    seen s = {0, 0};
    gds_restore_summary sum;
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, collect, &s, &sum) == GDS_ESTATE);
    CHECK_EQ_INT(s.notJournalled, 1);
    CHECK_EQ_INT(sum.blocking, 1);
    nothing_left(db, ca);
    const char *others[] = {p->other};
    s.notJournalled = 0;
    CHECK(gds_backup_restore(archive, &pass, db, ca, others, 1, collect, &s, &sum) == GDS_OK);
    CHECK_EQ_INT(s.notJournalled, 0);
    CHECK_EQ_INT(s.journal, 1); /* "signed, not committed" names the restored journal */
    CHECK_EQ_INT(sum.va.issued, 4);
    clean(db, ca);
    (void)unlink(archive);
}

static void test_gdsctl(const paths *p) {
    path archive, pf, wf, db, ca, f, err;
    join(archive, p->dest, "/cli.ogdsbak");
    join(err, p->dest, "/stderr");
    join(pf, p->dest, "/pass");
    join(wf, p->dest, "/wrong");
    join(db, p->dest, "/cli.db");
    join(ca, p->dest, "/cli-ca");
    CHECK(gds_file_write_atomic(pf, "correct horse battery staple\n", 29, 0600) == GDS_OK);
    CHECK(gds_file_write_atomic(wf, "nope\n", 5, 0600) == GDS_OK);
    char *backup[] = {ARG(p->gdsctl), ARG("backup"), ARG("--store"), ARG(p->db), ARG("--ca-dir"),
                      ARG(p->ca), ARG("--out"), ARG(archive), ARG("--passphrase-file"), ARG(pf),
                      ARG("--kdf-cost"), ARG("10"), NULL};
    CHECK(symlink("ca.der", join(f, p->ca, "/link")) == 0);
    CHECK_EQ_INT(run_to(backup, err), 2);
    CHECK(says(err, f, " is not a regular file or a directory"));
    CHECK(unlink(f) == 0);
    no_archive(archive);
    CHECK_EQ_INT(run(backup), 0);
    CHECK_EQ_INT(mode_of(archive), 0600);
    CHECK_EQ_INT(run(backup), 2); /* never over an existing archive */
    char *bad[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                   ARG("--passphrase-file"), ARG(wf), ARG("--store"), ARG(db), ARG("--ca-dir"),
                   ARG(ca), NULL};
    CHECK_EQ_INT(run(bad), 2);
    char *blocked[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                       ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(db),
                       ARG("--ca-dir"), ARG(ca), NULL};
    CHECK_EQ_INT(run(blocked), 1); /* serial 6 is in no restored journal */
    char *good[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                    ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(db), ARG("--ca-dir"),
                    ARG(ca), ARG("--journal"), ARG(p->other), NULL};
    put_file(join(f, db, "-wal"), "x", 1); /* it says what is in the way */
    CHECK_EQ_INT(run_to(good, err), 2);
    CHECK(says(err, f, " already exists"));
    CHECK(unlink(f) == 0);
    CHECK_EQ_INT(run(good), 0);
    CHECK(exists(db) && exists(ca));
    clean(db, ca);
    (void)unlink(archive);
    (void)unlink(pf);
    (void)unlink(wf);
    (void)unlink(err);
}

static bool set_schema(const char *db, int version) {
    sqlite3 *h = NULL;
    char sql[64];
    (void)snprintf(sql, sizeof(sql), "PRAGMA user_version = %d", version);
    bool ok = sqlite3_open(db, &h) == SQLITE_OK &&
              sqlite3_exec(h, sql, NULL, NULL, NULL) == SQLITE_OK;
    return sqlite3_close(h) == SQLITE_OK && ok;
}

/* A store of another schema version is not a finding: gdsctl names both
 * versions and leaves with exit code 2. */
static void test_other_schema(const paths *p) {
    path archive, pf, db, ca, err;
    join(archive, p->dest, "/schema.ogdsbak");
    join(pf, p->dest, "/pass");
    join(db, p->dest, "/s.db");
    join(ca, p->dest, "/s-ca");
    join(err, p->dest, "/stderr");
    put_file(pf, passBytes, sizeof(passBytes) - 1);
    int now = gds_migrate_latest();
    if(CHECK(set_schema(p->db, now - 1)) &&
       CHECK(gds_backup_create(p->db, p->ca, archive, &pass, COST) == GDS_OK)) {
        gds_restore_summary sum;
        CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) ==
              GDS_ESTATE);
        CHECK_EQ_INT(sum.schema, now - 1);
        CHECK_EQ_INT(sum.blocking, 0);
        char *argv[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                        ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(db),
                        ARG("--ca-dir"), ARG(ca), NULL};
        CHECK_EQ_INT(run_to(argv, err), 2);
        char want[200];
        (void)snprintf(want, sizeof(want),
                       "schema version %d, this gdsctl reads version %d: use the gdsctl of the "
                       "OpenGDS version that made the archive",
                       now - 1, now);
        CHECK(says(err, "gdsctl: restore: the store in the archive has ", want));
        nothing_left(db, ca);
    }
    CHECK(set_schema(p->db, now));
    (void)unlink(archive);
    (void)unlink(pf);
    (void)unlink(err);
}

/* A backup says when a restore of its archive will be refused. It is written
 * all the same, with exit code 0. */
static void test_backup_warns(const paths *p) {
    path dir, db, ca, journal, archive, pf, err;
    join(dir, p->dest, "/warn");
    in(db, dir, "store.db");
    in(ca, dir, "ca");
    in(journal, ca, GDS_JOURNAL_FILE);
    in(archive, dir, "a.ogdsbak");
    in(pf, dir, "pass");
    in(err, dir, "stderr");
    CHECK(gds_mkdirs(ca, 0700) == GDS_OK);
    put_file(pf, passBytes, sizeof(passBytes) - 1);
    gds_store *st = NULL;
    UA_Guid app;
    seed(db, journal, &st, &app);
    char *argv[] = {ARG(p->gdsctl), ARG("backup"), ARG("--store"), ARG(db), ARG("--ca-dir"),
                    ARG(ca), ARG("--out"), ARG(archive), ARG("--passphrase-file"), ARG(pf),
                    ARG("--kdf-cost"), ARG("10"), NULL};
    gds_buf said = {0};
    CHECK_EQ_INT(run_to(argv, err), 0); /* every certificate is in the journal */
    CHECK(gds_file_read(err, 1 << 16, &said) == GDS_OK && said.len == 0);
    gds_buf_free(&said);
    CHECK(unlink(archive) == 0);
    if(st)
        commit(st, &app, 9);
    CHECK_EQ_INT(run_to(argv, err), 0);
    CHECK(says(err, "gdsctl: backup: warning: 1 certificate is in no issuance journal of this "
                    "CA directory; ",
               "gdsctl restore will refuse this archive unless you give the journals of the "
               "signers that made them (--journal)\n"));
    CHECK(exists(archive));
    CHECK(unlink(archive) == 0);
    CHECK(unlink(journal) == 0); /* a CA inside opengdsd keeps none */
    CHECK_EQ_INT(run_to(argv, err), 0);
    CHECK(says(err, "gdsctl: backup: warning: there is no issuance journal: the CA ran inside "
                    "opengdsd without a signer, ",
               "and this archive cannot be restored\n"));
    CHECK(exists(archive));
    gds_store_close(st);
    (void)unlink(archive);
    rm_tree(ca);
    rm_files(dir);
}

/* gdsctl stops with exit code 2 and says which path is not there. */
static void not_there(char *const argv[], const char *errTo, const char *missing) {
    CHECK_EQ_INT(run_to(argv, errTo), 2);
    if(!CHECK(says(errTo, missing, ": No such file or directory")))
        fprintf(stderr, "  not named: %s\n", missing);
    (void)unlink(errTo);
}

/* What gdsctl is given and does not find is named: also the directory a new
 * file should go to, and a --ca-dir with a slash at its end. */
static void test_not_there(const paths *p, const char *archive) {
    path err, pf, none, noneOut, noneDb, out, db, ca, slash, f;
    join(err, p->dest, "/stderr");
    put_file(join(pf, p->dest, "/pass"), passBytes, sizeof(passBytes) - 1);
    join(none, p->dest, "/none");
    join(noneOut, none, "/n.ogdsbak");
    join(noneDb, none, "/n.db");
    join(out, p->dest, "/n.ogdsbak");
    join(db, p->dest, "/n.db");
    join(ca, p->dest, "/n-ca");
    join(slash, ca, "/");
    char *toNone[] = {ARG(p->gdsctl), ARG("backup"), ARG("--store"), ARG(p->db),
                      ARG("--ca-dir"), ARG(p->ca), ARG("--out"), ARG(noneOut),
                      ARG("--passphrase-file"), ARG(pf), NULL};
    not_there(toNone, err, join(f, noneOut, ".partial"));
    char *noCa[] = {ARG(p->gdsctl), ARG("backup"), ARG("--store"), ARG(p->db), ARG("--ca-dir"),
                    ARG(none), ARG("--out"), ARG(out), ARG("--passphrase-file"), ARG(pf),
                    ARG("--kdf-cost"), ARG("10"), NULL};
    not_there(noCa, err, none);
    no_archive(out);
    char *noArchive[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(none),
                         ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(db),
                         ARG("--ca-dir"), ARG(ca), NULL};
    not_there(noArchive, err, none);
    char *storeToNone[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                           ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(noneDb),
                           ARG("--ca-dir"), ARG(ca), NULL};
    not_there(storeToNone, err, join(f, noneDb, ".restoring-plain"));
    char *caSlash[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                       ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(db),
                       ARG("--ca-dir"), ARG(slash), NULL};
    CHECK_EQ_INT(run_to(caSlash, err), 0); /* "n-ca/" is "n-ca" */
    CHECK(exists(db) && exists(ca));
    clean(db, ca);
    (void)unlink(err);
    (void)unlink(pf);
}

/* ---- the CA directory as the CA writes it ---- */

/* The files of a CA directory once the signer has run with the
 * AuthorizationService on (docs/ca.md), in the order of the archive. */
static const char *const realFiles[] = {"ca.crl",
                                        "ca.der",
                                        "ca.key.pem",
                                        GDS_JOURNAL_FILE,
                                        "nistP256/ca.crl",
                                        "nistP256/ca.der",
                                        "nistP256/ca.key.pem",
                                        "nistP384/ca.crl",
                                        "nistP384/ca.der",
                                        "nistP384/ca.key.pem",
                                        "token/token.der",
                                        "token/token.key.pem"};
#define REAL_FILES GDS_ARRAY_SIZE(realFiles)

typedef struct {
    gds_buf issuer[GDS_CA_ISSUERS_BASE]; /* RSA, P-256, P-384 */
    gds_buf token;                  /* the token certificate and its issuer */
} ca_ids;

static void ca_ids_free(ca_ids *c) {
    for(size_t i = 0; i < GDS_CA_ISSUERS_BASE; i++)
        gds_buf_free(&c->issuer[i]);
    gds_buf_free(&c->token);
}

/* Opens the CAs in dir, making what is missing as the signer does; NULL
 * when that fails. */
static gds_ca *open_ca(const char *dir) {
    gds_ca_config cfg;
    gds_ca_config_init(&cfg);
    cfg.dir = dir;
    cfg.caSubjectCN = "Backup Test CA";
    cfg.caKeyBits = 2048; /* fast test; the default is 3072 */
    cfg.keyPassphrase = &caPass;
    gds_ca *ca = NULL;
    return CHECK(gds_ca_openssl_open(&cfg, &ca) == GDS_OK) ? ca : NULL;
}

/* Opens the CAs in dir and reads who they are. */
static bool ca_open(const char *dir, ca_ids *out) {
    memset(out, 0, sizeof(*out));
    gds_ca *ca = open_ca(dir);
    if(!ca)
        return false;
    bool ok = true;
    for(unsigned i = 0; i < GDS_CA_ISSUERS_BASE; i++)
        ok = CHECK(gds_ca_get_issuer_cert(ca, (gds_ca_issuer)i, &out->issuer[i]) == GDS_OK) && ok;
    ok = CHECK(gds_ca_token_chain(ca, SERVICE_URI, &out->token) == GDS_OK) && ok;
    gds_ca_close(ca);
    return ok;
}

static bool same_buf(const gds_buf *a, const gds_buf *b) {
    return a->len > 0 && a->len == b->len && memcmp(a->data, b->data, a->len) == 0;
}

/* The restored directory is the original: every file, the modes, and
 * nothing more. */
static void same_tree(const char *orig, const char *ca) {
    path a, b;
    for(size_t i = 0; i < REAL_FILES; i++) {
        CHECK(same_file(in(a, orig, realFiles[i]), in(b, ca, realFiles[i]), NULL));
        CHECK_EQ_INT(mode_of(b), 0600);
    }
    static const char *const dirs[] = {"", "/nistP256", "/nistP384", "/token"};
    static const int holds[] = {7, 3, 3, 2}; /* the top: 4 files and 3 directories */
    for(size_t i = 0; i < 4; i++) {
        CHECK_EQ_INT(mode_of(join(b, ca, dirs[i])), 0700);
        CHECK_EQ_INT(entries_in(b), holds[i]);
    }
}

/* The restored CA is the same CA: a signer that opens it finds the three
 * issuers and the token key, and makes no new ones. */
static void same_ca(const char *ca, const ca_ids *orig) {
    ca_ids now;
    path f;
    if(ca_open(ca, &now)) {
        for(size_t i = 0; i < GDS_CA_ISSUERS_BASE; i++)
            CHECK(same_buf(&orig->issuer[i], &now.issuer[i]));
        CHECK(same_buf(&orig->token, &now.token));
    }
    ca_ids_free(&now);
    gds_journal *j = NULL;
    CHECK(gds_journal_open(join(f, ca, "/" GDS_JOURNAL_FILE), &j) == GDS_OK);
    gds_journal_close(j);
}

/* The command as an administrator runs it, on that directory. */
static void real_gdsctl(const paths *p, const char *realDb, const char *realCa) {
    path archive, pf, db, ca;
    join(archive, p->dest, "/real-cli.ogdsbak");
    join(pf, p->dest, "/pass");
    join(db, p->dest, "/real-cli.db");
    join(ca, p->dest, "/real-cli-ca");
    CHECK(gds_file_write_atomic(pf, "correct horse battery staple\n", 29, 0600) == GDS_OK);
    char *backup[] = {ARG(p->gdsctl), ARG("backup"), ARG("--store"), ARG(realDb),
                      ARG("--ca-dir"), ARG(realCa), ARG("--out"), ARG(archive),
                      ARG("--passphrase-file"), ARG(pf), ARG("--kdf-cost"), ARG("10"), NULL};
    CHECK_EQ_INT(run(backup), 0);
    check_entries(archive, realFiles, REAL_FILES);
    char *restore[] = {ARG(p->gdsctl), ARG("restore"), ARG("--archive"), ARG(archive),
                       ARG("--passphrase-file"), ARG(pf), ARG("--store"), ARG(db),
                       ARG("--ca-dir"), ARG(ca), NULL};
    CHECK_EQ_INT(run(restore), 0);
    same_tree(realCa, ca);
    CHECK_EQ_INT(mode_of(db), 0600);
    clean(db, ca);
    (void)unlink(archive);
    (void)unlink(pf);
}

/* A restore that fails with a staging tree made, or before one: the same
 * answer the second time, and nothing left either time. */
static void real_failures(const paths *p, const char *archive, const char *realDb,
                          const char *realCa, gds_store *st, const UA_Guid *app) {
    path db, ca, other;
    join(db, p->dest, "/f.db");
    join(ca, p->dest, "/f-ca");
    gds_restore_summary sum;
    for(int i = 0; i < 2; i++) {
        CHECK(gds_backup_restore(archive, &wrong, db, ca, NULL, 0, NULL, NULL, &sum) ==
              GDS_ECRYPTO);
        nothing_left(db, ca);
    }
    test_tampered(archive, p->dest);
    /* a certificate in no journal: found after the whole tree was unpacked */
    commit(st, app, 7);
    join(other, p->dest, "/real-second.ogdsbak");
    if(!CHECK(gds_backup_create(realDb, realCa, other, &pass, COST) == GDS_OK))
        return;
    for(int i = 0; i < 2; i++) {
        CHECK(gds_backup_restore(other, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_ESTATE);
        CHECK_EQ_INT(sum.blocking, 1);
        CHECK_EQ_INT(sum.entries, REAL_FILES + 1);
        nothing_left(db, ca);
    }
    (void)unlink(other);
}

/* The calls below are those of this program and of the code under test
 * (--wrap in CMakeLists.txt). SQLite's own are not, it is a shared library. */

/* A file name that is removed right before openat opens it, once. */
static const char *leaving; /* NULL for none */

/* What a backup or a restore does while the test watches it. */
typedef struct {
    const char *clear; /* the path of a file that is not encrypted */
    int made;          /* new files and directories */
    int loose;         /* of these, made with a mode that lets others in */
    int writes;
    int named; /* writes while there was something at clear */
} watch;

static watch *watching; /* NULL for none */

/* result: of a call that makes a file or a directory with this mode. */
static int saw_new(int result, mode_t mode) {
    if(watching && result >= 0) {
        watching->made++;
        watching->loose += (mode & 077) != 0;
    }
    return result;
}

int __real_mkdir(const char *name, mode_t mode);
int __wrap_mkdir(const char *name, mode_t mode);
int __wrap_mkdir(const char *name, mode_t mode) {
    return saw_new(__real_mkdir(name, mode), mode);
}

int __real_mkdirat(int dir, const char *name, mode_t mode);
int __wrap_mkdirat(int dir, const char *name, mode_t mode);
int __wrap_mkdirat(int dir, const char *name, mode_t mode) {
    return saw_new(__real_mkdirat(dir, name, mode), mode);
}

ssize_t __real_write(int fd, const void *data, size_t n);
ssize_t __wrap_write(int fd, const void *data, size_t n);
ssize_t __wrap_write(int fd, const void *data, size_t n) {
    if(watching) {
        watching->writes++;
        watching->named += exists(watching->clear);
    }
    return __real_write(fd, data, n);
}

int __real_open(const char *name, int flags, ...);
int __wrap_open(const char *name, int flags, ...);
int __wrap_open(const char *name, int flags, ...) {
    if(!(flags & O_CREAT))
        return __real_open(name, flags);
    va_list ap;
    va_start(ap, flags);
    mode_t mode = va_arg(ap, mode_t); // NOLINT(clang-analyzer-valist.Uninitialized): va_start above
    va_end(ap);
    return saw_new(__real_open(name, flags, mode), mode);
}

int __real_openat(int dir, const char *name, int flags, ...);
int __wrap_openat(int dir, const char *name, int flags, ...);
int __wrap_openat(int dir, const char *name, int flags, ...) {
    mode_t mode = 0;
    if(flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t); // NOLINT(clang-analyzer-valist.Uninitialized): va_start above
        va_end(ap);
    }
    if(leaving && strcmp(name, leaving) == 0 && unlinkat(dir, name, 0) == 0)
        leaving = NULL;
    int fd = __real_openat(dir, name, flags, mode);
    return flags & O_CREAT ? saw_new(fd, mode) : fd;
}

/* What is not encrypted is for this user only from the start: every file
 * and directory is made that way, not narrowed later. The copy of the store
 * and the decrypted archive have no name any more when the first byte of
 * the archive, or the first decrypted one, is written. */
static void private_files(const paths *p, const char *realDb, const char *realCa) {
    path archive, copy, db, plain, ca;
    join(archive, p->dest, "/p.ogdsbak");
    join(copy, archive, ".store");
    join(db, p->dest, "/p.db");
    join(plain, db, ".restoring-plain");
    join(ca, p->dest, "/p-ca");
    watch out = {.clear = copy}, back = {.clear = plain};
    gds_restore_summary sum;
    watching = &out;
    CHECK(gds_backup_create(realDb, realCa, archive, &pass, COST) == GDS_OK);
    watching = &back;
    CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_OK);
    watching = NULL;
    CHECK(out.made >= 2); /* the copy of the store and the archive */
    CHECK_EQ_INT(out.loose, 0);
    CHECK(out.writes > 0);
    CHECK_EQ_INT(out.named, 0);
    /* the decrypted archive, the store, the CA files and their 4 directories */
    CHECK(back.made >= (int)REAL_FILES + 6);
    CHECK_EQ_INT(back.loose, 0);
    CHECK(back.writes > 0);
    CHECK_EQ_INT(back.named, 0);
    clean(db, ca);
    (void)unlink(archive);
}

/* opengdsd and the signer run on during a backup, and the CA writes
 * <file>.tmp before it renames it over <file>. One that is listed and then
 * gone is no error, at the top or in a sub-directory, and every file of the
 * CA is in the archive. */
static void busy_ca(const paths *p, const char *realDb, const char *realCa) {
    static const char *const files[] = {"/ca.crl.tmp", "/nistP384/ca.crl.tmp"};
    path archive, tmp;
    join(archive, p->dest, "/busy.ogdsbak");
    for(size_t i = 0; i < 2; i++) {
        put_file(join(tmp, realCa, files[i]), "x", 1);
        leaving = "ca.crl.tmp";
        if(CHECK(gds_backup_create(realDb, realCa, archive, &pass, COST) == GDS_OK))
            check_entries(archive, realFiles, REAL_FILES);
        CHECK(!leaving); /* it was listed, and went */
        leaving = NULL;
        (void)unlink(tmp);
        (void)unlink(archive);
    }
}

/* Revokes this serial at each CA in dir. Then the CRL of each has this many
 * entries. */
static void revoke_in(const char *dir, uint8_t serial, int entries) {
    gds_ca *ca = open_ca(dir);
    gds_buf sn = {&serial, 1};
    for(unsigned i = 0; ca && i < GDS_CA_ISSUERS_BASE; i++) {
        gds_buf der = {0};
        CHECK(gds_ca_revoke_issuer(ca, (gds_ca_issuer)i, &sn) == GDS_OK);
        CHECK(gds_ca_get_issuer_crl(ca, (gds_ca_issuer)i, &der) == GDS_OK);
        const unsigned char *at = der.data;
        X509_CRL *crl = d2i_X509_CRL(NULL, &at, (long)der.len);
        CHECK_EQ_INT(crl ? sk_X509_REVOKED_num(X509_CRL_get_REVOKED(crl)) : -1, entries);
        X509_CRL_free(crl);
        gds_buf_free(&der);
    }
    gds_ca_close(ca);
}

/* The CRLs in an archive are as old as it is. The step in docs/opengdsd.md
 * for what was revoked since then: the newest CRLs are copied over the
 * restored ones. The CAs take them, and add the next revocation to them. */
static void newest_crls(const paths *p, const char *archive, const char *realCa) {
    static const char *const crls[] = {"/ca.crl", "/nistP256/ca.crl", "/nistP384/ca.crl"};
    path db, ca, from, to;
    join(db, p->dest, "/c.db");
    join(ca, p->dest, "/c-ca");
    revoke_in(realCa, 0x51, 1); /* after the backup */
    gds_restore_summary sum;
    if(CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_OK)) {
        for(size_t i = 0; i < GDS_ARRAY_SIZE(crls); i++)
            copy_file(join(from, realCa, crls[i]), join(to, ca, crls[i]));
        revoke_in(ca, 0x52, 2);
    }
    clean(db, ca);
}

/* A certificate that was revoked before its record went: restore finds its
 * serial on the CRL in the archive. A CRL that no CA certificate verifies is
 * not used, and does not stop the restore. Serial 3 of from is journalled and
 * not in the store. */
static void revoked_restore(const paths *p, const char *fromDb, const char *fromCa) {
    path archive, broken, db, ca, f;
    join(archive, p->dest, "/v.ogdsbak");
    join(broken, p->dest, "/v-broken.ogdsbak");
    join(db, p->dest, "/v.db");
    join(ca, p->dest, "/v-ca");
    revoke_in(fromCa, 3, 1);
    gds_restore_summary sum;
    if(CHECK(gds_backup_create(fromDb, fromCa, archive, &pass, COST) == GDS_OK) &&
       CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_OK)) {
        CHECK_EQ_INT(sum.va.findings, 0);
        CHECK_EQ_INT(sum.revoked, 1);
        clean(db, ca);
    }
    put_file(join(f, fromCa, "/ca.crl"), "not a CRL", 9);
    if(CHECK(gds_backup_create(fromDb, fromCa, broken, &pass, COST) == GDS_OK) &&
       CHECK(gds_backup_restore(broken, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_OK)) {
        CHECK_EQ_INT(sum.va.findings, 1);
        CHECK_EQ_INT(sum.revoked, 0);
        clean(db, ca);
    }
    (void)unlink(archive);
    (void)unlink(broken);
}

/* The regression test: gdsctl backup failed on every directory the CA
 * makes, because that has sub-directories. */
static void test_real_ca(const paths *p) {
    path realDb, realCa, archive, db, ca, f;
    join(realDb, p->dir, "/real.db");
    join(realCa, p->dir, "/real-ca");
    join(archive, p->dest, "/real.ogdsbak");
    join(db, p->dest, "/real-restored.db");
    join(ca, p->dest, "/real-restored-ca");
    ca_ids orig;
    gds_store *st = NULL;
    UA_Guid app;
    bool made = ca_open(realCa, &orig);
    seed(realDb, join(f, realCa, "/" GDS_JOURNAL_FILE), &st, &app);
    if(made && st && CHECK(gds_backup_create(realDb, realCa, archive, &pass, COST) == GDS_OK)) {
        check_entries(archive, realFiles, REAL_FILES);
        gds_restore_summary sum;
        if(CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) ==
                 GDS_OK)) {
            CHECK_EQ_INT(sum.entries, REAL_FILES + 1); /* 13 with the store */
            CHECK_EQ_INT(sum.va.issued, 3);
            CHECK_EQ_INT(sum.blocking, 0);
            same_tree(realCa, ca);
            CHECK_EQ_INT(mode_of(db), 0600);
            same_ca(ca, &orig);
            revoked_restore(p, db, ca);
        }
        clean(db, ca);
        real_gdsctl(p, realDb, realCa);
        private_files(p, realDb, realCa);
        real_failures(p, archive, realDb, realCa, st, &app);
        busy_ca(p, realDb, realCa);
        newest_crls(p, archive, realCa);
    }
    gds_store_close(st);
    ca_ids_free(&orig);
    (void)unlink(archive);
}

/* The four CAs that exist where their directory was made: their directories
 * are backed up and come back like any other. */
static void test_more_cas(const paths *p) {
    static const char *const dirs[] = {"brainpoolP256r1", "brainpoolP384r1", "curve25519",
                                       "curve448"};
    static const char *const files[] = {"ca.crl", "ca.der", "ca.key.pem"};
    path realDb, realCa, archive, db, ca, a, b;
    join(realDb, p->dir, "/more.db");
    join(realCa, p->dir, "/more-ca");
    join(archive, p->dest, "/more.ogdsbak");
    join(db, p->dest, "/more-restored.db");
    join(ca, p->dest, "/more-restored-ca");
    CHECK(gds_mkdirs(realCa, 0700) == GDS_OK);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(dirs); i++)
        CHECK(gds_path(a, sizeof(a), "%s/%s", realCa, dirs[i]) == GDS_OK &&
              gds_mkdirs(a, 0700) == GDS_OK);
    ca_ids orig;
    gds_store *st = NULL;
    UA_Guid app;
    bool made = ca_open(realCa, &orig);
    seed(realDb, join(a, realCa, "/" GDS_JOURNAL_FILE), &st, &app);
    gds_restore_summary sum;
    if(made && st && CHECK(gds_backup_create(realDb, realCa, archive, &pass, COST) == GDS_OK) &&
       CHECK(gds_backup_restore(archive, &pass, db, ca, NULL, 0, NULL, NULL, &sum) == GDS_OK)) {
        for(size_t i = 0; i < GDS_ARRAY_SIZE(dirs); i++)
            for(size_t j = 0; j < GDS_ARRAY_SIZE(files); j++) {
                CHECK(gds_path(a, sizeof(a), "%s/%s/%s", realCa, dirs[i], files[j]) == GDS_OK &&
                      gds_path(b, sizeof(b), "%s/%s/%s", ca, dirs[i], files[j]) == GDS_OK);
                CHECK(same_file(a, b, NULL));
                CHECK_EQ_INT(mode_of(b), 0600);
            }
        same_ca(ca, &orig);
        clean(db, ca);
    }
    gds_store_close(st);
    ca_ids_free(&orig);
    (void)unlink(archive);
}

/* One wrong argument or file: gdsctl leaves with exit code 2 and says which
 * path, and why. */
typedef struct {
    const char *store, *ca, *out; /* backup */
    const char *archive, *pass, *journal; /* restore */
    const char *path, *what;      /* expected on stderr */
} wrong_call;

/* The arguments of a right call: a wrong_call replaces one of them. */
typedef struct {
    const char *gdsctl, *db, *ca, *out, *pf, *rdb, *rca, *err;
} wrong_base;

static bool wrong_call_says(const wrong_base *b, const wrong_call *c) {
    char *backup[] = {ARG(b->gdsctl), ARG("backup"), ARG("--store"),
                      ARG(c->store ? c->store : b->db), ARG("--ca-dir"), ARG(c->ca ? c->ca : b->ca),
                      ARG("--out"), ARG(c->out ? c->out : b->out), ARG("--passphrase-file"),
                      ARG(b->pf), ARG("--kdf-cost"), ARG("10"), NULL};
    char *restore[] = {ARG(b->gdsctl), ARG("restore"), ARG("--archive"), ARG(c->archive),
                       ARG("--passphrase-file"), ARG(c->pass ? c->pass : b->pf), ARG("--store"),
                       ARG(b->rdb), ARG("--ca-dir"), ARG(b->rca),
                       c->journal ? ARG("--journal") : NULL, ARG(c->journal), NULL};
    if(!CHECK_EQ_INT(run_to(c->archive ? restore : backup, b->err), 2))
        return false;
    return CHECK(says(b->err, c->path, c->what));
}

static void test_named(const paths *p) {
    path dir, db, ca, out, pf, wf, good, err, rdb, rca, empty, junk, none, endless, torn, locked,
        secret, caSlash;
    join(dir, p->dest, "/named");
    in(db, dir, "store.db");
    in(ca, dir, "ca");
    in(out, dir, "o.ogdsbak");
    in(pf, dir, "pass");
    in(wf, dir, "wrong");
    in(good, dir, "good.ogdsbak");
    in(err, dir, "stderr");
    in(rdb, dir, "r.db");
    in(rca, dir, "r-ca");
    in(empty, dir, "empty.db");
    in(junk, dir, "junk");
    in(none, dir, "none");
    in(endless, dir, "endless");
    in(torn, endless, GDS_JOURNAL_FILE);
    in(locked, dir, "locked");
    in(secret, locked, "secret");
    CHECK(gds_mkdirs(ca, 0700) == GDS_OK);
    CHECK(mkdir(endless, 0700) == 0);
    CHECK(mkdir(locked, 0700) == 0);
    put_file(pf, passBytes, sizeof(passBytes) - 1);
    put_file(wf, wrongBytes, sizeof(wrongBytes) - 1);
    put_file(empty, "", 0);
    put_file(junk, "not a database, and not an archive: just these words.....", 56);
    static char noLineEnd[5000];
    memset(noLineEnd, 'x', sizeof(noLineEnd));
    put_file(torn, noLineEnd, sizeof(noLineEnd));
    put_file(secret, "x", 1);
    CHECK(chmod(secret, 0) == 0);
    static char tooLong[5000];
    memset(tooLong, 'n', sizeof(tooLong) - 1);
    gds_store *st = NULL;
    UA_Guid app;
    path journal;
    seed(db, in(journal, ca, GDS_JOURNAL_FILE), &st, &app);
    gds_store_close(st);
    CHECK(gds_backup_create(db, ca, good, &pass, COST) == GDS_OK);

    const wrong_call calls[] = {
        {.store = none, .path = none, .what = ": No such file or directory"},
        {.store = dir, .path = dir, .what = ": Is a directory"},
        {.store = empty, .path = empty, .what = ": is empty, not a store"},
        {.store = junk, .path = junk, .what = ": store snapshot: file is not a database"},
        {.ca = none, .path = none, .what = ": No such file or directory"},
        {.ca = endless, .path = torn, .what = " has no line end in its last 4096 bytes"},
        {.ca = locked, .path = secret, .what = " cannot be opened: Permission denied"},
        {.out = tooLong, /* says() takes a short end of it */
         .path = tooLong + sizeof(tooLong) - 100, .what = ": File name too long"},
        {.archive = junk, .path = junk, .what = ": is not an archive that gdsctl backup made"},
        {.archive = good, .pass = wf, .path = good,
         .what = ": wrong passphrase, or the archive was changed"},
        {.archive = good, .journal = none, .path = none, .what = ": No such file or directory"},
        {.archive = good, .journal = dir, .path = dir, .what = ": Is a directory"},
    };
    const wrong_base base = {p->gdsctl, db, ca, out, pf, rdb, rca, err};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(calls); i++) {
        if(calls[i].ca == locked && geteuid() == 0)
            continue; /* root reads every file */
        if(!wrong_call_says(&base, &calls[i]))
            fprintf(stderr, "  case %zu:%s\n", i, calls[i].what);
        no_archive(out);
        nothing_left(rdb, rca);
    }
    /* a slash at the end of --ca-dir is accepted */
    join(caSlash, ca, "//");
    char *slash[] = {ARG(p->gdsctl), ARG("backup"), ARG("--store"), ARG(db), ARG("--ca-dir"),
                     ARG(caSlash), ARG("--out"), ARG(out), ARG("--passphrase-file"), ARG(pf),
                     ARG("--kdf-cost"), ARG("10"), NULL};
    CHECK_EQ_INT(run(slash), 0);
    (void)unlink(out);
    rm_tree(ca);
    rm_tree(endless);
    rm_tree(locked);
    rm_files(dir);
}

int main(int argc, char **argv) {
    if(argc < 3) {
        fprintf(stderr, "usage: %s <dir> <gdsctl>\n", argv[0]);
        return 2;
    }
    paths p;
    path archive;
    p.gdsctl = argv[2];
    join(p.dir, argv[1], "/backup-test"); /* its own: it is removed below */
    join(p.db, p.dir, "/store.db");
    join(p.ca, p.dir, "/ca");
    join(p.journal, p.ca, "/" GDS_JOURNAL_FILE);
    join(p.other, p.dir, "/node2.journal");
    join(p.dest, p.dir, "/dest");
    join(archive, p.dest, "/first.ogdsbak");
    /* what an earlier run left */
    rm_trees(p.dest);
    rm_trees(p.dir);
    CHECK(gds_mkdirs(p.dest, 0700) == GDS_OK);

    gds_store *st = NULL;
    UA_Guid app;
    setup(&p, &st, &app);
    mode_t old = umask(0); /* the archive's mode does not come from the umask */
    gds_status made = st ? gds_backup_create(p.db, p.ca, archive, &pass, COST) : GDS_EIO;
    (void)umask(old);
    if(CHECK(made == GDS_OK)) {
        CHECK_EQ_INT(mode_of(archive), 0600);
        CHECK(gds_backup_create(p.db, p.ca, archive, &pass, COST) == GDS_EEXISTS);
        test_round_trip(&p, archive);
        test_tampered(archive, p.dest);
        test_in_the_way(archive, p.dest);
        test_backup_in_the_way(&p);
        test_odd_dir(&p);
        test_hostile(&p, archive);
        test_blocking(&p, st, &app);
        test_gdsctl(&p);
        test_not_there(&p, archive);
        test_other_schema(&p);
        test_backup_warns(&p);
        test_named(&p);
    }
    gds_store_close(st);
    (void)unlink(archive);
    test_real_ca(&p);
    test_more_cas(&p);
    return CHECK_DONE();
}
