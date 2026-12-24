/* OpenGDS - gdsctl backup and restore (backup.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "backup.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <sqlite3.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common/limits.h"
#include "journal.h"
#include "common/banned.h"

#define MAGIC_LEN 8
#define KDF_SCRYPT 1
#define SCRYPT_R 8
#define SCRYPT_P 1
#define SALT_LEN 16
#define NONCE_LEN 12
#define TAG_LEN 16
#define KEY_LEN 32
#define HEADER_LEN (MAGIC_LEN + 4 + SALT_LEN + NONCE_LEN)
#define CHUNK 65536
#define MAX_NAME 255
#define MAX_SCRYPT_MEM ((uint64_t)1 << 31)
#define T_END 0
#define T_STORE 1
#define T_CA 2
#define STORE_NAME "store.db"
#define LINE_TAIL 4096
#define FILE_MODE 0600
#define DIR_MODE 0700

/* ---- small file helpers ---- */

static bool write_all(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while(n > 0) {
        ssize_t w = write(fd, b, n);
        if(w < 0 && errno == EINTR)
            continue;
        if(w <= 0)
            return false;
        b += w;
        n -= (size_t)w;
    }
    return true;
}

static bool read_all(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while(n > 0) {
        ssize_t r = read(fd, b, n);
        if(r < 0 && errno == EINTR)
            continue;
        if(r <= 0)
            return false;
        b += r;
        n -= (size_t)r;
    }
    return true;
}

/* GDS_EEXISTS, with the path that is in the way on stderr. */
static gds_status in_the_way(const char *path) {
    fprintf(stderr, "gdsctl: %s already exists\n", path);
    return GDS_EEXISTS;
}

/* r, with the path and the reason on stderr. */
static gds_status why(const char *path, const char *reason, gds_status r) {
    fprintf(stderr, "gdsctl: %s: %s\n", path, reason);
    return r;
}

/* The same, with the reason that errno gives. */
static gds_status failed(const char *path, gds_status r) {
    return why(path, strerror(errno), r);
}

/* A path that has no room for what is added to it. */
static gds_status too_long(const char *path) {
    return why(path, strerror(ENAMETOOLONG), GDS_ETOOBIG);
}

/* A dangling link counts as something. */
static gds_status nothing_at(const char *path) {
    struct stat sb;
    return lstat(path, &sb) == 0 ? in_the_way(path) : GDS_OK;
}

/* What SQLite keeps beside a database, and leaves there after a crash. At
 * the next open it takes such a file for the database's own, so one that an
 * earlier store left would change the store restored in its place. */
static const char *const sideFiles[] = {"-wal", "-shm", "-journal"};

/* Nothing where a store is to go, and nothing beside that place. */
static gds_status no_store_at(const char *path) {
    gds_status r = nothing_at(path);
    for(size_t i = 0; r == GDS_OK && i < GDS_ARRAY_SIZE(sideFiles); i++) {
        char p[GDS_MAX_PATH];
        r = gds_path(p, sizeof(p), "%s%s", path, sideFiles[i]) == GDS_OK ? nothing_at(p)
                                                                        : too_long(path);
    }
    return r;
}

/* A new file, for this user only from the start (0600): never over an
 * existing name, never through a link. */
static gds_status create_new(const char *path, int flags, int *fd) {
    *fd = open(path, flags | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, FILE_MODE);
    if(*fd >= 0)
        return GDS_OK;
    return errno == EEXIST ? in_the_way(path) : failed(path, GDS_EIO);
}

/* Is path (not a link) the open file fd? */
static bool is_file(const char *path, int fd) {
    struct stat a, b;
    return lstat(path, &a) == 0 && fstat(fd, &b) == 0 && a.st_dev == b.st_dev &&
           a.st_ino == b.st_ino;
}

/* The directory stream of the open directory fd, which it takes (also when
 * it fails). */
static DIR *dir_of(int fd) {
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if(!d && fd >= 0)
        (void)close(fd);
    return d;
}

/* The next entry of d other than "." and ".."; NULL at the end, with *r
 * (when given) set if the directory could not be read. */
static const char *next_name(DIR *d, gds_status *r) {
    for(;;) {
        errno = 0;
        const struct dirent *e = readdir(d);
        if(!e) {
            if(errno != 0 && r)
                *r = GDS_EIO;
            return NULL;
        }
        if(strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            return e->d_name;
    }
}

/* fsync the directory that holds path */
static void sync_parent(const char *path) {
    char dir[GDS_MAX_PATH];
    const char *slash = strrchr(path, '/');
    if(!slash) {
        dir[0] = '.';
        dir[1] = '\0';
    } else if((size_t)(slash - path) < sizeof(dir)) {
        memcpy(dir, path, (size_t)(slash - path));
        dir[slash - path] = '\0';
        if(dir[0] == '\0') {
            dir[0] = '/';
            dir[1] = '\0';
        }
    } else {
        return;
    }
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if(fd >= 0) {
        (void)fsync(fd);
        (void)close(fd);
    }
}

static void put_be(uint8_t *p, uint64_t v, size_t n) {
    for(size_t i = 0; i < n; i++)
        p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
}

static uint64_t get_be(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    for(size_t i = 0; i < n; i++)
        v = v << 8 | p[i];
    return v;
}

static gds_status derive(const gds_buf *pass, const uint8_t *salt, unsigned log2N, unsigned r,
                         unsigned p, uint8_t key[KEY_LEN]) {
    if(!pass || !pass->data || pass->len == 0)
        return GDS_EINVAL;
    return EVP_PBE_scrypt((const char *)pass->data, pass->len, salt, SALT_LEN,
                          (uint64_t)1 << log2N, r, p, MAX_SCRYPT_MEM, key, KEY_LEN) == 1
               ? GDS_OK
               : GDS_ECRYPTO;
}

/* ---- backup ---- */

typedef struct {
    int fd;
    const char *to;   /* the path of fd */
    bool writeFailed; /* said already */
    EVP_CIPHER_CTX *ctx;
    uint8_t out[CHUNK + 32];
} sealer;

static bool seal(sealer *s, const void *p, size_t n) {
    const uint8_t *b = p;
    while(n > 0) {
        size_t k = n < CHUNK ? n : CHUNK;
        int outLen = 0;
        if(EVP_EncryptUpdate(s->ctx, s->out, &outLen, b, (int)k) != 1)
            return false;
        if(!write_all(s->fd, s->out, (size_t)outLen)) {
            s->writeFailed = true;
            (void)failed(s->to, GDS_EIO);
            return false;
        }
        b += k;
        n -= k;
    }
    return true;
}

static gds_status seal_entry_head(sealer *s, uint8_t type, const char *name, uint64_t size) {
    size_t nameLen = strlen(name);
    if(nameLen == 0 || nameLen > MAX_NAME)
        return GDS_EINVAL;
    uint8_t h[3];
    h[0] = type;
    put_be(h + 1, nameLen, 2);
    uint8_t sz[8];
    put_be(sz, size, 8);
    return seal(s, h, sizeof(h)) && seal(s, name, nameLen) && seal(s, sz, sizeof(sz)) ? GDS_OK
                                                                                        : GDS_EIO;
}

/* A journal is copied up to its last complete line: *size shrinks to it. */
static gds_status whole_lines(int fd, uint64_t *size) {
    if(*size == 0)
        return GDS_OK;
    uint8_t tail[LINE_TAIL];
    size_t k = *size < LINE_TAIL ? (size_t)*size : LINE_TAIL;
    if(pread(fd, tail, k, (off_t)(*size - k)) != (ssize_t)k)
        return GDS_EIO;
    size_t i = k;
    while(i > 0 && tail[i - 1] != '\n')
        i--;
    if(i == 0 && k < *size)
        return GDS_EINVAL; /* no line end in the last 4 KiB */
    *size -= k - i;
    return GDS_OK;
}

static gds_status seal_stream(sealer *s, int fd, uint64_t size) {
    uint8_t *buf = malloc(CHUNK);
    gds_status r = buf ? GDS_OK : GDS_ENOMEM;
    for(uint64_t left = size; r == GDS_OK && left > 0;) {
        size_t k = left < CHUNK ? (size_t)left : CHUNK;
        if(!read_all(fd, buf, k) || !seal(s, buf, k))
            r = GDS_EIO;
        left -= k;
    }
    free(buf);
    return r;
}

/* One entry from the open file fd, which must be a regular file. */
static gds_status seal_fd(sealer *s, uint8_t type, const char *name, int fd, bool wholeLines) {
    struct stat sb;
    gds_status r = fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) ? GDS_OK : GDS_EINVAL;
    uint64_t size = r == GDS_OK ? (uint64_t)sb.st_size : 0;
    if(r == GDS_OK && wholeLines)
        r = whole_lines(fd, &size);
    if(r == GDS_OK)
        r = seal_entry_head(s, type, name, size);
    if(r == GDS_OK)
        r = seal_stream(s, fd, size);
    return r;
}

/* An online copy of the store in one file (rollback journal, not WAL): the
 * new, empty file out, open as fd. SQLite opens it once more by name, so
 * the name must still be that file, and the copy must have arrived in it.
 * SQLITE_OPEN_NOFOLLOW refuses a link in any part of a path. The links in
 * out are resolved first, so an archive can go below a linked directory. A
 * store there is refused, as the store code refuses it. */
static gds_status snapshot(const char *storePath, const char *out, int fd) {
    /* what SQLite would only call "unable to open database file", or copy
     * as an empty store */
    struct stat sb;
    if(stat(storePath, &sb) != 0 || access(storePath, R_OK) != 0)
        return failed(storePath, GDS_ENOTFOUND);
    if(S_ISDIR(sb.st_mode))
        return why(storePath, strerror(EISDIR), GDS_EINVAL);
    if(sb.st_size == 0)
        return why(storePath, "is empty, not a store", GDS_EINVAL);
    sqlite3 *src = NULL, *dst = NULL;
    char *name = realpath(out, NULL);
    int rc = name && is_file(name, fd) ? SQLITE_OK : SQLITE_CANTOPEN;
    if(rc == SQLITE_OK)
        rc = sqlite3_open_v2(storePath, &src, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL);
    if(rc == SQLITE_OK)
        rc = sqlite3_open_v2(name, &dst, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL);
    sqlite3_backup *b = rc == SQLITE_OK ? sqlite3_backup_init(dst, "main", src, "main") : NULL;
    if(b) {
        rc = sqlite3_backup_step(b, -1);
        int fin = sqlite3_backup_finish(b);
        rc = rc == SQLITE_DONE ? fin : rc;
    } else if(rc == SQLITE_OK) {
        rc = SQLITE_ERROR;
    }
    if(rc == SQLITE_OK)
        rc = sqlite3_exec(dst, "PRAGMA journal_mode=DELETE;", NULL, NULL, NULL);
    if(rc != SQLITE_OK)
        fprintf(stderr, "gdsctl: %s: store snapshot: %s\n", storePath,
                dst   ? sqlite3_errmsg(dst)
                : src ? sqlite3_errmsg(src)
                      : sqlite3_errstr(rc));
    sqlite3_close(dst);
    sqlite3_close(src);
    free(name);
    if(rc != SQLITE_OK)
        return GDS_EIO;
    if(fstat(fd, &sb) == 0 && sb.st_size > 0)
        return GDS_OK;
    fprintf(stderr, "gdsctl: store snapshot: %s was replaced while it was written\n", out);
    return GDS_EIO;
}

/* The copy of the store in the new file path, open as *fd. SQLite needs the
 * name while it writes and to open it. Then the name goes: the copy is not
 * encrypted, and without a name it is gone when this process ends, however it
 * ends. *copy reads it as a store, after the name has gone too; when it
 * cannot be opened, *opened says why. */
static gds_status copy_store(const char *storePath, const char *path, int *fd, gds_store **copy,
                             gds_status *opened) {
    gds_status r = create_new(path, O_RDWR, fd);
    if(r != GDS_OK)
        return r;
    r = snapshot(storePath, path, *fd);
    if(r == GDS_OK)
        *opened = gds_store_open_readonly(path, copy);
    if(unlink(path) != 0 && r == GDS_OK)
        r = failed(path, GDS_EIO);
    return r;
}

/* A file of the CA directory, open. Its name is its path below that
 * directory: "file" or "dir/file". */
typedef struct {
    char *name;
    int fd;
} ca_file;

typedef struct {
    ca_file f[GDS_BACKUP_MAX_FILES];
    size_t n;
} ca_list;

static void list_free(ca_list *l) {
    for(size_t i = 0; i < l->n; i++) {
        free(l->f[i].name);
        (void)close(l->f[i].fd);
    }
    l->n = 0;
}

static int file_cmp(const void *a, const void *b) {
    return strcmp(((const ca_file *)a)->name, ((const ca_file *)b)->name);
}

/* A name from the CA directory for a message: control characters become
 * '?', so a file name cannot drive the terminal. */
static const char *shown(const char *name, char out[MAX_NAME + 1]) {
    size_t i = 0;
    for(; i < MAX_NAME && name[i] != '\0'; i++)
        out[i] = (unsigned char)name[i] < 0x20 || name[i] == 0x7f ? '?' : name[i];
    out[i] = '\0';
    return out;
}

/* "gdsctl: <caDir>/[<sub>/]<name> <what>" on stderr. */
static void complain(const char *caDir, const char *sub, const char *name, const char *what) {
    char s[MAX_NAME + 1], n[MAX_NAME + 1];
    fprintf(stderr, "gdsctl: %s/%s%s%s %s\n", caDir, sub ? shown(sub, s) : "", sub ? "/" : "",
            shown(name, n), what);
}

/* The same for an entry that cannot be opened; errno says why. */
static void not_opened(const char *caDir, const char *sub, const char *name) {
    char what[160];
    (void)snprintf(what, sizeof(what), "cannot be opened: %s", strerror(errno));
    complain(caDir, sub, name, what);
}

/* Opens one entry of the directory dir. No link is followed, a FIFO is not
 * waited for, and the type is read from the descriptor, so what is checked
 * is what is copied. GDS_EINVAL: neither a regular file nor a directory.
 * GDS_ENOTFOUND: gone since it was listed (the CA renames a finished
 * <file>.tmp over <file>). GDS_EIO: it cannot be opened. */
static gds_status open_entry(int dir, const char *name, int *fd, bool *isDir) {
    *fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if(*fd < 0 && errno == ENOENT)
        return GDS_ENOTFOUND;
    if(*fd < 0) /* ELOOP: a link; ENXIO: a socket */
        return errno == ELOOP || errno == ENXIO ? GDS_EINVAL : GDS_EIO;
    struct stat sb;
    if(fstat(*fd, &sb) == 0 && (S_ISREG(sb.st_mode) || S_ISDIR(sb.st_mode))) {
        *isDir = S_ISDIR(sb.st_mode);
        return GDS_OK;
    }
    (void)close(*fd);
    *fd = -1;
    return GDS_EINVAL;
}

/* Adds the open file fd, which it takes, under its name below the CA
 * directory. */
static gds_status list_add(ca_list *l, const char *caDir, const char *sub, const char *name,
                           int fd) {
    char full[MAX_NAME + 1];
    gds_status r = sub ? gds_path(full, sizeof(full), "%s/%s", sub, name)
                       : gds_path(full, sizeof(full), "%s", name);
    if(r != GDS_OK) {
        complain(caDir, sub, name, "has a path of more than 255 bytes below the CA directory");
    } else if(l->n == GDS_BACKUP_MAX_FILES) {
        fprintf(stderr, "gdsctl: %s holds more than %d files\n", caDir, GDS_BACKUP_MAX_FILES);
        r = GDS_ETOOBIG;
    }
    char *copy = r == GDS_OK ? strdup(full) : NULL;
    if(r == GDS_OK && !copy)
        r = GDS_ENOMEM;
    if(r != GDS_OK) {
        (void)close(fd);
        return r;
    }
    l->f[l->n].name = copy;
    l->f[l->n].fd = fd;
    l->n++;
    return GDS_OK;
}

/* The files of the sub-directory sub. The CA writes one level of
 * sub-directories and no deeper, so only regular files are allowed here. */
static gds_status list_sub(DIR *d, const char *caDir, const char *sub, ca_list *l) {
    gds_status r = GDS_OK;
    const char *name;
    while(r == GDS_OK && (name = next_name(d, &r)) != NULL) {
        int fd = -1;
        bool isDir = false;
        r = open_entry(dirfd(d), name, &fd, &isDir);
        if(r == GDS_ENOTFOUND) {
            r = GDS_OK;
            continue;
        }
        if(r == GDS_OK && isDir) {
            (void)close(fd);
            r = GDS_EINVAL;
        }
        if(r == GDS_EINVAL)
            complain(caDir, sub, name, "is not a regular file");
        else if(r != GDS_OK)
            not_opened(caDir, sub, name);
        else
            r = list_add(l, caDir, sub, name, fd);
    }
    return r;
}

/* The files of the CA directory itself and of each of its sub-directories. */
static gds_status list_top(DIR *d, const char *caDir, ca_list *l) {
    gds_status r = GDS_OK;
    const char *name;
    while(r == GDS_OK && (name = next_name(d, &r)) != NULL) {
        int fd = -1;
        bool isDir = false;
        r = open_entry(dirfd(d), name, &fd, &isDir);
        if(r == GDS_ENOTFOUND) {
            r = GDS_OK;
        } else if(r == GDS_EINVAL) {
            complain(caDir, NULL, name, "is not a regular file or a directory");
        } else if(r != GDS_OK) {
            not_opened(caDir, NULL, name);
        } else if(!isDir) {
            r = list_add(l, caDir, NULL, name, fd);
        } else {
            DIR *sub = dir_of(fd);
            r = sub ? list_sub(sub, caDir, name, l) : GDS_EIO;
            if(sub)
                (void)closedir(sub);
        }
    }
    return r;
}

/* Every file of the CA directory, two levels, open and sorted by name. */
static gds_status list_ca(const char *caDir, ca_list *l) {
    memset(l, 0, sizeof(*l));
    DIR *d = dir_of(open(caDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if(!d)
        return failed(caDir, GDS_ENOTFOUND);
    gds_status r = list_top(d, caDir, l);
    (void)closedir(d);
    if(r == GDS_OK)
        qsort(l->f, l->n, sizeof(l->f[0]), file_cmp);
    else
        list_free(l);
    return r;
}

/* *journal: the archive has the signer's issuance journal. */
static gds_status seal_body(sealer *s, int snap, const char *caDir, bool *journal) {
    gds_status r = seal_fd(s, T_STORE, STORE_NAME, snap, false);
    ca_list l;
    if(r == GDS_OK)
        r = list_ca(caDir, &l);
    if(r != GDS_OK)
        return r;
    for(size_t i = 0; i < l.n && r == GDS_OK; i++) {
        const char *name = l.f[i].name;
        if(i > 0 && strcmp(name, l.f[i - 1].name) == 0)
            continue; /* listed twice: replaced while the directory was read */
        /* the journal is the one the signer keeps in the CA directory itself */
        bool isJournal = strcmp(name, GDS_JOURNAL_FILE) == 0;
        *journal = *journal || isJournal;
        r = seal_fd(s, T_CA, name, l.f[i].fd, isJournal);
        if(r != GDS_OK && !s->writeFailed)
            complain(caDir, NULL, name,
                     r == GDS_EINVAL ? "has no line end in its last 4096 bytes"
                                     : "cannot be read, or got shorter while it was read");
    }
    list_free(&l);
    uint8_t end = T_END;
    return r == GDS_OK && !seal(s, &end, 1) ? GDS_EIO : r;
}

static const uint8_t magic[MAGIC_LEN] = {'O', 'G', 'D', 'S', 'B', 'A', 'K', '1'};

/* AES-256-GCM with the header as additional data. */
static gds_status cipher_init(EVP_CIPHER_CTX *ctx, bool enc, const uint8_t *key,
                              const uint8_t *header) {
    const uint8_t *nonce = header + MAGIC_LEN + 4 + SALT_LEN;
    int outLen = 0;
    if(EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL, enc) != 1 ||
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) != 1 ||
       EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, enc) != 1 ||
       EVP_CipherUpdate(ctx, NULL, &outLen, header, HEADER_LEN) != 1)
        return GDS_ECRYPTO;
    return GDS_OK;
}

/* Header, entries and tag into the new file out. */
static gds_status write_archive(int out, const uint8_t *header, const uint8_t *key, int snap,
                                const char *caDir, bool *journal, const char *partial) {
    sealer s;
    s.fd = out;
    s.to = partial;
    s.writeFailed = false;
    s.ctx = EVP_CIPHER_CTX_new();
    gds_status r = s.ctx ? cipher_init(s.ctx, true, key, header) : GDS_ENOMEM;
    if(r == GDS_OK && !write_all(out, header, HEADER_LEN))
        r = failed(partial, GDS_EIO);
    if(r == GDS_OK)
        r = seal_body(&s, snap, caDir, journal);
    uint8_t tag[TAG_LEN];
    int outLen = 0;
    if(r == GDS_OK && (EVP_EncryptFinal_ex(s.ctx, s.out, &outLen) != 1 || outLen != 0 ||
                       EVP_CIPHER_CTX_ctrl(s.ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1))
        r = GDS_ECRYPTO;
    if(r == GDS_OK && (!write_all(out, tag, TAG_LEN) || fsync(out) != 0))
        r = failed(partial, GDS_EIO);
    EVP_CIPHER_CTX_free(s.ctx);
    return r;
}

/* The archive into the new file out: a new header, the key for it from the
 * passphrase, then the store copy snap and the CA directory. */
static gds_status fill_archive(const char *caDir, int snap, int out, const gds_buf *passphrase,
                               unsigned log2N, bool *journal, const char *partial) {
    uint8_t header[HEADER_LEN], key[KEY_LEN];
    memcpy(header, magic, MAGIC_LEN);
    header[MAGIC_LEN] = KDF_SCRYPT;
    header[MAGIC_LEN + 1] = (uint8_t)log2N;
    header[MAGIC_LEN + 2] = SCRYPT_R;
    header[MAGIC_LEN + 3] = SCRYPT_P;
    uint8_t *salt = header + MAGIC_LEN + 4;
    gds_status r = RAND_bytes(salt, SALT_LEN + NONCE_LEN) == 1 ? GDS_OK : GDS_ECRYPTO;
    if(r == GDS_OK)
        r = derive(passphrase, salt, log2N, SCRYPT_R, SCRYPT_P, key);
    if(r == GDS_OK)
        r = write_archive(out, header, key, snap, caDir, journal, partial);
    OPENSSL_cleanse(key, sizeof(key));
    return r;
}

static void count_unjournalled(void *ctx, const gds_va_finding *f) {
    if(f->kind == GDS_VA_NOT_JOURNALLED)
        (*(int64_t *)ctx)++;
}

/* The restore's check on what went into the archive: the store's copy and
 * the journal, which has only grown since. A warning, not an error: with
 * several signers for one store, each CA directory has its own journal. */
static void warn_unrestorable(gds_store *copy, gds_status opened, const char *caDir,
                              bool journal) {
    char path[GDS_MAX_PATH];
    const char *journals[1] = {path};
    int64_t missing = 0;
    gds_va_summary sum;
    gds_status r = opened;
    if(r == GDS_OK && journal)
        r = gds_path(path, sizeof(path), "%s/%s", caDir, GDS_JOURNAL_FILE);
    if(r == GDS_OK)
        r = gds_verify_audit(copy, journals, journal ? 1 : 0, count_unjournalled, &missing, &sum);
    if(r != GDS_OK)
        fprintf(stderr, "gdsctl: backup: warning: the archive could not be checked for a "
                        "restore: %s\n", gds_status_name(r));
    else if(missing > 0 && journal)
        fprintf(stderr,
                "gdsctl: backup: warning: %lld certificate%s in no issuance journal of this CA "
                "directory; gdsctl restore will refuse this archive unless you give the journals "
                "of the signers that made them (--journal)\n",
                (long long)missing, missing == 1 ? " is" : "s are");
    else if(missing > 0)
        fprintf(stderr, "gdsctl: backup: warning: there is no issuance journal: the CA ran inside "
                        "opengdsd without a signer, and this archive cannot be restored\n");
}

gds_status gds_backup_create(const char *storePath, const char *caDir, const char *archive,
                             const gds_buf *passphrase, unsigned log2N) {
    if(!storePath || !caDir || !archive || log2N < GDS_BACKUP_MIN_LOG2N ||
       log2N > GDS_BACKUP_MAX_LOG2N)
        return GDS_EINVAL;
    char partial[GDS_MAX_PATH], snapPath[GDS_MAX_PATH];
    int snap = -1, out = -1;
    gds_store *copy = NULL;
    gds_status opened = GDS_OK;
    bool journal = false;
    if(gds_path(partial, sizeof(partial), "%s.partial", archive) != GDS_OK ||
       gds_path(snapPath, sizeof(snapPath), "%s.store", archive) != GDS_OK)
        return too_long(archive);
    gds_status r = nothing_at(archive);
    if(r == GDS_OK)
        r = create_new(partial, O_WRONLY, &out);
    if(r == GDS_OK)
        r = copy_store(storePath, snapPath, &snap, &copy, &opened);
    if(r == GDS_OK)
        r = fill_archive(caDir, snap, out, passphrase, log2N, &journal, partial);
    if(out >= 0 && close(out) != 0 && r == GDS_OK)
        r = failed(partial, GDS_EIO);
    if(r == GDS_OK && rename(partial, archive) != 0)
        r = failed(archive, GDS_EIO);
    if(r == GDS_OK) {
        sync_parent(archive);
        warn_unrestorable(copy, opened, caDir, journal);
    }
    gds_store_close(copy);
    /* only what was made here is removed */
    if(r != GDS_OK && out >= 0)
        (void)unlink(partial);
    if(snap >= 0)
        (void)close(snap);
    return r;
}

/* ---- restore ---- */

/* Reads and checks the header; *body is the ciphertext length. */
static gds_status read_header(int in, uint8_t *header, uint8_t *tag, uint64_t *body) {
    struct stat sb;
    if(fstat(in, &sb) != 0 || sb.st_size < HEADER_LEN + TAG_LEN || !read_all(in, header, HEADER_LEN))
        return GDS_EINVAL;
    unsigned log2N = header[MAGIC_LEN + 1], sr = header[MAGIC_LEN + 2], sp = header[MAGIC_LEN + 3];
    if(memcmp(header, magic, MAGIC_LEN) != 0 || header[MAGIC_LEN] != KDF_SCRYPT ||
       log2N < GDS_BACKUP_MIN_LOG2N || log2N > GDS_BACKUP_MAX_LOG2N || sr == 0 || sr > 32 ||
       sp == 0 || sp > 4)
        return GDS_EINVAL;
    *body = (uint64_t)sb.st_size - HEADER_LEN - TAG_LEN;
    return pread(in, tag, TAG_LEN, (off_t)(HEADER_LEN + *body)) == TAG_LEN ? GDS_OK : GDS_EIO;
}

static gds_status decrypt_body(EVP_CIPHER_CTX *ctx, int in, int out, uint64_t body,
                               uint8_t *tag, const char *archive, const char *plain) {
    uint8_t *buf = malloc(2 * CHUNK + 32);
    gds_status r = buf ? GDS_OK : GDS_ENOMEM;
    int outLen = 0;
    for(uint64_t left = body; r == GDS_OK && left > 0;) {
        size_t k = left < CHUNK ? (size_t)left : CHUNK;
        if(!read_all(in, buf, k))
            r = why(archive, "cannot be read", GDS_EIO);
        else if(EVP_DecryptUpdate(ctx, buf + CHUNK, &outLen, buf, (int)k) != 1)
            r = GDS_ECRYPTO;
        else if(!write_all(out, buf + CHUNK, (size_t)outLen))
            r = failed(plain, GDS_EIO);
        left -= k;
    }
    if(r == GDS_OK && (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) != 1 ||
                       EVP_DecryptFinal_ex(ctx, buf, &outLen) != 1))
        r = why(archive, "wrong passphrase, or the archive was changed", GDS_ECRYPTO);
    free(buf);
    return r;
}

/* Decrypts the archive and checks the tag. The clear text goes into a new
 * file that loses its name (plain) at once: *out is the only way to it. So
 * nothing can be put in its place before it is read back, and it is gone
 * when this process ends, however it ends. */
static gds_status open_archive(const char *archive, const gds_buf *pass, const char *plain,
                               int *out) {
    *out = -1;
    int in = open(archive, O_RDONLY | O_CLOEXEC);
    if(in < 0)
        return failed(archive, GDS_ENOTFOUND);
    uint8_t header[HEADER_LEN] = {0}, tag[TAG_LEN], key[KEY_LEN];
    uint64_t body = 0;
    gds_status r = read_header(in, header, tag, &body);
    if(r == GDS_EINVAL)
        (void)why(archive, "is not an archive that gdsctl backup made", r);
    else if(r != GDS_OK)
        (void)why(archive, "cannot be read", r);
    if(r == GDS_OK) {
        r = derive(pass, header + MAGIC_LEN + 4, header[MAGIC_LEN + 1], header[MAGIC_LEN + 2],
                   header[MAGIC_LEN + 3], key);
        if(r != GDS_OK)
            (void)why(archive, "no key can be made with its scrypt parameters", r);
    }
    EVP_CIPHER_CTX *ctx = r == GDS_OK ? EVP_CIPHER_CTX_new() : NULL;
    if(r == GDS_OK)
        r = ctx ? cipher_init(ctx, false, key, header) : GDS_ENOMEM;
    OPENSSL_cleanse(key, sizeof(key));
    if(r == GDS_OK)
        r = create_new(plain, O_RDWR, out);
    if(r == GDS_OK && unlink(plain) != 0)
        r = failed(plain, GDS_EIO);
    if(r == GDS_OK)
        r = decrypt_body(ctx, in, *out, body, tag, archive, plain);
    EVP_CIPHER_CTX_free(ctx);
    (void)close(in);
    if(r != GDS_OK && *out >= 0) {
        (void)close(*out);
        *out = -1;
    }
    return r;
}

/* One part of an entry name: not empty, not "." and not "..". */
static bool part_ok(const char *p, size_t len) {
    return len > 0 && !(p[0] == '.' && (len == 1 || (len == 2 && p[1] == '.')));
}

/* An entry name is "file" or "dir/file": one '/' at most. That leaves no
 * absolute path, no way up and nothing deeper than the CA writes. */
static bool name_ok(const char *n, size_t len) {
    if(len == 0 || len > MAX_NAME || memchr(n, '\0', len))
        return false;
    const char *slash = memchr(n, '/', len);
    if(!slash)
        return part_ok(n, len);
    size_t dirLen = (size_t)(slash - n), fileLen = len - dirLen - 1;
    return part_ok(n, dirLen) && part_ok(slash + 1, fileLen) && !memchr(slash + 1, '/', fileLen);
}

/* size bytes of f into the open file fd, synced. */
static gds_status copy_out(FILE *f, uint64_t size, int fd) {
    uint8_t *buf = malloc(CHUNK);
    gds_status r = buf ? GDS_OK : GDS_ENOMEM;
    for(uint64_t left = size; r == GDS_OK && left > 0;) {
        size_t k = left < CHUNK ? (size_t)left : CHUNK;
        if(fread(buf, 1, k, f) != k)
            r = GDS_EINVAL; /* the entry is longer than the archive */
        else if(!write_all(fd, buf, k))
            r = GDS_EIO;
        left -= k;
    }
    free(buf);
    if(r == GDS_OK && fsync(fd) != 0)
        r = GDS_EIO;
    return r;
}

/* One entry head; *type is T_END at the end marker. */
static gds_status read_entry_head(FILE *f, uint8_t *type, char name[MAX_NAME + 1],
                                  uint64_t *size) {
    uint8_t h[2], sz[8];
    if(fread(type, 1, 1, f) != 1)
        return GDS_EINVAL;
    if(*type == T_END)
        return GDS_OK;
    if(fread(h, 1, 2, f) != 2)
        return GDS_EINVAL;
    size_t len = (size_t)get_be(h, 2);
    if(len > MAX_NAME || fread(name, 1, len, f) != len || fread(sz, 1, 8, f) != 8 ||
       !name_ok(name, len))
        return GDS_EINVAL;
    name[len] = '\0';
    *size = get_be(sz, 8);
    return GDS_OK;
}

/* The sub-directory name of the staging directory ca, made (0700) when the
 * archive names it first. GDS_EINVAL: the archive has a file of that name. */
static gds_status sub_dir(int ca, const char *name, int *fd) {
    *fd = -1;
    if(mkdirat(ca, name, DIR_MODE) != 0 && errno != EEXIST)
        return GDS_EIO;
    *fd = openat(ca, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if(*fd < 0)
        return errno == ENOTDIR ? GDS_EINVAL : GDS_EIO;
    if(fchmod(*fd, DIR_MODE) == 0)
        return GDS_OK;
    (void)close(*fd);
    *fd = -1;
    return GDS_EIO;
}

/* One CA entry into the staging directory ca, as a new file (0600). A name
 * that is there already is GDS_EINVAL: the archive has it twice, or as a
 * file and as a directory. */
static gds_status unpack_ca(FILE *f, uint64_t size, int ca, const char *name) {
    const char *slash = strchr(name, '/');
    const char *file = slash ? slash + 1 : name;
    int dir = ca, fd = -1;
    gds_status r = GDS_OK;
    if(slash) {
        char sub[MAX_NAME + 1];
        size_t len = (size_t)(slash - name);
        memcpy(sub, name, len);
        sub[len] = '\0';
        r = sub_dir(ca, sub, &dir);
    }
    if(r == GDS_OK) {
        fd = openat(dir, file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, FILE_MODE);
        if(fd < 0)
            r = errno == EEXIST ? GDS_EINVAL : GDS_EIO;
    }
    if(r == GDS_OK && fchmod(fd, FILE_MODE) != 0)
        r = GDS_EIO;
    if(r == GDS_OK)
        r = copy_out(f, size, fd);
    if(fd >= 0)
        (void)close(fd);
    if(slash && dir >= 0) {
        if(r == GDS_OK && fsync(dir) != 0)
            r = GDS_EIO;
        (void)close(dir);
    }
    return r;
}

/* Splits the entries in f into the staged store file and the staging
 * directory ca. */
static gds_status unpack(FILE *f, int store, int ca, bool *journal, int64_t *entries) {
    bool haveStore = false;
    size_t caFiles = 0;
    uint8_t type = T_STORE;
    gds_status r = GDS_OK;
    while(r == GDS_OK) {
        char name[MAX_NAME + 1];
        uint64_t size = 0;
        r = read_entry_head(f, &type, name, &size);
        if(r != GDS_OK || type == T_END)
            break;
        if(type == T_STORE && !haveStore && strcmp(name, STORE_NAME) == 0) {
            haveStore = true;
            r = copy_out(f, size, store);
        } else if(type != T_CA) {
            r = GDS_EINVAL;
        } else if(caFiles == GDS_BACKUP_MAX_FILES) {
            r = GDS_ETOOBIG;
        } else {
            caFiles++;
            *journal = *journal || strcmp(name, GDS_JOURNAL_FILE) == 0;
            r = unpack_ca(f, size, ca, name);
        }
        if(r == GDS_OK)
            (*entries)++;
    }
    uint8_t extra;
    if(r == GDS_OK && (!haveStore || fread(&extra, 1, 1, f) != 0))
        r = GDS_EINVAL;
    if(r == GDS_OK && fsync(ca) != 0)
        r = GDS_EIO;
    return r;
}

/* What a restore makes next to its targets until everything has checked. */
typedef struct {
    char plain[GDS_MAX_PATH]; /* <store>.restoring-plain, for a moment */
    char store[GDS_MAX_PATH]; /* <store>.restoring */
    char ca[GDS_MAX_PATH];    /* <ca-dir>.restoring */
    int storeFd, caFd;        /* -1: not made by this restore */
} staging;

/* The names, with nothing there yet: what an interrupted restore left is
 * found before the work starts. */
static gds_status staging_init(staging *s, const char *storePath, const char *caDir) {
    s->storeFd = -1;
    s->caFd = -1;
    gds_status r = gds_path(s->plain, sizeof(s->plain), "%s.restoring-plain", storePath);
    if(r == GDS_OK)
        r = gds_path(s->store, sizeof(s->store), "%s.restoring", storePath);
    if(r != GDS_OK)
        return too_long(storePath);
    if(gds_path(s->ca, sizeof(s->ca), "%s.restoring", caDir) != GDS_OK)
        return too_long(caDir);
    r = nothing_at(s->plain);
    if(r == GDS_OK)
        r = no_store_at(s->store);
    return r == GDS_OK ? nothing_at(s->ca) : r;
}

/* The staged store file and the staging directory, both new. */
static gds_status staging_make(staging *s) {
    gds_status r = create_new(s->store, O_WRONLY, &s->storeFd);
    if(r == GDS_OK && fchmod(s->storeFd, FILE_MODE) != 0)
        r = GDS_EIO;
    if(r != GDS_OK)
        return r;
    if(mkdir(s->ca, DIR_MODE) != 0)
        return errno == EEXIST ? in_the_way(s->ca) : failed(s->ca, GDS_EIO);
    s->caFd = open(s->ca, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if(s->caFd < 0) {
        (void)failed(s->ca, GDS_EIO);
        (void)rmdir(s->ca);
        return GDS_EIO;
    }
    return fchmod(s->caFd, DIR_MODE) == 0 ? GDS_OK : GDS_EIO;
}

/* Unlinks the files of the open directory fd, which it takes. */
static void remove_files(int fd) {
    DIR *d = dir_of(fd);
    const char *name;
    while(d && (name = next_name(d, NULL)) != NULL)
        (void)unlinkat(dirfd(d), name, 0);
    if(d)
        (void)closedir(d);
}

/* Removes the staging directory path, open as ca: its files, and of each
 * sub-directory the files and then the sub-directory. unpack makes no more
 * than these two levels. No link is followed. */
static void remove_tree(const char *path, int ca) {
    DIR *d = dir_of(openat(ca, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    const char *name;
    while(d && (name = next_name(d, NULL)) != NULL) {
        if(unlinkat(ca, name, 0) == 0)
            continue;
        int sub = openat(ca, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if(sub >= 0)
            remove_files(sub);
        (void)unlinkat(ca, name, AT_REMOVEDIR);
    }
    if(d)
        (void)closedir(d);
    (void)rmdir(path);
}

/* The end of a restore: what it made and did not put in place is removed.
 * Side files go in any case; SQLite makes them to read a store in WAL mode. */
static void staging_end(const staging *s, bool inPlace) {
    for(size_t i = 0; s->storeFd >= 0 && i < GDS_ARRAY_SIZE(sideFiles); i++) {
        char p[GDS_MAX_PATH];
        if(gds_path(p, sizeof(p), "%s%s", s->store, sideFiles[i]) == GDS_OK)
            (void)unlink(p);
    }
    if(s->storeFd >= 0) {
        if(!inPlace)
            (void)unlink(s->store);
        (void)close(s->storeFd);
    }
    if(s->caFd >= 0) {
        if(!inPlace)
            remove_tree(s->ca, s->caFd);
        (void)close(s->caFd);
    }
}

/* Decrypts the archive and unpacks it into the staging files. */
static gds_status stage(staging *s, const char *archive, const gds_buf *pass, bool *journal,
                        int64_t *entries) {
    int plain = -1;
    gds_status r = open_archive(archive, pass, s->plain, &plain);
    if(r == GDS_OK)
        r = staging_make(s);
    FILE *f = r == GDS_OK && lseek(plain, 0, SEEK_SET) == 0 ? fdopen(plain, "rb") : NULL;
    if(!f) {
        if(plain >= 0)
            (void)close(plain);
        return r == GDS_OK ? GDS_EIO : r;
    }
    r = unpack(f, s->storeFd, s->caFd, journal, entries);
    if(r == GDS_EINVAL)
        (void)why(archive, "holds what gdsctl backup does not write", r);
    else if(r == GDS_ETOOBIG)
        (void)why(archive, "holds more files than gdsctl restores", r);
    else if(r != GDS_OK) /* a disk that is full, for one */
        (void)failed(s->ca, r);
    (void)fclose(f);
    return r;
}

typedef struct {
    gds_va_report report;
    void *ctx;
    int64_t blocking;
} va_filter;

static void count(void *ctx, const gds_va_finding *f) {
    va_filter *v = ctx;
    if(f->kind != GDS_VA_SIGNED_NOT_COMMITTED)
        v->blocking++;
    if(v->report)
        v->report(v->ctx, f);
}

/* The schema version of the store at path, 0 when it cannot be read. */
static int schema_of(const char *path) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int v = 0;
    if(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) ==
           SQLITE_OK &&
       sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &st, NULL) == SQLITE_OK &&
       sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return v;
}

/* The journals the caller names can be read: the check would only say "not
 * found" or "I/O error". */
static gds_status journals_readable(const char *const *journals, size_t n) {
    for(size_t i = 0; i < n; i++) {
        struct stat sb;
        if(stat(journals[i], &sb) != 0 || access(journals[i], R_OK) != 0)
            return failed(journals[i], GDS_ENOTFOUND);
        if(S_ISDIR(sb.st_mode))
            return why(journals[i], strerror(EISDIR), GDS_EINVAL);
    }
    return GDS_OK;
}

static gds_status check(const char *stStore, const char *stCa, bool journal,
                        const char *const *journals, size_t nJournals, gds_va_report report,
                        void *ctx, gds_restore_summary *sum) {
    const char *all[GDS_BACKUP_MAX_FILES + 1];
    char restored[GDS_MAX_PATH];
    if(nJournals > GDS_BACKUP_MAX_FILES)
        return GDS_ETOOBIG;
    for(size_t i = 0; i < nJournals; i++)
        all[i] = journals[i];
    size_t n = nJournals;
    if(journal) {
        if(gds_path(restored, sizeof(restored), "%s/%s", stCa, GDS_JOURNAL_FILE) != GDS_OK)
            return too_long(stCa);
        all[n++] = restored;
    }
    gds_store *st = NULL;
    gds_status r = gds_store_open_readonly(stStore, &st);
    if(r == GDS_ESTATE) /* a reader does not bring a schema up (store.h) */
        sum->schema = schema_of(stStore);
    if(r != GDS_OK)
        return r;
    va_filter v = {report, ctx, 0};
    const gds_va_crl_files files = {.besideJournals = true};
    gds_va_crl_result crl;
    r = gds_verify_audit_crl(st, all, n, &files, count, &v, &sum->va, &crl);
    sum->revoked = crl.revoked;
    /* the CRLs only sort out findings that do not block: not a reason to
     * refuse a restore */
    if(r != GDS_OK && crl.badFile[0]) {
        fprintf(stderr,
                "gdsctl: restore: warning: %s: %s; no CRL is used, and revoked certificates "
                "count as signed but not committed\n",
                crl.badFile, crl.why);
        r = gds_verify_audit(st, all, n, count, &v, &sum->va);
    }
    gds_store_close(st);
    sum->blocking = v.blocking;
    return r;
}

/* A restore replaces nothing: both places must be free. */
static gds_status no_targets_at(const char *storePath, const char *caDir) {
    gds_status r = no_store_at(storePath);
    return r == GDS_OK ? nothing_at(caDir) : r;
}

/* Both renames, or neither. */
static gds_status put_in_place(const staging *s, const char *storePath, const char *caDir) {
    gds_status r = no_targets_at(storePath, caDir); /* the check took its time */
    if(r != GDS_OK)
        return r;
    if(rename(s->store, storePath) != 0)
        return failed(storePath, GDS_EIO);
    if(rename(s->ca, caDir) != 0) {
        (void)failed(caDir, GDS_EIO);
        (void)rename(storePath, s->store); /* all or nothing */
        return GDS_EIO;
    }
    sync_parent(storePath);
    sync_parent(caDir);
    return GDS_OK;
}

gds_status gds_backup_restore(const char *archive, const gds_buf *passphrase,
                              const char *storePath, const char *caDir,
                              const char *const *journals, size_t nJournals,
                              gds_va_report report, void *ctx, gds_restore_summary *sum) {
    memset(sum, 0, sizeof(*sum));
    if(!archive || !storePath || !caDir || (nJournals && !journals))
        return GDS_EINVAL;
    staging s;
    gds_status r = no_targets_at(storePath, caDir);
    if(r == GDS_OK)
        r = journals_readable(journals, nJournals);
    if(r == GDS_OK)
        r = staging_init(&s, storePath, caDir);
    if(r != GDS_OK)
        return r;
    bool journal = false;
    r = stage(&s, archive, passphrase, &journal, &sum->entries);
    if(r == GDS_OK)
        r = check(s.store, s.ca, journal, journals, nJournals, report, ctx, sum);
    if(r == GDS_OK && sum->blocking > 0)
        r = GDS_ESTATE;
    if(r == GDS_OK)
        r = put_in_place(&s, storePath, caDir);
    staging_end(&s, r == GDS_OK);
    return r;
}
