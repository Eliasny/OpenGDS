/* OpenGDS - gdsctl, the offline host tool (docs/architecture.md).
 *
 *   gdsctl verify-audit --store <store.db> --journal <file> [--journal <file> ...]
 *                       [--crl <file> ...] [--ca-cert <file> ...]
 *   gdsctl backup --store <store.db> --ca-dir <dir> --out <archive>
 *                 --passphrase-file <file> [--kdf-cost <10..20>]
 *   gdsctl restore --archive <archive> --passphrase-file <file>
 *                  --store <store.db> --ca-dir <dir> [--journal <file> ...]
 *   gdsctl push-targets add|remove|list --store <store.db> ... (push_targets.c)
 *   gdsctl --help | --version   the usage, or "gdsctl <version>"
 *
 * verify-audit takes ca.crl and ca.der from each journal's directory and the
 * directories of the other issuers in it: a certificate that is revoked and no
 * longer in the store is counted, not a finding. --crl and --ca-cert (DER) are
 * for a journal copied without them.
 *
 * verify-audit exit status: 0 everything verifies, 1 findings (listed on
 * stdout), 2 usage, a store, journal, CRL or CA certificate that cannot be
 * read, or a CRL that no CA certificate verifies. backup: 0
 * written, 2 error. restore: 0 restored, 1 findings (nothing restored), 2
 * error. The passphrase file holds the backup passphrase (one line); it is
 * not the CA key passphrase, which is in no archive: the CA keys in it stay
 * encrypted under that one (docs/opengdsd.md, "Backup and restore").
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "backup.h"
#include "common/no_prompt.h"
#include "common/safeint.h"
#include "migrate.h"
#include "push_targets.h"
#include "verify_audit.h"
#include "common/banned.h"

#define MAX_JOURNALS 64
#define MAX_PASSPHRASE 1024

typedef enum { CMD_VERIFY, CMD_BACKUP, CMD_RESTORE } command;

typedef struct {
    command cmd;
    const char *store, *caDir, *out, *archive, *passFile;
    long kdfCost;
    const char *journals[MAX_JOURNALS];
    size_t nJournals;
    const char *crls[MAX_JOURNALS], *caCerts[MAX_JOURNALS];
    size_t nCrls, nCaCerts;
} options;

static void print_usage(FILE *stream) {
    fprintf(stream,
            "usage: gdsctl verify-audit --store <store.db> --journal <file> [--journal <file> ...]\n"
            "                           [--crl <file> ...] [--ca-cert <file> ...]\n"
            "       gdsctl backup --store <store.db> --ca-dir <dir> --out <archive>\n"
            "                     --passphrase-file <file> [--kdf-cost <10..20>]\n"
            "       gdsctl restore --archive <archive> --passphrase-file <file>\n"
            "                      --store <store.db> --ca-dir <dir> [--journal <file> ...]\n"
            "       gdsctl push-targets add|remove|list --store <store.db> ...\n"
            "       gdsctl --help | --version\n");
}

static int usage(void) {
    print_usage(stderr);
    return 2;
}

static bool set_once(const char **dst, const char *v) {
    if(*dst)
        return false;
    *dst = v;
    return true;
}

/* "dir/" is "dir": names are made by adding to a directory's */
static void no_end_slash(char *path) {
    for(size_t n = strlen(path); n > 1 && path[n - 1] == '/'; n--)
        path[n - 1] = '\0';
}

static bool option(options *o, const char *k, char *v) {
    if(strcmp(k, "--store") == 0)
        return set_once(&o->store, v);
    if(strcmp(k, "--ca-dir") == 0 && o->cmd != CMD_VERIFY) {
        no_end_slash(v);
        return set_once(&o->caDir, v);
    }
    if(strcmp(k, "--out") == 0 && o->cmd == CMD_BACKUP)
        return set_once(&o->out, v);
    if(strcmp(k, "--archive") == 0 && o->cmd == CMD_RESTORE)
        return set_once(&o->archive, v);
    if(strcmp(k, "--passphrase-file") == 0 && o->cmd != CMD_VERIFY)
        return set_once(&o->passFile, v);
    if(strcmp(k, "--kdf-cost") == 0 && o->cmd == CMD_BACKUP && !o->kdfCost)
        return gds_parse_long(v, GDS_BACKUP_MIN_LOG2N, GDS_BACKUP_MAX_LOG2N, &o->kdfCost);
    if(strcmp(k, "--journal") == 0 && o->cmd != CMD_BACKUP && o->nJournals < MAX_JOURNALS) {
        o->journals[o->nJournals++] = v;
        return true;
    }
    if(strcmp(k, "--crl") == 0 && o->cmd == CMD_VERIFY && o->nCrls < MAX_JOURNALS) {
        o->crls[o->nCrls++] = v;
        return true;
    }
    if(strcmp(k, "--ca-cert") == 0 && o->cmd == CMD_VERIFY && o->nCaCerts < MAX_JOURNALS) {
        o->caCerts[o->nCaCerts++] = v;
        return true;
    }
    return false;
}

static bool parse(int argc, char **argv, options *o) {
    memset(o, 0, sizeof(*o));
    if(argc < 2)
        return false;
    if(strcmp(argv[1], "verify-audit") == 0)
        o->cmd = CMD_VERIFY;
    else if(strcmp(argv[1], "backup") == 0)
        o->cmd = CMD_BACKUP;
    else if(strcmp(argv[1], "restore") == 0)
        o->cmd = CMD_RESTORE;
    else
        return false;
    for(int i = 2; i < argc; i += 2)
        if(i + 1 >= argc || !option(o, argv[i], argv[i + 1]))
            return false;
    switch(o->cmd) {
    case CMD_VERIFY: return o->store && o->nJournals > 0;
    case CMD_BACKUP: return o->store && o->caDir && o->out && o->passFile;
    case CMD_RESTORE: return o->store && o->caDir && o->archive && o->passFile;
    }
    return false;
}

static gds_status read_passphrase(const char *file, gds_buf *out) {
    gds_status r = gds_file_read(file, MAX_PASSPHRASE, out);
    while(r == GDS_OK && out->len > 0 &&
          (out->data[out->len - 1] == '\n' || out->data[out->len - 1] == '\r'))
        out->len--;
    if(r == GDS_OK && out->len == 0) {
        gds_buf_free_secret(out);
        r = GDS_EINVAL;
    }
    return r;
}

static void print_hex(const uint8_t *p, size_t n) {
    for(size_t i = 0; i < n; i++)
        printf("%02X", p[i]);
}

static void print_guid(const char *label, const UA_Guid *g) {
    UA_String s = UA_STRING_NULL;
    if(UA_Guid_print(g, &s) == UA_STATUSCODE_GOOD)
        printf(" %s=%.*s", label, (int)s.length, (const char *)s.data);
    UA_String_clear(&s);
}

static void report(void *ctx, const gds_va_finding *f) {
    const options *o = ctx;
    static const char *const names[] = {
        "", "store audit log broken", "journal broken", "certificate in no journal",
        "certificate in several journal entries", "certificate differs from journal",
        "signed, not committed"};
    printf("%s:", f->kind <= GDS_VA_SIGNED_NOT_COMMITTED ? names[f->kind] : "?");
    if(f->kind != GDS_VA_STORE_AUDIT_BROKEN && f->kind != GDS_VA_NOT_JOURNALLED)
        printf(" journal=%s",
               f->journal < o->nJournals ? o->journals[f->journal] : "(restored)");
    if(f->kind != GDS_VA_NOT_JOURNALLED)
        printf(" seq=%lld", (long long)f->seq);
    if(f->serialLen) {
        printf(" serial=");
        print_hex(f->serial, f->serialLen);
    }
    if(f->kind == GDS_VA_NOT_JOURNALLED)
        print_guid("application", &f->appId);
    if(f->kind == GDS_VA_SIGNED_NOT_COMMITTED)
        print_guid("request", &f->requestId);
    printf("\n");
}

static int backup(const options *o) {
    gds_buf pass = {0};
    gds_status r = read_passphrase(o->passFile, &pass);
    if(r != GDS_OK) {
        fprintf(stderr, "gdsctl: passphrase file %s: %s\n", o->passFile, gds_status_name(r));
        return 2;
    }
    r = gds_backup_create(o->store, o->caDir, o->out, &pass,
                          o->kdfCost ? (unsigned)o->kdfCost : GDS_BACKUP_LOG2N);
    gds_buf_free_secret(&pass);
    if(r != GDS_OK) {
        fprintf(stderr, "gdsctl: backup: %s\n", gds_status_name(r));
        return 2;
    }
    printf("backup written to %s\n", o->out);
    return 0;
}

static int restore(const options *o) {
    gds_buf pass = {0};
    gds_status r = read_passphrase(o->passFile, &pass);
    if(r != GDS_OK) {
        fprintf(stderr, "gdsctl: passphrase file %s: %s\n", o->passFile, gds_status_name(r));
        return 2;
    }
    gds_restore_summary sum;
    r = gds_backup_restore(o->archive, &pass, o->store, o->caDir, o->journals, o->nJournals,
                           report, (void *)(uintptr_t)o, &sum);
    gds_buf_free_secret(&pass);
    if(r == GDS_ESTATE && sum.schema) {
        fprintf(stderr,
                "gdsctl: restore: the store in the archive has schema version %d, this gdsctl "
                "reads version %d: use the gdsctl of the OpenGDS version that made the archive\n",
                sum.schema, gds_migrate_latest());
        return 2;
    }
    if(r == GDS_ESTATE) {
        printf("findings: %lld blocking; nothing restored\n", (long long)sum.blocking);
        return 1;
    }
    if(r != GDS_OK) {
        fprintf(stderr, "gdsctl: restore: %s\n", gds_status_name(r));
        return 2;
    }
    printf("restored %lld files: %lld certificates, %lld audit rows, %lld issued entries, "
           "%lld signed but not committed, %lld revoked, record removed\n",
           (long long)sum.entries, (long long)sum.va.certificates, (long long)sum.va.auditRows,
           (long long)sum.va.issued, (long long)sum.va.findings, (long long)sum.revoked);
    return 0;
}

int main(int argc, char **argv) {
    gds_no_prompt();
    if(argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        print_usage(stdout);
        return 0;
    }
    if(argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("gdsctl %s\n", OPENGDS_VERSION); /* the project's, from CMake */
        return 0;
    }
    if(argc >= 2 && strcmp(argv[1], "push-targets") == 0)
        return gdsctl_push_targets(argc, argv);
    options o;
    if(!parse(argc, argv, &o))
        return usage();
    (void)umask(077); /* an archive and restored files are for this user only */
    if(o.cmd == CMD_BACKUP)
        return backup(&o);
    if(o.cmd == CMD_RESTORE)
        return restore(&o);
    gds_store *st = NULL;
    gds_status r = gds_store_open_readonly(o.store, &st);
    if(r != GDS_OK) {
        fprintf(stderr, "gdsctl: store %s: %s\n", o.store, gds_status_name(r));
        return 2;
    }
    gds_va_summary sum;
    const gds_va_crl_files files = {o.crls, o.nCrls, o.caCerts, o.nCaCerts, true};
    gds_va_crl_result crl;
    r = gds_verify_audit_crl(st, o.journals, o.nJournals, &files, report, &o, &sum, &crl);
    gds_store_close(st);
    if(r != GDS_OK && crl.badFile[0]) {
        fprintf(stderr, "gdsctl: verify-audit: %s: %s\n", crl.badFile, crl.why);
        return 2;
    }
    if(r != GDS_OK) {
        fprintf(stderr, "gdsctl: verify-audit: %s\n", gds_status_name(r));
        return 2;
    }
    printf("store: %lld certificates, ", (long long)sum.certificates);
    if(sum.auditRows < 0)
        printf("no audit log\n");
    else
        printf("%lld audit rows\n", (long long)sum.auditRows);
    printf("journals: %zu, %lld issued entries", o.nJournals, (long long)sum.issued);
    if(crl.crls)
        printf(", %lld revoked, record removed\n", (long long)crl.revoked);
    else
        printf("\nno CRL: revoked certificates cannot be told apart from \"signed, not "
               "committed\" without the CRL (--crl)\n");
    printf("findings: %lld\n", (long long)sum.findings);
    return sum.findings ? 1 : 0;
}
