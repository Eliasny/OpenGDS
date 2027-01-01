/* OpenGDS example: an OPC UA application that gets and renews its own
 * certificate and trust list from a GDS with the libgdsclient pull agent
 * (OPC 10000-12 Annex G.1, §7.6; src/client/gdsc_pull_agent.h).
 *
 *   pull_agent --gds URL --trust CA.der [--crl CA.crl] [--gds-uri URI]
 *              --app-uri URI --name NAME --dir DIR
 *              [--type Client|Server|ClientAndServer] [--discovery-url URL]...
 *              [--user NAME --password-file FILE]
 *              [--suppress-hostname-invalid]
 *
 * One run, as an application would do at start and then every UpdateFrequency.
 * It registers the application as what --type says, a Client by default. A
 * Server or ClientAndServer needs its DiscoveryUrls, one --discovery-url each;
 * their hosts go into its certificate requests. The program itself serves
 * nothing there: that is up to the application it stands for.
 * DIR keeps the state between runs, replaced as one set on change (12 §7.6
 * Table 21, "Persist TrustList"): NAME.new files, then `commit`, then the
 * moves; a stopped run is finished or undone by the next one.
 *   cert.der, key.der        the ApplicationInstance Certificate and key (a
 *                            self-signed pair is made on the first run)
 *   issuer<N>.der            its issuer chain once the GDS issued it
 *   app-id, pending-id       the ApplicationId and a pending RequestId
 *   pending-key.der          the key pair of the pending request
 *   trustlist.bin, trustlist-time  the TrustList (binary TrustListDataType)
 *   lock                     held by a run: one run at a time on one DIR
 * A program that reads DIR/cert.der and DIR/key.der takes no lock: it checks
 * that the two belong together (docs/push.md). This survives a stopped
 * process; a power loss only where fsync reaches the disk (not on macOS), and
 * not right after the run that made DIR.
 * --user is for the time until the GDS has issued the first certificate
 * (Annex G.1: ApplicationAdmin rights); its password is read from a file and
 * never stored.
 * The GDS's certificate has to name the host of --gds (OPC 10000-4 §6.1.3).
 * --suppress-hostname-invalid connects all the same and says so.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/crypto.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/gdsc_pull_agent.h"
#include "common/buf.h"
#include "common/limits.h"
#include "common/url_host.h"
#include "common/banned.h"
#ifdef PULL_AGENT_STOP_TEST
/* Against the rule that banned.h comes last: it wraps the calls below */
#include "stop_hook.h"
#endif

typedef struct {
    const char *gds, *trust, *crl, *gdsUri, *appUri, *name, *dir, *user, *passwordFile, *type;
    UA_String urls[GDS_MAX_ARRAY_FIELD]; /* --discovery-url */
    size_t urlsN;
    bool suppressHost;
} args;

/* One file of DIR; the table of them serves reading and writing */
typedef struct {
    char name[24];
    size_t max;
    unsigned mode;
    bool secret;
    gds_buf data; /* empty: there is no such file */
} state_file;

enum {
    F_CERT,
    F_KEY, /* renamed right after the certificate */
    F_APP_ID,
    F_PENDING_ID,
    F_PENDING_KEY,
    F_TRUSTLIST,
    F_TIME,
    F_ISSUER, /* the first of GDS_MAX_CHAIN_LEN */
    FILES = F_ISSUER + GDS_MAX_CHAIN_LEN
};

static void files_init(state_file *f) {
    static const state_file fixed[F_ISSUER] = {
        [F_CERT] = {"cert.der", GDS_MAX_CERT_SIZE, 0644, false, {0}},
        [F_KEY] = {"key.der", GDS_MAX_KEY_SIZE, 0600, true, {0}},
        [F_APP_ID] = {"app-id", 512, 0600, false, {0}},
        [F_PENDING_ID] = {"pending-id", 512, 0600, false, {0}},
        [F_PENDING_KEY] = {"pending-key.der", GDS_MAX_KEY_SIZE, 0600, true, {0}},
        [F_TRUSTLIST] = {"trustlist.bin", GDS_MAX_TRUSTLIST_SIZE, 0644, false, {0}},
        [F_TIME] = {"trustlist-time", 32, 0644, false, {0}}};
    memcpy(f, fixed, sizeof(fixed));
    for(size_t i = 0; i < GDS_MAX_CHAIN_LEN; i++) {
        state_file *x = &f[F_ISSUER + i];
        *x = (state_file){.max = GDS_MAX_CERT_SIZE, .mode = 0644};
        snprintf(x->name, sizeof(x->name), "issuer%zu.der", i);
    }
}

static void files_free(state_file *f) {
    for(size_t i = 0; i < FILES; i++) {
        if(f[i].secret)
            gds_buf_free_secret(&f[i].data);
        else
            gds_buf_free(&f[i].data);
    }
}

/* What may be saved is what may be loaded */
static gds_status files_check(const state_file *f) {
    for(size_t i = 0; i < FILES; i++)
        if(f[i].data.len > f[i].max)
            return GDS_ETOOBIG;
    return gdsc_pull_pair_fits(&f[F_CERT].data, &f[F_KEY].data) ? GDS_OK : GDS_ESTATE;
}

static gds_status file_path(const char *dir, const char *name, const char *suffix, char *out,
                            size_t len) {
    return gds_path(out, len, "%s/%s%s", dir, name, suffix);
}

/* DIR/NAME<suffix> is gone afterwards */
static gds_status remove_file(const char *dir, const char *name, const char *suffix) {
    char p[GDS_MAX_PATH];
    gds_status s = file_path(dir, name, suffix, p, sizeof(p));
    if(s != GDS_OK)
        return s;
    return unlink(p) == 0 || errno == ENOENT ? GDS_OK : GDS_EIO;
}

/* The renames and removals in DIR are on the disk */
static gds_status sync_dir(const char *dir) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if(fd < 0)
        return GDS_EIO;
    const bool synced = fsync(fd) == 0;
    const bool closed = close(fd) == 0;
    return synced && closed ? GDS_OK : GDS_EIO;
}

/* DIR/NAME.new takes the place of DIR/NAME; an empty one says that NAME goes */
static gds_status move_new(const char *dir, const char *name) {
    char from[GDS_MAX_PATH], to[GDS_MAX_PATH];
    gds_status s = file_path(dir, name, ".new", from, sizeof(from));
    if(s == GDS_OK)
        s = file_path(dir, name, "", to, sizeof(to));
    if(s != GDS_OK)
        return s;
    struct stat sb;
    if(lstat(from, &sb) != 0)
        return errno == ENOENT ? GDS_OK : GDS_EIO; /* moved already */
    if(!S_ISREG(sb.st_mode))
        return GDS_EIO;
    if(sb.st_size == 0) {
        s = remove_file(dir, name, "");
        return s == GDS_OK ? remove_file(dir, name, ".new") : s;
    }
    return rename(from, to) == 0 ? GDS_OK : GDS_EIO;
}

/* Finish or undo a save that was stopped; only under the lock. With `commit`
 * the new set counts and is moved into place, without it the former one and
 * what is left of the new one is removed. NAME.tmp is not touched: an earlier
 * version wrote those, and one can be the only copy of a key. Every step can
 * be repeated. */
static gds_status recover(const char *dir) {
    state_file f[FILES];
    files_init(f); /* for the names */
    char commit[GDS_MAX_PATH];
    gds_status s = remove_file(dir, "commit", ".tmp");
    for(size_t i = 0; s == GDS_OK && i < FILES; i++)
        s = remove_file(dir, f[i].name, ".new.tmp");
    if(s == GDS_OK)
        s = file_path(dir, "commit", "", commit, sizeof(commit));
    if(s != GDS_OK)
        return s;
    gds_buf b;
    s = gds_file_read(commit, 16, &b);
    gds_buf_free(&b);
    if(s == GDS_ENOTFOUND) {
        s = GDS_OK;
        for(size_t i = 0; s == GDS_OK && i < FILES; i++)
            s = remove_file(dir, f[i].name, ".new");
        return s;
    }
    if(s != GDS_OK)
        return GDS_EIO;
    for(size_t i = 0; s == GDS_OK && i < FILES; i++)
        s = move_new(dir, f[i].name);
    /* `commit` must not come back after a power loss and meet a later,
     * partial set of .new files */
    if(s == GDS_OK)
        s = sync_dir(dir);
    if(s == GDS_OK)
        s = remove_file(dir, "commit", "");
    if(s == GDS_OK)
        s = sync_dir(dir);
    return s;
}

/* Replace the files with the table as one step: the rename of `commit` */
static gds_status replace_files(const char *dir, const state_file *f) {
    char p[GDS_MAX_PATH];
    gds_status s = GDS_OK;
    /* every name, also the empty ones: no .new of before gets into this set */
    for(size_t i = 0; s == GDS_OK && i < FILES; i++) {
        s = file_path(dir, f[i].name, ".new", p, sizeof(p));
        if(s == GDS_OK)
            s = gds_file_write_atomic(p, f[i].data.data, f[i].data.len, f[i].mode);
    }
    if(s == GDS_OK)
        s = sync_dir(dir);
    if(s == GDS_OK)
        s = file_path(dir, "commit", "", p, sizeof(p));
    if(s == GDS_OK)
        s = gds_file_write_atomic(p, "1", 1, 0600);
    if(s == GDS_OK)
        s = sync_dir(dir);
    if(s == GDS_OK)
        s = recover(dir); /* the moves */
    /* left by an earlier version; only now that a complete set is in place */
    for(size_t i = 0; s == GDS_OK && i < FILES; i++)
        s = remove_file(dir, f[i].name, ".tmp");
    return s;
}

static gds_status nodeid_text(const UA_NodeId *id, gds_buf *out) {
    UA_String str = UA_STRING_NULL;
    if(!UA_NodeId_isNull(id) && UA_NodeId_print(id, &str) != UA_STATUSCODE_GOOD)
        return GDS_ENOMEM;
    gds_status s = gds_buf_dup(str.data, str.length, out);
    UA_String_clear(&str);
    return s;
}

static gds_status files_from_state(const gdsc_pull_state *st, state_file *f) {
    gds_status s = gds_buf_dup(st->cert.data, st->cert.len, &f[F_CERT].data);
    if(s == GDS_OK)
        s = gds_buf_dup(st->key.data, st->key.len, &f[F_KEY].data);
    for(size_t i = 0; s == GDS_OK && i < st->issuersN && i < GDS_MAX_CHAIN_LEN; i++)
        s = gds_buf_dup(st->issuers[i].data, st->issuers[i].len, &f[F_ISSUER + i].data);
    if(s == GDS_OK)
        s = nodeid_text(&st->applicationId, &f[F_APP_ID].data);
    if(s == GDS_OK)
        s = nodeid_text(&st->pendingRequest, &f[F_PENDING_ID].data);
    if(s == GDS_OK)
        s = gds_buf_dup(st->pendingKey.data, st->pendingKey.len, &f[F_PENDING_KEY].data);
    UA_ByteString tl = UA_BYTESTRING_NULL;
    if(s == GDS_OK && st->trustList.specifiedLists != 0 &&
       UA_encodeBinary(&st->trustList, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &tl, NULL) !=
           UA_STATUSCODE_GOOD)
        s = GDS_ENOMEM;
    if(s == GDS_OK)
        s = gds_buf_dup(tl.data, tl.length, &f[F_TRUSTLIST].data);
    UA_ByteString_clear(&tl);
    char t[32];
    int n = snprintf(t, sizeof(t), "%" PRId64, (int64_t)st->trustListTime);
    if(s == GDS_OK)
        s = gds_buf_dup(t, (size_t)n, &f[F_TIME].data);
    return s;
}

/* The persist callback: every file, as one set */
static gds_status persist(void *ctx, const gdsc_pull_state *st) {
    const char *dir = ctx;
    state_file f[FILES];
    files_init(f);
    /* for a second save in one process after a failed one: a `commit` left
     * behind would make a half-written new set count. This program saves
     * once, after load() has recovered. */
    gds_status s = recover(dir);
    if(s == GDS_OK)
        s = files_from_state(st, f);
    if(s == GDS_OK)
        s = files_check(f);
    if(s == GDS_OK)
        s = replace_files(dir, f);
    files_free(f);
    if(s != GDS_OK)
        fprintf(stderr, "pull_agent: writing %s: %s\n", dir, gds_status_name(s));
    return s;
}

/* The application's own self-signed certificate, on the first run */
static gds_status self_signed(const args *a, state_file *f) {
    char san[GDS_MAX_APPLICATION_URI + 8], cn[96];
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    if(gds_path(san, sizeof(san), "URI:%s", a->appUri) != GDS_OK ||
       gds_path(cn, sizeof(cn), "CN=%.64s", a->name) != GDS_OK)
        return GDS_EINVAL;
    UA_String subject[1] = {UA_STRING(cn)}, sans[1] = {UA_STRING(san)};
    if(UA_CreateCertificate(UA_Log_Stdout, subject, 1, sans, 1, UA_CERTIFICATEFORMAT_DER,
                            NULL, &key, &cert) != UA_STATUSCODE_GOOD)
        return GDS_ECRYPTO;
    gds_status s = gds_buf_dup(cert.data, cert.length, &f[F_CERT].data);
    if(s == GDS_OK)
        s = gds_buf_dup(key.data, key.length, &f[F_KEY].data);
    UA_ByteString_clear(&cert);
    if(key.data)
        OPENSSL_cleanse(key.data, key.length);
    UA_ByteString_clear(&key);
    printf("created a self-signed certificate for %s\n", a->appUri);
    return s;
}

static gds_buf take_buf(state_file *f) {
    const gds_buf b = f->data;
    f->data = (gds_buf){0};
    return b;
}

static gds_status parse_nodeid(const gds_buf *text, UA_NodeId *id) {
    UA_String str = {text->len, text->data};
    return text->len == 0 || UA_NodeId_parse(id, str) == UA_STATUSCODE_GOOD ? GDS_OK : GDS_EINVAL;
}

static gds_status state_from_files(state_file *f, gdsc_pull_state *st) {
    st->cert = take_buf(&f[F_CERT]);
    st->key = take_buf(&f[F_KEY]);
    st->pendingKey = take_buf(&f[F_PENDING_KEY]);
    for(size_t i = 0; i < GDS_MAX_CHAIN_LEN && f[F_ISSUER + i].data.len > 0; i++) {
        st->issuers[i] = take_buf(&f[F_ISSUER + i]);
        st->issuersN = i + 1;
    }
    gds_status s = parse_nodeid(&f[F_APP_ID].data, &st->applicationId);
    if(s == GDS_OK)
        s = parse_nodeid(&f[F_PENDING_ID].data, &st->pendingRequest);
    const gds_buf *tl = &f[F_TRUSTLIST].data;
    if(s == GDS_OK && tl->len > 0) {
        UA_ByteString bs = {tl->len, tl->data};
        s = UA_decodeBinary(&bs, &st->trustList, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], NULL) ==
                    UA_STATUSCODE_GOOD
                ? GDS_OK
                : GDS_EINVAL;
    }
    const gds_buf *b = &f[F_TIME].data;
    if(s == GDS_OK && b->len > 0) {
        char t[33];
        memcpy(t, b->data, b->len);
        t[b->len] = '\0';
        st->trustListTime = (UA_DateTime)strtoll(t, NULL, 10);
    }
    return s;
}

/* GDS_ESTATE: the certificate and key are no pair, and that has been said */
static gds_status load(const args *a, gdsc_pull_state *st) {
    memset(st, 0, sizeof(*st));
    state_file f[FILES];
    files_init(f);
    gds_status s = recover(a->dir);
    unsigned absent = 0; /* of cert.der and key.der */
    for(size_t i = 0; s == GDS_OK && i < FILES; i++) {
        char p[GDS_MAX_PATH];
        s = file_path(a->dir, f[i].name, "", p, sizeof(p));
        if(s == GDS_OK)
            s = gds_file_read(p, f[i].max, &f[i].data);
        if(s == GDS_ENOTFOUND) {
            s = GDS_OK;
            if(i == F_CERT || i == F_KEY)
                absent++;
        }
    }
    if(s == GDS_OK && absent == 2)
        s = self_signed(a, f); /* first run */
    if(s == GDS_OK) {
        s = files_check(f);
        if(s == GDS_ESTATE)
            fprintf(stderr, "pull_agent: %s/cert.der and %s/key.der do not belong together; "
                            "nothing was changed\n", a->dir, a->dir);
    }
    if(s == GDS_OK)
        s = state_from_files(f, st);
    files_free(f);
    return s;
}

/* One run at a time on DIR: recovery removes files, and two runs would write
 * the same temporary ones. The lock lasts until the process ends. */
static gds_status lock_dir(const char *dir, int *fd) {
    char p[GDS_MAX_PATH];
    *fd = -1;
    gds_status s = file_path(dir, "lock", "", p, sizeof(p));
    if(s != GDS_OK)
        return s;
    *fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if(*fd < 0)
        return GDS_EIO;
    if(flock(*fd, LOCK_EX | LOCK_NB) == 0)
        return GDS_OK;
    s = errno == EWOULDBLOCK ? GDS_EEXISTS : GDS_EIO;
    close(*fd);
    *fd = -1;
    return s;
}

/* --type and what goes with it: a Server has DiscoveryUrls, a Client that
 * takes no reverse connections has none (§6.5.5) */
static bool app_type(const args *a, UA_ApplicationType *type) {
    static const struct {
        const char *name;
        UA_ApplicationType type;
    } types[] = {{"Client", UA_APPLICATIONTYPE_CLIENT},
                 {"Server", UA_APPLICATIONTYPE_SERVER},
                 {"ClientAndServer", UA_APPLICATIONTYPE_CLIENTANDSERVER}};
    size_t k = 0;
    while(a->type && k < GDS_ARRAY_SIZE(types) && strcmp(a->type, types[k].name) != 0)
        k++;
    if(k == GDS_ARRAY_SIZE(types))
        return false;
    *type = types[k].type;
    return (*type == UA_APPLICATIONTYPE_CLIENT) == (a->urlsN == 0);
}

static bool parse(int argc, char **argv, args *a) {
    memset(a, 0, sizeof(*a));
    int i = 1;
    for(; i < argc; i += 2) {
        if(strcmp(argv[i], "--suppress-hostname-invalid") == 0 && !a->suppressHost) {
            a->suppressHost = true;
            i--; /* it has no value */
            continue;
        }
        if(i + 1 >= argc)
            break;
        if(strcmp(argv[i], "--discovery-url") == 0) {
            if(a->urlsN == GDS_ARRAY_SIZE(a->urls))
                return false;
            a->urls[a->urlsN++] = UA_STRING(argv[i + 1]);
            continue;
        }
        const struct {
            const char *opt;
            const char **v;
        } o[] = {{"--gds", &a->gds},       {"--trust", &a->trust},   {"--crl", &a->crl},
                 {"--gds-uri", &a->gdsUri}, {"--app-uri", &a->appUri}, {"--name", &a->name},
                 {"--dir", &a->dir},       {"--user", &a->user},
                 {"--password-file", &a->passwordFile}, {"--type", &a->type}};
        size_t k = 0;
        while(k < GDS_ARRAY_SIZE(o) && strcmp(argv[i], o[k].opt) != 0)
            k++;
        if(k == GDS_ARRAY_SIZE(o) || *o[k].v)
            return false;
        *o[k].v = argv[i + 1];
    }
    return i >= argc && a->gds && a->trust && a->appUri && a->name && a->dir &&
           !a->user == !a->passwordFile && strlen(a->appUri) < GDS_MAX_APPLICATION_URI;
}

/* The GDS's certificate does not name the host of --gds */
static void report_host(const args *a, const uint8_t *der, size_t len) {
    char names[512];
    gds_cert_host_list(der, len, names, sizeof(names));
    fprintf(stderr, "pull_agent: %sthe certificate of the GDS does not name the host of %s; it "
                    "names: %s\n", a->suppressHost ? "warning: " : "", a->gds,
            names[0] ? names : "no host");
    if(!a->suppressHost)
        fprintf(stderr, "pull_agent: use one of these names, have the certificate name this "
                        "address, or give --suppress-hostname-invalid\n");
}

/* 12 §6.4 Table 3: a record that does not match "must be verified with a
 * DiscoveryAdmin" */
static void report_record(unsigned differs) {
    static const struct {
        unsigned bit;
        const char *name;
    } fields[] = {{GDSC_RECORD_APPLICATION_TYPE, "ApplicationType"},
                  {GDSC_RECORD_APPLICATION_NAMES, "ApplicationNames"},
                  {GDSC_RECORD_PRODUCT_URI, "ProductUri"},
                  {GDSC_RECORD_DISCOVERY_URLS, "DiscoveryUrls"},
                  {GDSC_RECORD_SERVER_CAPABILITIES, "ServerCapabilities"}};
    fprintf(stderr, "pull_agent: warning: the GDS's record of this application differs in");
    for(size_t i = 0; i < GDS_ARRAY_SIZE(fields); i++)
        if(differs & fields[i].bit)
            fprintf(stderr, " %s", fields[i].name);
    fprintf(stderr, "; a DiscoveryAdmin has to verify it\n");
}

static void report_run(const char *appUri, const gdsc_pull_result *res,
                       const gdsc_pull_state *st) {
    if(res->registered)
        printf("registered %s\n", appUri);
    if(res->recordDiffers)
        report_record(res->recordDiffers);
    printf("update required: %s\n", res->updateRequired ? "yes" : "no");
    if(res->certificateIssued)
        printf("certificate issued\n");
    if(res->pending)
        printf("signing request pending; run again later\n");
    if(res->trustListDownloaded)
        printf("trust list updated (%zu trusted certificates)\n",
               st->trustList.trustedCertificatesSize);
    if(res->nextRunMs > 0)
        printf("next run in %.0f ms (UpdateFrequency)\n", res->nextRunMs);
}

int main(int argc, char **argv) {
    args a;
    UA_ApplicationType type = UA_APPLICATIONTYPE_CLIENT;
    if(!parse(argc, argv, &a) || !app_type(&a, &type)) {
        fprintf(stderr, "usage: pull_agent --gds URL --trust CA.der [--crl CA.crl] [--gds-uri URI]\n"
                        "                  --app-uri URI --name NAME --dir DIR\n"
                        "                  [--type Client|Server|ClientAndServer]\n"
                        "                  [--discovery-url URL]...\n"
                        "                  [--user NAME --password-file FILE]\n"
                        "                  [--suppress-hostname-invalid]\n");
        return 2;
    }
    gds_buf trust = {0}, crl = {0}, password = {0};
    gdsc_pull_state st;
    memset(&st, 0, sizeof(st));
    int lock = -1; /* held until the process ends */
    gds_status s = gds_mkdirs(a.dir, 0700);
    if(s == GDS_OK)
        s = lock_dir(a.dir, &lock);
    if(s == GDS_EEXISTS) {
        fprintf(stderr, "pull_agent: another run is using %s\n", a.dir);
        return 1;
    }
    if(s == GDS_OK)
        s = gds_file_read(a.trust, GDS_MAX_CERT_SIZE, &trust);
    if(s == GDS_OK && a.crl)
        s = gds_file_read(a.crl, GDS_MAX_CRL_SIZE, &crl);
    if(s == GDS_OK && a.passwordFile) {
        s = gds_file_read(a.passwordFile, GDS_MAX_STRING, &password);
        while(s == GDS_OK && password.len > 0 && password.data[password.len - 1] == '\n')
            password.len--;
    }
    if(s == GDS_OK)
        s = load(&a, &st);
    if(s != GDS_OK) {
        if(s != GDS_ESTATE)
            fprintf(stderr, "pull_agent: reading the files: %s\n", gds_status_name(s));
        gdsc_pull_state_clear(&st);
        gds_buf_free(&trust);
        gds_buf_free(&crl);
        gds_buf_free_secret(&password);
        return 1;
    }
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", (char *)(uintptr_t)a.name);
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING((char *)(uintptr_t)a.appUri);
    rec.applicationType = type;
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.productUri = UA_STRING("urn:opengds:example:pull-agent");
    rec.discoveryUrls = a.urls;
    rec.discoveryUrlsSize = a.urlsN;
    gdsc_pull_cfg c;
    memset(&c, 0, sizeof(c));
    c.gdsUrl = a.gds;
    c.gdsUri = a.gdsUri;
    c.trust = &trust;
    c.trustN = 1;
    c.crls = &crl;
    c.crlN = a.crl ? 1 : 0;
    c.record = &rec;
    c.userName = a.user;
    c.password = a.user ? &password : NULL;
    c.persist = persist;
    c.persistCtx = (void *)(uintptr_t)a.dir;
    c.hostCheck = a.suppressHost ? GDSC_HOST_SUPPRESS : GDSC_HOST_ENFORCE;
    gds_buf other = {0}; /* a certificate that does not name the host */
    c.hostMismatch = &other;
    gdsc_pull_result res;
    UA_StatusCode r = gdsc_pull_agent_run(&c, &st, &res);
    if(other.len)
        report_host(&a, other.data, other.len);
    gds_buf_free(&other);
    report_run(a.appUri, &res, &st);
    gdsc_pull_state_clear(&st);
    gds_buf_free(&trust);
    gds_buf_free(&crl);
    gds_buf_free_secret(&password);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "pull_agent: failed at %s: %s\n", gdsc_pull_step_name(res.failedStep),
                UA_StatusCode_name(r));
        return 1;
    }
    printf("PULL AGENT OK\n");
    return 0;
}
