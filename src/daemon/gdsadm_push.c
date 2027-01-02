/* gdsadm over OPC UA: the Administration Component of OPC 10000-12 (OpenGDS
 * plan, "Manual push now"). It talks to the GDS and to devices only through
 * standard Part 12 methods, as any vendor's admin tool could:
 *
 *   gdsadm apps register --uri URI --name NAME --type Server|Client|ClientAndServer
 *                        [--product-uri URI] [--discovery-url URL]... CONNECTION
 *       FindApplications, then RegisterApplication (12 §6.5.6) when the GDS
 *       has no record with this ApplicationUri (§6.4 Table 3). A new record
 *       needs DiscoveryAdmin. The ProductUri is
 *       the one the vendor gave the product (§6.5.5), not the application's
 *       own URI; without --product-uri the record has none
 *
 *   gdsadm push now URI [--server-url URL] [--server-cert DER]
 *                       [--device-user NAME --device-password-file FILE]
 *                       [--poll-seconds N] CONNECTION
 *       1. FindApplications (§6.5.4): the device's record and DiscoveryUrl
 *       2. GetTrustList (§7.9.9): the trust list the GDS keeps for it. It
 *          replaces the device's, so it must vouch for --cert (§7.7.2 Table
 *          22), or gdsadm stops here: the device would refuse it afterwards
 *       3. connect to the device. It maps gdsadm's certificate to SecurityAdmin
 *          (Annex G.3), or the administrator in --device-user (§7.4). The
 *          device is trusted through the GDS CA, or --server-cert for a device
 *          that still has its first self-signed certificate. A device in the
 *          application setup state (Annex G.2) is left as it is: it needs
 *          push setup
 *       4. Update TrustList, then CreateSigningRequest -> StartSigningRequest
 *          and FinishRequest on the GDS as CertificateAuthorityAdmin (§7.9.3,
 *          §7.9.5), which ends the session with the GDS (§6.3)
 *          -> UpdateCertificate, then ApplyChanges (§7.7.2)
 *          Where the host check is enforced on a URL, the certificate is
 *          obtained before the TrustList is written, and one that does not
 *          name the URL's host stops the push with the device unchanged
 *       5. check the device now presents the issued certificate
 *
 *   gdsadm push now ... --reverse-port PORT
 *       the same over Reverse Connect (OPC 10000-6 §7.1.3): gdsadm listens on
 *       PORT and the device, behind a firewall, connects to it
 *
 *   gdsadm push setup --server-uri URI --server-cert DER
 *                     (--server-url URL | --reverse-port PORT)
 *                     [--setup-user NAME --setup-password-file FILE]
 *                     [--poll-seconds N] CONNECTION
 *       Annex G.2 application setup of a new device (push_setup.h): connect
 *       with the device's setup credentials, trusting only its
 *       pre-authorized certificate; check it is in the application setup
 *       state; register it from what it says about itself, as apps register
 *       does (an existing record with its ApplicationUri is reused, and what
 *       differs in it is printed); push the trust list and a certificate as in push
 *       now, also only if the list vouches for --cert; add gdsadm's ApplicationUri
 *       to its SecurityAdmin Role (OPC 10000-18); check it left setup.
 *       Without --setup-user the device must give SecurityAdmin to gdsadm's
 *       certificate while in setup.
 *
 *   gdsadm push keycred URI --service NAME [--endpoint-url URL]...
 *                           [--poll-seconds N] [--request-id ID]
 *                           [device options as in push now] CONNECTION
 *       a KeyCredential for the device (12 §8.4, push_keycred.h): find the
 *       service NAME under the GDS's KeyCredentialManagement; connect to
 *       the device and find its KeyCredentialConfiguration Object for the
 *       service's ResourceUri, or CreateCredential (§8.6.3) with the
 *       --endpoint-url URLs; StartRequest and FinishRequest on the GDS as
 *       KeyCredentialAdmin for the device's ApplicationUri, with the
 *       device's certificate, so that the GDS encrypts the secret for it
 *       (§8.4, §8.5.5, §8.5.6); UpdateCredential (§8.6.7). A request the GDS
 *       has not completed in --poll-seconds, or that may still be open after
 *       a failure, goes on with --request-id
 *
 *   gdsadm push keycred-delete URI --service NAME [device options] CONNECTION
 *       DeleteCredential on the device's Object for the service (§8.6.8),
 *       then Revoke of its CredentialId on the GDS (§8.5.7)
 *
 *   gdsadm apps import FILE [--dry-run] [CONNECTION]
 *       the same for each record of a CSV or JSON file (gdsadm_import.h),
 *       with a report line per record. A record whose ApplicationUri the GDS
 *       has is left as it is, so an import can be run again; where it differs
 *       from the file, the line names the fields (§6.4 Table 3). --dry-run
 *       checks the file only and needs no CONNECTION.
 *
 *   gdsadm apps unregister URI CONNECTION
 *   gdsadm apps unregister --id APPLICATIONID CONNECTION
 *       UnregisterApplication (§6.5.8) as DiscoveryAdmin; the GDS revokes the
 *       application's certificates. --id names the record without
 *       FindApplications (§6.5.4), which refuses a name that is no URI.
 *       APPLICATIONID is the last column of `gdsadm apps list`, or what
 *       `apps register` and `import` print
 *
 *   gdsadm certs revoke URI --revoke-cert DER CONNECTION
 *       RevokeCertificate (§7.9.6) as CertificateAuthorityAdmin; the
 *       certificate goes on the CRL of every trust list
 *
 *   CONNECTION: --gds URL --cert DER --key DER --trust DER [--trust DER]...
 *               [--crl DER]... --user NAME --password-file FILE
 *               [--gds-uri URI] [--suppress-hostname-invalid]
 *
 * The GDS is trusted only through --trust (no trust on first use). The
 * password is read from a file, never from argv.
 *
 * The certificate of the GDS and of a device has to name the host of the URL
 * used to connect (OPC 10000-4 §6.1.3 Table 100, "Host Name").
 * --suppress-hostname-invalid for the GDS and
 * --suppress-device-hostname-invalid for a device connect all the same, with
 * a warning; the device option is refused by a command that connects to no
 * device and together with --reverse-port. --gds-uri pins the GDS's ApplicationUri; without it any
 * application that --trust vouches for and that the host names is taken for
 * the GDS. Over --reverse-port no URL is used, so there is no name to
 * compare.
 * SPDX-License-Identifier: MPL-2.0 */
#include "gdsadm_push.h"

#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <stdio.h>
#include <string.h>

#include "gds_internal.h" /* gds_validate_record */
#include "gdsadm_import.h"
#include "gdsadm_watch.h" /* gdsadm_put_text */
#include "client/gdsc_gds.h"
#include "client/gdsc_push.h"
#include "client/gdsc_session.h"
#include "common/limits.h"
#include "common/safeint.h"
#include "common/url_host.h"
#include "push/push_keycred.h"
#include "push/push_setup.h"
#include "push/push_trust.h"
#include "push/push_workflows.h"
#include "common/banned.h"

#define MAX_FILES 8
#define MAX_URLS 8
#define MAX_PRINT ((size_t)200) /* bytes of one value on a report line */
#define DEFAULT_POLL_SECONDS 60
#define PRESENT_TIMEOUT_MS 30000u
#define REVERSE_WAIT_MS 60000u
#define MAX_ID_TEXT 128 /* an ApplicationId as text */
#define GDS_ID_PREFIX "nsu=" GDSC_GDS_NS_URI ";"

typedef struct {
    const char *gdsUrl, *certFile, *keyFile, *user, *passwordFile;
    const char *trustFiles[MAX_FILES], *crlFiles[MAX_FILES];
    size_t trustN, crlN;
    /* apps register */
    const char *uri, *name, *type, *productUri;
    const char *urls[MAX_URLS];
    size_t urlN;
    /* push now, push setup */
    const char *serverUrl, *serverCertFile, *deviceUser, *devicePasswordFile;
    long pollSeconds, reversePort;
    const char *serverUri, *setupUser, *setupPasswordFile;
    /* certs revoke */
    const char *revokeCertFile;
    /* push keycred */
    const char *service, *requestId;
    const char *kcUrls[MAX_URLS];
    size_t kcUrlN;
    const char *gdsUri;
    bool suppressHost, suppressDeviceHost;
} adm_args;

typedef struct {
    gds_buf cert, key, password, serverCert, devicePassword;
    gds_buf trust[MAX_FILES + 1], crls[MAX_FILES];
    size_t trustN, crlN;
    const UA_Byte *serverCertPinned; /* trust[] entry that is the pinned device cert */
    gds_buf gdsOther, deviceOther;   /* certificates that did not name the host */
} adm_files;

static void files_clear(adm_files *f) {
    gds_buf_free(&f->cert);
    gds_buf_free_secret(&f->key);
    gds_buf_free_secret(&f->password);
    gds_buf_free(&f->serverCert);
    gds_buf_free_secret(&f->devicePassword);
    gds_buf_free(&f->gdsOther);
    gds_buf_free(&f->deviceOther);
    for(size_t i = 0; i < f->trustN; i++)
        gds_buf_free(&f->trust[i]);
    for(size_t i = 0; i < f->crlN; i++)
        gds_buf_free(&f->crls[i]);
}

static bool add_file(const char **arr, size_t *n, const char *v) {
    if(*n >= MAX_FILES)
        return false;
    arr[(*n)++] = v;
    return true;
}

/* One option with a value. false: unknown option or too many values */
static bool parse_opt(adm_args *a, const char *opt, const char *v) {
    const struct {
        const char *name;
        const char **field;
    } single[] = {
        {"--gds", &a->gdsUrl},
        {"--cert", &a->certFile},
        {"--key", &a->keyFile},
        {"--user", &a->user},
        {"--password-file", &a->passwordFile},
        {"--uri", &a->uri},
        {"--name", &a->name},
        {"--type", &a->type},
        {"--product-uri", &a->productUri},
        {"--server-url", &a->serverUrl},
        {"--server-cert", &a->serverCertFile},
        {"--device-user", &a->deviceUser},
        {"--device-password-file", &a->devicePasswordFile},
        {"--revoke-cert", &a->revokeCertFile},
        {"--server-uri", &a->serverUri},
        {"--setup-user", &a->setupUser},
        {"--setup-password-file", &a->setupPasswordFile},
        {"--service", &a->service},
        {"--request-id", &a->requestId},
        {"--gds-uri", &a->gdsUri},
    };
    for(size_t i = 0; i < GDS_ARRAY_SIZE(single); i++) {
        if(strcmp(opt, single[i].name) == 0) {
            if(*single[i].field)
                return false; /* given twice */
            *single[i].field = v;
            return true;
        }
    }
    if(strcmp(opt, "--trust") == 0)
        return add_file(a->trustFiles, &a->trustN, v);
    if(strcmp(opt, "--crl") == 0)
        return add_file(a->crlFiles, &a->crlN, v);
    if(strcmp(opt, "--discovery-url") == 0 && a->urlN < MAX_URLS) {
        a->urls[a->urlN++] = v;
        return true;
    }
    if(strcmp(opt, "--endpoint-url") == 0 && a->kcUrlN < MAX_URLS) {
        a->kcUrls[a->kcUrlN++] = v;
        return true;
    }
    if(strcmp(opt, "--poll-seconds") == 0)
        return gds_parse_long(v, 0, 3600, &a->pollSeconds);
    if(strcmp(opt, "--reverse-port") == 0 && a->reversePort == 0)
        return gds_parse_long(v, 1, 65535, &a->reversePort);
    return false;
}

/* device: the command connects to a device */
static bool parse_args(int argc, char **argv, int first, adm_args *a, bool device) {
    memset(a, 0, sizeof(*a));
    a->pollSeconds = DEFAULT_POLL_SECONDS;
    for(int i = first; i < argc; i += 2) {
        /* the two options without a value */
        bool *flag = strcmp(argv[i], "--suppress-hostname-invalid") == 0 ? &a->suppressHost
                     : strcmp(argv[i], "--suppress-device-hostname-invalid") == 0
                         ? &a->suppressDeviceHost
                         : NULL;
        if(flag && !*flag) {
            *flag = true;
            i--;
            continue;
        }
        if(flag || i + 1 >= argc || !parse_opt(a, argv[i], argv[i + 1])) {
            fprintf(stderr, "gdsadm: bad or repeated option %s\n", argv[i]);
            return false;
        }
    }
    if(a->suppressDeviceHost && !device) {
        fprintf(stderr, "gdsadm: --suppress-device-hostname-invalid: this command connects to "
                        "no device\n");
        return false;
    }
    if(a->suppressDeviceHost && a->reversePort) {
        fprintf(stderr, "gdsadm: --suppress-device-hostname-invalid does nothing with "
                        "--reverse-port: no URL is used to connect, so there is no host name to "
                        "compare\n");
        return false;
    }
    if(!a->gdsUrl || !a->certFile || !a->keyFile || !a->user || !a->passwordFile ||
       a->trustN == 0) {
        fprintf(stderr, "gdsadm: --gds, --cert, --key, --trust, --user and --password-file "
                        "are required\n");
        return false;
    }
    return true;
}

static gds_status read_password(const char *path, gds_buf *out) {
    gds_status s = gds_file_read(path, GDS_MAX_STRING, out);
    while(s == GDS_OK && out->len > 0 &&
          (out->data[out->len - 1] == '\n' || out->data[out->len - 1] == '\r'))
        out->len--;
    if(s == GDS_OK && out->len == 0)
        s = GDS_EINVAL;
    return s;
}

static gds_status load_files(const adm_args *a, adm_files *f) {
    gds_status s;
    if((s = gds_file_read(a->certFile, GDS_MAX_CERT_SIZE, &f->cert)) != GDS_OK ||
       (s = gds_file_read(a->keyFile, GDS_MAX_KEY_SIZE, &f->key)) != GDS_OK ||
       (s = read_password(a->passwordFile, &f->password)) != GDS_OK)
        return s;
    for(size_t i = 0; i < a->trustN; i++, f->trustN++)
        if((s = gds_file_read(a->trustFiles[i], GDS_MAX_CERT_SIZE, &f->trust[i])) != GDS_OK)
            return s;
    for(size_t i = 0; i < a->crlN; i++, f->crlN++)
        if((s = gds_file_read(a->crlFiles[i], GDS_MAX_CRL_SIZE, &f->crls[i])) != GDS_OK)
            return s;
    if(a->serverCertFile &&
       (s = gds_file_read(a->serverCertFile, GDS_MAX_CERT_SIZE, &f->serverCert)) != GDS_OK)
        return s;
    if(a->devicePasswordFile)
        s = read_password(a->devicePasswordFile, &f->devicePassword);
    if(s == GDS_OK && a->setupPasswordFile)
        s = read_password(a->setupPasswordFile, &f->devicePassword);
    return s;
}

static gdsc_session_cfg gds_cfg(const adm_args *a, const adm_files *f) {
    gdsc_session_cfg c;
    memset(&c, 0, sizeof(c));
    c.endpointUrl = a->gdsUrl;
    c.applicationUri = NULL; /* the SAN URI of --cert */
    c.cert = &f->cert;
    c.key = &f->key;
    c.trust = f->trust;
    c.trustN = f->trustN;
    c.crls = f->crls;
    c.crlN = f->crlN;
    c.identity = GDSC_IDENTITY_USERNAME;
    c.userName = a->user;
    c.password = &f->password;
    c.serverUri = a->gdsUri;
    c.hostCheck = a->suppressHost ? GDSC_HOST_SUPPRESS : GDSC_HOST_ENFORCE;
    return c;
}

static int report(const char *what, UA_StatusCode r) {
    fprintf(stderr, "gdsadm: %s: %s\n", what, UA_StatusCode_name(r));
    return 1;
}

static int reportg(const char *what, gds_status s) {
    fprintf(stderr, "gdsadm: %s: %s\n", what, gds_status_name(s));
    return 1;
}

/* Open a GDS session and bind the GDS namespace */
static int open_gds(const adm_args *a, adm_files *f, gdsc_session **gds, UA_UInt16 *ns) {
    gds_status s = load_files(a, f);
    if(s != GDS_OK)
        return reportg("reading the certificate, key, password or trust files", s);
    gdsc_session_cfg c = gds_cfg(a, f);
    c.hostMismatch = &f->gdsOther;
    UA_StatusCode r = gdsc_session_open(&c, gds);
    int rc = r == UA_STATUSCODE_GOOD ? 0 : report("connect to the GDS", r);
    if(f->gdsOther.len)
        gdsadm_report_host("GDS", a->gdsUrl, &f->gdsOther, r, "--suppress-hostname-invalid");
    if(rc != 0)
        return rc;
    r = gdsc_gds_bind(gdsc_session_client(*gds), ns);
    if(r != UA_STATUSCODE_GOOD)
        return report("GDS namespace", r);
    return 0;
}

/* The GDS has a record with this ApplicationUri: Bad_EntryExists (12 §6.5.6);
 * earlier opengdsd versions answer Bad_AlreadyExists. */
static bool registered_already(UA_StatusCode r) {
    return r == UA_STATUSCODE_BADENTRYEXISTS || r == UA_STATUSCODE_BADALREADYEXISTS;
}

/* The record that gdsc_register_new shows, if the GDS showed one */
static bool record_shown(const UA_ApplicationRecordDataType *rec) {
    return rec->applicationUri.length > 0 || !UA_NodeId_isNull(&rec->applicationId);
}

/* 12 §6.4 Table 3 */
static void report_many(const char *uri) {
    fprintf(stderr, "gdsadm: %s: the GDS has more than one record with this ApplicationUri; a "
                    "DiscoveryAdmin has to look at them\n", uri);
}

/* ---- apps register ---- */

static bool parse_type(const char *t, UA_ApplicationType *out) {
    if(!t)
        return false;
    if(strcmp(t, "Server") == 0)
        *out = UA_APPLICATIONTYPE_SERVER;
    else if(strcmp(t, "Client") == 0)
        *out = UA_APPLICATIONTYPE_CLIENT;
    else if(strcmp(t, "ClientAndServer") == 0)
        *out = UA_APPLICATIONTYPE_CLIENTANDSERVER;
    else
        return false;
    return true;
}

const char *gdsadm_app_type_name(UA_ApplicationType t) {
    switch(t) {
    case UA_APPLICATIONTYPE_SERVER: return "Server";
    case UA_APPLICATIONTYPE_CLIENT: return "Client";
    case UA_APPLICATIONTYPE_CLIENTANDSERVER: return "ClientAndServer";
    case UA_APPLICATIONTYPE_DISCOVERYSERVER: return "DiscoveryServer";
    case __UA_APPLICATIONTYPE_FORCE32BIT:
    default: return "?";
    }
}

int gdsadm_apps_register(int argc, char **argv) {
    adm_args a;
    UA_ApplicationType type = UA_APPLICATIONTYPE_SERVER;
    if(!parse_args(argc, argv, 3, &a, false) || !a.uri || !a.name || !parse_type(a.type, &type)) {
        fprintf(stderr, "usage: gdsadm apps register --uri URI --name NAME --type "
                        "Server|Client|ClientAndServer [--product-uri URI] "
                        "[--discovery-url URL]... CONNECTION\n");
        return 2;
    }
    adm_files f;
    memset(&f, 0, sizeof(f));
    gdsc_session *gds = NULL;
    UA_UInt16 ns = 0;
    int rc = open_gds(&a, &f, &gds, &ns);
    if(rc == 0) {
        UA_String urls[MAX_URLS];
        for(size_t i = 0; i < a.urlN; i++)
            urls[i] = UA_STRING((char *)(uintptr_t)a.urls[i]);
        UA_LocalizedText name = UA_LOCALIZEDTEXT("en", (char *)(uintptr_t)a.name);
        UA_ApplicationRecordDataType rec;
        UA_ApplicationRecordDataType_init(&rec);
        rec.applicationUri = UA_STRING((char *)(uintptr_t)a.uri);
        rec.applicationType = type;
        rec.applicationNames = &name;
        rec.applicationNamesSize = 1;
        if(a.productUri)
            rec.productUri = UA_STRING((char *)(uintptr_t)a.productUri);
        rec.discoveryUrls = a.urlN ? urls : NULL;
        rec.discoveryUrlsSize = a.urlN;
        UA_NodeId id;
        bool findFailed = false;
        UA_StatusCode r = gdsc_register_new(gdsc_session_client(gds), ns, &rec, &id, NULL,
                                            &findFailed);
        if(r == UA_STATUSCODE_GOOD) {
            UA_String s = UA_STRING_NULL;
            if(UA_NodeId_print(&id, &s) == UA_STATUSCODE_GOOD)
                printf("registered %s as %.*s\n", a.uri, (int)s.length, (const char *)s.data);
            UA_String_clear(&s);
        } else if(r == UA_STATUSCODE_BADTOOMANYMATCHES) {
            report_many(a.uri);
            rc = 1;
        } else {
            rc = report(findFailed ? "FindApplications" : "RegisterApplication", r);
        }
        UA_NodeId_clear(&id);
    }
    gdsc_session_close(gds);
    files_clear(&f);
    return rc;
}

/* ---- apps import ---- */

typedef struct {
    size_t registered, exists, failed, differs;
} import_counts;

/* The fields of record_differs */
static const char *const fieldNames[] = {"ApplicationUri", "ApplicationType",
                                         "ApplicationNames", "ProductUri", "DiscoveryUrls",
                                         "ServerCapabilities"};
#define FIELDS (sizeof(fieldNames) / sizeof(fieldNames[0]))

static unsigned record_differs(const UA_ApplicationRecordDataType *gds,
                               const UA_ApplicationRecordDataType *file);

/* The report of a record that the GDS has */
static void report_existing(const UA_ApplicationRecordDataType *gds,
                            const UA_ApplicationRecordDataType *file, import_counts *n) {
    const unsigned differs = record_shown(gds) ? record_differs(gds, file) : 0;
    if(!differs) {
        printf("\texists%s\n", record_shown(gds) ? "" : "\tnot compared");
        n->exists++;
        return;
    }
    printf("\tdiffers");
    const char *sep = "\t";
    for(size_t i = 0; i < FIELDS; i++) {
        if(!(differs & (1u << i)))
            continue;
        printf("%s%s", sep, fieldNames[i]);
        sep = ",";
    }
    printf("\n");
    n->differs++;
}

static void print_uri(const UA_ApplicationRecordDataType *rec) {
    printf("%.*s", (int)(rec->applicationUri.length > 200 ? 200 : rec->applicationUri.length),
           rec->applicationUri.data ? (const char *)rec->applicationUri.data : "");
}

/* One record: checked here first, then registered when gds is set */
static void import_one(UA_Client *gds, UA_UInt16 ns, const gdsadm_import *im, size_t i,
                       import_counts *n) {
    const UA_ApplicationRecordDataType *rec = &im->recs[i];
    printf("%zu\t", im->lines[i]);
    print_uri(rec);
    UA_StatusCode r = gds_validate_record(rec);
    if(r != UA_STATUSCODE_GOOD) {
        printf("\tinvalid (a required field is missing, or a field is not allowed: see the "
               "record rules of OPC 10000-12 §6.5.5)\n");
        n->failed++;
        return;
    }
    if(!gds) {
        printf("\tok\n");
        n->registered++;
        return;
    }
    UA_NodeId id;
    UA_ApplicationRecordDataType found;
    r = gdsc_register_new(gds, ns, rec, &id, &found, NULL);
    if(r == UA_STATUSCODE_GOOD) {
        UA_String s = UA_STRING_NULL;
        (void)UA_NodeId_print(&id, &s);
        printf("\tregistered\t%.*s\n", (int)s.length, s.data ? (const char *)s.data : "");
        UA_String_clear(&s);
        n->registered++;
    } else if(registered_already(r)) {
        report_existing(&found, rec, n);
    } else {
        printf("\tfailed\t%s\n", UA_StatusCode_name(r));
        n->failed++;
    }
    UA_ApplicationRecordDataType_clear(&found);
    UA_NodeId_clear(&id);
}

static int import_usage(void) {
    fprintf(stderr, "usage: gdsadm apps import FILE --dry-run\n"
                    "       gdsadm apps import FILE CONNECTION\n");
    return 2;
}

int gdsadm_apps_import(int argc, char **argv) {
    if(argc < 4 || argv[3][0] == '-')
        return import_usage();
    bool dry = argc == 5 && strcmp(argv[4], "--dry-run") == 0;
    adm_args a;
    if(!dry && !parse_args(argc, argv, 4, &a, false))
        return import_usage();
    gds_buf file = {NULL, 0};
    gds_status s = gds_file_read(argv[3], GDSADM_IMPORT_MAX_FILE, &file);
    if(s != GDS_OK)
        return reportg(argv[3], s);
    gdsadm_import im;
    char err[256];
    s = gdsadm_import_parse(&file, &im, err, sizeof(err));
    gds_buf_free(&file);
    if(s != GDS_OK) {
        fprintf(stderr, "gdsadm: %s: %s\n", argv[3], err[0] ? err : gds_status_name(s));
        return 1;
    }
    adm_files f;
    memset(&f, 0, sizeof(f));
    gdsc_session *gds = NULL;
    UA_UInt16 ns = 0;
    int rc = dry ? 0 : open_gds(&a, &f, &gds, &ns);
    import_counts n = {0, 0, 0, 0};
    if(rc == 0) {
        printf("# line\tApplicationUri\tresult\n");
        for(size_t i = 0; i < im.n; i++)
            import_one(dry ? NULL : gdsc_session_client(gds), ns, &im, i, &n);
        if(dry)
            printf("# %zu record(s) ok, %zu invalid (dry run: nothing registered)\n",
                   n.registered, n.failed);
        else
            printf("# %zu registered, %zu already registered, %zu failed, %zu different\n",
                   n.registered, n.exists, n.failed, n.differs);
        rc = n.failed || n.differs ? 1 : 0;
    }
    gdsc_session_close(gds);
    files_clear(&f);
    gdsadm_import_clear(&im);
    return rc;
}

/* ---- push now ---- */

typedef struct {
    gdsc_session *gds; /* NULL once it is closed */
    UA_UInt16 ns;
    UA_NodeId appId;
    unsigned pollSeconds;
} sign_ctx;

/* 12 §6.3: "shall disconnect as soon as it completes the sequence of actions
 * needed to interact with the services" */
static void leave_gds(sign_ctx *sc) {
    gdsc_session_close(sc->gds);
    sc->gds = NULL;
}

/* What a refusal of the device's CSR means (12 §7.9.3); the device made it
 * in CreateSigningRequest */
static void explain_csr(UA_StatusCode r) {
    if(r == UA_STATUSCODE_BADCERTIFICATEURIINVALID)
        fprintf(stderr, "gdsadm: the device's certificate request does not carry the registered "
                        "ApplicationUri as the one URI of its subjectAltName (OPC 10000-12 "
                        "7.10.10); the GDS signs no other request\n");
    else if(r == UA_STATUSCODE_BADNOTSUPPORTED)
        fprintf(stderr, "gdsadm: the key in the device's certificate request is not one the GDS "
                        "signs for this certificate type (RSA with 2048, 3072 or 4096 bits)\n");
}

/* The device's CSR goes to the GDS, which compares its ApplicationUri and
 * key and builds the certificate from the registered record (decision G5).
 * This is the last call to the GDS: the device is updated and watched
 * without a session there. */
static gds_status sign_via_gds(void *ctx, const gds_buf *csr, gds_buf *certOut,
                               gds_buf *issuersOut, size_t *issuersN) {
    sign_ctx *sc = ctx;
    UA_NodeId group = gdsc_gds_default_group(sc->ns), type = GDSC_RSA_SHA256_APP_CERT;
    UA_StatusCode r = gdsc_sign_csr(gdsc_session_client(sc->gds), sc->ns, &sc->appId, &group,
                                    &type, csr, sc->pollSeconds, certOut, issuersOut, issuersN);
    leave_gds(sc);
    if(r != UA_STATUSCODE_GOOD) {
        report("signing on the GDS (StartSigningRequest/FinishRequest)", r);
        explain_csr(r);
        return GDS_EREMOTE;
    }
    return GDS_OK;
}

static bool is_server(UA_ApplicationType t) {
    return t == UA_APPLICATIONTYPE_SERVER || t == UA_APPLICATIONTYPE_CLIENTANDSERVER;
}

/* The device's record: exactly one, a Server, with an opc.tcp DiscoveryUrl
 * unless --server-url is given. url points into the record or a. */
static int find_device(UA_Client *gds, UA_UInt16 ns, const adm_args *a,
                       UA_ApplicationRecordDataType *rec, char *url, size_t urlLen) {
    UA_ApplicationRecordDataType *recs = NULL;
    size_t n = 0;
    UA_StatusCode r = gdsc_find_applications(gds, ns, a->uri, &recs, &n);
    if(r != UA_STATUSCODE_GOOD)
        return report("FindApplications", r);
    int rc = 0;
    if(n != 1 || !is_server(recs[0].applicationType)) {
        fprintf(stderr, "gdsadm: %s: %zu record(s), need exactly one Server\n", a->uri, n);
        rc = 1;
    } else if(UA_ApplicationRecordDataType_copy(&recs[0], rec) != UA_STATUSCODE_GOOD) {
        rc = 1;
    }
    UA_Array_delete(recs, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    if(rc != 0)
        return rc;
    if(a->reversePort) /* the device connects to us: no DiscoveryUrl needed */
        return gds_path(url, urlLen, "Reverse Connect on port %ld", a->reversePort) == GDS_OK
                   ? 0
                   : 1;
    if(a->serverUrl)
        return gds_path(url, urlLen, "%s", a->serverUrl) == GDS_OK ? 0 : 1;
    for(size_t i = 0; i < rec->discoveryUrlsSize; i++) {
        const UA_String *u = &rec->discoveryUrls[i];
        if(u->length > 10 && u->length < urlLen && memcmp(u->data, "opc.tcp://", 10) == 0) {
            memcpy(url, u->data, u->length);
            url[u->length] = '\0';
            return 0;
        }
    }
    fprintf(stderr, "gdsadm: %s has no opc.tcp DiscoveryUrl; give --server-url\n", a->uri);
    return 1;
}

static void print_report(const push_report *rep, const char *url) {
    printf("trust list %s, certificate %s, ApplyChanges %s\n",
           rep->trustListUpdated ? "updated" : "unchanged",
           rep->certificateUpdated ? "updated" : "unchanged",
           rep->applied ? "done" : "not called");
    if(rep->failedStep != PUSH_STEP_NONE)
        printf("failed at %s: %s%s\n", push_step_name(rep->failedStep),
               /* Good: the GDS gave none; sign_via_gds has said why */
               rep->failedStep == PUSH_STEP_SIGN && rep->failedCode == UA_STATUSCODE_GOOD
                   ? "no certificate from the GDS"
                   : UA_StatusCode_name(rep->failedCode),
               rep->cancelled ? " (CancelChanges called)" : "");
    else
        printf("pushed to %s\n", url);
}

/* If the push stopped before writing because the new certificate would not
 * name the host of url (push_job.mustNameHostOf), says so */
static void print_host_advice(const push_report *rep, const char *url) {
    if(rep->failedStep != PUSH_STEP_SIGN ||
       rep->failedCode != UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID)
        return;
    char host[GDS_MAX_HOST + 1] = "", names[512];
    bool isIp = false;
    const UA_String u = UA_STRING((char *)(uintptr_t)url);
    if(gds_url_host(&u, host, sizeof(host), &isIp) != GDS_OK)
        host[0] = '\0'; /* the session refuses such a URL */
    gds_cert_host_list(rep->issued.data, rep->issued.len, names, sizeof(names));
    fprintf(stderr, "gdsadm: the device was not changed: its record names %s, and the URL used "
                    "for the device has the host %s\n", names[0] ? names : "no host", host);
    fprintf(stderr, "gdsadm: use a URL whose host the record names, have the record name this "
                    "address, or pass --suppress-device-hostname-invalid\n");
}

/* Over Reverse Connect the device cannot be reached for GetEndpoints: wait
 * for its next connection, trusting only the GDS CA, and compare the
 * certificate it presents on the channel */
static UA_StatusCode reverse_presents(const gdsc_session_cfg *dev, const adm_files *f,
                                      const gds_buf *issued) {
    gdsc_session_cfg c = *dev;
    c.trust = f->trust;
    c.trustN = f->trustN - (f->trust[f->trustN - 1].data == f->serverCertPinned ? 1 : 0);
    gdsc_session *s = NULL;
    UA_StatusCode r = gdsc_session_open(&c, &s);
    if(r == UA_STATUSCODE_GOOD) {
        gds_buf seen = {0};
        if(gdsc_session_server_cert(s, &seen) != GDS_OK || seen.len < issued->len ||
           memcmp(seen.data, issued->data, issued->len) != 0)
            r = UA_STATUSCODE_BADCERTIFICATEINVALID;
        gds_buf_free(&seen);
    }
    gdsc_session_close(s);
    return r;
}

/* Over Reverse Connect no URL is used to connect */
static gdsc_host_check device_host_check(const adm_args *a) {
    if(a->reversePort)
        return GDSC_HOST_NONE;
    return a->suppressDeviceHost ? GDSC_HOST_SUPPRESS : GDSC_HOST_ENFORCE;
}

static void report_device_host(const adm_files *f, const char *url, UA_StatusCode r) {
    if(f->deviceOther.len)
        gdsadm_report_host("device", url, &f->deviceOther, r,
                           "--suppress-device-hostname-invalid");
}

/* The device's session: trusted through the GDS CA or its pinned
 * certificate, with SecurityAdmin from gdsadm's certificate (Annex G.3) or
 * from --device-user (12 §7.4) */
static gdsc_session_cfg device_cfg(const adm_args *a, adm_files *f, const char *url) {
    /* The device is trusted through the GDS CA, or its pinned certificate */
    if(f->serverCert.data) {
        f->serverCertPinned = f->serverCert.data;
        f->trust[f->trustN++] = f->serverCert; /* files_clear frees it there */
        memset(&f->serverCert, 0, sizeof(f->serverCert));
    }
    gdsc_session_cfg c = gds_cfg(a, f);
    c.hostCheck = device_host_check(a);
    c.hostMismatch = &f->deviceOther;
    c.endpointUrl = a->reversePort ? NULL : url;
    c.serverUri = a->uri;
    c.reversePort = (UA_UInt16)a->reversePort;
    c.reverseWaitMs = REVERSE_WAIT_MS;
    if(a->deviceUser) {
        /* 12 §7.4: SecurityAdmin mapped to an administrator's credentials */
        c.identity = GDSC_IDENTITY_USERNAME;
        c.userName = a->deviceUser;
        c.password = &f->devicePassword;
    } else {
        /* Annex G.3: gdsadm's certificate carries SecurityAdmin */
        c.identity = GDSC_IDENTITY_APP_CERT;
        c.userName = NULL;
        c.password = NULL;
    }
    return c;
}

static const char *state_name(UA_ServerState s) {
    switch((int)s) { /* -Wswitch-enum: the enum has a FORCE32BIT member */
    case UA_SERVERSTATE_RUNNING: return "Running";
    case UA_SERVERSTATE_FAILED: return "Failed";
    case UA_SERVERSTATE_NOCONFIGURATION: return "NoConfiguration";
    case UA_SERVERSTATE_SUSPENDED: return "Suspended";
    case UA_SERVERSTATE_SHUTDOWN: return "Shutdown";
    case UA_SERVERSTATE_TEST: return "Test";
    case UA_SERVERSTATE_COMMUNICATIONFAULT: return "CommunicationFault";
    case UA_SERVERSTATE_UNKNOWN: return "Unknown";
    case __UA_SERVERSTATE_FORCE32BIT:
    default: return "?";
    }
}

static const char *in_setup_name(const push_setup_state *st) {
    return !st->hasInSetup ? "absent" : st->inSetup ? "TRUE" : "FALSE";
}

/* Annex G.2: "During the setup state the Client shall configure the
 * SecurityAdmin Role. If the Client fails to do this Server shall stay in
 * application setup state." push now leaves the Role alone. */
static int refuse_in_setup(gdsc_session *dev, const char *uri) {
    push_setup_state st;
    if(push_setup_probe(gdsc_session_client(dev), &st) != UA_STATUSCODE_GOOD) {
        /* no reason to stop: st holds what could be read */
    }
    if(!push_setup_in_setup(&st))
        return 0;
    fprintf(stderr,
            "gdsadm: %s is in the application setup state (State %s, InApplicationSetup %s); "
            "nothing was changed on it. Use gdsadm push setup\n",
            uri, state_name(st.state), in_setup_name(&st));
    return 1;
}

/* 12 §7.7.2 Table 22: the TrustList update "shall include all Certificates
 * needed to trust the CertificateManager". tl replaces the device's list, so
 * a --cert it does not vouch for would lock gdsadm out of the device. */
static int check_own_cert(const adm_files *f, const UA_TrustListDataType *tl) {
    UA_StatusCode r = push_trust_accepts(tl, &f->cert);
    if(r == UA_STATUSCODE_GOOD)
        return 0;
    report("the GDS's trust list for the device does not vouch for --cert", r);
    fprintf(stderr, "gdsadm: stopped, nothing was changed on the device: it would refuse gdsadm "
                    "after this push. Use a certificate the GDS issued as --cert, or add this one "
                    "(or its CA with the CA's CRL) to the GDS's trust list first\n");
    return 1;
}

static void report_left(const char *uri, UA_StatusCode r) {
    if(r != UA_STATUSCODE_GOOD)
        fprintf(stderr, "gdsadm: %s: the Session could not be closed after the change: %s; the "
                        "device keeps it until its timeout\n", uri, UA_StatusCode_name(r));
}

/* ApplyChanges closes the SecureChannel (12 §7.10.9), and a Session without
 * one is not closed: it is got back first */
static void close_device(gdsc_session *dev, bool applied, const char *uri) {
    if(!dev)
        return;
    if(applied)
        report_left(uri, gdsc_session_rejoin(dev));
    gdsc_session_close(dev);
}

/* Steps 3-5 with the device's record and trust list in hand */
static int push_to_device(const adm_args *a, adm_files *f, sign_ctx *sc, const char *url,
                          const UA_TrustListDataType *tl) {
    gdsc_session_cfg c = device_cfg(a, f, url);
    gdsc_session *dev = NULL;
    UA_StatusCode r = gdsc_session_open(&c, &dev);
    int failed = r == UA_STATUSCODE_GOOD ? 0 : report("connect to the device", r);
    report_device_host(f, url, r);
    if(failed != 0)
        return failed;
    if(refuse_in_setup(dev, a->uri) != 0) {
        gdsc_session_close(dev);
        return 1;
    }
    push_job job;
    memset(&job, 0, sizeof(job));
    job.certificateGroup = GDSC_DEFAULT_APP_GROUP;
    job.trustListNode = GDSC_DEFAULT_APP_TRUSTLIST;
    job.certificateType = GDSC_RSA_SHA256_APP_CERT;
    job.trustList = tl;
    job.sign = sign_via_gds;
    job.signCtx = sc;
    /* url is dialled again after the push: as in push setup, a certificate
     * the next command would refuse for its host names is not pushed */
    if(c.hostCheck == GDSC_HOST_ENFORCE || c.hostCheck == GDSC_HOST_ENFORCE_LOCAL) {
        job.mustNameHostOf = url;
        job.localDomain = c.hostCheck == GDSC_HOST_ENFORCE_LOCAL;
    }
    push_report rep;
    gds_status s = push_run(gdsc_session_client(dev), &job, &rep);
    /* Over Reverse Connect the check below takes a Session of its own. By a
     * URL the device's Session is got back once it presents the certificate */
    if(a->reversePort) {
        close_device(dev, rep.applied, a->uri);
        dev = NULL;
    }
    print_report(&rep, url);
    print_host_advice(&rep, url);
    int rc = s == GDS_OK ? 0 : 1;
    if(rc == 0 && rep.certificateUpdated && a->reversePort) {
        r = reverse_presents(&c, f, &rep.issued);
        if(r == UA_STATUSCODE_GOOD)
            printf("the device presents the issued certificate\n");
        else
            rc = report("the device does not present the issued certificate", r);
    } else if(rc == 0 && rep.certificateUpdated) {
        r = gdsc_wait_presents(url, &job.certificateType, &rep.issued, PRESENT_TIMEOUT_MS);
        if(r == UA_STATUSCODE_GOOD)
            printf("the device presents the issued certificate\n");
        else
            rc = report("the device does not present the issued certificate", r);
    }
    close_device(dev, rep.applied, a->uri);
    push_report_clear(&rep);
    return rc;
}

int gdsadm_push_now(int argc, char **argv) {
    adm_args a;
    if(argc < 4 || argv[3][0] == '-' || !parse_args(argc, argv, 4, &a, true) ||
       !a.deviceUser != !a.devicePasswordFile || a.setupUser || a.setupPasswordFile ||
       a.serverUri || (a.reversePort && a.serverUrl)) {
        fprintf(stderr, "usage: gdsadm push now URI [--server-url URL | --reverse-port PORT] "
                        "[--server-cert DER] [--device-user NAME --device-password-file FILE] "
                        "[--poll-seconds N] CONNECTION\n");
        return 2;
    }
    a.uri = argv[3];
    adm_files f;
    memset(&f, 0, sizeof(f));
    sign_ctx sc;
    memset(&sc, 0, sizeof(sc));
    sc.pollSeconds = (unsigned)a.pollSeconds;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    char url[GDS_MAX_PATH];
    int rc = open_gds(&a, &f, &sc.gds, &sc.ns);
    if(rc == 0)
        rc = find_device(gdsc_session_client(sc.gds), sc.ns, &a, &rec, url, sizeof(url));
    if(rc == 0) {
        sc.appId = rec.applicationId; /* borrowed from rec */
        UA_NodeId group = gdsc_gds_default_group(sc.ns);
        UA_StatusCode r = gdsc_get_trust_list(gdsc_session_client(sc.gds), sc.ns,
                                              &rec.applicationId, &group, &tl);
        rc = r == UA_STATUSCODE_GOOD ? check_own_cert(&f, &tl) : report("GetTrustList", r);
    }
    if(rc == 0)
        rc = push_to_device(&a, &f, &sc, url, &tl);
    UA_TrustListDataType_clear(&tl);
    UA_ApplicationRecordDataType_clear(&rec);
    leave_gds(&sc);
    files_clear(&f);
    return rc;
}

/* ---- push keycred (12 §8.4, §8.6) ---- */

typedef struct {
    UA_Client *gds;
    const gdsc_kc_service *svc;
    const char *appUri;
    unsigned pollSeconds;
    const UA_String *gdsPolicy; /* of the Session with the GDS */
    UA_NodeId requestId; /* null until StartRequest, or --request-id */
    bool finishCalled;
    UA_StatusCode finishStatus;
    gdsc_kc_finish_state finish;
    char thumbprint[GDSC_KC_THUMB_MAX + 1]; /* FinishRequest's */
    int argc;            /* the command line, to say how to go on */
    char **argv;
} kc_ctx;

/* The credential comes from the GDS, which keeps only its hash */
static UA_StatusCode request_via_gds(void *ctx, const gds_buf *publicKey, const char *policy,
                                     gdsc_kc_credential *out) {
    kc_ctx *k = ctx;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    if(UA_NodeId_isNull(&k->requestId))
        r = gdsc_kc_start(k->gds, k->svc, k->appUri, publicKey, policy, &k->requestId);
    if(r != UA_STATUSCODE_GOOD) {
        report("KeyCredential StartRequest on the GDS", r);
        return r;
    }
    r = gdsc_kc_finish(k->gds, k->svc, &k->requestId, k->pollSeconds, out, &k->finish);
    k->finishCalled = true;
    k->finishStatus = r;
    memcpy(k->thumbprint, out->thumbprint, sizeof(k->thumbprint));
    if(r != UA_STATUSCODE_GOOD)
        report("KeyCredential FinishRequest on the GDS", r);
    return r;
}

/* No control characters (C0, DEL, C1): safe to show as it is */
static bool typable(const char *s, size_t n) {
    for(size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if(c < 0x20 || c == 0x7f ||
           (c == 0xc2 && i + 1 < n && (unsigned char)s[i + 1] < 0xa0))
            return false;
    }
    return true;
}

/* One word of a shell command */
static void print_word(const char *s, size_t n) {
    static const char plain[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                "0123456789_-./:=@%+,";
    bool bare = n > 0;
    for(size_t i = 0; bare && i < n; i++)
        bare = s[i] && strchr(plain, s[i]);
    if(bare) {
        printf("%.*s", (int)n, s);
        return;
    }
    putchar('\'');
    for(size_t i = 0; i < n; i++) {
        if(s[i] == '\'')
            printf("'\\''");
        else
            putchar(s[i]);
    }
    putchar('\'');
}

/* The RequestId as text, false if it is too long to show. The text is the
 * GDS's: show it with gdsadm_put_text */
static bool request_id(const kc_ctx *k, UA_String *id) {
    *id = UA_STRING_NULL;
    if(UA_NodeId_print(&k->requestId, id) == UA_STATUSCODE_GOOD && id->length <= MAX_PRINT)
        return true;
    UA_String_clear(id);
    return false;
}

/* The command that goes on with a request that has not ended: this one, with
 * its --request-id */
static void print_resume(const kc_ctx *k, bool resumed, push_kc_end end) {
    bool lost = end == PUSH_KC_END_LOST;
    bool waiting = lost || end == PUSH_KC_END_WAITING;
    UA_String id;
    if(!request_id(k, &id)) {
        printf("%s, and its RequestId is too long to show\n",
               lost      ? "The connection to the GDS was lost while the request was waiting"
               : waiting ? "the request is still waiting"
                         : "no credential was delivered, and the request may still be open at "
                           "the GDS");
        return;
    }
    printf("%s", lost      ? "The connection to the GDS was lost while the request "
                 : waiting ? "the GDS has not completed the request yet. RequestId: "
                           : "no credential was delivered, and the request may still be open "
                             "at the GDS. RequestId: ");
    gdsadm_put_text(stdout, id.data, id.length);
    if(lost)
        printf(" was waiting.");
    const char *when = waiting ? "once it is approved, " : "";
    bool ok = typable((const char *)id.data, id.length);
    for(int i = 0; ok && i < k->argc; i++)
        ok = typable(k->argv[i], strlen(k->argv[i]));
    if(ok) {
        printf("\n%sthis command collects the credential and delivers it:\n ", when);
        for(int i = 0; i < k->argc; i++) {
            putchar(' ');
            print_word(k->argv[i], strlen(k->argv[i]));
        }
        if(!resumed) {
            printf(" --request-id ");
            print_word((const char *)id.data, id.length);
        }
    } else {
        printf("\n%srun the command again with --request-id and this RequestId", when);
    }
    printf("\nuse --request-id only with the device URI and --service of this command: gdsadm "
           "cannot check that a request belongs to the device named\n");
    UA_String_clear(&id);
}

static void print_kc_report(const push_kc_report *rep, const char *url, bool del) {
    if(rep->failedStep != PUSH_KC_STEP_NONE)
        printf("failed at %s: %s\n", push_kc_step_name(rep->failedStep),
               UA_StatusCode_name(rep->failedCode));
    else if(del)
        printf("credential %s deleted on %s\n", rep->credentialId[0] ? rep->credentialId : "(no id)",
               url);
    else
        printf("credential %s pushed to %s (%s, %s)\n", rep->credentialId, url,
               rep->created ? "new Object" : "existing Object", rep->policy);
}

/* After DeleteCredential: Revoke the CredentialId the device held */
static int revoke_deleted(const kc_ctx *k, const push_kc_report *rep) {
    if(!rep->credentialId[0]) {
        printf("the device held no CredentialId; nothing to revoke on the GDS\n");
        return 0;
    }
    UA_StatusCode r = gdsc_kc_revoke(k->gds, k->svc, rep->credentialId);
    if(r != UA_STATUSCODE_GOOD)
        return report("Revoke on the GDS", r);
    printf("credential %s revoked on the GDS\n", rep->credentialId);
    return 0;
}

/* Does the device hold a credential for the resource? false if it does not
 * say. */
static bool holds_credential(UA_Client *dev, const char *resourceUri) {
    UA_NodeId obj;
    char id[GDSC_KC_ID_MAX + 1] = "";
    bool held = gdsc_kc_config_find(dev, resourceUri, &obj) == UA_STATUSCODE_GOOD &&
                gdsc_kc_config_id(dev, &obj, id) == UA_STATUSCODE_GOOD && id[0];
    UA_NodeId_clear(&obj);
    return held;
}

/* FinishRequest gave no credential: what that may mean for the device's
 * secret, and what to do */
static void explain_finish(const kc_ctx *k, push_kc_advice advice) {
    push_kc_next next = advice.next;
    if(next == PUSH_KC_NEXT_COMMAND) {
        UA_String id; /* without it print_resume has no command to show */
        if(request_id(k, &id))
            UA_String_clear(&id);
        else
            next = PUSH_KC_NEXT_AGAIN;
    }
    const char *again = "";
    switch(next) {
    case PUSH_KC_NEXT_NONE: break;
    case PUSH_KC_NEXT_AGAIN: again = " Run the command again."; break;
    case PUSH_KC_NEXT_WITHOUT_ID: again = " Run the command again without --request-id."; break;
    case PUSH_KC_NEXT_AS_IT_IS:
        again = " Run the command again as it is. If the GDS then says that the request is not "
                "valid, run it without --request-id.";
        break;
    case PUSH_KC_NEXT_COMMAND: again = " Use the command below."; break;
    }
    if(advice.end == PUSH_KC_END_ANSWERED)
        fprintf(stderr, "gdsadm: The GDS has issued a new credential, but its answer could not "
                        "be used (%s): it has replaced the device's credential, and the "
                        "device's old secret is no longer valid.%s\n",
                UA_StatusCode_name(k->finishStatus), again);
    else if(advice.end == PUSH_KC_END_GONE) /* §8.5.6 */
        fprintf(stderr, "gdsadm: The request is not valid: the GDS no longer has this request "
                        "(its credential was collected, or it was cancelled), or it is not one "
                        "of this service.%s\n", again);
    else if(advice.maybeCompleted)
        fprintf(stderr, "gdsadm: If the GDS completed the request, it has replaced the device's "
                        "credential, and the device's old secret is no longer valid.%s\n",
                again);
}

/* The secret was encrypted for another certificate than the device's */
static void explain_other_cert(const push_kc_report *rep, const kc_ctx *k, const char *own,
                               bool resumed) {
    fprintf(stderr, "gdsadm: The GDS has issued a new credential%s%s%s, encrypted for the "
                    "certificate with the thumbprint ",
            rep->credentialId[0] ? " (id " : "", rep->credentialId,
            rep->credentialId[0] ? ")" : "");
    gdsadm_put_text(stderr, (const UA_Byte *)k->thumbprint, strlen(k->thumbprint));
    fprintf(stderr, ". The device shows another certificate (thumbprint %s), so the credential "
                    "was not sent to it. If the device has a new certificate, %s. If the request "
                    "was made for another device, that device has not received its credential.\n",
            own, resumed ? "run the command again without --request-id"
                         : "run the same command again");
}

/* CertificateThumbprint does not say for which certificate the secret is */
static void explain_thumbprint(const push_kc_report *rep, bool held, bool resumed) {
    fprintf(stderr, "gdsadm: The GDS has issued a new credential%s%s%s, but its answer names no "
                    "readable certificate thumbprint, so the credential was not sent to the "
                    "device. ",
            rep->credentialId[0] ? " (id " : "", rep->credentialId,
            rep->credentialId[0] ? ")" : "");
    if(held)
        fprintf(stderr, "The device still uses its old secret, which the GDS no longer knows. ");
    fprintf(stderr, "Run the command again%s.\n", resumed ? " without --request-id" : "");
}

/* UpdateCredential is not the user's to call, or the Object has none */
static void explain_access(const push_kc_report *rep, const kc_ctx *k, bool resumed) {
    fprintf(stderr, "gdsadm: %s",
            rep->failedCode == UA_STATUSCODE_BADNOTFOUND
                ? "the device's KeyCredentialConfiguration Object has no UpdateCredential"
                : "this user may not call UpdateCredential on the device");
    if(!resumed) {
        fprintf(stderr, "; the GDS was not asked for a credential\n");
        return;
    }
    UA_String id;
    fprintf(stderr, ". The request ");
    if(request_id(k, &id)) {
        gdsadm_put_text(stderr, id.data, id.length);
        fprintf(stderr, " ");
        UA_String_clear(&id);
    }
    fprintf(stderr, "was not collected; it stays at the GDS.\n");
}

/* A credential was issued, and the GDS has replaced the earlier one, but the
 * device does not have it, or may not */
static void explain_undelivered(const push_kc_report *rep, bool held, bool resumed) {
    fprintf(stderr, "gdsadm: The GDS has issued a new credential%s%s%s",
            rep->credentialId[0] ? " (id " : "", rep->credentialId,
            rep->credentialId[0] ? ")" : "");
    const char *again = resumed ? "Run the command again without --request-id"
                                : "Run the same command again";
    if(rep->failedStep == PUSH_KC_STEP_UPDATE && push_keycred_no_answer(rep->failedCode)) {
        fprintf(stderr, ". gdsadm got no answer to UpdateCredential (%s), so the device may or "
                        "may not have taken it. %s to issue and deliver a new one.\n",
                UA_StatusCode_name(rep->failedCode), again);
        return;
    }
    fprintf(stderr, ", but the device did not take it: %s failed with %s. ",
            push_kc_step_name(rep->failedStep), UA_StatusCode_name(rep->failedCode));
    if(held)
        fprintf(stderr, "The device still uses its old secret, which the GDS no longer knows. ");
    fprintf(stderr, "%s to issue and deliver a new one.\n", again);
}

/* What to say beyond "failed at ..." */
static void explain_kc(const push_kc_report *rep, const kc_ctx *k, const char *service,
                       const char *own, push_kc_advice advice, bool held, bool resumed) {
    switch(rep->failedStep) {
    case PUSH_KC_STEP_POLICY:
        fprintf(stderr, "gdsadm: the KeyCredentialService %s lists no SecurityPolicy that gdsadm "
                        "can encrypt with; nothing was requested from the GDS and nothing was "
                        "changed on the device\n", service);
        break;
    case PUSH_KC_STEP_ACCESS:
        explain_access(rep, k, resumed);
        break;
    case PUSH_KC_STEP_ISSUE:
        if(k->finishCalled)
            explain_finish(k, advice);
        break;
    case PUSH_KC_STEP_CERTIFICATE:
        explain_other_cert(rep, k, own, resumed);
        break;
    case PUSH_KC_STEP_THUMBPRINT:
        explain_thumbprint(rep, held, resumed);
        break;
    case PUSH_KC_STEP_KEY:
    case PUSH_KC_STEP_ENCRYPT:
    case PUSH_KC_STEP_UPDATE:
        explain_undelivered(rep, held, resumed);
        break;
    case PUSH_KC_STEP_NONE:
    case PUSH_KC_STEP_FIND:
    case PUSH_KC_STEP_CREATE:
    case PUSH_KC_STEP_DELETE:
        break; /* the line "failed at ..." says it all */
    }
}

/* push keycred on the device's session: 0 when the credential is there */
static int kc_push(const adm_args *a, gdsc_session *dev, kc_ctx *k, const char *url) {
    UA_Client *c = gdsc_session_client(dev);
    bool resumed = a->requestId != NULL;
    char policy[GDSC_KC_URI_MAX + 1] = "";
    if(!resumed) {
        UA_StatusCode r = gdsc_kc_service_policy(k->gds, k->svc, gdsc_session_policy(dev),
                                                 k->gdsPolicy, policy);
        if(r != UA_STATUSCODE_GOOD && r != UA_STATUSCODE_BADSECURITYPOLICYREJECTED)
            return report("SecurityPolicyUris of the KeyCredentialService", r);
    }
    gds_buf seen = {0};
    if(gdsc_session_server_cert(dev, &seen) != GDS_OK)
        gds_buf_free(&seen); /* GetEncryptingKey must then return the certificate */
    push_kc_job job;
    memset(&job, 0, sizeof(job));
    job.name = a->service;
    job.resourceUri = k->svc->resourceUri;
    job.profileUri = k->svc->profileUri;
    job.endpointUrls = a->kcUrls;
    job.endpointUrlsN = a->kcUrlN;
    job.issueCtx = k;
    job.serverCert = seen.len ? &seen : NULL;
    bool held = holds_credential(c, k->svc->resourceUri);
    push_kc_report rep;
    gds_status s =
        push_keycred_run_cert(c, &job, resumed ? NULL : policy, request_via_gds, &rep);
    char own[GDS_SHA1_HEX] = "";
    if(rep.failedStep == PUSH_KC_STEP_CERTIFICATE &&
       push_keycred_thumbprint(job.serverCert, own) != GDS_OK)
        own[0] = '\0';
    gds_buf_free(&seen);
    print_kc_report(&rep, url, false);
    push_kc_advice advice = {PUSH_KC_END_UNKNOWN, PUSH_KC_NEXT_NONE, false};
    if(k->finishCalled)
        advice = push_keycred_advice(k->finishStatus, &k->finish, resumed);
    explain_kc(&rep, k, a->service, own, advice, held, resumed);
    if(advice.next == PUSH_KC_NEXT_COMMAND)
        print_resume(k, resumed, advice.end);
    return s == GDS_OK ? 0 : 1;
}

static int kc_to_device(const adm_args *a, adm_files *f, kc_ctx *k, const char *url, bool del) {
    gdsc_session_cfg c = device_cfg(a, f, url);
    gdsc_session *dev = NULL;
    UA_StatusCode r = gdsc_session_open(&c, &dev);
    int failed = r == UA_STATUSCODE_GOOD ? 0 : report("connect to the device", r);
    report_device_host(f, url, r);
    if(failed != 0)
        return failed;
    if(!del) {
        int rc = kc_push(a, dev, k, url);
        gdsc_session_close(dev);
        return rc;
    }
    push_kc_report rep;
    gds_status s = push_keycred_delete(gdsc_session_client(dev), k->svc->resourceUri, &rep);
    gdsc_session_close(dev);
    print_kc_report(&rep, url, true);
    return s == GDS_OK ? revoke_deleted(k, &rep) : 1;
}

static int keycred_cmd(int argc, char **argv, bool del) {
    adm_args a;
    if(argc < 4 || argv[3][0] == '-' || !parse_args(argc, argv, 4, &a, true) || !a.service ||
       !a.deviceUser != !a.devicePasswordFile || a.setupUser || a.setupPasswordFile ||
       a.serverUri || (a.reversePort && a.serverUrl) || (del && (a.kcUrlN || a.requestId))) {
        fprintf(stderr, "usage: gdsadm push %s URI --service NAME%s "
                        "[--server-url URL | --reverse-port PORT] [--server-cert DER] "
                        "[--device-user NAME --device-password-file FILE] "
                        "[--poll-seconds N]%s CONNECTION\n",
                del ? "keycred-delete" : "keycred", del ? "" : " [--endpoint-url URL]...",
                del ? "" : " [--request-id ID]");
        return 2;
    }
    a.uri = argv[3];
    kc_ctx k = {0};
    k.appUri = a.uri;
    k.pollSeconds = (unsigned)a.pollSeconds;
    k.argc = argc;
    k.argv = argv;
    if(a.requestId &&
       (UA_NodeId_parse(&k.requestId, UA_STRING((char *)(uintptr_t)a.requestId)) !=
            UA_STATUSCODE_GOOD ||
        UA_NodeId_isNull(&k.requestId))) {
        fprintf(stderr, "gdsadm: --request-id is not a NodeId\n");
        UA_NodeId_clear(&k.requestId);
        return 2;
    }
    adm_files f;
    memset(&f, 0, sizeof(f));
    gdsc_session *gds = NULL;
    UA_UInt16 ns = 0;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gdsc_kc_service svc;
    memset(&svc, 0, sizeof(svc));
    char url[GDS_MAX_PATH];
    int rc = open_gds(&a, &f, &gds, &ns);
    if(rc == 0)
        rc = find_device(gdsc_session_client(gds), ns, &a, &rec, url, sizeof(url));
    if(rc == 0) {
        UA_StatusCode r = gdsc_kc_service_find(gdsc_session_client(gds), ns, a.service, &svc);
        rc = r == UA_STATUSCODE_GOOD ? 0 : report("KeyCredentialService on the GDS", r);
    }
    if(rc == 0) {
        k.gds = gdsc_session_client(gds);
        k.gdsPolicy = gdsc_session_policy(gds);
        k.svc = &svc;
        rc = kc_to_device(&a, &f, &k, url, del);
    }
    UA_NodeId_clear(&k.requestId);
    gdsc_kc_service_clear(&svc);
    UA_ApplicationRecordDataType_clear(&rec);
    gdsc_session_close(gds);
    files_clear(&f);
    return rc;
}

int gdsadm_push_keycred(int argc, char **argv) {
    return keycred_cmd(argc, argv, false);
}

int gdsadm_push_keycred_delete(int argc, char **argv) {
    return keycred_cmd(argc, argv, true);
}

/* ---- push setup (Annex G.2) ---- */

/* The one record with this ApplicationUri; clear it. */
static int find_record(UA_Client *gds, UA_UInt16 ns, const char *uri,
                       UA_ApplicationRecordDataType *rec) {
    UA_ApplicationRecordDataType *recs = NULL;
    size_t n = 0;
    UA_StatusCode r = gdsc_find_applications(gds, ns, uri, &recs, &n);
    if(r != UA_STATUSCODE_GOOD)
        return report("FindApplications", r);
    int rc = 0;
    if(n == 1) {
        *rec = recs[0]; /* moved out */
        UA_ApplicationRecordDataType_init(&recs[0]);
    } else {
        fprintf(stderr, "gdsadm: %s: %zu record(s), need exactly one\n", uri, n);
        rc = 1;
    }
    UA_Array_delete(recs, n, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    return rc;
}

static int find_app_id(UA_Client *gds, UA_UInt16 ns, const char *uri, UA_NodeId *id) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    int rc = find_record(gds, ns, uri, &rec);
    *id = rec.applicationId; /* moved out */
    UA_NodeId_init(&rec.applicationId);
    UA_ApplicationRecordDataType_clear(&rec);
    return rc;
}

/* The first MAX_PRINT bytes of s or a little less: whole UTF-8 characters */
static size_t print_len(const UA_String *s) {
    size_t len = s->length;
    if(len <= MAX_PRINT)
        return len;
    len = MAX_PRINT;
    for(int i = 0; i < 3 && (s->data[len] & 0xc0) == 0x80; i++)
        len--;
    return len;
}

/* Values from the GDS or a device on one report line: at most MAX_URLS of
 * them and MAX_PRINT bytes of each, "..." where something is left out */
static void print_values(const UA_String *v, size_t n) {
    size_t shown = 0;
    for(size_t i = 0; i < n && shown < MAX_URLS; i++) {
        if(v[i].length == 0)
            continue;
        printf("%s", shown++ ? ", " : "");
        size_t len = print_len(&v[i]);
        gdsadm_put_text(stdout, v[i].data, len);
        printf("%s", len < v[i].length ? "..." : "");
    }
    printf("%s%s", shown ? "" : "none", n > MAX_URLS ? ", ..." : "");
}

static void print_difference(const char *field, const UA_String *gds, size_t gdsN,
                             const UA_String *dev, size_t devN) {
    printf("the GDS's record differs: %s ", field);
    print_values(gds, gdsN);
    printf(" (device: ");
    print_values(dev, devN);
    printf(")\n");
}

/* Every string of a is in b */
static bool strings_in(const UA_String *a, size_t na, const UA_String *b, size_t nb) {
    for(size_t i = 0; i < na; i++) {
        bool found = false;
        for(size_t k = 0; !found && k < nb; k++)
            found = UA_String_equal(&a[i], &b[k]);
        if(!found)
            return false;
    }
    return true;
}

/* The certificate comes from the GDS's record, so the operator sees where it
 * is not the one dev would register. 12 §6.4 Table 3: a record that "does not
 * match the expected application record ... must be verified with a
 * DiscoveryAdmin". */
static void print_differences(const UA_ApplicationRecordDataType *rec,
                              const UA_ApplicationRecordDataType *dev) {
    if(!UA_String_equal(&rec->applicationUri, &dev->applicationUri))
        print_difference("ApplicationUri", &rec->applicationUri, 1, &dev->applicationUri, 1);
    if(rec->applicationType != dev->applicationType) {
        UA_String g = UA_STRING((char *)(uintptr_t)gdsadm_app_type_name(rec->applicationType));
        UA_String d = UA_STRING((char *)(uintptr_t)gdsadm_app_type_name(dev->applicationType));
        print_difference("ApplicationType", &g, 1, &d, 1);
    }
    /* a device gives one name; the record's first is the default (§6.5.5) */
    const UA_String none = UA_STRING_NULL, *name = &dev->applicationNames[0].text;
    bool named = false;
    for(size_t i = 0; !named && i < rec->applicationNamesSize; i++)
        named = UA_String_equal(&rec->applicationNames[i].text, name);
    if(!named)
        print_difference("ApplicationName",
                         rec->applicationNamesSize ? &rec->applicationNames[0].text : &none, 1,
                         name, 1);
    if(!UA_String_equal(&rec->productUri, &dev->productUri))
        print_difference("ProductUri", &rec->productUri, 1, &dev->productUri, 1);
    if(!strings_in(rec->discoveryUrls, rec->discoveryUrlsSize, dev->discoveryUrls,
                   dev->discoveryUrlsSize) ||
       !strings_in(dev->discoveryUrls, dev->discoveryUrlsSize, rec->discoveryUrls,
                   rec->discoveryUrlsSize))
        print_difference("DiscoveryUrls", rec->discoveryUrls, rec->discoveryUrlsSize,
                         dev->discoveryUrls, dev->discoveryUrlsSize);
}

/* Both hold the same strings */
static bool same_strings(const UA_String *a, size_t na, const UA_String *b, size_t nb) {
    return strings_in(a, na, b, nb) && strings_in(b, nb, a, na);
}

/* Where the GDS's record is not the file's, a bit for each of fieldNames. A
 * field that the file leaves empty is not compared. */
static unsigned record_differs(const UA_ApplicationRecordDataType *gds,
                               const UA_ApplicationRecordDataType *file) {
    bool named = true;
    for(size_t i = 0; named && i < file->applicationNamesSize; i++) {
        named = false;
        for(size_t k = 0; !named && k < gds->applicationNamesSize; k++)
            named = UA_String_equal(&file->applicationNames[i].text,
                                    &gds->applicationNames[k].text);
    }
    const bool differs[FIELDS] = {
        !UA_String_equal(&gds->applicationUri, &file->applicationUri),
        gds->applicationType != file->applicationType,
        !named,
        file->productUri.length && !UA_String_equal(&gds->productUri, &file->productUri),
        file->discoveryUrlsSize &&
            !same_strings(gds->discoveryUrls, gds->discoveryUrlsSize, file->discoveryUrls,
                          file->discoveryUrlsSize),
        file->serverCapabilitiesSize &&
            !same_strings(gds->serverCapabilities, gds->serverCapabilitiesSize,
                          file->serverCapabilities, file->serverCapabilitiesSize)};
    unsigned bits = 0;
    for(size_t i = 0; i < FIELDS; i++)
        bits |= differs[i] ? 1u << i : 0u;
    return bits;
}

typedef struct {
    sign_ctx *sc;
    const adm_files *f;
} enroll_ctx;

/* The record from what the device says about itself: names, type and
 * ProductUri (none if it gives none) from its ApplicationDescription, its
 * DiscoveryUrls or the URL we reached it at (url). Borrows from ad and url. */
static UA_ApplicationRecordDataType device_record(const UA_ApplicationDescription *ad,
                                                  UA_String *url) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = ad->applicationUri;
    rec.applicationType = ad->applicationType;
    rec.applicationNames = (UA_LocalizedText *)(uintptr_t)&ad->applicationName;
    rec.applicationNamesSize = 1;
    rec.productUri = ad->productUri;
    if(ad->discoveryUrlsSize) {
        rec.discoveryUrls = ad->discoveryUrls;
        rec.discoveryUrlsSize = ad->discoveryUrlsSize;
    } else if(url->length) {
        rec.discoveryUrls = url;
        rec.discoveryUrlsSize = 1;
    }
    return rec;
}

/* A new record, or the one the GDS has: set up again, e.g. after
 * ResetToServerDefaults. sc->appId names it. */
static gds_status register_device(sign_ctx *sc, const UA_ApplicationRecordDataType *dev,
                                  const char *uri) {
    UA_Client *gds = gdsc_session_client(sc->gds);
    UA_NodeId_clear(&sc->appId);
    UA_ApplicationRecordDataType rec;
    bool findFailed = false;
    UA_StatusCode r = gdsc_register_new(gds, sc->ns, dev, &sc->appId, &rec, &findFailed);
    gds_status s = GDS_EREMOTE;
    if(r == UA_STATUSCODE_GOOD) {
        printf("registered %s\n", uri);
        s = GDS_OK;
    } else if(r == UA_STATUSCODE_BADTOOMANYMATCHES) {
        report_many(uri);
    } else if(!registered_already(r)) {
        report(findFailed ? "FindApplications" : "RegisterApplication", r);
    } else if(!record_shown(&rec)) {
        fprintf(stderr, "gdsadm: %s: the GDS has a record of it but does not show it\n", uri);
    } else {
        printf("%s is registered already; using that record\n", uri);
        print_differences(&rec, dev);
        sc->appId = rec.applicationId; /* moved out */
        UA_NodeId_init(&rec.applicationId);
        s = GDS_OK;
    }
    UA_ApplicationRecordDataType_clear(&rec);
    return s;
}

/* GDS_ESTATE: the device has its record, but the GDS's trust list does not
 * vouch for --cert (check_own_cert said so) */
static gds_status enroll_via_gds(void *ctx, const UA_ApplicationDescription *ad,
                                 const char *url, const UA_ByteString *serverCert,
                                 UA_TrustListDataType *tl) {
    (void)serverCert; /* the session checked it against the pre-authorized one */
    const enroll_ctx *ec = ctx;
    sign_ctx *sc = ec->sc;
    if(ad->applicationUri.length == 0 || ad->applicationUri.length > GDS_MAX_APPLICATION_URI)
        return GDS_EINVAL;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    memcpy(uri, ad->applicationUri.data, ad->applicationUri.length);
    uri[ad->applicationUri.length] = '\0';
    UA_String u = UA_STRING((char *)(uintptr_t)url);
    UA_ApplicationRecordDataType dev = device_record(ad, &u);
    gds_status s = register_device(sc, &dev, uri);
    if(s != GDS_OK)
        return s;
    UA_NodeId group = gdsc_gds_default_group(sc->ns);
    UA_StatusCode r =
        gdsc_get_trust_list(gdsc_session_client(sc->gds), sc->ns, &sc->appId, &group, tl);
    if(r != UA_STATUSCODE_GOOD) {
        report("GetTrustList", r);
        return GDS_EREMOTE;
    }
    return check_own_cert(ec->f, tl) == 0 ? GDS_OK : GDS_ESTATE;
}

static void print_setup_failure(const push_setup_report *rep, gds_status s, const char *uri,
                                const char *url) {
    if(rep->failedStep == PUSH_SETUP_STEP_PUSH) {
        print_report(&rep->push, uri);
        print_host_advice(&rep->push, url);
    }
    if(rep->failedStep == PUSH_SETUP_STEP_ENROLL && s == GDS_ESTATE) { /* enroll_via_gds */
        fprintf(stderr, "gdsadm: push setup stopped because of --cert; %s stays registered with "
                        "the GDS, and the next push setup uses that record\n", uri);
        return;
    }
    fprintf(stderr, "gdsadm: push setup failed at '%s': %s%s\n",
            push_setup_step_name(rep->failedStep),
            rep->failedCode != UA_STATUSCODE_GOOD ? UA_StatusCode_name(rep->failedCode)
                                                  : gds_status_name(s),
            rep->failedStep == PUSH_SETUP_STEP_STATE &&
                    rep->failedCode == UA_STATUSCODE_BADINVALIDSTATE
                ? " (the device is not in the application setup state; use push now)"
                : "");
}

static int setup_usage(void) {
    fprintf(stderr, "usage: gdsadm push setup --server-uri URI --server-cert DER\n"
                    "         (--server-url URL | --reverse-port PORT)\n"
                    "         [--setup-user NAME --setup-password-file FILE] [--poll-seconds N]\n"
                    "         CONNECTION\n");
    return 2;
}

int gdsadm_push_setup(int argc, char **argv) {
    adm_args a;
    if(!parse_args(argc, argv, 3, &a, true) || !a.serverUri || !a.serverCertFile ||
       !a.serverUrl == !a.reversePort || !a.setupUser != !a.setupPasswordFile ||
       a.deviceUser || a.devicePasswordFile || strlen(a.serverUri) > GDS_MAX_APPLICATION_URI)
        return setup_usage();
    adm_files f;
    memset(&f, 0, sizeof(f));
    sign_ctx sc;
    memset(&sc, 0, sizeof(sc));
    sc.pollSeconds = (unsigned)a.pollSeconds;
    int rc = open_gds(&a, &f, &sc.gds, &sc.ns);
    if(rc != 0) {
        leave_gds(&sc);
        files_clear(&f);
        return rc;
    }
    enroll_ctx ec = {&sc, &f};
    push_setup_job j;
    memset(&j, 0, sizeof(j));
    j.conn.endpointUrl = a.serverUrl;
    j.conn.reversePort = (UA_UInt16)a.reversePort;
    j.conn.reverseWaitMs = REVERSE_WAIT_MS;
    j.conn.cert = &f.cert;
    j.conn.key = &f.key;
    j.conn.hostCheck = device_host_check(&a);
    j.conn.hostMismatch = &f.deviceOther;
    j.serverUri = a.serverUri;
    j.deviceCert = &f.serverCert;
    j.trust = f.trust;
    j.trustN = f.trustN;
    j.crls = f.crls;
    j.crlN = f.crlN;
    j.setupIdentity = a.setupUser ? GDSC_IDENTITY_USERNAME : GDSC_IDENTITY_APP_CERT;
    j.setupUser = a.setupUser;
    j.setupPassword = a.setupUser ? &f.devicePassword : NULL;
    j.enroll = enroll_via_gds;
    j.enrollCtx = &ec;
    j.sign = sign_via_gds;
    j.signCtx = &sc;
    j.certificateGroup = GDSC_DEFAULT_APP_GROUP;
    j.trustListNode = GDSC_DEFAULT_APP_TRUSTLIST;
    j.certificateType = GDSC_RSA_SHA256_APP_CERT;
    push_setup_report rep;
    gds_status s = push_setup_run(&j, &rep);
    report_left(a.serverUri, rep.sessionLeft);
    if(a.serverUrl)
        report_device_host(&f, a.serverUrl, rep.failedCode);
    printf("before: State %s, InApplicationSetup %s\n", state_name(rep.before.state),
           in_setup_name(&rep.before));
    if(rep.failedStep != PUSH_SETUP_STEP_NONE || s != GDS_OK) {
        print_setup_failure(&rep, s, a.serverUri, a.serverUrl);
        rc = 1;
    } else {
        print_report(&rep.push, a.serverUri);
        printf("SecurityAdmin Role: our ApplicationUri added%s\n",
               rep.anonymousRemoved ? ", Anonymous removed" : "");
        printf("after: State %s; the device left the application setup state\n",
               state_name(rep.after.state));
    }
    push_setup_report_clear(&rep);
    UA_NodeId_clear(&sc.appId);
    leave_gds(&sc);
    files_clear(&f);
    return rc;
}

/* ---- apps unregister, certs revoke ---- */

/* argv[3] is the ApplicationUri, options from argv[4] */
static bool uri_args(int argc, char **argv, adm_args *a) {
    if(argc < 4 || argv[3][0] == '-' || !parse_args(argc, argv, 4, a, false))
        return false;
    a->uri = argv[3];
    return true;
}

/* An ApplicationId as text: "ns=2;g=...", or with the namespace by its URI
 * (OPC 10000-6 §5.1.12), "nsu=http://opcfoundation.org/UA/GDS/;g=...".
 * byUri: the GDS's namespace index is to be set once it is known */
static bool parse_app_id(const char *text, UA_NodeId *id, bool *byUri) {
    *byUri = strncmp(text, GDS_ID_PREFIX, sizeof(GDS_ID_PREFIX) - 1) == 0;
    const char *s = *byUri ? text + sizeof(GDS_ID_PREFIX) - 1 : text;
    /* another nsu=, or a second namespace behind the URI */
    if(strlen(text) > MAX_ID_TEXT || strncmp(s, "nsu=", 4) == 0 ||
       (*byUri && strncmp(s, "ns=", 3) == 0))
        return false;
    if(UA_NodeId_parse(id, UA_STRING((char *)(uintptr_t)s)) == UA_STATUSCODE_GOOD &&
       !UA_NodeId_isNull(id))
        return true;
    UA_NodeId_clear(id);
    return false;
}

int gdsadm_apps_unregister(int argc, char **argv) {
    adm_args a;
    UA_NodeId id = UA_NODEID_NULL;
    const char *idText = NULL;
    bool byUri = false, ok = false;
    if(argc > 4 && strcmp(argv[3], "--id") == 0) {
        idText = argv[4];
        ok = parse_app_id(idText, &id, &byUri) && parse_args(argc, argv, 5, &a, false);
    } else {
        ok = uri_args(argc, argv, &a);
    }
    if(!ok) {
        fprintf(stderr, "usage: gdsadm apps unregister URI CONNECTION\n"
                        "       gdsadm apps unregister --id APPLICATIONID CONNECTION\n"
                        "  APPLICATIONID: the last column of `gdsadm apps list --store PATH`\n");
        UA_NodeId_clear(&id);
        return 2;
    }
    adm_files f;
    memset(&f, 0, sizeof(f));
    gdsc_session *gds = NULL;
    UA_UInt16 ns = 0;
    int rc = open_gds(&a, &f, &gds, &ns);
    if(rc == 0 && !idText)
        rc = find_app_id(gdsc_session_client(gds), ns, a.uri, &id);
    if(rc == 0) {
        if(byUri)
            id.namespaceIndex = ns;
        UA_StatusCode r = gdsc_unregister_application(gdsc_session_client(gds), ns, &id);
        if(r == UA_STATUSCODE_GOOD)
            printf("unregistered %s; its certificates are revoked\n", idText ? idText : a.uri);
        else
            rc = report("UnregisterApplication", r);
    }
    UA_NodeId_clear(&id);
    gdsc_session_close(gds);
    files_clear(&f);
    return rc;
}

int gdsadm_certs_revoke(int argc, char **argv) {
    adm_args a;
    if(!uri_args(argc, argv, &a) || !a.revokeCertFile) {
        fprintf(stderr, "usage: gdsadm certs revoke URI --revoke-cert DER CONNECTION\n");
        return 2;
    }
    gds_buf cert = {0};
    gds_status s = gds_file_read(a.revokeCertFile, GDS_MAX_CERT_SIZE, &cert);
    if(s != GDS_OK)
        return reportg("reading --revoke-cert", s);
    adm_files f;
    memset(&f, 0, sizeof(f));
    gdsc_session *gds = NULL;
    UA_UInt16 ns = 0;
    UA_NodeId id = UA_NODEID_NULL;
    int rc = open_gds(&a, &f, &gds, &ns);
    if(rc == 0)
        rc = find_app_id(gdsc_session_client(gds), ns, a.uri, &id);
    if(rc == 0) {
        UA_StatusCode r = gdsc_revoke_certificate(gdsc_session_client(gds), ns, &id, &cert);
        if(r == UA_STATUSCODE_GOOD)
            printf("revoked; the certificate is on the GDS CRL\n");
        else
            rc = report("RevokeCertificate", r);
    }
    UA_NodeId_clear(&id);
    gdsc_session_close(gds);
    files_clear(&f);
    gds_buf_free(&cert);
    return rc;
}

/* ---- roles (OPC 10000-18 §4.4) ----
 * gdsadm roles list CONNECTION
 * gdsadm roles add-identity|remove-identity ROLE TYPE CRITERIA CONNECTION
 * gdsadm roles add-app|remove-app ROLE APPLICATION_URI CONNECTION
 * gdsadm roles add-endpoint ROLE URL [MODE [POLICY_URI]] CONNECTION
 * gdsadm roles remove-endpoint ROLE NUMBER CONNECTION
 * The Roles are the Objects under Server.ServerCapabilities.RoleSet, found
 * by BrowseName; the methods are those of the RoleType (§4.4.5 - §4.4.10),
 * which the GDS lets only a SecurityAdmin over SignAndEncrypt call. */

static const char *const criteriaNames[] = {
    NULL, "UserName", "Thumbprint", "Role", "GroupId", "Anonymous",
    "AuthenticatedUser", "Application", "X509Subject", "TrustedApplication"};

static bool parse_criteria_type(const char *t, UA_IdentityCriteriaType *out) {
    for(size_t i = 1; i < GDS_ARRAY_SIZE(criteriaNames); i++) {
        if(strcmp(t, criteriaNames[i]) == 0) {
            *out = (UA_IdentityCriteriaType)i;
            return true;
        }
    }
    return false;
}

/* The forward hierarchical child of parent whose BrowseName name is name */
static UA_StatusCode child_by_name(UA_Client *c, const UA_NodeId *parent, const char *name,
                                   UA_NodeId *out) {
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    UA_BrowseDescription d;
    UA_BrowseDescription_init(&d);
    d.nodeId = *parent;
    d.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    d.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    d.includeSubtypes = true;
    d.resultMask = UA_BROWSERESULTMASK_BROWSENAME;
    req.nodesToBrowse = &d;
    req.nodesToBrowseSize = 1;
    UA_BrowseResponse resp = UA_Client_Service_browse(c, req);
    UA_StatusCode r = resp.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD && resp.resultsSize == 1)
        r = resp.results[0].statusCode;
    if(r == UA_STATUSCODE_GOOD) {
        r = UA_STATUSCODE_BADNOTFOUND;
        size_t len = strlen(name);
        for(size_t i = 0; i < resp.results[0].referencesSize; i++) {
            const UA_ReferenceDescription *rd = &resp.results[0].references[i];
            if(rd->browseName.name.length == len &&
               memcmp(rd->browseName.name.data, name, len) == 0) {
                r = UA_NodeId_copy(&rd->nodeId.nodeId, out);
                break;
            }
        }
    }
    UA_BrowseResponse_clear(&resp);
    return r;
}

static void print_text(const UA_String *s) {
    printf("%.*s", (int)s->length, s->data ? (const char *)s->data : "");
}

/* The line of the Role's Endpoints entry n, from 1 */
static void print_endpoint(size_t n, const UA_EndpointType *e) {
    printf("  endpoint %zu: ", n);
    print_text(&e->endpointUrl);
    printf(" %d ", (int)e->securityMode);
    print_text(&e->securityPolicyUri);
    printf(" ");
    print_text(&e->transportProfileUri);
    printf("\n");
}

/* The value of the Role's Property prop; empty if the Role does not have it
 * (Applications and Endpoints are Optional) */
static UA_StatusCode read_rules(UA_Client *c, const UA_NodeId *role, const char *prop,
                                UA_Variant *v) {
    UA_NodeId id = UA_NODEID_NULL;
    UA_Variant_init(v);
    UA_StatusCode r = child_by_name(c, role, prop, &id);
    if(r == UA_STATUSCODE_BADNOTFOUND)
        return UA_STATUSCODE_GOOD;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_readValueAttribute(c, id, v);
    UA_NodeId_clear(&id);
    return r;
}

static UA_StatusCode print_rules(UA_Client *c, const UA_NodeId *role, const char *prop) {
    UA_Variant v;
    UA_StatusCode r = read_rules(c, role, prop, &v);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(UA_Variant_hasArrayType(&v, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE])) {
        const UA_IdentityMappingRuleType *a = v.data;
        for(size_t i = 0; i < v.arrayLength; i++) {
            int t = (int)a[i].criteriaType;
            printf("  identity %s ", t > 0 && t < (int)GDS_ARRAY_SIZE(criteriaNames)
                                         ? criteriaNames[t] : "?");
            print_text(&a[i].criteria);
            printf("\n");
        }
    } else if(UA_Variant_hasArrayType(&v, &UA_TYPES[UA_TYPES_STRING])) {
        const UA_String *a = v.data;
        for(size_t i = 0; i < v.arrayLength; i++) {
            printf("  application ");
            print_text(&a[i]);
            printf("\n");
        }
    } else if(UA_Variant_hasArrayType(&v, &UA_TYPES[UA_TYPES_ENDPOINTTYPE])) {
        const UA_EndpointType *a = v.data;
        for(size_t i = 0; i < v.arrayLength; i++)
            print_endpoint(i + 1, &a[i]);
    }
    UA_Variant_clear(&v);
    return UA_STATUSCODE_GOOD;
}

static int roles_list(UA_Client *c) {
    const UA_NodeId roleSet = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERCAPABILITIES_ROLESET);
    UA_BrowseDescription d;
    UA_BrowseDescription_init(&d);
    d.nodeId = roleSet;
    d.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    d.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    d.includeSubtypes = true;
    d.nodeClassMask = UA_NODECLASS_OBJECT;
    d.resultMask = UA_BROWSERESULTMASK_BROWSENAME;
    UA_BrowseResult all;
    UA_StatusCode r = gdsc_browse_all(c, &d, &all);
    int rc = 0;
    if(r != UA_STATUSCODE_GOOD) {
        rc = report("browse RoleSet", r);
    } else {
        static const char *const props[] = {"Identities", "Applications", "Endpoints"};
        for(size_t i = 0; i < all.referencesSize; i++) {
            const UA_ReferenceDescription *rd = &all.references[i];
            print_text(&rd->browseName.name);
            printf("\n");
            for(size_t p = 0; p < GDS_ARRAY_SIZE(props); p++) {
                r = print_rules(c, &rd->nodeId.nodeId, props[p]);
                if(r != UA_STATUSCODE_GOOD) {
                    rc = report(props[p], r);
                    break;
                }
            }
            if(rc != 0)
                break;
        }
    }
    UA_BrowseResult_clear(&all);
    return rc;
}

static int roles_usage(void) {
    fprintf(stderr, "usage: gdsadm roles list CONNECTION\n"
                    "       gdsadm roles add-identity|remove-identity ROLE TYPE CRITERIA "
                    "CONNECTION\n"
                    "       gdsadm roles add-app|remove-app ROLE APPLICATION_URI CONNECTION\n"
                    "       gdsadm roles add-endpoint ROLE URL [MODE [POLICY_URI]] CONNECTION\n"
                    "       gdsadm roles remove-endpoint ROLE NUMBER CONNECTION\n"
                    "  TYPE: UserName Thumbprint Role GroupId Anonymous AuthenticatedUser\n"
                    "        Application X509Subject TrustedApplication\n"
                    "  MODE: any (default) None Sign SignAndEncrypt\n"
                    "  NUMBER: the entry's place in `gdsadm roles list` as the list is now; run it\n"
                    "          again right before if somebody else may be changing the list\n");
    return 2;
}

/* gdsadm roles add-identity|remove-identity|add-app|remove-app: argv[3]
 * names the role; rule is the identity rule, NULL for an ApplicationUri
 * in argv[4]. */
static int roles_change(UA_Client *c, const char *verb, char **argv,
                        UA_IdentityMappingRuleType *rule) {
    int rc = 0;
    const UA_NodeId roleSet =
        UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERCAPABILITIES_ROLESET);
    const char *method = strcmp(verb, "add-identity") == 0      ? "AddIdentity"
                         : strcmp(verb, "remove-identity") == 0 ? "RemoveIdentity"
                         : strcmp(verb, "add-app") == 0         ? "AddApplication"
                                                                : "RemoveApplication";
    UA_NodeId role = UA_NODEID_NULL, m = UA_NODEID_NULL;
    UA_StatusCode r = child_by_name(c, &roleSet, argv[3], &role);
    if(r != UA_STATUSCODE_GOOD) {
        rc = report(argv[3], r);
    } else if((r = child_by_name(c, &role, method, &m)) != UA_STATUSCODE_GOOD) {
        rc = report(method, r);
    } else {
        UA_Variant in;
        UA_String uri = UA_STRING(argv[4]);
        if(rule)
            UA_Variant_setScalar(&in, rule,
                                 &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
        else
            UA_Variant_setScalar(&in, &uri, &UA_TYPES[UA_TYPES_STRING]);
        size_t outN = 0;
        UA_Variant *out = NULL;
        r = UA_Client_call(c, role, m, 1, &in, &outN, &out);
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        if(r == UA_STATUSCODE_GOOD)
            printf("%s %s: done\n", argv[3], method);
        else
            rc = report(method, r);
    }
    UA_NodeId_clear(&role);
    UA_NodeId_clear(&m);
    return rc;
}

/* The one line that says what to do about a refused Endpoints change */
static void endpoint_hint(const char *role, const char *method, UA_StatusCode r) {
    if(r == UA_STATUSCODE_BADINVALIDARGUMENT && strcmp(method, "AddEndpoint") == 0)
        fprintf(stderr, "gdsadm: the server refused the entry (BadInvalidArgument). The URL has "
                        "to be opc.tcp://HOST[:PORT], without a path; a policy URI has at most "
                        "256 bytes.\n");
    else if(r == UA_STATUSCODE_BADREQUESTNOTALLOWED && strcmp(role, "SecurityAdmin") == 0)
        fprintf(stderr, "gdsadm: the Endpoints list of SecurityAdmin has to keep the Endpoint of "
                        "this connection (--gds)\n");
}

/* gdsadm roles add-endpoint ROLE: entry is what to add, NULL to remove the
 * Role's entry number */
static int roles_endpoint(UA_Client *c, const char *name, const UA_EndpointType *entry,
                          long number) {
    const UA_NodeId roleSet =
        UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERCAPABILITIES_ROLESET);
    const char *method = entry ? "AddEndpoint" : "RemoveEndpoint";
    UA_NodeId role = UA_NODEID_NULL, m = UA_NODEID_NULL;
    UA_Variant have;
    UA_Variant_init(&have);
    int rc = 0;
    UA_StatusCode r = child_by_name(c, &roleSet, name, &role);
    if(r != UA_STATUSCODE_GOOD)
        rc = report(name, r);
    else if((r = child_by_name(c, &role, method, &m)) != UA_STATUSCODE_GOOD)
        rc = report(method, r);
    else if(!entry) {
        if((r = read_rules(c, &role, "Endpoints", &have)) != UA_STATUSCODE_GOOD) {
            rc = report("Endpoints", r);
        } else if(!have.data ||
                  !UA_Variant_hasArrayType(&have, &UA_TYPES[UA_TYPES_ENDPOINTTYPE]) ||
                  (size_t)number > have.arrayLength) {
            fprintf(stderr, "gdsadm: %s has no Endpoints entry %ld\n", name, number);
            rc = 1;
        } else {
            entry = &((const UA_EndpointType *)have.data)[number - 1];
            print_endpoint((size_t)number, entry);
        }
    }
    if(rc == 0) {
        UA_Variant in;
        UA_Variant_setScalar(&in, (void *)(uintptr_t)entry, &UA_TYPES[UA_TYPES_ENDPOINTTYPE]);
        size_t outN = 0;
        UA_Variant *out = NULL;
        r = UA_Client_call(c, role, m, 1, &in, &outN, &out);
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        if(r == UA_STATUSCODE_GOOD) {
            printf("%s %s: done\n", name, method);
        } else {
            rc = report(method, r);
            endpoint_hint(name, method, r);
        }
    }
    UA_Variant_clear(&have);
    UA_NodeId_clear(&role);
    UA_NodeId_clear(&m);
    return rc;
}

/* MODE of add-endpoint; "any" is the default value, which is not compared */
static bool parse_mode(const char *t, UA_MessageSecurityMode *out) {
    static const char *const names[] = {"any", "None", "Sign", "SignAndEncrypt"};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(names); i++) {
        if(strcmp(t, names[i]) == 0) {
            *out = (UA_MessageSecurityMode)i; /* Invalid, None, Sign, SignAndEncrypt */
            return true;
        }
    }
    return false;
}

/* The arguments of add-endpoint and remove-endpoint behind ROLE; *first is
 * moved past MODE and POLICY_URI */
static bool endpoint_args(int argc, char **argv, int *first, UA_EndpointType *add,
                          long *number) {
    if(!add)
        return gds_parse_long(argv[4], 1, 65535, number);
    add->endpointUrl = UA_STRING(argv[4]);
    /* MODE and POLICY_URI end at the first argument that is an option */
    if(*first < argc && argv[*first][0] != '-') {
        if(!parse_mode(argv[*first], &add->securityMode)) {
            fprintf(stderr, "gdsadm: unknown security mode %s\n", argv[*first]);
            return false;
        }
        (*first)++;
        if(*first < argc && argv[*first][0] != '-')
            add->securityPolicyUri = UA_STRING(argv[(*first)++]);
    }
    return true;
}

/* Connects and runs the verb, argv[2]. entry: add-endpoint; number:
 * remove-endpoint; rule: the identity verbs */
static int roles_run(adm_args *a, char **argv, UA_IdentityMappingRuleType *rule,
                     const UA_EndpointType *entry, long number) {
    adm_files f;
    memset(&f, 0, sizeof(f));
    gdsc_session *gds = NULL;
    UA_UInt16 ns = 0;
    int rc = open_gds(a, &f, &gds, &ns);
    UA_Client *c = rc == 0 ? gdsc_session_client(gds) : NULL;
    if(rc == 0 && strcmp(argv[2], "list") == 0) {
        rc = roles_list(c);
    } else if(rc == 0 && (entry || number)) {
        rc = roles_endpoint(c, argv[3], entry, number);
    } else if(rc == 0) {
        rc = roles_change(c, argv[2], argv, rule);
    }
    gdsc_session_close(gds);
    files_clear(&f);
    return rc;
}

int gdsadm_roles(int argc, char **argv) {
    /* argv: gdsadm roles VERB ... */
    if(argc < 3)
        return roles_usage();
    const char *verb = argv[2];
    bool identity = strcmp(verb, "add-identity") == 0 || strcmp(verb, "remove-identity") == 0;
    bool app = strcmp(verb, "add-app") == 0 || strcmp(verb, "remove-app") == 0;
    bool list = strcmp(verb, "list") == 0;
    bool addEp = strcmp(verb, "add-endpoint") == 0, removeEp = strcmp(verb, "remove-endpoint") == 0;
    int first = list ? 3 : identity ? 6 : app || addEp || removeEp ? 5 : -1;
    if(first < 0 || argc < first)
        return roles_usage();
    for(int i = 3; i < first; i++)
        if(argv[i][0] == '-')
            return roles_usage();
    UA_IdentityMappingRuleType rule;
    UA_IdentityMappingRuleType_init(&rule);
    if(identity) {
        if(!parse_criteria_type(argv[4], &rule.criteriaType)) {
            fprintf(stderr, "gdsadm: unknown identity type %s\n", argv[4]);
            return roles_usage();
        }
        rule.criteria = UA_STRING(argv[5]);
    }
    UA_EndpointType entry;
    UA_EndpointType_init(&entry);
    long number = 0;
    if((addEp || removeEp) &&
       !endpoint_args(argc, argv, &first, addEp ? &entry : NULL, &number))
        return roles_usage();
    adm_args a;
    if(!parse_args(argc, argv, first, &a, false))
        return roles_usage();
    return roles_run(&a, argv, identity ? &rule : NULL, addEp ? &entry : NULL, number);
}
