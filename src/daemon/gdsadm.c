/* gdsadm: OpenGDS administration on the GDS host.
 *
 *   gdsadm hash-password [--iterations N]   password on stdin -> users-file credential
 *   gdsadm apps list --store PATH           registered applications (read-only);
 *                                           the last column is the ApplicationId
 *   gdsadm certs status --store PATH        latest certificate of each application
 *   gdsadm approvals list --store PATH      certificate requests waiting for approval
 *   gdsadm approvals approve|reject --url URL --user NAME --password-file F
 *          --trust CA.der [--crl CA.crl] [--gds-uri URI]
 *          [--suppress-hostname-invalid] [--comment TEXT] REQUEST_ID
 *
 * Over OPC UA, as a standard Administration Component (gdsadm_push.c):
 *   gdsadm apps register ...                register an application on the GDS
 *   gdsadm apps import FILE ...             register each CSV/JSON record
 *   gdsadm apps unregister URI ...          UnregisterApplication (revokes its certificates)
 *   gdsadm apps unregister --id APPLICATIONID ...  the same, by the record's id
 *   gdsadm certs revoke URI ...             RevokeCertificate
 *   gdsadm push now URI ...                 push trust list + certificate to a device
 *   gdsadm push setup ...                   Annex G.2 setup of a device in setup state
 *   gdsadm push keycred URI --service NAME  push a KeyCredential to a device (§8.6)
 *   gdsadm push keycred-delete URI ...      delete it there and Revoke it on the GDS
 *   gdsadm watch --url URL ... [--json]     live audit events and alarms (gdsadm_watch.h)
 *   gdsadm roles list ...                   Role mapping rules (OPC 10000-18 §4.4)
 *   gdsadm roles add-identity|remove-identity ROLE TYPE CRITERIA ...
 *   gdsadm roles add-app|remove-app ROLE URI ...   (SecurityAdmin, SignAndEncrypt)
 *   gdsadm roles add-endpoint ROLE URL [MODE [POLICY_URI]] ...
 *   gdsadm roles remove-endpoint ROLE NUMBER ...
 *
 *   gdsadm --help | --version               the usage, or "gdsadm <version>"
 *
 * Passwords are read from stdin or a file, never argv. The store is opened read-only
 * and may be read while opengdsd runs. approve and reject answer the request's
 * dialog with Respond2 over SignAndEncrypt, as the RegistrationAuthorityAdmin
 * `--user` (docs/opengdsd.md, "Approving certificate requests"); the store is
 * never written here.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <openssl/crypto.h>

#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "common/limits.h"
#include "common/no_prompt.h"
#include "common/safeint.h"
#include "client/gdsc_connect.h"
#include "client/gdsc_gds.h"
#include "gds_access.h"
#include "gdsadm_push.h"
#include "gdsadm_watch.h"
#include "store.h"
#include "common/banned.h"

#define MAX_PASSWORD 1024
#define CRED_LEN 256

static void print_usage(FILE *stream) {
    fprintf(stream, "usage: gdsadm hash-password [--iterations N]\n"
                    "       gdsadm apps list --store PATH\n"
                    "       gdsadm certs status --store PATH\n"
                    "       gdsadm approvals list --store PATH\n"
                    "       gdsadm approvals approve|reject --url URL --user NAME "
                    "--password-file F --trust CA.der [--crl CA.crl] [--gds-uri URI] "
                    "[--suppress-hostname-invalid] [--comment TEXT] REQUEST_ID\n"
                    "       gdsadm apps register --uri URI --name NAME --type TYPE [--product-uri URI]\n"
                    "                       [--discovery-url URL]... CONNECTION\n"
                    "       gdsadm apps import FILE --dry-run | CONNECTION\n"
                    "       gdsadm apps unregister URI | --id APPLICATIONID CONNECTION\n"
                    "       gdsadm certs revoke URI --revoke-cert DER CONNECTION\n"
                    "       gdsadm push now URI [--server-url URL | --reverse-port PORT] [--server-cert DER]\n"
                    "                       [--device-user NAME --device-password-file FILE] CONNECTION\n"
                    "       gdsadm push setup --server-uri URI --server-cert DER\n"
                    "                       (--server-url URL | --reverse-port PORT)\n"
                    "                       [--setup-user NAME --setup-password-file FILE] CONNECTION\n"
                    "       gdsadm push keycred URI --service NAME [--endpoint-url URL]... [device options]\n"
                    "                           [--poll-seconds N] [--request-id ID] CONNECTION\n"
                    "       gdsadm push keycred-delete URI --service NAME [device options] CONNECTION\n"
                    "       gdsadm watch --url URL --user NAME --password-file F --trust CA.der\n"
                    "                    [--crl CA.crl] [--gds-uri URI] [--suppress-hostname-invalid] "
                    "[--json] [--count N] [--seconds N]\n"
                    "       gdsadm roles list CONNECTION\n"
                    "       gdsadm roles add-identity|remove-identity ROLE TYPE CRITERIA CONNECTION\n"
                    "       gdsadm roles add-app|remove-app ROLE APPLICATION_URI CONNECTION\n"
                    "       gdsadm roles add-endpoint ROLE URL [MODE [POLICY_URI]] CONNECTION\n"
                    "       gdsadm roles remove-endpoint ROLE NUMBER CONNECTION\n"
                    "       gdsadm --help | --version\n"
                    "  CONNECTION: --gds URL --cert DER --key DER --trust DER... [--crl DER]...\n"
                    "              --user NAME --password-file FILE [--gds-uri URI]\n"
                    "              [--suppress-hostname-invalid]\n"
                    "  The certificate of the server has to name the host of its URL;\n"
                    "  push commands take --suppress-device-hostname-invalid for the device.\n"
                    "  APPLICATIONID: the last column of `gdsadm apps list --store PATH`.\n"
                    "  MODE: any (default) None Sign SignAndEncrypt. NUMBER: the entry's place in\n"
                    "  `gdsadm roles list` as the list is now; run it again right before if\n"
                    "  somebody else may be changing the list.\n");
}

static int usage(void) {
    print_usage(stderr);
    return 2;
}

static int hash_password(int argc, char **argv) {
    long iter = GDS_PBKDF2_DEFAULT_ITER;
    if(argc == 4 && strcmp(argv[2], "--iterations") == 0) {
        if(!gds_parse_long(argv[3], 10000, 10000000, &iter))
            return usage();
    } else if(argc != 2) {
        return usage();
    }
    bool tty = isatty(STDIN_FILENO) == 1;
    struct termios old, quiet;
    if(tty && tcgetattr(STDIN_FILENO, &old) == 0) {
        quiet = old;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
        fprintf(stderr, "password: ");
    } else {
        tty = false;
    }
    char pw[MAX_PASSWORD + 2];
    bool got = fgets(pw, sizeof(pw), stdin) != NULL;
    if(tty) {
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fprintf(stderr, "\n");
    }
    size_t n = got ? strlen(pw) : 0;
    while(n > 0 && (pw[n - 1] == '\n' || pw[n - 1] == '\r'))
        n--;
    char out[CRED_LEN];
    gds_status r = n > 0 && n <= MAX_PASSWORD
                       ? gds_password_hash((const uint8_t *)pw, n, (uint32_t)iter, out, sizeof(out))
                       : GDS_EINVAL;
    OPENSSL_cleanse(pw, sizeof(pw));
    if(r != GDS_OK) {
        fprintf(stderr, "gdsadm: %s\n", gds_status_name(r));
        return 1;
    }
    printf("%s\n", out);
    return 0;
}

static void print_guid(const UA_Guid *g) {
    UA_String s = UA_STRING_NULL;
    if(UA_Guid_print(g, &s) == UA_STATUSCODE_GOOD)
        printf("%.*s", (int)s.length, (const char *)s.data);
    UA_String_clear(&s);
}

static bool list_cb(void *ctx, int64_t recordId, const UA_ApplicationRecordDataType *rec) {
    (void)ctx;
    printf("%lld\t", (long long)recordId);
    print_guid(&rec->applicationId.identifier.guid);
    printf("\t%s\t%.*s\tnsu=" GDSC_GDS_NS_URI ";g=", gdsadm_app_type_name(rec->applicationType),
           (int)rec->applicationUri.length, (const char *)rec->applicationUri.data);
    /* the ApplicationId as `apps unregister --id` takes it; the store does not
     * hold the GDS's namespace index, so the namespace goes by its URI */
    print_guid(&rec->applicationId.identifier.guid);
    printf("\n");
    return true;
}

/* The newest certificate of one type in the default group */
static gds_status latest_of(gds_store *st, const UA_Guid *appId, UA_UInt32 certType,
                            int64_t *notAfter) {
    gds_buf der = {0};
    gds_status r = gds_store_cert_latest(st, appId,
                                         UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
                                         certType, &der, notAfter);
    gds_buf_free(&der);
    return r;
}

/* One line of certs status; type NULL: the RsaSha256 one, which names none */
static void status_line(int64_t recordId, const UA_ApplicationRecordDataType *rec, gds_status r,
                        int64_t notAfter, const char *type) {
    printf("%lld\t%.*s\t", (long long)recordId, (int)rec->applicationUri.length,
           (const char *)rec->applicationUri.data);
    if(r == GDS_OK) {
        /* the store keeps Unix seconds */
        UA_DateTimeStruct t = UA_DateTime_toStruct(UA_DateTime_fromUnixTime(notAfter));
        bool expired = notAfter < (int64_t)time(NULL);
        printf("%s %04u-%02u-%02u", expired ? "expired" : "valid until", (unsigned)t.year,
               (unsigned)t.month, (unsigned)t.day);
    } else {
        printf("%s", r == GDS_ENOTFOUND ? "no certificate" : gds_status_name(r));
    }
    if(type)
        printf("\t%s", type);
    printf("\n");
}

/* The RsaSha256 certificate, then a line for each ECC type that has one */
static bool status_cb(void *ctx, int64_t recordId, const UA_ApplicationRecordDataType *rec) {
    static const struct {
        UA_UInt32 type;
        const char *name;
    } ecc[] = {
        {UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE, "EccNistP256"},
        {UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE, "EccNistP384"},
        {UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE, "EccBrainpoolP256r1"},
        {UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE, "EccBrainpoolP384r1"},
        {UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE, "EccCurve25519"},
        {UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE, "EccCurve448"},
    };
    gds_store *st = ctx;
    const UA_Guid *appId = &rec->applicationId.identifier.guid;
    gds_status got[GDS_ARRAY_SIZE(ecc)];
    int64_t until[GDS_ARRAY_SIZE(ecc)] = {0}, notAfter = 0;
    bool any = false;
    gds_status r = latest_of(st, appId, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE, &notAfter);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(ecc); i++) {
        got[i] = latest_of(st, appId, ecc[i].type, &until[i]);
        any = any || got[i] != GDS_ENOTFOUND;
    }
    if(r != GDS_ENOTFOUND || !any)
        status_line(recordId, rec, r, notAfter, NULL);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(ecc); i++)
        if(got[i] != GDS_ENOTFOUND)
            status_line(recordId, rec, got[i], until[i], ecc[i].name);
    return true;
}

static int store_cmd(int argc, char **argv, gds_store_scan_cb cb, bool passStore) {
    if(argc != 5 || strcmp(argv[3], "--store") != 0)
        return usage();
    gds_store *st = NULL;
    gds_status r = gds_store_open_readonly(argv[4], &st);
    if(r == GDS_OK)
        r = gds_store_app_scan(st, 0, cb, passStore ? st : NULL);
    gds_store_close(st);
    if(r != GDS_OK) {
        fprintf(stderr, "gdsadm: %s: %s\n", argv[4], gds_status_name(r));
        return 1;
    }
    return 0;
}

/* ---- approvals ---- */

static bool pending_cb(void *ctx, const gds_request *q) {
    gds_store *st = ctx;
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    print_guid(&q->id);
    if(gds_store_app_get(st, &q->appId, &rec) == GDS_OK)
        printf("\t%.*s\n", (int)rec.applicationUri.length, (const char *)rec.applicationUri.data);
    else
        printf("\t?\n");
    UA_ApplicationRecordDataType_clear(&rec);
    return true;
}

static int approvals_list(int argc, char **argv) {
    if(argc != 5 || strcmp(argv[3], "--store") != 0)
        return usage();
    gds_store *st = NULL;
    gds_status r = gds_store_open_readonly(argv[4], &st);
    if(r == GDS_OK)
        r = gds_store_req_scan(st, GDS_REQ_PENDING, pending_cb, st);
    gds_store_close(st);
    if(r != GDS_OK) {
        fprintf(stderr, "gdsadm: %s: %s\n", argv[4], gds_status_name(r));
        return 1;
    }
    return 0;
}

typedef struct {
    const char *url, *user, *passwordFile, *trust, *crl, *comment, *requestId, *gdsUri;
    bool suppressHost;
} respond_args;

static bool parse_respond(int argc, char **argv, respond_args *a) {
    memset(a, 0, sizeof(*a));
    int i = 3;
    for(; i + 1 < argc; i += 2) {
        const char *k = argv[i], *v = argv[i + 1];
        if(strcmp(k, "--suppress-hostname-invalid") == 0) {
            a->suppressHost = true;
            i--; /* it has no value */
        } else if(strcmp(k, "--gds-uri") == 0)
            a->gdsUri = v;
        else if(strcmp(k, "--url") == 0)
            a->url = v;
        else if(strcmp(k, "--user") == 0)
            a->user = v;
        else if(strcmp(k, "--password-file") == 0)
            a->passwordFile = v;
        else if(strcmp(k, "--trust") == 0)
            a->trust = v;
        else if(strcmp(k, "--crl") == 0)
            a->crl = v;
        else if(strcmp(k, "--comment") == 0)
            a->comment = v;
        else
            break;
    }
    if(i == argc - 1)
        a->requestId = argv[i];
    return a->url && a->user && a->passwordFile && a->trust && a->requestId;
}

static gds_status read_secret(const char *path, gds_buf *out) {
    gds_status r = gds_file_read(path, 1024, out);
    while(r == GDS_OK && out->len > 0 &&
          (out->data[out->len - 1] == '\n' || out->data[out->len - 1] == '\r'))
        out->len--;
    if(r == GDS_OK && out->len == 0) {
        gds_buf_free_secret(out);
        r = GDS_EINVAL;
    }
    return r;
}

/* Respond2 on ns=1;g=<RequestId>: 0 Approve, 1 Reject. */
static UA_StatusCode respond2(UA_Client *c, const UA_Guid *reqId, UA_Int32 resp,
                              const char *comment) {
    UA_LocalizedText lt = comment ? UA_LOCALIZEDTEXT("", (char *)(uintptr_t)comment)
                                  : (UA_LocalizedText){UA_STRING_NULL, UA_STRING_NULL};
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&in[1], &lt, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_GUID(1, *reqId),
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2), 2,
                                     in, &outN, &out);
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static int approvals_respond(int argc, char **argv, UA_Int32 resp) {
    respond_args a;
    if(!parse_respond(argc, argv, &a))
        return usage();
    UA_Guid reqId;
    UA_String idStr = UA_STRING((char *)(uintptr_t)a.requestId);
    if(UA_Guid_parse(&reqId, idStr) != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "gdsadm: %s is not a request id (a GUID)\n", a.requestId);
        return 2;
    }
    if(a.comment && strlen(a.comment) > 1024) {
        fprintf(stderr, "gdsadm: --comment is longer than 1024 characters\n");
        return 2;
    }
    gds_buf pw = {0}, ca = {0}, crl = {0};
    gds_status st = read_secret(a.passwordFile, &pw);
    if(st == GDS_OK)
        st = gds_file_read(a.trust, GDS_MAX_CERT_SIZE, &ca);
    if(st == GDS_OK && a.crl)
        st = gds_file_read(a.crl, GDS_MAX_CRL_SIZE, &crl);
    if(st != GDS_OK) {
        fprintf(stderr, "gdsadm: reading the password, --trust or --crl: %s\n",
                gds_status_name(st));
        gds_buf_free_secret(&pw);
        gds_buf_free(&ca);
        return 1;
    }
    gds_buf other = {0};
    gdsc_admin_cfg cfg = {a.url,
                          a.user,
                          &pw,
                          &ca,
                          1,
                          a.crl ? &crl : NULL,
                          a.crl ? 1u : 0u,
                          0,
                          a.gdsUri,
                          a.suppressHost ? GDSC_HOST_SUPPRESS : GDSC_HOST_ENFORCE,
                          &other};
    UA_Client *c = NULL;
    UA_StatusCode r = gdsc_admin_connect(&cfg, &c);
    const UA_StatusCode connected = r;
    gds_buf_free_secret(&pw);
    if(r == UA_STATUSCODE_GOOD)
        r = respond2(c, &reqId, resp, a.comment);
    else
        fprintf(stderr, "gdsadm: connecting to %s: %s\n", a.url, UA_StatusCode_name(r));
    if(other.len)
        gdsadm_report_host("GDS", a.url, &other, connected, "--suppress-hostname-invalid");
    gds_buf_free(&other);
    gdsc_admin_close(c);
    gds_buf_free(&ca);
    gds_buf_free(&crl);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "gdsadm: %s: %s\n", resp == 0 ? "approve" : "reject",
                UA_StatusCode_name(r));
        return 1;
    }
    printf("%s %s\n", a.requestId, resp == 0 ? "approved" : "rejected");
    return 0;
}

static int apps_list(int argc, char **argv) {
    return store_cmd(argc, argv, list_cb, false);
}

static int certs_status(int argc, char **argv) {
    return store_cmd(argc, argv, status_cb, true);
}

static int approvals_approve(int argc, char **argv) {
    return approvals_respond(argc, argv, 0);
}

static int approvals_reject(int argc, char **argv) {
    return approvals_respond(argc, argv, 1);
}

/* gdsadm VERB [SUB] ...; sub NULL: a one-word command */
static const struct {
    const char *verb, *sub;
    int (*run)(int argc, char **argv);
} commands[] = {
    {"hash-password", NULL, hash_password},
    {"watch", NULL, gdsadm_watch},
    {"apps", "list", apps_list},
    {"apps", "register", gdsadm_apps_register},
    {"apps", "import", gdsadm_apps_import},
    {"apps", "unregister", gdsadm_apps_unregister},
    {"certs", "status", certs_status},
    {"certs", "revoke", gdsadm_certs_revoke},
    {"roles", NULL, gdsadm_roles},
    {"push", "now", gdsadm_push_now},
    {"push", "setup", gdsadm_push_setup},
    {"push", "keycred", gdsadm_push_keycred},
    {"push", "keycred-delete", gdsadm_push_keycred_delete},
    {"approvals", "list", approvals_list},
    {"approvals", "approve", approvals_approve},
    {"approvals", "reject", approvals_reject},
};

int main(int argc, char **argv) {
    gds_no_prompt();
    if(argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        print_usage(stdout);
        return 0;
    }
    if(argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("gdsadm %s\n", OPENGDS_VERSION); /* the project's, from CMake */
        return 0;
    }
    for(size_t i = 0; argc >= 2 && i < GDS_ARRAY_SIZE(commands); i++) {
        if(strcmp(argv[1], commands[i].verb) != 0)
            continue;
        if(!commands[i].sub || (argc >= 3 && strcmp(argv[2], commands[i].sub) == 0))
            return commands[i].run(argc, argv);
    }
    return usage();
}
