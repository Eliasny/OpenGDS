/* sdk_client: a client that registers and fetches its certificate from a GDS
 * (OPC 10000-12 §7.6, §7.9) and then reads from a server, written as a client
 * maker would write it: on the public API of open62541 and OpenSSL
 * (tests/sdk/README.md). A test peer, no product.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client.h>
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/types_gds_generated.h>

#include <openssl/x509.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_LIST 8
#define MAX_NODES 16
#define MAX_FILE 1048576 /* 1 MiB */
#define MAX_PEM 16384 /* 16 KiB */
#define MAX_NAME 64
#define MAX_URI 255
#define MAX_TEXT 256
#define MAX_PASSWORD 256
#define MAX_DIR 512
#define MAX_PATH 1024
#define MAX_ISSUERS 8
#define MAX_TRUSTED 1000
#define MAX_READS 1024
#define TIMEOUT_MS 30000
#define GDS_URI "http://opcfoundation.org/UA/GDS/"
#define BASIC256SHA256 "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

enum { EXIT_DONE = 0, EXIT_FAILED = 1, EXIT_USAGE = 2, EXIT_PENDING = 3 };

typedef struct {
    const char *command;
    const char *gds; /* --gds or --url */
    const char *pki;
    const char *trust[MAX_LIST];
    const char *crl[MAX_LIST];
    size_t trusts, crls;
    const char *user;
    const char *passwordFile;
    const char *appUri;
    const char *appName;
    long pollSeconds;
    bool renew;
    bool keyFromGds;
    const char *args[MAX_NODES]; /* NODEID... or TEXT */
    size_t argsSize;
} Options;

static void
usage(FILE *f) {
    fprintf(f,
            "usage: sdk_client pull --gds URL --pki DIR --trust FILE... [--crl FILE]...\n"
            "                       [--user NAME --password-file FILE] [--app-uri URI]\n"
            "                       [--app-name NAME] [--poll-seconds N] [--renew] [--key-from-gds]\n"
            "       sdk_client read --pki DIR --url URL [--app-uri URI]\n"
            "                       [--user NAME --password-file FILE] NODEID...\n"
            "       sdk_client call --pki DIR --url URL [--app-uri URI]\n"
            "                       [--user NAME --password-file FILE] TEXT\n"
            "       sdk_client endpoints --url URL\n");
}

static bool
within(const char *s, size_t max) {
    size_t n = strlen(s);
    return n > 0 && n <= max;
}

static bool
add_to(const char **list, size_t *n, size_t max, const char *value) {
    if(*n >= max)
        return false;
    list[(*n)++] = value;
    return true;
}

/* An option with its value */
static bool
take_option(Options *o, bool pull, const char *a, const char *v) {
    if(strcmp(a, pull ? "--gds" : "--url") == 0) {
        o->gds = v;
        return within(v, MAX_URI);
    }
    if(strcmp(a, "--pki") == 0) {
        o->pki = v;
        return within(v, MAX_DIR);
    }
    if(strcmp(a, "--app-uri") == 0) {
        o->appUri = v; /* a comma would start another name in the certificate */
        return within(v, MAX_URI) && !strchr(v, ',');
    }
    if(strcmp(a, "--user") == 0) {
        o->user = v;
        return within(v, MAX_NAME);
    }
    if(strcmp(a, "--password-file") == 0) {
        o->passwordFile = v;
        return true;
    }
    if(!pull)
        return false;
    if(strcmp(a, "--trust") == 0)
        return add_to(o->trust, &o->trusts, MAX_LIST, v);
    if(strcmp(a, "--crl") == 0)
        return add_to(o->crl, &o->crls, MAX_LIST, v);
    if(strcmp(a, "--app-name") == 0) {
        o->appName = v;
        return within(v, MAX_NAME);
    }
    if(strcmp(a, "--poll-seconds") != 0)
        return false;
    char *end = NULL;
    o->pollSeconds = strtol(v, &end, 10);
    return end != v && *end == '\0' && o->pollSeconds >= 0 && o->pollSeconds <= 600;
}

/* What follows the command */
static bool
take_arguments(Options *o, int argc, char **argv) {
    bool pull = strcmp(o->command, "pull") == 0;
    bool call = strcmp(o->command, "call") == 0;
    for(int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if(pull && strcmp(a, "--renew") == 0) {
            o->renew = true;
        } else if(pull && strcmp(a, "--key-from-gds") == 0) {
            o->keyFromGds = true;
        } else if(strncmp(a, "--", 2) == 0) {
            if(i + 1 >= argc || !take_option(o, pull, a, argv[i + 1]))
                return false;
            i++;
        } else if(pull || (call && strlen(a) > MAX_TEXT) ||
                  !add_to(o->args, &o->argsSize, call ? 1 : MAX_NODES, a)) {
            return false;
        }
    }
    return true;
}

/* What each command needs */
static bool
complete(const Options *o) {
    if(!o->gds || !o->user != !o->passwordFile)
        return false;
    if(strcmp(o->command, "endpoints") == 0)
        return !o->pki && !o->user && o->argsSize == 0;
    if(!o->pki)
        return false;
    return strcmp(o->command, "pull") == 0 ? o->trusts > 0 : o->argsSize > 0;
}

static bool
is_command(const char *c) {
    return strcmp(c, "pull") == 0 || strcmp(c, "read") == 0 || strcmp(c, "call") == 0 ||
           strcmp(c, "endpoints") == 0;
}

/* -1: go on, else the exit status */
static int
parse(int argc, char **argv, Options *o) {
    for(int i = 1; i < argc; i++) {
        if(strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return EXIT_DONE;
        }
    }
    if(argc >= 2 && is_command(argv[1])) {
        o->command = argv[1];
        if(take_arguments(o, argc, argv) && complete(o))
            return -1;
    }
    usage(stderr);
    return EXIT_USAGE;
}

static int
failed(const char *step, UA_StatusCode sc) {
    fprintf(stderr, "sdk_client: %s: %s\n", step, UA_StatusCode_name(sc));
    return EXIT_FAILED;
}

/*********/
/* Files */
/*********/

static bool
path_of(char *out, const char *dir, const char *name) {
    int n = snprintf(out, MAX_PATH, "%s/%s", dir, name);
    return n > 0 && n < MAX_PATH;
}

static bool
exists(const char *dir, const char *name) {
    char path[MAX_PATH];
    struct stat st;
    return path_of(path, dir, name) && stat(path, &st) == 0;
}

/* BadNotFound: there is no such file */
static UA_StatusCode
read_path(const char *path, size_t max, UA_ByteString *out) {
    UA_ByteString_init(out);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if(fd < 0)
        return errno == ENOENT ? UA_STATUSCODE_BADNOTFOUND : UA_STATUSCODE_BADUSERACCESSDENIED;
    struct stat st;
    UA_StatusCode res = UA_STATUSCODE_BADDECODINGERROR;
    if(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && (size_t)st.st_size <= max)
        res = UA_ByteString_allocBuffer(out, (size_t)st.st_size);
    for(size_t done = 0; res == UA_STATUSCODE_GOOD && done < out->length;) {
        ssize_t n = read(fd, out->data + done, out->length - done);
        if(n > 0)
            done += (size_t)n;
        else if(n == 0 || errno != EINTR)
            res = UA_STATUSCODE_BADDECODINGERROR;
    }
    if(close(fd) != 0 && res == UA_STATUSCODE_GOOD)
        res = UA_STATUSCODE_BADINTERNALERROR;
    if(res != UA_STATUSCODE_GOOD) {
        UA_ByteString_memZero(out);
        UA_ByteString_clear(out);
    }
    return res;
}

static UA_StatusCode
read_in(const char *dir, const char *name, size_t max, UA_ByteString *out) {
    char path[MAX_PATH];
    UA_ByteString_init(out);
    if(!path_of(path, dir, name))
        return UA_STATUSCODE_BADINTERNALERROR;
    return read_path(path, max, out);
}

/* Complete or not there at all */
static UA_StatusCode
write_in(const char *dir, const char *name, const void *data, size_t length) {
    char path[MAX_PATH], tmp[MAX_PATH];
    if(!path_of(path, dir, name))
        return UA_STATUSCODE_BADINTERNALERROR;
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if(n <= 0 || n >= (int)sizeof(tmp))
        return UA_STATUSCODE_BADINTERNALERROR;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if(fd < 0)
        return UA_STATUSCODE_BADINTERNALERROR;
    const char *p = (const char *)data;
    bool ok = true;
    for(size_t done = 0; ok && done < length;) {
        ssize_t w = write(fd, p + done, length - done);
        if(w > 0)
            done += (size_t)w;
        else if(w == 0 || errno != EINTR)
            ok = false;
    }
    ok = ok && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    return ok && rename(tmp, path) == 0 ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINTERNALERROR;
}

static UA_StatusCode
remove_in(const char *dir, const char *name) {
    char path[MAX_PATH];
    if(!path_of(path, dir, name) || (unlink(path) != 0 && errno != ENOENT))
        return UA_STATUSCODE_BADINTERNALERROR;
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
rename_in(const char *dir, const char *from, const char *to) {
    char a[MAX_PATH], b[MAX_PATH];
    if(!path_of(a, dir, from) || !path_of(b, dir, to) || rename(a, b) != 0)
        return UA_STATUSCODE_BADINTERNALERROR;
    return UA_STATUSCODE_GOOD;
}

#define CERT "own/cert.der"
#define CERT_NEW "own/cert.der.new"
#define KEY "own/private/key.der"
#define KEY_NEW "own/private/key.der.new"

/* One run at a time: the lock lasts as long as the process */
static int
lock_directory(const char *pki) {
    static const char *const sub[] = {"", "/own", "/own/private", "/gds"};
    for(size_t i = 0; i < sizeof(sub) / sizeof(sub[0]); i++) {
        char path[MAX_PATH];
        int n = snprintf(path, sizeof(path), "%s%s", pki, sub[i]);
        if(n <= 0 || n >= (int)sizeof(path) || (mkdir(path, 0700) != 0 && errno != EEXIST))
            return failed("make the directories", UA_STATUSCODE_BADINTERNALERROR);
    }
    char path[MAX_PATH];
    int fd = path_of(path, pki, "gds/lock") ? open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600) : -1;
    if(fd < 0)
        return failed("lock the directory", UA_STATUSCODE_BADINTERNALERROR);
    struct flock lock;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    if(fcntl(fd, F_SETLK, &lock) != 0) {
        if(errno != EACCES && errno != EAGAIN)
            return failed("lock the directory", UA_STATUSCODE_BADINTERNALERROR);
        fprintf(stderr, "sdk_client: another run uses this directory\n");
        return EXIT_USAGE;
    }
    return -1;
}

static bool
pairs(const UA_ByteString *cert, const UA_ByteString *key) {
    return cert->length > 0 && key->length > 0 &&
           UA_CertificateUtils_checkKeyPair(cert, key) == UA_STATUSCODE_GOOD;
}

/* An install that was cut off: cert.der.new is complete, and so is the key
 * that belongs to it. Finish it, or drop what does not fit. */
static UA_StatusCode
finish_install(const char *pki) {
    if(!exists(pki, CERT_NEW))
        return UA_STATUSCODE_GOOD;
    UA_ByteString cert, fresh, old;
    (void)read_in(pki, CERT_NEW, MAX_PEM, &cert);
    (void)read_in(pki, KEY_NEW, MAX_PEM, &fresh);
    (void)read_in(pki, KEY, MAX_PEM, &old);
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    if(pairs(&cert, &fresh)) {
        res = rename_in(pki, KEY_NEW, KEY);
        if(res == UA_STATUSCODE_GOOD)
            res = rename_in(pki, CERT_NEW, CERT);
    } else {
        if(pairs(&cert, &old))
            res = rename_in(pki, CERT_NEW, CERT);
        else
            res = remove_in(pki, CERT_NEW);
        if(res == UA_STATUSCODE_GOOD)
            res = remove_in(pki, KEY_NEW);
    }
    UA_ByteString_clear(&cert);
    UA_ByteString_memZero(&fresh);
    UA_ByteString_clear(&fresh);
    UA_ByteString_memZero(&old);
    UA_ByteString_clear(&old);
    return res;
}

/****************/
/* Certificates */
/****************/

static UA_StatusCode
thumbprint_of(UA_ByteString *cert, char hex[41]) {
    UA_String t = {40, (UA_Byte *)hex};
    hex[40] = '\0';
    return UA_CertificateUtils_getThumbprint(cert, &t);
}

/* Self-signed: issuer and subject are the same name */
static bool
self_signed(const UA_ByteString *cert) {
    const unsigned char *p = cert->data;
    X509 *x = d2i_X509(NULL, &p, (long)cert->length);
    if(!x)
        return false;
    bool same = X509_NAME_cmp(X509_get_issuer_name(x), X509_get_subject_name(x)) == 0;
    X509_free(x);
    return same;
}

typedef struct {
    UA_ByteString cert;
    UA_ByteString key;
} Pair;

static void
clear_pair(Pair *p) {
    UA_ByteString_clear(&p->cert);
    UA_ByteString_memZero(&p->key);
    UA_ByteString_clear(&p->key);
}

static UA_StatusCode
load_pair(const char *pki, Pair *p) {
    UA_ByteString_init(&p->key);
    UA_StatusCode res = read_in(pki, CERT, MAX_PEM, &p->cert);
    if(res == UA_STATUSCODE_GOOD)
        res = read_in(pki, KEY, MAX_PEM, &p->key);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_CertificateUtils_checkKeyPair(&p->cert, &p->key);
    if(res != UA_STATUSCODE_GOOD)
        clear_pair(p);
    return res;
}

/* A self-signed pair of the first run: a Client needs no host name */
static UA_StatusCode
create_pair(const char *pki, const char *appUri, const char *appName) {
    char cn[MAX_NAME + 4], alt[MAX_URI + 5];
    int a = snprintf(cn, sizeof(cn), "CN=%s", appName);
    int b = snprintf(alt, sizeof(alt), "URI:%s", appUri);
    if(a <= 0 || a >= (int)sizeof(cn) || b <= 0 || b >= (int)sizeof(alt))
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_String subject[2] = {UA_STRING(cn), UA_STRING("O=sdk-apps")};
    UA_String names[1] = {UA_STRING(alt)};
    UA_KeyValueMap *params = UA_KeyValueMap_new();
    if(!params)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_UInt16 bits = 2048; /* the parameter is ignored in any other type */
    UA_StatusCode res = UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "key-size-bits"),
                                                 &bits, &UA_TYPES[UA_TYPES_UINT16]);
    Pair p = {UA_BYTESTRING_NULL, UA_BYTESTRING_NULL};
    if(res == UA_STATUSCODE_GOOD)
        res = UA_CreateCertificate(UA_Log_Stdout, subject, 2, names, 1, UA_CERTIFICATEFORMAT_DER,
                                   params, &p.key, &p.cert);
    if(res == UA_STATUSCODE_GOOD)
        res = write_in(pki, KEY, p.key.data, p.key.length);
    if(res == UA_STATUSCODE_GOOD)
        res = write_in(pki, CERT, p.cert.data, p.cert.length);
    UA_KeyValueMap_delete(params);
    clear_pair(&p);
    return res;
}

/**********/
/* Client */
/**********/

static UA_StatusCode
set_application_uri(UA_ClientConfig *cc, const char *uri) {
    UA_String_clear(&cc->clientDescription.applicationUri);
    cc->clientDescription.applicationUri = UA_STRING_ALLOC(uri);
    cc->timeout = TIMEOUT_MS;
    cc->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    return cc->clientDescription.applicationUri.data ? UA_STATUSCODE_GOOD
                                                     : UA_STATUSCODE_BADOUTOFMEMORY;
}

/* The first line of the password file */
static UA_StatusCode
connect_user(UA_Client *client, const char *url, const char *user, const char *passwordFile) {
    UA_ByteString file;
    UA_StatusCode res = read_path(passwordFile, MAX_FILE, &file);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    char password[MAX_PASSWORD + 1];
    size_t n = 0;
    while(n < file.length && n < MAX_PASSWORD && file.data[n] != '\n' && file.data[n] != '\r') {
        password[n] = (char)file.data[n];
        n++;
    }
    password[n] = '\0';
    bool whole = n == file.length || file.data[n] == '\n' || file.data[n] == '\r';
    UA_ByteString_memZero(&file);
    UA_ByteString_clear(&file);
    res = whole && n > 0 ? UA_Client_connectUsername(client, url, user, password)
                         : UA_STATUSCODE_BADDECODINGERROR;
    UA_ByteString secret = {sizeof(password), (UA_Byte *)password};
    UA_ByteString_memZero(&secret);
    return res;
}

/*******/
/* GDS */
/*******/

typedef struct {
    UA_Client *client;
    UA_UInt16 ns;
    UA_DataType record; /* the SDK's type, with this server's namespace */
    UA_DataTypeArray types;
} Gds;

/* The second output is the private key in a FinishRequest answer, and wiped
 * here; no other Method has one */
static void
free_outputs(UA_Variant *out, size_t n) {
    if(n > 1 && UA_Variant_hasScalarType(&out[1], &UA_TYPES[UA_TYPES_BYTESTRING]))
        UA_ByteString_memZero((UA_ByteString *)out[1].data);
    UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
}

/* A Method of the Directory. NULL in *out unless Good with nout outputs. */
static UA_StatusCode
gds_call(Gds *g, UA_UInt32 method, size_t nin, const UA_Variant *in, size_t nout,
         UA_Variant **out) {
    size_t size = 0;
    *out = NULL;
    UA_StatusCode res = UA_Client_call(g->client, UA_NODEID_NUMERIC(g->ns, UA_GDSID_DIRECTORY),
                                       UA_NODEID_NUMERIC(g->ns, method), nin, in, &size, out);
    if(res == UA_STATUSCODE_GOOD && size != nout)
        res = UA_STATUSCODE_BADUNKNOWNRESPONSE;
    if(res != UA_STATUSCODE_GOOD) {
        free_outputs(*out, size);
        *out = NULL;
    }
    return res;
}

/* The one scalar output of a Method, moved into dst */
static UA_StatusCode
gds_scalar(Gds *g, UA_UInt32 method, size_t nin, const UA_Variant *in, const UA_DataType *type,
           void *dst) {
    UA_Variant *out;
    UA_StatusCode res = gds_call(g, method, nin, in, 1, &out);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = UA_Variant_hasScalarType(&out[0], type) ? UA_copy(out[0].data, dst, type)
                                                  : UA_STATUSCODE_BADTYPEMISMATCH;
    free_outputs(out, 1);
    return res;
}

static UA_StatusCode
print_id(const char *what, const UA_NodeId *id) {
    UA_String text = UA_STRING_NULL;
    UA_StatusCode res = UA_NodeId_print(id, &text);
    if(res == UA_STATUSCODE_GOOD)
        printf("sdk_client: %s %.*s\n", what, (int)text.length, text.data);
    UA_String_clear(&text);
    return res;
}

/* The record of this ApplicationUri, made when there is none (§6.4) */
static UA_StatusCode
find_or_register(Gds *g, const Options *o, UA_NodeId *appId) {
    UA_String uri = UA_STRING((char *)(uintptr_t)o->appUri);
    UA_Variant in;
    UA_Variant_setScalar(&in, &uri, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant *out;
    UA_StatusCode res = gds_call(g, UA_GDSID_DIRECTORY_FINDAPPLICATIONS, 1, &in, 1, &out);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    /* one ExtensionObject per record, decoded with g->record */
    const UA_ExtensionObject *records = NULL;
    size_t found = 0;
    if(out[0].type == &UA_TYPES[UA_TYPES_EXTENSIONOBJECT] && !UA_Variant_isScalar(&out[0])) {
        records = (const UA_ExtensionObject *)out[0].data;
        found = out[0].arrayLength;
    } else if(out[0].type == &g->record && !UA_Variant_isScalar(&out[0])) {
        found = out[0].arrayLength;
    } else if(!UA_Variant_isEmpty(&out[0])) {
        res = UA_STATUSCODE_BADTYPEMISMATCH;
    }
    if(res == UA_STATUSCODE_GOOD && found > 1)
        res = UA_STATUSCODE_BADTOOMANYMATCHES;
    if(res == UA_STATUSCODE_GOOD && found == 1) {
        const UA_ApplicationRecordDataType *record = NULL;
        if(!records)
            record = (const UA_ApplicationRecordDataType *)out[0].data;
        else if((records[0].encoding == UA_EXTENSIONOBJECT_DECODED ||
                 records[0].encoding == UA_EXTENSIONOBJECT_DECODED_NODELETE) &&
                records[0].content.decoded.type == &g->record)
            record = (const UA_ApplicationRecordDataType *)records[0].content.decoded.data;
        res = record ? UA_NodeId_copy(&record->applicationId, appId)
                     : UA_STATUSCODE_BADTYPEMISMATCH;
        if(res == UA_STATUSCODE_GOOD)
            res = print_id("already registered", appId);
    }
    free_outputs(out, 1);
    if(res != UA_STATUSCODE_GOOD || found == 1)
        return res;

    UA_ApplicationRecordDataType record;
    memset(&record, 0, sizeof(record));
    record.applicationUri = uri;
    record.applicationType = UA_APPLICATIONTYPE_CLIENT;
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", (char *)(uintptr_t)o->appName);
    record.applicationNames = &name;
    record.applicationNamesSize = 1;
    UA_Variant_setScalar(&in, &record, &g->record);
    res = gds_scalar(g, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, &UA_TYPES[UA_TYPES_NODEID],
                     appId);
    if(res == UA_STATUSCODE_GOOD)
        res = print_id("registered", appId);
    return res;
}

/* A request that waits in the GDS: gds/request holds its RequestId, whose key
 * the certificate will have, and the certificate that made it */
typedef struct {
    UA_NodeId id;
    char kind[8]; /* own-key, new-key or gds-key */
    char maker[41];
} Request;

static UA_StatusCode
save_request(const char *pki, const Request *r) {
    UA_String text = UA_STRING_NULL;
    UA_StatusCode res = UA_NodeId_print(&r->id, &text);
    char file[512];
    if(res == UA_STATUSCODE_GOOD) {
        int n = snprintf(file, sizeof(file), "%.*s\n%s\n%s\n", (int)text.length, text.data,
                         r->kind, r->maker);
        res = n > 0 && n < (int)sizeof(file) ? write_in(pki, "gds/request", file, (size_t)n)
                                             : UA_STATUSCODE_BADINTERNALERROR;
    }
    UA_String_clear(&text);
    return res;
}

static UA_StatusCode
load_request(const char *pki, Request *r) {
    UA_ByteString file;
    UA_NodeId_init(&r->id);
    UA_StatusCode res = read_in(pki, "gds/request", 512, &file);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    const UA_Byte *line[3];
    size_t length[3];
    size_t at = 0;
    for(size_t i = 0; i < 3 && res == UA_STATUSCODE_GOOD; i++) {
        size_t end = at;
        while(end < file.length && file.data[end] != '\n')
            end++;
        if(end >= file.length || end == at) {
            res = UA_STATUSCODE_BADDECODINGERROR;
        } else {
            line[i] = file.data + at;
            length[i] = end - at;
            at = end + 1;
        }
    }
    if(res == UA_STATUSCODE_GOOD && (length[1] != 7 || length[2] != 40))
        res = UA_STATUSCODE_BADDECODINGERROR;
    if(res == UA_STATUSCODE_GOOD) {
        memcpy(r->kind, line[1], 7);
        r->kind[7] = '\0';
        memcpy(r->maker, line[2], 40);
        r->maker[40] = '\0';
        UA_String id = {length[0], (UA_Byte *)(uintptr_t)line[0]};
        res = UA_NodeId_parse(&r->id, id);
    }
    UA_ByteString_clear(&file);
    return res;
}

/* A request made by another certificate than the present one: either it was
 * installed and only the bookkeeping was lost, or it is of no use now */
static UA_StatusCode
settle_request(const char *pki, const Request *r, const Pair *own, bool *installed) {
    UA_ByteString fresh;
    *installed = true;
    if(strcmp(r->kind, "own-key") != 0) {
        UA_StatusCode res = read_in(pki, KEY_NEW, MAX_PEM, &fresh);
        if(res == UA_STATUSCODE_GOOD)
            *installed = pairs(&own->cert, &fresh);
        UA_ByteString_memZero(&fresh);
        UA_ByteString_clear(&fresh);
    }
    UA_StatusCode res = remove_in(pki, "gds/request");
    if(!*installed) {
        if(res == UA_STATUSCODE_GOOD)
            res = remove_in(pki, KEY_NEW);
        printf("sdk_client: a request of an earlier certificate was dropped\n");
    }
    return res;
}

/* §7.9.3 StartSigningRequest with a CSR of the SDK, or §7.9.4
 * StartNewKeyPairRequest */
static UA_StatusCode
start_request(Gds *g, const Options *o, const UA_NodeId *appId, bool renewal, Request *r) {
    UA_NodeId null = UA_NODEID_NULL;
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);

    if(o->keyFromGds) {
        /* no subject, no domain names, no password */
        UA_String subject = UA_STRING_NULL, password = UA_STRING_NULL, format = UA_STRING("PEM");
        UA_Variant_setScalar(&in[3], &subject, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setArray(&in[4], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[5], &format, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[6], &password, &UA_TYPES[UA_TYPES_STRING]);
        memcpy(r->kind, "gds-key", 8);
        return gds_scalar(g, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, 7, in,
                          &UA_TYPES[UA_TYPES_NODEID], &r->id);
    }

    UA_ClientConfig *cc = UA_Client_getConfig(g->client);
    UA_String policyUri = UA_STRING(BASIC256SHA256);
    UA_SecurityPolicy *policy = NULL;
    for(size_t i = 0; i < cc->securityPoliciesSize; i++) {
        if(UA_String_equal(&cc->securityPolicies[i].policyUri, &policyUri))
            policy = &cc->securityPolicies[i];
    }
    if(!policy || !policy->createSigningRequest)
        return UA_STATUSCODE_BADSECURITYPOLICYREJECTED;

    /* a renewal gets a new key (§7.6); the function fills an empty string */
    UA_ByteString csr = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_StatusCode res = policy->createSigningRequest(policy, NULL, NULL, NULL, &csr,
                                                     renewal ? &key : NULL);
    if(res == UA_STATUSCODE_GOOD && renewal)
        res = write_in(o->pki, KEY_NEW, key.data, key.length);
    UA_ByteString_memZero(&key);
    UA_ByteString_clear(&key);
    if(res == UA_STATUSCODE_GOOD) {
        UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
        memcpy(r->kind, renewal ? "new-key" : "own-key", 8);
        res = gds_scalar(g, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in,
                         &UA_TYPES[UA_TYPES_NODEID], &r->id);
    }
    UA_ByteString_clear(&csr);
    return res;
}

/* §7.9.5 FinishRequest. Good: answer holds certificate, key and issuers. */
static UA_StatusCode
finish_request(Gds *g, const Options *o, const UA_NodeId *appId, const Request *r,
               UA_Variant **answer) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)&r->id, &UA_TYPES[UA_TYPES_NODEID]);
    UA_DateTime end = UA_DateTime_nowMonotonic() + o->pollSeconds * UA_DATETIME_SEC;
    UA_StatusCode res;
    for(;;) {
        res = gds_call(g, UA_GDSID_DIRECTORY_FINISHREQUEST, 2, in, 3, answer);
        if(res != UA_STATUSCODE_BADNOTHINGTODO || UA_DateTime_nowMonotonic() >= end)
            break;
        /* wait 2 s with the channel served */
        UA_DateTime next = UA_DateTime_nowMonotonic() + 2 * UA_DATETIME_SEC;
        while(res == UA_STATUSCODE_BADNOTHINGTODO && UA_DateTime_nowMonotonic() < next) {
            UA_StatusCode it = UA_Client_run_iterate(g->client, 100);
            if(it != UA_STATUSCODE_GOOD)
                res = it;
        }
        if(res != UA_STATUSCODE_BADNOTHINGTODO)
            break;
    }
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_Variant *a = *answer;
    bool ok = UA_Variant_hasScalarType(&a[0], &UA_TYPES[UA_TYPES_BYTESTRING]) &&
              ((const UA_ByteString *)a[0].data)->length > 0 &&
              ((const UA_ByteString *)a[0].data)->length <= MAX_PEM &&
              (UA_Variant_isEmpty(&a[1]) ||
               (UA_Variant_hasScalarType(&a[1], &UA_TYPES[UA_TYPES_BYTESTRING]) &&
                ((const UA_ByteString *)a[1].data)->length <= MAX_PEM)) &&
              (UA_Variant_isEmpty(&a[2]) ||
               (a[2].type == &UA_TYPES[UA_TYPES_BYTESTRING] && !UA_Variant_isScalar(&a[2]) &&
                a[2].arrayLength <= MAX_ISSUERS));
    if(!ok) {
        free_outputs(a, 3);
        *answer = NULL;
        return UA_STATUSCODE_BADTYPEMISMATCH;
    }
    return UA_STATUSCODE_GOOD;
}

/* LastUpdateTime of the TrustList Object */
static UA_StatusCode
last_update(Gds *g, const UA_NodeId *trustList, UA_DateTime *when) {
    UA_RelativePathElement element;
    UA_RelativePathElement_init(&element);
    element.referenceTypeId = UA_NS0ID(HASPROPERTY);
    element.includeSubtypes = true;
    element.targetName = UA_QUALIFIEDNAME(0, "LastUpdateTime");
    UA_BrowsePath path;
    UA_BrowsePath_init(&path);
    path.startingNode = *trustList;
    path.relativePath.elements = &element;
    path.relativePath.elementsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsRequest request;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&request);
    request.browsePaths = &path;
    request.browsePathsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsResponse response =
        UA_Client_Service_translateBrowsePathsToNodeIds(g->client, request);
    UA_StatusCode res = response.responseHeader.serviceResult;
    if(res == UA_STATUSCODE_GOOD && response.resultsSize != 1)
        res = UA_STATUSCODE_BADUNKNOWNRESPONSE;
    if(res == UA_STATUSCODE_GOOD)
        res = response.results[0].statusCode;
    if(res == UA_STATUSCODE_GOOD && response.results[0].targetsSize < 1)
        res = UA_STATUSCODE_BADNOTFOUND;
    if(res == UA_STATUSCODE_GOOD) {
        UA_Variant value;
        UA_Variant_init(&value);
        res = UA_Client_readValueAttribute(g->client,
                                           response.results[0].targets[0].targetId.nodeId, &value);
        if(res == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&value, &UA_TYPES[UA_TYPES_DATETIME]))
            *when = *(const UA_DateTime *)value.data;
        else if(res == UA_STATUSCODE_GOOD)
            res = UA_STATUSCODE_BADTYPEMISMATCH;
        UA_Variant_clear(&value);
    }
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&response);
    return res;
}

/* A Method of the TrustList Object, by the id it has in FileType
 * (OPC 10000-4 §5.12.2) */
static UA_StatusCode
file_call(Gds *g, const UA_NodeId *file, UA_UInt32 method, size_t nin, const UA_Variant *in,
          const UA_DataType *type, void *dst) {
    size_t size = 0;
    UA_Variant *out = NULL;
    UA_StatusCode res = UA_Client_call(g->client, *file, UA_NODEID_NUMERIC(0, method), nin, in,
                                       &size, &out);
    if(res == UA_STATUSCODE_GOOD && size != (type ? 1 : 0))
        res = UA_STATUSCODE_BADUNKNOWNRESPONSE;
    if(res == UA_STATUSCODE_GOOD && type)
        res = UA_Variant_hasScalarType(&out[0], type) ? UA_copy(out[0].data, dst, type)
                                                      : UA_STATUSCODE_BADTYPEMISMATCH;
    UA_Array_delete(out, size, &UA_TYPES[UA_TYPES_VARIANT]);
    return res;
}

static UA_StatusCode
download(Gds *g, const UA_NodeId *file, UA_TrustListDataType *list) {
    UA_Byte mode = 1; /* Read */
    UA_UInt32 handle = 0;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &mode, &UA_TYPES[UA_TYPES_BYTE]);
    UA_StatusCode res = file_call(g, file, UA_NS0ID_FILETYPE_OPEN, 1, in,
                                  &UA_TYPES[UA_TYPES_UINT32], &handle);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_ByteString all = UA_BYTESTRING_NULL;
    UA_Byte *buffer = (UA_Byte *)UA_malloc(MAX_FILE);
    if(!buffer)
        res = UA_STATUSCODE_BADOUTOFMEMORY;
    size_t total = 0;
    bool end = false;
    UA_Int32 want = 4096;
    UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], &want, &UA_TYPES[UA_TYPES_INT32]);
    for(size_t i = 0; i < MAX_READS && res == UA_STATUSCODE_GOOD && !end; i++) {
        UA_ByteString part = UA_BYTESTRING_NULL;
        res = file_call(g, file, UA_NS0ID_FILETYPE_READ, 2, in, &UA_TYPES[UA_TYPES_BYTESTRING],
                        &part);
        if(res == UA_STATUSCODE_GOOD && part.length == 0)
            end = true;
        else if(res == UA_STATUSCODE_GOOD && part.length > MAX_FILE - total)
            res = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
        else if(res == UA_STATUSCODE_GOOD) {
            memcpy(buffer + total, part.data, part.length);
            total += part.length;
        }
        UA_ByteString_clear(&part);
    }
    if(res == UA_STATUSCODE_GOOD && !end)
        res = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
    UA_StatusCode closed = file_call(g, file, UA_NS0ID_FILETYPE_CLOSE, 1, in, NULL, NULL);
    if(res == UA_STATUSCODE_GOOD)
        res = closed;
    if(res == UA_STATUSCODE_GOOD) {
        all.data = buffer;
        all.length = total;
        res = UA_decodeBinary(&all, list, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], NULL);
    }
    UA_free(buffer);
    if(res == UA_STATUSCODE_GOOD &&
       (list->trustedCertificatesSize > MAX_TRUSTED || list->trustedCrlsSize > MAX_TRUSTED ||
        list->issuerCertificatesSize > MAX_TRUSTED || list->issuerCrlsSize > MAX_TRUSTED)) {
        UA_TrustListDataType_clear(list);
        res = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
    }
    return res;
}

/***********/
/* Install */
/***********/

/* What the pull brought: a certificate when there is one, and the list */
typedef struct {
    Pair pair;     /* empty: the certificate stays */
    bool newKey;   /* pair.key replaces the present key */
    UA_TrustListDataType list;
    bool hasList;  /* false: unchanged since the last download */
    UA_DateTime updated;
} Pulled;

static void
clear_pulled(Pulled *p) {
    clear_pair(&p->pair);
    UA_TrustListDataType_clear(&p->list);
}

/* A new certificate has to fit its key, this application and the new list */
static UA_StatusCode
check_certificate(const Options *o, Pulled *p) {
    UA_StatusCode res = UA_CertificateUtils_checkKeyPair(&p->pair.cert, &p->pair.key);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_String uri = UA_STRING((char *)(uintptr_t)o->appUri);
    res = UA_CertificateUtils_verifyApplicationUri(&p->pair.cert, &uri);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_CertificateGroup memory;
    memset(&memory, 0, sizeof(memory));
    UA_NodeId group = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    res = UA_CertificateGroup_Memorystore(&memory, &group, &p->list, UA_Log_Stdout, NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = memory.verifyCertificate(&memory, &p->pair.cert);
    memory.clear(&memory);
    return res;
}

static UA_StatusCode
store_list(const char *pki, const UA_TrustListDataType *list) {
    UA_CertificateGroup store;
    memset(&store, 0, sizeof(store));
    UA_NodeId group = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_StatusCode res = UA_CertificateGroup_Filestore(
        &store, &group, UA_STRING((char *)(uintptr_t)pki), UA_Log_Stdout, NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = store.setTrustList(&store, list);
    store.clear(&store);
    return res;
}

/* Both files complete, then the key, then the certificate: finish_install()
 * can end what is cut off here */
static UA_StatusCode
store_pair(const char *pki, const Pulled *p) {
    UA_StatusCode res = remove_in(pki, CERT_NEW);
    if(res == UA_STATUSCODE_GOOD)
        res = p->newKey ? write_in(pki, KEY_NEW, p->pair.key.data, p->pair.key.length)
                        : remove_in(pki, KEY_NEW);
    if(res == UA_STATUSCODE_GOOD)
        res = write_in(pki, CERT_NEW, p->pair.cert.data, p->pair.cert.length);
    if(res == UA_STATUSCODE_GOOD && p->newKey)
        res = rename_in(pki, KEY_NEW, KEY);
    if(res == UA_STATUSCODE_GOOD)
        res = rename_in(pki, CERT_NEW, CERT);
    return res;
}

/* Table 21: list, certificate and key are kept together. The request goes
 * last, so that a run that is cut off can be repeated. */
static UA_StatusCode
install(const Options *o, Pulled *p) {
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    if(p->hasList)
        res = store_list(o->pki, &p->list);
    if(res == UA_STATUSCODE_GOOD && p->pair.cert.length > 0)
        res = store_pair(o->pki, p);
    if(res == UA_STATUSCODE_GOOD && p->hasList) {
        char text[32];
        int n = snprintf(text, sizeof(text), "%" PRId64 "\n", (int64_t)p->updated);
        res = n > 0 && n < (int)sizeof(text)
                  ? write_in(o->pki, "gds/trustlist.time", text, (size_t)n)
                  : UA_STATUSCODE_BADINTERNALERROR;
    }
    if(res == UA_STATUSCODE_GOOD && p->pair.cert.length > 0)
        res = remove_in(o->pki, "gds/request");
    if(res != UA_STATUSCODE_GOOD)
        return res;
    if(p->pair.cert.length > 0) {
        char hex[41];
        res = thumbprint_of(&p->pair.cert, hex);
        if(res != UA_STATUSCODE_GOOD)
            return res;
        printf("sdk_client: certificate installed %s\n", hex);
    }
    if(p->hasList)
        printf("sdk_client: trust list installed: %zu certificates, %zu CRLs\n",
               p->list.trustedCertificatesSize + p->list.issuerCertificatesSize,
               p->list.trustedCrlsSize + p->list.issuerCrlsSize);
    return UA_STATUSCODE_GOOD;
}

/********/
/* Pull */
/********/

static bool
same_as_stored(const char *pki, UA_DateTime updated) {
    UA_ByteString file;
    if(read_in(pki, "gds/trustlist.time", 32, &file) != UA_STATUSCODE_GOOD)
        return false;
    char text[32];
    int n = snprintf(text, sizeof(text), "%" PRId64 "\n", (int64_t)updated);
    bool same = n > 0 && (size_t)n == file.length && memcmp(text, file.data, file.length) == 0;
    UA_ByteString_clear(&file);
    return same;
}

/* The certificate and key of a finished request */
static UA_StatusCode
take_certificate(const Options *o, const Request *r, const Pair *own, UA_Variant *answer,
                 Pulled *p) {
    UA_StatusCode res = UA_ByteString_copy((const UA_ByteString *)answer[0].data, &p->pair.cert);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    p->newKey = strcmp(r->kind, "own-key") != 0;
    if(strcmp(r->kind, "own-key") == 0)
        return UA_ByteString_copy(&own->key, &p->pair.key);
    if(strcmp(r->kind, "new-key") == 0)
        return read_in(o->pki, KEY_NEW, MAX_PEM, &p->pair.key);
    if(!UA_Variant_hasScalarType(&answer[1], &UA_TYPES[UA_TYPES_BYTESTRING]))
        return UA_STATUSCODE_BADTYPEMISMATCH;
    return UA_CertificateUtils_decryptPrivateKey(*(const UA_ByteString *)answer[1].data,
                                                 UA_BYTESTRING_NULL, &p->pair.key);
}

/* Where an earlier run left off: *waiting when its request is still ours to
 * finish, *installed when its certificate is in place already */
static UA_StatusCode
earlier_request(const Options *o, const Pair *own, Request *r, bool *waiting, bool *installed) {
    *waiting = *installed = false;
    UA_StatusCode res = load_request(o->pki, r);
    if(res == UA_STATUSCODE_BADNOTFOUND)
        return UA_STATUSCODE_GOOD;
    char maker[41];
    if(res == UA_STATUSCODE_GOOD)
        res = thumbprint_of((UA_ByteString *)(uintptr_t)&own->cert, maker);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    if(strcmp(maker, r->maker) == 0) {
        *waiting = true;
        return UA_STATUSCODE_GOOD;
    }
    res = settle_request(o->pki, r, own, installed);
    UA_NodeId_clear(&r->id);
    return res;
}

/* GetCertificateStatus, and a request when one is due or asked for */
static int
new_request(Gds *g, const Options *o, const Pair *own, const UA_NodeId *appId, Request *r,
            bool *waiting) {
    UA_NodeId null = UA_NODEID_NULL;
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Boolean required = false;
    UA_StatusCode res = gds_scalar(g, UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, 3, in,
                                   &UA_TYPES[UA_TYPES_BOOLEAN], &required);
    if(res != UA_STATUSCODE_GOOD)
        return failed("GetCertificateStatus", res);
    printf("sdk_client: updateRequired = %s\n", required ? "true" : "false");
    /* With a self-signed certificate this client has none of the GDS, whatever
     * the GDS holds for its record */
    if(!required && !o->renew && !self_signed(&own->cert))
        return EXIT_DONE;

    memset(r, 0, sizeof(*r));
    res = thumbprint_of((UA_ByteString *)(uintptr_t)&own->cert, r->maker);
    if(res == UA_STATUSCODE_GOOD)
        res = start_request(g, o, appId, !self_signed(&own->cert), r);
    if(res != UA_STATUSCODE_GOOD)
        return failed("start the request", res);
    res = save_request(o->pki, r);
    if(res == UA_STATUSCODE_GOOD)
        res = print_id("request", &r->id);
    if(res != UA_STATUSCODE_GOOD) {
        UA_NodeId_clear(&r->id);
        return failed("keep the request", res);
    }
    *waiting = true;
    return EXIT_DONE;
}

/* FinishRequest of the waiting request */
static int
collect(Gds *g, const Options *o, const Pair *own, const UA_NodeId *appId, const Request *r,
        Pulled *p) {
    UA_Variant *answer = NULL;
    UA_StatusCode res = finish_request(g, o, appId, r, &answer);
    if(res == UA_STATUSCODE_BADNOTHINGTODO) {
        res = print_id("pending", &r->id);
        return res == UA_STATUSCODE_GOOD ? EXIT_PENDING : failed("print", res);
    }
    if(res != UA_STATUSCODE_GOOD) {
        if(remove_in(o->pki, "gds/request") != UA_STATUSCODE_GOOD ||
           remove_in(o->pki, KEY_NEW) != UA_STATUSCODE_GOOD)
            fprintf(stderr, "sdk_client: the request stays on disk\n");
        return failed("FinishRequest", res);
    }
    /* A test switch (README): the run ends with the answer lost */
    const char *lose = getenv("SDK_CLIENT_TEST_STOP_AFTER_FINISH");
    if(lose && strcmp(lose, "1") == 0) {
        free_outputs(answer, 3);
        fprintf(stderr, "sdk_client: stopped after FinishRequest\n");
        return EXIT_FAILED;
    }
    res = take_certificate(o, r, own, answer, p);
    free_outputs(answer, 3);
    return res == UA_STATUSCODE_GOOD ? EXIT_DONE : failed("take the certificate", res);
}

/* GetTrustList, and the list itself unless it is the one already here */
static int
trust_list(Gds *g, const Options *o, const UA_NodeId *appId, Pulled *p) {
    UA_NodeId null = UA_NODEID_NULL, list = UA_NODEID_NULL;
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &null, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode res = gds_scalar(g, UA_GDSID_DIRECTORY_GETTRUSTLIST, 2, in,
                                   &UA_TYPES[UA_TYPES_NODEID], &list);
    if(res != UA_STATUSCODE_GOOD)
        return failed("GetTrustList", res);
    const char *step = "LastUpdateTime";
    res = last_update(g, &list, &p->updated);
    if(res == UA_STATUSCODE_GOOD) {
        if(p->pair.cert.length == 0 && same_as_stored(o->pki, p->updated)) {
            printf("sdk_client: trust list unchanged since the last download: skipped\n");
        } else {
            step = "read the trust list";
            res = download(g, &list, &p->list);
            p->hasList = res == UA_STATUSCODE_GOOD;
        }
    }
    UA_NodeId_clear(&list);
    return res == UA_STATUSCODE_GOOD ? EXIT_DONE : failed(step, res);
}

/* Steps after FindApplications, up to the disconnect */
static int
pull_certificate(Gds *g, const Options *o, const Pair *own, const UA_NodeId *appId, Pulled *p) {
    Request request;
    bool waiting, installed;
    UA_StatusCode res = earlier_request(o, own, &request, &waiting, &installed);
    if(res != UA_STATUSCODE_GOOD)
        return failed("read gds/request", res);
    int status = EXIT_DONE;
    if(!waiting && !installed)
        status = new_request(g, o, own, appId, &request, &waiting);
    if(status == EXIT_DONE && waiting)
        status = collect(g, o, own, appId, &request, p);
    if(waiting)
        UA_NodeId_clear(&request.id);
    return status == EXIT_DONE ? trust_list(g, o, appId, p) : status;
}

/* One cycle (§7.6 Table 21), with a connected client */
static int
pull_connected(Gds *g, const Options *o, const Pair *own, Pulled *p) {
    UA_StatusCode res = UA_Client_getNamespaceIndex(g->client, UA_STRING(GDS_URI), &g->ns);
    if(res != UA_STATUSCODE_GOOD)
        return failed("find the GDS namespace", res);
    g->record.typeId.namespaceIndex = g->ns;
    g->record.binaryEncodingId.namespaceIndex = g->ns;
    UA_NodeId appId = UA_NODEID_NULL;
    res = find_or_register(g, o, &appId);
    int status = res == UA_STATUSCODE_GOOD ? pull_certificate(g, o, own, &appId, p)
                                           : failed("find or register", res);
    UA_NodeId_clear(&appId);
    return status;
}

/* The client of a pull, connected. What the operator trusts is given at
 * every run (§7.1). */
static UA_StatusCode
connect_gds(Gds *g, const Options *o, const Pair *own, bool enrolled, const char **step) {
    UA_ByteString trust[MAX_LIST], crl[MAX_LIST];
    memset(trust, 0, sizeof(trust));
    memset(crl, 0, sizeof(crl));
    *step = "read --trust or --crl";
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    for(size_t i = 0; res == UA_STATUSCODE_GOOD && i < o->trusts; i++)
        res = read_path(o->trust[i], MAX_FILE, &trust[i]);
    for(size_t i = 0; res == UA_STATUSCODE_GOOD && i < o->crls; i++)
        res = read_path(o->crl[i], MAX_FILE, &crl[i]);

    g->record = UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE];
    g->client = res == UA_STATUSCODE_GOOD ? UA_Client_new() : NULL;
    UA_ClientConfig *cc = g->client ? UA_Client_getConfig(g->client) : NULL;
    if(res == UA_STATUSCODE_GOOD) {
        *step = "configure";
        res = cc ? UA_ClientConfig_setDefaultEncryption(cc, own->cert, own->key, trust, o->trusts,
                                                        crl, o->crls)
                 : UA_STATUSCODE_BADOUTOFMEMORY;
    }
    if(res == UA_STATUSCODE_GOOD)
        res = set_application_uri(cc, o->appUri);
    if(res == UA_STATUSCODE_GOOD) {
        g->types.next = cc->customDataTypes;
        g->types.types = &g->record;
        g->types.typesSize = 1;
        cc->customDataTypes = &g->types;
        *step = "connect";
        /* Anonymous once the GDS has issued the certificate (§7.6) */
        res = enrolled ? UA_Client_connect(g->client, o->gds)
                       : connect_user(g->client, o->gds, o->user, o->passwordFile);
    }
    for(size_t i = 0; i < MAX_LIST; i++) {
        UA_ByteString_clear(&trust[i]);
        UA_ByteString_clear(&crl[i]);
    }
    return res;
}

static void
disconnect_gds(Gds *g) {
    if(!g->client)
        return;
    /* §6.3: disconnect when the sequence is over */
    (void)UA_Client_disconnect(g->client);
    UA_ClientConfig *cc = UA_Client_getConfig(g->client);
    if(cc->customDataTypes == &g->types)
        cc->customDataTypes = g->types.next;
    UA_Client_delete(g->client);
}

/* The pair of the first run, or the one in DIR */
static int
own_pair(const Options *o, Pair *own) {
    UA_StatusCode res = finish_install(o->pki);
    if(res != UA_STATUSCODE_GOOD)
        return failed("finish the last install", res);
    if(!exists(o->pki, CERT)) {
        res = create_pair(o->pki, o->appUri, o->appName);
        if(res != UA_STATUSCODE_GOOD)
            return failed("create a certificate", res);
    }
    res = load_pair(o->pki, own);
    if(res != UA_STATUSCODE_GOOD)
        return failed("own certificate", res);
    UA_String uri = UA_STRING((char *)(uintptr_t)o->appUri);
    res = UA_CertificateUtils_verifyApplicationUri(&own->cert, &uri);
    if(res != UA_STATUSCODE_GOOD) {
        clear_pair(own);
        return failed("own certificate and --app-uri", res);
    }
    return EXIT_DONE;
}

/* Check the new certificate, then keep what was pulled */
static int
keep(const Options *o, Pulled *p) {
    const char *step = "check the certificate";
    UA_StatusCode res = p->pair.cert.length > 0 && p->hasList ? check_certificate(o, p)
                                                              : UA_STATUSCODE_GOOD;
    if(res == UA_STATUSCODE_GOOD) {
        step = "install";
        res = install(o, p);
    }
    if(res != UA_STATUSCODE_GOOD)
        return failed(step, res);
    printf("sdk_client: PULL COMPLETE\n");
    return EXIT_DONE;
}

static int
pull(const Options *o) {
    Pair own;
    int status = own_pair(o, &own);
    if(status != EXIT_DONE)
        return status;
    bool enrolled = !self_signed(&own.cert);
    if(!enrolled && !o->user) {
        fprintf(stderr, "sdk_client: the first pull needs --user and --password-file\n");
        clear_pair(&own);
        return EXIT_USAGE;
    }

    static Gds g;
    Pulled p;
    memset(&p, 0, sizeof(p));
    const char *step;
    UA_StatusCode res = connect_gds(&g, o, &own, enrolled, &step);
    status = res == UA_STATUSCODE_GOOD ? pull_connected(&g, o, &own, &p) : failed(step, res);
    disconnect_gds(&g);
    if(status == EXIT_DONE)
        status = keep(o, &p);
    clear_pulled(&p);
    clear_pair(&own);
    return status;
}

/*****************/
/* Read and call */
/*****************/

/* A session with a server that the trust list in DIR vouches for */
static UA_StatusCode
open_session(const Options *o, UA_Client **client, const char **step) {
    Pair own;
    *client = NULL;
    *step = "own certificate";
    UA_StatusCode res = load_pair(o->pki, &own);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    *step = "configure";
    *client = UA_Client_new();
    UA_ClientConfig *cc = *client ? UA_Client_getConfig(*client) : NULL;
    res = cc ? UA_ClientConfig_setDefaultEncryption(cc, own.cert, own.key, NULL, 0, NULL, 0)
             : UA_STATUSCODE_BADOUTOFMEMORY;
    if(res == UA_STATUSCODE_GOOD)
        res = set_application_uri(cc, o->appUri);
    if(res == UA_STATUSCODE_GOOD) {
        /* in place of the default, which accepts everybody: an empty store
         * trusts nobody */
        *step = "trust list";
        if(cc->certificateVerification.clear)
            cc->certificateVerification.clear(&cc->certificateVerification);
        memset(&cc->certificateVerification, 0, sizeof(cc->certificateVerification));
        UA_NodeId group = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
        res = UA_CertificateGroup_Filestore(&cc->certificateVerification, &group,
                                            UA_STRING((char *)(uintptr_t)o->pki), cc->logging,
                                            NULL);
    }
    if(res == UA_STATUSCODE_GOOD) {
        *step = "connect";
        res = o->user ? connect_user(*client, o->gds, o->user, o->passwordFile)
                      : UA_Client_connect(*client, o->gds);
    }
    clear_pair(&own);
    return res;
}

static UA_StatusCode
print_value(const char *node, const UA_Variant *v) {
    printf("sdk_client: value %s ", node);
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_BOOLEAN])) {
        printf("%s\n", *(const UA_Boolean *)v->data ? "true" : "false");
    } else if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_INT32])) {
        printf("%" PRId32 "\n", *(const UA_Int32 *)v->data);
    } else if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_UINT32])) {
        printf("%" PRIu32 "\n", *(const UA_UInt32 *)v->data);
    } else if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_DOUBLE])) {
        printf("%g\n", *(const UA_Double *)v->data);
    } else if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING])) {
        const UA_String *s = (const UA_String *)v->data;
        printf("%.*s\n", (int)s->length, s->data);
    } else {
        UA_String text = UA_STRING_NULL;
        UA_StatusCode res = UA_print(v, &UA_TYPES[UA_TYPES_VARIANT], &text);
        if(res != UA_STATUSCODE_GOOD)
            return res;
        printf("%.*s\n", (int)text.length, text.data);
        UA_String_clear(&text);
    }
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
read_nodes(UA_Client *client, const Options *o) {
    for(size_t i = 0; i < o->argsSize; i++) {
        UA_NodeId id;
        UA_StatusCode res = UA_NodeId_parse(&id, UA_STRING((char *)(uintptr_t)o->args[i]));
        if(res != UA_STATUSCODE_GOOD)
            return res;
        UA_Variant value;
        UA_Variant_init(&value);
        res = UA_Client_readValueAttribute(client, id, &value);
        if(res == UA_STATUSCODE_GOOD)
            res = print_value(o->args[i], &value);
        UA_Variant_clear(&value);
        UA_NodeId_clear(&id);
        if(res != UA_STATUSCODE_GOOD)
            return res;
    }
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
call_hello(UA_Client *client, const Options *o) {
    UA_String text = UA_STRING((char *)(uintptr_t)o->args[0]);
    UA_Variant in, *out = NULL;
    size_t size = 0;
    UA_Variant_setScalar(&in, &text, &UA_TYPES[UA_TYPES_STRING]);
    UA_StatusCode res = UA_Client_call(client, UA_NODEID_STRING(1, "Device"),
                                       UA_NODEID_STRING(1, "Device.Hello"), 1, &in, &size, &out);
    if(res == UA_STATUSCODE_GOOD &&
       (size != 1 || !UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_STRING])))
        res = UA_STATUSCODE_BADTYPEMISMATCH;
    if(res == UA_STATUSCODE_GOOD) {
        const UA_String *s = (const UA_String *)out[0].data;
        printf("sdk_client: result %.*s\n", (int)s->length, s->data);
    }
    UA_Array_delete(out, size, &UA_TYPES[UA_TYPES_VARIANT]);
    return res;
}

static int
use_server(const Options *o) {
    UA_Client *client;
    const char *step;
    UA_StatusCode res = open_session(o, &client, &step);
    if(res == UA_STATUSCODE_GOOD) {
        step = o->command;
        res = strcmp(o->command, "read") == 0 ? read_nodes(client, o) : call_hello(client, o);
    }
    int status = res == UA_STATUSCODE_GOOD ? EXIT_DONE : failed(step, res);
    if(client) {
        (void)UA_Client_disconnect(client);
        UA_Client_delete(client);
    }
    return status;
}

/* GetEndpoints over a channel without security. A server need not list an
 * endpoint of that kind, and the library's client would then choose none and
 * give up before it returns the list, so the channel is named here. */
static int
list_endpoints(const Options *o) {
    UA_ClientConfig cc;
    memset(&cc, 0, sizeof(cc));
    UA_StatusCode res = UA_ClientConfig_setDefault(&cc);
    if(res != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cc);
        return failed("configure", res);
    }
    cc.timeout = TIMEOUT_MS;
    cc.endpoint.securityMode = UA_MESSAGESECURITYMODE_NONE;
    cc.endpoint.securityPolicyUri =
        UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#None");
    UA_Client *client =
        cc.endpoint.securityPolicyUri.data ? UA_Client_newWithConfig(&cc) : NULL;
    if(!client) {
        UA_ClientConfig_clear(&cc);
        return failed("configure", UA_STATUSCODE_BADOUTOFMEMORY);
    }
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    res = UA_Client_getEndpoints(client, o->gds, &n, &eps);
    for(size_t i = 0; res == UA_STATUSCODE_GOOD && i < n && i < MAX_TRUSTED; i++) {
        const char *mode = eps[i].securityMode == UA_MESSAGESECURITYMODE_NONE   ? "None"
                           : eps[i].securityMode == UA_MESSAGESECURITYMODE_SIGN ? "Sign"
                           : eps[i].securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT
                               ? "SignAndEncrypt"
                               : "Invalid";
        printf("sdk_client: endpoint %s %.*s\n", mode, (int)eps[i].securityPolicyUri.length,
               eps[i].securityPolicyUri.data);
    }
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(client);
    return res == UA_STATUSCODE_GOOD ? EXIT_DONE : failed("endpoints", res);
}

int
main(int argc, char **argv) {
    (void)umask(077); /* the library writes files with the default mode */
    static Options o;
    o.appUri = "urn:sdk-apps:client";
    o.appName = "SDK test client";
    o.pollSeconds = 4;
    int status = parse(argc, argv, &o);
    if(status >= 0)
        return status;
    if(setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return failed("set up", UA_STATUSCODE_BADINTERNALERROR);
    if(strcmp(o.command, "endpoints") == 0)
        return list_endpoints(&o);
    status = lock_directory(o.pki);
    if(status >= 0)
        return status;
    if(strcmp(o.command, "pull") == 0)
        return pull(&o);
    UA_StatusCode res = finish_install(o.pki);
    if(res != UA_STATUSCODE_GOOD)
        return failed("finish the last install", res);
    return use_server(&o);
}
