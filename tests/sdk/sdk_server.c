/* sdk_server: an OPC UA server with data nodes that takes its certificates
 * through the library's own push management, written as a device maker would
 * write it: on the public API of open62541 alone (tests/sdk/README.md).
 * A test peer, no product.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client.h>
#include <open62541/client_config_default.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_LIST 16 /* --admin-cert, --user */
#define MAX_TRUST 8 /* --trust, --crl */
#define MAX_FILE 1048576 /* 1 MiB */
#define MAX_NAME 64
#define MAX_URI 255
#define MAX_DIR 512
#define MAX_PATH 1024
#define MAX_DIR_ENTRIES 1000
#define MAX_METHODS 64
#define MAX_DEPTH 4
#define MAX_NODES 256
#define REGISTER_EVERY (600 * UA_DATETIME_SEC)
#define BASIC256SHA256 "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

typedef struct {
    UA_UInt16 port;
    const char *pki;
    const char *uri;
    const char *reg;
    const char *trust[MAX_LIST];
    const char *crl[MAX_LIST];
    const char *admin[MAX_LIST];
    char *user[MAX_LIST];
    size_t trusts, crls, admins, users;
} Options;

/* What the access control callbacks need: their context pointer belongs to
 * the library's plugin, which they call first */
static struct {
    UA_ByteString admin[MAX_LIST];
    size_t admins;
    UA_NodeId methods[MAX_METHODS];
    size_t methodsSize;
    UA_StatusCode (*activate)(UA_Server *, UA_AccessControl *, const UA_EndpointDescription *,
                              const UA_ByteString *, const UA_NodeId *,
                              const UA_ExtensionObject *, void **);
} access_;

static volatile sig_atomic_t running = 1;

static void
stop(int sig) {
    (void)sig;
    running = 0;
}

static void
usage(FILE *f) {
    fprintf(f,
            "usage: sdk_server --port N --pki DIR [--uri URI] [--trust FILE]... [--crl FILE]...\n"
            "                  [--admin-cert FILE]... [--user NAME:PASSWORD]... [--register URL]\n");
}

static bool
add_to(const char **list, size_t *n, size_t max, const char *value) {
    if(*n >= max)
        return false;
    list[(*n)++] = value;
    return true;
}

static bool
within(const char *s, size_t max) {
    size_t n = strlen(s);
    return n > 0 && n <= max;
}

/* An option with its value */
static bool
take_option(Options *o, const char *a, char *v) {
    if(strcmp(a, "--port") == 0) {
        char *end = NULL;
        long port = strtol(v, &end, 10);
        bool ok = end != v && *end == '\0' && port > 0 && port <= 65535;
        o->port = ok ? (UA_UInt16)port : 0;
        return ok;
    }
    if(strcmp(a, "--pki") == 0) {
        o->pki = v;
        return within(v, MAX_DIR);
    }
    if(strcmp(a, "--uri") == 0) {
        o->uri = v; /* a comma would start another name in the certificate */
        return within(v, MAX_URI) && !strchr(v, ',');
    }
    if(strcmp(a, "--register") == 0) {
        o->reg = v;
        return within(v, MAX_URI);
    }
    if(strcmp(a, "--trust") == 0)
        return add_to(o->trust, &o->trusts, MAX_TRUST, v);
    if(strcmp(a, "--crl") == 0)
        return add_to(o->crl, &o->crls, MAX_TRUST, v);
    if(strcmp(a, "--admin-cert") == 0)
        return add_to(o->admin, &o->admins, MAX_LIST, v);
    if(strcmp(a, "--user") != 0)
        return false;
    const char *colon = strchr(v, ':');
    if(o->users >= MAX_LIST || !colon || colon == v || (size_t)(colon - v) > MAX_NAME ||
       !within(colon + 1, MAX_NAME))
        return false;
    o->user[o->users++] = v;
    return true;
}

/* -1: go on, else the exit status */
static int
parse(int argc, char **argv, Options *o) {
    for(int i = 1; i < argc; i += 2) {
        if(strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return 0;
        }
        if(i + 1 >= argc || !take_option(o, argv[i], argv[i + 1])) {
            usage(stderr);
            return 2;
        }
    }
    if(o->port && o->pki)
        return -1;
    usage(stderr);
    return 2;
}

static int
failed(const char *what, UA_StatusCode sc) {
    fprintf(stderr, "sdk_server: %s: %s\n", what, UA_StatusCode_name(sc));
    return 1;
}

static bool
join(char *out, const char *dir, const char *name) {
    int n = snprintf(out, MAX_PATH, "%s/%s", dir, name);
    return n > 0 && n < MAX_PATH;
}

static UA_StatusCode
read_file(const char *path, UA_ByteString *out) {
    UA_ByteString_init(out);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if(fd < 0)
        return UA_STATUSCODE_BADNOTFOUND;
    struct stat st;
    UA_StatusCode res = UA_STATUSCODE_BADDECODINGERROR;
    if(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= MAX_FILE)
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

/* Complete or not there at all */
static UA_StatusCode
write_file(const char *path, const UA_ByteString *data) {
    char tmp[MAX_PATH];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if(n <= 0 || n >= (int)sizeof(tmp))
        return UA_STATUSCODE_BADINTERNALERROR;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if(fd < 0)
        return UA_STATUSCODE_BADINTERNALERROR;
    bool ok = true;
    for(size_t done = 0; ok && done < data->length;) {
        ssize_t w = write(fd, data->data + done, data->length - done);
        if(w > 0)
            done += (size_t)w;
        else if(w == 0 || errno != EINTR)
            ok = false;
    }
    ok = ok && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    return ok && rename(tmp, path) == 0 ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINTERNALERROR;
}

static bool
make_dirs(const char *pki) {
    static const char *const sub[] = {"", "/ApplCerts", "/ApplCerts/own", "/ApplCerts/own/certs",
                                      "/ApplCerts/own/private"};
    for(size_t i = 0; i < sizeof(sub) / sizeof(sub[0]); i++) {
        char path[MAX_PATH];
        int n = snprintf(path, sizeof(path), "%s%s", pki, sub[i]);
        if(n <= 0 || n >= (int)sizeof(path) || (mkdir(path, 0700) != 0 && errno != EEXIST))
            return false;
    }
    return true;
}

/* certs/X.der and keys/X.key, when they are a pair written at or after
 * *newest: then they replace cert and key */
static bool
take_if_newer(const char *certs, const char *keys, const char *file, struct timespec *newest,
              UA_ByteString *cert, UA_ByteString *key) {
    size_t len = strlen(file);
    if(len < 5 || strcmp(file + len - 4, ".der") != 0)
        return false;
    char certPath[MAX_PATH], keyPath[MAX_PATH];
    struct stat st;
    if(!join(certPath, certs, file) || stat(certPath, &st) != 0)
        return false;
    int n = snprintf(keyPath, sizeof(keyPath), "%s/%.*s.key", keys, (int)(len - 4), file);
    if(n <= 0 || n >= (int)sizeof(keyPath))
        return false;
    if(st.st_mtim.tv_sec < newest->tv_sec ||
       (st.st_mtim.tv_sec == newest->tv_sec && st.st_mtim.tv_nsec < newest->tv_nsec))
        return false;
    UA_ByteString c, k = UA_BYTESTRING_NULL;
    UA_StatusCode res = read_file(certPath, &c);
    if(res == UA_STATUSCODE_GOOD)
        res = read_file(keyPath, &k);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_CertificateUtils_checkKeyPair(&c, &k);
    if(res == UA_STATUSCODE_GOOD) {
        UA_ByteString_clear(cert);
        UA_ByteString_memZero(key);
        UA_ByteString_clear(key);
        *cert = c;
        *key = k;
        *newest = st.st_mtim;
        return true;
    }
    UA_ByteString_clear(&c);
    UA_ByteString_memZero(&k);
    UA_ByteString_clear(&k);
    return false;
}

/* Of the certificates in own/certs whose key is in own/private, the one that
 * was written last. name gets its file name. */
static UA_StatusCode
find_pair(const char *pki, UA_ByteString *cert, UA_ByteString *key, char *name, size_t nameSize) {
    char certs[MAX_PATH], keys[MAX_PATH];
    UA_ByteString_init(cert);
    UA_ByteString_init(key);
    if(!join(certs, pki, "ApplCerts/own/certs") || !join(keys, pki, "ApplCerts/own/private"))
        return UA_STATUSCODE_BADINTERNALERROR;
    DIR *dir = opendir(certs);
    if(!dir)
        return UA_STATUSCODE_BADNOTFOUND;
    struct timespec newest = {0, 0};
    struct dirent *e;
    bool fits = true;
    for(size_t i = 0; i < MAX_DIR_ENTRIES && (e = readdir(dir)) != NULL; i++) {
        if(take_if_newer(certs, keys, e->d_name, &newest, cert, key)) {
            int n = snprintf(name, nameSize, "%s", e->d_name);
            fits = n > 0 && (size_t)n < nameSize;
        }
    }
    (void)closedir(dir);
    if(cert->length == 0 || !fits)
        return UA_STATUSCODE_BADNOTFOUND;
    return UA_STATUSCODE_GOOD;
}

/* A new self-signed pair, RSA 4096 (the library's default) */
static UA_StatusCode
create_pair(const char *pki, const char *uri) {
    char altUri[MAX_URI + 8];
    int n = snprintf(altUri, sizeof(altUri), "URI:%s", uri);
    if(n <= 0 || n >= (int)sizeof(altUri))
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_String subject[2] = {UA_STRING("CN=SDK test server"), UA_STRING("O=sdk-apps")};
    UA_String alt[3] = {UA_STRING(altUri), UA_STRING("DNS:localhost"), UA_STRING("IP:127.0.0.1")};
    UA_ByteString key = UA_BYTESTRING_NULL, cert = UA_BYTESTRING_NULL;
    UA_StatusCode res = UA_CreateCertificate(UA_Log_Stdout, subject, 2, alt, 3,
                                             UA_CERTIFICATEFORMAT_DER, NULL, &key, &cert);
    char path[MAX_PATH];
    if(res == UA_STATUSCODE_GOOD)
        res = join(path, pki, "ApplCerts/own/private/selfsigned.key")
                  ? write_file(path, &key) : UA_STATUSCODE_BADINTERNALERROR;
    if(res == UA_STATUSCODE_GOOD)
        res = join(path, pki, "ApplCerts/own/certs/selfsigned.der")
                  ? write_file(path, &cert) : UA_STATUSCODE_BADINTERNALERROR;
    UA_ByteString_memZero(&key);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&cert);
    return res;
}

static size_t
files_in(const char *pki, const char *sub) {
    char path[MAX_PATH];
    DIR *dir = join(path, pki, sub) ? opendir(path) : NULL;
    if(!dir)
        return 0;
    size_t count = 0;
    struct dirent *e;
    for(size_t i = 0; i < MAX_DIR_ENTRIES && (e = readdir(dir)) != NULL; i++) {
        if(strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            count++;
    }
    (void)closedir(dir);
    return count;
}

static UA_StatusCode
read_list(const char *const *paths, size_t n, UA_ByteString *out) {
    for(size_t i = 0; i < n; i++) {
        UA_StatusCode res = read_file(paths[i], &out[i]);
        if(res != UA_STATUSCODE_GOOD)
            return res;
    }
    return UA_STATUSCODE_GOOD;
}

static void
clear_list(UA_ByteString *list, size_t n) {
    for(size_t i = 0; i < n; i++)
        UA_ByteString_clear(&list[i]);
}

/* The length of the first DER element: a channel's certificate may be
 * followed by its issuers, and the key was proved for the first one */
static size_t
leaf_length(const UA_ByteString *chain) {
    const UA_Byte *d = chain->data;
    if(chain->length < 4 || d[0] != 0x30)
        return 0;
    size_t head = 2, len = d[1];
    if(d[1] & 0x80) {
        size_t bytes = d[1] & 0x7f;
        if(bytes < 1 || bytes > 2)
            return 0;
        head += bytes;
        len = bytes == 1 ? d[2] : ((size_t)d[2] << 8) | d[3];
    }
    return head + len <= chain->length ? head + len : 0;
}

static bool
is_admin_certificate(const UA_ByteString *chain) {
    size_t len = chain ? leaf_length(chain) : 0;
    for(size_t i = 0; len > 0 && i < access_.admins; i++) {
        if(access_.admin[i].length == len && memcmp(access_.admin[i].data, chain->data, len) == 0)
            return true;
    }
    return false;
}

static UA_StatusCode
activate_session(UA_Server *server, UA_AccessControl *ac, const UA_EndpointDescription *endpoint,
                 const UA_ByteString *channelCertificate, const UA_NodeId *sessionId,
                 const UA_ExtensionObject *token, void **sessionContext) {
    UA_StatusCode res = access_.activate(server, ac, endpoint, channelCertificate, sessionId,
                                         token, sessionContext);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_Boolean admin = endpoint->securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT &&
                       is_admin_certificate(channelCertificate);
    UA_Variant v;
    UA_Variant_setScalar(&v, &admin, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return UA_Server_setSessionAttribute(server, sessionId, UA_QUALIFIEDNAME(1, "admin"), &v);
}

static bool
session_is_admin(UA_Server *server, const UA_NodeId *sessionId) {
    UA_Boolean admin = false;
    if(!sessionId ||
       UA_Server_getSessionAttribute_scalar(server, sessionId, UA_QUALIFIEDNAME(1, "admin"),
                                            &UA_TYPES[UA_TYPES_BOOLEAN],
                                            &admin) != UA_STATUSCODE_GOOD)
        return false;
    return admin;
}

static bool
is_push_method(const UA_NodeId *methodId) {
    for(size_t i = 0; i < access_.methodsSize; i++) {
        if(UA_NodeId_equal(methodId, &access_.methods[i]))
            return true;
    }
    return false;
}

static bool
is_push_object(const UA_NodeId *objectId) {
    static const UA_UInt32 ids[] = {
        UA_NS0ID_SERVERCONFIGURATION,
        UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP,
        UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP,
        UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST,
        UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP_TRUSTLIST};
    for(size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        UA_NodeId id = UA_NODEID_NUMERIC(0, ids[i]);
        if(UA_NodeId_equal(objectId, &id))
            return true;
    }
    return false;
}

/* The UserExecutable attribute; Call asks the function below */
static UA_Boolean
user_executable(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                void *sessionContext, const UA_NodeId *methodId, void *methodContext) {
    (void)ac;
    (void)sessionContext;
    (void)methodContext;
    return !is_push_method(methodId) || session_is_admin(server, sessionId);
}

static UA_Boolean
user_executable_on_object(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                          void *sessionContext, const UA_NodeId *methodId, void *methodContext,
                          const UA_NodeId *objectId, void *objectContext) {
    (void)ac;
    (void)sessionContext;
    (void)methodContext;
    (void)objectContext;
    if((!is_push_object(objectId) && !is_push_method(methodId)) ||
       session_is_admin(server, sessionId))
        return true;
    printf("sdk_server: push Method refused\n");
    return false;
}

static UA_Boolean
no_add_node(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
            void *sessionContext, const UA_AddNodesItem *item) {
    (void)server, (void)ac, (void)sessionId, (void)sessionContext, (void)item;
    return false;
}

static UA_Boolean
no_add_reference(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                 void *sessionContext, const UA_AddReferencesItem *item) {
    (void)server, (void)ac, (void)sessionId, (void)sessionContext, (void)item;
    return false;
}

static UA_Boolean
no_delete_node(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
               void *sessionContext, const UA_DeleteNodesItem *item) {
    (void)server, (void)ac, (void)sessionId, (void)sessionContext, (void)item;
    return false;
}

static UA_Boolean
no_delete_reference(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                    void *sessionContext, const UA_DeleteReferencesItem *item) {
    (void)server, (void)ac, (void)sessionId, (void)sessionContext, (void)item;
    return false;
}

/* Every Method below ServerConfiguration, level by level */
static UA_StatusCode
collect_methods(UA_Server *server) {
    UA_NodeId nodes[MAX_NODES];
    size_t head = 0, tail = 0, levelEnd = 1;
    unsigned depth = 0;
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    nodes[tail++] = UA_NS0ID(SERVERCONFIGURATION);
    while(head < tail && depth < MAX_DEPTH && res == UA_STATUSCODE_GOOD) {
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = nodes[head++];
        bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
        bd.referenceTypeId = UA_NS0ID(HASCOMPONENT);
        bd.includeSubtypes = true;
        bd.nodeClassMask = UA_NODECLASS_OBJECT | UA_NODECLASS_METHOD;
        bd.resultMask = UA_BROWSERESULTMASK_NODECLASS;
        UA_BrowseResult br = UA_Server_browse(server, 0, &bd);
        res = br.statusCode;
        for(size_t i = 0; res == UA_STATUSCODE_GOOD && i < br.referencesSize; i++) {
            const UA_ReferenceDescription *r = &br.references[i];
            if(r->nodeClass == UA_NODECLASS_METHOD) {
                if(access_.methodsSize >= MAX_METHODS)
                    res = UA_STATUSCODE_BADTOOMANYOPERATIONS;
                else
                    res = UA_NodeId_copy(&r->nodeId.nodeId,
                                         &access_.methods[access_.methodsSize++]);
            } else if(tail >= MAX_NODES) {
                res = UA_STATUSCODE_BADTOOMANYOPERATIONS;
            } else {
                res = UA_NodeId_copy(&r->nodeId.nodeId, &nodes[tail++]);
            }
        }
        UA_BrowseResult_clear(&br);
        if(head == levelEnd) {
            depth++;
            levelEnd = tail;
        }
    }
    for(size_t i = 1; i < tail; i++)
        UA_NodeId_clear(&nodes[i]);
    if(res == UA_STATUSCODE_GOOD && access_.methodsSize == 0)
        res = UA_STATUSCODE_BADNOTFOUND;
    return res;
}

static UA_StatusCode
set_access_control(UA_ServerConfig *config, const Options *o) {
    UA_UsernamePasswordLogin logins[MAX_LIST];
    for(size_t i = 0; i < o->users; i++) {
        char *colon = strchr(o->user[i], ':');
        logins[i].username.data = (UA_Byte *)o->user[i];
        logins[i].username.length = (size_t)(colon - o->user[i]);
        logins[i].password = UA_BYTESTRING(colon + 1);
    }
    UA_String policy = UA_STRING(BASIC256SHA256);
    UA_StatusCode res = UA_AccessControl_default(config, true, &policy, o->users,
                                                 o->users ? logins : NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    access_.activate = config->accessControl.activateSession;
    config->accessControl.activateSession = activate_session;
    config->accessControl.getUserExecutable = user_executable;
    config->accessControl.getUserExecutableOnObject = user_executable_on_object;
    config->accessControl.allowAddNode = no_add_node;
    config->accessControl.allowAddReference = no_add_reference;
    config->accessControl.allowDeleteNode = no_delete_node;
    config->accessControl.allowDeleteReference = no_delete_reference;
    return UA_STATUSCODE_GOOD;
}

static bool
deprecated(const UA_String *policyUri) {
    UA_String basic128 = UA_STRING("http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15");
    UA_String basic256 = UA_STRING("http://opcfoundation.org/UA/SecurityPolicy#Basic256");
    return UA_String_equal(policyUri, &basic128) || UA_String_equal(policyUri, &basic256);
}

/* A 2048-bit certificate makes the library offer None and the deprecated
 * policies as well: their endpoints go, and the deprecated policies are not
 * loaded at all. None stays for discovery alone. */
static void
remove_weak(UA_ServerConfig *config) {
    size_t kept = 0;
    for(size_t i = 0; i < config->endpointsSize; i++) {
        UA_EndpointDescription *ep = &config->endpoints[i];
        if(ep->securityMode == UA_MESSAGESECURITYMODE_NONE ||
           deprecated(&ep->securityPolicyUri)) {
            UA_EndpointDescription_clear(ep);
            continue;
        }
        config->endpoints[kept++] = *ep;
    }
    config->endpointsSize = kept;
    kept = 0;
    for(size_t i = 0; i < config->securityPoliciesSize; i++) {
        UA_SecurityPolicy *policy = &config->securityPolicies[i];
        if(deprecated(&policy->policyUri)) {
            policy->clear(policy);
            continue;
        }
        config->securityPolicies[kept++] = *policy;
    }
    config->securityPoliciesSize = kept;
    config->securityPolicyNoneDiscoveryOnly = true;
}

static UA_StatusCode
configure(UA_Server *server, const Options *o, const UA_ByteString *cert,
          const UA_ByteString *key) {
    UA_ServerConfig *config = UA_Server_getConfig(server);
    UA_StatusCode res = UA_ServerConfig_setDefaultWithFilestore(config, o->port, cert, key,
                                                                UA_STRING((char *)(uintptr_t)o->pki));
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_String_clear(&config->applicationDescription.applicationUri);
    config->applicationDescription.applicationUri = UA_STRING_ALLOC(o->uri);
    UA_LocalizedText_clear(&config->applicationDescription.applicationName);
    config->applicationDescription.applicationName =
        UA_LOCALIZEDTEXT_ALLOC("en-US", "SDK test server");
    if(!config->applicationDescription.applicationUri.data ||
       !config->applicationDescription.applicationName.locale.data ||
       !config->applicationDescription.applicationName.text.data)
        return UA_STATUSCODE_BADOUTOFMEMORY;

    /* loopback only */
    char url[64];
    int n = snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)o->port);
    UA_String *urls = (UA_String *)UA_Array_new(1, &UA_TYPES[UA_TYPES_STRING]);
    if(n <= 0 || n >= (int)sizeof(url) || !urls)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    urls[0] = UA_STRING_ALLOC(url);
    if(!urls[0].data) {
        UA_Array_delete(urls, 1, &UA_TYPES[UA_TYPES_STRING]);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    UA_Array_delete(config->serverUrls, config->serverUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
    config->serverUrls = urls;
    config->serverUrlsSize = 1;

    res = set_access_control(config, o);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    remove_weak(config);
    return collect_methods(server);
}

static UA_StatusCode
seed_trust_list(UA_Server *server, const Options *o) {
    UA_ByteString trust[MAX_LIST], crl[MAX_LIST];
    memset(trust, 0, sizeof(trust));
    memset(crl, 0, sizeof(crl));
    UA_StatusCode res = read_list(o->trust, o->trusts, trust);
    if(res == UA_STATUSCODE_GOOD)
        res = read_list(o->crl, o->crls, crl);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_Server_addCertificates(
            server,
            UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP),
            trust, o->trusts, crl, o->crls, true, true);
    clear_list(trust, o->trusts);
    clear_list(crl, o->crls);
    return res;
}

static void
tick(UA_Server *server, void *data) {
    UA_UInt32 *counter = (UA_UInt32 *)data;
    (*counter)++;
    UA_Variant v;
    UA_Variant_setScalar(&v, counter, &UA_TYPES[UA_TYPES_UINT32]);
    UA_StatusCode res = UA_Server_writeValue(server, UA_NODEID_STRING(1, "Device.Counter"), v);
    if(res != UA_STATUSCODE_GOOD)
        printf("sdk_server: counter: %s\n", UA_StatusCode_name(res));
}

static UA_StatusCode
hello(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
      const UA_NodeId *methodId, void *methodContext, const UA_NodeId *objectId,
      void *objectContext, size_t inputSize, const UA_Variant *input, size_t outputSize,
      UA_Variant *output) {
    (void)server, (void)sessionId, (void)sessionContext, (void)methodId, (void)methodContext;
    (void)objectId, (void)objectContext;
    if(inputSize != 1 || outputSize != 1 ||
       !UA_Variant_hasScalarType(input, &UA_TYPES[UA_TYPES_STRING]))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const UA_String *name = (const UA_String *)input->data;
    if(name->length > 256)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_Byte text[6 + 256] = {'H', 'e', 'l', 'l', 'o', ' '};
    if(name->length > 0)
        memcpy(text + 6, name->data, name->length);
    UA_String greeting = {6 + name->length, text};
    return UA_Variant_setScalarCopy(output, &greeting, &UA_TYPES[UA_TYPES_STRING]);
}

static UA_StatusCode
add_value(UA_Server *server, const char *name, void *value, const UA_DataType *type) {
    char id[64];
    int n = snprintf(id, sizeof(id), "Device.%s", name);
    if(n <= 0 || n >= (int)sizeof(id))
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char *)(uintptr_t)name);
    attr.dataType = type->typeId;
    attr.valueRank = UA_VALUERANK_SCALAR;
    UA_Variant_setScalar(&attr.value, value, type);
    return UA_Server_addVariableNode(
        server, UA_NODEID_STRING(1, id), UA_NODEID_STRING(1, "Device"), UA_NS0ID(HASCOMPONENT),
        UA_QUALIFIEDNAME(1, (char *)(uintptr_t)name), UA_NS0ID(BASEDATAVARIABLETYPE), attr, NULL,
        NULL);
}

static UA_StatusCode
add_nodes(UA_Server *server, UA_UInt32 *counter) {
    UA_ObjectAttributes object = UA_ObjectAttributes_default;
    object.displayName = UA_LOCALIZEDTEXT("en-US", "Device");
    UA_StatusCode res = UA_Server_addObjectNode(
        server, UA_NODEID_STRING(1, "Device"), UA_NS0ID(OBJECTSFOLDER), UA_NS0ID(ORGANIZES),
        UA_QUALIFIEDNAME(1, "Device"), UA_NS0ID(BASEOBJECTTYPE), object, NULL, NULL);
    UA_String name = UA_STRING("SDK test server");
    UA_Int32 answer = 42;
    UA_Double temperature = 21.5;
    UA_Boolean isRunning = true;
    if(res == UA_STATUSCODE_GOOD)
        res = add_value(server, "Name", &name, &UA_TYPES[UA_TYPES_STRING]);
    if(res == UA_STATUSCODE_GOOD)
        res = add_value(server, "Answer", &answer, &UA_TYPES[UA_TYPES_INT32]);
    if(res == UA_STATUSCODE_GOOD)
        res = add_value(server, "Temperature", &temperature, &UA_TYPES[UA_TYPES_DOUBLE]);
    if(res == UA_STATUSCODE_GOOD)
        res = add_value(server, "Running", &isRunning, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(res == UA_STATUSCODE_GOOD)
        res = add_value(server, "Counter", counter, &UA_TYPES[UA_TYPES_UINT32]);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    UA_Argument in, out;
    UA_Argument_init(&in);
    UA_Argument_init(&out);
    in.name = UA_STRING("Name");
    in.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    in.valueRank = UA_VALUERANK_SCALAR;
    out.name = UA_STRING("Greeting");
    out.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    out.valueRank = UA_VALUERANK_SCALAR;
    UA_MethodAttributes method = UA_MethodAttributes_default;
    method.displayName = UA_LOCALIZEDTEXT("en-US", "Hello");
    method.executable = true;
    method.userExecutable = true;
    res = UA_Server_addMethodNode(server, UA_NODEID_STRING(1, "Device.Hello"),
                                  UA_NODEID_STRING(1, "Device"), UA_NS0ID(HASCOMPONENT),
                                  UA_QUALIFIEDNAME(1, "Hello"), method, hello, 1, &in, 1, &out,
                                  NULL, NULL);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_Server_addRepeatedCallback(server, tick, counter, 1000.0, NULL);
    return res;
}

/* A client configuration for the discovery server: the pair in use, and what
 * the trust list holds now. The discovery server is always verified. */
static UA_StatusCode
discovery_client(UA_Server *server, const Options *o, UA_ClientConfig *cc) {
    UA_ServerConfig *config = UA_Server_getConfig(server);
    UA_ByteString cert, key;
    char name[MAX_PATH];
    memset(cc, 0, sizeof(*cc));
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    UA_StatusCode res = find_pair(o->pki, &cert, &key, name, sizeof(name));
    if(res == UA_STATUSCODE_GOOD)
        res = config->secureChannelPKI.getTrustList(&config->secureChannelPKI, &list);
    /* with an empty list the library would accept every server */
    if(res == UA_STATUSCODE_GOOD && list.trustedCertificatesSize == 0)
        res = UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
    if(res == UA_STATUSCODE_GOOD)
        res = UA_ClientConfig_setDefaultEncryption(cc, cert, key, list.trustedCertificates,
                                                   list.trustedCertificatesSize, list.trustedCrls,
                                                   list.trustedCrlsSize);
    if(res == UA_STATUSCODE_GOOD) {
        cc->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        cc->timeout = 30000;
        UA_String_clear(&cc->clientDescription.applicationUri);
        cc->clientDescription.applicationUri = UA_STRING_ALLOC(o->uri);
        if(!cc->clientDescription.applicationUri.data)
            res = UA_STATUSCODE_BADOUTOFMEMORY;
    }
    UA_TrustListDataType_clear(&list);
    UA_ByteString_clear(&cert);
    UA_ByteString_memZero(&key);
    UA_ByteString_clear(&key);
    return res;
}

static bool
announce(UA_Server *server, const Options *o, bool on) {
    UA_ClientConfig cc;
    UA_StatusCode res = discovery_client(server, o, &cc);
    if(res != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cc);
    } else {
        /* both calls take the configuration over */
        UA_String url = UA_STRING((char *)(uintptr_t)o->reg);
        res = on ? UA_Server_registerDiscovery(server, &cc, url, UA_STRING_NULL)
                 : UA_Server_deregisterDiscovery(server, &cc, url);
    }
    if(res != UA_STATUSCODE_GOOD)
        printf("sdk_server: %s: %s\n", on ? "register" : "deregister", UA_StatusCode_name(res));
    return res == UA_STATUSCODE_GOOD;
}

static int
serve(UA_Server *server, const Options *o) {
    UA_StatusCode res = UA_Server_run_startup(server);
    if(res != UA_STATUSCODE_GOOD)
        return failed("start", res);
    bool registered = false;
    UA_DateTime next = UA_DateTime_nowMonotonic();
    while(running) {
        if(o->reg && UA_DateTime_nowMonotonic() >= next) {
            registered = announce(server, o, true) || registered;
            next = UA_DateTime_nowMonotonic() + REGISTER_EVERY;
        }
        (void)UA_Server_run_iterate(server, true);
    }
    if(registered && announce(server, o, false)) {
        UA_DateTime end = UA_DateTime_nowMonotonic() + UA_DATETIME_SEC;
        while(UA_DateTime_nowMonotonic() < end)
            (void)UA_Server_run_iterate(server, true);
    }
    res = UA_Server_run_shutdown(server);
    if(res != UA_STATUSCODE_GOOD)
        return failed("shutdown", res);
    return 0;
}

/* The pair the server starts with, a new one when DIR has none */
static UA_StatusCode
own_certificate(const Options *o, UA_ByteString *cert, UA_ByteString *key) {
    char name[MAX_PATH];
    UA_StatusCode res = find_pair(o->pki, cert, key, name, sizeof(name));
    if(res == UA_STATUSCODE_BADNOTFOUND) {
        res = create_pair(o->pki, o->uri);
        if(res == UA_STATUSCODE_GOOD)
            res = find_pair(o->pki, cert, key, name, sizeof(name));
    }
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_Byte hex[40];
    UA_String thumbprint = {sizeof(hex), hex};
    res = UA_CertificateUtils_getThumbprint(cert, &thumbprint);
    if(res == UA_STATUSCODE_GOOD)
        printf("sdk_server: certificate %.*s %s\n", (int)thumbprint.length, thumbprint.data, name);
    return res;
}

static int
run(const Options *o) {
    if(!make_dirs(o->pki))
        return failed("make the directories", UA_STATUSCODE_BADINTERNALERROR);
    bool seed = files_in(o->pki, "ApplCerts/trusted/certs") == 0;
    if(o->reg && seed && o->trusts == 0) {
        fprintf(stderr, "sdk_server: --register needs a trust list: the discovery server's "
                        "certificate must be checked\n");
        return 2;
    }
    for(size_t i = 0; i < o->admins; i++) {
        UA_StatusCode res = read_file(o->admin[i], &access_.admin[i]);
        if(res != UA_STATUSCODE_GOOD)
            return failed("read --admin-cert", res);
        access_.admins++;
    }

    UA_ByteString cert, key;
    UA_StatusCode res = own_certificate(o, &cert, &key);
    if(res != UA_STATUSCODE_GOOD)
        return failed("own certificate", res);

    static UA_UInt32 counter = 0;
    UA_Server *server = UA_Server_new();
    const char *what = "create the server";
    if(!server) {
        res = UA_STATUSCODE_BADOUTOFMEMORY;
    } else {
        what = "configure";
        res = configure(server, o, &cert, &key);
        if(res == UA_STATUSCODE_GOOD && seed && (o->trusts > 0 || o->crls > 0)) {
            what = "trust list";
            res = seed_trust_list(server, o);
            if(res == UA_STATUSCODE_GOOD)
                printf("sdk_server: trust list seeded\n");
        }
        if(res == UA_STATUSCODE_GOOD) {
            what = "nodes";
            res = add_nodes(server, &counter);
        }
    }
    UA_ByteString_clear(&cert);
    UA_ByteString_memZero(&key);
    UA_ByteString_clear(&key);
    int status = res == UA_STATUSCODE_GOOD ? serve(server, o) : failed(what, res);
    if(server)
        (void)UA_Server_delete(server);
    return status;
}

int
main(int argc, char **argv) {
    (void)umask(077); /* the library writes key files with the default mode */
    Options o;
    memset(&o, 0, sizeof(o));
    o.uri = "urn:sdk-apps:server";
    int status = parse(argc, argv, &o);
    if(status >= 0)
        return status;
    if(setvbuf(stdout, NULL, _IOLBF, 0) != 0 || signal(SIGINT, stop) == SIG_ERR ||
       signal(SIGTERM, stop) == SIG_ERR)
        return failed("set up", UA_STATUSCODE_BADINTERNALERROR);
    status = run(&o);
    for(size_t i = 0; i < access_.admins; i++)
        UA_ByteString_clear(&access_.admin[i]);
    for(size_t i = 0; i < access_.methodsSize; i++)
        UA_NodeId_clear(&access_.methods[i]);
    return status;
}
