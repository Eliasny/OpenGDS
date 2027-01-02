/* OpenGDS Manager's data (src/ui/gds/ogm_data.h) against a server that
 * gives the ApplicationAdmin Privilege through a registration hook
 * (gds_plugin.h). The hook makes RegisterApplication's UserExecutable TRUE
 * for everybody, so no Role is named from it there. The Property
 * Directory.RegisterNeedsDiscoveryAdmin tells:
 *   1. it reads FALSE (the hook): the three buttons, no DiscoveryAdmin;
 *   2. the server has no such node (no hook): DiscoveryAdmin as before;
 *   3. it reads anything else (a program's own node that reads TRUE): no
 *      DiscoveryAdmin either.
 * The servers run in this process, the users sign in over the wire.
 * Usage: test_ogm_hook DIR
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "gds_server.h"
#include "gds_plugin.h"
#include "ogm_data.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:ogm-hook"
#define PASSWORD "ogm-hook-pw-for-the-test"
#define POLICY "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
#define BITS (OGM_MAY_REGISTER | OGM_MAY_UPDATE | OGM_MAY_UNREGISTER)

static UA_ByteString serverCert, serverKey, clientCert, clientKey;
static char url[64];
static UA_Boolean running = true;

static bool make_cert(const char *uri, UA_ByteString *cert, UA_ByteString *key) {
    char san[256];
    (void)snprintf(san, sizeof(san), "URI:%s", uri);
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS Manager test"),
                           UA_STRING_STATIC("O=OpenGDS")};
    UA_String alt[] = {UA_STRING(san), UA_STRING_STATIC("DNS:localhost")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 2, alt, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                                key, cert) == UA_STATUSCODE_GOOD;
}

static UA_Client *connect_as(const char *user) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_ERROR);
    UA_Client *c = NULL;
    if(UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, clientCert, clientKey, &serverCert, 1, NULL,
                                            0) == UA_STATUSCODE_GOOD) {
        cfg.timeout = CLIENT_TIMEOUT_MS;
        cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri = UA_STRING_ALLOC(POLICY);
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(TEST_URI ":client");
        c = UA_Client_newWithConfig(&cfg);
    }
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    for(int i = 0; i < 50 && r != UA_STATUSCODE_GOOD; i++) {
        r = UA_Client_connectUsername(c, url, user, PASSWORD);
        if(r != UA_STATUSCODE_GOOD)
            (void)usleep(100000);
    }
    if(!CHECK_EQ_INT(r, UA_STATUSCODE_GOOD)) {
        UA_Client_delete(c);
        c = NULL;
    }
    return c;
}

/* What the Manager reads for the user: the bits and the status bar's text */
static void check_user(const char *user, guint32 want, const char *text) {
    UA_Client *c = connect_as(user);
    if(!CHECK(c != NULL))
        return;
    ogm_server_job j = {0};
    CHECK_EQ_INT(ogm_job_server(c, &j), UA_STATUSCODE_GOOD);
    CHECK(j.rightsRead);
    guint32 got = j.roles & (BITS | OGM_REGISTER_PROVES_NO_ROLE);
    if(!CHECK_EQ_INT(got, want))
        fprintf(stderr, "%s may 0x%x, expected 0x%x\n", user, got, want);
    char *t = ogm_user_text(user, j.roles);
    if(!CHECK(strcmp(t, text) == 0))
        fprintf(stderr, "status bar '%s', expected '%s'\n", t, text);
    g_free(t);
    g_free(j.serverName);
    (void)UA_Client_disconnect(c);
    UA_Client_delete(c);
}

static void with_hook(void) {
    check_user("registrar", BITS | OGM_REGISTER_PROVES_NO_ROLE, "registrar");
    check_user("plain", BITS | OGM_REGISTER_PROVES_NO_ROLE, "plain");
}

static void without_hook(void) {
    check_user("registrar", BITS, "registrar (DiscoveryAdmin)");
    check_user("plain", 0, "plain");
}

static void unknown_answer(void) {
    check_user("registrar", BITS | OGM_REGISTER_PROVES_NO_ROLE, "registrar");
    check_user("plain", 0, "plain");
}

static bool never(void *ctx, const gds_caller *c, const gds_registration_change *ch) {
    (void)ctx, (void)c, (void)ch;
    return false;
}

static void *loop_main(void *arg) {
    CHECK(gds_server_run(arg, &running) == GDS_OK);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

static bool own_property(gds_server *s) {
    UA_Boolean yes = true;
    UA_VariableAttributes va = UA_VariableAttributes_default;
    UA_Variant_setScalar(&va.value, &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    va.dataType = UA_TYPES[UA_TYPES_BOOLEAN].typeId;
    return UA_Server_addVariableNode(
               gds_server_ua(s),
               UA_NODEID_STRING(1, "Directory.RegisterNeedsDiscoveryAdmin"),
               UA_NS0ID(OBJECTSFOLDER), UA_NS0ID(ORGANIZES), UA_QUALIFIEDNAME(1, "Mine"),
               UA_NS0ID(BASEDATAVARIABLETYPE), va, NULL, NULL) == UA_STATUSCODE_GOOD;
}

static void serve(const gds_server_config *cfg, bool hook, bool ownNode, void (*cases)(void)) {
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return;
    if(hook)
        CHECK(gds_server_set_registration_rights_hook(s, never, NULL) == GDS_OK);
    if(ownNode)
        CHECK(own_property(s));
    running = true;
    pthread_t loop;
    if(CHECK(pthread_create(&loop, NULL, loop_main, s) == 0)) {
        cases();
        (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                         UA_DateTime_nowMonotonic(), NULL);
        (void)pthread_join(loop, NULL);
    }
    gds_server_delete(s);
}

static bool load_users(const char *dir, gds_users *users) {
    char path[1200], hash[256], text[1024];
    if(!CHECK(gds_password_hash((const uint8_t *)PASSWORD, strlen(PASSWORD), 10000, hash,
                                sizeof(hash)) == GDS_OK))
        return false;
    (void)snprintf(text, sizeof(text), "registrar DiscoveryAdmin %s\nplain - %s\n", hash, hash);
    return CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) &&
           CHECK(gds_file_write_atomic(path, text, strlen(text), 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, users) == GDS_OK);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1100], caDir[1100];
    static uint8_t pw[] = "ogm-hook-ca-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    static gds_users users;
    if(!CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK) ||
       !CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK) ||
       !CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK) ||
       !load_users(argv[1], &users))
        return CHECK_DONE();
    (void)unlink(db);
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    if(CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) &&
       CHECK(gds_store_open(db, &st) == GDS_OK) &&
       CHECK(make_cert(TEST_URI, &serverCert, &serverKey)) &&
       CHECK(make_cert(TEST_URI ":client", &clientCert, &clientKey))) {
        gds_server_config cfg = {0};
        cfg.port = (UA_UInt16)(6600 + getpid() % 100);
        cfg.loopbackOnly = true;
        cfg.applicationUri = TEST_URI;
        cfg.productUri = "urn:opengds:test";
        cfg.applicationName = "OpenGDS Manager hook test";
        cfg.ownCert = (gds_buf){serverCert.data, serverCert.length};
        cfg.ownKey = (gds_buf){serverKey.data, serverKey.length};
        cfg.store = st;
        cfg.ca = ca;
        cfg.users = &users;
        cfg.approval = GDS_APPROVE_RENEWALS;
        (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)cfg.port);
        serve(&cfg, true, false, with_hook);
        serve(&cfg, false, false, without_hook);
        serve(&cfg, false, true, unknown_answer);
    }
    UA_ByteString_clear(&serverCert);
    UA_ByteString_clear(&serverKey);
    UA_ByteString_clear(&clientCert);
    UA_ByteString_clear(&clientKey);
    gds_store_close(st);
    gds_ca_close(ca);
    return CHECK_DONE();
}
