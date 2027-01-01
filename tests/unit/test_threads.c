/* OpenGDS unit test: gds_server_new makes no thread; the first turn of the
 * server's loop makes the signing worker and, when a provider's calls want
 * it, the pool. A program confines itself in between (gds_server.h). The
 * threads are counted in /proc/self/task, so this runs on Linux only.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>

#include <dirent.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "gds_internal.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:threads"

static bool own_cert(UA_ByteString *cert, UA_ByteString *key) {
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS test"), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    UA_StatusCode r = UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2,
                                           UA_CERTIFICATEFORMAT_DER, NULL, key, cert);
    return r == UA_STATUSCODE_GOOD;
}

/* The threads of this process; -1 without /proc/self/task. */
static int threads(void) {
    DIR *d = opendir("/proc/self/task");
    if(!d)
        return -1;
    int n = 0;
    const struct dirent *e;
    while((e = readdir(d)) != NULL)
        n += e->d_name[0] != '.';
    (void)closedir(d);
    return n;
}

/* A joined thread can stay listed for a moment. */
static int threads_back_to(int want) {
    int n = threads();
    for(int i = 0; i < 1000 && n != want; i++) {
        (void)usleep(1000);
        n = threads();
    }
    return n;
}

static void *nothing(void *p) {
    return p;
}

static gds_status grant_nothing(void *ctx, const gds_caller *c, gds_privilege_set *set) {
    (void)ctx;
    (void)c;
    (void)set;
    return GDS_OK;
}

static bool approve(void *ctx, const gds_caller *c, const UA_NodeId *applicationId) {
    (void)ctx;
    (void)c;
    (void)applicationId;
    return false;
}

/* One turn of the loop, as a program that turns it itself makes it. */
static void turn(gds_server *s) {
    CHECK(UA_Server_run_startup(gds_server_ua(s)) == UA_STATUSCODE_GOOD);
    (void)UA_Server_run_iterate(gds_server_ua(s), false);
}

static void end(gds_server *s, int before) {
    CHECK(UA_Server_run_shutdown(gds_server_ua(s)) == UA_STATUSCODE_GOOD);
    gds_server_delete(s);
    CHECK_EQ_INT(threads_back_to(before), before);
}

static void test_worker(const gds_server_config *cfg) {
    const int before = threads();
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return;
    CHECK_EQ_INT(threads(), before);
    turn(s);
    CHECK_EQ_INT(threads(), before + 1);
    (void)UA_Server_run_iterate(gds_server_ua(s), false);
    CHECK_EQ_INT(threads(), before + 1);
    end(s, before);
}

/* A provider set before the loop turns */
static void test_pool_wanted(const gds_server_config *cfg) {
    static const gds_privilege_provider p = {GDS_PLUGIN_ABI_MAJOR, GDS_PLUGIN_ABI_MINOR,
                                             sizeof(gds_privilege_provider), NULL, grant_nothing};
    const int before = threads();
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return;
    CHECK(gds_server_add_privilege_provider(s, &p) == GDS_OK);
    CHECK(gds_server_set_approval_hook(s, approve, NULL) == GDS_OK); /* wants the pool */
    CHECK_EQ_INT(threads(), before);
    turn(s);
    CHECK_EQ_INT(threads(), before + 1 + GDS_PLUGIN_WORKERS);
    end(s, before);
}

/* One set once the threads are up starts the pool at once */
static void test_pool_late(const gds_server_config *cfg) {
    const int before = threads();
    gds_server *s = NULL;
    if(!CHECK(gds_server_new(cfg, &s) == GDS_OK) || !s)
        return;
    turn(s);
    CHECK_EQ_INT(threads(), before + 1);
    CHECK(gds_server_set_approval_hook(s, approve, NULL) == GDS_OK);
    CHECK_EQ_INT(threads(), before + 1 + GDS_PLUGIN_WORKERS);
    end(s, before);
}

int main(int argc, char **argv) {
    if(argc < 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    if(threads() < 0) {
        printf("skipped: no /proc/self/task here\n");
        return 77;
    }
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "threads-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) ||
       !CHECK(gds_store_open(db, &st) == GDS_OK) || !CHECK(own_cert(&cert, &key)))
        return CHECK_DONE();

    static gds_users users;
    gds_server_config cfg = {0};
    cfg.port = 0;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS threads test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;

    /* a thread sanitizer makes a thread of its own with the first one */
    pthread_t first;
    if(CHECK(pthread_create(&first, NULL, nothing, NULL) == 0))
        CHECK(pthread_join(first, NULL) == 0);
    (void)usleep(10000);

    test_worker(&cfg);
    test_pool_wanted(&cfg);
    test_pool_late(&cfg);

    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_store_close(st);
    gds_ca_close(ca);
    return CHECK_DONE();
}
