/* OpenGDS Auditor client profile - the DiscoveryUrl parser and the search
 * for its host in a CSR (CLI-REG-02, CLI-REG-03, CLI-CSR-05).
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <string.h>

#include "csr_check.h"
#include "disc_url.h"
#include "x509util.h"
#include "common/banned.h"

static int failures;

static void check(bool ok, const char *what, const char *arg) {
    if(!ok) {
        fprintf(stderr, "FAILED: %s: %s\n", what, arg);
        failures++;
    }
}

static void urls(void) {
    static const struct {
        const char *url;
        bool ok, reverse;
        const char *host;
        size_t ipLen;
    } t[] = {{"opc.tcp://plc1:4840", true, false, "plc1", 0},
             {"opc.tcp://PLC1.Plant.Example.:4840/a/b", true, false, "plc1.plant.example", 0},
             {"rcp+opc.tcp://hmi:4841", true, true, "hmi", 0},
             {"RCP+opc.tcp://hmi", true, true, "hmi", 0},
             {"https://plc1/ua?x=1", true, false, "plc1", 0},
             {"opc.tcp://192.168.1.5:4840", true, false, "192.168.1.5", 4},
             {"opc.tcp://[2001:DB8::1]:4840", true, false, "2001:db8::1", 16},
             {"rcp+opc.tcp://[::1]", true, true, "::1", 16},
             {"opc.tcp://", false, false, "", 0},
             {"opc.tcp://:4840", false, false, "", 0},
             {"plc1:4840", false, false, "", 0},
             {"", false, false, "", 0},
             {"rcp+", false, true, "", 0}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        disc_url u;
        bool ok = disc_url_parse(t[i].url, strlen(t[i].url), &u);
        check(ok == t[i].ok && u.reverse == t[i].reverse && u.ipLen == t[i].ipLen &&
                  strcmp(u.host, t[i].host) == 0,
              "parse", t[i].url);
    }
    static char big[DISC_URL_MAX + 32];
    disc_url u;
    memset(big, 'a', sizeof(big));
    for(size_t i = 0; i < 10; i++)
        big[i] = "opc.tcp://"[i];
    check(!disc_url_parse(big, sizeof(big), &u), "parse", "a URL that is too long");
    check(!disc_url_parse("opc.tcp://a\0b", 13, &u), "parse", "a URL with a NUL");
    check(!disc_url_parse(NULL, 0, &u), "parse", "NULL");
}

/* The CSR of a key with one name; does it name the URL's host? */
static void hosts(void) {
    static const struct {
        const char *name, *url;
        csr_host want;
    } t[] = {{"Plc1.Plant.Example.", "opc.tcp://plc1.plant.example:4840", CSR_HOST_NAMED},
             {"plc1", "opc.tcp://PLC1.:4840", CSR_HOST_NAMED},
             {"plc1", "rcp+opc.tcp://plc1:4840", CSR_HOST_NAMED},
             {"plc1", "opc.tcp://plc10:4840", CSR_HOST_MISSING},
             {"plc1", "opc.tcp://192.168.1.5:4840", CSR_HOST_MISSING},
             {"192.168.1.5", "opc.tcp://192.168.1.5:4840", CSR_HOST_NAMED},
             {"192.168.1.5", "opc.tcp://192.168.1.50:4840", CSR_HOST_MISSING},
             {"2001:db8:0:0::1", "opc.tcp://[2001:DB8::1]:4840", CSR_HOST_NAMED},
             {"::1", "opc.tcp://127.0.0.1:4840", CSR_HOST_MISSING},
             {NULL, "opc.tcp://plc1:4840", CSR_HOST_MISSING}};
    gds_buf key = {0};
    if(x509_new_rsa_key(2048, &key) != GDS_OK) {
        check(false, "key", "");
        return;
    }
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        gds_buf csr = {0};
        disc_url u;
        bool made = x509_make_csr(&key, "test", "urn:opengds:test:disc-url", t[i].name, &csr) == GDS_OK;
        check(made && disc_url_parse(t[i].url, strlen(t[i].url), &u) &&
                  csr_names_host(&csr, &u) == t[i].want,
              t[i].name ? t[i].name : "no name", t[i].url);
        gds_buf_free(&csr);
    }
    gds_buf none = {0};
    disc_url u;
    check(disc_url_parse("opc.tcp://plc1", 14, &u) && csr_names_host(&none, &u) == CSR_HOST_MISSING,
          "no CSR", "");
    gds_buf_free_secret(&key);
}

int main(void) {
    urls();
    hosts();
    if(failures)
        return 1;
    printf("DiscoveryUrl and CSR host tests passed\n");
    return 0;
}
