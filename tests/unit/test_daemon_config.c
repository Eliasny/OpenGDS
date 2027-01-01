/* OpenGDS unit test: opengdsd configuration parser.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "check.h"
#include "common/buf.h"
#include "config.h"
#include "common/banned.h"

#define BASE                                                                             \
    "application_uri = urn:test:gds\n"                                                   \
    "data_dir = /var/lib/opengds\n"                                                      \
    "users_file = /etc/opengds/users\n"                                                  \
    "ca_dir = /var/lib/opengds-signer/ca\n"

static gds_status parse(const char *t, gdsd_config *c, unsigned *line) {
    return gdsd_config_parse(t, strlen(t), c, line);
}

static void test_ok(void) {
    gdsd_config c;
    unsigned line = 9;
    CHECK(parse("# comment\n\n" BASE "  port =  4840 \r\nloopback_only=true\n"
                "signer = /usr/libexec/opengds-signer\napproval = manual",
                &c, &line) == GDS_OK);
    CHECK_EQ_INT(line, 0);
    CHECK(strcmp(c.applicationUri, "urn:test:gds") == 0);
    CHECK(strcmp(c.signer, "/usr/libexec/opengds-signer") == 0);
    CHECK_EQ_INT(c.port, 4840);
    CHECK(c.loopbackOnly && c.approval == GDSD_APPROVE_MANUAL);
    CHECK(strcmp(c.applicationName, "OpenGDS") == 0); /* default */
    CHECK(parse(BASE, &c, &line) == GDS_OK && c.port == 58810 &&
          c.approval == GDSD_APPROVE_RENEWALS); /* default */
    CHECK(parse(BASE "approval = auto\n", &c, &line) == GDS_OK && c.approval == GDSD_APPROVE_AUTO);
    /* the plan's 500 concurrent Sessions by default */
    CHECK(parse(BASE, &c, &line) == GDS_OK && c.maxSessions == 500);
    CHECK(parse(BASE "max_sessions = 1000\n", &c, &line) == GDS_OK && c.maxSessions == 1000);
    CHECK(parse(BASE, &c, &line) == GDS_OK && c.renewBeforeDays == 30);
    CHECK(parse(BASE "renew_before_days = 1\n", &c, &line) == GDS_OK && c.renewBeforeDays == 1);
    CHECK(parse(BASE "renew_before_days = 3650\n", &c, &line) == GDS_OK &&
          c.renewBeforeDays == 3650);
    /* the AuthorizationService: off by default (Elias 2026-11-09), 1 h and
     * 24 h token lifetimes */
    CHECK(parse(BASE, &c, &line) == GDS_OK && !c.authorizationService &&
          c.authorizationServiceUri[0] == '\0' && c.accessTokenLifetime == 3600 &&
          c.refreshTokenLifetime == 86400);
    CHECK(parse(BASE "authorization_service = true\nauthorization_service_uri = urn:test:az\n"
                     "access_token_lifetime = 60\nrefresh_token_lifetime = 0\n",
                &c, &line) == GDS_OK &&
          c.authorizationService && strcmp(c.authorizationServiceUri, "urn:test:az") == 0 &&
          c.accessTokenLifetime == 60 && c.refreshTokenLifetime == 0);
}

/* hostname takes every name and address the GDS is reached at, and
 * push_hostname_check what the push engine does about a wrong one */
static void test_hosts(void) {
    gdsd_config c;
    unsigned line = 0;
    CHECK(parse(BASE, &c, &line) == GDS_OK && c.hostname[0] == '\0' && c.nMoreHosts == 0 &&
          !c.pushEnforceHostname);
    CHECK(parse(BASE "hostname = gds.example\n", &c, &line) == GDS_OK &&
          strcmp(c.hostname, "gds.example") == 0 && c.nMoreHosts == 0);
    CHECK(parse(BASE "hostname = gds.example , 10.0.0.7,[2001:db8::7],gds_2\n", &c, &line) ==
              GDS_OK &&
          strcmp(c.hostname, "gds.example") == 0 && c.nMoreHosts == 3 &&
          strcmp(c.moreHosts[0], "10.0.0.7") == 0 &&
          strcmp(c.moreHosts[1], "2001:db8::7") == 0 && strcmp(c.moreHosts[2], "gds_2") == 0);
    CHECK(parse(BASE "hostname = a,b,c,d,e,f,g,h\n", &c, &line) == GDS_OK && c.nMoreHosts == 7);
    /* one dot at the end of a name is not stored */
    CHECK(parse(BASE "hostname = gds.example.com.,a-b.example.\n", &c, &line) == GDS_OK &&
          strcmp(c.hostname, "gds.example.com") == 0 && c.nMoreHosts == 1 &&
          strcmp(c.moreHosts[0], "a-b.example") == 0);
    static const char *const bad[] = {
        "hostname = a,b,c,d,e,f,g,h,i\n", /* too many */
        "hostname = a,,b\n",           "hostname = a,\n",     "hostname = a b\n",
        "hostname = opc.tcp://a\n",    "hostname = a:4840\n", "hostname = a/b\n",
        "hostname = .\n",             "hostname = a..b\n",   "hostname = a..\n",
        "hostname = -a.example\n",    "hostname = a-.example\n",
        "hostname = gds, .example\n",
    };
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char text[1024];
        CHECK(gds_path(text, sizeof(text), "%s%s", BASE, bad[i]) == GDS_OK);
        if(!CHECK(parse(text, &c, &line) == GDS_EINVAL && line == 5))
            fprintf(stderr, "  %s", bad[i]);
    }
    CHECK(parse(BASE "push_hostname_check = enforce\n", &c, &line) == GDS_OK &&
          c.pushEnforceHostname);
    CHECK(parse(BASE "push_hostname_check = report\n", &c, &line) == GDS_OK &&
          !c.pushEnforceHostname);
    CHECK(parse(BASE "push_hostname_check = off\n", &c, &line) == GDS_EINVAL && line == 5);
}

/* The refused entry of hostname is named, without the spaces around it */
static void test_refused_host(void) {
    gdsd_config c;
    unsigned line = 0;
    CHECK(parse(BASE "hostname = gds.example, -old ,192.0.2.7\n", &c, &line) == GDS_EINVAL &&
          c.hostRefused && strcmp(c.refusedHost, "-old") == 0);
    CHECK(parse(BASE "port = 70000\n", &c, &line) == GDS_EINVAL && !c.hostRefused);
}

/* application_uri is a URI, as one that registers has to be */
static void test_application_uri(void) {
    gdsd_config c;
    unsigned line = 0;
#define REST                                                                             \
    "data_dir = /var/lib/opengds\n"                                                      \
    "users_file = /etc/opengds/users\n"                                                  \
    "ca_dir = /var/lib/opengds-signer/ca\n"
    static const char *const good[] = {"urn:plant:gds", "https://gds.example/ua"};
    for(size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        char text[1024];
        CHECK(gds_path(text, sizeof(text), "%sapplication_uri = %s \r\n", REST, good[i]) ==
              GDS_OK);
        CHECK(parse(text, &c, &line) == GDS_OK && !c.uriRefused &&
              strcmp(c.applicationUri, good[i]) == 0);
    }
    static const struct {
        const char *value, *shown;
    } bad[] = {{"mygds", "mygds"},
               {"urn:a b", "urn:a b"},
               {"urn:\xc3\xa4", "urn:??"},
               {"", ""}};
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char text[1024];
        CHECK(gds_path(text, sizeof(text), "# line 1\napplication_uri = %s\n%s", bad[i].value,
                       REST) == GDS_OK);
        if(!CHECK(parse(text, &c, &line) == GDS_EINVAL && line == 2 && c.uriRefused &&
                  !c.hostRefused && strcmp(c.refusedUri, bad[i].shown) == 0))
            fprintf(stderr, "  '%s'\n", bad[i].value);
    }
    /* the longest, and one byte more; 80 bytes of it are shown */
    char uri[GDSD_MAX_URI + 2], text[4096], shown[GDSD_URI_SHOWN + sizeof("...")];
    memset(uri, 'a', sizeof(uri));
    memcpy(uri, "urn:", 4);
    uri[GDSD_MAX_URI] = '\0';
    CHECK(gds_path(text, sizeof(text), "%sapplication_uri = %s\n", REST, uri) == GDS_OK);
    CHECK(parse(text, &c, &line) == GDS_OK && strcmp(c.applicationUri, uri) == 0);
    uri[GDSD_MAX_URI] = 'a';
    uri[GDSD_MAX_URI + 1] = '\0';
    CHECK(gds_path(text, sizeof(text), "%sapplication_uri = %s\n", REST, uri) == GDS_OK);
    CHECK(gds_path(shown, sizeof(shown), "%.*s...", GDSD_URI_SHOWN, uri) == GDS_OK);
    CHECK(parse(text, &c, &line) == GDS_EINVAL && line == 4 && c.uriRefused &&
          strcmp(c.refusedUri, shown) == 0);
    /* 80 bytes are shown whole */
    uri[GDSD_URI_SHOWN] = '\0';
    uri[3] = '.';
    CHECK(gds_path(text, sizeof(text), "%sapplication_uri = %s\n", REST, uri) == GDS_OK);
    CHECK(parse(text, &c, &line) == GDS_EINVAL && strcmp(c.refusedUri, uri) == 0);
#undef REST
}

/* Values a key does not accept. */
static void test_bad_values(void) {
    gdsd_config c;
    unsigned line = 0;
    CHECK(parse(BASE "colour = blue\n", &c, &line) == GDS_EINVAL && line == 5);
    CHECK(parse(BASE "port = 70000\n", &c, &line) == GDS_EINVAL && line == 5);
    CHECK(parse(BASE "approval = sometimes\n", &c, &line) == GDS_EINVAL && line == 5);
    CHECK(parse(BASE "auto_approve = true\n", &c, &line) == GDS_EINVAL); /* the T1 key is gone */
    CHECK(parse(BASE "port = 12x\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "loopback_only = yes\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "max_sessions = 0\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "max_sessions = 1001\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "renew_before_days = 0\n", &c, &line) == GDS_EINVAL && line == 5);
    CHECK(parse(BASE "renew_before_days = 3651\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "access_token_lifetime = 59\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "access_token_lifetime = 86401\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "access_token_lifetime = 0\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "refresh_token_lifetime = 2592001\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "refresh_token_lifetime = -1\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "authorization_service = on\n", &c, &line) == GDS_EINVAL);
}

static void test_refused(void) {
    gdsd_config c;
    unsigned line = 0;
    CHECK(parse(BASE "signer = relative/path\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "data_dir = /again\n", &c, &line) == GDS_EINVAL && line == 5);
    CHECK(parse(BASE "hostname =\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "no equals sign\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "signer = /s\nsigner_socket = /run/s.sock\n", &c, &line) == GDS_EINVAL &&
          line == 0); /* exclusive */
    CHECK(parse(BASE "signer_socket = /run/opengds/signer.sock\n", &c, &line) == GDS_OK &&
          strcmp(c.signerSocket, "/run/opengds/signer.sock") == 0);
    CHECK(parse(BASE "hostname = a\x01" "b\n", &c, &line) == GDS_EINVAL);
    CHECK(parse("data_dir = /x\nusers_file = /u\nca_dir = /c\n", &c, &line) == GDS_EINVAL &&
          line == 0); /* application_uri missing */
    static const char nul[] = BASE "hostname = a\0b\n";
    CHECK(gdsd_config_parse(nul, sizeof(nul) - 1, &c, &line) == GDS_EINVAL && line == 5);
    char longValue[GDSD_MAX_VALUE + 10];
    memset(longValue, 'a', sizeof(longValue) - 1);
    longValue[sizeof(longValue) - 1] = '\0';
    char text[4096];
    CHECK(gds_path(text, sizeof(text), "%shostname = %s\n", BASE, longValue) == GDS_OK);
    CHECK(parse(text, &c, &line) == GDS_EINVAL && line == 5);
}

/* keycred_service: the one repeatable key (OPC 10000-12 §8.5). */
static void test_keycred(void) {
    gdsd_config c;
    unsigned line = 0;
    CHECK(parse(BASE, &c, &line) == GDS_OK && c.nKeycred == 0);
    CHECK(parse(BASE "keycred_service = mqtt urn:test:broker http://a/P1,http://a/P2\n"
                     "keycred_service  =  amqp-1  urn:test:amqp   urn:p:x \n",
                &c, &line) == GDS_OK);
    CHECK_EQ_INT(c.nKeycred, 2);
    CHECK(strcmp(c.keycred[0].name, "mqtt") == 0);
    CHECK(strcmp(c.keycred[0].resourceUri, "urn:test:broker") == 0);
    CHECK_EQ_INT(c.keycred[0].nProfiles, 2);
    CHECK(strcmp(c.keycred[0].profiles + c.keycred[0].profile[0], "http://a/P1") == 0);
    CHECK(strcmp(c.keycred[0].profiles + c.keycred[0].profile[1], "http://a/P2") == 0);
    CHECK(strcmp(c.keycred[1].name, "amqp-1") == 0 && c.keycred[1].nProfiles == 1);
    CHECK(strcmp(c.keycred[1].profiles, "urn:p:x") == 0);
    static const char *const bad[] = {
        "keycred_service = mqtt urn:test:broker\n",               /* no profiles */
        "keycred_service = mqtt urn:test:broker urn:p extra\n",   /* four words */
        "keycred_service = mq/tt urn:test:broker urn:p\n",        /* name */
        "keycred_service = mqtt broker urn:p\n",                  /* not a URI */
        "keycred_service = mqtt urn:b urn:p,,urn:q\n",            /* empty profile */
        "keycred_service = mqtt urn:b urn:p,\n",                  /* empty profile */
        "keycred_service = mqtt urn:b nouri\n",                   /* profile not a URI */
        "keycred_service = m urn:b urn:p\nkeycred_service = m urn:c urn:p\n", /* same name */
        "keycred_service = m urn:b u:1,u:2,u:3,u:4,u:5,u:6,u:7,u:8,u:9\n",    /* 9 profiles */
    };
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char t[1024];
        CHECK(gds_path(t, sizeof(t), "%s%s", BASE, bad[i]) == GDS_OK);
        CHECK(parse(t, &c, &line) == GDS_EINVAL);
    }
    char many[2048] = BASE;
    for(int i = 0; i <= GDSD_MAX_KC; i++) {
        char l[128];
        CHECK(gds_path(l, sizeof(l), "keycred_service = s%d urn:b urn:p\n", i) == GDS_OK);
        strncat(many, l, sizeof(many) - strlen(many) - 1);
    }
    CHECK(parse(many, &c, &line) == GDS_EINVAL && line == 5 + GDSD_MAX_KC); /* 9th line */
}

/* mDNS announce keys (src/disc/disc_mdns.h) */
static void test_mdns(void) {
    gdsd_config c;
    unsigned line = 0;
    CHECK(parse(BASE, &c, &line) == GDS_OK && !c.mdns && !c.mdnsServerName[0] &&
          !c.mdnsInterface[0]); /* off by default (Part 12 §5.2) */
    CHECK(parse(BASE "mdns = true\nmdns_server_name = Plant GDS\nmdns_interface = 192.0.2.10\n",
                &c, &line) == GDS_OK);
    CHECK(c.mdns && strcmp(c.mdnsServerName, "Plant GDS") == 0 &&
          strcmp(c.mdnsInterface, "192.0.2.10") == 0);
    CHECK(parse(BASE "mdns_server_name = Kontrollhalle \xc3\xa4\n", &c, &line) == GDS_OK);
    /* nothing on the subnet could reach a loopback-only GDS */
    CHECK(parse(BASE "mdns = true\nloopback_only = true\n", &c, &line) == GDS_EINVAL &&
          line == 0);
    CHECK(parse(BASE "mdns = yes\n", &c, &line) == GDS_EINVAL && line == 5);
    CHECK(parse(BASE "mdns_server_name = gds.example.com\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "mdns_interface = eth0\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "mdns_interface = 2001:db8::1\n", &c, &line) == GDS_EINVAL);
    CHECK(parse(BASE "mdns_server_name = bad \xc3\n", &c, &line) == GDS_EINVAL); /* UTF-8 */
    char name[80];
    memset(name, 'n', 64);
    name[64] = '\0'; /* one byte above a DNS label */
    char text[1024];
    CHECK(gds_path(text, sizeof(text), "%smdns_server_name = %s\n", BASE, name) == GDS_OK);
    CHECK(parse(text, &c, &line) == GDS_EINVAL);
    name[63] = '\0';
    CHECK(gds_path(text, sizeof(text), "%smdns_server_name = %s\n", BASE, name) == GDS_OK);
    CHECK(parse(text, &c, &line) == GDS_OK);
}

int main(void) {
    test_ok();
    test_keycred();
    test_mdns();
    test_hosts();
    test_refused_host();
    test_application_uri();
    test_bad_values();
    test_refused();
    return CHECK_DONE();
}
