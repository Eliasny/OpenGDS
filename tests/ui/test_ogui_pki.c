/* OpenGDS frontends' shared base: which new certificate of a trusted server
 * is accepted without a question (ogui_pki_is_renewal, src/ui/ogui_pki.c),
 * on certificates made here. It uses the certificate store of XDG_CONFIG_HOME
 * and empties it.
 * SPDX-License-Identifier: MPL-2.0 */
#include <glib.h>

#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogui_pki.h"
#include "ui_certs.h"

#include "common/banned.h"

#define APP_URI "urn:opengds:test:ui-pki:server"

/* The trusted certificate is OLD, of CA; the others are shown by a server */
enum {
    CA,       /* the CA */
    TWIN,     /* another CA with the same subject name */
    ENDED,    /* a CA whose certificate has expired */
    OLD,      /* trusted */
    RENEWED,  /* later, of CA */
    EARLIER,  /* of CA, before OLD */
    TWINS,    /* later, of TWIN */
    OTHERAPP, /* later, of CA, another ApplicationUri */
    FUTURE,   /* of CA, not valid yet */
    PAST,     /* later than OLD, of CA, expired */
    SIGNSCA,  /* later, of CA, the application's ApplicationUri, a CA itself */
    ENDEDOLD, /* trusted, of ENDED */
    ENDEDNEW, /* later, of ENDED */
    CERTS,
    NONE = CERTS
};

static test_cert C[CERTS];

/* Signs c again, with a notAfter `secs` from now */
static gboolean ends(test_cert *c, const test_cert *issuer, long secs) {
    unsigned char *der = NULL;
    const int n = X509_gmtime_adj(X509_getm_notAfter(c->x), secs) &&
                          X509_sign(c->x, issuer ? issuer->key : c->key, EVP_sha256()) > 0
                      ? i2d_X509(c->x, &der)
                      : -1;
    if(n > 0) {
        g_bytes_unref(c->der);
        c->der = g_bytes_new(der, (gsize)n);
    }
    OPENSSL_free(der);
    return n > 0;
}

/* A CA certificate that has the application's ApplicationUri too */
static gboolean make_signing_app(test_cert *c, const test_cert *issuer) {
    return test_cert_make(c, "server", issuer, NULL, -100000, 0) &&
           test_cert_ext(c->x, issuer->x, NID_subject_alt_name, "URI:" APP_URI) &&
           test_cert_ext(c->x, issuer->x, NID_key_usage, "critical,keyCertSign,cRLSign") &&
           ends(c, issuer, 86400);
}

static gboolean make_certs(void) {
    return test_cert_make(&C[CA], "CA", NULL, NULL, -600000, 0) &&
           test_cert_make(&C[TWIN], "CA", NULL, NULL, -600000, 0) &&
           test_cert_make(&C[ENDED], "Ended CA", NULL, NULL, -600000, 0) &&
           ends(&C[ENDED], NULL, -60) &&
           test_cert_make(&C[OLD], "server", &C[CA], APP_URI, -300000, 0) &&
           test_cert_make(&C[RENEWED], "server", &C[CA], APP_URI, -200000, 0) &&
           test_cert_make(&C[EARLIER], "server", &C[CA], APP_URI, -400000, 0) &&
           test_cert_make(&C[TWINS], "server", &C[TWIN], APP_URI, -200000, 0) &&
           test_cert_make(&C[OTHERAPP], "server", &C[CA], APP_URI ":other", -200000, 0) &&
           test_cert_make(&C[FUTURE], "server", &C[CA], APP_URI, 3600, 0) &&
           test_cert_make(&C[PAST], "server", &C[CA], APP_URI, -200000, 0) &&
           ends(&C[PAST], &C[CA], -60) && make_signing_app(&C[SIGNSCA], &C[CA]) &&
           test_cert_make(&C[ENDEDOLD], "server", &C[ENDED], APP_URI, -300000, 0) &&
           test_cert_make(&C[ENDEDNEW], "server", &C[ENDED], APP_URI, -200000, 0);
}

static const struct {
    const char *what;
    int trusted, shown, after; /* after: sent behind `shown`, or NONE */
    gboolean renewal;
} cases[] = {
    {"a renewal", OLD, RENEWED, CA, TRUE},
    {"the trusted certificate itself", OLD, OLD, CA, FALSE},
    {"the same CA, the older certificate", OLD, EARLIER, CA, FALSE},
    {"another CA with the same name", OLD, TWINS, TWIN, FALSE},
    {"another CA's certificate, the trusted one's CA behind it", OLD, TWINS, CA, FALSE},
    {"no CA certificate", OLD, RENEWED, NONE, FALSE},
    {"a second certificate that is no CA", OLD, RENEWED, EARLIER, FALSE},
    {"another ApplicationUri", OLD, OTHERAPP, CA, FALSE},
    {"not valid yet", OLD, FUTURE, CA, FALSE},
    {"expired", OLD, PAST, CA, FALSE},
    {"a CA certificate as the server's", OLD, SIGNSCA, CA, FALSE},
    {"an expired CA certificate", ENDEDOLD, ENDEDNEW, ENDED, FALSE},
};

static void run_case(size_t i) {
    test_pki_empty();
    CHECK(ogui_pki_trust(C[cases[i].trusted].der, NULL));
    GBytes *chain = test_join(C[cases[i].shown].der,
                              cases[i].after == NONE ? NULL : C[cases[i].after].der);
    ogui_cert_info old;
    const gboolean renewal = ogui_pki_is_renewal(chain, &old);
    if(!CHECK(renewal == cases[i].renewal))
        printf("case: %s\n", cases[i].what);
    CHECK_EQ_INT(test_pki("trusted", FALSE), 1); /* it stores nothing */
    g_bytes_unref(chain);
}

int main(void) {
    if(!g_getenv("XDG_CONFIG_HOME")) {
        fprintf(stderr, "test_ogui_pki: XDG_CONFIG_HOME is not set\n");
        return 2;
    }
    if(CHECK(make_certs())) {
        for(size_t i = 0; i < G_N_ELEMENTS(cases); i++)
            run_case(i);
        /* nothing trusted: nothing is renewed */
        test_pki_empty();
        GBytes *chain = test_join(C[RENEWED].der, C[CA].der);
        ogui_cert_info old;
        CHECK(!ogui_pki_is_renewal(chain, &old));
        g_bytes_unref(chain);
    }
    for(size_t i = 0; i < G_N_ELEMENTS(C); i++)
        test_cert_free(&C[i]);
    return CHECK_DONE();
}
