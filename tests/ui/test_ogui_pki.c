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

/* What is trusted and what a server shows */
enum {
    CA,       /* the CA */
    TWIN,     /* another CA with the same subject name */
    ENDED,    /* a CA whose certificate has expired */
    SUB,      /* a CA whose certificate CA issued */
    NOCA,     /* a self-signed certificate that is no CA's */
    OLD,      /* of CA */
    RENEWED,  /* later, of CA */
    EARLIER,  /* of CA, before OLD */
    TWINS,    /* later than OLD, of TWIN */
    TWINSNEW, /* later than TWINS, of TWIN */
    OTHERAPP, /* later, of CA, another ApplicationUri */
    FUTURE,   /* of CA, not valid yet */
    PAST,     /* later than OLD, of CA, expired */
    SIGNSCA,  /* later, of CA, the application's ApplicationUri, a CA itself */
    ENDEDOLD, /* of ENDED */
    ENDEDNEW, /* later, of ENDED */
    SUBOLD,   /* of SUB */
    SUBNEW,   /* later, of SUB */
    NOCAOLD,  /* signed by NOCA */
    NOCANEW,  /* later, signed by NOCA */
    NOIDOLD,  /* as OLD, without an authority key identifier */
    WRONGOLD, /* as OLD, its authority key identifier names TWIN's key */
    WRONGNEW, /* as RENEWED, its authority key identifier names TWIN's key */
    CERTS,
    NONE = CERTS
};

static test_cert C[CERTS];

/* Signs c again, with a notAfter `secs` from now */
static gboolean ends(test_cert *c, const test_cert *issuer, long secs) {
    return X509_gmtime_adj(X509_getm_notAfter(c->x), secs) && test_cert_sign(c, issuer);
}

/* A CA certificate that has the application's ApplicationUri too */
static gboolean make_signing_app(test_cert *c, const test_cert *issuer) {
    return test_cert_make(c, "server", issuer, NULL, -100000, 0) &&
           test_cert_ext(c->x, issuer->x, NID_subject_alt_name, "URI:" APP_URI) &&
           ends(c, issuer, 86400);
}

static gboolean make_cas(void) {
    return test_cert_make(&C[CA], "CA", NULL, NULL, -600000, 0) &&
           test_cert_make(&C[TWIN], "CA", NULL, NULL, -600000, 0) &&
           test_cert_make(&C[ENDED], "Ended CA", NULL, NULL, -600000, 0) &&
           ends(&C[ENDED], NULL, -60) &&
           test_cert_make(&C[SUB], "Sub CA", &C[CA], NULL, -600000, 0) &&
           test_cert_make(&C[NOCA], "signer", NULL, APP_URI ":signer", -600000, 0);
}

static gboolean make_of(int c, int issuer, long from) {
    return test_cert_make(&C[c], "server", &C[issuer], APP_URI, from, 0);
}

static gboolean make_servers(void) {
    return make_of(OLD, CA, -300000) && make_of(RENEWED, CA, -200000) &&
           make_of(EARLIER, CA, -400000) && make_of(TWINS, TWIN, -200000) &&
           make_of(TWINSNEW, TWIN, -100000) &&
           test_cert_make(&C[OTHERAPP], "server", &C[CA], APP_URI ":other", -200000, 0) &&
           make_of(FUTURE, CA, 3600) && make_of(PAST, CA, -200000) &&
           ends(&C[PAST], &C[CA], -60) && make_signing_app(&C[SIGNSCA], &C[CA]) &&
           make_of(ENDEDOLD, ENDED, -300000) && make_of(ENDEDNEW, ENDED, -200000) &&
           make_of(SUBOLD, SUB, -300000) && make_of(SUBNEW, SUB, -200000) &&
           make_of(NOCAOLD, NOCA, -300000) && make_of(NOCANEW, NOCA, -200000);
}

static gboolean make_by_hand(void) {
    return make_of(NOIDOLD, CA, -300000) &&
           test_cert_set_issuer_id(&C[NOIDOLD], &C[CA], NULL) && make_of(WRONGOLD, CA, -300000) &&
           test_cert_set_issuer_id(&C[WRONGOLD], &C[CA], &C[TWIN]) &&
           make_of(WRONGNEW, CA, -200000) &&
           test_cert_set_issuer_id(&C[WRONGNEW], &C[CA], &C[TWIN]);
}

static const struct {
    const char *what;
    /* trusted in this order; also: NONE, or one that is older than `trusted` */
    int trusted, also, shown, after; /* after: sent behind `shown`, or NONE */
    gboolean renewal;
} cases[] = {
    {"a renewal", OLD, NONE, RENEWED, CA, TRUE},
    {"the trusted certificate itself", OLD, NONE, OLD, CA, FALSE},
    {"the same CA, the older certificate", OLD, NONE, EARLIER, CA, FALSE},
    {"another CA with the same name", OLD, NONE, TWINS, TWIN, FALSE},
    {"another CA's certificate, the trusted one's CA behind it", OLD, NONE, TWINS, CA, FALSE},
    {"no CA certificate", OLD, NONE, RENEWED, NONE, FALSE},
    {"the second certificate is no CA, though it signed both", NOCAOLD, NONE, NOCANEW, NOCA, FALSE},
    {"the second certificate is a CA that another CA issued", SUBOLD, NONE, SUBNEW, SUB, FALSE},
    {"the trusted one names no issuer key", NOIDOLD, NONE, RENEWED, CA, FALSE},
    {"the trusted one names another issuer key", WRONGOLD, NONE, RENEWED, CA, FALSE},
    {"the new one names another issuer key", OLD, NONE, WRONGNEW, CA, FALSE},
    {"another CA's older certificate would go too", TWINS, OLD, TWINSNEW, TWIN, FALSE},
    {"another ApplicationUri", OLD, NONE, OTHERAPP, CA, FALSE},
    {"not valid yet", OLD, NONE, FUTURE, CA, FALSE},
    {"expired", OLD, NONE, PAST, CA, FALSE},
    {"a CA certificate as the server's", OLD, NONE, SIGNSCA, CA, FALSE},
    {"an expired CA certificate", ENDEDOLD, NONE, ENDEDNEW, ENDED, FALSE},
};

static void run_case(size_t i) {
    test_pki_empty();
    CHECK(ogui_pki_trust(C[cases[i].trusted].der, NULL));
    if(cases[i].also != NONE)
        CHECK(ogui_pki_trust(C[cases[i].also].der, NULL));
    const guint pins = cases[i].also == NONE ? 1 : 2;
    CHECK_EQ_INT(test_pki("trusted", FALSE), pins);
    GBytes *chain = test_join(C[cases[i].shown].der,
                              cases[i].after == NONE ? NULL : C[cases[i].after].der);
    ogui_cert_info old;
    const gboolean renewal = ogui_pki_is_renewal(chain, &old);
    if(!CHECK(renewal == cases[i].renewal))
        printf("case: %s\n", cases[i].what);
    CHECK_EQ_INT(test_pki("trusted", FALSE), pins); /* it stores nothing */
    g_bytes_unref(chain);
}

int main(void) {
    if(!g_getenv("XDG_CONFIG_HOME")) {
        fprintf(stderr, "test_ogui_pki: XDG_CONFIG_HOME is not set\n");
        return 2;
    }
    if(CHECK(make_cas() && make_servers() && make_by_hand())) {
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
