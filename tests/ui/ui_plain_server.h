/* OpenGDS UI tests - an open62541 server in the test, with a certificate of a
 * CA made at run time.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_TEST_UI_PLAIN_SERVER_H
#define OPENGDS_TEST_UI_PLAIN_SERVER_H

#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#include <openssl/x509.h>

#include <string.h>

#include "ui_certs.h"

#define PLAIN_URL "opc.tcp://127.0.0.1:5904"
#define PLAIN_URI "urn:opengds:test:ui-signin:plain"

static UA_Server *plain;
static GThread *plainThread;
static gint plainRunning;
static GBytes *plainLeaf; /* the server's certificate */

static gpointer plain_loop(gpointer data) {
    (void)data;
    while(g_atomic_int_get(&plainRunning))
        (void)UA_Server_run_iterate(plain, true);
    return NULL;
}

static UA_StatusCode plain_refuse(UA_CertificateGroup *cg, const UA_ByteString *cert) {
    (void)cg, (void)cert;
    return UA_STATUSCODE_BADCERTIFICATEUNTRUSTED;
}

/* The policies show `field` as their certificate, so GetEndpoints gives it,
 * and no client's channel is opened */
static gboolean plain_field(UA_ServerConfig *sc, GBytes *field) {
    gsize len = 0;
    const void *d = g_bytes_get_data(field, &len);
    const UA_ByteString f = {len, (UA_Byte *)(uintptr_t)d};
    gboolean ok = TRUE;
    for(size_t i = 0; ok && i < sc->securityPoliciesSize; i++) {
        UA_ByteString *c = &sc->securityPolicies[i].localCertificate;
        if(!c->length)
            continue;
        UA_ByteString_clear(c);
        ok = UA_ByteString_copy(&f, c) == UA_STATUSCODE_GOOD;
    }
    sc->secureChannelPKI.verifyCertificate = plain_refuse;
    return ok;
}

/* chainField: the endpoints' certificate field holds the CA's certificate
 * after the server's, and the server refuses every SecureChannel with a
 * policy. Without it the server sends its certificate alone */
static gboolean plain_start(gboolean chainField) {
    test_cert ca = {0}, leaf = {0};
    unsigned char *kd = NULL;
    int kl = -1;
    if(test_cert_make(&ca, "Plain CA", NULL, NULL, -60, 0) &&
       test_cert_add_usage(&ca, "critical,keyCertSign,cRLSign") &&
       test_cert_make(&leaf, "Plain server", &ca, PLAIN_URI, -60, 0))
        kl = i2d_PrivateKey(leaf.key, &kd);
    gboolean ok = kl > 0;
    if(ok) {
        gsize cl = 0;
        const void *cd = g_bytes_get_data(leaf.der, &cl);
        const UA_ByteString cert = {cl, (UA_Byte *)(uintptr_t)cd}, key = {(size_t)kl, kd};
        UA_ServerConfig sc;
        memset(&sc, 0, sizeof(sc));
        static const UA_UsernamePasswordLogin login = {UA_STRING_STATIC("admin"),
                                                       UA_STRING_STATIC("unused")};
        ok = UA_ServerConfig_setDefaultWithSecurityPolicies(&sc, 5904, &cert, &key, NULL, 0, NULL,
                                                            0, NULL, 0) == UA_STATUSCODE_GOOD &&
             UA_AccessControl_default(&sc, false, NULL, 1, &login) == UA_STATUSCODE_GOOD;
        UA_String_clear(&sc.applicationDescription.applicationUri);
        sc.applicationDescription.applicationUri = UA_STRING_ALLOC(PLAIN_URI);
        if(ok && chainField) {
            GBytes *both = test_join(leaf.der, ca.der);
            ok = plain_field(&sc, both);
            g_bytes_unref(both);
        }
        if(ok) {
            plain = UA_Server_newWithConfig(&sc);
            ok = plain && UA_Server_run_startup(plain) == UA_STATUSCODE_GOOD;
        } else {
            UA_ServerConfig_clear(&sc);
        }
    }
    if(ok) {
        plainLeaf = g_bytes_ref(leaf.der);
        g_atomic_int_set(&plainRunning, 1);
        plainThread = g_thread_new("plain", plain_loop, NULL);
    }
    OPENSSL_free(kd);
    test_cert_free(&leaf);
    test_cert_free(&ca);
    return ok;
}

static void plain_stop(void) {
    g_atomic_int_set(&plainRunning, 0);
    g_thread_join(plainThread);
    (void)UA_Server_run_shutdown(plain);
    UA_Server_delete(plain);
    g_bytes_unref(plainLeaf);
    plain = NULL;
    plainLeaf = NULL;
}

#endif
