/* OpenGDS unit tests: PKCS #10 requests as an application makes them, with
 * its ApplicationUri in the subjectAltName (OPC 10000-12 §7.9.3).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_TESTS_CSR_H
#define OPENGDS_TESTS_CSR_H

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "common/buf.h"

/* A request signed by key. san: its subjectAltName as OpenSSL writes it
 * ("URI:urn:a,DNS:b"); NULL: a request without extensions. */
static inline gds_status csr_make(EVP_PKEY *key, const char *san, gds_buf *out) {
    bool eddsa = key && (EVP_PKEY_is_a(key, "ED25519") || EVP_PKEY_is_a(key, "ED448"));
    const EVP_MD *md = eddsa ? NULL : EVP_sha256(); /* EdDSA takes no digest */
    X509_REQ *req = X509_REQ_new();
    X509_EXTENSION *ext = san ? X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san) : NULL;
    STACK_OF(X509_EXTENSION) *exts = NULL;
    out->data = NULL;
    out->len = 0;
    int ok = key && req && X509_REQ_set_pubkey(req, key) == 1 &&
             (!san || (ext && X509v3_add_ext(&exts, ext, -1) != NULL &&
                       X509_REQ_add_extensions(req, exts) == 1)) &&
             X509_REQ_sign(req, key, md) > 0;
    int len = ok ? i2d_X509_REQ(req, NULL) : 0;
    out->data = len > 0 ? malloc((size_t)len) : NULL;
    unsigned char *p = out->data;
    gds_status r = p && i2d_X509_REQ(req, &p) == len ? GDS_OK : GDS_ECRYPTO;
    out->len = r == GDS_OK ? (size_t)len : 0;
    X509_EXTENSION_free(ext);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_REQ_free(req);
    return r;
}

/* A request for a new RSA key of the application uri. */
static inline gds_status csr_rsa_bits(const char *uri, size_t bits, gds_buf *out) {
    char san[1100];
    int n = snprintf(san, sizeof(san), "URI:%s", uri);
    if(n < 0 || (size_t)n >= sizeof(san))
        return GDS_ETOOBIG;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", bits);
    gds_status r = csr_make(key, san, out);
    EVP_PKEY_free(key);
    return r;
}

static inline gds_status csr_rsa(const char *uri, gds_buf *out) {
    return csr_rsa_bits(uri, 2048, out);
}

#endif
