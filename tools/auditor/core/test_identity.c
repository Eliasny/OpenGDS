/* The Auditor's test PKI is made anew when it has expired.
 *   test_identity DIR
 * and, for cli/test_identity.sh, a certificate with other dates:
 *   test_identity redate CERT.der SIGNER.key.der FROM TO
 * where FROM and TO are days from now, and SIGNER is the issuer's key.
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <string.h>

#include "common/limits.h"
#include "common/safeint.h"
#include "test_ca.h"
#include "common/banned.h"

#define CHECK(cond)                                                   \
    do {                                                              \
        if(!(cond)) {                                                 \
            fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #cond); \
            return 1;                                                 \
        }                                                             \
    } while(0)

#define DAY (24 * 3600L)

static gds_status redate(const char *certPath, const char *keyPath, long from, long to) {
    gds_buf c = {0}, k = {0}, out = {0};
    gds_status r = gds_file_read(certPath, GDS_MAX_CERT_SIZE, &c);
    if(r == GDS_OK)
        r = gds_file_read(keyPath, GDS_MAX_KEY_SIZE, &k);
    X509 *x = r == GDS_OK ? x509_parse_cert(&c) : NULL;
    EVP_PKEY *key = r == GDS_OK ? x509_parse_key(&k) : NULL;
    if(r == GDS_OK)
        r = x && key && X509_gmtime_adj(X509_getm_notBefore(x), from * DAY) &&
                    X509_gmtime_adj(X509_getm_notAfter(x), to * DAY) &&
                    X509_sign(x, key, EVP_sha256()) > 0
                ? x509_cert_to_der(x, &out)
                : GDS_ECRYPTO;
    if(r == GDS_OK)
        r = gds_file_write_atomic(certPath, out.data, out.len, 0644);
    X509_free(x);
    EVP_PKEY_free(key);
    gds_buf_free(&c);
    gds_buf_free_secret(&k);
    gds_buf_free(&out);
    return r;
}

/* The CA in dir and its certificate "peer", as a run of the Auditor loads
 * them: their thumbprints */
static gds_status load(const char *dir, char ca[X509_THUMBPRINT_LEN],
                       char peer[X509_THUMBPRINT_LEN], bool *signedBy) {
    testca_t t;
    gds_buf caDer = {0}, cert = {0}, key = {0};
    gds_status r = testca_load_or_create(&t, dir, "OpenGDS Auditor TEST CA");
    if(r == GDS_OK)
        r = testca_cert_der(&t, &caDer);
    if(r == GDS_OK)
        r = testca_identity(&t, dir, "peer", "OpenGDS Auditor TEST peer",
                            "urn:opengds:test:peer", &cert, &key);
    if(r == GDS_OK)
        r = x509_thumbprint(&caDer, ca);
    if(r == GDS_OK)
        r = x509_thumbprint(&cert, peer);
    if(r == GDS_OK)
        *signedBy = x509_signed_by(&cert, &caDer);
    gds_buf_free(&caDer);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    testca_free(&t);
    return r;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): one linear script
int main(int argc, char **argv) {
    if(argc == 6 && !strcmp(argv[1], "redate")) {
        long from = 0, to = 0;
        CHECK(gds_parse_long(argv[4], -3000, 3000, &from));
        CHECK(gds_parse_long(argv[5], -3000, 3000, &to));
        CHECK(redate(argv[2], argv[3], from, to) == GDS_OK);
        return 0;
    }
    CHECK(argc == 2);
    char ca[GDS_MAX_PATH], caKey[GDS_MAX_PATH], peer[GDS_MAX_PATH];
    CHECK(gds_path(ca, sizeof(ca), "%s/ca.der", argv[1]) == GDS_OK);
    CHECK(gds_path(caKey, sizeof(caKey), "%s/ca.key.der", argv[1]) == GDS_OK);
    CHECK(gds_path(peer, sizeof(peer), "%s/peer.der", argv[1]) == GDS_OK);
    remove(ca); /* a run before */
    remove(caKey);

    char ca0[X509_THUMBPRINT_LEN], peer0[X509_THUMBPRINT_LEN];
    char ca1[X509_THUMBPRINT_LEN], peer1[X509_THUMBPRINT_LEN];
    bool ok = false;
    CHECK(load(argv[1], ca0, peer0, &ok) == GDS_OK && ok);
    CHECK(load(argv[1], ca1, peer1, &ok) == GDS_OK && ok);
    CHECK(!strcmp(ca0, ca1) && !strcmp(peer0, peer1)); /* valid: kept */

    CHECK(redate(peer, caKey, -40, -10) == GDS_OK);
    CHECK(load(argv[1], ca1, peer1, &ok) == GDS_OK && ok);
    CHECK(!strcmp(ca0, ca1));       /* the CA stays */
    CHECK(strcmp(peer0, peer1) != 0); /* the expired certificate does not */
    x509_period p;
    gds_buf b = {0};
    CHECK(gds_file_read(peer, GDS_MAX_CERT_SIZE, &b) == GDS_OK);
    CHECK(x509_validity(&b, &p) == GDS_OK && !p.expired && !p.early);
    gds_buf_free(&b);
    memcpy(peer0, peer1, sizeof(peer0));

    /* an expired CA: a new one, and under it a new certificate although the
     * old one has not expired */
    CHECK(redate(ca, caKey, -40, -10) == GDS_OK);
    CHECK(load(argv[1], ca1, peer1, &ok) == GDS_OK && ok);
    CHECK(strcmp(ca0, ca1) != 0 && strcmp(peer0, peer1) != 0);
    CHECK(gds_file_read(ca, GDS_MAX_CERT_SIZE, &b) == GDS_OK);
    CHECK(x509_validity(&b, &p) == GDS_OK && !p.expired && !p.early);
    gds_buf_free(&b);

    printf("ok: an expired test CA and its certificates are made anew\n");
    return 0;
}
