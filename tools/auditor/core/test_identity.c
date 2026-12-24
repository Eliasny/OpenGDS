/* OpenGDS Auditor - a stored test certificate (testca_identity, test_ca.h) is
 * kept only while it names 127.0.0.1, which the test servers give out.
 * Usage: test_identity <work-dir>
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <string.h>

#include <openssl/x509v3.h>

#include "test_ca.h"

#include "common/limits.h"
#include "common/banned.h"

static int failures;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if(!(cond)) {                                                          \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,   \
                    #cond);                                                    \
            failures++;                                                        \
        }                                                                      \
    } while(0)

static bool names_loopback(const gds_buf *der) {
    const unsigned char *p = der->data;
    X509 *x = der->data ? d2i_X509(NULL, &p, (long)der->len) : NULL;
    const bool ok = x && X509_check_ip_asc(x, "127.0.0.1", 0) == 1;
    X509_free(x);
    return ok;
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <work-dir>\n", argv[0]);
        return 2;
    }
    testca_t ca;
    char cp[GDS_MAX_PATH], kp[GDS_MAX_PATH];
    gds_buf cert = {0}, key = {0}, again = {0}, againKey = {0};
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(testca_load_or_create(&ca, argv[1], "OpenGDS Auditor TEST identity CA") == GDS_OK);
    CHECK(gds_path(cp, sizeof(cp), "%s/peer.der", argv[1]) == GDS_OK);
    CHECK(gds_path(kp, sizeof(kp), "%s/peer.key.der", argv[1]) == GDS_OK);
    /* a stored certificate that names localhost alone (in capitals:
     * testca_issue adds the address to "localhost") */
    CHECK(testca_issue(&ca, "peer", "urn:opengds:test:peer", "LOCALHOST", 1, &cert, &key) ==
          GDS_OK);
    CHECK(!names_loopback(&cert));
    CHECK(gds_file_write_atomic(cp, cert.data, cert.len, 0644) == GDS_OK);
    CHECK(gds_file_write_atomic(kp, key.data, key.len, 0600) == GDS_OK);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    /* it is replaced, and the new one is kept */
    CHECK(testca_identity(&ca, argv[1], "peer", "peer", "urn:opengds:test:peer", &cert, &key) ==
          GDS_OK);
    CHECK(names_loopback(&cert));
    CHECK(testca_identity(&ca, argv[1], "peer", "peer", "urn:opengds:test:peer", &again,
                          &againKey) == GDS_OK);
    CHECK(again.len == cert.len && cert.data && memcmp(again.data, cert.data, cert.len) == 0);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    gds_buf_free(&again);
    gds_buf_free_secret(&againKey);
    testca_free(&ca);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
