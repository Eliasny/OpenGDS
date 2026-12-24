/* OpenGDS Auditor - a stored test certificate (testca_identity, test_ca.h) is
 * kept only while it names 127.0.0.1, which the test servers give out. Its key
 * is kept, and stderr says that the certificate was issued anew.
 * Usage: test_identity_address <work-dir>
 * SPDX-License-Identifier: MPL-2.0 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <openssl/x509v3.h>

#include "test_ca.h"

#include "common/limits.h"
#include "common/banned.h"

static int failures;

static void check(bool ok, const char *what, int line) {
    if(!ok) {
        fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, line, what);
        failures++;
    }
}
#define CHECK(cond) check((cond), #cond, __LINE__)

static bool names_loopback(const gds_buf *der) {
    const unsigned char *p = der->data;
    X509 *x = der->data ? d2i_X509(NULL, &p, (long)der->len) : NULL;
    const bool ok = x && X509_check_ip_asc(x, "127.0.0.1", 0) == 1;
    X509_free(x);
    return ok;
}

/* testca_identity of "peer" in dir, its stderr in said (NUL-terminated) */
static gds_status identity_said(const testca_t *ca, const char *dir, gds_buf *cert,
                                gds_buf *key, gds_buf *said) {
    char err[GDS_MAX_PATH];
    CHECK(gds_path(err, sizeof(err), "%s/stderr.txt", dir) == GDS_OK);
    const int fd = open(err, O_WRONLY | O_CREAT | O_TRUNC, 0600), was = dup(2);
    CHECK(fd >= 0 && was >= 0 && dup2(fd, 2) == 2);
    const gds_status r =
        testca_identity(ca, dir, "peer", "peer", "urn:opengds:test:peer", cert, key);
    CHECK(dup2(was, 2) == 2);
    (void)close(was);
    (void)close(fd);
    CHECK(gds_file_read(err, 65536, said) == GDS_OK && gds_buf_append(said, "", 1, 65537) == GDS_OK);
    return r;
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <work-dir>\n", argv[0]);
        return 2;
    }
    testca_t ca;
    char cp[GDS_MAX_PATH], kp[GDS_MAX_PATH];
    gds_buf cert = {0}, key = {0}, again = {0}, againKey = {0}, oldKey = {0}, said = {0};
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
    CHECK(gds_buf_dup(key.data, key.len, &oldKey) == GDS_OK);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    /* it is replaced, for the same key, and said */
    CHECK(identity_said(&ca, argv[1], &cert, &key, &said) == GDS_OK);
    CHECK(names_loopback(&cert));
    CHECK(x509_key_matches(&cert, &oldKey));
    CHECK(key.len == oldKey.len && key.data && memcmp(key.data, oldKey.data, key.len) == 0);
    CHECK(said.data && strstr((const char *)said.data, "the certificate of peer in ") &&
          strstr((const char *)said.data, argv[1]) &&
          strstr((const char *)said.data, "issued anew for the same key"));
    /* the new one is kept, without a word */
    gds_buf_free(&said);
    CHECK(identity_said(&ca, argv[1], &again, &againKey, &said) == GDS_OK);
    CHECK(said.len == 1);
    CHECK(again.len == cert.len && cert.data && memcmp(again.data, cert.data, cert.len) == 0);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    gds_buf_free(&again);
    gds_buf_free_secret(&againKey);
    gds_buf_free_secret(&oldKey);
    gds_buf_free(&said);
    testca_free(&ca);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
