/* OpenGDS Auditor - test of uac_first_cert_len (uaclient.h): an endpoint's
 * serverCertificate may hold the chain after the leaf (OPC 10000-4 §7.10).
 * The bytes are DER SEQUENCE headers with filler, not certificates.
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <string.h>

#include "uaclient.h"

#include "common/banned.h"

static int failures;

static void check(const char *what, const UA_Byte *data, size_t len, size_t want) {
    UA_Byte copy[600];
    if(len > sizeof(copy)) {
        failures++;
        return;
    }
    memcpy(copy, data, len);
    UA_ByteString b = {len, copy};
    size_t got = uac_first_cert_len(&b);
    if(got != want) {
        fprintf(stderr, "%s: %zu, expected %zu\n", what, got, want);
        failures++;
    }
}

int main(void) {
    /* short form, one certificate and two */
    static const UA_Byte two[] = {0x30, 0x02, 1, 2, 0x30, 0x01, 3};
    check("leaf alone", two, 4, 4);
    check("leaf and issuer", two, sizeof(two), 4);
    /* long form: 0x82 0x01 0x00 is 256 bytes of content */
    UA_Byte chain[600] = {0x30, 0x82, 0x01, 0x00};
    chain[260] = 0x30;
    chain[261] = 0x82;
    chain[262] = 0x01;
    chain[263] = 0x00;
    check("long form chain", chain, 520, 260);
    /* what is no SEQUENCE that fits stays as it is */
    check("truncated", chain, 200, 200);
    static const UA_Byte other[] = {0x31, 0x02, 1, 2, 3};
    check("not a SEQUENCE", other, sizeof(other), sizeof(other));
    static const UA_Byte indefinite[] = {0x30, 0x80, 1, 0, 0};
    check("indefinite length", indefinite, sizeof(indefinite), sizeof(indefinite));
    if(failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("first certificate tests passed\n");
    return 0;
}
