/* OpenGDS - the first DER certificate of bytes that may hold several, one
 * after the other (the SenderCertificate of OpenSecureChannel, OPC 10000-6
 * §6.7.2.3). Asked before anything is parsed. No OpenSSL.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_DER_FIRST_H
#define OPENGDS_COMMON_DER_FIRST_H

#include <stddef.h>

#include "limits.h"

/* The length of the first DER element of d when it is a SEQUENCE with a
 * definite length (short, or one to three length bytes), lies within len and
 * is at most GDS_MAX_CERT_SIZE; else 0. */
static inline size_t gds_der_first_len(const unsigned char *d, size_t len) {
    if(!d || len < 2 || d[0] != 0x30)
        return 0;
    size_t head = 2, body = d[1];
    if(d[1] >= 0x80) {
        const size_t n = (size_t)(d[1] & 0x7f);
        if(n < 1 || n > 3 || len - head < n)
            return 0;
        body = 0;
        for(size_t i = 0; i < n; i++)
            body = body << 8 | d[head + i];
        head += n;
    }
    if(body > len - head || head + body > GDS_MAX_CERT_SIZE)
        return 0;
    return head + body;
}

#endif
