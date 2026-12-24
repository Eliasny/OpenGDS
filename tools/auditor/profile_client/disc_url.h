/* OpenGDS Auditor client profile - one DiscoveryUrl of an application
 * record: the "rcp+" prefix of reverse connect (12 §6.5.5) and the host it
 * names. The URL comes from the client under test: hostile input, bounded.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_DISC_URL_H
#define GDSAUDIT_DISC_URL_H

#include <stdbool.h>
#include <stddef.h>

#define DISC_URL_MAX 512

typedef struct {
    bool reverse;            /* "rcp+": a Client waits there for a Server to connect */
    char url[DISC_URL_MAX];  /* without that prefix */
    char host[DISC_URL_MAX]; /* lower case, without brackets and a final dot; "" if none */
    unsigned char ip[16];    /* the host as an IP address ... */
    size_t ipLen;            /* ... of 4 or 16 bytes; 0 when the host is a name */
} disc_url;

/* false when the URL is empty, longer than DISC_URL_MAX, holds a NUL or
 * names no host; `url` then holds what fits, for the evidence. */
bool disc_url_parse(const void *url, size_t len, disc_url *out);

#endif
