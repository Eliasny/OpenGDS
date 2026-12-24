/* OpenGDS Auditor client profile - a DiscoveryUrl. See disc_url.h.
 * SPDX-License-Identifier: MPL-2.0 */
#include "disc_url.h"

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <string.h>

#include "common/banned.h"

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

/* The scheme is not case sensitive (RFC 3986 §3.1), so neither is its prefix */
static bool has_rcp(const char *s, size_t len) {
    static const char rcp[] = "rcp+";
    size_t i = 0;
    while(i < sizeof(rcp) - 1 && i < len && lower(s[i]) == rcp[i])
        i++;
    return i == sizeof(rcp) - 1;
}

/* The host as an IP address, if it is one */
static void read_ip(disc_url *u) {
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(u->host);
    int n = ip ? ASN1_STRING_length(ip) : 0;
    if(n == 4 || n == 16) {
        memcpy(u->ip, ASN1_STRING_get0_data(ip), (size_t)n);
        u->ipLen = (size_t)n;
    }
    ASN1_OCTET_STRING_free(ip);
    ERR_clear_error(); /* a name is no error */
}

bool disc_url_parse(const void *url, size_t len, disc_url *out) {
    memset(out, 0, sizeof(*out));
    const char *s = url;
    if(!s || len == 0)
        return false;
    out->reverse = has_rcp(s, len);
    if(out->reverse) {
        s += 4;
        len -= 4;
    }
    size_t n = len < DISC_URL_MAX - 1 ? len : DISC_URL_MAX - 1;
    memcpy(out->url, s, n);
    if(n < len || memchr(s, '\0', n))
        return false;
    const char *h = strstr(out->url, "://");
    if(!h)
        return false;
    h += 3;
    size_t k;
    if(*h == '[') { /* an IPv6 address (RFC 3986 §3.2.2) */
        h++;
        k = strcspn(h, "]");
    } else {
        k = strcspn(h, ":/?#");
        if(k > 1 && h[k - 1] == '.')
            k--; /* the fully qualified form of the same name */
    }
    for(size_t i = 0; i < k; i++)
        out->host[i] = lower(h[i]);
    if(k)
        read_ip(out);
    return k > 0;
}
