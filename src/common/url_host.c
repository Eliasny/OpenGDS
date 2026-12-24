/* OpenGDS - the host in an OPC UA URL (see url_host.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "url_host.h"

#include <openssl/x509v3.h>

#include <string.h>
#include <strings.h>

#include "banned.h"

static bool is_host_char(unsigned char c, bool bracketed) {
    if(bracketed)
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
               c == ':' || c == '.';
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           c == '-' || c == '.';
}

static size_t scheme_len(const UA_String *url) {
    static const char *const schemes[] = {"opc.tcp://", "opc.https://", "https://",
                                          "opc.wss://"};
    for(size_t i = 0; i < sizeof(schemes) / sizeof(schemes[0]); i++) {
        size_t n = strlen(schemes[i]);
        if(url->length > n && strncasecmp((const char *)url->data, schemes[i], n) == 0)
            return n;
    }
    return 0;
}

gds_status gds_url_host(const UA_String *url, char *host, size_t hostLen, bool *isIp) {
    size_t pos = scheme_len(url);
    if(pos == 0)
        return GDS_EINVAL;
    bool bracketed = url->data[pos] == '[';
    if(bracketed)
        pos++;
    size_t start = pos;
    while(pos < url->length && is_host_char(url->data[pos], bracketed))
        pos++;
    size_t n = pos - start;
    if(n == 0 || n > GDS_MAX_HOST || n >= hostLen)
        return GDS_EINVAL;
    if(bracketed) {
        if(pos >= url->length || url->data[pos] != ']')
            return GDS_EINVAL;
        pos++;
    }
    if(pos < url->length && url->data[pos] != ':' && url->data[pos] != '/')
        return GDS_EINVAL;
    memcpy(host, url->data + start, n);
    host[n] = '\0';
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(host);
    *isIp = ip != NULL;
    ASN1_OCTET_STRING_free(ip);
    if(bracketed && !*isIp)
        return GDS_EINVAL;
    return GDS_OK;
}
