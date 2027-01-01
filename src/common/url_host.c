/* OpenGDS - the host in an OPC UA URL (see url_host.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "url_host.h"

#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "limits.h"
#include "banned.h"

bool gds_uri_text_ok(const char *s, size_t n) {
    if(n == 0 || n > GDS_MAX_APPLICATION_URI)
        return false;
    for(size_t i = 0; i < n; i++)
        if((unsigned char)s[i] < 0x21 || (unsigned char)s[i] > 0x7e)
            return false;
    return memchr(s, ':', n) != NULL;
}

static bool is_host_char(unsigned char c, bool bracketed) {
    if(bracketed)
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
               c == ':' || c == '.';
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           c == '-' || c == '.' || c == '_';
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

/* gds_url_host, and *end: the offset behind the host (and its brackets) */
static gds_status scan_host(const UA_String *url, char *host, size_t hostLen, bool *isIp,
                            size_t *end) {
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
        /* the zone of a link-local address names an interface of ours */
        if(pos < url->length && url->data[pos] == '%')
            while(pos < url->length && url->data[pos] != ']' && url->data[pos] != '/')
                pos++;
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
    *end = pos;
    return GDS_OK;
}

gds_status gds_url_host(const UA_String *url, char *host, size_t hostLen, bool *isIp) {
    size_t end = 0;
    return scan_host(url, host, hostLen, isIp, &end);
}

static unsigned char lower(unsigned char c) {
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c - 'A' + 'a') : c;
}

/* ":port" or nothing at *pos, then the end or a '/' */
static bool port_of(const UA_String *url, size_t *pos, unsigned *port) {
    size_t p = *pos;
    *port = 4840;
    if(p < url->length && url->data[p] == ':') {
        unsigned v = 0, digits = 0;
        for(p++; p < url->length && url->data[p] >= '0' && url->data[p] <= '9' && digits <= 5;
            p++, digits++)
            v = v * 10 + (unsigned)(url->data[p] - '0');
        if(digits == 0 || digits > 5 || v == 0 || v > 65535)
            return false;
        *port = v;
    }
    *pos = p;
    return p == url->length || url->data[p] == '/';
}

/* The host as it is written into the one spelling */
static bool spell_host(const char *host, bool isIp, bool bracketed, char *out, size_t outLen) {
    if(isIp) {
        unsigned char ip[16];
        const int family = bracketed ? AF_INET6 : AF_INET;
        return inet_pton(family, host, ip) == 1 &&
               inet_ntop(family, ip, out, (socklen_t)outLen) != NULL;
    }
    size_t n = strlen(host);
    if(n > 0 && host[n - 1] == '.')
        n--;
    if(n == 0 || n >= outLen)
        return false;
    for(size_t i = 0; i < n; i++)
        out[i] = (char)lower((unsigned char)host[i]);
    out[n] = '\0';
    return true;
}

gds_status gds_endpoint_url(const UA_String *url, char *out, size_t outLen, bool *hasPath) {
    static const char scheme[] = "opc.tcp://";
    const size_t s = sizeof(scheme) - 1;
    *hasPath = false;
    if(outLen)
        out[0] = '\0';
    char host[GDS_MAX_HOST + 1], spelled[GDS_MAX_HOST + 1];
    bool isIp = false;
    size_t pos = 0;
    if(url->length <= s || strncasecmp((const char *)url->data, scheme, s) != 0 ||
       scan_host(url, host, sizeof(host), &isIp, &pos) != GDS_OK)
        return GDS_EINVAL;
    const bool bracketed = url->data[s] == '[';
    unsigned port = 0;
    if(!port_of(url, &pos, &port) ||
       !spell_host(host, isIp, bracketed, spelled, sizeof(spelled)))
        return GDS_EINVAL;
    const int n = snprintf(out, outLen, "%s%s%s%s:%u", scheme, bracketed ? "[" : "", spelled,
                           bracketed ? "]" : "", port);
    if(n < 0 || (size_t)n >= outLen) {
        if(outLen)
            out[0] = '\0';
        return GDS_EINVAL;
    }
    *hasPath = url->length > pos + 1;
    return GDS_OK;
}

/* The subjectAltName of the leaf; free with GENERAL_NAMES_free */
static GENERAL_NAMES *names_of(const uint8_t *der, size_t len) {
    if(!der || len == 0 || len > (size_t)GDS_MAX_CERT_SIZE * GDS_MAX_CHAIN_LEN)
        return NULL;
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, (long)len);
    GENERAL_NAMES *names = x ? X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL) : NULL;
    X509_free(x);
    return names;
}

/* "10.0.0.7" or "2001:db8::7" as bytes: how many, 0 if it is not an address */
static size_t address(const char *s, unsigned char out[16]) {
    if(inet_pton(AF_INET, s, out) == 1)
        return 4;
    return inet_pton(AF_INET6, s, out) == 1 ? 16 : 0;
}

static bool same_name(const unsigned char *a, const unsigned char *b, size_t n) {
    for(size_t i = 0; i < n; i++)
        if(lower(a[i]) != lower(b[i]))
            return false;
    return true;
}

/* The length that counts: without one trailing dot, and ".local" if asked */
static size_t name_len(const unsigned char *s, size_t n, bool ignoreLocal) {
    static const unsigned char local[] = ".local";
    const size_t l = sizeof(local) - 1;
    if(n > 0 && s[n - 1] == '.')
        n--;
    if(ignoreLocal && n > l && same_name(s + n - l, local, l))
        n -= l;
    return n;
}

/* A dNSName entry that spells the address ip */
static bool spells(const unsigned char *d, size_t n, const unsigned char *ip, size_t ipLen) {
    char text[INET6_ADDRSTRLEN];
    unsigned char got[16];
    n = name_len(d, n, false);
    if(n == 0 || n >= sizeof(text) || memchr(d, '\0', n))
        return false;
    memcpy(text, d, n);
    text[n] = '\0';
    return address(text, got) == ipLen && memcmp(got, ip, ipLen) == 0;
}

static bool names_it(const GENERAL_NAME *g, const char *host, bool ignoreLocal) {
    unsigned char ip[16];
    const size_t ipLen = address(host, ip);
    if(g->type == GEN_IPADD)
        return ipLen && (size_t)ASN1_STRING_length(g->d.iPAddress) == ipLen &&
               memcmp(ASN1_STRING_get0_data(g->d.iPAddress), ip, ipLen) == 0;
    if(g->type != GEN_DNS)
        return false;
    const unsigned char *d = ASN1_STRING_get0_data(g->d.dNSName);
    const size_t n = (size_t)ASN1_STRING_length(g->d.dNSName);
    if(ipLen)
        return spells(d, n, ip, ipLen);
    const unsigned char *h = (const unsigned char *)host;
    const size_t want = name_len(h, strlen(host), ignoreLocal);
    return want > 0 && name_len(d, n, ignoreLocal) == want && same_name(d, h, want);
}

static bool any_names_it(const GENERAL_NAMES *names, const char *host, bool ignoreLocal) {
    bool found = false;
    for(int i = 0; names && !found && i < sk_GENERAL_NAME_num(names); i++)
        found = names_it(sk_GENERAL_NAME_value(names, i), host, ignoreLocal);
    return found;
}

bool gds_cert_names_host(const uint8_t *der, size_t len, const char *host, bool ignoreLocal) {
    GENERAL_NAMES *names = names_of(der, len);
    bool found = any_names_it(names, host, ignoreLocal);
    GENERAL_NAMES_free(names);
    return found;
}

/* One entry as text into out; false: not a host name entry */
static bool entry_text(const GENERAL_NAME *g, char *out, size_t outLen) {
    if(g->type == GEN_IPADD) {
        const int n = ASN1_STRING_length(g->d.iPAddress);
        return (n == 4 || n == 16) &&
               inet_ntop(n == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(g->d.iPAddress), out,
                         (socklen_t)outLen) != NULL;
    }
    if(g->type != GEN_DNS)
        return false;
    const unsigned char *d = ASN1_STRING_get0_data(g->d.dNSName);
    const size_t n = (size_t)ASN1_STRING_length(g->d.dNSName);
    size_t i = 0;
    for(; i < n && i + 1 < outLen; i++)
        out[i] = d[i] > 0x20 && d[i] < 0x7f && d[i] != ',' ? (char)d[i] : '?';
    out[i] = '\0';
    return i > 0;
}

/* The host name entries into out, "a, b" */
static void list_names(const GENERAL_NAMES *names, char *out, size_t outLen) {
    static const char more[] = ", ...";
    if(outLen == 0)
        return;
    out[0] = '\0';
    size_t at = 0;
    for(int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
        char one[GDS_MAX_HOST + 1];
        if(!entry_text(sk_GENERAL_NAME_value(names, i), one, sizeof(one)))
            continue;
        const size_t sep = at ? 2 : 0, n = strlen(one);
        if(at + sep + n + sizeof(more) > outLen) {
            if(at + sizeof(more) <= outLen)
                memcpy(out + at, at ? more : more + 2, at ? sizeof(more) : sizeof(more) - 2);
            break;
        }
        memcpy(out + at, ", ", sep);
        memcpy(out + at + sep, one, n + 1);
        at += sep + n;
    }
}

void gds_cert_host_list(const uint8_t *der, size_t len, char *out, size_t outLen) {
    GENERAL_NAMES *names = names_of(der, len);
    list_names(names, out, outLen);
    GENERAL_NAMES_free(names);
}

/* The entry the CA writes for host */
static gds_status add_host(GENERAL_NAMES *names, const char *host, bool isIp) {
    GENERAL_NAME *g = GENERAL_NAME_new();
    ASN1_STRING *v = isIp ? a2i_IPADDRESS(host) : ASN1_IA5STRING_new();
    if(!g || !v || (!isIp && ASN1_STRING_set(v, host, -1) != 1)) {
        GENERAL_NAME_free(g);
        ASN1_STRING_free(v);
        return GDS_ENOMEM;
    }
    GENERAL_NAME_set0_value(g, isIp ? GEN_IPADD : GEN_DNS, v);
    if(sk_GENERAL_NAME_push(names, g) <= 0) {
        GENERAL_NAME_free(g);
        return GDS_ENOMEM;
    }
    return GDS_OK;
}

static gds_status record_hosts(const UA_ApplicationRecordDataType *rec, GENERAL_NAMES *names) {
    const size_t n =
        rec->applicationType == UA_APPLICATIONTYPE_CLIENT ? 0 : rec->discoveryUrlsSize;
    if(n > GDS_MAX_ARRAY_FIELD)
        return GDS_ETOOBIG;
    char seen[GDS_MAX_ARRAY_FIELD][GDS_MAX_HOST + 1];
    size_t nSeen = 0;
    gds_status st = GDS_OK;
    for(size_t i = 0; st == GDS_OK && i < n; i++) {
        UA_String url = rec->discoveryUrls[i];
        if(url.length > 4 && strncasecmp((const char *)url.data, "rcp+", 4) == 0) {
            url.data += 4; /* reverse connect (OPC 10000-12 §6.5.5) */
            url.length -= 4;
        }
        bool isIp = false, dup = false;
        st = gds_url_host(&url, seen[nSeen], sizeof(seen[nSeen]), &isIp);
        for(size_t j = 0; st == GDS_OK && !dup && j < nSeen; j++)
            dup = strcasecmp(seen[j], seen[nSeen]) == 0;
        if(st == GDS_OK && !dup)
            st = add_host(names, seen[nSeen++], isIp);
    }
    return st;
}

gds_status gds_record_names_host(const UA_ApplicationRecordDataType *rec, const char *host,
                                 bool *named, char *list, size_t listLen) {
    *named = false;
    if(listLen)
        list[0] = '\0';
    GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
    if(!names)
        return GDS_ENOMEM;
    gds_status st = record_hosts(rec, names);
    if(st == GDS_OK) {
        *named = any_names_it(names, host, false);
        list_names(names, list, listLen);
    }
    GENERAL_NAMES_free(names);
    return st;
}
