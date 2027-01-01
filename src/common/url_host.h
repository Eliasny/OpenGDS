/* OpenGDS - the host in an OPC UA URL (a DiscoveryUrl, OPC 10000-12 §6.5.5),
 * for the names in certificates and certificate requests.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_URL_HOST_H
#define OPENGDS_COMMON_URL_HOST_H

#include <open62541/types.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "compiler.h"
#include "errors.h"

/* The longest host name as text (RFC 1035 §2.3.4) */
#define GDS_MAX_HOST 253

/* What the GDS takes as a URI: 1 to GDS_MAX_APPLICATION_URI bytes of printable
 * ASCII without spaces, since an ApplicationUri goes into an IA5String
 * subjectAltName (OPC 10000-6 §6.2.2), and a ':' */
GDS_MUST_CHECK bool gds_uri_text_ok(const char *s, size_t n);

/* Host of an opc.tcp, opc.https, https or opc.wss URL, without port and path.
 * IPv6 literals lose their brackets and their zone. A '_' is taken in a name:
 * container names have it. GDS_EINVAL for anything that is not a DNS name or
 * an IP literal, or does not fit hostLen. *isIp: an IP literal. */
GDS_MUST_CHECK gds_status gds_url_host(const UA_String *url, char *host, size_t hostLen,
                                       bool *isIp);

#define GDS_ENDPOINT_URL_LEN (10 + GDS_MAX_HOST + 6 + 1) /* "opc.tcp://" host ":65535" NUL */

/* The one spelling of an opc.tcp Endpoint URL, "opc.tcp://<host>:<port>": a
 * name in lower case without one trailing dot, an address as inet_ntop writes
 * it (IPv6 in brackets, no zone), 4840 without a port. *hasPath: something
 * follows the '/' after host and port; it is not read. GDS_EINVAL and out ""
 * for anything else. */
GDS_MUST_CHECK gds_status gds_endpoint_url(const UA_String *url, char *out, size_t outLen,
                                           bool *hasPath);

/* Does the certificate (DER; a chain may follow the leaf, which is the one
 * looked at) name host, as gds_url_host gives it? OPC 10000-4 §6.1.3 Table
 * 100, "Host Name", against its dNSName and iPAddress entries (OPC 10000-6
 * §6.2.2): a name as a whole and without regard to case, one trailing dot
 * aside; no wildcard, no commonName. An address equals an iPAddress entry, or
 * a dNSName that spells the same address: older devices write it there, and
 * the ApplicationUri is what tells applications apart. ignoreLocal: for a URL
 * from an LDS-ME the 'local' top level domain does not count (OPC 10000-12
 * §5.3.5). */
GDS_MUST_CHECK bool gds_cert_names_host(const uint8_t *der, size_t len, const char *host,
                                        bool ignoreLocal);

/* The dNSName and iPAddress entries of the certificate for a message, "a,
 * b"; anything but printable ASCII is '?', and "..." stands for what does not
 * fit. "" if it has none. */
void gds_cert_host_list(const uint8_t *der, size_t len, char *out, size_t outLen);

/* Would a certificate the GDS CA issues for rec name host, as
 * gds_cert_names_host says it with ignoreLocal false? The hosts are those the
 * CA writes (src/ca/ca_x509.c cax_add_san): of the DiscoveryUrls, "rcp+"
 * removed, none for a Client. list gets them as gds_cert_host_list would.
 * GDS_EINVAL, GDS_ETOOBIG: the CA issues no certificate for such URLs. */
GDS_MUST_CHECK gds_status gds_record_names_host(const UA_ApplicationRecordDataType *rec,
                                                const char *host, bool *named, char *list,
                                                size_t listLen);

#endif
