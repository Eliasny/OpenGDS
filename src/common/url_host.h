/* OpenGDS - the host in an OPC UA URL (a DiscoveryUrl, OPC 10000-12 §6.5.5),
 * for the names in certificates and certificate requests.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_URL_HOST_H
#define OPENGDS_COMMON_URL_HOST_H

#include <open62541/types.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "compiler.h"
#include "errors.h"

/* The longest host name as text (RFC 1035 §2.3.4) */
#define GDS_MAX_HOST 253

/* Host of an opc.tcp, opc.https, https or opc.wss URL, without port and path.
 * IPv6 literals lose their brackets and their zone. A '_' is taken in a name:
 * container names have it. GDS_EINVAL for anything that is not a DNS name or
 * an IP literal, or does not fit hostLen. *isIp: an IP literal. */
GDS_MUST_CHECK gds_status gds_url_host(const UA_String *url, char *host, size_t hostLen,
                                       bool *isIp);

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

#endif
