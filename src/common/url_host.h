/* OpenGDS - the host in an OPC UA URL (a DiscoveryUrl, OPC 10000-12 §6.5.5),
 * for the names in certificates and certificate requests.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_URL_HOST_H
#define OPENGDS_COMMON_URL_HOST_H

#include <open62541/types.h>

#include <stdbool.h>

#include "compiler.h"
#include "errors.h"

/* The longest host name as text (RFC 1035 §2.3.4) */
#define GDS_MAX_HOST 253

/* Host of an opc.tcp, opc.https, https or opc.wss URL, without port and path.
 * IPv6 literals lose their brackets. GDS_EINVAL for anything that is not a
 * DNS name or an IP literal, or does not fit hostLen. *isIp: an IP literal. */
GDS_MUST_CHECK gds_status gds_url_host(const UA_String *url, char *host, size_t hostLen,
                                       bool *isIp);

#endif
