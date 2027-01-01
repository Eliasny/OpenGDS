/* OpenGDS - the limits on a message (limits.h) in an open62541
 * configuration, which has far larger ones of its own.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_UA_LIMITS_H
#define OPENGDS_COMMON_UA_LIMITS_H

#include <open62541/client.h>
#include <open62541/server.h>

void gds_ua_limits_server(UA_ServerConfig *c);

/* After the last UA_ClientConfig_setDefault... call, before the client is
 * made. */
void gds_ua_limits_client(UA_ClientConfig *c);

#endif
