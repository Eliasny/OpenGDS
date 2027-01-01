/* OpenGDS - the limits on a message (ua_limits.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ua_limits.h"

#include "limits.h"
#include "banned.h"

void gds_ua_limits_server(UA_ServerConfig *c) {
    c->tcpBufSize = GDS_MSG_CHUNK_SIZE;
    c->tcpMaxMsgSize = GDS_MSG_MAX_SIZE;
    c->tcpMaxChunks = GDS_MSG_MAX_CHUNKS;
}

void gds_ua_limits_client(UA_ClientConfig *c) {
    UA_ConnectionConfig *l = &c->localConnectionConfig;
    l->protocolVersion = 0;
    l->recvBufferSize = l->sendBufferSize = GDS_MSG_CHUNK_SIZE;
    l->localMaxMessageSize = l->remoteMaxMessageSize = GDS_MSG_MAX_SIZE;
    l->localMaxChunkCount = l->remoteMaxChunkCount = GDS_MSG_MAX_CHUNKS;
}
