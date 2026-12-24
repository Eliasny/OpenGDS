/* OpenGDS - CA slot client for opengds-signer (src/ca/ca_ipc.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_CA_IPC_H
#define OPENGDS_CA_IPC_H

#include <stdbool.h>

#include "ca.h"

/* fd: a connected SOCK_SEQPACKET socket to the signer; ownership passes to
 * the CA (closed on error too). timeoutMs bounds every reply. After a call
 * that ran out of time the next one first waits for the late reply and drops
 * it, so it can take twice as long; until that reply has come nothing is
 * sent. */
GDS_MUST_CHECK gds_status gds_ca_ipc_open(int fd, int timeoutMs, gds_ca **out);

/* Did the last request to the signer run out of time? A signer that ended
 * or refused did not. false for a CA that is not such a connection. */
bool gds_ca_ipc_timed_out(const gds_ca *ca);

#endif
