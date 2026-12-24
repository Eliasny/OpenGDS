/* OpenGDS - the GDS's own application instance certificate (own_cert.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_DAEMON_OWN_CERT_H
#define OPENGDS_DAEMON_OWN_CERT_H

#include <stdint.h>

#include "ca.h"
#include "common/buf.h"
#include "common/url_host.h"
#include "config.h"
#include "store.h"

typedef struct {
    const char *dataDir;
    const char *applicationUri, *applicationName, *productUri;
    const char *host; /* in the DiscoveryUrl, and so in the certificate SAN */
    uint16_t port;
    uint32_t renewBeforeDays; /* 0: the default */
    /* Further names and addresses it is reached at, at most GDSD_MAX_HOSTS - 1 */
    const char (*moreHosts)[GDS_MAX_HOST + 1];
    size_t moreHostsN;
    bool loopbackOnly; /* it is reached at localhost and at 127.0.0.1 */
} gdsd_own_params;

/* DER certificate and key from data_dir/own/, issued by the CA on first
 * start, when it is due for renewal (common/renew.h), or when it does not name
 * every host above. The DiscoveryUrls of the GDS's own record follow them. */
GDS_MUST_CHECK gds_status gdsd_own_cert(const gdsd_own_params *p, gds_store *st, gds_ca *ca,
                                        gds_buf *cert, gds_buf *key);

/* gdsd_own_cert as opengdsd starts it, with the line on stderr for a
 * failure. signerTimeoutMs: what the CA's connection to the signer waits. */
GDS_MUST_CHECK gds_status gdsd_start_own_cert(const gdsd_own_params *p, gds_store *st,
                                              gds_ca *ca, int signerTimeoutMs, gds_buf *cert,
                                              gds_buf *key);

#endif
