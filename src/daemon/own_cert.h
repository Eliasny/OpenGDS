/* OpenGDS - the GDS's own application instance certificate (own_cert.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_DAEMON_OWN_CERT_H
#define OPENGDS_DAEMON_OWN_CERT_H

#include <stdint.h>

#include "ca.h"
#include "common/buf.h"
#include "common/url_host.h"
#include "config.h"
#include "gds_server.h"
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

/* What the log says when a new certificate took the place of another one, at
 * start and at a renewal while opengdsd runs */
#define GDSD_OWN_PINNED                                                           \
    "A client that trusted the old certificate itself, and not the CA, has to "    \
    "trust the new one."

/* DER certificate and key from data_dir/own/, issued by the CA on first
 * start, when it is due for renewal (common/renew.h), when it does not name
 * every host above, when it does not carry applicationUri (compared byte for
 * byte), when the key is not its own, and when the CA did not sign it. When a
 * new one is wanted and cannot be had, but the present one is not expired, fits
 * its key and was signed by this CA, that one is returned and *later is set
 * (later: NULL, or the caller's). The DiscoveryUrls of the GDS's own record
 * follow the hosts and the port. A changed applicationUri gets a record of its
 * own; the record of the former name stays registered. */
GDS_MUST_CHECK gds_status gdsd_own_cert(const gdsd_own_params *p, gds_store *st, gds_ca *ca,
                                        gds_buf *cert, gds_buf *key, bool *later);

/* gdsd_own_cert as opengdsd starts it, with the line on stderr for a
 * failure. signerTimeoutMs: what the CA's connection to the signer waits. */
GDS_MUST_CHECK gds_status gdsd_start_own_cert(const gdsd_own_params *p, gds_store *st,
                                              gds_ca *ca, int signerTimeoutMs, gds_buf *cert,
                                              gds_buf *key, bool *later);

/* ---- the steps that own_renew.c takes while the server runs ---- */

/* A new RSA key and a request for it, DER */
GDS_MUST_CHECK gds_status gdsd_own_key_csr(gds_buf *keyDer, gds_buf *csrDer);
/* The certificate for csrDer from the running server, for the GDS's record as
 * the configuration has it (gds_server_sign_own_cert) */
GDS_MUST_CHECK gds_status gdsd_own_sign(const gdsd_own_params *p, gds_server *s,
                                        const char *actor, const gds_buf *csrDer,
                                        uint32_t timeoutMs, UA_ByteString *cert);
/* Both files of data_dir/own/ */
GDS_MUST_CHECK gds_status gdsd_own_write(const gdsd_own_params *p, const gds_buf *cert,
                                         const gds_buf *key);
/* From when on the certificate is due, Unix seconds; 0 when it cannot be read */
int64_t gdsd_own_renew_at(const gds_buf *cert, uint32_t leadDays);
/* Its notAfter, as 2027-01-31T12:00:00Z */
GDS_MUST_CHECK gds_status gdsd_own_not_after(const gds_buf *cert, char *out, size_t outLen);

#endif
