/* OpenGDS - the renewal of the GDS's own certificate while opengdsd runs
 * (own_renew.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_DAEMON_OWN_RENEW_H
#define OPENGDS_DAEMON_OWN_RENEW_H

#include <stdbool.h>

#include "own_cert.h"
#include "push_engine.h"

typedef struct {
    const gdsd_own_params *params; /* borrowed, with all it points to */
    gds_server *server;
    push_engine *push;   /* NULL: none */
    const gds_buf *cert; /* the certificate in use; copied */
    bool later;          /* the start wanted a new one and could not get it */
} gdsd_renew_cfg;

typedef struct gdsd_renew gdsd_renew;

/* Starts the thread. */
GDS_MUST_CHECK gds_status gdsd_renew_start(const gdsd_renew_cfg *cfg, gdsd_renew **out);
/* Stops it; call before the push engine and the server go. NULL: nothing. */
void gdsd_renew_stop(gdsd_renew *r);

#endif
