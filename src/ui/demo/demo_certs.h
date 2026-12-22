/* OpenGDS frontends demo - sample certificates (demo_certs.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_DEMO_CERTS_H
#define OPENGDS_UI_DEMO_CERTS_H

#include <glib.h>

#include "ogui_trustdiff.h"

typedef struct {
    /* the four parts of a TrustListDataType: trusted certs, trusted CRLs,
     * issuer certs, issuer CRLs (GBytes, DER) */
    GPtrArray *gds[4], *device[4];
    GBytes *plc1, *plantCa;
} demo_certs;

demo_certs *demo_certs_new(void);
/* parts: 4 arrays the caller g_free()s after use */
void demo_certs_list(demo_certs *d, gboolean device, ogui_trust_list *out, ogui_blob **parts);
void demo_certs_free(demo_certs *d);

#endif
