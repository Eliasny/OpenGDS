/* OpenGDS frontends, shared base - the program's certificate store in the
 * user's configuration directory (docs/ui-base.md, "Certificates of the
 * program"):
 *
 *   <config>/opengds/pki/own/cert.der, key.der   the ApplicationInstance
 *       certificate of this program for this user on this computer, made
 *       on first use (self-signed, RSA 2048, SHA-256, valid 2 years, URI
 *       urn:<host>:opengds:<program>), key file mode 0600;
 *   <config>/opengds/pki/trusted/<SHA-1>.der      server certificates the
 *       person chose to trust in the sign-in dialog;
 *   <config>/opengds/pki/issuers/<SHA-1>.der      the CA certificates such a
 *       server sent with its own (OPC 10000-6 §6.7.2 SenderCertificate
 *       chain): they only complete its chain (OPC 10000-4 §6.1.3) and vouch
 *       for no other server.
 *
 * <config> is g_get_user_config_dir() (~/.config on Linux, %LOCALAPPDATA%
 * on Windows). The GDS administrator may trust or map the program's own
 * certificate like any client's (OPC 10000-18 Application rules).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_PKI_H
#define OPENGDS_UI_OGUI_PKI_H

#include <glib.h>

#include "ogui_cert.h"

G_BEGIN_DECLS

/* The own certificate and key (DER), made if missing or expired.
 * `program` is a short name: "manager", "uasm-manager", "auditor". */
gboolean ogui_pki_own(const char *program, GBytes **cert, GBytes **key, GError **error);

/* The server certificates trusted one by one, and the issuers that
 * complete their chains (GBytes, DER). */
GPtrArray *ogui_pki_trusted(void);
GPtrArray *ogui_pki_issuers(void);
/* Trust a server certificate: `chain` is its DER, optionally followed by
 * its issuers' (as servers send it). The first is trusted, the issuers among
 * the rest are stored (ogui_pki_add_issuers). Trusted certificates with the
 * same ApplicationUri and an earlier notBefore are removed: a renewed or
 * newly set up server retires its old key. */
gboolean ogui_pki_trust(GBytes *chain, GError **error);
/* Store the issuers of `chain` that are not stored yet and return how many:
 * each certificate after the first that is a CA and whose key verifies the one
 * before it; the first that is not ends the chain. */
guint ogui_pki_add_issuers(GBytes *chain, GError **error);
/* Whether another certificate of the application is trusted: one, not equal
 * to the first of `chain`, with the same ApplicationUri; of several `old` is
 * the one with the latest notBefore. sameCa: the second certificate of
 * `chain` is a CA whose key verifies both. newer: the certificate of `chain`
 * has the later notBefore. */
gboolean ogui_pki_known_application(GBytes *chain, ogui_cert_info *old, gboolean *sameCa,
                                    gboolean *newer);
/* Whether the first certificate of `chain` is trusted one by one. */
gboolean ogui_pki_is_trusted(GBytes *chain);
/* The certificates of a DER chain, in order (GBytes), at most 8 of at most
 * 16 KiB each; it ends at what is no certificate. */
GPtrArray *ogui_pki_split_chain(GBytes *chain);

/* Read a certificate, key or CRL file, DER or PEM, as DER. */
GBytes *ogui_pki_load_der(const char *path, GError **error);

G_END_DECLS

#endif
