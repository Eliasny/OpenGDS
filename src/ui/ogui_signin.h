/* OpenGDS frontends, shared base - the sign-in dialog (docs/ui-base.md,
 * "Connection and sign-in").
 *
 *   Server address   [opc.tcp://gds.plant1:4840          v]  (recent ones)
 *   Sign in with     (o) User name and password  ( ) User certificate
 *   User name        [dana        ]   Password [••••••••]
 *   Certificate      [~/dana.der  ] [Choose…]  Key [~/dana.key] [Choose…]
 *   Trust            CA certificate [ca.der] [Choose…]  CRL [ca.crl] [Choose…]
 *                    or trust the server's own certificate when asked
 *   [error text: what happened, what to do (code)]
 *                                              [Cancel] [Connect]
 *
 * Connect runs ogui_session_connect. When nothing vouches for the server
 * (no CA chosen, or the server's certificate is not from it), the dialog
 * fetches the server's certificate, shows it with ogui_cert_trust_dialog
 * and, only if the person trusts it, keeps it (ogui_pki_trust) and
 * connects again. A renewal of a certificate trusted before by the same CA
 * (ogui_pki_is_renewal) is kept without the question, and once connected the
 * status bar of `parent`, a window of the shell, says so. The address, user name, file paths and the way of
 * signing in are remembered per program in
 * <config>/opengds/<program>.ini; passwords never are.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_SIGNIN_H
#define OPENGDS_UI_OGUI_SIGNIN_H

#include <gtk/gtk.h>

#include "ogui_session.h"

G_BEGIN_DECLS

/* Show the dialog for `session`. done(TRUE) once connected; done(FALSE)
 * when the person cancelled. `program` names the settings file
 * ("manager"); `title` is shown ("Connect to an OpenGDS server"). */
typedef void (*OguiSigninFunc)(gboolean connected, gpointer data);
void ogui_signin_dialog(GtkWindow *parent, OguiSession *session, const char *program,
                        const char *title, OguiSigninFunc done, gpointer data);

/* The status bar texts of a connected session: "opc.tcp://..." with the
 * plug icon, "SignAndEncrypt, Basic256Sha256" and the user. Pass the
 * labels from ogui_shell_add_status; empty when not connected. */
void ogui_signin_status(OguiSession *session, GtkLabel *endpoint, GtkLabel *security,
                        GtkLabel *user);

G_END_DECLS

#endif
