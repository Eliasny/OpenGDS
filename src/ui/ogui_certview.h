/* OpenGDS frontends, shared base - the certificate viewer and the trust
 * list comparison (docs/ui-base.md, "Certificate viewer" and "Trust list
 * comparison"). Built on ogui_cert.h and ogui_trustdiff.h.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_CERTVIEW_H
#define OPENGDS_UI_OGUI_CERTVIEW_H

#include <gtk/gtk.h>

#include "ogui_cert.h"
#include "ogui_trustdiff.h"

G_BEGIN_DECLS

/* Days before expiry from which a certificate shows as expiring. */
#define OGUI_EXPIRY_WARN_DAYS 30

/* A property grid of one certificate: General (subject, issuer, serial,
 * validity), Application (URI, host names, addresses), Key, Use,
 * Fingerprints. ogui_certview_set returns FALSE (and shows that the data
 * is not a certificate) for anything else. */
GtkWidget *ogui_certview_new(void);
gboolean ogui_certview_set(GtkWidget *view, GBytes *der);
/* The same for a CRL: issuer, this and next update, number, entries. */
gboolean ogui_certview_set_crl(GtkWidget *view, GBytes *der);

/* A window with the viewer and Export (DER or PEM file) and Close. */
void ogui_cert_dialog(GtkWindow *parent, const char *title, GBytes *der);

/* Ask whether to trust a server's certificate that nothing vouches for
 * yet: the viewer, the thumbprint to compare with the server's own screen,
 * and Trust / Cancel. Calls done(TRUE) only after the person chose Trust. */
typedef void (*OguiTrustFunc)(gboolean trust, gpointer data);
void ogui_cert_trust_dialog(GtkWindow *parent, const char *url, GBytes *der, OguiTrustFunc done,
                            gpointer data);
/* The same for a certificate that no connection to url would accept: with
 * `unusable` (plain text, why) it is shown as a warning, and Trust is off,
 * so that nobody keeps a certificate that cannot be used. NULL: as above. */
void ogui_cert_trust_dialog_unusable(GtkWindow *parent, const char *url, GBytes *der,
                                     const char *unusable, OguiTrustFunc done, gpointer data);

/* The trust list comparison: a summary line, a table (Name, Kind, Part,
 * Valid to or Next update, Comparison) and the viewer of the selected
 * entry. nameA and nameB name the two sides: "GDS", "Device". */
GtkWidget *ogui_trustview_new(const char *nameA, const char *nameB);
/* Compare and show. The lists are copied. FALSE when out of memory. */
gboolean ogui_trustview_set(GtkWidget *view, const ogui_trust_list *a, const ogui_trust_list *b);
/* Counts of the last comparison: entries the same, and the rest. */
void ogui_trustview_counts(GtkWidget *view, guint *same, guint *different);

G_END_DECLS

#endif
