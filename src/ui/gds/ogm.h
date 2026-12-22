/* OpenGDS Manager pages (docs/opengds-manager.md): the screens for one GDS
 * on the frontends' shared base (src/ui, docs/ui-base.md), as a library so
 * that the UASM Manager shows the same pages for its cluster.
 *
 *   tree item        page                  OPC UA
 *   requests         Certificate requests  DialogConditions, Respond2,
 *                                          Approvals.GetCertificateRequest
 *   apps, apps.*     Applications          OPC 10000-12 §6.5 Directory, §7.9
 *   groups.app       DefaultApplicationGroup  §7.8.2 TrustList
 *   access.users     Users                 OPC 10000-18 §5 UserManagement
 *   access.roles     Roles                 OPC 10000-18 §4 RoleSet
 *   audit            Audit log             audit events, live and HistoryRead
 *
 * The manager fills a shell (ogui_shell_new): the tree, the tabs, the
 * properties panel, the event list and the status bar, and it follows one
 * OguiSession. An embedder may add tree items of its own under
 * ogm_manager_root() and react to them with ogm_manager_on_nav().
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGM_H
#define OPENGDS_UI_OGM_H

#include <gtk/gtk.h>

#include "ogui_session.h"
#include "ogui_shell.h"

G_BEGIN_DECLS

typedef struct _OgmManager OgmManager;

/* The pages in `shell` for `session`. The manager lives as long as the
 * shell's window. */
OgmManager *ogm_manager_new(GtkApplication *app, OguiShell *shell, OguiSession *session);

/* The session signed in (or ended): bind the GDS namespace, read the
 * Roles, load the lists, open the first page. */
void ogm_manager_connected(OgmManager *m);
void ogm_manager_disconnected(OgmManager *m);

/* Open the page of a tree item ("apps", "requests", "groups.app",
 * "access.users", "access.roles", "audit"). FALSE if there is none. */
gboolean ogm_manager_open(OgmManager *m, const char *navId);

/* The tree, and its root item (the server). */
GtkWidget *ogm_manager_nav(OgmManager *m);
typedef void (*OgmNavFunc)(OgmManager *m, const char *navId, gpointer data);
/* Tree items the manager does not know go to `f`. */
void ogm_manager_on_nav(OgmManager *m, OgmNavFunc f, gpointer data);

/* Waiting until the lists have loaded (tests and screenshots): TRUE once
 * the applications have loaded and every waiting request's details. */
gboolean ogm_manager_idle(OgmManager *m);
/* Select a row of the open page by its id, or an application's row by its
 * ApplicationUri (tests and screenshots). */
gboolean ogm_manager_select(OgmManager *m, const char *rowId);

G_END_DECLS

#endif
