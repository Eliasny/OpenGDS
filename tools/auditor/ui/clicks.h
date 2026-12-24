/* OpenGDS Auditor desktop UI - gdsaudit-gui --clicks (ui/clicks.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_UI_CLICKS_H
#define GDSAUDIT_UI_CLICKS_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

/* Run the steps on win from a timer, then close it. dir holds the files of
 * run_gui_clicks.sh. *result becomes 0 when every check held. */
void clicks_start(GtkWindow *win, const char *dir, int *result);

G_END_DECLS

#endif
