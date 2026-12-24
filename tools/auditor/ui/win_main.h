/* OpenGDS Auditor desktop UI - the main window (ui/win_main.c, aud.h).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_UI_WIN_MAIN_H
#define GDSAUDIT_UI_WIN_MAIN_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

GtkWindow *win_main_new(GtkApplication *app);

/* Open a plan file (TOML), as File > Open plan. */
gboolean win_main_open_plan(GtkWindow *win, const char *path, GError **error);

/* Save the plan to path, as File > Save plan as. */
void win_main_save_plan(GtkWindow *win, const char *path);

/* Show a stored run (a run folder with events.jsonl, also a headless
 * run's) in Results. FALSE and *error if it cannot be read or a run is
 * going. */
gboolean win_main_show_run(GtkWindow *win, const char *dir, GError **error);

/* Compare two run folders in the Compare runs tab (a before b). */
gboolean win_main_compare(GtkWindow *win, const char *dirA, const char *dirB, GError **error);

/* Show a tab: 0 Target, 1 Tests, 2 Run, 3 Results, 4 Compare runs. */
void win_main_show_tab(GtkWindow *win, int tab);

/* Select a test in Results (its details go to the properties panel). */
void win_main_select_test(GtkWindow *win, const char *id);

/* For the smoke test: TRUE if every part of the window was built, every
 * tab opens, Ctrl+O, Ctrl+S, Ctrl+Shift+S, Ctrl+Q and Ctrl+F are the keys of
 * Open plan, Save plan, Save plan as, Quit and Find, and the plan changes
 * nothing until allowed. */
gboolean win_main_check(GtkWindow *win);
/* The labels under root (a page or a dialog) leave the menu bar its Alt
 * letters and share none */
gboolean win_main_check_letters(GtkWindow *win, GtkWidget *root);

G_END_DECLS

#endif
