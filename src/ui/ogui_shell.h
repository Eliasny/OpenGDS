/* OpenGDS frontends, shared base - the main window (docs/ui-base.md,
 * "Window layout").
 *
 *   +--------------------------------------------------------------+
 *   | title: "<server or plan> - <product>"      (system title bar) |
 *   | menu:  File Edit View <product menus> Tools Window Help       |
 *   | toolbar: icon+label tools | separators |        [ search    ] |
 *   +-----------+-------------------------------------+------------+
 *   | navigation| tabs                                | properties |
 *   | (tree)    |                                     |            |
 *   |           +-------------------------------------+            |
 *   |           | events or active alarms             |            |
 *   +-----------+-------------------------------------+------------+
 *   | status: endpoint | security | user (roles) |  counts | time   |
 *   +--------------------------------------------------------------+
 *
 * Each region is a panel (ogui_panel_new): a grey header with its title and
 * a close button, which hides it; View in the menu shows it again
 * (actions win.show-navigation, win.show-properties, win.show-bottom).
 * The window is a plain GtkApplicationWindow with the system's title bar,
 * as engineering tools on Windows and Linux have, not a header bar.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_SHELL_H
#define OPENGDS_UI_OGUI_SHELL_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

typedef struct _OguiShell OguiShell;

/* A new main window of `app` for `product` ("OpenGDS Manager"). The shell
 * lives as long as its window. */
OguiShell *ogui_shell_new(GtkApplication *app, const char *product);
GtkWindow *ogui_shell_window(OguiShell *s);
OguiShell *ogui_shell_from_window(GtkWindow *w);

/* Window title "<context> - <product>", or the product alone for NULL. */
void ogui_shell_set_context(OguiShell *s, const char *context);

/* The standard menus: File (Connect..., Disconnect, Quit), Edit (Copy,
 * Find), View (the three panels, Refresh), Window, Help (About). Their
 * actions are app.connect, app.disconnect, app.quit, win.copy, win.find,
 * win.refresh, app.about: the program adds those it supports. Product
 * menus go in with ogui_shell_insert_menu, after View. */
GMenu *ogui_shell_menu(OguiShell *s);
void ogui_shell_insert_menu(OguiShell *s, const char *label, GMenuModel *menu);

/* Toolbar. A tool is an icon with a text label (never an icon alone) bound
 * to an action name such as "win.approve"; it is greyed out when the
 * action is disabled. Tools usually change with the tab: clear and add
 * again. */
GtkWidget *ogui_shell_add_tool(OguiShell *s, const char *icon, const char *label,
                               const char *action, const char *tooltip);
void ogui_shell_add_tool_separator(OguiShell *s);
void ogui_shell_clear_tools(OguiShell *s);
/* The search field at the right of the toolbar ("Find application"). */
GtkSearchEntry *ogui_shell_search(OguiShell *s, const char *placeholder);

/* The three regions around the tabs. Pass a panel (ogui_panel_new), or
 * NULL to leave the region empty and hidden. */
void ogui_shell_set_navigation(OguiShell *s, GtkWidget *panel);
void ogui_shell_set_properties(OguiShell *s, GtkWidget *panel);
void ogui_shell_set_bottom(OguiShell *s, GtkWidget *panel);
/* region: "navigation", "properties" or "bottom" */
void ogui_shell_show_region(OguiShell *s, const char *region, gboolean show);
/* First width (navigation, properties) or height (bottom) in pixels; the
 * defaults are those of the drawings: 236, 304 and 152. */
void ogui_shell_set_region_size(OguiShell *s, const char *region, int px);

/* Tabs in the middle. Returns the page index. A closable tab has an x. */
GtkNotebook *ogui_shell_tabs(OguiShell *s);
int ogui_shell_add_tab(OguiShell *s, const char *icon, const char *title, GtkWidget *page,
                       gboolean closable);
/* Change a tab's title, e.g. "Certificate requests (2)". */
void ogui_shell_set_tab_title(OguiShell *s, GtkWidget *page, const char *title);

/* Status bar segments, left to right; `right` ones go after the gap. A
 * segment is a label with an optional icon; returns the label. */
GtkLabel *ogui_shell_add_status(OguiShell *s, const char *icon, gboolean right);
/* A segment holding any widget, e.g. an alarm marker with a count. */
void ogui_shell_add_status_widget(OguiShell *s, GtkWidget *w, gboolean right);

/* ---- building blocks ---- */

/* A panel: a header with `title` and a close button over `child`. */
GtkWidget *ogui_panel_new(const char *title, GtkWidget *child);
void ogui_panel_set_title(GtkWidget *panel, const char *title);
/* Put a widget at the right of the header, before the close button. */
void ogui_panel_add_header_widget(GtkWidget *panel, GtkWidget *w);
/* A sub-header inside a panel ("Request from PLC 7"). */
GtkWidget *ogui_subheader_new(const char *title);

/* A strip at the top of a page for an abnormal state: an alarm marker of
 * `priority` (0: an info icon) and a text with Pango markup ("<b>Paused.</b>
 * 1 of 4 devices failed"). Buttons go in with ogui_banner_add_button. */
GtkWidget *ogui_banner_new(int priority, const char *markup);
GtkWidget *ogui_banner_add_button(GtkWidget *banner, const char *icon, const char *label,
                                  const char *action);

/* A dialog-style button bar at the bottom of a page: buttons align right;
 * `primary` gets the accent colour (one per bar). */
GtkWidget *ogui_button_bar_new(void);
GtkWidget *ogui_button_new(const char *icon, const char *label, gboolean primary);

G_END_DECLS

#endif
