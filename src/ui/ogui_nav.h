/* OpenGDS frontends, shared base - the navigation tree (docs/ui-base.md,
 * "Navigation"): the left panel of every frontend ("Server", "Plant",
 * "Test plan"). Each item has an id the program chooses, an icon, a label
 * and an optional count at the right ("38", "2", "Primary").
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_NAV_H
#define OPENGDS_UI_OGUI_NAV_H

#include <gtk/gtk.h>

G_BEGIN_DECLS

#define OGUI_TYPE_NAV_ITEM (ogui_nav_item_get_type())
G_DECLARE_FINAL_TYPE(OguiNavItem, ogui_nav_item, OGUI, NAV_ITEM, GObject)

GtkWidget *ogui_nav_new(void);
/* Add an item under `parent` (NULL: top level). Returns it (borrowed). */
OguiNavItem *ogui_nav_add(GtkWidget *nav, OguiNavItem *parent, const char *id, const char *icon,
                          const char *label);
OguiNavItem *ogui_nav_find(GtkWidget *nav, const char *id);
void ogui_nav_remove(GtkWidget *nav, const char *id);
void ogui_nav_clear(GtkWidget *nav);

const char *ogui_nav_item_get_id(OguiNavItem *it);
void ogui_nav_item_set_label(OguiNavItem *it, const char *label);
void ogui_nav_item_set_count(OguiNavItem *it, const char *count); /* NULL or "" hides it */
void ogui_nav_item_set_icon(OguiNavItem *it, const char *icon);
/* An alarm marker in front of the label, 0 for none. */
void ogui_nav_item_set_priority(OguiNavItem *it, int priority);
void ogui_nav_item_set_expanded(OguiNavItem *it, gboolean expanded); /* default TRUE */

/* Select by id (and expand its parents). FALSE if there is no such item. */
gboolean ogui_nav_select(GtkWidget *nav, const char *id);
const char *ogui_nav_selected(GtkWidget *nav);
/* Does the item have a row now, no parent of it collapsed? Expands nothing. */
gboolean ogui_nav_is_shown(GtkWidget *nav, const char *id);
typedef void (*OguiNavFunc)(GtkWidget *nav, const char *id, gpointer data);
void ogui_nav_on_select(GtkWidget *nav, OguiNavFunc f, gpointer data);

G_END_DECLS

#endif
