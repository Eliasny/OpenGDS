/* OpenGDS frontends, shared base - the navigation tree (ogui_nav.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_nav.h"

#include "ogui_alarm.h"
#include "ogui_style.h"

#include "common/banned.h"

struct _OguiNavItem {
    GObject parent;
    char *id, *icon, *label, *count;
    int priority;
    gboolean expanded, expandApplied;
    OguiNavItem *up; /* parent item, not a reference */
    GListStore *children;
};

enum { SIG_CHANGED, N_SIGS };
static guint sigs[N_SIGS];

G_DEFINE_FINAL_TYPE(OguiNavItem, ogui_nav_item, G_TYPE_OBJECT)

static void item_finalize(GObject *o) {
    OguiNavItem *it = OGUI_NAV_ITEM(o);
    g_free(it->id);
    g_free(it->icon);
    g_free(it->label);
    g_free(it->count);
    g_object_unref(it->children);
    G_OBJECT_CLASS(ogui_nav_item_parent_class)->finalize(o);
}

static void ogui_nav_item_class_init(OguiNavItemClass *k) {
    G_OBJECT_CLASS(k)->finalize = item_finalize;
    sigs[SIG_CHANGED] = g_signal_new("changed", G_TYPE_FROM_CLASS(k), G_SIGNAL_RUN_LAST, 0, NULL,
                                     NULL, NULL, G_TYPE_NONE, 0);
}

static void ogui_nav_item_init(OguiNavItem *it) {
    it->children = g_list_store_new(OGUI_TYPE_NAV_ITEM);
    it->expanded = TRUE;
}

const char *ogui_nav_item_get_id(OguiNavItem *it) {
    return it->id;
}

static void changed(OguiNavItem *it) {
    g_signal_emit(it, sigs[SIG_CHANGED], 0);
}

void ogui_nav_item_set_label(OguiNavItem *it, const char *label) {
    g_free(it->label);
    it->label = g_strdup(label);
    changed(it);
}

void ogui_nav_item_set_count(OguiNavItem *it, const char *count) {
    g_free(it->count);
    it->count = count && *count ? g_strdup(count) : NULL;
    changed(it);
}

void ogui_nav_item_set_icon(OguiNavItem *it, const char *icon) {
    g_free(it->icon);
    it->icon = g_strdup(icon);
    changed(it);
}

void ogui_nav_item_set_priority(OguiNavItem *it, int priority) {
    it->priority = priority;
    changed(it);
}

/* ---- the tree ---- */

typedef struct {
    GListStore *roots;
    GtkTreeListModel *tree;
    GtkSingleSelection *sel;
    GtkListView *view;
    OguiNavFunc onSelect;
    gpointer selectData;
} nav_info;

#define NAV_KEY "ogui-nav"

static nav_info *info(GtkWidget *nav) {
    return g_object_get_data(G_OBJECT(nav), NAV_KEY);
}

static GListModel *create_children(gpointer item, gpointer data) {
    (void)data;
    OguiNavItem *it = item;
    return G_LIST_MODEL(g_object_ref(it->children));
}

typedef struct {
    GtkWidget *expander, *marker, *icon, *label, *count;
    OguiNavItem *bound;
    gulong h, hc;
} cell;

static void cell_update(cell *c) {
    OguiNavItem *it = c->bound;
    if(!it)
        return;
    char *n = g_strdup_printf("ogui-%s", it->icon ? it->icon : "folder");
    gtk_image_set_from_icon_name(GTK_IMAGE(c->icon), n);
    g_free(n);
    gtk_label_set_text(GTK_LABEL(c->label), it->label ? it->label : "");
    gtk_label_set_text(GTK_LABEL(c->count), it->count ? it->count : "");
    gtk_widget_set_visible(c->count, it->count != NULL);
    ogui_alarm_marker_set(c->marker, it->priority);
    gtk_widget_set_visible(c->marker, it->priority > 0);
    GtkTreeListRow *row = gtk_tree_expander_get_list_row(GTK_TREE_EXPANDER(c->expander));
    gtk_tree_expander_set_hide_expander(
        GTK_TREE_EXPANDER(c->expander),
        g_list_model_get_n_items(G_LIST_MODEL(it->children)) == 0);
    if(row && !it->expandApplied) {
        it->expandApplied = TRUE;
        gtk_tree_list_row_set_expanded(row, it->expanded);
    }
}

static void on_item_changed(OguiNavItem *it, gpointer data) {
    (void)it;
    cell_update(data);
}

static void on_children_changed(GListModel *m, guint p, guint r, guint a, gpointer data) {
    (void)m, (void)p, (void)r, (void)a;
    cell_update(data);
}

static void f_setup(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f, (void)data;
    cell *c = g_new0(cell, 1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    c->marker = ogui_alarm_marker_new(0);
    c->icon = gtk_image_new();
    gtk_image_set_pixel_size(GTK_IMAGE(c->icon), 15);
    c->label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(c->label), 0);
    gtk_label_set_ellipsize(GTK_LABEL(c->label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(c->label, TRUE);
    c->count = gtk_label_new("");
    gtk_widget_add_css_class(c->count, "ogui-nav-count");
    gtk_box_append(GTK_BOX(box), c->marker);
    gtk_box_append(GTK_BOX(box), c->icon);
    gtk_box_append(GTK_BOX(box), c->label);
    gtk_box_append(GTK_BOX(box), c->count);
    c->expander = gtk_tree_expander_new();
    gtk_tree_expander_set_child(GTK_TREE_EXPANDER(c->expander), box);
    gtk_tree_expander_set_indent_for_icon(GTK_TREE_EXPANDER(c->expander), TRUE);
    gtk_list_item_set_child(GTK_LIST_ITEM(o), c->expander);
    g_object_set_data_full(o, "ogui-cell", c, g_free);
}

static void f_bind(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f, (void)data;
    cell *c = g_object_get_data(o, "ogui-cell");
    GtkTreeListRow *row = gtk_list_item_get_item(GTK_LIST_ITEM(o));
    gtk_tree_expander_set_list_row(GTK_TREE_EXPANDER(c->expander), row);
    c->bound = gtk_tree_list_row_get_item(row); /* a reference */
    c->h = g_signal_connect(c->bound, "changed", G_CALLBACK(on_item_changed), c);
    c->hc = g_signal_connect(c->bound->children, "items-changed", G_CALLBACK(on_children_changed), c);
    cell_update(c);
}

static void f_unbind(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f, (void)data;
    cell *c = g_object_get_data(o, "ogui-cell");
    if(c->bound) {
        g_signal_handler_disconnect(c->bound, c->h);
        g_signal_handler_disconnect(c->bound->children, c->hc);
        g_object_unref(c->bound);
        c->bound = NULL;
    }
    gtk_tree_expander_set_list_row(GTK_TREE_EXPANDER(c->expander), NULL);
}

static OguiNavItem *row_item(GtkTreeListRow *row) {
    return row ? gtk_tree_list_row_get_item(row) : NULL; /* a reference */
}

static void on_selected(GtkSingleSelection *sel, GParamSpec *p, gpointer data) {
    (void)p;
    GtkWidget *nav = data;
    nav_info *n = info(nav);
    OguiNavItem *it = row_item(gtk_single_selection_get_selected_item(sel));
    if(n->onSelect)
        n->onSelect(nav, it ? it->id : NULL, n->selectData);
    if(it)
        g_object_unref(it);
}

static void nav_free(gpointer p) {
    nav_info *n = p;
    g_object_unref(n->roots);
    g_free(n);
}

GtkWidget *ogui_nav_new(void) {
    nav_info *n = g_new0(nav_info, 1);
    n->roots = g_list_store_new(OGUI_TYPE_NAV_ITEM);
    n->tree = gtk_tree_list_model_new(G_LIST_MODEL(g_object_ref(n->roots)), FALSE, TRUE,
                                      create_children, NULL, NULL);
    n->sel = gtk_single_selection_new(G_LIST_MODEL(n->tree));
    gtk_single_selection_set_autoselect(n->sel, FALSE);
    GtkListItemFactory *f = gtk_signal_list_item_factory_new();
    g_signal_connect(f, "setup", G_CALLBACK(f_setup), NULL);
    g_signal_connect(f, "bind", G_CALLBACK(f_bind), NULL);
    g_signal_connect(f, "unbind", G_CALLBACK(f_unbind), NULL);
    n->view = GTK_LIST_VIEW(gtk_list_view_new(GTK_SELECTION_MODEL(n->sel), f));
    gtk_widget_add_css_class(GTK_WIDGET(n->view), "ogui-nav");
    GtkWidget *sw = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sw), GTK_WIDGET(n->view));
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(sw, TRUE);
    g_object_set_data_full(G_OBJECT(sw), NAV_KEY, n, nav_free);
    g_signal_connect(n->sel, "notify::selected-item", G_CALLBACK(on_selected), sw);
    return sw;
}

static OguiNavItem *find_in(GListModel *m, const char *id) {
    guint n = g_list_model_get_n_items(m);
    for(guint i = 0; i < n; i++) {
        OguiNavItem *it = g_list_model_get_item(m, i);
        g_object_unref(it); /* the store keeps it */
        if(g_strcmp0(it->id, id) == 0)
            return it;
        OguiNavItem *c = find_in(G_LIST_MODEL(it->children), id);
        if(c)
            return c;
    }
    return NULL;
}

OguiNavItem *ogui_nav_find(GtkWidget *nav, const char *id) {
    return find_in(G_LIST_MODEL(info(nav)->roots), id);
}

OguiNavItem *ogui_nav_add(GtkWidget *nav, OguiNavItem *parent, const char *id, const char *icon,
                          const char *label) {
    OguiNavItem *it = g_object_new(OGUI_TYPE_NAV_ITEM, NULL);
    it->id = g_strdup(id);
    it->icon = g_strdup(icon);
    it->label = g_strdup(label);
    it->up = parent;
    g_list_store_append(parent ? parent->children : info(nav)->roots, it);
    g_object_unref(it);
    return it;
}

static gboolean remove_from(GListStore *st, const char *id) {
    guint n = g_list_model_get_n_items(G_LIST_MODEL(st));
    for(guint i = 0; i < n; i++) {
        OguiNavItem *it = g_list_model_get_item(G_LIST_MODEL(st), i);
        gboolean hit = g_strcmp0(it->id, id) == 0;
        gboolean done = hit || remove_from(it->children, id);
        g_object_unref(it);
        if(hit)
            g_list_store_remove(st, i);
        if(done)
            return TRUE;
    }
    return FALSE;
}

void ogui_nav_remove(GtkWidget *nav, const char *id) {
    (void)remove_from(info(nav)->roots, id);
}

void ogui_nav_clear(GtkWidget *nav) {
    g_list_store_remove_all(info(nav)->roots);
}

/* Position of an item in the flat list of shown rows, G_MAXUINT if not there. */
static guint row_of(nav_info *n, const OguiNavItem *target) {
    guint count = g_list_model_get_n_items(G_LIST_MODEL(n->tree));
    for(guint i = 0; i < count; i++) {
        GtkTreeListRow *r = gtk_tree_list_model_get_row(n->tree, i);
        OguiNavItem *it = row_item(r);
        gboolean hit = it == target;
        if(it)
            g_object_unref(it);
        if(r)
            g_object_unref(r);
        if(hit)
            return i;
    }
    return G_MAXUINT;
}

/* The same, expanding its parents on the way. */
static guint position_of(nav_info *n, OguiNavItem *target) {
    if(target->up) {
        guint pp = position_of(n, target->up);
        if(pp == G_MAXUINT)
            return pp;
        GtkTreeListRow *pr = gtk_tree_list_model_get_row(n->tree, pp);
        if(pr) {
            gtk_tree_list_row_set_expanded(pr, TRUE);
            g_object_unref(pr);
        }
    }
    return row_of(n, target);
}

void ogui_nav_item_set_expanded(OguiNavItem *it, gboolean expanded) {
    it->expanded = expanded;
    it->expandApplied = FALSE;
    changed(it);
}

gboolean ogui_nav_select(GtkWidget *nav, const char *id) {
    nav_info *n = info(nav);
    OguiNavItem *it = ogui_nav_find(nav, id);
    guint pos = it ? position_of(n, it) : G_MAXUINT;
    if(pos == G_MAXUINT)
        return FALSE;
    gtk_single_selection_set_selected(n->sel, pos);
    return TRUE;
}

gboolean ogui_nav_is_shown(GtkWidget *nav, const char *id) {
    OguiNavItem *it = ogui_nav_find(nav, id);
    return it && row_of(info(nav), it) != G_MAXUINT;
}

const char *ogui_nav_selected(GtkWidget *nav) {
    OguiNavItem *it = row_item(gtk_single_selection_get_selected_item(info(nav)->sel));
    const char *id = it ? it->id : NULL;
    if(it)
        g_object_unref(it); /* the tree keeps it */
    return id;
}

void ogui_nav_on_select(GtkWidget *nav, OguiNavFunc f, gpointer data) {
    info(nav)->onSelect = f;
    info(nav)->selectData = data;
}
