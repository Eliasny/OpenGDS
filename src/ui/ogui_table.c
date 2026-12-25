/* OpenGDS frontends, shared base - lists of records (ogui_table.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_table.h"

#include "ogui_alarm.h"

#include "common/banned.h"

struct _OguiRow {
    GObject parent;
    char *id;
    char *texts[OGUI_ROW_MAX_COLUMNS];
    int priority;
    gboolean group;
    guint32 dimmed; /* columns (by text index) shown dimmed in this row */
    gpointer data;
    GDestroyNotify destroy;
};

enum { SIG_CHANGED, N_SIGS };
static guint sigs[N_SIGS];

G_DEFINE_FINAL_TYPE(OguiRow, ogui_row, G_TYPE_OBJECT)

static void ogui_row_finalize(GObject *o) {
    OguiRow *r = OGUI_ROW(o);
    g_free(r->id);
    for(guint i = 0; i < OGUI_ROW_MAX_COLUMNS; i++)
        g_free(r->texts[i]);
    if(r->destroy && r->data)
        r->destroy(r->data);
    G_OBJECT_CLASS(ogui_row_parent_class)->finalize(o);
}

static void ogui_row_class_init(OguiRowClass *k) {
    G_OBJECT_CLASS(k)->finalize = ogui_row_finalize;
    sigs[SIG_CHANGED] = g_signal_new("changed", G_TYPE_FROM_CLASS(k), G_SIGNAL_RUN_LAST, 0, NULL,
                                     NULL, NULL, G_TYPE_NONE, 0);
}

static void ogui_row_init(OguiRow *r) {
    (void)r;
}

OguiRow *ogui_row_new(const char *id, const char *const *texts, guint n) {
    OguiRow *r = g_object_new(OGUI_TYPE_ROW, NULL);
    r->id = g_strdup(id ? id : "");
    for(guint i = 0; i < n && i < OGUI_ROW_MAX_COLUMNS; i++)
        r->texts[i] = g_strdup(texts && texts[i] ? texts[i] : "");
    return r;
}

const char *ogui_row_get_id(OguiRow *r) {
    return r->id;
}

const char *ogui_row_get_text(OguiRow *r, guint column) {
    return column < OGUI_ROW_MAX_COLUMNS && r->texts[column] ? r->texts[column] : "";
}

void ogui_row_set_text(OguiRow *r, guint column, const char *text) {
    if(column >= OGUI_ROW_MAX_COLUMNS || g_strcmp0(r->texts[column], text) == 0)
        return;
    g_free(r->texts[column]);
    r->texts[column] = g_strdup(text ? text : "");
    g_signal_emit(r, sigs[SIG_CHANGED], 0);
}

int ogui_row_get_priority(OguiRow *r) {
    return r->priority;
}

void ogui_row_set_priority(OguiRow *r, int priority) {
    if(r->priority == priority)
        return;
    r->priority = priority;
    g_signal_emit(r, sigs[SIG_CHANGED], 0);
}

void ogui_row_set_group(OguiRow *r, gboolean group) {
    r->group = group;
    g_signal_emit(r, sigs[SIG_CHANGED], 0);
}

void ogui_row_set_dimmed(OguiRow *r, guint32 textMask) {
    if(r->dimmed == textMask)
        return;
    r->dimmed = textMask;
    g_signal_emit(r, sigs[SIG_CHANGED], 0);
}

gboolean ogui_row_get_group(OguiRow *r) {
    return r->group;
}

void ogui_row_set_data(OguiRow *r, gpointer data, GDestroyNotify destroy) {
    if(r->destroy && r->data)
        r->destroy(r->data);
    r->data = data;
    r->destroy = destroy;
}

gpointer ogui_row_get_data(OguiRow *r) {
    return r->data;
}

/* ---- the table ---- */

typedef struct {
    ogui_column col;
} col_info;

typedef struct {
    GtkColumnView *view;
    GListStore *store;
    GtkSingleSelection *sel;
    OguiRowFunc onSelect, onActivate;
    gpointer selectData, activateData;
} table_info;

#define TABLE_KEY "ogui-table"

static void cell_update(GtkWidget *w, OguiRow *r, const col_info *ci) {
    GtkWidget *rowWidget = gtk_widget_get_parent(gtk_widget_get_parent(w));
    if(rowWidget) {
        if(r->group)
            gtk_widget_add_css_class(rowWidget, "ogui-group-row");
        else
            gtk_widget_remove_css_class(rowWidget, "ogui-group-row");
    }
    if(ci->col.kind == OGUI_COL_MARKER) {
        ogui_alarm_marker_set(w, r->group ? 0 : r->priority);
        return;
    }
    gboolean first = ci->col.text == 0;
    const char *t = r->group && !first ? "" : ogui_row_get_text(r, ci->col.text);
    gtk_label_set_text(GTK_LABEL(w), t);
    if(r->group) {
        gtk_widget_remove_css_class(w, "ogui-mono");
        gtk_widget_remove_css_class(w, "ogui-dim");
        gtk_widget_add_css_class(w, "ogui-strong");
        return;
    }
    gtk_widget_remove_css_class(w, "ogui-strong");
    if(ci->col.kind == OGUI_COL_MONO || ci->col.kind == OGUI_COL_URI)
        gtk_widget_add_css_class(w, "ogui-mono");
    gboolean dim = ci->col.kind == OGUI_COL_DIM ||
                   (ci->col.text < 32 && (r->dimmed & (1u << ci->col.text)) != 0);
    if(dim)
        gtk_widget_add_css_class(w, "ogui-dim");
    else
        gtk_widget_remove_css_class(w, "ogui-dim");
}

static void on_row_changed(OguiRow *r, gpointer item) {
    GtkWidget *w = gtk_list_item_get_child(GTK_LIST_ITEM(item));
    const col_info *ci = g_object_get_data(G_OBJECT(item), "ogui-col");
    if(w && ci)
        cell_update(w, r, ci);
}

static void f_setup(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    const col_info *ci = data;
    GtkWidget *w;
    if(ci->col.kind == OGUI_COL_MARKER) {
        w = ogui_alarm_marker_new(0);
    } else {
        w = gtk_label_new("");
        gtk_label_set_xalign(GTK_LABEL(w), 0);
        gtk_label_set_ellipsize(GTK_LABEL(w), ci->col.kind == OGUI_COL_URI ? PANGO_ELLIPSIZE_MIDDLE
                                                                           : PANGO_ELLIPSIZE_END);
        gtk_label_set_single_line_mode(GTK_LABEL(w), TRUE);
    }
    g_object_set_data(o, "ogui-col", data);
    gtk_list_item_set_child(GTK_LIST_ITEM(o), w);
}

static void f_bind(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f;
    OguiRow *r = gtk_list_item_get_item(GTK_LIST_ITEM(o));
    GtkWidget *w = gtk_list_item_get_child(GTK_LIST_ITEM(o));
    cell_update(w, r, data);
    gulong h = g_signal_connect(r, "changed", G_CALLBACK(on_row_changed), o);
    g_object_set_data(o, "ogui-handler", GSIZE_TO_POINTER((gsize)h));
}

static void f_unbind(GtkSignalListItemFactory *f, GObject *o, gpointer data) {
    (void)f, (void)data;
    OguiRow *r = gtk_list_item_get_item(GTK_LIST_ITEM(o));
    gulong h = (gulong)GPOINTER_TO_SIZE(g_object_get_data(o, "ogui-handler"));
    if(r && h)
        g_signal_handler_disconnect(r, h);
    g_object_set_data(o, "ogui-handler", NULL);
}

static void on_selected(GtkSingleSelection *sel, GParamSpec *p, gpointer data) {
    (void)p;
    table_info *t = data;
    if(t->onSelect)
        t->onSelect(GTK_WIDGET(gtk_widget_get_parent(GTK_WIDGET(t->view))),
                    gtk_single_selection_get_selected_item(sel), t->selectData);
}

static void on_activate(GtkColumnView *v, guint pos, gpointer data) {
    (void)v;
    table_info *t = data;
    OguiRow *r = g_list_model_get_item(G_LIST_MODEL(t->store), pos);
    if(r && t->onActivate)
        t->onActivate(GTK_WIDGET(gtk_widget_get_parent(GTK_WIDGET(t->view))), r, t->activateData);
    if(r)
        g_object_unref(r);
}

static void table_free(gpointer p) {
    table_info *t = p;
    g_object_unref(t->store);
    g_free(t);
}

GtkWidget *ogui_table_new(const ogui_column *cols, guint n) {
    table_info *t = g_new0(table_info, 1);
    t->store = g_list_store_new(OGUI_TYPE_ROW);
    t->sel = gtk_single_selection_new(G_LIST_MODEL(g_object_ref(t->store)));
    gtk_single_selection_set_autoselect(t->sel, FALSE);
    gtk_single_selection_set_can_unselect(t->sel, TRUE);
    t->view = GTK_COLUMN_VIEW(gtk_column_view_new(GTK_SELECTION_MODEL(t->sel)));
    gtk_column_view_set_show_column_separators(t->view, TRUE);
    gtk_column_view_set_show_row_separators(t->view, TRUE);
    gtk_column_view_set_reorderable(t->view, FALSE);
    gtk_widget_add_css_class(GTK_WIDGET(t->view), "ogui-table");
    for(guint i = 0; i < n; i++) {
        col_info *ci = g_new0(col_info, 1);
        ci->col = cols[i];
        GtkListItemFactory *f = gtk_signal_list_item_factory_new();
        g_signal_connect(f, "setup", G_CALLBACK(f_setup), ci);
        g_signal_connect(f, "bind", G_CALLBACK(f_bind), ci);
        g_signal_connect(f, "unbind", G_CALLBACK(f_unbind), ci);
        g_object_set_data_full(G_OBJECT(f), "ogui-col-info", ci, g_free);
        GtkColumnViewColumn *c = gtk_column_view_column_new(cols[i].title ? cols[i].title : "", f);
        if(cols[i].width > 0) {
            gtk_column_view_column_set_fixed_width(c, cols[i].width);
            gtk_column_view_column_set_resizable(c, cols[i].kind != OGUI_COL_MARKER);
        } else {
            gtk_column_view_column_set_expand(c, TRUE);
            gtk_column_view_column_set_resizable(c, TRUE);
        }
        gtk_column_view_append_column(t->view, c);
        g_object_unref(c);
    }
    g_signal_connect(t->sel, "notify::selected-item", G_CALLBACK(on_selected), t);
    g_signal_connect(t->view, "activate", G_CALLBACK(on_activate), t);
    GtkWidget *sw = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sw), GTK_WIDGET(t->view));
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(sw, TRUE);
    gtk_widget_add_css_class(sw, "ogui-table-frame");
    g_object_set_data_full(G_OBJECT(sw), TABLE_KEY, t, table_free);
    return sw;
}

static table_info *info(GtkWidget *table) {
    return g_object_get_data(G_OBJECT(table), TABLE_KEY);
}

GListStore *ogui_table_store(GtkWidget *table) {
    return info(table)->store;
}

GtkColumnView *ogui_table_view(GtkWidget *table) {
    return info(table)->view;
}

OguiRow *ogui_table_selected(GtkWidget *table) {
    return gtk_single_selection_get_selected_item(info(table)->sel);
}

OguiRow *ogui_table_find(GtkWidget *table, const char *id, guint *position) {
    GListModel *m = G_LIST_MODEL(info(table)->store);
    guint n = g_list_model_get_n_items(m);
    for(guint i = 0; i < n; i++) {
        OguiRow *r = g_list_model_get_item(m, i);
        gboolean hit = g_strcmp0(r->id, id) == 0;
        g_object_unref(r); /* the store keeps it */
        if(hit) {
            if(position)
                *position = i;
            return r;
        }
    }
    return NULL;
}

gboolean ogui_table_select(GtkWidget *table, const char *id) {
    guint pos = 0;
    if(!ogui_table_find(table, id, &pos))
        return FALSE;
    gtk_single_selection_set_selected(info(table)->sel, pos);
    return TRUE;
}

void ogui_table_on_select(GtkWidget *table, OguiRowFunc f, gpointer data) {
    info(table)->onSelect = f;
    info(table)->selectData = data;
}

void ogui_table_on_activate(GtkWidget *table, OguiRowFunc f, gpointer data) {
    info(table)->onActivate = f;
    info(table)->activateData = data;
}
