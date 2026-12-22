/* OpenGDS frontends, shared base - the property grid (ogui_props.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_props.h"

#include "ogui_style.h"

#include "common/banned.h"

#define GRID_KEY "ogui-props-grid"
#define ROW_KEY "ogui-props-row"

static GtkGrid *grid(GtkWidget *props) {
    return g_object_get_data(G_OBJECT(props), GRID_KEY);
}

static int next_row(GtkWidget *props) {
    int r = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(props), ROW_KEY));
    g_object_set_data(G_OBJECT(props), ROW_KEY, GINT_TO_POINTER(r + 1));
    return r;
}

GtkWidget *ogui_props_new(void) {
    GtkWidget *g = gtk_grid_new();
    gtk_widget_add_css_class(g, "ogui-props");
    gtk_widget_set_valign(g, GTK_ALIGN_START);
    GtkWidget *sw = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sw), g);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(sw, TRUE);
    gtk_widget_add_css_class(sw, "ogui-props-frame");
    g_object_set_data(G_OBJECT(sw), GRID_KEY, g);
    return sw;
}

void ogui_props_clear(GtkWidget *props) {
    GtkWidget *g = GTK_WIDGET(grid(props)), *c;
    while((c = gtk_widget_get_first_child(g)))
        gtk_grid_remove(GTK_GRID(g), c);
    g_object_set_data(G_OBJECT(props), ROW_KEY, GINT_TO_POINTER(0));
}

void ogui_props_group(GtkWidget *props, const char *title) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_widget_add_css_class(b, "ogui-props-group");
    GtkWidget *chev = ogui_icon("chevron-down", FALSE);
    gtk_image_set_pixel_size(GTK_IMAGE(chev), 12);
    gtk_box_append(GTK_BOX(b), chev);
    GtkWidget *l = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_box_append(GTK_BOX(b), l);
    gtk_widget_set_hexpand(b, TRUE);
    gtk_grid_attach(grid(props), b, 0, next_row(props), 2, 1);
}

static GtkWidget *name_label(const char *name) {
    GtkWidget *n = gtk_label_new(name);
    gtk_label_set_xalign(GTK_LABEL(n), 0);
    gtk_label_set_ellipsize(GTK_LABEL(n), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(n, "ogui-props-name");
    gtk_widget_set_size_request(n, 124, -1);
    return n;
}

GtkLabel *ogui_props_row(GtkWidget *props, const char *name, const char *value,
                         ogui_prop_flags flags) {
    int r = next_row(props);
    gtk_grid_attach(grid(props), name_label(name), 0, r, 1, 1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(box, "ogui-props-value");
    gtk_widget_set_hexpand(box, TRUE);
    if(flags & OGUI_PROP_OK)
        gtk_box_append(GTK_BOX(box), ogui_icon("check", FALSE));
    if(flags & OGUI_PROP_FAIL)
        gtk_box_append(GTK_BOX(box), ogui_icon("x", FALSE));
    GtkWidget *v = gtk_label_new(value ? value : "");
    gtk_label_set_xalign(GTK_LABEL(v), 0);
    gtk_label_set_selectable(GTK_LABEL(v), TRUE);
    if(flags & OGUI_PROP_WRAP) {
        gtk_label_set_wrap(GTK_LABEL(v), TRUE);
        gtk_label_set_wrap_mode(GTK_LABEL(v), PANGO_WRAP_WORD_CHAR);
    } else {
        gtk_label_set_ellipsize(GTK_LABEL(v), PANGO_ELLIPSIZE_END);
    }
    gtk_widget_set_hexpand(v, TRUE);
    if(flags & OGUI_PROP_MONO)
        gtk_widget_add_css_class(v, "ogui-mono");
    if(flags & OGUI_PROP_DIM)
        gtk_widget_add_css_class(v, "ogui-dim");
    if(flags & OGUI_PROP_FAIL)
        gtk_widget_add_css_class(v, "ogui-fail");
    gtk_widget_set_tooltip_text(v, value);
    gtk_box_append(GTK_BOX(box), v);
    gtk_grid_attach(grid(props), box, 1, r, 1, 1);
    return GTK_LABEL(v);
}

void ogui_props_row_widget(GtkWidget *props, const char *name, GtkWidget *value) {
    int r = next_row(props);
    gtk_grid_attach(grid(props), name_label(name), 0, r, 1, 1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(box, "ogui-props-value");
    gtk_box_append(GTK_BOX(box), value);
    gtk_grid_attach(grid(props), box, 1, r, 1, 1);
}

void ogui_props_note(GtkWidget *props, const char *text) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_widget_add_css_class(l, "ogui-props-note");
    gtk_grid_attach(grid(props), l, 0, next_row(props), 2, 1);
}
