/* OpenGDS Auditor desktop UI - the confirmation before a run may change the
 * target (Auditor plan ui/dlg_allow_changes.c, "Safety in the UI"; drawing
 * 17): read-only is the default, and allowing changes names the device, its
 * address and the thumbprint of its pinned certificate, so the person can
 * check it is the right device. Cancel has the focus.
 * SPDX-License-Identifier: MPL-2.0 */
#include "aud.h"

#include "common/banned.h"

typedef struct {
    GtkWindow *win;
    dlg_allow_changes_done done;
    gpointer user;
    gboolean answered;
} pending;

static void finish(pending *p, gboolean allowed) {
    if(p->answered)
        return;
    p->answered = TRUE;
    p->done(allowed, p->user);
    gtk_window_destroy(p->win); /* frees p */
}

static void on_allow(GtkButton *b, gpointer data) {
    (void)b;
    finish(data, TRUE);
}

static void on_cancel(GtkButton *b, gpointer data) {
    (void)b;
    finish(data, FALSE);
}

static gboolean on_close(GtkWindow *w, gpointer data) {
    (void)w;
    finish(data, FALSE);
    return TRUE;
}

static void fact(GtkWidget *grid, int y, const char *name, const char *value) {
    GtkWidget *n = gtk_label_new(name);
    gtk_label_set_xalign(GTK_LABEL(n), 0);
    ogui_add_class(n, "ogui-dim");
    GtkWidget *v = gtk_label_new(value);
    gtk_label_set_xalign(GTK_LABEL(v), 0);
    gtk_label_set_selectable(GTK_LABEL(v), TRUE);
    gtk_label_set_wrap(GTK_LABEL(v), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(v), PANGO_WRAP_CHAR);
    ogui_add_class(v, "ogui-mono");
    gtk_grid_attach(GTK_GRID(grid), n, 0, y, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), v, 1, y, 1, 1);
}

void dlg_allow_changes_run(GtkWindow *parent, const char *target, const char *endpoint,
                           const char *thumbprint, gboolean tofu, dlg_allow_changes_done done,
                           gpointer user) {
    pending *p = g_new0(pending, 1);
    p->done = done;
    p->user = user;
    p->win = GTK_WINDOW(gtk_window_new());
    g_object_set_data_full(G_OBJECT(p->win), "aud-allow", p, g_free);
    gtk_window_set_title(p->win, "Allow changes?");
    gtk_window_set_transient_for(p->win, parent);
    gtk_window_set_modal(p->win, TRUE);
    gtk_window_set_resizable(p->win, FALSE);
    gtk_widget_add_css_class(GTK_WIDGET(p->win), "ogui");
    g_signal_connect(p->win, "close-request", G_CALLBACK(on_close), p);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(body, "ogui-dialog-body");
    char *head = g_strdup_printf("This run changes %s", target);
    GtkWidget *h = gtk_label_new(head);
    g_free(head);
    gtk_label_set_xalign(GTK_LABEL(h), 0);
    gtk_label_set_wrap(GTK_LABEL(h), TRUE);
    gtk_widget_add_css_class(h, "aud-prompt-title");
    gtk_box_append(GTK_BOX(body), h);
    GtkWidget *t = gtk_label_new("Check that this is the right device. Its certificate and trust "
                                 "list are saved first and put back at the end, also on an "
                                 "error or when you stop the run. Allow this only on a device you "
                                 "are responsible for.");
    gtk_label_set_xalign(GTK_LABEL(t), 0);
    gtk_label_set_wrap(GTK_LABEL(t), TRUE);
    gtk_label_set_width_chars(GTK_LABEL(t), 64);
    gtk_label_set_max_width_chars(GTK_LABEL(t), 64);
    gtk_box_append(GTK_BOX(body), t);
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 6);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 24);
    gtk_widget_add_css_class(grid, "ogui-fingerprint");
    fact(grid, 0, "Address", endpoint ? endpoint : "");
    fact(grid, 1, "Thumbprint",
         thumbprint ? thumbprint
         : tofu     ? "Not pinned: trusted on first use (test setups only)"
                    : "Not pinned: trusted through the chosen CA");
    gtk_box_append(GTK_BOX(body), grid);
    gtk_box_append(GTK_BOX(box), body);

    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *sp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(sp, TRUE);
    gtk_box_append(GTK_BOX(bar), sp);
    GtkWidget *cancel = ogui_button_new(NULL, "_Cancel", FALSE);
    GtkWidget *allow = ogui_button_new(NULL, "_Allow changes and start", TRUE);
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_cancel), p);
    g_signal_connect(allow, "clicked", G_CALLBACK(on_allow), p);
    gtk_box_append(GTK_BOX(bar), cancel);
    gtk_box_append(GTK_BOX(bar), allow);
    gtk_box_append(GTK_BOX(box), bar);
    gtk_window_set_child(p->win, box);
    gtk_window_set_default_widget(p->win, cancel);
    gtk_window_present(p->win);
    gtk_widget_grab_focus(cancel);
}
