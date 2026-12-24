/* OpenGDS frontends, shared base - confirmations and error messages
 * (ogui_dialog.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_dialog.h"

#include "ogui_alarm.h"
#include "ogui_shell.h"
#include "ogui_style.h"
#include "ogui_text.h"

#include "common/banned.h"

typedef struct {
    GtkWindow *win;
    GtkWidget *ok, *comment, *typed;
    ogui_comment commentMode;
    char *typeToConfirm;
    OguiConfirmFunc done;
    gpointer data;
    gboolean answered;
} confirm_state;

static void answer(confirm_state *st, gboolean yes) {
    if(st->answered)
        return;
    st->answered = TRUE;
    char *comment = NULL;
    if(st->comment) {
        GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(st->comment));
        GtkTextIter a, z;
        gtk_text_buffer_get_bounds(b, &a, &z);
        comment = gtk_text_buffer_get_text(b, &a, &z, FALSE);
        g_strstrip(comment);
    }
    if(st->done)
        st->done(yes, comment ? comment : "", st->data);
    g_free(comment);
    gtk_window_destroy(st->win);
}

static void state_free(gpointer p) {
    confirm_state *st = p;
    if(!st->answered && st->done)
        st->done(FALSE, "", st->data);
    g_free(st->typeToConfirm);
    g_free(st);
}

static void update_ok(confirm_state *st) {
    gboolean ok = TRUE;
    if(st->typed)
        ok = g_strcmp0(gtk_editable_get_text(GTK_EDITABLE(st->typed)), st->typeToConfirm) == 0;
    if(ok && st->comment && st->commentMode == OGUI_COMMENT_REQUIRED) {
        GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(st->comment));
        GtkTextIter a, z;
        gtk_text_buffer_get_bounds(b, &a, &z);
        char *t = gtk_text_buffer_get_text(b, &a, &z, FALSE);
        ok = *g_strstrip(t) != '\0';
        g_free(t);
    }
    gtk_widget_set_sensitive(st->ok, ok);
}

static void on_changed(gpointer w, gpointer data) {
    (void)w;
    update_ok(data);
}

static void on_ok(GtkButton *b, gpointer data) {
    (void)b;
    answer(data, TRUE);
}

static void on_cancel(GtkButton *b, gpointer data) {
    (void)b;
    answer(data, FALSE);
}

static gboolean on_close_request(GtkWindow *w, gpointer data) {
    (void)w;
    confirm_state *st = data;
    if(!st->answered) {
        st->answered = TRUE;
        if(st->done)
            st->done(FALSE, "", st->data);
    }
    return FALSE;
}

void ogui_dialog_escape(GtkWindow *w) {
    GtkEventController *c = gtk_shortcut_controller_new();
    gtk_shortcut_controller_add_shortcut(
        GTK_SHORTCUT_CONTROLLER(c), gtk_shortcut_new(gtk_keyval_trigger_new(GDK_KEY_Escape, 0),
                                                     gtk_named_action_new("window.close")));
    gtk_widget_add_controller(GTK_WIDGET(w), c);
}

static GtkWindow *dialog_window(GtkWindow *parent, const char *title) {
    ogui_style_init();
    GtkWindow *w = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(w, title);
    gtk_window_set_modal(w, TRUE);
    gtk_window_set_resizable(w, FALSE);
    if(parent)
        gtk_window_set_transient_for(w, parent);
    gtk_window_set_destroy_with_parent(w, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(w), "ogui");
    gtk_widget_add_css_class(GTK_WIDGET(w), "ogui-dialog");
    gtk_window_set_default_size(w, 560, -1);
    ogui_dialog_escape(w);
    return w;
}

/* A label of a name or a sentence: it wraps, inside a long word too, and
 * never makes the dialog wider than this. */
static void wrap(GtkWidget *label) {
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 60);
}

static GtkWidget *dialog_body(GtkWidget *lead, const char *heading, const char *markup) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
    gtk_widget_add_css_class(row, "ogui-dialog-body");
    if(lead) {
        gtk_widget_set_valign(lead, GTK_ALIGN_START);
        gtk_box_append(GTK_BOX(row), lead);
    }
    GtkWidget *col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_hexpand(col, TRUE);
    GtkWidget *h = gtk_label_new(heading);
    gtk_label_set_xalign(GTK_LABEL(h), 0);
    wrap(h);
    gtk_widget_add_css_class(h, "ogui-heading");
    gtk_box_append(GTK_BOX(col), h);
    if(markup && *markup) {
        GtkWidget *t = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(t), markup);
        gtk_label_set_xalign(GTK_LABEL(t), 0);
        gtk_label_set_wrap(GTK_LABEL(t), TRUE);
        gtk_label_set_wrap_mode(GTK_LABEL(t), PANGO_WRAP_WORD_CHAR);
        gtk_label_set_max_width_chars(GTK_LABEL(t), 70);
        gtk_label_set_selectable(GTK_LABEL(t), TRUE);
        gtk_box_append(GTK_BOX(col), t);
    }
    gtk_box_append(GTK_BOX(row), col);
    g_object_set_data(G_OBJECT(row), "ogui-col", col);
    return row;
}

void ogui_confirm(GtkWindow *parent, const ogui_confirm_spec *spec, OguiConfirmFunc done,
                  gpointer data) {
    confirm_state *st = g_new0(confirm_state, 1);
    st->done = done;
    st->data = data;
    st->commentMode = spec->comment;
    st->typeToConfirm = g_strdup(spec->typeToConfirm);
    st->win = dialog_window(parent, spec->confirm ? spec->confirm : "Confirm");
    g_object_set_data_full(G_OBJECT(st->win), "ogui-confirm", st, state_free);
    g_signal_connect(st->win, "close-request", G_CALLBACK(on_close_request), st);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *lead = spec->priority ? ogui_alarm_marker_new(spec->priority) : NULL;
    GString *body = g_string_new(spec->body ? spec->body : "");
    if(spec->cannotUndo)
        g_string_append(body, body->len ? "\n\n<b>This cannot be undone.</b>" : "<b>This cannot be undone.</b>");
    GtkWidget *row = dialog_body(lead, spec->title, body->str);
    g_string_free(body, TRUE);
    GtkWidget *col = g_object_get_data(G_OBJECT(row), "ogui-col");
    if(spec->typeToConfirm) {
        char *t = g_markup_printf_escaped("Type <b>%s</b> to confirm", spec->typeToConfirm);
        GtkWidget *l = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(l), t);
        g_free(t);
        gtk_label_set_xalign(GTK_LABEL(l), 0);
        wrap(l);
        gtk_widget_set_margin_top(l, 8);
        gtk_box_append(GTK_BOX(col), l);
        st->typed = gtk_entry_new();
        gtk_box_append(GTK_BOX(col), st->typed);
        g_signal_connect(st->typed, "changed", G_CALLBACK(on_changed), st);
    }
    if(spec->comment != OGUI_COMMENT_NONE) {
        GtkWidget *l = gtk_label_new(spec->comment == OGUI_COMMENT_REQUIRED
                                         ? "Comment, written to the audit log"
                                         : "Comment (optional), written to the audit log");
        gtk_label_set_xalign(GTK_LABEL(l), 0);
        gtk_widget_set_margin_top(l, 8);
        gtk_box_append(GTK_BOX(col), l);
        st->comment = gtk_text_view_new();
        gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(st->comment), GTK_WRAP_WORD_CHAR);
        gtk_text_view_set_accepts_tab(GTK_TEXT_VIEW(st->comment), FALSE);
        gtk_widget_add_css_class(st->comment, "ogui-input");
        gtk_widget_set_size_request(st->comment, -1, 56);
        gtk_label_set_mnemonic_widget(GTK_LABEL(l), st->comment);
        gtk_box_append(GTK_BOX(col), st->comment);
        g_signal_connect(gtk_text_view_get_buffer(GTK_TEXT_VIEW(st->comment)), "changed",
                         G_CALLBACK(on_changed), st);
    }
    gtk_box_append(GTK_BOX(root), row);

    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(bar), spacer);
    GtkWidget *cancel = ogui_button_new(NULL, "_Cancel", FALSE);
    st->ok = ogui_button_new(spec->confirmIcon, spec->confirm ? spec->confirm : "Confirm", TRUE);
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_cancel), st);
    g_signal_connect(st->ok, "clicked", G_CALLBACK(on_ok), st);
    gtk_box_append(GTK_BOX(bar), cancel);
    gtk_box_append(GTK_BOX(bar), st->ok);
    gtk_box_append(GTK_BOX(root), bar);
    gtk_window_set_child(st->win, root);
    update_ok(st);
    if(spec->cannotUndo || spec->typeToConfirm)
        gtk_window_set_default_widget(st->win, NULL);
    else
        gtk_window_set_default_widget(st->win, st->ok);
    gtk_window_present(st->win);
    gtk_widget_grab_focus(st->typed ? st->typed : st->comment ? st->comment : spec->cannotUndo ? cancel : st->ok);
}

static void on_close(GtkButton *b, gpointer w) {
    (void)b;
    gtk_window_destroy(GTK_WINDOW(w));
}

static void message(GtkWindow *parent, const char *heading, const char *markup, const char *code) {
    GtkWindow *w = dialog_window(parent, heading);
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *icon = ogui_icon(code ? "circle-x" : "info", FALSE);
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 28);
    GtkWidget *row = dialog_body(icon, heading, markup);
    if(code) {
        GtkWidget *col = g_object_get_data(G_OBJECT(row), "ogui-col");
        GtkWidget *c = gtk_label_new(code);
        gtk_label_set_xalign(GTK_LABEL(c), 0);
        gtk_label_set_selectable(GTK_LABEL(c), TRUE);
        gtk_widget_add_css_class(c, "ogui-mono");
        gtk_widget_add_css_class(c, "ogui-dim");
        gtk_box_append(GTK_BOX(col), c);
    }
    gtk_box_append(GTK_BOX(root), row);
    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(bar), spacer);
    GtkWidget *close = ogui_button_new(NULL, "_Close", TRUE);
    g_signal_connect(close, "clicked", G_CALLBACK(on_close), w);
    gtk_box_append(GTK_BOX(bar), close);
    gtk_box_append(GTK_BOX(root), bar);
    gtk_window_set_child(w, root);
    gtk_window_set_default_widget(w, close);
    gtk_window_present(w);
    gtk_widget_grab_focus(close);
}

/* "BadOutOfRange (0x803C0000)" */
static void code_text(guint32 status, char *out, size_t len) {
    ogui_status_text t = ogui_status_describe(status);
    if(t.name)
        (void)g_snprintf(out, len, "%s (0x%08X)", t.name, (unsigned)status);
    else
        (void)g_snprintf(out, len, "0x%08X", (unsigned)status);
}

void ogui_show_error_text(GtkWindow *parent, const char *heading, const char *text,
                          guint32 status) {
    char *body = g_markup_escape_text(text, -1);
    char code[64];
    code_text(status, code, sizeof(code));
    message(parent, heading, body, code);
    g_free(body);
}

void ogui_show_error(GtkWindow *parent, const char *action, guint32 status) {
    ogui_status_text t = ogui_status_describe(status);
    char *heading = g_strdup_printf("%s failed", action ? action : "The step");
    char *body = t.todo[0] ? g_markup_printf_escaped("%s\n%s", t.what, t.todo)
                           : g_markup_printf_escaped("%s", t.what);
    char code[64];
    code_text(status, code, sizeof(code));
    message(parent, heading, body, code);
    g_free(heading);
    g_free(body);
}

void ogui_show_message(GtkWindow *parent, const char *title, const char *text) {
    char *body = g_markup_escape_text(text ? text : "", -1);
    message(parent, title, body, NULL);
    g_free(body);
}

gboolean ogui_save_bytes(GFile *f, GBytes *bytes, GtkWindow *parent) {
    gsize len = 0;
    const char *d = g_bytes_get_data(bytes, &len);
    GError *e = NULL;
    if(g_file_replace_contents(f, d, len, NULL, FALSE, G_FILE_CREATE_NONE, NULL, NULL, &e))
        return TRUE;
    ogui_show_message(parent, "The file was not written", e ? e->message : "");
    g_clear_error(&e);
    return FALSE;
}
