/* OpenGDS Manager pages - the forms: an application's registration and a
 * user. Modal dialogs in the base's style: a title, labelled fields, a
 * hint under a field that is wrong, and a button bar whose primary button
 * repeats the verb.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "ogm_internal.h"

#include "common/banned.h"

typedef struct {
    GtkWidget *win, *grid, *ok, *hint;
    int rows;
} form;

static GtkWidget *form_new(form *f, GtkWindow *parent, const char *title, const char *okLabel) {
    f->win = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(f->win), title);
    gtk_window_set_transient_for(GTK_WINDOW(f->win), parent);
    gtk_window_set_modal(GTK_WINDOW(f->win), TRUE);
    /* a form left behind would act for a manager that is gone */
    gtk_window_set_destroy_with_parent(GTK_WINDOW(f->win), TRUE);
    gtk_window_set_resizable(GTK_WINDOW(f->win), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(f->win), 560, -1);
    gtk_widget_add_css_class(f->win, "ogui");
    gtk_widget_add_css_class(f->win, "ogui-dialog");
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *head = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(head), 0);
    gtk_widget_add_css_class(head, "ogui-heading");
    gtk_widget_set_margin_start(head, 16);
    gtk_widget_set_margin_top(head, 14);
    gtk_widget_set_margin_bottom(head, 8);
    gtk_box_append(GTK_BOX(box), head);
    f->grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(f->grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(f->grid), 12);
    gtk_widget_set_margin_start(f->grid, 16);
    gtk_widget_set_margin_end(f->grid, 16);
    gtk_widget_set_margin_bottom(f->grid, 12);
    gtk_box_append(GTK_BOX(box), f->grid);
    f->hint = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(f->hint), 0);
    gtk_label_set_wrap(GTK_LABEL(f->hint), TRUE);
    gtk_widget_add_css_class(f->hint, "ogui-fail");
    gtk_widget_set_margin_start(f->hint, 16);
    gtk_widget_set_margin_end(f->hint, 16);
    gtk_widget_set_visible(f->hint, FALSE);
    gtk_box_append(GTK_BOX(box), f->hint);
    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *gap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(gap, TRUE);
    GtkWidget *cancel = ogui_button_new(NULL, "Cancel", FALSE);
    f->ok = ogui_button_new(NULL, okLabel, TRUE);
    gtk_box_append(GTK_BOX(bar), gap);
    gtk_box_append(GTK_BOX(bar), cancel);
    gtk_box_append(GTK_BOX(bar), f->ok);
    gtk_box_append(GTK_BOX(box), bar);
    gtk_window_set_child(GTK_WINDOW(f->win), box);
    gtk_window_set_default_widget(GTK_WINDOW(f->win), f->ok);
    g_signal_connect_swapped(cancel, "clicked", G_CALLBACK(gtk_window_destroy), f->win);
    return f->win;
}

static GtkWidget *field(form *f, const char *label, GtkWidget *w, const char *help) {
    GtkWidget *l = gtk_label_new_with_mnemonic(label);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_mnemonic_widget(GTK_LABEL(l), w);
    gtk_widget_set_valign(l, GTK_ALIGN_START);
    gtk_widget_set_margin_top(l, 6);
    gtk_grid_attach(GTK_GRID(f->grid), l, 0, f->rows, 1, 1);
    gtk_widget_set_hexpand(w, TRUE);
    gtk_grid_attach(GTK_GRID(f->grid), w, 1, f->rows++, 1, 1);
    if(help) {
        GtkWidget *h = gtk_label_new(help);
        gtk_label_set_xalign(GTK_LABEL(h), 0);
        gtk_label_set_wrap(GTK_LABEL(h), TRUE);
        gtk_widget_add_css_class(h, "ogui-dim");
        gtk_grid_attach(GTK_GRID(f->grid), h, 1, f->rows++, 1, 1);
    }
    return w;
}

static GtkWidget *entry(form *f, const char *label, const char *text, const char *help) {
    GtkWidget *e = gtk_entry_new();
    gtk_entry_set_activates_default(GTK_ENTRY(e), TRUE);
    if(text)
        gtk_editable_set_text(GTK_EDITABLE(e), text);
    return field(f, label, e, help);
}

static void hint(form *f, const char *text) {
    gtk_label_set_text(GTK_LABEL(f->hint), text);
    gtk_widget_set_visible(f->hint, TRUE);
}

static const char *text_of(GtkWidget *e) {
    return gtk_editable_get_text(GTK_EDITABLE(e));
}

/* ---- application ---- */

typedef struct {
    form f;
    OgmManager *m;
    GtkWidget *name, *uri, *type, *product, *urls, *caps;
    UA_NodeId id; /* null: a new registration */
    OgmAppFormDone done;
    gpointer data;
    gboolean answered;
} app_form;

static const UA_ApplicationType formTypes[] = {UA_APPLICATIONTYPE_SERVER, UA_APPLICATIONTYPE_CLIENT,
                                               UA_APPLICATIONTYPE_CLIENTANDSERVER,
                                               UA_APPLICATIONTYPE_DISCOVERYSERVER};

static char *view_text(GtkWidget *tv) {
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(tv));
    GtkTextIter s, e;
    gtk_text_buffer_get_bounds(b, &s, &e);
    return gtk_text_buffer_get_text(b, &s, &e, FALSE);
}

static void app_form_free(gpointer p) {
    app_form *a = p;
    if(!a->answered && a->done)
        a->done(NULL, a->data);
    UA_NodeId_clear(&a->id);
    g_free(a);
}

static void on_app_ok(GtkButton *b, gpointer data) {
    (void)b;
    app_form *a = data;
    const char *name = text_of(a->name), *uri = text_of(a->uri);
    UA_ApplicationType t = formTypes[gtk_drop_down_get_selected(GTK_DROP_DOWN(a->type))];
    char *urls = view_text(a->urls);
    if(!*g_strstrip((char *)(uintptr_t)name) || !*uri) {
        hint(&a->f, "Give the application a name and its ApplicationUri.");
        g_free(urls);
        return;
    }
    if(!g_uri_is_valid(uri, G_URI_FLAGS_NONE, NULL) && !g_str_has_prefix(uri, "urn:")) {
        hint(&a->f, "The ApplicationUri must be a URI, such as urn:plant1:line1:plc1.");
        g_free(urls);
        return;
    }
    gboolean server = t != UA_APPLICATIONTYPE_CLIENT;
    if(server && !*g_strstrip(urls)) {
        hint(&a->f, "A server needs at least one discovery URL (OPC 10000-12 §6.5.5), "
                    "such as opc.tcp://plc1:4840.");
        g_free(urls);
        return;
    }
    ogm_app_edit_job *j = ogm_app_edit_job_new(a->m->ns, UA_NodeId_isNull(&a->id) ? OGM_APP_REGISTER
                                                                                 : OGM_APP_UPDATE);
    (void)UA_NodeId_copy(&a->id, &j->rec.applicationId);
    if(!ogm_app_edit_set(j, name, uri, text_of(a->product), t, urls, text_of(a->caps))) {
        ogm_app_edit_job_free(j);
        g_free(urls);
        return;
    }
    g_free(urls);
    a->answered = TRUE;
    a->done(j, a->data);
    gtk_window_destroy(GTK_WINDOW(a->f.win));
}

void ogm_app_form(OgmManager *m, const ogm_app *app, OgmAppFormDone done, gpointer data) {
    app_form *a = g_new0(app_form, 1);
    a->m = m;
    a->done = done;
    a->data = data;
    if(app)
        (void)UA_NodeId_copy(&app->id, &a->id);
    char *title = app ? g_strdup_printf("Edit %s", app->name) : g_strdup("Register an application");
    form_new(&a->f, ogm_window(m), title, app ? "Save" : "Register");
    g_free(title);
    a->name = entry(&a->f, "_Name", app ? app->name : NULL, NULL);
    a->uri = entry(&a->f, "Application _URI", app ? app->uri : NULL,
                   app ? NULL : "Must equal the URI in the application's certificate.");
    gtk_widget_add_css_class(a->uri, "ogui-mono");
    if(app) /* the URI names the application: a new one is a new registration */
        gtk_editable_set_editable(GTK_EDITABLE(a->uri), FALSE);
    const char *types[] = {"Server", "Client", "ClientAndServer", "DiscoveryServer", NULL};
    a->type = field(&a->f, "_Type", gtk_drop_down_new_from_strings(types), NULL);
    for(guint i = 0; app && i < G_N_ELEMENTS(formTypes); i++)
        if(formTypes[i] == app->type)
            gtk_drop_down_set_selected(GTK_DROP_DOWN(a->type), i);
    a->product = entry(&a->f, "_Product URI", app ? app->productUri : NULL, NULL);
    gtk_widget_add_css_class(a->product, "ogui-mono");
    a->urls = gtk_text_view_new();
    gtk_widget_add_css_class(a->urls, "ogui-mono");
    gtk_widget_add_css_class(a->urls, "ogui-input");
    gtk_widget_set_size_request(a->urls, -1, 64);
    if(app && app->discoveryUrls) {
        char *t = g_strjoinv("\n", app->discoveryUrls);
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(a->urls)), t, -1);
        g_free(t);
    }
    field(&a->f, "_Discovery URLs", a->urls,
          "One per line. The GDS puts the host names of a server in its certificate.");
    char *caps = app && app->capabilities ? g_strjoinv(", ", app->capabilities) : NULL;
    a->caps = entry(&a->f, "_Capabilities", caps, "Server capability identifiers, such as DA, AC (OPC 10000-12 Annex D).");
    g_free(caps);
    g_signal_connect(a->f.ok, "clicked", G_CALLBACK(on_app_ok), a);
    g_object_set_data_full(G_OBJECT(a->f.win), "ogm-form", a, app_form_free);
    gtk_window_present(GTK_WINDOW(a->f.win));
}

/* ---- users ---- */

typedef struct {
    form f;
    GtkWidget *name, *pw, *pw2, *desc;
    char *user; /* a password form: the user */
    OgmUserFormDone userDone;
    OgmPasswordDone pwDone;
    gpointer data;
    gboolean answered;
} user_form;

static void user_form_free(gpointer p) {
    user_form *u = p;
    if(!u->answered) {
        if(u->userDone)
            u->userDone(NULL, NULL, NULL, u->data);
        if(u->pwDone)
            u->pwDone(NULL, u->data);
    }
    g_free(u->user);
    g_free(u);
}

static gboolean password_ok(user_form *u) {
    const char *a = text_of(u->pw), *b = text_of(u->pw2);
    if(strlen(a) < 8) {
        hint(&u->f, "Use a password of 8 characters or more.");
        return FALSE;
    }
    if(strcmp(a, b) != 0) {
        hint(&u->f, "The two passwords differ.");
        return FALSE;
    }
    return TRUE;
}

static void on_user_ok(GtkButton *b, gpointer data) {
    (void)b;
    user_form *u = data;
    if(u->userDone) {
        const char *n = text_of(u->name);
        if(!*n || strpbrk(n, " \t\r\n")) {
            hint(&u->f, "Give a user name without spaces.");
            return;
        }
        if(!password_ok(u))
            return;
        u->answered = TRUE;
        u->userDone(n, text_of(u->pw), text_of(u->desc), u->data);
    } else {
        if(!password_ok(u))
            return;
        u->answered = TRUE;
        u->pwDone(text_of(u->pw), u->data);
    }
    gtk_window_destroy(GTK_WINDOW(u->f.win));
}

static GtkWidget *password_entry(form *f, const char *label) {
    GtkWidget *e = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(e), TRUE);
    g_object_set(e, "activates-default", TRUE, NULL);
    return field(f, label, e, NULL);
}

void ogm_user_form(OgmManager *m, OgmUserFormDone done, gpointer data) {
    user_form *u = g_new0(user_form, 1);
    u->userDone = done;
    u->data = data;
    form_new(&u->f, ogm_window(m), "Add a user", "Add user");
    u->name = entry(&u->f, "_User name", NULL, NULL);
    u->pw = password_entry(&u->f, "_Password");
    u->pw2 = password_entry(&u->f, "_Repeat");
    u->desc = entry(&u->f, "_Description", NULL, NULL);
    GtkWidget *note = gtk_label_new("The new user has no Role yet: give it Roles in the "
                                    "properties panel after it is added.");
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);
    gtk_label_set_xalign(GTK_LABEL(note), 0);
    gtk_widget_add_css_class(note, "ogui-dim");
    gtk_grid_attach(GTK_GRID(u->f.grid), note, 1, u->f.rows++, 1, 1);
    g_signal_connect(u->f.ok, "clicked", G_CALLBACK(on_user_ok), u);
    g_object_set_data_full(G_OBJECT(u->f.win), "ogm-form", u, user_form_free);
    gtk_window_present(GTK_WINDOW(u->f.win));
}

void ogm_password_form(OgmManager *m, const char *user, OgmPasswordDone done, gpointer data) {
    user_form *u = g_new0(user_form, 1);
    u->pwDone = done;
    u->data = data;
    u->user = g_strdup(user);
    char *title = g_strdup_printf("Set the password of %s", user);
    form_new(&u->f, ogm_window(m), title, "Set password");
    g_free(title);
    u->pw = password_entry(&u->f, "_New password");
    u->pw2 = password_entry(&u->f, "_Repeat");
    g_signal_connect(u->f.ok, "clicked", G_CALLBACK(on_user_ok), u);
    g_object_set_data_full(G_OBJECT(u->f.win), "ogm-form", u, user_form_free);
    gtk_window_present(GTK_WINDOW(u->f.win));
}
