/* OpenGDS Manager pages - the forms: an application's registration and a
 * user. Modal dialogs in the base's style: a title, labelled fields, a
 * hint under a field that is wrong, and a button bar whose primary button
 * repeats the verb. A form stays open until the server has accepted what it
 * holds (ogm_internal.h says who owns what).
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "ogm_internal.h"

#include "common/banned.h"

typedef struct {
    GtkWidget *win, *grid, *ok, *hint;
    int rows;
} form;

#define FORM_WIDTH 560
#define TITLE_CHARS 60

static GtkWidget *form_new(form *f, GtkWindow *parent, const char *title, const char *okLabel) {
    f->win = gtk_window_new();
    if(g_utf8_strlen(title, -1) > TITLE_CHARS) { /* a name of the server's in it */
        char *start = g_utf8_substring(title, 0, TITLE_CHARS);
        char *cut = g_strconcat(start, "…", NULL);
        gtk_window_set_title(GTK_WINDOW(f->win), cut);
        g_free(cut);
        g_free(start);
    } else {
        gtk_window_set_title(GTK_WINDOW(f->win), title);
    }
    gtk_window_set_transient_for(GTK_WINDOW(f->win), parent);
    gtk_window_set_modal(GTK_WINDOW(f->win), TRUE);
    /* a form left behind would act for a manager that is gone */
    gtk_window_set_destroy_with_parent(GTK_WINDOW(f->win), TRUE);
    gtk_window_set_resizable(GTK_WINDOW(f->win), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(f->win), FORM_WIDTH, -1);
    gtk_widget_add_css_class(f->win, "ogui");
    gtk_widget_add_css_class(f->win, "ogui-dialog");
    ogui_dialog_escape(GTK_WINDOW(f->win));
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    /* a window that cannot be resized takes its height from its content at
     * the content's narrowest, where every help text is many lines high */
    gtk_widget_set_size_request(box, FORM_WIDTH, -1);
    GtkWidget *head = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(head), 0);
    gtk_label_set_wrap(GTK_LABEL(head), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(head), 60);
    gtk_label_set_wrap_mode(GTK_LABEL(head), PANGO_WRAP_WORD_CHAR);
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

/* ---- the call a form waits for ---- */

/* A form's own sentence for a refusal; a table ends with a NULL text. */
typedef struct {
    UA_StatusCode code;
    const char *text;
} form_text;

typedef struct {
    GtkWidget *win; /* weak: f is there while this is */
    form *f;
    OguiJobFunc job;
    gpointer jobData;
    GDestroyNotify freeJob;
    const char *action;
    const form_text *texts;
    OgmFormAfter after;
    gpointer data;
} form_call;

static UA_StatusCode form_job(UA_Client *c, gpointer data) {
    form_call *call = data;
    return call->job(c, call->jobData);
}

/* The session calls it once, on the main thread, for every job. */
static void form_call_free(gpointer p) {
    form_call *call = p;
    g_clear_weak_pointer(&call->win);
    call->freeJob(call->jobData);
    g_free(call);
}

static void waiting(form *f, gboolean on) {
    gtk_widget_set_sensitive(f->grid, !on);
    gtk_widget_set_sensitive(f->ok, !on);
}

static void on_form_answer(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)data;
    const form_call *call = job;
    if(call->win && status == UA_STATUSCODE_GOOD) {
        gtk_window_destroy(GTK_WINDOW(call->win));
    } else if(call->win) {
        const form_text *t = call->texts;
        while(t && t->text && t->code != status)
            t++;
        char line[512];
        if(!t || !t->text)
            ogui_status_line(status, call->action, line, sizeof(line));
        waiting(call->f, FALSE);
        hint(call->f, t && t->text ? t->text : line);
    }
    if(call->after)
        call->after(m, status, call->data);
}

static void form_submit(form *f, OgmManager *m, OguiJobFunc job, gpointer jobData,
                        GDestroyNotify freeJob, const char *action, const form_text *texts,
                        OgmFormAfter after, gpointer data) {
    form_call *call = g_new0(form_call, 1);
    g_set_weak_pointer(&call->win, f->win);
    call->f = f;
    call->job = job;
    call->jobData = jobData;
    call->freeJob = freeJob;
    call->action = action;
    call->texts = texts;
    call->after = after;
    call->data = data;
    gtk_widget_set_visible(f->hint, FALSE);
    waiting(f, TRUE);
    ogm_run(m, form_job, call, form_call_free, on_form_answer, call);
}

static void present(OgmManager *m, form *f) {
    g_set_weak_pointer(&m->form, f->win);
    gtk_window_present(GTK_WINDOW(f->win));
}

/* ---- application ---- */

typedef struct {
    form f;
    OgmManager *m;
    GtkWidget *name, *uri, *type, *product, *urls, *caps;
    UA_NodeId id; /* null: a new registration */
    OgmFormAfter after;
    gpointer data;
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
    UA_NodeId_clear(&a->id);
    g_free(a);
}

/* What is missing or wrong in the fields, or NULL. */
static const char *app_wrong(const char *name, const char *uri, UA_ApplicationType t, char *urls) {
    if(!*name || !*uri)
        return "Give the application a name and its ApplicationUri.";
    if(!g_uri_is_valid(uri, G_URI_FLAGS_NONE, NULL) && !g_str_has_prefix(uri, "urn:"))
        return "The ApplicationUri must be a URI, such as urn:plant1:line1:plc1.";
    if(t != UA_APPLICATIONTYPE_CLIENT && !*g_strstrip(urls))
        return "Give a server at least one discovery URL, such as opc.tcp://plc1:4840.";
    return NULL;
}

static void on_app_ok(GtkButton *b, gpointer data) {
    (void)b;
    app_form *a = data;
    /* copies: an entry's own text must not be stripped under it */
    char *name = g_strstrip(g_strdup(text_of(a->name)));
    char *uri = g_strstrip(g_strdup(text_of(a->uri)));
    UA_ApplicationType t = formTypes[gtk_drop_down_get_selected(GTK_DROP_DOWN(a->type))];
    char *urls = view_text(a->urls);
    const char *wrong = app_wrong(name, uri, t, urls);
    ogm_app_edit_job *j = NULL;
    if(wrong) {
        hint(&a->f, wrong);
    } else {
        j = ogm_app_edit_job_new(a->m->ns, UA_NodeId_isNull(&a->id) ? OGM_APP_REGISTER
                                                                    : OGM_APP_UPDATE);
        (void)UA_NodeId_copy(&a->id, &j->rec.applicationId);
        if(!ogm_app_edit_set(j, name, uri, text_of(a->product), t, urls, text_of(a->caps))) {
            ogm_app_edit_job_free(j);
            j = NULL;
        }
    }
    g_free(name);
    g_free(uri);
    g_free(urls);
    if(j)
        form_submit(&a->f, a->m, ogm_job_app_edit, j, ogm_app_edit_job_free,
                    j->op == OGM_APP_REGISTER ? "Registering the application"
                                              : "Saving the application",
                    NULL, a->after, a->data);
}

void ogm_app_form(OgmManager *m, const ogm_app *app, OgmFormAfter after, gpointer data) {
    app_form *a = g_new0(app_form, 1);
    a->m = m;
    a->after = after;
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
    gtk_text_view_set_accepts_tab(GTK_TEXT_VIEW(a->urls), FALSE);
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
    present(m, &a->f);
}

/* ---- users ---- */

typedef struct {
    form f;
    OgmManager *m;
    GtkWidget *name, *pw, *pw2, *desc;
    char *user;         /* a password form: the user; NULL: a new one */
    guint pwMin, pwMax; /* the server's PasswordLength; 0, 0: not known */
    OgmFormAfter after;
    gpointer data;
} user_form;

#define PASSWORD_REFUSED "The server refused the password: it is too short or too long."

static const form_text addTexts[] = {
    {UA_STATUSCODE_BADALREADYEXISTS, "A user with this name exists already."},
    {UA_STATUSCODE_BADINVALIDARGUMENT,
     "The server refused the user name or the description. OpenGDS allows letters, digits and "
     ". _ - @ in a name, at most 64 characters."},
    {UA_STATUSCODE_BADOUTOFRANGE, PASSWORD_REFUSED},
    {0, NULL}};

static const form_text passwordTexts[] = {{UA_STATUSCODE_BADOUTOFRANGE, PASSWORD_REFUSED},
                                          {0, NULL}};

static void user_form_free(gpointer p) {
    user_form *u = p;
    g_free(u->user);
    g_free(u);
}

/* The server counts characters, not bytes (OPC 10000-18 §5.2.1). */
static gboolean password_ok(user_form *u) {
    const char *a = text_of(u->pw), *b = text_of(u->pw2);
    glong n = g_utf8_strlen(a, -1);
    char line[96] = "";
    if(!u->pwMax) {
        if(n == 0)
            (void)g_strlcpy(line, "Enter a password.", sizeof(line));
    } else if(n < (glong)u->pwMin) {
        (void)g_snprintf(line, sizeof(line), "Use a password of %u characters or more.", u->pwMin);
    } else if(n > (glong)u->pwMax) {
        (void)g_snprintf(line, sizeof(line), "Use a password of at most %u characters.", u->pwMax);
    }
    if(!*line && strcmp(a, b) != 0)
        (void)g_strlcpy(line, "The two passwords differ.", sizeof(line));
    if(*line)
        hint(&u->f, line);
    return !*line;
}

static void on_user_ok(GtkButton *b, gpointer data) {
    (void)b;
    user_form *u = data;
    const char *name = u->user;
    if(!name) {
        name = text_of(u->name);
        if(!*name || strpbrk(name, " \t\r\n")) {
            hint(&u->f, "Give a user name without spaces.");
            return;
        }
    }
    if(!password_ok(u))
        return;
    ogm_user_job *j = ogm_user_job_new(u->user ? OGM_USER_MODIFY : OGM_USER_ADD, name);
    j->password = g_strdup(text_of(u->pw));
    if(u->user)
        j->setPassword = TRUE;
    else
        j->description = g_strdup(text_of(u->desc));
    form_submit(&u->f, u->m, ogm_job_user, j, ogm_user_job_free,
                u->user ? "Setting the password" : "Adding the user",
                u->user ? passwordTexts : addTexts, u->after, u->data);
}

static GtkWidget *password_entry(form *f, const char *label, guint pwMin) {
    GtkWidget *e = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(e), TRUE);
    g_object_set(e, "activates-default", TRUE, NULL);
    char help[64] = "";
    if(pwMin)
        (void)g_snprintf(help, sizeof(help), "At least %u character%s.", pwMin,
                         pwMin == 1 ? "" : "s");
    return field(f, label, e, *help ? help : NULL);
}

static user_form *user_form_new(OgmManager *m, guint pwMin, guint pwMax, OgmFormAfter after,
                                gpointer data) {
    user_form *u = g_new0(user_form, 1);
    u->m = m;
    u->pwMin = pwMin;
    u->pwMax = pwMax;
    u->after = after;
    u->data = data;
    return u;
}

static void user_form_show(user_form *u) {
    g_signal_connect(u->f.ok, "clicked", G_CALLBACK(on_user_ok), u);
    g_object_set_data_full(G_OBJECT(u->f.win), "ogm-form", u, user_form_free);
    present(u->m, &u->f);
}

void ogm_user_form(OgmManager *m, guint pwMin, guint pwMax, OgmFormAfter after, gpointer data) {
    user_form *u = user_form_new(m, pwMin, pwMax, after, data);
    form_new(&u->f, ogm_window(m), "Add a user", "Add user");
    u->name = entry(&u->f, "_User name", NULL,
                    "Letters, digits and . _ - @, at most 64 characters.");
    u->pw = password_entry(&u->f, "_Password", pwMin);
    u->pw2 = password_entry(&u->f, "_Repeat", 0);
    u->desc = entry(&u->f, "_Description", NULL, NULL);
    GtkWidget *note = gtk_label_new("The new user has no Role yet: give it Roles in the "
                                    "properties panel after it is added.");
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);
    gtk_label_set_xalign(GTK_LABEL(note), 0);
    gtk_widget_add_css_class(note, "ogui-dim");
    gtk_grid_attach(GTK_GRID(u->f.grid), note, 1, u->f.rows++, 1, 1);
    user_form_show(u);
}

void ogm_password_form(OgmManager *m, const char *user, guint pwMin, guint pwMax,
                       OgmFormAfter after, gpointer data) {
    user_form *u = user_form_new(m, pwMin, pwMax, after, data);
    u->user = g_strdup(user);
    char *title = g_strdup_printf("Set the password of %s", user);
    form_new(&u->f, ogm_window(m), title, "Set password");
    g_free(title);
    u->pw = password_entry(&u->f, "_New password", pwMin);
    u->pw2 = password_entry(&u->f, "_Repeat", 0);
    user_form_show(u);
}
