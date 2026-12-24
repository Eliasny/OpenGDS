/* OpenGDS Auditor desktop UI - the Target tab (drawing 16): what is
 * tested (server, client or GDS profile), how the Auditor reaches and signs
 * in to it, the endpoints the address offers ("gdsaudit discover"), and the
 * saved targets in the tree. The pinned device certificate is shown in the
 * properties panel.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "aud.h"
#include "avm_target.h"

#include "common/banned.h"

enum { E_MODE = 0, E_POLICY, E_TOKENS, E_LEVEL, E_THUMB, E_N };

struct AudTarget {
    Aud *a;
    GtkCheckButton *profile[3];
    GtkWidget *serverRows, *gdsRows, *clientRows, *urlRow, *userRows;
    GtkEntry *url, *user, *passwordFile, *serverCert, *trust, *crl, *trigger, *clientUser, *work;
    GtkEntry *adminCert, *adminKey, *adminUser, *adminPasswordFile, *restartCmd;
    GtkCheckButton *tofu;
    GtkSpinButton *port;
    GtkWidget *findBtn, *useBtn, *endpoints, *endpointsBox;
    GtkLabel *found;
    GtkSpinner *spinner;
    AvmDiscovery *discovery;
    GCancellable *cancel;
    struct disc_req *req; /* the discovery in flight */
    GtkWidget *nav;
    char *targetsPath;
    gboolean syncing;
};

/* ---- form ---- */

typedef enum { PICK_FILE, PICK_FILES, PICK_FOLDER } pick_kind;

static const char *text_of(GtkEntry *e) {
    return gtk_editable_get_text(GTK_EDITABLE(e));
}

static void set_text(GtkEntry *e, const char *s) {
    gtk_editable_set_text(GTK_EDITABLE(e), s ? s : "");
}

static void on_picked(GObject *src, GAsyncResult *res, gpointer data) {
    GtkEntry *entry = data;
    GtkFileDialog *d = GTK_FILE_DIALOG(src);
    GError *e = NULL;
    pick_kind kind = (pick_kind)GPOINTER_TO_INT(g_object_get_data(G_OBJECT(entry), "aud-pick"));
    if(kind == PICK_FILES) {
        GListModel *files = gtk_file_dialog_open_multiple_finish(d, res, &e);
        if(files) {
            GString *s = g_string_new(NULL);
            for(guint i = 0; i < g_list_model_get_n_items(files); i++) {
                GFile *f = g_list_model_get_item(files, i);
                char *path = g_file_get_path(f);
                if(path)
                    g_string_append_printf(s, "%s%s", s->len ? ";" : "", path);
                g_free(path);
                g_object_unref(f);
            }
            set_text(entry, s->str);
            g_string_free(s, TRUE);
            g_object_unref(files);
        }
    } else {
        GFile *f = kind == PICK_FOLDER ? gtk_file_dialog_select_folder_finish(d, res, &e)
                                       : gtk_file_dialog_open_finish(d, res, &e);
        if(f) {
            char *path = g_file_get_path(f);
            set_text(entry, path);
            g_free(path);
            g_object_unref(f);
        }
    }
    g_clear_error(&e); /* dismissed */
    g_object_unref(entry);
}

static void on_browse(GtkButton *b, gpointer data) {
    GtkEntry *entry = data;
    pick_kind kind = (pick_kind)GPOINTER_TO_INT(g_object_get_data(G_OBJECT(entry), "aud-pick"));
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_modal(d, TRUE);
    GtkWindow *parent = GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(b)));
    g_object_ref(entry);
    if(kind == PICK_FOLDER)
        gtk_file_dialog_select_folder(d, parent, NULL, on_picked, entry);
    else if(kind == PICK_FILES)
        gtk_file_dialog_open_multiple(d, parent, NULL, on_picked, entry);
    else
        gtk_file_dialog_open(d, parent, NULL, on_picked, entry);
    g_object_unref(d);
}

/* A row of a form grid: name at the left, then the field. */
static GtkEntry *row(GtkWidget *grid, int *y, const char *label, const char *placeholder,
                     gboolean mono) {
    GtkWidget *l = gtk_label_new_with_mnemonic(label);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_widget_set_size_request(l, 200, -1);
    GtkWidget *e = gtk_entry_new();
    gtk_widget_set_hexpand(e, TRUE);
    if(placeholder)
        gtk_entry_set_placeholder_text(GTK_ENTRY(e), placeholder);
    if(mono)
        ogui_add_class(e, "ogui-mono");
    gtk_label_set_mnemonic_widget(GTK_LABEL(l), e);
    gtk_grid_attach(GTK_GRID(grid), l, 0, *y, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), e, 1, *y, 1, 1);
    (*y)++;
    return GTK_ENTRY(e);
}

static GtkEntry *path_row(GtkWidget *grid, int *y, const char *label, const char *placeholder,
                          pick_kind kind) {
    GtkEntry *e = row(grid, y, label, placeholder, FALSE);
    g_object_set_data(G_OBJECT(e), "aud-pick", GINT_TO_POINTER(kind));
    GtkWidget *b = ogui_button_new(NULL, "Browse…", FALSE);
    gtk_widget_set_tooltip_text(b, label);
    g_signal_connect(b, "clicked", G_CALLBACK(on_browse), e);
    gtk_grid_attach(GTK_GRID(grid), b, 2, *y - 1, 1, 1);
    return e;
}

static GtkWidget *grid_new(void) {
    GtkWidget *g = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(g), 6);
    gtk_grid_set_column_spacing(GTK_GRID(g), 12);
    gtk_widget_add_css_class(g, "aud-form");
    return g;
}

static GtkWidget *section(GtkWidget *box, const char *title) {
    gtk_box_append(GTK_BOX(box), ogui_subheader_new(title));
    GtkWidget *g = grid_new();
    gtk_box_append(GTK_BOX(box), g);
    return g;
}

/* A part of the form shown for some profiles only: a subheader and grid. */
static GtkWidget *part(GtkWidget *box, const char *title, GtkWidget **grid) {
    GtkWidget *p = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    *grid = section(p, title);
    gtk_box_append(GTK_BOX(box), p);
    return p;
}

static AvmProfile chosen_profile(AudTarget *t) {
    for(int i = 0; i < 3; i++)
        if(gtk_check_button_get_active(t->profile[i]))
            return (AvmProfile)i;
    return AVM_PROFILE_SERVER;
}

static void sync_visibility(AudTarget *t) {
    AvmProfile p = chosen_profile(t);
    gtk_widget_set_visible(t->urlRow, p != AVM_PROFILE_CLIENT);
    gtk_widget_set_visible(t->userRows, p != AVM_PROFILE_CLIENT);
    gtk_widget_set_visible(t->serverRows, p == AVM_PROFILE_SERVER);
    gtk_widget_set_visible(t->gdsRows, p == AVM_PROFILE_GDS);
    gtk_widget_set_visible(t->clientRows, p == AVM_PROFILE_CLIENT);
    gtk_widget_set_visible(t->endpointsBox, p != AVM_PROFILE_CLIENT);
}

/* form -> plan */
void page_target_read(Aud *a) {
    AudTarget *t = a->target;
    if(!t || t->syncing)
        return;
    AvmPlan *p = &a->plan;
    p->profile = chosen_profile(t);
    p->tofu = gtk_check_button_get_active(t->tofu);
    p->listenPort = (guint)gtk_spin_button_get_value_as_int(t->port);
    const struct {
        char **field;
        GtkEntry *entry;
    } map[] = {{&p->url, t->url},
               {&p->user, t->user},
               {&p->passwordFile, t->passwordFile},
               {&p->serverCert, t->serverCert},
               {&p->trustFiles, t->trust},
               {&p->crlFile, t->crl},
               {&p->triggerCmd, t->trigger},
               {&p->clientUser, t->clientUser},
               {&p->workDir, t->work},
               {&p->adminCert, t->adminCert},
               {&p->adminKey, t->adminKey},
               {&p->adminUser, t->adminUser},
               {&p->adminPasswordFile, t->adminPasswordFile},
               {&p->restartCmd, t->restartCmd}};
    for(size_t i = 0; i < G_N_ELEMENTS(map); i++) {
        char *v = g_strstrip(g_strdup(text_of(map[i].entry)));
        avm_plan_set(map[i].field, v);
        g_free(v);
    }
}

static void show_certificate(Aud *a);

/* The empty CRL field says which CRLs the plan holds. */
static void show_kept_crls(Aud *a) {
    char *text = avm_plan_crls_text(&a->plan);
    gtk_entry_set_placeholder_text(a->target->crl, text ? text : "optional");
    g_free(text);
}

/* The tree marks the saved target the form is, else its root: then a click
 * on a saved target is always a change of selection, which loads it. */
static void mark_target(Aud *a) {
    AudTarget *t = a->target;
    char *id = a->targetName ? g_strconcat("t:", a->targetName, NULL) : NULL;
    gboolean was = t->syncing;
    t->syncing = TRUE;
    if(!id || !ogui_nav_select(t->nav, id)) {
        g_clear_pointer(&a->targetName, g_free); /* no longer saved */
        (void)ogui_nav_select(t->nav, "saved");
    }
    t->syncing = was;
    g_free(id);
}

/* The form is no longer the saved target. */
static void forget_target(Aud *a) {
    g_clear_pointer(&a->targetName, g_free);
    mark_target(a);
}

/* plan -> form */
void page_target_sync(Aud *a) {
    AudTarget *t = a->target;
    const AvmPlan *p = &a->plan;
    t->syncing = TRUE;
    gtk_check_button_set_active(t->profile[p->profile], TRUE);
    set_text(t->url, p->url);
    set_text(t->user, p->user);
    set_text(t->passwordFile, p->passwordFile);
    set_text(t->serverCert, p->serverCert);
    set_text(t->trust, p->trustFiles);
    set_text(t->crl, p->crlFile);
    set_text(t->trigger, p->triggerCmd);
    set_text(t->clientUser, p->clientUser);
    set_text(t->work, p->workDir);
    set_text(t->adminCert, p->adminCert);
    set_text(t->adminKey, p->adminKey);
    set_text(t->adminUser, p->adminUser);
    set_text(t->adminPasswordFile, p->adminPasswordFile);
    set_text(t->restartCmd, p->restartCmd);
    gtk_spin_button_set_value(t->port, p->listenPort);
    gtk_check_button_set_active(t->tofu, p->tofu);
    t->syncing = FALSE;
    show_kept_crls(a);
    mark_target(a);
    sync_visibility(t);
    if(a->tab == AUD_TAB_TARGET)
        show_certificate(a);
}

static void on_profile(GtkCheckButton *b, gpointer data) {
    Aud *a = data;
    if(!gtk_check_button_get_active(b) || a->target->syncing)
        return;
    sync_visibility(a->target);
    avm_plan_set_profile(&a->plan, chosen_profile(a->target));
    g_clear_pointer(&a->planFile, g_free); /* Save must not overwrite the old plan */
    forget_target(a);
    page_target_read(a);
    show_kept_crls(a); /* another kind of target has none */
    aud_plan_changed(a);
    if(a->tab == AUD_TAB_TARGET)
        show_certificate(a);
}

static void on_field(GtkEditable *e, gpointer data) {
    (void)e;
    Aud *a = data;
    if(a->target->syncing)
        return;
    page_target_read(a);
    if(a->tab == AUD_TAB_TARGET)
        show_certificate(a);
}

/* Another address or port is another target. */
static void on_address(GtkEditable *e, gpointer data) {
    Aud *a = data;
    if(a->target->syncing)
        return;
    forget_target(a);
    on_field(e, a);
}

static void on_toggle_field(GtkCheckButton *b, gpointer data) {
    (void)b;
    on_field(NULL, data);
}

static void on_port(GtkSpinButton *b, gpointer data) {
    (void)b;
    on_address(NULL, data);
}

/* ---- the device certificate (properties) ---- */

static void show_certificate(Aud *a) {
    const char *path = a->plan.profile == AVM_PROFILE_SERVER ? a->plan.serverCert : NULL;
    char *data = NULL;
    gsize len = 0;
    if(path && *path && g_file_get_contents(path, &data, &len, NULL)) {
        GBytes *der = g_bytes_new_take(data, len);
        GtkWidget *view = ogui_certview_new();
        ogui_certview_set(view, der);
        g_bytes_unref(der);
        aud_props_show(a, "Device certificate", view);
        return;
    }
    GtkWidget *props = ogui_props_new();
    ogui_props_group(props, "Pinned certificate");
    if(a->plan.profile == AVM_PROFILE_CLIENT)
        ogui_props_note(props, "The client is tested through the fake GDS the Auditor runs: "
                               "it has no device certificate to pin.");
    else if(a->plan.profile == AVM_PROFILE_GDS)
        ogui_props_note(props, "The GDS's certificate is checked against the CA certificates "
                               "under Sign-in.");
    else if(a->plan.tofu)
        ogui_props_note(props, "Trusted on first use: the certificate the device shows at the "
                               "start of the run is taken. Test setups only.");
    else
        ogui_props_note(props, "No certificate pinned yet. Find endpoints, check the "
                               "thumbprint with the device, then use the endpoint.");
    aud_props_show(a, "Device certificate", props);
}

/* ---- endpoints ---- */

static const char *mode_label(const char *mode) {
    if(!g_strcmp0(mode, "signandencrypt"))
        return "SignAndEncrypt";
    if(!g_strcmp0(mode, "sign"))
        return "Sign";
    return !g_strcmp0(mode, "none") ? "None" : mode;
}

static void show_discovery(Aud *a) {
    AudTarget *t = a->target;
    GListStore *st = ogui_table_store(t->endpoints);
    g_list_store_remove_all(st);
    const AvmDiscovery *d = t->discovery;
    if(!d)
        return;
    for(guint i = 0; i < d->endpoints->len; i++) {
        const AvmEndpoint *e = g_ptr_array_index(d->endpoints, i);
        char level[16], id[16];
        g_snprintf(level, sizeof(level), "%u", e->level);
        g_snprintf(id, sizeof(id), "%u", i);
        const char *texts[E_N] = {mode_label(e->mode), avm_policy_name(e->policyUri),
                                  *e->userTokens ? e->userTokens : "none listed", level,
                                  *e->thumbprint ? e->thumbprint : "no certificate"};
        OguiRow *r = ogui_row_new(id, texts, E_N);
        g_list_store_append(st, r);
        g_object_unref(r);
    }
    GString *s = g_string_new(NULL);
    for(guint i = 0; i < d->servers->len; i++)
        g_string_append_printf(s, "%sServer: %s", s->len ? "\n" : "",
                               (const char *)g_ptr_array_index(d->servers, i));
    for(guint i = 0; i < d->errors->len; i++)
        g_string_append_printf(s, "%s%s", s->len ? "\n" : "",
                               (const char *)g_ptr_array_index(d->errors, i));
    if(!d->endpoints->len)
        g_string_append_printf(s, "%sNo endpoints found.", s->len ? "\n" : "");
    else
        g_string_append_printf(s, "%sStrongest first. Check the thumbprint with the device "
                                  "before you use an endpoint: its certificate is then pinned.",
                               s->len ? "\n" : "");
    gtk_label_set_text(t->found, s->str);
    g_string_free(s, TRUE);
    if(d->endpoints->len)
        ogui_table_select(t->endpoints, "0");
}

static const AvmEndpoint *selected_endpoint(AudTarget *t) {
    OguiRow *r = ogui_table_selected(t->endpoints);
    if(!r || !t->discovery)
        return NULL;
    guint i = (guint)g_ascii_strtoull(ogui_row_get_id(r), NULL, 10);
    return i < t->discovery->endpoints->len ? g_ptr_array_index(t->discovery->endpoints, i) : NULL;
}

static void on_endpoint(GtkWidget *table, OguiRow *r, gpointer data) {
    (void)table;
    Aud *a = data;
    AudTarget *t = a->target;
    const AvmEndpoint *e = r ? selected_endpoint(t) : NULL;
    gtk_widget_set_sensitive(t->useBtn, e != NULL);
    if(!e || !*e->certFile)
        return;
    char *data2 = NULL;
    gsize len = 0;
    if(g_file_get_contents(e->certFile, &data2, &len, NULL)) {
        GBytes *der = g_bytes_new_take(data2, len);
        GtkWidget *view = ogui_certview_new();
        ogui_certview_set(view, der);
        g_bytes_unref(der);
        aud_props_show(a, "Certificate of this endpoint", view);
    }
}

typedef struct disc_req {
    Aud *a;
    gboolean gone;
} disc_req;

static void on_discovered(AvmDiscovery *d, const char *error, gpointer user) {
    disc_req *q = user;
    if(!q->gone) {
        AudTarget *t = q->a->target;
        if(t->req == q)
            t->req = NULL;
        gtk_spinner_set_spinning(t->spinner, FALSE);
        gtk_widget_set_sensitive(t->findBtn, TRUE);
        g_clear_object(&t->cancel);
        if(d) {
            /* d is freed after this call: keep its arrays */
            avm_discovery_free(t->discovery);
            t->discovery = g_new0(AvmDiscovery, 1);
            t->discovery->endpoints = g_ptr_array_ref(d->endpoints);
            t->discovery->servers = g_ptr_array_ref(d->servers);
            t->discovery->errors = g_ptr_array_ref(d->errors);
            show_discovery(q->a);
        } else {
            char *m = g_strdup_printf("Finding endpoints failed: %s", error ? error : "unknown");
            gtk_label_set_text(t->found, m);
            g_free(m);
        }
    }
    g_free(q);
}

void page_target_find(Aud *a) {
    AudTarget *t = a->target;
    char *url = g_strstrip(g_strdup(text_of(t->url)));
    if(!g_str_has_prefix(url, "opc.tcp://")) {
        gtk_label_set_text(t->found, "Enter an address that starts with opc.tcp://");
        g_free(url);
        return;
    }
    if(t->req)
        t->req->gone = TRUE; /* its answer is no longer wanted */
    if(t->cancel)
        g_cancellable_cancel(t->cancel);
    g_clear_object(&t->cancel);
    t->cancel = g_cancellable_new();
    gtk_spinner_set_spinning(t->spinner, TRUE);
    gtk_widget_set_sensitive(t->findBtn, FALSE);
    gtk_label_set_text(t->found, "Asking the address for its endpoints…");
    char *certs = avm_discover_certs_dir();
    disc_req *q = g_new0(disc_req, 1);
    q->a = a;
    t->req = q;
    avm_discover(a->engine, url, certs, t->cancel, on_discovered, q);
    g_free(certs);
    g_free(url);
}

static void on_find(GtkButton *b, gpointer data) {
    (void)b;
    page_target_find(data);
}

static void on_use(GtkButton *b, gpointer data) {
    (void)b;
    Aud *a = data;
    AudTarget *t = a->target;
    const AvmEndpoint *e = selected_endpoint(t);
    if(!e || aud_running(a))
        return;
    page_target_read(a);
    avm_plan_use_endpoint(&a->plan, e);
    g_clear_pointer(&a->targetName, g_free);
    page_target_sync(a);
    aud_plan_changed(a);
    char *m = *e->certFile ? g_strdup_printf("%s, certificate %s pinned", e->url, e->thumbprint)
                           : g_strdup_printf("%s: this endpoint showed no certificate", e->url);
    aud_log(a, NULL, "Endpoint used", m);
    g_free(m);
}

/* ---- saved targets ---- */

static void fill_nav(Aud *a) {
    AudTarget *t = a->target;
    ogui_nav_clear(t->nav);
    OguiNavItem *root = ogui_nav_add(t->nav, NULL, "saved", "folder", "Saved targets");
    char **names = avm_targets_list(t->targetsPath);
    for(char **n = names; *n; n++) {
        char *id = g_strconcat("t:", *n, NULL);
        ogui_nav_add(t->nav, root, id, "cpu", *n);
        g_free(id);
    }
    if(!names[0])
        ogui_nav_item_set_count(root, "none");
    g_strfreev(names);
}

static void on_nav(GtkWidget *nav, const char *id, gpointer data) {
    (void)nav;
    Aud *a = data;
    if(!id || !g_str_has_prefix(id, "t:") || aud_running(a) || a->target->syncing)
        return;
    GError *e = NULL;
    AvmPlan p;
    avm_plan_init(&p);
    if(avm_target_load(a->target->targetsPath, id + 2, &p, &e)) {
        /* a saved target holds the whole form; it has its name */
        avm_plan_set(&a->targetName, id + 2);
        avm_plan_clear(&a->plan);
        a->plan = p;
        g_clear_pointer(&a->planFile, g_free);
        page_target_sync(a);
        aud_plan_changed(a);
    } else {
        avm_plan_clear(&p);
        ogui_show_message(a->win, "The target was not loaded", e ? e->message : "");
    }
    g_clear_error(&e);
}

typedef struct {
    Aud *a;
    GtkWindow *dlg;
    GtkEntry *name;
} save_dlg;

static void on_save_ok(GtkButton *b, gpointer data) {
    (void)b;
    save_dlg *s = data;
    Aud *a = s->a;
    char *name = g_strstrip(g_strdup(text_of(s->name)));
    if(!avm_target_name_ok(name)) {
        ogui_show_message(s->dlg, "Choose another name",
                          "A name is 1 to 64 characters, without [ or ].");
        g_free(name);
        return;
    }
    page_target_read(a);
    if(aud_refuse_no_tests(a, s->dlg, "The target was not saved")) {
        g_free(name);
        return;
    }
    GError *e = NULL;
    if(avm_target_save(a->target->targetsPath, name, &a->plan, &e)) {
        avm_plan_set(&a->targetName, name);
        fill_nav(a);
        char *id = g_strconcat("t:", name, NULL);
        ogui_nav_select(a->target->nav, id);
        g_free(id);
        aud_plan_changed(a);
        gtk_window_destroy(s->dlg);
    } else {
        ogui_show_message(s->dlg, "The target was not saved", e ? e->message : "");
    }
    g_clear_error(&e);
    g_free(name);
}

static void on_save_cancel(GtkButton *b, gpointer data) {
    (void)b;
    gtk_window_destroy(((save_dlg *)data)->dlg);
}

void page_target_save(Aud *a) {
    save_dlg *s = g_new0(save_dlg, 1);
    s->a = a;
    s->dlg = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(s->dlg, "Save target");
    gtk_window_set_transient_for(s->dlg, a->win);
    gtk_window_set_modal(s->dlg, TRUE);
    gtk_window_set_resizable(s->dlg, FALSE);
    gtk_widget_add_css_class(GTK_WIDGET(s->dlg), "ogui");
    g_object_set_data_full(G_OBJECT(s->dlg), "aud-save", s, g_free);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(body, "ogui-dialog-body");
    GtkWidget *l = gtk_label_new("The address, the pinned certificate and the sign-in files are "
                                 "kept under this name. Passwords never are.");
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(l), 52);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_box_append(GTK_BOX(body), l);
    s->name = GTK_ENTRY(gtk_entry_new());
    gtk_entry_set_placeholder_text(s->name, "PLC 7");
    set_text(s->name, a->targetName);
    gtk_entry_set_activates_default(s->name, TRUE);
    gtk_box_append(GTK_BOX(body), GTK_WIDGET(s->name));
    gtk_box_append(GTK_BOX(box), body);
    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *sp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(sp, TRUE);
    gtk_box_append(GTK_BOX(bar), sp);
    GtkWidget *cancel = ogui_button_new(NULL, "Cancel", FALSE);
    GtkWidget *ok = ogui_button_new("save", "Save target", TRUE);
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_save_cancel), s);
    g_signal_connect(ok, "clicked", G_CALLBACK(on_save_ok), s);
    gtk_box_append(GTK_BOX(bar), cancel);
    gtk_box_append(GTK_BOX(bar), ok);
    gtk_box_append(GTK_BOX(box), bar);
    gtk_window_set_child(s->dlg, box);
    gtk_window_set_default_widget(s->dlg, ok);
    gtk_window_present(s->dlg);
}

static void on_save_target(GtkButton *b, gpointer data) {
    (void)b;
    page_target_save(data);
}

static void on_delete_confirmed(gboolean ok, const char *comment, gpointer data) {
    (void)comment;
    Aud *a = data;
    const char *id = ogui_nav_selected(a->target->nav);
    if(!ok || !id || !g_str_has_prefix(id, "t:"))
        return;
    GError *e = NULL;
    if(avm_target_delete(a->target->targetsPath, id + 2, &e)) {
        fill_nav(a);
        mark_target(a); /* forgets the name when it was the deleted one */
    } else
        ogui_show_message(a->win, "The target was not deleted", e ? e->message : "");
    g_clear_error(&e);
}

static void on_delete(GtkButton *b, gpointer data) {
    (void)b;
    Aud *a = data;
    const char *id = ogui_nav_selected(a->target->nav);
    if(!id || !g_str_has_prefix(id, "t:")) {
        ogui_show_message(a->win, "Choose a saved target first", "Select it in the tree.");
        return;
    }
    char *title = g_strdup_printf("Delete the saved target %s?", id + 2);
    ogui_confirm_spec spec = {.title = title,
                              .body = "Only the Auditor's saved settings are deleted. The device "
                                      "and its runs stay as they are.",
                              .confirm = "Delete",
                              .confirmIcon = "trash-2"};
    ogui_confirm(a->win, &spec, on_delete_confirmed, a);
    g_free(title);
}

/* ---- page ---- */

static GtkWidget *profile_cards(Aud *a) {
    AudTarget *t = a->target;
    static const struct {
        AvmProfile p;
        const char *title, *line;
    } cards[] = {
        {AVM_PROFILE_SERVER, "A device managed by a GDS", "The Auditor plays the GDS."},
        {AVM_PROFILE_CLIENT, "An application that uses a GDS", "The Auditor plays a faulty GDS."},
        {AVM_PROFILE_GDS, "A GDS", "The Auditor plays its clients."},
    };
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_box_set_homogeneous(GTK_BOX(box), TRUE);
    gtk_widget_add_css_class(box, "aud-cards");
    for(size_t i = 0; i < G_N_ELEMENTS(cards); i++) {
        GtkCheckButton *rb = NULL;
        gtk_box_append(GTK_BOX(box), aud_card_new(i ? t->profile[0] : NULL, cards[i].title,
                                                  cards[i].line, &rb));
        t->profile[cards[i].p] = rb;
        g_signal_connect(rb, "toggled", G_CALLBACK(on_profile), a);
    }
    return box;
}

static void watch(Aud *a, GtkEntry *e) {
    g_signal_connect(e, "changed", G_CALLBACK(on_field), a);
}

static GtkWidget *build_form(Aud *a, GtkWidget *box) {
    AudTarget *t = a->target;
    int y = 0;
    GtkWidget *g;
    t->urlRow = part(box, "Connection", &g);
    t->url = row(g, &y, "_Address", "opc.tcp://host:4840", TRUE);
    t->findBtn = ogui_button_new("radar", "Find endpoints", FALSE);
    g_signal_connect(t->findBtn, "clicked", G_CALLBACK(on_find), a);
    gtk_grid_attach(GTK_GRID(g), t->findBtn, 2, y - 1, 1, 1);
    t->spinner = GTK_SPINNER(gtk_spinner_new());
    gtk_grid_attach(GTK_GRID(g), GTK_WIDGET(t->spinner), 3, y - 1, 1, 1);

    /* the endpoints the address offers */
    t->endpointsBox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    static const ogui_column cols[] = {
        {"Security mode", 150, OGUI_COL_TEXT, E_MODE},
        {"Security policy", 200, OGUI_COL_TEXT, E_POLICY},
        {"Sign-in", 200, OGUI_COL_TEXT, E_TOKENS},
        {"Level", 60, OGUI_COL_DIM, E_LEVEL},
        {"Certificate (SHA-1)", 0, OGUI_COL_MONO, E_THUMB},
    };
    t->endpoints = ogui_table_new(cols, G_N_ELEMENTS(cols));
    gtk_widget_set_size_request(t->endpoints, -1, 120);
    ogui_table_on_select(t->endpoints, on_endpoint, a);
    gtk_box_append(GTK_BOX(t->endpointsBox), t->endpoints);
    t->found = GTK_LABEL(gtk_label_new("Find endpoints asks the address for its endpoints and "
                                       "certificate."));
    gtk_label_set_xalign(t->found, 0);
    gtk_label_set_wrap(t->found, TRUE);
    gtk_label_set_selectable(t->found, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(t->found), "aud-note");
    GtkWidget *foundRow = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_hexpand(GTK_WIDGET(t->found), TRUE);
    gtk_box_append(GTK_BOX(foundRow), GTK_WIDGET(t->found));
    t->useBtn = ogui_button_new("pin", "Use this endpoint", FALSE);
    gtk_widget_set_tooltip_text(t->useBtn, "Use its address, with its certificate pinned");
    gtk_widget_set_sensitive(t->useBtn, FALSE);
    gtk_widget_set_valign(t->useBtn, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_end(t->useBtn, 16);
    g_signal_connect(t->useBtn, "clicked", G_CALLBACK(on_use), a);
    gtk_box_append(GTK_BOX(foundRow), t->useBtn);
    gtk_box_append(GTK_BOX(t->endpointsBox), foundRow);
    gtk_box_append(GTK_BOX(box), t->endpointsBox);

    y = 0;
    t->serverRows = part(box, "Device", &g);
    t->serverCert = path_row(g, &y, "Device _certificate (DER)", "pinned: Use this endpoint fills it",
                             PICK_FILE);
    t->tofu = GTK_CHECK_BUTTON(
        gtk_check_button_new_with_mnemonic("Trust o_n first use (test setups only)"));
    gtk_grid_attach(GTK_GRID(g), GTK_WIDGET(t->tofu), 1, y++, 1, 1);
    t->adminCert = path_row(g, &y, "Administrator certificate",
                            "default: the Auditor's own admin identity", PICK_FILE);
    t->adminKey = path_row(g, &y, "Administrator key", NULL, PICK_FILE);
    t->adminUser = row(g, &y, "Administrator user", "instead of a certificate", FALSE);
    t->adminPasswordFile = path_row(g, &y, "Administrator password file", NULL, PICK_FILE);
    t->restartCmd = row(g, &y, "Restart co_mmand", "restarts the device, for the persistence tests",
                        TRUE);

    y = 0;
    t->gdsRows = part(box, "GDS trust", &g);
    t->trust = path_row(g, &y, "Truste_d CA certificates", "ca.der; separate several with ;",
                        PICK_FILES);
    t->crl = path_row(g, &y, "CA revocation list", "optional", PICK_FILE);

    y = 0;
    t->userRows = part(box, "Sign-in", &g);
    t->user = row(g, &y, "_User", "server profile: a user without SecurityAdmin", FALSE);
    t->passwordFile = path_row(g, &y, "Password fi_le", "a file holding the password", PICK_FILE);

    y = 0;
    t->clientRows = part(box, "Fake GDS", &g);
    GtkWidget *port = gtk_spin_button_new_with_range(1, 65535, 1);
    t->port = GTK_SPIN_BUTTON(port);
    GtkWidget *pl = gtk_label_new_with_mnemonic("_Port");
    gtk_label_set_xalign(GTK_LABEL(pl), 0);
    gtk_label_set_mnemonic_widget(GTK_LABEL(pl), port);
    gtk_grid_attach(GTK_GRID(g), pl, 0, y, 1, 1);
    gtk_grid_attach(GTK_GRID(g), port, 1, y++, 1, 1);
    t->trigger = row(g, &y, "Tri_gger command", "runs one pull cycle of the client (no shell)",
                     TRUE);
    t->clientUser = row(g, &y, "Reg_istrar user", "registrar", FALSE);

    y = 0;
    GtkWidget *wp = part(box, "Work folder", &g);
    (void)wp;
    t->work = path_row(g, &y, "F_older", "the Auditor's identity and test CA", PICK_FOLDER);

    g_signal_connect(t->url, "changed", G_CALLBACK(on_address), a);
    GtkEntry *all[] = {t->user, t->passwordFile, t->serverCert, t->trust, t->crl,
                       t->trigger, t->clientUser, t->work, t->adminCert, t->adminKey,
                       t->adminUser, t->adminPasswordFile, t->restartCmd};
    for(size_t i = 0; i < G_N_ELEMENTS(all); i++)
        watch(a, all[i]);
    g_signal_connect(t->tofu, "toggled", G_CALLBACK(on_toggle_field), a);
    g_signal_connect(t->port, "value-changed", G_CALLBACK(on_port), a);
    return box;
}

static void on_next(GtkButton *b, gpointer data) {
    (void)b;
    Aud *a = data;
    page_target_read(a);
    aud_show_tab(a, AUD_TAB_TESTS);
}

GtkWidget *page_target_new(Aud *a) {
    AudTarget *t = g_new0(AudTarget, 1);
    t->a = a;
    a->target = t;
    t->targetsPath = avm_targets_default_path();

    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(page, "aud-page");
    GtkWidget *inner = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *q = gtk_label_new("What are you testing?");
    gtk_label_set_xalign(GTK_LABEL(q), 0);
    gtk_widget_add_css_class(q, "aud-question");
    gtk_box_append(GTK_BOX(inner), q);
    gtk_box_append(GTK_BOX(inner), profile_cards(a));
    build_form(a, inner);
    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sc), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), inner);
    gtk_widget_set_vexpand(sc, TRUE);
    gtk_box_append(GTK_BOX(page), sc);

    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *save = ogui_button_new("list-plus", "Save target…", FALSE);
    g_signal_connect(save, "clicked", G_CALLBACK(on_save_target), a);
    gtk_box_append(GTK_BOX(bar), save);
    GtkWidget *sp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(sp, TRUE);
    gtk_box_append(GTK_BOX(bar), sp);
    GtkWidget *next = ogui_button_new(NULL, "Next: choose tests", TRUE);
    g_signal_connect(next, "clicked", G_CALLBACK(on_next), a);
    gtk_box_append(GTK_BOX(bar), next);
    gtk_box_append(GTK_BOX(page), bar);

    t->nav = ogui_nav_new();
    ogui_nav_on_select(t->nav, on_nav, a);
    a->navTargets = ogui_panel_new("Targets", t->nav);
    GtkWidget *del = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(del), ogui_icon("trash-2", FALSE));
    gtk_widget_add_css_class(del, "ogui-panel-close");
    gtk_widget_set_tooltip_text(del, "Delete the selected saved target");
    g_signal_connect(del, "clicked", G_CALLBACK(on_delete), a);
    ogui_panel_add_header_widget(a->navTargets, del);
    fill_nav(a);
    return page;
}

void page_target_selected(Aud *a) {
    fill_nav(a);
    mark_target(a);
    show_certificate(a);
}

void page_target_free(Aud *a) {
    AudTarget *t = a->target;
    if(!t)
        return;
    if(t->req) /* a discovery in flight finds its window gone */
        t->req->gone = TRUE;
    if(t->cancel)
        g_cancellable_cancel(t->cancel);
    g_clear_object(&t->cancel);
    avm_discovery_free(t->discovery);
    g_free(t->targetsPath);
    g_free(t);
    a->target = NULL;
}
