/* OpenGDS Manager pages - Applications (ui-drawings 1): every registered
 * application with its current certificate, from QueryApplications,
 * FindApplications and GetCertificates (OPC 10000-12 §6.5, §7.9.8);
 * Register, Edit, Unregister, View certificate and Revoke.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>
#include <time.h>

#include "ogm_internal.h"

#include "common/banned.h"

enum { C_MARK = 0, C_NAME, C_TYPE, C_URI, C_KEY, C_TO, C_STATUS, C_N };

typedef struct {
    GtkWidget *table;
    GtkWidget *stack, *note;
    int typeFilter;
    char *find;
} apps_page;

static apps_page *P(OgmPage *p) {
    return p->priv;
}

static const ogm_app *selected(OgmPage *p) {
    OguiRow *r = ogui_table_selected(P(p)->table);
    return r ? ogm_app_by_id(p->m, ogui_row_get_data(r)) : NULL;
}

static GBytes *newest_cert(const ogm_app *a) {
    GBytes *best = NULL;
    time_t bestTo = 0;
    for(guint i = 0; a && i < a->certs->len; i++) {
        GBytes *b = g_ptr_array_index(a->certs, i);
        gsize len = 0;
        const unsigned char *d = g_bytes_get_data(b, &len);
        ogui_cert_info c;
        if(ogui_cert_parse(d, len, &c) && (!best || c.notAfter > bestTo)) {
            best = b;
            bestTo = c.notAfter;
        }
    }
    return best;
}

/* Each button by the method it calls (OGM_MAY_*). */
static void update_actions(OgmPage *p) {
    OgmManager *m = p->m;
    const ogm_app *a = selected(p);
    ogm_action_enable(m, "app-register", (m->may & OGM_MAY_REGISTER) != 0);
    ogm_action_enable(m, "app-edit", (m->may & OGM_MAY_UPDATE) && a);
    ogm_action_enable(m, "app-unregister", (m->may & OGM_MAY_UNREGISTER) && a);
    ogm_action_enable(m, "app-view-cert", a && newest_cert(a));
    ogm_action_enable(m, "app-revoke", (m->may & OGM_MAY_REVOKE) && a && newest_cert(a));
}

static void show_props(OgmPage *p) {
    OgmManager *m = p->m;
    /* also while another page is shown: the menu has these actions */
    update_actions(p);
    if(m->current != p)
        return;
    ogm_props_begin(m, "Properties");
    const ogm_app *a = selected(p);
    if(!a)
        return;
    GtkWidget *g = m->props;
    ogui_props_group(g, "Application");
    ogui_props_row(g, "Name", a->name, OGUI_PROP_TEXT);
    ogui_props_row(g, "Type", ogm_app_type_text(a->type), OGUI_PROP_TEXT);
    ogui_props_row(g, "Application URI", a->uri, OGUI_PROP_MONO);
    if(a->productUri && *a->productUri)
        ogui_props_row(g, "Product URI", a->productUri, OGUI_PROP_MONO);
    for(guint i = 0; a->discoveryUrls && a->discoveryUrls[i]; i++)
        ogui_props_row(g, i ? "" : "Discovery URL", a->discoveryUrls[i], OGUI_PROP_MONO);
    if(a->capabilities && a->capabilities[0]) {
        char *caps = g_strjoinv(", ", a->capabilities);
        ogui_props_row(g, "Capabilities", caps, OGUI_PROP_TEXT);
        g_free(caps);
    }
    ogui_props_row(g, "Application ID", a->idText, OGUI_PROP_MONO | OGUI_PROP_DIM);
    for(guint i = 0; i < a->certs->len; i++) {
        gsize len = 0;
        const unsigned char *d = g_bytes_get_data(g_ptr_array_index(a->certs, i), &len);
        ogui_cert_info c;
        if(!ogui_cert_parse(d, len, &c))
            continue;
        char from[32], to[32], valid[64];
        ogui_format_date(c.notBefore, FALSE, from, sizeof(from));
        ogui_format_date(c.notAfter, FALSE, to, sizeof(to));
        ogui_validity_text(&c, time(NULL), OGUI_EXPIRY_WARN_DAYS, valid, sizeof(valid));
        char *thumb = ogm_thumb_short(c.sha1);
        ogui_props_group(g, a->certs->len > 1 ? c.key : "Certificate");
        ogui_props_row(g, "Subject", c.subject, OGUI_PROP_TEXT);
        ogui_props_row(g, "Issuer", c.issuer, OGUI_PROP_TEXT);
        ogui_props_row(g, "Key", c.key, OGUI_PROP_TEXT);
        ogui_props_row(g, "Signature", c.signature, OGUI_PROP_TEXT);
        ogui_props_row(g, "Valid from", from, OGUI_PROP_TEXT);
        ogui_props_row(g, "Valid to", to, OGUI_PROP_TEXT);
        ogui_props_row(g, "Validity", valid,
                       ogui_cert_validity(&c, time(NULL), OGUI_EXPIRY_WARN_DAYS) == OGUI_VALIDITY_OK
                           ? OGUI_PROP_DIM
                           : OGUI_PROP_TEXT);
        if(c.dnsN)
            ogui_props_row(g, "Host name", c.dns[0], OGUI_PROP_TEXT);
        ogui_props_row(g, "Thumbprint", thumb, OGUI_PROP_MONO);
        g_free(thumb);
    }
    if(a->certs->len == 0) {
        ogui_props_group(g, "Certificate");
        if(a->certsStatus == UA_STATUSCODE_BADUSERACCESSDENIED) {
            ogui_props_note(g, "The server does not show this application's certificates to this user.");
        } else if(a->certsStatus != UA_STATUSCODE_GOOD) {
            char line[512];
            ogui_status_line(a->certsStatus, "Reading the certificate", line, sizeof(line));
            ogui_props_note(g, line);
        } else {
            ogui_props_note(g, "The GDS has issued no certificate that is valid now.");
        }
    }
}

static void on_select(GtkWidget *t, OguiRow *r, gpointer data) {
    (void)t, (void)r;
    show_props(data);
}

static gboolean matches(apps_page *ap, const ogm_app *a) {
    if(ap->typeFilter >= 0) {
        int t = (int)a->type;
        if(ap->typeFilter == (int)UA_APPLICATIONTYPE_SERVER)
            t = (a->type == UA_APPLICATIONTYPE_SERVER || a->type == UA_APPLICATIONTYPE_DISCOVERYSERVER)
                    ? ap->typeFilter
                    : -2;
        if(t != ap->typeFilter)
            return FALSE;
    }
    if(ap->find && *ap->find) {
        char *n = g_utf8_casefold(a->name, -1), *u = g_utf8_casefold(a->uri, -1),
             *f = g_utf8_casefold(ap->find, -1);
        gboolean hit = strstr(n, f) || strstr(u, f);
        g_free(n);
        g_free(u);
        g_free(f);
        return hit;
    }
    return TRUE;
}

static void fill(OgmPage *p) {
    apps_page *ap = P(p);
    OgmManager *m = p->m;
    OguiRow *sel = ogui_table_selected(ap->table);
    char *keep = sel ? g_strdup(ogui_row_get_id(sel)) : NULL;
    GListStore *st = ogui_table_store(ap->table);
    g_list_store_remove_all(st);
    guint shown = 0;
    for(guint i = 0; m->apps && i < m->apps->len; i++) {
        const ogm_app *a = g_ptr_array_index(m->apps, i);
        if(!matches(ap, a))
            continue;
        ogui_cert_info c;
        gboolean has = FALSE;
        char status[64], to[32] = "";
        int prio = 0;
        ogm_app_status(m, a, &c, &has, status, sizeof(status), &prio);
        if(has)
            ogui_format_date(c.notAfter, FALSE, to, sizeof(to));
        const char *texts[C_N] = {"", a->name, ogm_app_type_text(a->type), a->uri,
                                  has ? c.key : "", to, status};
        OguiRow *r = ogui_row_new(a->idText, texts, C_N);
        ogui_row_set_priority(r, prio);
        if(has && strcmp(status, "Valid") == 0)
            ogui_row_set_dimmed(r, 1u << C_STATUS);
        UA_NodeId *id = UA_NodeId_new();
        (void)UA_NodeId_copy(&a->id, id);
        ogui_row_set_data(r, id, (GDestroyNotify)UA_NodeId_delete);
        g_list_store_append(st, r);
        g_object_unref(r);
        shown++;
    }
    if(keep)
        ogui_table_select(ap->table, keep);
    g_free(keep);
    /* without a list, only a reading that failed says so */
    gboolean failed = !m->appsLoading && m->appsStatus != UA_STATUSCODE_GOOD;
    const char *note = !m->connected                  ? "Not connected."
                       : !m->apps && !failed          ? "Reading the applications…"
                       : !m->apps                     ? "The applications could not be read."
                       : shown == 0 && m->apps->len   ? "No application matches."
                       : shown == 0                   ? "No application is registered yet."
                                                      : NULL;
    gtk_label_set_text(GTK_LABEL(ap->note), note ? note : "");
    gtk_stack_set_visible_child_name(GTK_STACK(ap->stack), note ? "note" : "table");
    show_props(p);
}

/* ---- actions ---- */

static void on_edited(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)job, (void)data;
    if(status != UA_STATUSCODE_GOOD) {
        ogm_error(m, "Unregistering the application", status);
        return;
    }
    ogm_reload_apps(m);
}

/* whatever the server answered to a form, the list shows what it has now */
static void form_answered(OgmManager *m, UA_StatusCode status, gpointer data) {
    (void)status, (void)data;
    ogm_reload_apps(m);
}

static void on_register(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ogm_app_form(p->m, NULL, form_answered, NULL);
}

static void on_edit(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    const ogm_app *app = selected(p);
    if(app)
        ogm_app_form(p->m, app, form_answered, NULL);
}

static void on_activate(GtkWidget *t, OguiRow *r, gpointer data) {
    (void)t, (void)r;
    OgmPage *p = data;
    if(p->m->may & OGM_MAY_UPDATE)
        on_edit(NULL, NULL, p);
}

typedef struct {
    OgmPage *p;
    UA_NodeId id;
    GBytes *cert;
} pending_op;

static void pending_op_free(pending_op *o) {
    UA_NodeId_clear(&o->id);
    if(o->cert)
        g_bytes_unref(o->cert);
    g_free(o);
}

static void unregister_confirmed(gboolean ok, const char *comment, gpointer data) {
    (void)comment;
    pending_op *o = data;
    if(ok) {
        ogm_app_edit_job *j = ogm_app_edit_job_new(o->p->m->ns, OGM_APP_UNREGISTER);
        (void)UA_NodeId_copy(&o->id, &j->rec.applicationId);
        ogm_run(o->p->m, ogm_job_app_edit, j, ogm_app_edit_job_free, on_edited, NULL);
    }
    pending_op_free(o);
}

static void on_unregister(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    const ogm_app *app = selected(p);
    if(!app)
        return;
    char *title = g_strdup_printf("Unregister %s?", app->name);
    char *body = g_markup_printf_escaped(
        "The GDS forgets <b>%s</b> and revokes the certificates it issued to it "
        "(OPC 10000-12 §6.5.8). The application can no longer pull certificates or "
        "trust lists until it is registered again.",
        app->uri);
    ogui_confirm_spec spec = {.title = title,
                              .body = body,
                              .confirm = "Unregister",
                              .confirmIcon = "trash-2",
                              .cannotUndo = TRUE,
                              .comment = OGUI_COMMENT_NONE,
                              .typeToConfirm = app->name};
    pending_op *o = g_new0(pending_op, 1);
    o->p = p;
    (void)UA_NodeId_copy(&app->id, &o->id);
    ogui_confirm(ogm_window(p->m), &spec, unregister_confirmed, o);
    g_free(title);
    g_free(body);
}

static void on_view_cert(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    const ogm_app *app = selected(p);
    GBytes *c = newest_cert(app);
    if(c)
        ogui_cert_dialog(ogm_window(p->m), app->name, c);
}

static void on_revoked(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)job, (void)data;
    if(status != UA_STATUSCODE_GOOD)
        ogm_error(m, "Revoking the certificate", status);
    ogm_reload_apps(m);
}

static void revoke_confirmed(gboolean ok, const char *comment, gpointer data) {
    (void)comment;
    pending_op *o = data;
    if(ok) {
        ogm_revoke_job *j = g_new0(ogm_revoke_job, 1);
        j->ns = o->p->m->ns;
        (void)UA_NodeId_copy(&o->id, &j->appId);
        j->cert = g_bytes_ref(o->cert);
        ogm_run(o->p->m, ogm_job_revoke, j, ogm_revoke_job_free, on_revoked, NULL);
    }
    pending_op_free(o);
}

static void on_revoke(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    const ogm_app *app = selected(p);
    GBytes *c = newest_cert(app);
    if(!c)
        return;
    char *title = g_strdup_printf("Revoke the certificate of %s?", app->name);
    char *body = g_markup_printf_escaped(
        "The certificate goes on the revocation list of its CA. Every application that "
        "reads the new trust list stops trusting <b>%s</b> until it gets a new certificate.",
        app->name);
    ogui_confirm_spec spec = {.title = title,
                              .body = body,
                              .confirm = "Revoke",
                              .confirmIcon = "file-x",
                              .cannotUndo = TRUE,
                              .comment = OGUI_COMMENT_NONE,
                              .priority = 0};
    pending_op *o = g_new0(pending_op, 1);
    o->p = p;
    (void)UA_NodeId_copy(&app->id, &o->id);
    o->cert = g_bytes_ref(c);
    ogui_confirm(ogm_window(p->m), &spec, revoke_confirmed, o);
    g_free(title);
    g_free(body);
}

/* ---- page ---- */

static void activate(OgmPage *p) {
    OgmManager *m = p->m;
    ogui_shell_add_tool(m->shell, "plus", "Register", "win.app-register", "Register an application");
    ogui_shell_add_tool(m->shell, "pencil", "Edit", "win.app-edit", "Change the registration");
    ogui_shell_add_tool(m->shell, "trash-2", "Unregister", "win.app-unregister",
                        "Remove the application from the GDS");
    ogui_shell_add_tool_separator(m->shell);
    ogui_shell_add_tool(m->shell, "file-badge", "View certificate", "win.app-view-cert", NULL);
    ogui_shell_add_tool(m->shell, "file-x", "Revoke", "win.app-revoke",
                        "Revoke the application's certificate");
    show_props(p);
}

static void refresh(OgmPage *p) {
    fill(p);
}

static void find(OgmPage *p, const char *text) {
    g_free(P(p)->find);
    P(p)->find = g_strdup(text);
    fill(p);
}

static void connected(OgmPage *p, gboolean on) {
    (void)on;
    fill(p);
}

static void page_free(OgmPage *p) {
    g_free(P(p)->find);
    g_free(P(p));
}

void ogm_apps_page_filter(OgmPage *p, int typeFilter) {
    if(P(p)->typeFilter == typeFilter)
        return;
    P(p)->typeFilter = typeFilter;
    fill(p);
}

OgmPage *ogm_apps_page_new(OgmManager *m) {
    static const ogui_column cols[] = {
        {"", 34, OGUI_COL_MARKER, C_MARK},     {"Name", 150, OGUI_COL_TEXT, C_NAME},
        {"Type", 130, OGUI_COL_TEXT, C_TYPE},  {"Application URI", 0, OGUI_COL_MONO, C_URI},
        {"Key", 90, OGUI_COL_TEXT, C_KEY},     {"Valid to", 100, OGUI_COL_TEXT, C_TO},
        {"Status", 170, OGUI_COL_TEXT, C_STATUS},
    };
    OgmPage *p = g_new0(OgmPage, 1);
    apps_page *ap = g_new0(apps_page, 1);
    ap->typeFilter = -1;
    p->priv = ap;
    p->id = "apps";
    p->icon = "app-window";
    p->title = g_strdup("Applications");
    p->closable = FALSE;
    p->findPlaceholder = "Find application";
    p->activate = activate;
    p->refresh = refresh;
    p->find = find;
    p->connected = connected;
    p->free = page_free;
    p->m = m;
    ap->table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    ogui_table_on_select(ap->table, on_select, p);
    ogui_table_on_activate(ap->table, on_activate, p);
    ap->note = gtk_label_new("");
    gtk_widget_add_css_class(ap->note, "ogui-dim");
    ap->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(ap->stack), ap->table, "table");
    gtk_stack_add_named(GTK_STACK(ap->stack), ap->note, "note");
    p->widget = ap->stack;
    g_object_set_data(G_OBJECT(ap->stack), "ogm-table", ap->table);
    ogm_action(m, "app-register", G_CALLBACK(on_register), p);
    ogm_action(m, "app-edit", G_CALLBACK(on_edit), p);
    ogm_action(m, "app-unregister", G_CALLBACK(on_unregister), p);
    ogm_action(m, "app-view-cert", G_CALLBACK(on_view_cert), p);
    ogm_action(m, "app-revoke", G_CALLBACK(on_revoke), p);
    return p;
}
