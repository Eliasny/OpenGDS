/* OpenGDS frontends demo - every part of the shared base with sample data,
 * laid out as the approved drawing of the OpenGDS Manager's application
 * list (ui-drawings 1). Not a product: the three frontends are built in
 * their own threads on this base.
 *
 *   ogui-demo                    the window
 *   ogui-demo --screenshot DIR   write main.png, trust.png, certificate.png,
 *                                confirm.png, error.png, signin.png,
 *                                trust-server.png into DIR and exit
 *   ogui-demo --smoke            open every part once and exit 0
 *   ogui-demo --help | --version the options, or "ogui-demo <version>";
 *                                neither needs a display
 * SPDX-License-Identifier: MPL-2.0 */
#include <gtk/gtk.h>

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "demo_certs.h"
#include "ogui.h"
#include "common/no_prompt.h"

#include "common/banned.h"

#define END_MS 3000u /* how long the end waits for the session */

typedef struct {
    GtkApplication *app;
    OguiShell *shell;
    demo_certs *certs;
    GtkWidget *nav, *apps, *events, *props, *trust, *trustPage;
    GtkLabel *stEndpoint, *stSecurity, *stUser, *stApps, *stReq, *stTime;
    GtkWidget *alarms2;
    OguiSession *session;
    char *shotDir;
    gboolean smoke;
    int step, tries;
    int rc;
} demo;

enum { C_MARK = 0, C_NAME, C_TYPE, C_URI, C_KEY, C_TO, C_STATUS, C_N };

static const struct {
    const char *name, *type, *uri, *key, *to;
    int prio;
    const char *status;
} apps[] = {
    {"Historian", "Server", "urn:plant1:srv:historian", "RSA 2048", "28.12.2026", 2, "Expires in 6 days"},
    {"HMI 1", "Client", "urn:plant1:line3:hmi1", "RSA 2048", "14.09.2027", 0, NULL},
    {"HMI 2", "Client", "urn:plant1:line3:hmi2", "", "", 0, "Request waiting"},
    {"MES gateway", "ClientAndServer", "urn:plant1:srv:mesgw", "P-256", "02.10.2027", 0, NULL},
    {"PLC 1", "Server", "urn:plant1:line1:plc1", "RSA 2048", "11.09.2027", 0, NULL},
    {"PLC 2", "Server", "urn:plant1:line1:plc2", "RSA 2048", "11.09.2027", 0, NULL},
    {"PLC 3", "Server", "urn:plant1:line2:plc3", "RSA 2048", "12.09.2027", 0, NULL},
    {"PLC 4", "Server", "urn:plant1:line2:plc4", "RSA 2048", "12.09.2027", 0, "Certificate revoked"},
    {"PLC 5", "Server", "urn:plant1:line2:plc5", "P-256", "20.10.2027", 0, NULL},
    {"PLC 6", "Server", "urn:plant1:line3:plc6", "P-256", "20.10.2027", 0, NULL},
    {"PLC 7", "Server", "urn:plant1:line3:plc7", "", "", 0, "Request waiting"},
    {"Pump 1", "Server", "urn:plant1:line1:pump1", "P-256", "21.10.2027", 0, NULL},
    {"Pump 2", "Server", "urn:plant1:line1:pump2", "P-256", "21.10.2027", 0, NULL},
    {"Pump 3", "Server", "urn:plant1:line3:pump3", "P-256", "21.10.2027", 0, NULL},
    {"Pump 4", "Server", "urn:plant1:line3:pump4", "P-256", "21.10.2027", 0, NULL},
    {"Robot 1", "Server", "urn:plant1:line2:robot1", "P-384", "03.11.2027", 0, NULL},
    {"Robot 2", "Server", "urn:plant1:line2:robot2", "P-384", "03.11.2027", 0, NULL},
    {"SCADA A", "ClientAndServer", "urn:plant1:srv:scadaa", "RSA 2048", "30.09.2027", 0, NULL},
    {"SCADA B", "ClientAndServer", "urn:plant1:srv:scadab", "RSA 2048", "30.09.2027", 0, NULL},
};

/* ---- the parts ---- */

static GtkWidget *navigation(demo *d) {
    GtkWidget *nav = ogui_nav_new();
    OguiNavItem *root = ogui_nav_add(nav, NULL, "server", "server", "gds.plant1 (OpenGDS)");
    ogui_nav_item_set_count(ogui_nav_add(nav, root, "requests", "inbox", "Certificate requests"), "2");
    OguiNavItem *a = ogui_nav_add(nav, root, "apps", "app-window", "Applications");
    ogui_nav_item_set_count(a, "38");
    ogui_nav_item_set_count(ogui_nav_add(nav, a, "apps.servers", "server", "Servers"), "27");
    ogui_nav_item_set_count(ogui_nav_add(nav, a, "apps.clients", "monitor", "Clients"), "9");
    ogui_nav_item_set_count(ogui_nav_add(nav, a, "apps.both", "arrow-left-right", "Client and server"), "2");
    OguiNavItem *g = ogui_nav_add(nav, root, "groups", "shield", "Certificate groups");
    ogui_nav_add(nav, g, "groups.app", "file-badge", "DefaultApplicationGroup");
    ogui_nav_add(nav, g, "groups.user", "file-badge", "DefaultUserTokenGroup");
    OguiNavItem *ca = ogui_nav_add(nav, root, "ca", "landmark", "Certificate authority");
    ogui_nav_add(nav, ca, "ca.rsa", "key-round", "RSA 3072");
    ogui_nav_add(nav, ca, "ca.p256", "key-round", "NIST P-256");
    ogui_nav_add(nav, ca, "ca.p384", "key-round", "NIST P-384");
    ogui_nav_add(nav, ca, "ca.crl", "list-x", "Revocation lists");
    OguiNavItem *acc = ogui_nav_add(nav, root, "access", "lock-keyhole", "Access");
    ogui_nav_add(nav, acc, "access.users", "users", "Users");
    ogui_nav_add(nav, acc, "access.roles", "user-cog", "Roles");
    ogui_nav_add(nav, root, "keycred", "key-square", "Key credentials");
    ogui_nav_add(nav, root, "authz", "ticket", "Authorization service");
    ogui_nav_add(nav, root, "audit", "scroll-text", "Audit log");
    d->nav = nav;
    return ogui_panel_new("Server", nav);
}

static void show_props(demo *d, OguiRow *row) {
    GtkWidget *p = d->props;
    ogui_props_clear(p);
    if(!row)
        return;
    ogui_props_group(p, "Application");
    ogui_props_row(p, "Name", ogui_row_get_text(row, C_NAME), OGUI_PROP_TEXT);
    ogui_props_row(p, "Type", ogui_row_get_text(row, C_TYPE), OGUI_PROP_TEXT);
    ogui_props_row(p, "Application URI", ogui_row_get_text(row, C_URI), OGUI_PROP_MONO);
    ogui_props_row(p, "Product URI", "urn:vendor:plc", OGUI_PROP_MONO);
    ogui_props_row(p, "Discovery URL", "opc.tcp://plc1:4840", OGUI_PROP_MONO);
    ogui_props_row(p, "Capabilities", "DA, AC", OGUI_PROP_TEXT);
    ogui_cert_info c;
    gsize len = 0;
    const unsigned char *der = g_bytes_get_data(d->certs->plc1, &len);
    if(ogui_cert_parse(der, len, &c)) {
        char from[32], to[32], thumb[24];
        ogui_format_date(c.notBefore, FALSE, from, sizeof(from));
        ogui_format_date(c.notAfter, FALSE, to, sizeof(to));
        (void)g_snprintf(thumb, sizeof(thumb), "%.14s …", c.sha1);
        ogui_props_group(p, "Certificate");
        ogui_props_row(p, "Subject", c.subject, OGUI_PROP_TEXT);
        ogui_props_row(p, "Issuer", c.issuer, OGUI_PROP_TEXT);
        ogui_props_row(p, "Key", c.key, OGUI_PROP_TEXT);
        ogui_props_row(p, "Signature", c.signature, OGUI_PROP_TEXT);
        ogui_props_row(p, "Valid from", from, OGUI_PROP_TEXT);
        ogui_props_row(p, "Valid to", to, OGUI_PROP_TEXT);
        ogui_props_row(p, "Host name", c.dnsN ? c.dns[0] : "", OGUI_PROP_TEXT);
        ogui_props_row(p, "Thumbprint", thumb, OGUI_PROP_MONO);
        ogui_props_row(p, "Trust", "Chain complete", OGUI_PROP_OK);
    }
    ogui_props_group(p, "Trust list");
    ogui_props_row(p, "Group", "DefaultApplicationGroup", OGUI_PROP_TEXT);
    ogui_props_row(p, "Last read", "22.12.2026 06:00", OGUI_PROP_TEXT);
    ogui_props_row(p, "Up to date", "Yes", OGUI_PROP_TEXT);
}

static void on_app_selected(GtkWidget *t, OguiRow *row, gpointer data) {
    (void)t;
    show_props(data, row);
}

static GtkWidget *applications(demo *d) {
    static const ogui_column cols[] = {
        {"", 34, OGUI_COL_MARKER, C_MARK},       {"Name", 112, OGUI_COL_TEXT, C_NAME},
        {"Type", 122, OGUI_COL_TEXT, C_TYPE},    {"Application URI", 0, OGUI_COL_MONO, C_URI},
        {"Key", 82, OGUI_COL_TEXT, C_KEY},       {"Valid to", 92, OGUI_COL_TEXT, C_TO},
        {"Status", 150, OGUI_COL_TEXT, C_STATUS},
    };
    GtkWidget *t = ogui_table_new(cols, G_N_ELEMENTS(cols));
    for(size_t i = 0; i < G_N_ELEMENTS(apps); i++) {
        const char *texts[C_N] = {"", apps[i].name, apps[i].type, apps[i].uri, apps[i].key,
                                  apps[i].to, apps[i].status ? apps[i].status : "Valid"};
        OguiRow *r = ogui_row_new(apps[i].uri, texts, C_N);
        ogui_row_set_priority(r, apps[i].prio);
        g_list_store_append(ogui_table_store(t), r);
        g_object_unref(r);
    }
    ogui_table_on_select(t, on_app_selected, d);
    d->apps = t;
    return t;
}

static gint64 at(int h, int m, int s) {
    GDateTime *now = g_date_time_new_now_local();
    GDateTime *t = g_date_time_new_local(g_date_time_get_year(now), g_date_time_get_month(now),
                                         g_date_time_get_day_of_month(now), h, m, s);
    gint64 us = g_date_time_to_unix_usec(t);
    g_date_time_unref(t);
    g_date_time_unref(now);
    return us;
}

static GtkWidget *events(demo *d) {
    GtkWidget *l = ogui_event_list_new(500);
    static const struct {
        int h, m, s;
        guint16 sev;
        const char *type, *src, *msg, *user;
    } ev[] = {
        {9, 2, 18, 100, "AuditUpdateMethodEventType", "urn:plant1:line2:plc4", "Certificate revoked: device replaced", "dana"},
        {10, 14, 52, 500, "DialogConditionType", "urn:plant1:line3:plc7", "Certificate request received, waiting for approval", NULL},
        {10, 31, 7, 500, "DialogConditionType", "urn:plant1:line3:hmi2", "Certificate request received, waiting for approval", NULL},
        {10, 40, 0, 700, "OffNormalAlarmType", "Historian", "Certificate expires in 6 days, no renewal received", NULL},
    };
    for(size_t i = 0; i < G_N_ELEMENTS(ev); i++) {
        OguiEvent e = {0};
        e.time = at(ev[i].h, ev[i].m, ev[i].s);
        e.severity = ev[i].sev;
        e.eventType = (char *)(uintptr_t)ev[i].type;
        e.sourceName = (char *)(uintptr_t)ev[i].src;
        e.message = (char *)(uintptr_t)ev[i].msg;
        e.clientUserId = (char *)(uintptr_t)ev[i].user;
        /* the dialogs are information in the log; the alarm list ranks them */
        if(strstr(ev[i].type, "Dialog"))
            e.eventType = (char *)(uintptr_t)"AuditDialogNote";
        ogui_event_list_add(l, &e);
    }
    d->events = l;
    return ogui_panel_new("Events", l);
}

static GtkWidget *trust_page(demo *d) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append(GTK_BOX(page),
                   ogui_banner_new(3, "<b>PLC 5 holds an older trust list.</b> It is one change "
                                      "behind the GDS: push the trust list or wait for its next pull."));
    d->trust = ogui_trustview_new("GDS", "PLC 5");
    ogui_trust_list a, b;
    ogui_blob *pa[4], *pb[4];
    demo_certs_list(d->certs, FALSE, &a, pa);
    demo_certs_list(d->certs, TRUE, &b, pb);
    ogui_trustview_set(d->trust, &a, &b);
    for(int i = 0; i < 4; i++) {
        g_free(pa[i]);
        g_free(pb[i]);
    }
    gtk_box_append(GTK_BOX(page), d->trust);
    d->trustPage = page;
    return page;
}

/* ---- actions ---- */

static void on_confirmed(gboolean yes, const char *comment, gpointer data) {
    demo *d = data;
    if(yes) {
        OguiEvent e = {0};
        e.time = g_get_real_time();
        e.severity = 100;
        e.eventType = (char *)(uintptr_t)"AuditUpdateMethodEventType";
        e.sourceName = (char *)(uintptr_t)"urn:plant1:line2:plc4";
        char *m = g_strdup_printf("Certificate revoked%s%s", *comment ? ": " : "", comment);
        e.message = m;
        e.clientUserId = (char *)(uintptr_t)"dana";
        ogui_event_list_add(d->events, &e);
        g_free(m);
    }
}

static void act_revoke(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    ogui_confirm_spec spec = {
        .title = "Revoke the certificate of PLC 4?",
        .body = "PLC 4 can no longer connect with this certificate. Every application learns of it "
                "with its next trust list update. The application stays registered and can ask for a "
                "new certificate.",
        .confirm = "Revoke",
        .confirmIcon = "file-x",
        .cannotUndo = TRUE,
        .comment = OGUI_COMMENT_REQUIRED,
        .typeToConfirm = "PLC 4",
    };
    ogui_confirm(ogui_shell_window(d->shell), &spec, on_confirmed, d);
}

static void act_error(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    ogui_show_error(ogui_shell_window(d->shell), "Approve the request", 0x801F0000u);
}

static void act_view_cert(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    ogui_cert_dialog(ogui_shell_window(d->shell), "Certificate of PLC 1", d->certs->plc1);
}

static void act_compare(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    GtkNotebook *nb = ogui_shell_tabs(d->shell);
    int n = gtk_notebook_page_num(nb, d->trustPage ? d->trustPage : gtk_label_new(""));
    if(!d->trustPage || n < 0)
        n = ogui_shell_add_tab(d->shell, "git-compare", "Trust list: GDS and PLC 5", trust_page(d), TRUE);
    gtk_notebook_set_current_page(nb, n);
}

static void on_signed_in(gboolean ok, gpointer data) {
    demo *d = data;
    ogui_signin_status(d->session, d->stEndpoint, d->stSecurity, d->stUser);
    if(ok)
        ogui_shell_set_context(d->shell, ogui_session_server_name(d->session));
}

static gboolean ensure_session(demo *d) {
    if(d->session)
        return TRUE;
    GBytes *c = NULL, *k = NULL;
    GError *e = NULL;
    if(!ogui_pki_own("demo", &c, &k, &e)) {
        ogui_show_message(ogui_shell_window(d->shell), "No certificate for this program",
                          e ? e->message : "");
        g_clear_error(&e);
        return FALSE;
    }
    d->session = ogui_session_new(c, k);
    g_bytes_unref(c);
    g_bytes_unref(k);
    return TRUE;
}

static void act_connect(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    if(ensure_session(d))
        ogui_signin_dialog(ogui_shell_window(d->shell), d->session, "demo",
                           "Connect to an OpenGDS server", on_signed_in, d);
}

static void act_disconnect(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    if(d->session)
        ogui_session_disconnect(d->session);
    ogui_signin_status(d->session, d->stEndpoint, d->stSecurity, d->stUser);
}

static void act_quit(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    g_application_quit(G_APPLICATION(d->app));
}

static void act_about(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    demo *d = data;
    ogui_show_message(ogui_shell_window(d->shell), "OpenGDS frontends, shared base",
                      "A gallery of the parts the OpenGDS Manager, the UASM Manager and the "
                      "OpenGDS Auditor are built from. Sample data only. MPL 2.0.");
}

static gboolean tick_clock(gpointer data) {
    demo *d = data;
    GDateTime *now = g_date_time_new_now_local();
    char *t = g_date_time_format(now, "%d.%m.%Y %H:%M:%S");
    gtk_label_set_text(d->stTime, t);
    g_free(t);
    g_date_time_unref(now);
    return G_SOURCE_CONTINUE;
}

/* ---- screenshots and smoke ---- */

/* FALSE: the window waits for its next frame and has nothing to show yet.
 * The caller tries again at its next step. */
static gboolean snap(GtkWidget *w, const char *dir, const char *name) {
    int W = gtk_widget_get_width(w), H = gtk_widget_get_height(w);
    if(W <= 0 || H <= 0)
        return FALSE;
    GdkPaintable *p = gtk_widget_paintable_new(w);
    GtkSnapshot *s = gtk_snapshot_new();
    gdk_paintable_snapshot(p, s, W, H);
    GskRenderNode *node = gtk_snapshot_free_to_node(s);
    GskRenderer *r = gtk_native_get_renderer(gtk_widget_get_native(w));
    gboolean drawn = node && r;
    if(drawn) {
        graphene_rect_t rect = GRAPHENE_RECT_INIT(0, 0, (float)W, (float)H);
        GdkTexture *t = gsk_renderer_render_texture(r, node, &rect);
        char *path = g_build_filename(dir, name, NULL);
        if(!gdk_texture_save_to_png(t, path))
            g_printerr("ogui-demo: cannot write %s\n", path);
        else
            g_print("wrote %s\n", path);
        g_free(path);
        g_object_unref(t);
    }
    if(node)
        gsk_render_node_unref(node);
    g_object_unref(p);
    return drawn;
}

/* The picture of what the last step opened, if pictures are wanted. FALSE:
 * w is not there or not drawn yet, and this step comes again. */
static gboolean shot(demo *d, GtkWindow *w, const char *name) {
    if(!d->shotDir || (w && snap(GTK_WIDGET(w), d->shotDir, name))) {
        d->tries = 0;
        return TRUE;
    }
    if(++d->tries <= 60) {
        d->step--;
        return FALSE;
    }
    g_printerr("ogui-demo: no picture %s: the window is not drawn\n", name);
    d->tries = 0;
    d->rc = 1;
    return TRUE;
}

static GtkWindow *top_dialog(demo *d) {
    GListModel *l = gtk_window_get_toplevels();
    GtkWindow *main = ogui_shell_window(d->shell), *found = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(l); i++) {
        GtkWindow *w = g_list_model_get_item(l, i);
        if(w != main && gtk_widget_get_visible(GTK_WIDGET(w)) && gtk_window_get_transient_for(w) == main)
            found = w;
        g_object_unref(w);
    }
    return found;
}

static void close_dialogs(demo *d) {
    GtkWindow *w;
    while((w = top_dialog(d)))
        gtk_window_close(w);
}

static void on_trust_shot(gboolean trust, gpointer data) {
    (void)trust, (void)data;
}

/* The shell's shortcuts reach actions of this window: Ctrl+Q its Quit,
 * Ctrl+F the shell's Find, on while the search field is shown. If not, the
 * program exits with 1. */
static void check_shortcuts(demo *d) {
    GActionGroup *win = G_ACTION_GROUP(ogui_shell_window(d->shell));
    char **quit = gtk_application_get_actions_for_accel(d->app, "<Control>q");
    char **find = gtk_application_get_actions_for_accel(d->app, "<Control>f");
    gboolean ok = quit && g_strv_contains((const char *const *)quit, "app.quit") &&
                  g_action_group_has_action(G_ACTION_GROUP(d->app), "quit") && find &&
                  g_strv_contains((const char *const *)find, "win.find") &&
                  g_action_group_get_action_enabled(win, "find");
    g_strfreev(quit);
    g_strfreev(find);
    if(!ok) {
        g_printerr("ogui-demo: Ctrl+Q and Ctrl+F are not the keys of Quit and Find\n");
        d->rc = 1;
    }
}

static gboolean step(gpointer data) {
    demo *d = data;
    GtkWindow *main = ogui_shell_window(d->shell), *dlg = top_dialog(d);
    switch(d->step++) {
    case 0:
        check_shortcuts(d);
        ogui_table_select(d->apps, "urn:plant1:line1:plc1");
        ogui_nav_select(d->nav, "apps");
        return G_SOURCE_CONTINUE;
    case 1:
        if(!shot(d, main, "main.png"))
            return G_SOURCE_CONTINUE;
        act_view_cert(NULL, NULL, d);
        return G_SOURCE_CONTINUE;
    case 2:
        if(!shot(d, dlg, "certificate.png"))
            return G_SOURCE_CONTINUE;
        close_dialogs(d);
        act_compare(NULL, NULL, d);
        return G_SOURCE_CONTINUE;
    case 3:
        if(!shot(d, main, "trust.png"))
            return G_SOURCE_CONTINUE;
        act_revoke(NULL, NULL, d);
        return G_SOURCE_CONTINUE;
    case 4:
        if(!shot(d, dlg, "confirm.png"))
            return G_SOURCE_CONTINUE;
        close_dialogs(d);
        act_error(NULL, NULL, d);
        return G_SOURCE_CONTINUE;
    case 5:
        if(!shot(d, dlg, "error.png"))
            return G_SOURCE_CONTINUE;
        close_dialogs(d);
        act_connect(NULL, NULL, d);
        return G_SOURCE_CONTINUE;
    case 6:
        if(!shot(d, dlg, "signin.png"))
            return G_SOURCE_CONTINUE;
        close_dialogs(d);
        ogui_cert_trust_dialog(ogui_shell_window(d->shell), "opc.tcp://plc1:4840",
                               d->certs->plc1, on_trust_shot, d);
        return G_SOURCE_CONTINUE;
    case 7:
        if(!shot(d, dlg, "trust-server.png"))
            return G_SOURCE_CONTINUE;
        close_dialogs(d);
        return G_SOURCE_CONTINUE;
    default:
        g_application_quit(G_APPLICATION(d->app));
        return G_SOURCE_REMOVE;
    }
}

/* ---- window ---- */

static void add_actions(demo *d) {
    static const struct {
        const char *name;
        void (*f)(GSimpleAction *, GVariant *, gpointer);
        gboolean app;
    } acts[] = {
        {"connect", act_connect, TRUE}, {"disconnect", act_disconnect, TRUE}, {"quit", act_quit, TRUE},
        {"about", act_about, TRUE},     {"revoke", act_revoke, FALSE},        {"view-cert", act_view_cert, FALSE},
        {"compare", act_compare, FALSE}, {"error", act_error, FALSE},
    };
    GtkWindow *w = ogui_shell_window(d->shell);
    for(size_t i = 0; i < G_N_ELEMENTS(acts); i++) {
        GSimpleAction *a = g_simple_action_new(acts[i].name, NULL);
        g_signal_connect(a, "activate", G_CALLBACK(acts[i].f), d);
        g_action_map_add_action(acts[i].app ? G_ACTION_MAP(d->app) : G_ACTION_MAP(w), G_ACTION(a));
        g_object_unref(a);
    }
    /* a disabled tool shows greyed out, as in the drawings */
    static const char *const off[] = {"register", "edit", "unregister", "push"};
    for(size_t i = 0; i < G_N_ELEMENTS(off); i++) {
        GSimpleAction *a = g_simple_action_new(off[i], NULL);
        g_simple_action_set_enabled(a, i != 3);
        g_action_map_add_action(G_ACTION_MAP(w), G_ACTION(a));
        g_object_unref(a);
    }
}

static void activate(GtkApplication *app, gpointer data) {
    demo *d = data;
    d->certs = demo_certs_new();
    d->shell = ogui_shell_new(app, "OpenGDS Manager");
    ogui_shell_set_context(d->shell, "gds.plant1");
    add_actions(d);
    GMenu *server = g_menu_new();
    g_menu_append(server, "_Compare trust list…", "win.compare");
    GMenu *certs = g_menu_new();
    g_menu_append(certs, "_View certificate", "win.view-cert");
    g_menu_append(certs, "_Revoke…", "win.revoke");
    GMenu *tools = g_menu_new();
    g_menu_append(tools, "Show an _error", "win.error");
    ogui_shell_insert_menu(d->shell, "_Server", G_MENU_MODEL(server));
    ogui_shell_insert_menu(d->shell, "_Certificates", G_MENU_MODEL(certs));
    ogui_shell_insert_menu(d->shell, "_Tools", G_MENU_MODEL(tools));
    g_object_unref(server);
    g_object_unref(certs);
    g_object_unref(tools);

    ogui_shell_add_tool(d->shell, "plug", "Disconnect", "app.disconnect", NULL);
    ogui_shell_add_tool(d->shell, "refresh-cw", "Refresh", "win.refresh", NULL);
    ogui_shell_add_tool_separator(d->shell);
    ogui_shell_add_tool(d->shell, "plus", "Register", "win.register", NULL);
    ogui_shell_add_tool(d->shell, "pencil", "Edit", "win.edit", NULL);
    ogui_shell_add_tool(d->shell, "trash-2", "Unregister", "win.unregister", NULL);
    ogui_shell_add_tool_separator(d->shell);
    ogui_shell_add_tool(d->shell, "file-badge", "View certificate", "win.view-cert", NULL);
    ogui_shell_add_tool(d->shell, "file-x", "Revoke", "win.revoke", NULL);
    ogui_shell_add_tool(d->shell, "upload", "Push now", "win.push", NULL);
    ogui_shell_search(d->shell, "Find application");

    ogui_shell_set_navigation(d->shell, navigation(d));
    ogui_shell_add_tab(d->shell, "app-window", "Applications", applications(d), TRUE);
    GtkWidget *req = gtk_label_new("Certificate requests: built by the OpenGDS Manager thread.");
    ogui_add_class(req, "ogui-dim");
    ogui_shell_add_tab(d->shell, "inbox", "Certificate requests (2)", req, FALSE);
    ogui_shell_set_bottom(d->shell, events(d));
    d->props = ogui_props_new();
    ogui_shell_set_properties(d->shell, ogui_panel_new("Properties", d->props));

    d->stEndpoint = ogui_shell_add_status(d->shell, "plug-zap", FALSE);
    d->stSecurity = ogui_shell_add_status(d->shell, "lock", FALSE);
    d->stUser = ogui_shell_add_status(d->shell, "user", FALSE);
    gtk_label_set_text(d->stEndpoint, "opc.tcp://gds.plant1:4840");
    gtk_label_set_text(d->stSecurity, "SignAndEncrypt, Basic256Sha256");
    gtk_label_set_text(d->stUser, "dana (RegistrationAuthorityAdmin, CertificateAuthorityAdmin)");
    d->alarms2 = ogui_alarm_count_new(2);
    ogui_shell_add_status_widget(d->shell, d->alarms2, TRUE);
    ogui_alarm_count_set(d->alarms2, 1);
    d->stApps = ogui_shell_add_status(d->shell, NULL, TRUE);
    d->stReq = ogui_shell_add_status(d->shell, NULL, TRUE);
    d->stTime = ogui_shell_add_status(d->shell, NULL, TRUE);
    gtk_label_set_text(d->stApps, "38 applications");
    gtk_label_set_text(d->stReq, "2 requests waiting");
    tick_clock(d);
    g_timeout_add_seconds(1, tick_clock, d);
    gtk_window_present(ogui_shell_window(d->shell));
    if(d->shotDir || d->smoke)
        g_timeout_add(d->smoke ? 400 : 900, step, d);
}

/* ---- command line ---- */

/* --screenshot DIR, or the value in the same argument as --help shows it */
static const char screenshotEq[] = "--screenshot=";

/* The program's options, for GApplication's --help. main() takes them out
 * of the command line before GApplication reads it, so GApplication itself
 * finds only --version and what main() left: an option with a value too
 * many or too few. */
static const GOptionEntry options[] = {
    {"screenshot", 0, 0, G_OPTION_ARG_FILENAME, NULL,
     "Write a picture of every part into DIR, exit", "DIR"},
    {"smoke", 0, 0, G_OPTION_ARG_NONE, NULL, "Open every part once, exit", NULL},
    {"version", 0, 0, G_OPTION_ARG_NONE, NULL, "Print the program's name and version, exit", NULL},
    G_OPTION_ENTRY_NULL,
};

/* Before the display is opened: 0 or more ends the program with that status. */
static int on_local_options(GApplication *app, GVariantDict *found, gpointer data) {
    (void)app, (void)data;
    if(g_variant_dict_contains(found, "version")) {
        g_print("ogui-demo %s\n", OPENGDS_VERSION); /* the project's, from CMake */
        return 0;
    }
    for(const GOptionEntry *e = options; e->long_name; e++)
        if(g_variant_dict_contains(found, e->long_name)) {
            g_printerr("ogui-demo: --%s: wrong number of values (see --help)\n", e->long_name);
            return 1;
        }
    return -1;
}

int main(int argc, char **argv) {
    gds_no_prompt();
    demo d = {0};
    int keep = 1;
    for(int i = 1; i < argc; i++) {
        if(strcmp(argv[i], "--smoke") == 0)
            d.smoke = TRUE;
        else if(strcmp(argv[i], "--screenshot") == 0 && i + 1 < argc)
            d.shotDir = argv[++i];
        else if(strncmp(argv[i], screenshotEq, sizeof(screenshotEq) - 1) == 0)
            d.shotDir = argv[i] + sizeof(screenshotEq) - 1;
        else
            argv[keep++] = argv[i];
    }
    argc = keep;
    d.app = gtk_application_new("org.opengds.ui.Demo", G_APPLICATION_NON_UNIQUE);
    g_application_add_main_option_entries(G_APPLICATION(d.app), options);
    g_signal_connect(d.app, "handle-local-options", G_CALLBACK(on_local_options), NULL);
    g_signal_connect(d.app, "activate", G_CALLBACK(activate), &d);
    int rc = g_application_run(G_APPLICATION(d.app), argc, argv);
    rc = rc ? rc : d.rc;
    if(d.session) {
        ogui_shell_hide_all();
        if(!ogui_session_shutdown(d.session, END_MS)) {
            /* the worker still runs: no exit handler may run under it */
            g_settings_sync();
            (void)fflush(stdout);
            (void)fflush(stderr);
            _exit(rc);
        }
        g_object_unref(d.session);
    }
    g_object_unref(d.app);
    if(d.certs)
        demo_certs_free(d.certs);
    return rc;
}
