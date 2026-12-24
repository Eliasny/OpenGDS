/* OpenGDS Manager - the desktop program for one OpenGDS server
 * (docs/opengds-manager.md). The pages are the library in src/ui/gds,
 * the window and its parts the frontends' shared base (src/ui).
 *
 *   opengds-manager                       sign in with the dialog
 *   opengds-manager --connect URL --user NAME --password-file FILE
 *                   [--trust CA.der]... [--crl CA.crl]...
 *                                         sign in at once (tests, kiosks)
 *   --suppress-hostname-invalid
 *                      with --connect: connect also when the server's
 *                      certificate does not name the host of URL, and say so
 *                      (screenshots and test set-ups). The sign-in dialog has
 *                      no such way
 *   --lost             with --connect: wait until the server goes away, exit.
 *                      Like --smoke it checks the shortcuts, and that the
 *                      Connect/Disconnect tool and the File menu follow the
 *                      session (--smoke also disconnects and signs in again)
 *   --screenshot DIR   with --connect: write a picture of each page, exit
 *   --smoke            with --connect: open every page once, exit 0
 * Both print, for the tests, which buttons of each page work ("page apps:
 * app-register=1 ...") and at the end the status bar ("status: ...").
 *   --help, --version  the options, or "opengds-manager <version>"; neither
 *                      needs a display
 * A value may also be written --name=VALUE.
 * SPDX-License-Identifier: MPL-2.0 */
#include <gtk/gtk.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ogm.h"
#include "ogui.h"
#include "common/no_prompt.h"

#include "common/banned.h"

#define PROGRAM "manager"
#define END_MS 3000u /* how long the end waits for the session */

typedef struct {
    GtkApplication *app;
    OguiShell *shell;
    OguiSession *session;
    OgmManager *m;
    GtkLabel *clock;
    char *url, *user, *passwordFile, *shotDir;
    GPtrArray *trust, *crls;
    gboolean smoke, lost, suppressHost;
    int step, waits;
    int rc;
} prog;

static gboolean testing(const prog *p) {
    return p->shotDir || p->smoke || p->lost;
}

/* ---- sign-in ---- */

static void on_signed_in(gboolean ok, gpointer data) {
    prog *p = data;
    if(ok)
        ogm_manager_connected(p->m);
}

static void act_connect(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    prog *p = data;
    ogui_signin_dialog(ogui_shell_window(p->shell), p->session, PROGRAM, "Connect to an OpenGDS server",
                       on_signed_in, p);
}

static void act_disconnect(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    prog *p = data;
    ogui_session_disconnect(p->session);
    ogm_manager_disconnected(p->m);
}

static void act_quit(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    g_application_quit(G_APPLICATION(((prog *)data)->app));
}

static void act_about(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    prog *p = data;
    ogui_show_message(ogui_shell_window(p->shell), "OpenGDS Manager",
                      "The desktop program of OpenGDS, the open-source Global Discovery Server "
                      "(OPC 10000-12). Licensed under the Mozilla Public License 2.0.");
}

static void on_direct(OguiSession *s, guint32 status, gpointer data) {
    (void)s;
    prog *p = data;
    const char *names = ogui_session_host_names(p->session);
    /* with names and any other status the mismatch was let pass */
    const gboolean refused = status == UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID;
    if(names)
        g_printerr("opengds-manager: %sthe server's certificate does not name the host of %s (it "
                   "names: %s)%s\n", refused ? "" : "warning: ", p->url,
                   *names ? names : "no host",
                   refused ? "; use one of these names, have the certificate name this "
                             "address, or pass --suppress-hostname-invalid"
                           : "; let pass because of --suppress-hostname-invalid");
    if(status != 0) {
        char line[512];
        ogui_status_line(status, "Signing in", line, sizeof(line));
        g_printerr("opengds-manager: %s\n", line);
        if(testing(p)) {
            p->rc = 1;
            g_application_quit(G_APPLICATION(p->app));
        } else {
            ogui_show_error(ogui_shell_window(p->shell), "Signing in", status);
        }
        return;
    }
    ogm_manager_connected(p->m);
}

static GBytes *read_password(const char *path) {
    char *text = NULL;
    gsize len = 0;
    if(!g_file_get_contents(path, &text, &len, NULL))
        return NULL;
    while(len && (text[len - 1] == '\n' || text[len - 1] == '\r'))
        text[--len] = '\0';
    GBytes *b = g_bytes_new(text, len);
    memset(text, 0, len);
    g_free(text);
    return b;
}

static gboolean connect_direct(prog *p) {
    OguiConnectParams *cp = ogui_connect_params_new();
    cp->url = g_strdup(p->url);
    cp->kind = OGUI_SIGNIN_USERNAME;
    cp->user = g_strdup(p->user);
    cp->password = p->passwordFile ? read_password(p->passwordFile) : NULL;
    cp->events = TRUE;
    cp->suppressHostNameInvalid = p->suppressHost;
    GPtrArray *pinned = ogui_pki_trusted();
    for(guint i = 0; i < pinned->len; i++)
        g_ptr_array_add(cp->trust, g_bytes_ref(g_ptr_array_index(pinned, i)));
    g_ptr_array_unref(pinned);
    GPtrArray *issuers = ogui_pki_issuers();
    for(guint i = 0; i < issuers->len; i++)
        g_ptr_array_add(cp->issuers, g_bytes_ref(g_ptr_array_index(issuers, i)));
    g_ptr_array_unref(issuers);
    for(guint i = 0; i < p->trust->len; i++) {
        GError *e = NULL;
        GBytes *b = ogui_pki_load_der(g_ptr_array_index(p->trust, i), &e);
        if(!b) {
            g_printerr("opengds-manager: %s\n", e->message);
            g_error_free(e);
            ogui_connect_params_free(cp);
            return FALSE;
        }
        g_ptr_array_add(cp->trust, b);
    }
    for(guint i = 0; i < p->crls->len; i++) {
        GError *e = NULL;
        GBytes *b = ogui_pki_load_der(g_ptr_array_index(p->crls, i), &e);
        if(!b) {
            g_printerr("opengds-manager: %s\n", e->message);
            g_error_free(e);
            ogui_connect_params_free(cp);
            return FALSE;
        }
        g_ptr_array_add(cp->crls, b);
    }
    if(!cp->password) {
        g_printerr("opengds-manager: --password-file is needed with --connect\n");
        ogui_connect_params_free(cp);
        return FALSE;
    }
    ogui_session_connect(p->session, cp, on_direct, p);
    ogui_connect_params_free(cp);
    return TRUE;
}

/* ---- --smoke and --lost: shortcuts, and the session's tool ---- */

#define WIDGETS_MAX 100000u /* most widgets a walk of the window visits */

typedef gboolean (*widget_test)(GtkWidget *w);

static gboolean is_tool(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-tool");
}

static gboolean is_label(GtkWidget *w) {
    return GTK_IS_LABEL(w);
}

static gboolean is_statusbar(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-statusbar");
}

/* The widget after `w` under `root`, a parent before its children. */
static GtkWidget *widget_after(GtkWidget *root, GtkWidget *w) {
    GtkWidget *next = gtk_widget_get_first_child(w);
    while(!next && w && w != root) {
        next = gtk_widget_get_next_sibling(w);
        w = gtk_widget_get_parent(w);
    }
    return next;
}

/* The first widget in `root` that passes, parents before their children. */
static GtkWidget *first_widget(GtkWidget *root, widget_test test) {
    GtkWidget *w = root;
    for(guint n = 0; w && n < WIDGETS_MAX; n++, w = widget_after(root, w))
        if(test(w))
            return w;
    return NULL;
}

static gboolean action_on(prog *p, const char *name) {
    return g_action_group_get_action_enabled(G_ACTION_GROUP(p->app), name);
}

/* With a session the first tool reads Disconnect and File > Connect is
 * off; without one it reads Connect and File > Disconnect is off. */
static void check_session(prog *p, gboolean connected, const char *when) {
    GtkWidget *tool = first_widget(GTK_WIDGET(ogui_shell_window(p->shell)), is_tool);
    GtkWidget *face = tool ? first_widget(tool, is_label) : NULL;
    const char *label = face ? gtk_label_get_text(GTK_LABEL(face)) : "missing";
    const char *action = tool ? gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)) : NULL;
    gboolean canConnect = action_on(p, "connect"), canDisconnect = action_on(p, "disconnect");
    gboolean ok = tool && gtk_widget_is_sensitive(tool) &&
                  g_strcmp0(label, connected ? "Disconnect" : "Connect") == 0 &&
                  g_strcmp0(action, connected ? "app.disconnect" : "app.connect") == 0 &&
                  canConnect == !connected && canDisconnect == connected;
    g_print("%s: the first tool is %s (%s), File > Connect is %s, File > Disconnect is %s%s\n", when,
            label, action ? action : "no action", canConnect ? "on" : "off",
            canDisconnect ? "on" : "off", ok ? "" : " - WRONG");
    if(!ok)
        p->rc = 1;
}

/* Each standard shortcut is the key of an action this program has. */
static void check_shortcuts(prog *p) {
    static const struct {
        const char *key, *action;
        gboolean ofApp; /* app.NAME, else win.NAME */
    } keys[] = {{"<Control>q", "quit", TRUE}, {"F5", "refresh", FALSE}, {"<Control>f", "find", FALSE}};
    GActionGroup *app = G_ACTION_GROUP(p->app), *win = G_ACTION_GROUP(ogui_shell_window(p->shell));
    for(size_t i = 0; i < G_N_ELEMENTS(keys); i++) {
        char *name = g_strconcat(keys[i].ofApp ? "app." : "win.", keys[i].action, NULL);
        char **bound = gtk_application_get_actions_for_accel(p->app, keys[i].key);
        gboolean ok = bound && g_strv_contains((const char *const *)bound, name) &&
                      g_action_group_has_action(keys[i].ofApp ? app : win, keys[i].action);
        if(!ok) {
            g_printerr("opengds-manager: %s is not the key of %s\n", keys[i].key, name);
            p->rc = 1;
        }
        g_strfreev(bound);
        g_free(name);
    }
}

/* The sign-in and the lists, waited for at most 60 s: 1 when they are
 * there, 0 not yet, -1 given up (the program then quits with an error). */
static int lists_ready(prog *p) {
    if(ogm_manager_idle(p->m))
        return 1;
    if(++p->waits <= 120)
        return 0;
    g_printerr("opengds-manager: the lists did not load\n");
    p->rc = 1;
    g_application_quit(G_APPLICATION(p->app));
    return -1;
}

/* The end of a smoke run: File > Disconnect, then sign in again. */
static gboolean again_step(gpointer data) {
    prog *p = data;
    if(p->step == 0) {
        g_action_group_activate_action(G_ACTION_GROUP(p->app), "disconnect", NULL);
        check_session(p, FALSE, "after Disconnect");
        if(!connect_direct(p)) {
            p->rc = 2;
            g_application_quit(G_APPLICATION(p->app));
            return G_SOURCE_REMOVE;
        }
        p->step = 1;
        p->waits = 0;
        return G_SOURCE_CONTINUE;
    }
    int ready = lists_ready(p);
    if(ready == 0)
        return G_SOURCE_CONTINUE;
    if(ready > 0) {
        check_session(p, TRUE, "signed in again");
        g_application_quit(G_APPLICATION(p->app));
    }
    return G_SOURCE_REMOVE;
}

/* --lost: signed in, then nothing until the server goes away. */
static gboolean lost_step(gpointer data) {
    prog *p = data;
    if(p->step == 0) {
        int ready = lists_ready(p);
        if(ready > 0) {
            check_session(p, TRUE, "signed in");
            g_print("waiting for the connection to end\n");
            p->step = 1;
            p->waits = 0;
        }
        return ready < 0 ? G_SOURCE_REMOVE : G_SOURCE_CONTINUE;
    }
    if(++p->waits <= 120)
        return G_SOURCE_CONTINUE;
    g_printerr("opengds-manager: the connection did not end in 60 s\n");
    p->rc = 1;
    g_application_quit(G_APPLICATION(p->app));
    return G_SOURCE_REMOVE;
}

/* --lost: runs after the pages' own handler, which ogm_manager_new set. */
static void on_lost_seen(OguiSession *s, guint status, gpointer data) {
    (void)s, (void)status;
    prog *p = data;
    if(p->step == 0) {
        g_printerr("opengds-manager: the connection ended before the lists had loaded\n");
        p->rc = 1;
    }
    check_session(p, FALSE, "connection lost");
    g_application_quit(G_APPLICATION(p->app));
}

/* ---- pictures and smoke run ---- */

/* FALSE: the window waits for its next frame and has nothing to show yet.
 * The caller tries again at its next step. */
static gboolean snap(GtkWidget *w, const char *dir, const char *name) {
    int W = gtk_widget_get_width(w), H = gtk_widget_get_height(w);
    if(W <= 0 || H <= 0)
        return FALSE;
    GdkPaintable *pt = gtk_widget_paintable_new(w);
    GtkSnapshot *s = gtk_snapshot_new();
    gdk_paintable_snapshot(pt, s, W, H);
    GskRenderNode *node = gtk_snapshot_free_to_node(s);
    GskRenderer *r = gtk_native_get_renderer(gtk_widget_get_native(w));
    gboolean drawn = node && r;
    if(drawn) {
        graphene_rect_t rect = GRAPHENE_RECT_INIT(0, 0, (float)W, (float)H);
        GdkTexture *t = gsk_renderer_render_texture(r, node, &rect);
        char *path = g_build_filename(dir, name, NULL);
        if(!gdk_texture_save_to_png(t, path))
            g_printerr("opengds-manager: cannot write %s\n", path);
        else
            g_print("wrote %s\n", path);
        g_free(path);
        g_object_unref(t);
    }
    if(node)
        gsk_render_node_unref(node);
    g_object_unref(pt);
    return drawn;
}

/* Every item of the tree, with its picture (shot NULL: opened, but no
 * picture) and the actions of its buttons. The items below Applications
 * filter one page, so each is opened after another of them. */
static const struct {
    const char *nav, *shot, *actions;
} tour[] = {
    {"apps", "applications.png", "app-register app-edit app-unregister app-view-cert app-revoke"},
    {"apps.servers", NULL, NULL},
    {"apps.clients", NULL, NULL},
    {"apps.both", NULL, NULL},
    {"apps", NULL, NULL},
    {"apps.clients", NULL, NULL},
    {"requests", "certificate-request.png", "req-approve req-reject req-view req-goto-app"},
    {"groups.app", "trust-list.png", "tl-add-cert tl-add-crl tl-remove tl-view tl-export"},
    {"access.users", "users.png", "user-add user-password user-disable user-remove"},
    {"access.roles", "roles.png", NULL},
    {"audit", "audit-log.png", "audit-export audit-pause"},
};

/* "page apps: app-register=1 app-edit=0 ...": which buttons of the page
 * shown work, as the window has them now. For the tests. */
static void print_actions(prog *p, const char *nav, const char *actions) {
    GActionMap *map = G_ACTION_MAP(ogui_shell_window(p->shell));
    char **names = g_strsplit(actions, " ", -1);
    GString *s = g_string_new(NULL);
    for(char **n = names; *n; n++) {
        GAction *a = g_action_map_lookup_action(map, *n);
        if(a)
            g_string_append_printf(s, " %s=%d", *n, g_action_get_enabled(a) ? 1 : 0);
    }
    g_print("page %s:%s\n", nav, s->str);
    g_string_free(s, TRUE);
    g_strfreev(names);
}

/* "status: opc.tcp://... | SignAndEncrypt, ... | dana (SecurityAdmin) | ...":
 * the status bar as it reads. For the tests. */
static void print_status(prog *p) {
    GtkWidget *bar = first_widget(GTK_WIDGET(ogui_shell_window(p->shell)), is_statusbar);
    GPtrArray *texts = g_ptr_array_new();
    GtkWidget *w = bar;
    for(guint n = 0; w && n < WIDGETS_MAX; n++, w = widget_after(bar, w))
        if(is_label(w))
            g_ptr_array_add(texts, (gpointer)(uintptr_t)gtk_label_get_text(GTK_LABEL(w)));
    g_ptr_array_add(texts, NULL);
    char *line = g_strjoinv(" | ", (char **)texts->pdata);
    g_print("status: %s\n", line);
    g_free(line);
    g_ptr_array_free(texts, TRUE);
}

/* The page shown: its picture, with --screenshot, and its buttons. FALSE:
 * the window is not drawn yet, try again. */
static gboolean take_page(prog *p, int i) {
    GtkWidget *main = GTK_WIDGET(ogui_shell_window(p->shell));
    if(p->shotDir && tour[i].shot && !snap(main, p->shotDir, tour[i].shot)) {
        if(++p->waits <= 240)
            return FALSE;
        g_printerr("opengds-manager: no picture %s: the window is not drawn\n", tour[i].shot);
        p->rc = 1;
    }
    if(tour[i].actions)
        print_actions(p, tour[i].nav, tour[i].actions);
    return TRUE;
}

static gboolean tour_step(gpointer data) {
    prog *p = data;
    if(p->step == 0) {
        int ready = lists_ready(p);
        if(ready <= 0)
            return ready < 0 ? G_SOURCE_REMOVE : G_SOURCE_CONTINUE;
        if(p->smoke)
            check_session(p, TRUE, "signed in");
        p->step = 1;
    }
    /* odd steps open a page, even ones take its picture */
    int i = (p->step - 1) / 2;
    if(i >= (int)G_N_ELEMENTS(tour)) {
        print_status(p);
        if(p->smoke) {
            p->step = 0;
            g_timeout_add(500, again_step, p);
        } else {
            g_application_quit(G_APPLICATION(p->app));
        }
        return G_SOURCE_REMOVE;
    }
    if(p->step % 2 == 1) {
        p->waits = 0;
        if(!ogm_manager_open(p->m, tour[i].nav)) {
            g_printerr("opengds-manager: no page %s\n", tour[i].nav);
            p->rc = 1;
        } else if(g_strcmp0(ogui_nav_selected(ogm_manager_nav(p->m)), tour[i].nav) != 0) {
            g_printerr("opengds-manager: the tree does not mark %s\n", tour[i].nav);
            p->rc = 1;
        }
        const char *sel = g_getenv("OGM_SELECT_APP");
        if(i == 0 && sel)
            ogm_manager_select(p->m, sel);
    } else if((!ogm_manager_idle(p->m) && ++p->waits <= 240) || !take_page(p, i)) {
        return G_SOURCE_CONTINUE; /* the page is still reading, or not yet drawn */
    }
    p->step++;
    return G_SOURCE_CONTINUE;
}

/* ---- window ---- */

static gboolean tick_clock(gpointer data) {
    prog *p = data;
    GDateTime *now = g_date_time_new_now_local();
    char *t = g_date_time_format(now, "%d.%m.%Y %H:%M:%S");
    gtk_label_set_text(p->clock, t);
    g_free(t);
    g_date_time_unref(now);
    return G_SOURCE_CONTINUE;
}

static void add_menus(prog *p) {
    GMenu *server = g_menu_new();
    g_menu_append(server, "_Refresh", "win.refresh");
    g_menu_append(server, "_Applications", "win.open::apps");
    g_menu_append(server, "Certificate _requests", "win.open::requests");
    g_menu_append(server, "_Audit log", "win.open::audit");
    GMenu *certs = g_menu_new();
    g_menu_append(certs, "_Register application…", "win.app-register");
    g_menu_append(certs, "_View certificate", "win.app-view-cert");
    g_menu_append(certs, "Re_voke…", "win.app-revoke");
    g_menu_append(certs, "_Trust list", "win.open::groups.app");
    GMenu *tools = g_menu_new();
    g_menu_append(tools, "_Users", "win.open::access.users");
    g_menu_append(tools, "R_oles", "win.open::access.roles");
    ogui_shell_insert_menu(p->shell, "_Server", G_MENU_MODEL(server));
    ogui_shell_insert_menu(p->shell, "_Certificates", G_MENU_MODEL(certs));
    ogui_shell_insert_menu(p->shell, "_Tools", G_MENU_MODEL(tools));
    g_object_unref(server);
    g_object_unref(certs);
    g_object_unref(tools);
}

static void act_open(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a;
    prog *p = data;
    (void)ogm_manager_open(p->m, g_variant_get_string(v, NULL));
}

static void add_actions(prog *p) {
    static const struct {
        const char *name;
        void (*f)(GSimpleAction *, GVariant *, gpointer);
    } acts[] = {{"connect", act_connect}, {"disconnect", act_disconnect},
                {"quit", act_quit},       {"about", act_about}};
    for(size_t i = 0; i < G_N_ELEMENTS(acts); i++) {
        GSimpleAction *a = g_simple_action_new(acts[i].name, NULL);
        g_signal_connect(a, "activate", G_CALLBACK(acts[i].f), p);
        g_action_map_add_action(G_ACTION_MAP(p->app), G_ACTION(a));
        g_object_unref(a);
    }
    GSimpleAction *open = g_simple_action_new("open", G_VARIANT_TYPE_STRING);
    g_signal_connect(open, "activate", G_CALLBACK(act_open), p);
    g_action_map_add_action(G_ACTION_MAP(ogui_shell_window(p->shell)), G_ACTION(open));
    g_object_unref(open);
}

static void activate(GtkApplication *app, gpointer data) {
    prog *p = data;
    if(p->shell) {
        gtk_window_present(ogui_shell_window(p->shell));
        return;
    }
    GBytes *cert = NULL, *key = NULL;
    GError *e = NULL;
    if(!ogui_pki_own(PROGRAM, &cert, &key, &e)) {
        g_printerr("opengds-manager: the program's certificate: %s\n", e->message);
        g_error_free(e);
        p->rc = 1;
        return;
    }
    p->session = ogui_session_new(cert, key);
    g_bytes_unref(cert);
    g_bytes_unref(key);
    p->shell = ogui_shell_new(app, "OpenGDS Manager");
    add_actions(p);
    add_menus(p);
    p->m = ogm_manager_new(app, p->shell, p->session);
    p->clock = ogui_shell_add_status(p->shell, NULL, TRUE);
    tick_clock(p);
    g_timeout_add_seconds(1, tick_clock, p);
    gtk_window_set_default_size(ogui_shell_window(p->shell), 1440, 900);
    gtk_window_present(ogui_shell_window(p->shell));
    if(p->smoke || p->lost) {
        check_shortcuts(p);
        check_session(p, FALSE, "at start");
    }
    if(p->url) {
        if(!connect_direct(p)) {
            p->rc = 2;
            g_application_quit(G_APPLICATION(app));
            return;
        }
        if(p->lost) {
            g_signal_connect_after(p->session, "connection-lost", G_CALLBACK(on_lost_seen), p);
            g_timeout_add(500, lost_step, p);
        } else if(testing(p)) {
            g_timeout_add(500, tour_step, p);
        }
    } else {
        act_connect(NULL, NULL, p);
    }
}

/* ---- command line ---- */

/* Is argv[*i] the option `name` with its value, written "--name VALUE" or
 * "--name=VALUE" (as --help shows it)? If so, *value is the value. */
static gboolean option_value(int argc, char **argv, int *i, const char *name, char **value) {
    char *a = argv[*i];
    size_t n = strlen(name);
    if(strncmp(a, name, n) != 0)
        return FALSE;
    if(a[n] == '=')
        *value = a + n + 1;
    else if(a[n] == '\0' && *i + 1 < argc)
        *value = argv[++*i];
    else
        return FALSE;
    return TRUE;
}

/* The program's options, for GApplication's --help. main() takes them out
 * of the command line before GApplication reads it, so GApplication itself
 * finds only --version and what main() left: an option with a value too
 * many or too few. */
static const GOptionEntry options[] = {
    {"connect", 0, 0, G_OPTION_ARG_STRING, NULL, "Sign in to the server at URL at once", "URL"},
    {"user", 0, 0, G_OPTION_ARG_STRING, NULL, "With --connect: the user to sign in as", "NAME"},
    {"password-file", 0, 0, G_OPTION_ARG_FILENAME, NULL,
     "With --connect: the file with the user's password", "FILE"},
    {"trust", 0, 0, G_OPTION_ARG_FILENAME_ARRAY, NULL,
     "With --connect: a certificate to trust (repeatable)", "CA.der"},
    {"crl", 0, 0, G_OPTION_ARG_FILENAME_ARRAY, NULL,
     "With --connect: a revocation list (repeatable)", "CA.crl"},
    {"screenshot", 0, 0, G_OPTION_ARG_FILENAME, NULL,
     "With --connect: write a picture of each page, exit", "DIR"},
    {"smoke", 0, 0, G_OPTION_ARG_NONE, NULL, "With --connect: open every page once, exit", NULL},
    {"lost", 0, 0, G_OPTION_ARG_NONE, NULL,
     "With --connect: wait until the server goes away, exit", NULL},
    {"suppress-hostname-invalid", 0, 0, G_OPTION_ARG_NONE, NULL,
     "With --connect: accept a server certificate that does not name the host of URL", NULL},
    {"version", 0, 0, G_OPTION_ARG_NONE, NULL, "Print the program's name and version, exit", NULL},
    G_OPTION_ENTRY_NULL,
};

/* Before the display is opened: 0 or more ends the program with that status. */
static int on_local_options(GApplication *app, GVariantDict *found, gpointer data) {
    (void)app, (void)data;
    if(g_variant_dict_contains(found, "version")) {
        g_print("opengds-manager %s\n", OPENGDS_VERSION); /* the project's, from CMake */
        return 0;
    }
    for(const GOptionEntry *e = options; e->long_name; e++)
        if(g_variant_dict_contains(found, e->long_name)) {
            g_printerr("opengds-manager: --%s: wrong number of values (see --help)\n", e->long_name);
            return 1;
        }
    return -1;
}

int main(int argc, char **argv) {
    gds_no_prompt();
    prog p = {0};
    p.trust = g_ptr_array_new();
    p.crls = g_ptr_array_new();
    int keep = 1;
    for(int i = 1; i < argc; i++) {
        char *v = NULL;
        if(strcmp(argv[i], "--smoke") == 0)
            p.smoke = TRUE;
        else if(strcmp(argv[i], "--lost") == 0)
            p.lost = TRUE;
        else if(strcmp(argv[i], "--suppress-hostname-invalid") == 0)
            p.suppressHost = TRUE;
        else if(option_value(argc, argv, &i, "--screenshot", &v))
            p.shotDir = v;
        else if(option_value(argc, argv, &i, "--connect", &v))
            p.url = v;
        else if(option_value(argc, argv, &i, "--user", &v))
            p.user = v;
        else if(option_value(argc, argv, &i, "--password-file", &v))
            p.passwordFile = v;
        else if(option_value(argc, argv, &i, "--trust", &v))
            g_ptr_array_add(p.trust, v);
        else if(option_value(argc, argv, &i, "--crl", &v))
            g_ptr_array_add(p.crls, v);
        else
            argv[keep++] = argv[i];
    }
    argc = keep;
    if(testing(&p) && !p.url) {
        g_printerr("opengds-manager: --screenshot, --smoke and --lost need --connect\n");
        return 2;
    }
    p.app = gtk_application_new("org.opengds.Manager", G_APPLICATION_NON_UNIQUE);
    g_application_add_main_option_entries(G_APPLICATION(p.app), options);
    g_signal_connect(p.app, "handle-local-options", G_CALLBACK(on_local_options), NULL);
    g_signal_connect(p.app, "activate", G_CALLBACK(activate), &p);
    int rc = g_application_run(G_APPLICATION(p.app), argc, argv);
    rc = rc ? rc : p.rc;
    if(p.session) {
        ogui_shell_hide_all();
        if(!ogui_session_shutdown(p.session, END_MS)) {
            /* the worker still runs: no exit handler may run under it */
            g_settings_sync();
            (void)fflush(stdout);
            (void)fflush(stderr);
            _exit(rc);
        }
        g_object_unref(p.session);
    }
    g_object_unref(p.app);
    g_ptr_array_unref(p.trust);
    g_ptr_array_unref(p.crls);
    return rc;
}
