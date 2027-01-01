/* OpenGDS frontends' shared base: the window's keyboard shortcuts and its
 * tools (docs/ui-base.md, "Keyboard shortcuts"), on a display.
 *
 * Without arguments, what ogui_shell_new sets up:
 *   1. Ctrl+Q, Ctrl+F and F5 are the application's keys of app.quit,
 *      win.find and win.refresh; a key the program set before is kept
 *   2. Ctrl+C is no application accelerator, which GTK would handle before
 *      a text field sees the key: it is a shortcut of the window for
 *      win.copy, handled after the widgets, and the Edit menu shows it
 *   3. win.find is the shell's: off until the search field is shown, then
 *      it puts the cursor there and selects nothing; a program's own
 *      win.find takes its place
 *   4. ogui_shell_set_tool changes a tool in place, and the tool is greyed
 *      out with its new action
 *   5. the first tool of the OpenGDS Manager's pages (ogm.h): in a window
 *      of their own it is Connect without a session, with app.connect on
 *      and app.disconnect off; an embedder's app.connect, app.disconnect
 *      and win.refresh stay as it sets them, and the first tool is its
 *      Disconnect (run_manager.sh checks the first case with a session)
 *   6. the Manager's trust list: the ways a certificate goes in, by whether
 *      it is a CA and by what the session may call, and the files it takes
 *   7. the PasswordLength values a form names
 *   8. what is said after a change of the trust list
 *   9. a file that cannot be written is said so (ogui_save_bytes)
 *  10. the event list is in time order, whatever order the events come in
 *  11. the application's status when its certificates are not given
 *  12. a dialog fits the screen, whatever its names, and ends at its buttons
 *  13. the Window menu is there only with app.new-window, and product menus
 *      go before it, or before Help
 *
 * With --keys the window waits for real key presses, which
 * run_ogui_keys.sh sends with xdotool. The program has a win.copy, a
 * win.refresh and an app.quit of its own, and checks after each step (F12):
 *   1. Ctrl+C in an entry copies the entry's selection, not win.copy
 *   2. Ctrl+C in a property's value (a selectable label) copies its
 *      selection
 *   3. Ctrl+C on a table row runs win.copy
 *   4. typing, Ctrl+F, typing, Ctrl+F again, typing: no character is lost
 *      and none is replaced
 *   5. F5 and Ctrl+Q reach win.refresh and app.quit from a text field
 *   6. in a dialog (ogui_confirm) F5, Ctrl+F and Ctrl+Q do nothing, what is
 *      typed stays, and Ctrl+C copies the dialog's own text
 *   7. to 12. Escape closes a message, a confirmation, the certificate
 *      viewer, the question about a server, a form and the sign-in dialog
 *  13. Tab leaves the Discovery URLs of the Register form
 *  14. closing a tab in the background leaves the page shown as it was
 * Usage: test_ogui_shell [--keys]
 * SPDX-License-Identifier: MPL-2.0 */
#include <gtk/gtk.h>
#include <glib/gstdio.h>

#include <openssl/pem.h>
#include <openssl/x509.h>

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogm.h"
#include "ogm_data.h"
#include "ogm_internal.h"
#include "ogui_alarm.h"
#include "ogui_certview.h"
#include "ogui_dialog.h"
#include "ogui_pki.h"
#include "ogui_props.h"
#include "ogui_certview.h"
#include "ogui_shell.h"
#include "ogui_signin.h"
#include "ogui_table.h"
#include "ui_certs.h"

#include "common/banned.h"

#define PRODUCT "Shortcut test"
#define WIDGETS_MAX 100000u

/* ---- helpers ---- */

static gboolean key_is(GtkApplication *app, const char *accel, const char *action) {
    char **bound = gtk_application_get_actions_for_accel(app, accel);
    gboolean found = bound && g_strv_contains((const char *const *)bound, action);
    g_strfreev(bound);
    return found;
}

static gboolean stop_loop(gpointer loop) {
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

static void run_for(guint ms) {
    GMainLoop *loop = g_main_loop_new(NULL, FALSE);
    g_timeout_add(ms, stop_loop, loop);
    g_main_loop_run(loop);
    g_main_loop_unref(loop);
}

typedef gboolean (*widget_test)(GtkWidget *w);

static gboolean is_label(GtkWidget *w) {
    return GTK_IS_LABEL(w);
}

static gboolean is_entry(GtkWidget *w) {
    return GTK_IS_ENTRY(w);
}

/* The first widget in `root` that passes, parents before their children. */
static GtkWidget *first_widget(GtkWidget *root, widget_test test) {
    GtkWidget *w = root;
    for(guint n = 0; w && n < WIDGETS_MAX; n++) {
        if(test(w))
            return w;
        GtkWidget *next = gtk_widget_get_first_child(w);
        while(!next && w != root) {
            next = gtk_widget_get_next_sibling(w);
            w = gtk_widget_get_parent(w);
        }
        w = next;
    }
    return NULL;
}

static gboolean focus_in(GtkWindow *win, GtkWidget *w) {
    GtkWidget *f = gtk_window_get_focus(win);
    return f && (f == w || gtk_widget_is_ancestor(f, w));
}

static int counted, clicked;

static void count(GSimpleAction *a, GVariant *v, gpointer n) {
    (void)a, (void)v;
    (*(int *)n)++;
}

static GSimpleAction *add_counter(GActionMap *map, const char *name, int *n) {
    GSimpleAction *a = g_simple_action_new(name, NULL);
    g_signal_connect(a, "activate", G_CALLBACK(count), n);
    g_action_map_add_action(map, G_ACTION(a));
    g_object_unref(a); /* the map keeps it */
    return a;
}

/* ---- 1. the application's keys ---- */

static void test_accels(GtkApplication *app, OguiShell **first, OguiShell **second) {
    printf("=== 1. the application's keys\n");
    /* a key of the program's own, set before its window is made */
    const char *const own[] = {"<Control>r", NULL};
    const char *const none[] = {NULL};
    gtk_application_set_accels_for_action(app, "win.refresh", own);
    *first = ogui_shell_new(app, PRODUCT);
    CHECK(key_is(app, "<Control>q", "app.quit"));
    CHECK(key_is(app, "<Control>f", "win.find"));
    CHECK(key_is(app, "<Control>r", "win.refresh") && !key_is(app, "F5", "win.refresh"));
    /* without one, a window gives Refresh the standard key */
    gtk_application_set_accels_for_action(app, "win.refresh", none);
    *second = ogui_shell_new(app, PRODUCT);
    CHECK(key_is(app, "F5", "win.refresh") && !key_is(app, "<Control>r", "win.refresh"));
    CHECK(key_is(app, "<Control>q", "app.quit") && key_is(app, "<Control>f", "win.find"));
}

/* ---- 2. Copy ---- */

typedef struct {
    guint n;                   /* shortcuts of the window with the key */
    GtkPropagationPhase phase; /* of the last one found */
    GtkShortcutScope scope;
    GtkShortcutAction *action; /* borrowed from the window */
} found_key;

static void find_in_controller(GtkEventController *c, GtkShortcutTrigger *want, found_key *f) {
    GListModel *shortcuts = G_LIST_MODEL(c);
    for(guint i = 0; i < g_list_model_get_n_items(shortcuts); i++) {
        GObject *o = g_list_model_get_item(shortcuts, i);
        if(GTK_IS_SHORTCUT(o) &&
           gtk_shortcut_trigger_equal(gtk_shortcut_get_trigger(GTK_SHORTCUT(o)), want)) {
            f->n++;
            f->phase = gtk_event_controller_get_propagation_phase(c);
            f->scope = gtk_shortcut_controller_get_scope(GTK_SHORTCUT_CONTROLLER(c));
            f->action = gtk_shortcut_get_action(GTK_SHORTCUT(o));
        }
        g_object_unref(o);
    }
}

/* Every shortcut for `accel` among the window's controllers; the
 * application's accelerators are among them. */
static found_key window_key(GtkWindow *win, const char *accel) {
    found_key f = {0, GTK_PHASE_NONE, GTK_SHORTCUT_SCOPE_LOCAL, NULL};
    GtkShortcutTrigger *want = gtk_shortcut_trigger_parse_string(accel);
    GListModel *controllers = gtk_widget_observe_controllers(GTK_WIDGET(win));
    for(guint i = 0; want && i < g_list_model_get_n_items(controllers); i++) {
        GtkEventController *c = g_list_model_get_item(controllers, i);
        if(GTK_IS_SHORTCUT_CONTROLLER(c))
            find_in_controller(c, want, &f);
        g_object_unref(c);
    }
    g_object_unref(controllers);
    g_clear_object(&want);
    return f;
}

static char *section_accel(GMenuModel *section, const char *action) {
    char *accel = NULL;
    for(int i = 0; !accel && i < g_menu_model_get_n_items(section); i++) {
        char *a = NULL;
        if(g_menu_model_get_item_attribute(section, i, G_MENU_ATTRIBUTE_ACTION, "s", &a) &&
           strcmp(a, action) == 0 &&
           !g_menu_model_get_item_attribute(section, i, "accel", "s", &accel))
            accel = g_strdup("");
        g_free(a);
    }
    return accel;
}

/* The key the menu bar shows for `action` by itself: NULL if no item has
 * the action, "" if its item has no key of its own. */
static char *menu_accel(GMenuModel *bar, const char *action) {
    char *accel = NULL;
    for(int i = 0; !accel && i < g_menu_model_get_n_items(bar); i++) {
        GMenuModel *menu = g_menu_model_get_item_link(bar, i, G_MENU_LINK_SUBMENU);
        for(int k = 0; menu && !accel && k < g_menu_model_get_n_items(menu); k++) {
            GMenuModel *section = g_menu_model_get_item_link(menu, k, G_MENU_LINK_SECTION);
            if(section)
                accel = section_accel(section, action);
            g_clear_object(&section);
        }
        g_clear_object(&menu);
    }
    return accel;
}

static void test_copy(GtkApplication *app, OguiShell *s) {
    printf("=== 2. Copy\n");
    GtkWindow *win = ogui_shell_window(s);
    char **bound = gtk_application_get_actions_for_accel(app, "<Control>c");
    CHECK(bound && g_strv_length(bound) == 0);
    g_strfreev(bound);
    found_key f = window_key(win, "<Control>c");
    CHECK_EQ_INT(f.n, 1);
    CHECK(f.phase == GTK_PHASE_BUBBLE && f.scope == GTK_SHORTCUT_SCOPE_LOCAL);
    CHECK(f.action && GTK_IS_NAMED_ACTION(f.action) &&
          strcmp(gtk_named_action_get_action_name(GTK_NAMED_ACTION(f.action)), "win.copy") == 0);
    /* an accelerator is handled on the way down to the widget with the focus */
    found_key q = window_key(win, "<Control>q");
    CHECK(q.n >= 1 && q.phase == GTK_PHASE_CAPTURE);

    char *shown = menu_accel(G_MENU_MODEL(ogui_shell_menu(s)), "win.copy");
    CHECK(shown && strcmp(shown, "<Control>c") == 0);
    g_free(shown);
    /* the others need no key of their own in the menu: GTK shows the accelerator */
    shown = menu_accel(G_MENU_MODEL(ogui_shell_menu(s)), "win.find");
    CHECK(shown && !*shown);
    g_free(shown);

    /* no program action: the key is left alone; with one, it runs */
    CHECK(f.action && !gtk_shortcut_action_activate(f.action, 0, GTK_WIDGET(win), NULL));
    counted = 0;
    add_counter(G_ACTION_MAP(win), "copy", &counted);
    CHECK(f.action && gtk_shortcut_action_activate(f.action, 0, GTK_WIDGET(win), NULL));
    CHECK_EQ_INT(counted, 1);
}

/* ---- 3. Find ---- */

static void test_find(OguiShell *s) {
    printf("=== 3. Find\n");
    GtkWindow *win = ogui_shell_window(s);
    GActionGroup *actions = G_ACTION_GROUP(win);
    CHECK(g_action_group_has_action(actions, "find"));
    CHECK(!g_action_group_get_action_enabled(actions, "find"));
    GtkWidget *search = GTK_WIDGET(ogui_shell_search(s, "Find thing"));
    CHECK(g_action_group_get_action_enabled(actions, "find"));

    GtkWidget *entry = gtk_entry_new();
    ogui_shell_add_tab(s, NULL, "Text", entry, FALSE);
    gtk_window_present(win);
    run_for(300);
    gtk_widget_grab_focus(entry);
    CHECK(focus_in(win, entry));
    gtk_editable_set_text(GTK_EDITABLE(search), "abc");
    g_action_group_activate_action(actions, "find", NULL);
    CHECK(focus_in(win, search));
    /* what is typed there stays and is not selected: the next key adds to it */
    CHECK(strcmp(gtk_editable_get_text(GTK_EDITABLE(search)), "abc") == 0);
    CHECK(!gtk_editable_get_selection_bounds(GTK_EDITABLE(search), NULL, NULL));
    g_action_group_activate_action(actions, "find", NULL); /* again, from the field itself */
    CHECK(focus_in(win, search));
    CHECK(!gtk_editable_get_selection_bounds(GTK_EDITABLE(search), NULL, NULL));

    gtk_widget_set_visible(search, FALSE);
    CHECK(!g_action_group_get_action_enabled(actions, "find"));
    gtk_widget_set_visible(search, TRUE);
    CHECK(g_action_group_get_action_enabled(actions, "find"));

    /* a program's own Find takes the shell's place, and the shell lets it be */
    counted = 0;
    add_counter(G_ACTION_MAP(win), "find", &counted);
    g_action_group_activate_action(actions, "find", NULL);
    CHECK_EQ_INT(counted, 1);
    gtk_widget_set_visible(search, FALSE);
    CHECK(g_action_group_get_action_enabled(actions, "find"));
    gtk_widget_set_visible(search, TRUE);
}

/* ---- 4. a tool that follows a state ---- */

static const char *tool_label(GtkWidget *tool) {
    GtkWidget *l = first_widget(tool, is_label);
    return l ? gtk_label_get_text(GTK_LABEL(l)) : "";
}

static void test_tool(GtkApplication *app, OguiShell *s) {
    printf("=== 4. a tool that follows a state\n");
    clicked = 0;
    GSimpleAction *connect = add_counter(G_ACTION_MAP(app), "connect", &clicked);
    add_counter(G_ACTION_MAP(app), "disconnect", &clicked);
    g_simple_action_set_enabled(connect, FALSE);
    GtkWidget *tool = ogui_shell_add_tool(s, "plug", "Disconnect", "app.disconnect", "Close the session");
    CHECK(strcmp(tool_label(tool), "Disconnect") == 0 && gtk_widget_is_sensitive(tool));

    ogui_shell_set_tool(tool, "plug-zap", "Connect", "app.connect", "Sign in to a server");
    CHECK(strcmp(tool_label(tool), "Connect") == 0);
    CHECK(g_strcmp0(gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)), "app.connect") == 0);
    CHECK(g_strcmp0(gtk_widget_get_tooltip_text(tool), "Sign in to a server") == 0);
    CHECK(!gtk_widget_is_sensitive(tool)); /* app.connect is off */
    g_simple_action_set_enabled(connect, TRUE);
    CHECK(gtk_widget_is_sensitive(tool));
    g_signal_emit_by_name(tool, "clicked");
    CHECK_EQ_INT(clicked, 1);

    /* without an action the tool is the program's to handle, and not greyed out */
    g_simple_action_set_enabled(connect, FALSE);
    CHECK(!gtk_widget_is_sensitive(tool));
    ogui_shell_set_tool(tool, NULL, "Plain", NULL, NULL);
    CHECK(strcmp(tool_label(tool), "Plain") == 0 && gtk_widget_is_sensitive(tool));
    CHECK(!gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)) && !gtk_widget_get_tooltip_text(tool));
}

/* ---- 5. the first tool of the Manager's pages ---- */

static gboolean is_tool(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-tool");
}

static gboolean first_tool_is(OguiShell *s, const char *label, const char *action) {
    GtkWidget *tool = first_widget(GTK_WIDGET(ogui_shell_window(s)), is_tool);
    return tool && gtk_widget_is_sensitive(tool) && strcmp(tool_label(tool), label) == 0 &&
           g_strcmp0(gtk_actionable_get_action_name(GTK_ACTIONABLE(tool)), action) == 0;
}

/* 11: why there is no certificate to tell of. */
static void app_status(OgmManager *m) {
    static const struct {
        UA_StatusCode why;
        const char *text;
    } t[] = {{UA_STATUSCODE_BADUSERACCESSDENIED, "Certificate not shown"},
             {UA_STATUSCODE_BADTIMEOUT, "Certificate not readable"},
             {UA_STATUSCODE_GOOD, "No certificate"}};
    for(size_t i = 0; i < G_N_ELEMENTS(t); i++) {
        ogm_app a = {.certs = g_ptr_array_new(), .certsStatus = t[i].why};
        ogui_cert_info ci;
        gboolean has = TRUE;
        char status[64] = "";
        int priority = 1;
        ogm_app_status(m, &a, &ci, &has, status, sizeof(status), &priority);
        if(!CHECK(strcmp(status, t[i].text) == 0))
            printf("the status is \"%s\", not \"%s\"\n", status, t[i].text);
        g_ptr_array_unref(a.certs);
    }
}

static void test_pages(GtkApplication *app) {
    printf("=== 5. the first tool of the Manager's pages\n");
    GBytes *none = g_bytes_new(NULL, 0); /* no certificate: nothing connects here */
    OguiSession *session = ogui_session_new(none, none);
    g_bytes_unref(none);
    GAction *connect = G_ACTION(add_counter(G_ACTION_MAP(app), "connect", &clicked));
    GAction *disconnect = G_ACTION(add_counter(G_ACTION_MAP(app), "disconnect", &clicked));

    OguiShell *own = ogui_shell_new(app, PRODUCT);
    OgmManager *m = ogm_manager_new(app, own, session);
    CHECK(first_tool_is(own, "Connect", "app.connect"));
    CHECK(g_action_get_enabled(connect) && !g_action_get_enabled(disconnect));
    app_status(m);
    CHECK(ogm_manager_open(m, "audit")); /* every page starts with the same tool */
    CHECK(first_tool_is(own, "Connect", "app.connect"));
    gtk_window_destroy(ogui_shell_window(own));

    /* an embedder that keeps its three actions on, whatever the session does */
    g_simple_action_set_enabled(G_SIMPLE_ACTION(disconnect), TRUE);
    OguiShell *other = ogui_shell_new(app, PRODUCT);
    GAction *refresh =
        G_ACTION(add_counter(G_ACTION_MAP(ogui_shell_window(other)), "refresh", &clicked));
    GtkWidget *nav = ogui_nav_new(), *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    OgmFrame frame = {.props = ogui_props_new(),
                      .propsPanel = ogui_panel_new("Properties", box),
                      .propsFooter = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8)};
    gtk_box_append(GTK_BOX(box), frame.props);
    gtk_box_append(GTK_BOX(box), frame.propsFooter);
    ogui_shell_set_navigation(other, ogui_panel_new("Plant", nav));
    ogui_shell_set_properties(other, frame.propsPanel);
    OgmManager *e = ogm_manager_embed(app, other, session, nav, &frame);
    CHECK(ogm_manager_open(e, "apps"));
    CHECK(first_tool_is(other, "Disconnect", "app.disconnect"));
    ogm_manager_disconnected(e);
    CHECK(first_tool_is(other, "Disconnect", "app.disconnect"));
    CHECK(g_action_get_enabled(connect) && g_action_get_enabled(disconnect) &&
          g_action_get_enabled(refresh));
    gtk_window_destroy(ogui_shell_window(other));
    g_object_unref(session);
}

/* ---- 6. the trust list's choices and files ---- */

static void choices(gboolean isCa, guint32 may, const char *first, const char *second,
                    ogm_tl_op op) {
    ogm_tl_choice c[2];
    memset(c, 0, sizeof(c));
    guint n = ogm_tl_add_choices(isCa, may, c);
    guint want = second ? 2 : first ? 1 : 0;
    if(!CHECK_EQ_INT(n, want))
        return;
    const char *const labels[2] = {first, second};
    for(guint i = 0; i < n; i++) {
        CHECK(strcmp(c[i].label, labels[i]) == 0);
        CHECK_EQ_INT(c[i].op, op);
        CHECK_EQ_INT(c[i].trusted, strcmp(labels[i], "Add as trusted") == 0);
    }
}

static void test_choices(void) {
    printf("=== 6. the ways a certificate goes in\n");
    const guint32 add = OGM_MAY_TL_ADD, write = OGM_MAY_TL_UPDATE;
    /* AddCertificate takes no CA and no issuer (OPC 10000-12 §7.8.2.6) */
    choices(FALSE, add, "Add as trusted", NULL, OGM_TL_ADD_CERT);
    choices(FALSE, add | write, "Add as trusted", NULL, OGM_TL_ADD_CERT);
    choices(FALSE, write, NULL, NULL, OGM_TL_ADD_CERT);
    choices(FALSE, 0, NULL, NULL, OGM_TL_ADD_CERT);
    choices(TRUE, write, "Add as issuer only", "Add as trusted", OGM_TL_ADD_CA);
    choices(TRUE, add | write, "Add as issuer only", "Add as trusted", OGM_TL_ADD_CA);
    choices(TRUE, add, NULL, NULL, OGM_TL_ADD_CA);
    choices(TRUE, 0, NULL, NULL, OGM_TL_ADD_CA);
}

/* A self-signed certificate as DER, its one extension `extra` bytes long. */
static GByteArray *big_cert(EVP_PKEY *key, int extra) {
    X509 *x = X509_new();
    CHECK(x && X509_set_version(x, 2) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(x), 1) == 1);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(x), 0) && X509_gmtime_adj(X509_getm_notAfter(x), 60));
    X509_NAME *name = X509_get_subject_name(x);
    CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"big", -1, -1,
                                     0) == 1);
    CHECK(X509_set_issuer_name(x, name) == 1 && X509_set_pubkey(x, key) == 1);
    if(extra) {
        unsigned char *filler = g_malloc0((gsize)extra);
        ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
        ASN1_OBJECT *oid = OBJ_txt2obj("1.3.6.1.4.1.99999.1", 1);
        CHECK(value && oid && ASN1_OCTET_STRING_set(value, filler, extra) == 1);
        X509_EXTENSION *e = X509_EXTENSION_create_by_OBJ(NULL, oid, 0, value);
        CHECK(e && X509_add_ext(x, e, -1) == 1);
        X509_EXTENSION_free(e);
        ASN1_OBJECT_free(oid);
        ASN1_OCTET_STRING_free(value);
        g_free(filler);
    }
    CHECK(X509_sign(x, key, EVP_sha256()) > 0);
    unsigned char *der = NULL;
    int n = i2d_X509(x, &der);
    GByteArray *out = g_byte_array_new();
    if(CHECK(n > 0))
        g_byte_array_append(out, der, (guint)n);
    OPENSSL_free(der);
    X509_free(x);
    return out;
}

/* The bytes written to a file and loaded from it: NULL `want` loads,
 * else the message holds `want`. */
static void load(const char *path, const void *data, gsize len, gboolean crl, const char *want) {
    CHECK(g_file_set_contents(path, data, (gssize)len, NULL));
    GFile *f = g_file_new_for_path(path);
    GError *e = NULL;
    GBytes *b = ogm_load_pki_file(f, crl, &e);
    if(!want) {
        if(!CHECK(b != NULL))
            printf("%s\n", e ? e->message : "?");
    } else if(!CHECK(!b && e && strstr(e->message, want))) {
        printf("not \"%s\": %s\n", want, b ? "loaded" : e ? e->message : "?");
    }
    if(b)
        g_bytes_unref(b);
    g_clear_error(&e);
    g_object_unref(f);
}

static void crl_over_cap(const char *path, EVP_PKEY *key) {
    X509_CRL *crl = X509_CRL_new();
    ASN1_TIME *now = ASN1_TIME_set(NULL, time(NULL));
    CHECK(crl && now && X509_CRL_set1_lastUpdate(crl, now) == 1);
    for(int i = 0; i < 60000; i++) { /* over 1 MiB (GDS_MAX_CRL_SIZE) */
        X509_REVOKED *r = X509_REVOKED_new();
        ASN1_INTEGER *n = ASN1_INTEGER_new();
        if(!r || !n || ASN1_INTEGER_set(n, i + 1) != 1 || X509_REVOKED_set_serialNumber(r, n) != 1 ||
           X509_REVOKED_set_revocationDate(r, now) != 1 || X509_CRL_add0_revoked(crl, r) != 1) {
            CHECK(FALSE); /* a revoked entry was not made */
            break;
        }
        ASN1_INTEGER_free(n);
    }
    CHECK(X509_CRL_sign(crl, key, EVP_sha256()) > 0);
    unsigned char *der = NULL;
    int n = i2d_X509_CRL(crl, &der);
    if(CHECK(n > 1024 * 1024))
        load(path, der, (gsize)n, TRUE, "The revocation list is larger than a server accepts (1 MiB).");
    OPENSSL_free(der);
    ASN1_TIME_free(now);
    X509_CRL_free(crl);
}

static void test_files(void) {
    printf("=== 6. certificate and revocation list files\n");
    char *dir = g_dir_make_tmp("ogm-pki-XXXXXX", NULL);
    EVP_PKEY *key = EVP_RSA_gen(2048);
    if(!CHECK(dir && key))
        return;
    char *path = g_build_filename(dir, "file", NULL);

    GByteArray *small = big_cert(key, 0);
    BIO *b = BIO_new(BIO_s_mem());
    GString *text = g_string_new(NULL);
    while(text->len < (gsize)40 * 1024)
        g_string_append(text, "Certificate: what openssl prints before the PEM block\n");
    const unsigned char *p = small->data;
    X509 *x = d2i_X509(NULL, &p, (long)small->len);
    char *pem = NULL;
    CHECK(b && x && PEM_write_bio_X509(b, x) == 1);
    long pemLen = BIO_get_mem_data(b, &pem);
    g_string_append_len(text, pem, pemLen);
    load(path, text->str, text->len, FALSE, NULL);
    X509_free(x);
    BIO_free(b);
    g_string_free(text, TRUE);

    /* 16 KiB is what a server takes (GDS_MAX_CERT_SIZE) */
    GByteArray *big = big_cert(key, 17 * 1024);
    load(path, big->data, big->len, FALSE, "The certificate is larger than a server accepts (16 KiB).");
    gsize cap = (gsize)8 * 1024 * 1024 + 1;
    char *huge = g_malloc0(cap);
    load(path, huge, 256u * 1024 + 1, FALSE, "The file is too large to hold a certificate.");
    load(path, huge, cap, TRUE, "The file is too large to hold a revocation list.");

    crl_over_cap(path, key);

    g_free(huge);
    g_byte_array_unref(big);
    g_byte_array_unref(small);
    (void)remove(path);
    (void)remove(dir);
    g_free(path);
    g_free(dir);
    EVP_PKEY_free(key);
}

/* ---- 7. PasswordLength ---- */

static void range(double low, double high, gboolean want) {
    UA_Range r = {low, high};
    guint l = 7, h = 7;
    if(!CHECK_EQ_INT(ogm_pw_range(&r, &l, &h), want))
        printf("%f to %f\n", low, high);
    CHECK(want ? l == (guint)low && h == (guint)high : l == 7 && h == 7);
}

static void test_range(void) {
    printf("=== 7. the server's PasswordLength\n");
    range(15, 256, TRUE);
    range(0, 1, TRUE);
    range(8, 4096, TRUE);
    range(8, 4097, FALSE);
    range(0, 0, FALSE);
    range(9, 8, FALSE);
    range(-1, 8, FALSE);
    range(8.5, 16, FALSE);
    range(8, 16.5, FALSE);
    range((double)NAN, 16, FALSE);
    range(8, (double)INFINITY, FALSE);
}

/* ---- 8. the trust list's messages ---- */

/* `text`: what it begins with; NULL: the status code's own text. */
static void message(ogm_tl_op op, ogm_tl_result result, UA_StatusCode status, const char *heading,
                    const char *text) {
    const char *h = NULL, *t = NULL;
    ogm_tl_message(op, result, status, &h, &t);
    if(!CHECK(h && strcmp(h, heading) == 0 &&
              (text ? t && strncmp(t, text, strlen(text)) == 0 : t == NULL)))
        printf("op %d, result %d, status 0x%08x: \"%s\" / \"%s\"\n", (int)op, (int)result,
               (unsigned)status, h ? h : "(null)", t ? t : "(null)");
}

static void test_messages(void) {
    printf("=== 8. the trust list's messages\n");
    const char *add = "Adding the certificate", *rm = "Removing the certificate",
               *list = "Adding the revocation list";
    const ogm_tl_result w = OGM_TL_WRITTEN;
    message(OGM_TL_ADD_CERT, w, UA_STATUSCODE_GOOD, add, NULL);
    message(OGM_TL_ADD_CA, w, UA_STATUSCODE_GOOD, add, NULL);
    message(OGM_TL_REMOVE_CERT, w, UA_STATUSCODE_GOOD, rm, NULL);
    message(OGM_TL_ADD_CRL, w, UA_STATUSCODE_GOOD, list, NULL);
    message(OGM_TL_WRITE, w, UA_STATUSCODE_GOOD, list, NULL);
    /* NOLINTBEGIN(clang-analyzer-optin.core.EnumCastOutOfRange): an op nobody knows */
    message((ogm_tl_op)99, w, UA_STATUSCODE_GOOD, "Changing the trust list", NULL);
    message((ogm_tl_op)99, w, UA_STATUSCODE_BADTIMEOUT, "Changing the trust list", NULL);
    /* NOLINTEND(clang-analyzer-optin.core.EnumCastOutOfRange) */
    message(OGM_TL_ADD_CA, OGM_TL_ALREADY, UA_STATUSCODE_GOOD,
            "The certificate is in the list already", "Nothing was changed.");
    message(OGM_TL_ADD_CRL, OGM_TL_ALREADY, UA_STATUSCODE_GOOD, "The revocation list was not added",
            "The trust list already holds");
    message(OGM_TL_ADD_CRL, OGM_TL_SERVER_KEEPS, UA_STATUSCODE_GOOD,
            "The revocation list was not added", "The server manages");
    const char *keeps = "The server keeps this certificate";
    message(OGM_TL_REMOVE_CERT, w, UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE, rm, keeps);
    message(OGM_TL_REMOVE_CERT, w, UA_STATUSCODE_BADCERTIFICATEINVALID, rm, keeps);
    message(OGM_TL_ADD_CA, w, UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE, add, "The CA that issued");
    message(OGM_TL_ADD_CA, w, UA_STATUSCODE_BADALREADYEXISTS, add, "The certificate is in the other");
    message(OGM_TL_ADD_CA, w, UA_STATUSCODE_BADNOTWRITABLE, add, "Someone has the trust list open");
    message(OGM_TL_ADD_CRL, w, UA_STATUSCODE_BADNOTWRITABLE, list, "Someone has the trust list open");
    message(OGM_TL_ADD_CRL, w, UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE, list, "No authority in");
    message(OGM_TL_ADD_CRL, w, UA_STATUSCODE_BADCERTIFICATEREVOKED, list, "The list revokes");
    message(OGM_TL_ADD_CA, w, UA_STATUSCODE_BADCERTIFICATEREVOKED, add, "A revocation list in");
    message(OGM_TL_ADD_CERT, w, UA_STATUSCODE_BADCERTIFICATEREVOKED, add, "A revocation list in");
    const UA_StatusCode times[] = {UA_STATUSCODE_BADCERTIFICATETIMEINVALID,
                                   UA_STATUSCODE_BADCERTIFICATEISSUERTIMEINVALID};
    for(size_t i = 0; i < G_N_ELEMENTS(times); i++) {
        message(OGM_TL_ADD_CA, w, times[i], add, "A certificate has expired");
        message(OGM_TL_ADD_CERT, w, times[i], add, "A certificate has expired");
        message(OGM_TL_ADD_CRL, w, times[i], list, "A certificate in this trust list has expired");
        message(OGM_TL_REMOVE_CERT, w, times[i], rm, "A certificate in this trust list has expired");
    }
    /* codes with no sentence of their own for that step */
    message(OGM_TL_ADD_CERT, w, UA_STATUSCODE_BADCERTIFICATEINVALID, add, NULL);
    message(OGM_TL_REMOVE_CERT, w, UA_STATUSCODE_BADCERTIFICATEREVOKED, rm, NULL);
    message(OGM_TL_ADD_CRL, w, UA_STATUSCODE_BADUSERACCESSDENIED, list, NULL);
}

/* ---- 9. writing a chosen file ---- */

static const char *said; /* for says_it */

static gboolean says_it(GtkWidget *w) {
    return GTK_IS_LABEL(w) && strcmp(gtk_label_get_text(GTK_LABEL(w)), said) == 0;
}

/* The visible window with a label of exactly this text. */
static GtkWindow *window_saying(const char *text) {
    said = text;
    GListModel *tops = gtk_window_get_toplevels();
    GtkWindow *found = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *w = g_list_model_get_item(tops, i);
        if(gtk_widget_get_visible(GTK_WIDGET(w)) && first_widget(GTK_WIDGET(w), says_it))
            found = w;
        g_object_unref(w);
    }
    return found;
}

static void test_save(void) {
    printf("=== 9. a chosen file\n");
    const char *heading = "The file was not written";
    char *dir = g_dir_make_tmp("ogui-save-XXXXXX", NULL);
    if(!CHECK(dir != NULL))
        return;
    char *good = g_build_filename(dir, "file", NULL);
    char *bad = g_build_filename(dir, "no-such-directory", "file", NULL);
    GBytes *bytes = g_bytes_new_static("sixteen bytes..\n", 16);

    GFile *f = g_file_new_for_path(good);
    CHECK(ogui_save_bytes(f, bytes, NULL));
    char *got = NULL;
    gsize len = 0;
    CHECK(g_file_get_contents(good, &got, &len, NULL));
    CHECK(got && len == 16 && memcmp(got, "sixteen bytes..\n", 16) == 0);
    CHECK(window_saying(heading) == NULL);
    g_object_unref(f);

    f = g_file_new_for_path(bad);
    CHECK(!ogui_save_bytes(f, bytes, NULL));
    GtkWindow *w = window_saying(heading);
    if(CHECK(w != NULL))
        gtk_window_destroy(w);
    g_object_unref(f);

    CHECK(g_remove(good) == 0 && g_rmdir(dir) == 0);
    g_bytes_unref(bytes);
    g_free(got);
    g_free(good);
    g_free(bad);
    g_free(dir);
}

/* ---- 10. the event list ---- */

static void add_event(GtkWidget *list, int minute, const char *message) {
    OguiEvent e = {.time = (gint64)1700000000 * G_USEC_PER_SEC + (gint64)minute * 60 * G_USEC_PER_SEC,
                   .severity = 100,
                   .eventType = (char *)(uintptr_t)"BaseEventType",
                   .sourceName = (char *)(uintptr_t)"Server",
                   .message = (char *)(uintptr_t)message};
    ogui_event_list_add(list, &e);
}

/* The messages of the rows, from the top, and the Time column falls. */
static void order(GtkWidget *list, const char *want) {
    GListModel *st = G_LIST_MODEL(ogui_table_store(list));
    GString *got = g_string_new(NULL);
    char *above = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(st); i++) {
        OguiRow *r = g_list_model_get_item(st, i);
        const char *time = ogui_row_get_text(r, 1); /* one day: the texts sort */
        CHECK(!above || strcmp(above, time) >= 0);
        g_free(above);
        above = g_strdup(time);
        g_string_append(got, ogui_row_get_text(r, 3));
        g_object_unref(r);
    }
    if(!CHECK(strcmp(got->str, want) == 0))
        printf("the events are \"%s\", not \"%s\"\n", got->str, want);
    g_string_free(got, TRUE);
    g_free(above);
}

static void test_event_order(void) {
    printf("=== 10. the order of the events\n");
    GtkWidget *list = ogui_event_list_new(4);
    g_object_ref_sink(list);
    /* a replay: the oldest comes last */
    add_event(list, 3, "c");
    add_event(list, 2, "b");
    add_event(list, 1, "a");
    order(list, "cba");
    ogui_event_list_clear(list);
    /* live: the oldest comes first */
    add_event(list, 1, "a");
    add_event(list, 2, "b");
    add_event(list, 3, "c");
    order(list, "cba");
    add_event(list, 5, "e");
    add_event(list, 4, "d"); /* into the middle; the oldest goes */
    order(list, "edcb");
    add_event(list, 0, "z"); /* older than everything in a full list */
    order(list, "edcb");
    add_event(list, 4, "D"); /* the same time: the later arrival is on top */
    order(list, "eDdc");
    g_object_unref(list);
}

/* An older event goes in below: the view stays where the user left it. */
static void test_event_scroll(GtkApplication *app) {
    GtkWidget *list = ogui_event_list_new(1000);
    GtkWidget *win = gtk_application_window_new(app);
    gtk_window_set_default_size(GTK_WINDOW(win), 800, 300);
    gtk_window_set_child(GTK_WINDOW(win), list);
    gtk_window_present(GTK_WINDOW(win));
    for(int i = 1; i <= 200; i++)
        add_event(list, i, "x");
    run_for(300);
    GtkAdjustment *v = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(list));
    gtk_adjustment_set_value(v, gtk_adjustment_get_upper(v));
    run_for(300);
    double down = gtk_adjustment_get_value(v);
    CHECK(down > 100);
    add_event(list, 0, "old");
    run_for(300);
    CHECK(gtk_adjustment_get_value(v) > down / 2);
    add_event(list, 999, "new");
    run_for(300);
    CHECK(gtk_adjustment_get_value(v) < 1);
    gtk_window_destroy(GTK_WINDOW(win));
}

/* ---- the server certificates trusted one by one (ogui_pki.h) ---- */

#define APP_URI "urn:opengds:test:ui-shell:server"

static const char *wantedText;

static gboolean label_with_wanted(GtkWidget *w) {
    return GTK_IS_LABEL(w) && strstr(gtk_label_get_text(GTK_LABEL(w)), wantedText) != NULL;
}

static gboolean has_fingerprint(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-fingerprint");
}

static void test_split(void) {
    printf("=== 11. the certificates of a chain, within limits\n");
    test_cert ca = {0}, big = {0};
    if(CHECK(test_cert_make(&ca, "CA", NULL, NULL, -60, 0) &&
             test_cert_make(&big, "Big", NULL, NULL, -60, 17000))) {
        GBytes *nine = g_bytes_ref(ca.der);
        for(int i = 1; i < 9; i++) {
            GBytes *more = test_join(nine, ca.der);
            g_bytes_unref(nine);
            nine = more;
        }
        GPtrArray *a = ogui_pki_split_chain(nine), *b = ogui_pki_split_chain(big.der);
        CHECK_EQ_INT(a->len, 8);
        CHECK(g_bytes_get_size(big.der) > (gsize)16 * 1024);
        CHECK_EQ_INT(b->len, 0);
        g_ptr_array_unref(a);
        g_ptr_array_unref(b);
        g_bytes_unref(nine);
    }
    test_cert_free(&ca);
    test_cert_free(&big);
}

/* Two CAs; leaf1, leaf2 (later) of the first and leaf3 (latest) of the second,
 * all of one application, and a self-made one with the same ApplicationUri */
static struct {
    test_cert ca, ca2, leaf1, leaf2, leaf3, self;
} P;

static gboolean make_pins(void) {
    return test_cert_make(&P.ca, "CA", NULL, NULL, -600000, 0) &&
           test_cert_make(&P.ca2, "Other CA", NULL, NULL, -600000, 0) &&
           test_cert_make(&P.leaf1, "server", &P.ca, APP_URI, -300000, 0) &&
           test_cert_make(&P.leaf2, "server", &P.ca, APP_URI, -200000, 0) &&
           test_cert_make(&P.leaf3, "server", &P.ca2, APP_URI, -100000, 0) &&
           test_cert_make(&P.self, "server", NULL, APP_URI, -60, 0);
}

static void trust(const test_cert *leaf, const test_cert *ca) {
    GBytes *chain = test_join(leaf->der, ca ? ca->der : NULL);
    CHECK(ogui_pki_trust(chain, NULL));
    g_bytes_unref(chain);
}

static gboolean trusted(const test_cert *leaf) {
    return ogui_pki_is_trusted(leaf->der);
}

static void test_pins(void) {
    printf("=== 12. what \"Trust this server\" stores and removes\n");
    if(!CHECK(make_pins()))
        return;
    test_pki_empty();
    trust(&P.leaf1, &P.ca2); /* not above the leaf */
    CHECK_EQ_INT(test_pki("trusted", FALSE), 1);
    CHECK_EQ_INT(test_pki("issuers", FALSE), 0);
    test_pki_empty();
    trust(&P.leaf1, &P.ca);
    trust(&P.leaf2, &P.ca); /* the later one retires the earlier pin */
    CHECK_EQ_INT(test_pki("trusted", FALSE), 1);
    CHECK(trusted(&P.leaf2) && !trusted(&P.leaf1));
    CHECK_EQ_INT(test_pki("issuers", FALSE), 1);
    trust(&P.leaf1, &P.ca); /* an earlier one keeps the later pin */
    CHECK(trusted(&P.leaf1) && trusted(&P.leaf2));
    test_pki_empty();
}

/* The question about leaf followed by ca says `says` */
static void question_says(const test_cert *leaf, const test_cert *ca, const char *says) {
    GBytes *chain = test_join(leaf->der, ca ? ca->der : NULL);
    ogui_cert_trust_dialog(NULL, "opc.tcp://server:4840", chain, NULL, NULL);
    GListModel *tops = gtk_window_get_toplevels();
    GtkWindow *w = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(tops); i++) {
        GtkWindow *o = g_list_model_get_item(tops, i);
        if(g_strcmp0(gtk_window_get_title(o), "Trust this server?") == 0)
            w = o;
        g_object_unref(o);
    }
    if(CHECK(w != NULL)) {
        wantedText = says;
        CHECK(first_widget(GTK_WIDGET(w), label_with_wanted) != NULL);
        /* about the certificate, not the CA's after it */
        CHECK(first_widget(GTK_WIDGET(w), has_fingerprint) != NULL);
        gtk_window_destroy(w);
    }
    g_bytes_unref(chain);
}

static void known(const test_cert *leaf, const test_cert *ca, gboolean found,
                  ogui_same_ca sameCa, gboolean newer, const test_cert *named) {
    GBytes *chain = test_join(leaf->der, ca ? ca->der : NULL);
    ogui_cert_info old, want;
    ogui_same_ca same = OGUI_CA_UNKNOWN;
    gboolean later = FALSE;
    CHECK_EQ_INT(ogui_pki_known_application(chain, &old, &same, &later), found);
    CHECK_EQ_INT(same, sameCa);
    CHECK_EQ_INT(later, newer);
    if(named) {
        gsize len = 0;
        const unsigned char *d = g_bytes_get_data(named->der, &len);
        CHECK(ogui_cert_parse(d, len, &want) && strcmp(want.sha1, old.sha1) == 0);
    }
    g_bytes_unref(chain);
}

/* The answer "Trust this server" stores what was asked about */
static void trust_answered(gboolean yes, gpointer chain) {
    if(yes)
        CHECK(ogui_pki_trust(chain, NULL));
}

static GtkWindow *trust_window(void) {
    GListModel *tops = gtk_window_get_toplevels();
    GtkWindow *w = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(tops); i++) {
        GtkWindow *o = g_list_model_get_item(tops, i);
        if(g_strcmp0(gtk_window_get_title(o), "Trust this server?") == 0)
            w = o;
        g_object_unref(o);
    }
    return w;
}

static GtkWidget *trust_button(GtkWindow *w) {
    wantedText = "Trust this server";
    GtkWidget *l = first_widget(GTK_WIDGET(w), label_with_wanted);
    return l ? gtk_widget_get_ancestor(l, GTK_TYPE_BUTTON) : NULL;
}

/* The banner that says `says` warns (the alarm marker) or informs */
static void question_warns(const test_cert *leaf, const test_cert *ca, const char *says,
                           gboolean warns) {
    GBytes *chain = test_join(leaf->der, ca ? ca->der : NULL);
    ogui_cert_trust_dialog(NULL, "opc.tcp://server:4840", chain, NULL, NULL);
    GtkWindow *w = trust_window();
    if(CHECK(w != NULL)) {
        wantedText = says;
        GtkWidget *l = first_widget(GTK_WIDGET(w), label_with_wanted);
        GtkWidget *sign = l ? gtk_widget_get_first_child(gtk_widget_get_parent(l)) : NULL;
        if(CHECK(sign != NULL))
            CHECK_EQ_INT(gtk_widget_has_css_class(sign, "ogui-marker"), warns);
        gtk_window_destroy(w);
    }
    g_bytes_unref(chain);
}

/* Pins of the oldest and the latest; the one between them removes the oldest */
static void test_removed_count(void) {
    test_pki_empty();
    trust(&P.leaf3, &P.ca2);
    trust(&P.leaf1, &P.ca);
    GBytes *chain = test_join(P.leaf2.der, P.ca.der);
    CHECK_EQ_INT(ogui_pki_would_remove(chain), 1);
    ogui_cert_trust_dialog(NULL, "opc.tcp://server:4840", chain, trust_answered, chain);
    GtkWindow *w = trust_window();
    if(CHECK(w != NULL)) {
        wantedText = "Trusting it removes 1 older trusted certificate of this application.";
        CHECK(first_widget(GTK_WIDGET(w), label_with_wanted) != NULL);
        GtkWidget *yes = trust_button(w);
        if(CHECK(yes != NULL))
            g_signal_emit_by_name(yes, "clicked");
    }
    CHECK(!trusted(&P.leaf1) && trusted(&P.leaf2) && trusted(&P.leaf3));
    CHECK_EQ_INT(ogui_pki_would_remove(chain), 0);
    g_bytes_unref(chain);
    /* two older ones */
    test_pki_empty();
    trust(&P.leaf2, &P.ca);
    trust(&P.leaf1, &P.ca);
    question_says(&P.leaf3, &P.ca2,
                  "Trusting it removes 2 older trusted certificates of this application.");
    test_pki_empty();
}

static void test_known_application(void) {
    printf("=== 13. another certificate of a trusted application\n");
    const char *renewed = "shows a new certificate.",
               *earlier = "shows another certificate of an application you trust.",
               *other = "shows a different certificate than the one you trusted.";
    test_pki_empty();
    known(&P.leaf1, &P.ca, FALSE, OGUI_CA_UNKNOWN, FALSE, NULL);
    question_says(&P.leaf1, &P.ca, "Nothing vouches for the server at");
    /* what "Trust" will accept later: a renewal, where the CA can be told */
    question_says(&P.leaf1, &P.ca,
                  "and a newer one that the same CA issues for this server, without asking again.");
    question_says(&P.self, NULL, "this certificate, and only this one, from now on.");
    question_says(&P.leaf1, &P.ca2, "this certificate, and only this one, from now on.");
    trust(&P.leaf1, &P.ca);
    known(&P.leaf1, &P.ca, FALSE, OGUI_CA_UNKNOWN, FALSE, NULL); /* the pinned one itself */
    known(&P.leaf2, &P.ca, TRUE, OGUI_CA_SAME, TRUE, &P.leaf1);
    question_says(&P.leaf2, &P.ca, renewed);
    known(&P.leaf3, &P.ca2, TRUE, OGUI_CA_OTHER, TRUE, &P.leaf1);
    question_says(&P.leaf3, &P.ca2, other);
    question_says(&P.leaf3, &P.ca2,
                  "Trusting it removes 1 older trusted certificate of this application.");
    /* a server that sends its certificate alone: nothing to check with */
    const char *untold = "cannot be told: the server sent no CA certificate that issued either.";
    known(&P.leaf2, NULL, TRUE, OGUI_CA_UNKNOWN, TRUE, &P.leaf1);
    question_says(&P.leaf2, NULL, other);
    question_warns(&P.leaf2, NULL, untold, TRUE);
    /* made by anybody, with a CA certificate after it that issued neither */
    known(&P.self, &P.ca2, TRUE, OGUI_CA_UNKNOWN, TRUE, &P.leaf1);
    question_warns(&P.self, &P.ca2, untold, TRUE);
    /* a renewal by the same CA informs; another CA warns */
    question_warns(&P.leaf2, &P.ca, renewed, FALSE);
    question_warns(&P.leaf3, &P.ca2, other, TRUE);
    /* made by anybody, with the real CA's certificate after it */
    known(&P.self, &P.ca, TRUE, OGUI_CA_OTHER, TRUE, &P.leaf1);
    question_says(&P.self, &P.ca, other);
    test_pki_empty();
    trust(&P.leaf2, &P.ca);
    known(&P.leaf1, &P.ca, TRUE, OGUI_CA_SAME, FALSE, &P.leaf2);
    question_says(&P.leaf1, &P.ca, earlier);
    trust(&P.leaf1, &P.ca); /* two pins: the later one is named */
    known(&P.leaf3, &P.ca2, TRUE, OGUI_CA_OTHER, TRUE, &P.leaf2);
    test_pki_empty();
    test_removed_count();
    test_cert *all[] = {&P.ca, &P.ca2, &P.leaf1, &P.leaf2, &P.leaf3, &P.self};
    for(size_t i = 0; i < G_N_ELEMENTS(all); i++)
        test_cert_free(all[i]);
}

/* The file of pki/trusted as an older version could have written it */
static gboolean put_in_trusted(GBytes *der, const char *name) {
    char *dir = g_build_filename(g_get_user_config_dir(), "opengds", "pki", "trusted", NULL);
    char *file = g_build_filename(dir, name, NULL);
    gsize len = 0;
    const char *d = g_bytes_get_data(der, &len);
    const gboolean ok = g_mkdir_with_parents(dir, 0700) == 0 &&
                        g_file_set_contents(file, d, (gssize)len, NULL);
    g_free(file);
    g_free(dir);
    return ok;
}

static void ca_is_refused(const test_cert *ca) {
    CHECK(ogui_cert_is_ca(ca->der));
    ogui_cert_trust_dialog(NULL, "opc.tcp://server:4840", ca->der, NULL, NULL);
    GtkWindow *w = trust_window();
    if(CHECK(w != NULL)) {
        GtkWidget *yes = trust_button(w);
        CHECK(yes != NULL && !gtk_widget_get_sensitive(yes));
        wantedText = "This is a CA certificate, not a server's certificate.";
        CHECK(first_widget(GTK_WIDGET(w), label_with_wanted) != NULL);
        gtk_window_destroy(w);
    }
    GError *e = NULL;
    CHECK(!ogui_pki_trust(ca->der, &e));
    CHECK(e != NULL);
    g_clear_error(&e);
    CHECK_EQ_INT(test_pki("trusted", FALSE), 0);
}

static void test_ca_as_server(void) {
    printf("=== 14. a CA certificate is not a server's\n");
    test_cert ca = {0}, signs = {0};
    test_pki_empty();
    if(CHECK(test_cert_make(&ca, "CA", NULL, NULL, -60, 0) &&
             test_cert_add_usage(&ca, "critical,keyCertSign,cRLSign") &&
             test_cert_make(&signs, "server", NULL, APP_URI, -60, 0) &&
             test_cert_add_usage(&signs, "critical,digitalSignature,keyCertSign,cRLSign"))) {
        ca_is_refused(&ca);
        /* CA FALSE: a self-signed application certificate, whatever it may
         * sign */
        CHECK(!ogui_cert_is_ca(signs.der));
        CHECK(ogui_pki_trust(signs.der, NULL));
        CHECK(put_in_trusted(ca.der, "old-ca.der"));
        GPtrArray *a = ogui_pki_trusted();
        CHECK_EQ_INT(a->len, 1);
        CHECK(a->len == 1 && g_bytes_equal(a->pdata[0], signs.der));
        g_ptr_array_unref(a);
        CHECK(!ogui_pki_is_trusted(ca.der));
        CHECK_EQ_INT(test_pki("trusted", FALSE), 2); /* not deleted */
    }
    test_pki_empty();
    test_cert_free(&ca);
    test_cert_free(&signs);
}

/* ---- 15. the dialogs' size ---- */

#define DIALOG_WIDTH_MAX 700

static gboolean is_button_bar(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-button-bar");
}

/* The visible dialog over `parent`, or NULL. */
static GtkWindow *dialog_over(GtkWindow *parent) {
    GListModel *tops = gtk_window_get_toplevels();
    GtkWindow *found = NULL;
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *w = g_list_model_get_item(tops, i);
        if(gtk_window_get_transient_for(w) == parent && gtk_widget_get_visible(GTK_WIDGET(w)))
            found = w;
        g_object_unref(w);
    }
    return found;
}

/* The dialog that opened over `main`: not wider than a small screen has room
 * for, and nothing but its button bar at the bottom. Destroys it. */
static void fits(GtkWindow *main, const char *what) {
    run_for(400);
    GtkWindow *w = dialog_over(main);
    if(!CHECK(w != NULL))
        return;
    int width = gtk_widget_get_width(GTK_WIDGET(w)), height = gtk_widget_get_height(GTK_WIDGET(w));
    GtkWidget *bar = first_widget(GTK_WIDGET(w), is_button_bar);
    graphene_rect_t r = GRAPHENE_RECT_INIT(0, 0, 0, 0);
    CHECK(bar && gtk_widget_compute_bounds(bar, gtk_window_get_child(w), &r));
    int child = gtk_widget_get_height(gtk_window_get_child(w));
    int below = child - (int)(r.origin.y + r.size.height);
    printf("%s: %d x %d, %d px below the buttons\n", what, width, height, below);
    CHECK(width > 0 && width <= DIALOG_WIDTH_MAX);
    CHECK(below <= 8);
    /* no empty height: the content is as high as it needs at this width */
    int least = 0;
    gtk_widget_measure(gtk_window_get_child(w), GTK_ORIENTATION_VERTICAL, width, NULL, &least, NULL,
                       NULL);
    if(!CHECK(child - least <= 8))
        printf("%s: the content is %d px high and needs %d\n", what, child, least);
    gtk_window_destroy(w);
}

static void ignore_answer(gboolean confirmed, const char *comment, gpointer data) {
    (void)confirmed, (void)comment, (void)data;
}

static char *repeated(char c, size_t n) {
    char *s = g_malloc0(n + 1);
    memset(s, c, n);
    return s;
}

static void test_dialog_sizes(GtkApplication *app) {
    printf("=== 15. the dialogs' size\n");
    GBytes *none = g_bytes_new(NULL, 0);
    OguiSession *session = ogui_session_new(none, none);
    g_bytes_unref(none);
    OguiShell *s = ogui_shell_new(app, PRODUCT);
    OgmManager *m = ogm_manager_new(app, s, session);
    GtkWindow *main = ogui_shell_window(s);
    gtk_window_present(main);
    run_for(300);

    char *name = repeated('n', 330), *uri = repeated('u', 40);
    ogm_app a = {.name = name, .uri = uri, .productUri = uri,
                 .type = UA_APPLICATIONTYPE_SERVER};
    ogm_app_form(m, &a, NULL, NULL);
    run_for(100);
    GtkWindow *w = dialog_over(main);
    if(CHECK(w != NULL))
        CHECK(g_utf8_strlen(gtk_window_get_title(w), -1) <= 61);
    fits(main, "Edit with a long name");
    ogm_app_form(m, NULL, NULL, NULL);
    fits(main, "Register");
    ogm_user_form(m, 15, 256, NULL, NULL);
    fits(main, "Add a user");
    ogm_password_form(m, "jo", 15, 256, NULL, NULL);
    fits(main, "Set password");

    /* as Unregister builds it (ogm_apps.c) */
    char *word = repeated('w', 200);
    char *title = g_strdup_printf("Unregister %s?", word);
    ogui_confirm_spec spec = {.title = title,
                              .body = "The GDS forgets <b>urn:a</b> and revokes its certificates.",
                              .confirm = "Unregister",
                              .cannotUndo = TRUE,
                              .typeToConfirm = word};
    ogui_confirm(main, &spec, ignore_answer, NULL);
    fits(main, "Unregister a long name");
    /* each part of a dialog on its own */
    ogui_confirm_spec head = {.title = title, .body = "Short.", .confirm = "Remove"};
    ogui_confirm(main, &head, ignore_answer, NULL);
    fits(main, "a long heading");
    ogui_confirm_spec typed = {.title = "Unregister?", .body = "Short.", .confirm = "Remove",
                               .typeToConfirm = word};
    ogui_confirm(main, &typed, ignore_answer, NULL);
    fits(main, "a long name to type");
    char *body = repeated('b', 1000);
    ogui_confirm_spec long_body = {.title = "Remove?", .body = body, .confirm = "Remove"};
    ogui_confirm(main, &long_body, ignore_answer, NULL);
    fits(main, "a long word in the body");

    /* a banner shows names from the other side ("Trust this server?"): one
     * long word must not set its width */
    char *host = repeated('h', 300);
    char *names = g_strdup_printf("It names: %s.", host);
    GtkWidget *banner = g_object_ref_sink(ogui_banner_new(1, names));
    int narrowest = 0;
    gtk_widget_measure(banner, GTK_ORIENTATION_HORIZONTAL, -1, &narrowest, NULL, NULL, NULL);
    printf("a banner with a word of 300 characters: %d px at least\n", narrowest);
    CHECK(narrowest > 0 && narrowest <= 200);
    g_object_unref(banner);
    g_free(names);
    g_free(host);

    g_free(body);
    g_free(title);
    g_free(word);
    g_free(name);
    g_free(uri);
    gtk_window_destroy(main);
    g_object_unref(session);
}

/* ---- 16. the Window menu ---- */

/* The labels of the menu bar, one space between them. */
static char *bar_titles(OguiShell *s) {
    GMenuModel *bar = G_MENU_MODEL(ogui_shell_menu(s));
    GString *all = g_string_new(NULL);
    for(int i = 0; i < g_menu_model_get_n_items(bar); i++) {
        char *label = NULL;
        if(g_menu_model_get_item_attribute(bar, i, G_MENU_ATTRIBUTE_LABEL, "s", &label))
            g_string_append_printf(all, "%s%s", all->len ? " " : "", label);
        g_free(label);
    }
    return g_string_free(all, FALSE);
}

static gboolean bar_is(OguiShell *s, const char *want) {
    char *have = bar_titles(s);
    gboolean same = strcmp(have, want) == 0;
    if(!same)
        printf("    the menu bar: %s\n", have);
    g_free(have);
    return same;
}

static void add_menu(OguiShell *s, const char *label) {
    GMenu *m = g_menu_new();
    g_menu_append(m, "_Thing", "win.thing");
    ogui_shell_insert_menu(s, label, G_MENU_MODEL(m));
    g_object_unref(m);
}

/* The label of the menu's entry: it is greyed out with the entry. */
static gboolean is_new_window(GtkWidget *w) {
    return GTK_IS_LABEL(w) && g_strcmp0(gtk_label_get_label(GTK_LABEL(w)), "_New window") == 0;
}

static void test_window_menu(GtkApplication *app) {
    printf("=== 16. the Window menu\n");
    /* no app.new-window: no menu once the window is shown */
    OguiShell *s = ogui_shell_new(app, PRODUCT);
    gtk_window_present(ogui_shell_window(s));
    CHECK(bar_is(s, "_File _Edit _View _Help"));
    add_menu(s, "_Product"); /* after the window is shown: before Help */
    CHECK(bar_is(s, "_File _Edit _View _Product _Help"));
    gtk_window_destroy(ogui_shell_window(s));

    s = ogui_shell_new(app, PRODUCT);
    add_menu(s, "_Product"); /* before it is shown: the same place */
    gtk_window_present(ogui_shell_window(s));
    CHECK(bar_is(s, "_File _Edit _View _Product _Help"));
    gtk_window_destroy(ogui_shell_window(s));

    /* with the action, added after the frame is made, the menu stays */
    s = ogui_shell_new(app, PRODUCT);
    int windows = 0;
    GSimpleAction *open = add_counter(G_ACTION_MAP(app), "new-window", &windows);
    add_menu(s, "_Product");
    gtk_window_present(ogui_shell_window(s));
    CHECK(bar_is(s, "_File _Edit _View _Product _Window _Help"));
    add_menu(s, "_More");
    CHECK(bar_is(s, "_File _Edit _View _Product _More _Window _Help"));
    GtkWidget *entry = first_widget(GTK_WIDGET(ogui_shell_window(s)), is_new_window);
    CHECK(entry && gtk_widget_is_sensitive(entry));
    g_simple_action_set_enabled(open, FALSE); /* it is the action's entry */
    CHECK(entry && !gtk_widget_is_sensitive(entry));
    gtk_window_destroy(ogui_shell_window(s));

    /* a window without an application has no such action */
    s = ogui_shell_new(app, PRODUCT);
    GtkWindow *win = ogui_shell_window(s);
    gtk_window_set_application(win, NULL);
    gtk_window_present(win);
    CHECK(bar_is(s, "_File _Edit _View _Help"));
    gtk_window_destroy(win);
    g_action_map_remove_action(G_ACTION_MAP(app), "new-window");
}

static void on_activate(GtkApplication *app, gpointer data) {
    (void)data;
    OguiShell *first = NULL, *second = NULL;
    test_accels(app, &first, &second);
    test_copy(app, first);
    test_find(first);
    test_tool(app, first);
    test_pages(app);
    test_choices();
    test_files();
    test_range();
    test_messages();
    test_save();
    test_event_order();
    test_event_scroll(app);
    test_split();
    test_pins();
    test_known_application();
    test_ca_as_server();
    test_dialog_sizes(app);
    test_window_menu(app);
    gtk_window_destroy(ogui_shell_window(second));
    gtk_window_destroy(ogui_shell_window(first));
}

/* ---- --keys: real key presses ---- */

#define STEPS 14
#define BEFORE "not copied"
#define BY_ACTION "copied by win.copy"

typedef struct {
    GtkApplication *app;
    GtkWindow *win, *dialog;
    GtkWidget *entry, *table, *search;
    GtkLabel *value; /* a property's value */
    int step;        /* the one whose keys are awaited */
    gboolean done;   /* every step was checked */
    int copies, refreshes, quits;
    OguiSession *session;
    OguiShell *shell, *shellOfKeys;
    OgmManager *m;       /* for the forms; its window is not the one above */
    GtkWindow *modal;    /* the window Escape must close; weak */
    GtkWidget *urls;     /* the Register form's Discovery URLs */
    int answers, noes;   /* what the closed window's caller was told */
    GtkWidget *pages[3]; /* tabs to close */
} keys_run;

static keys_run K;

static void on_copy(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v, (void)data;
    K.copies++;
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(K.win)), BY_ACTION);
}

static void on_answer(gboolean confirmed, const char *comment, gpointer data) {
    (void)confirmed, (void)comment, (void)data;
}

static gboolean on_next_key(GtkWidget *w, GVariant *args, gpointer data);

static void add_f12(GtkWindow *w) {
    GtkEventController *c = gtk_shortcut_controller_new();
    gtk_shortcut_controller_add_shortcut(
        GTK_SHORTCUT_CONTROLLER(c), gtk_shortcut_new(gtk_keyval_trigger_new(GDK_KEY_F12, 0),
                                                     gtk_callback_action_new(on_next_key, NULL, NULL)));
    gtk_widget_add_controller(GTK_WIDGET(w), c);
}

static GtkWindow *opened(void) {
    return dialog_over(ogui_shell_window(K.shell));
}

static void on_confirm(gboolean confirmed, const char *comment, gpointer data) {
    (void)comment, (void)data;
    K.answers++;
    K.noes += !confirmed;
}

static void on_trusted(gboolean trusted, gpointer data) {
    (void)data;
    K.answers++;
    K.noes += !trusted;
}

static void on_signin(gboolean connected, gpointer data) {
    (void)data;
    K.answers++;
    K.noes += !connected;
}

static gboolean is_text_view(GtkWidget *w) {
    return GTK_IS_TEXT_VIEW(w);
}

/* A certificate for the viewer and the question about a server. */
static GBytes *some_cert(void) {
    EVP_PKEY *key = EVP_RSA_gen(2048);
    GByteArray *der = key ? big_cert(key, 0) : g_byte_array_new();
    EVP_PKEY_free(key);
    return g_byte_array_free_to_bytes(der);
}

/* Steps 7 to 12: a modal window of each kind, which Escape closes. */
static void open_modal(void) {
    K.answers = K.noes = 0;
    GtkWindow *parent = ogui_shell_window(K.shell);
    GBytes *der = NULL;
    switch(K.step) {
    case 7: ogui_show_message(parent, "About", "What this program is."); break;
    case 8: {
        ogui_confirm_spec spec = {.title = "Remove?", .body = "It goes.", .confirm = "Remove"};
        ogui_confirm(parent, &spec, on_confirm, NULL);
        break;
    }
    case 9:
        der = some_cert();
        ogui_cert_dialog(parent, "Viewer", der);
        break;
    case 10:
        der = some_cert();
        ogui_cert_trust_dialog(parent, "opc.tcp://localhost:4840", der, on_trusted, NULL);
        break;
    case 11: ogm_app_form(K.m, NULL, NULL, NULL); break;
    case 12: ogui_signin_dialog(parent, K.session, PRODUCT, "Sign in", on_signin, NULL); break;
    default: break;
    }
    if(der)
        g_bytes_unref(der);
    GtkWindow *w = opened();
    if(!CHECK(w != NULL))
        return;
    g_set_weak_pointer(&K.modal, w);
    add_f12(w);
}

static const char *const modalTitles[] = {"About", "Remove", "Viewer", "Trust this server?",
                                          "Register an application", "Sign in"};

static void open_register(void) {
    ogm_app_form(K.m, NULL, NULL, NULL);
    GtkWindow *w = opened();
    if(!CHECK(w != NULL))
        return;
    g_set_weak_pointer(&K.modal, w);
    add_f12(w);
    K.urls = first_widget(GTK_WIDGET(w), is_text_view);
    if(CHECK(K.urls != NULL))
        gtk_widget_grab_focus(K.urls);
}

static gboolean is_close(GtkWidget *w) {
    return gtk_widget_has_css_class(w, "ogui-tab-close");
}

/* Three closable tabs after the first; the last of them is current. */
static void add_tabs(void) {
    for(guint i = 0; i < G_N_ELEMENTS(K.pages); i++) {
        K.pages[i] = gtk_label_new("page");
        ogui_shell_add_tab(K.shellOfKeys, NULL, i == 0 ? "One" : i == 1 ? "Two" : "Three",
                           K.pages[i], TRUE);
    }
}

/* Where the pointer must go, in the window: the x of the tab of `page`. */
static void say_close_button(GtkWidget *page) {
    GtkNotebook *nb = ogui_shell_tabs(K.shellOfKeys);
    run_for(300);
    GtkWidget *x = first_widget(gtk_notebook_get_tab_label(nb, page), is_close);
    graphene_rect_t r = GRAPHENE_RECT_INIT(0, 0, 0, 0);
    double dx = 0, dy = 0;
    gtk_native_get_surface_transform(GTK_NATIVE(K.win), &dx, &dy);
    if(!CHECK(x && gtk_widget_compute_bounds(x, GTK_WIDGET(K.win), &r)))
        return;
    printf("AT %d %d\n", (int)(r.origin.x + r.size.width / 2 + dx),
           (int)(r.origin.y + r.size.height / 2 + dy));
}

static GtkWidget *current_page(void) {
    GtkNotebook *nb = ogui_shell_tabs(K.shellOfKeys);
    return gtk_notebook_get_nth_page(nb, gtk_notebook_get_current_page(nb));
}

static gboolean is_open(GtkWidget *page) {
    return gtk_notebook_page_num(ogui_shell_tabs(K.shellOfKeys), page) >= 0;
}

static void open_dialog(void) {
    ogui_confirm_spec spec = {.title = "Unregister PLC 4?",
                              .body = "A dialog of the base, for the keys that must not reach it.",
                              .confirm = "Unregister",
                              .typeToConfirm = "PLC 4"};
    ogui_confirm(K.win, &spec, on_answer, NULL);
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !K.dialog; i++) {
        GtkWindow *t = g_list_model_get_item(tops, i);
        if(gtk_window_get_transient_for(t) == K.win)
            K.dialog = t;
        g_object_unref(t);
    }
    if(!CHECK(K.dialog != NULL))
        return;
    /* the dialog is no window of the application: F12 needs a shortcut here */
    GtkEventController *c = gtk_shortcut_controller_new();
    gtk_shortcut_controller_add_shortcut(
        GTK_SHORTCUT_CONTROLLER(c), gtk_shortcut_new(gtk_keyval_trigger_new(GDK_KEY_F12, 0),
                                                     gtk_callback_action_new(on_next_key, NULL, NULL)));
    gtk_widget_add_controller(GTK_WIDGET(K.dialog), c);
}

/* Set the window up for the keys of K.step and tell the script. */
static void prepare(void) {
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(K.win)), BEFORE);
    switch(K.step) {
    case 1:
        gtk_editable_set_text(GTK_EDITABLE(K.entry), "hello world");
        gtk_widget_grab_focus(K.entry);
        gtk_editable_select_region(GTK_EDITABLE(K.entry), 0, 5);
        break;
    case 2:
        gtk_widget_grab_focus(GTK_WIDGET(K.value));
        gtk_label_select_region(K.value, 0, 3);
        break;
    case 3:
        CHECK(ogui_table_select(K.table, "plc1"));
        gtk_widget_grab_focus(GTK_WIDGET(ogui_table_view(K.table)));
        break;
    case 4:
        gtk_editable_set_text(GTK_EDITABLE(K.entry), "");
        gtk_widget_grab_focus(K.entry);
        break;
    case 5: gtk_widget_grab_focus(K.entry); break;
    case 6: open_dialog(); break;
    case 7:
    case 8:
    case 9:
    case 10:
    case 11:
    case 12:
        if(K.dialog)
            gtk_window_destroy(K.dialog);
        K.dialog = NULL;
        open_modal();
        break;
    case 13: open_register(); break;
    case 14:
        if(K.modal)
            gtk_window_destroy(K.modal);
        add_tabs();
        gtk_notebook_set_current_page(ogui_shell_tabs(K.shellOfKeys),
                                      gtk_notebook_page_num(ogui_shell_tabs(K.shellOfKeys),
                                                            K.pages[2]));
        say_close_button(K.pages[0]);
        break;
    default: break;
    }
    printf("READY %d\n", K.step);
    fflush(stdout);
}

/* Step 6: the keys pressed in the dialog stayed there. */
static void check_dialog(const char *clipboard, const char *search) {
    GtkWidget *typed = K.dialog ? first_widget(GTK_WIDGET(K.dialog), is_entry) : NULL;
    CHECK(K.refreshes == 1 && K.quits == 1 && K.copies == 1);
    CHECK(strcmp(search, "defg") == 0 && focus_in(K.win, K.entry));
    CHECK(typed && strcmp(gtk_editable_get_text(GTK_EDITABLE(typed)), "abcd") == 0);
    CHECK(strcmp(clipboard, "abcd") == 0);
}

/* Steps 7 to 12: Escape closed the window. */
static void check_escape(void) {
    if(!CHECK(K.modal == NULL)) {
        printf("Escape did not close \"%s\"\n", modalTitles[K.step - 7]);
        gtk_window_destroy(K.modal);
    }
    /* a confirmation, the question about a server and the sign-in say no */
    if(K.step == 8 || K.step == 10 || K.step == 12) {
        CHECK_EQ_INT(K.answers, 1);
        CHECK_EQ_INT(K.noes, 1);
    }
}

/* Step 13: Tab typed nothing and moved on. */
static void check_urls(void) {
    if(!CHECK(K.modal && K.urls))
        return;
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(K.urls));
    CHECK_EQ_INT(gtk_text_buffer_get_char_count(b), 0);
    CHECK(gtk_window_get_focus(K.modal) && !focus_in(K.modal, K.urls));
}

/* Step 14: the first tab went, the third is still shown. */
static void check_tabs(void) {
    CHECK(!is_open(K.pages[0]) && is_open(K.pages[1]) && is_open(K.pages[2]));
    if(!CHECK(current_page() == K.pages[2]))
        printf("closing a background tab changed the page\n");
}

/* What the keys of K.step did. */
static void check_step(const char *clipboard) {
    const char *entry = gtk_editable_get_text(GTK_EDITABLE(K.entry));
    const char *search = gtk_editable_get_text(GTK_EDITABLE(K.search));
    printf("step %d: clipboard \"%s\", entry \"%s\", search \"%s\", win.copy %d, win.refresh %d, "
           "app.quit %d\n",
           K.step, clipboard, entry, search, K.copies, K.refreshes, K.quits);
    switch(K.step) {
    case 1: CHECK(strcmp(clipboard, "hello") == 0 && K.copies == 0); break;
    case 2: CHECK(strcmp(clipboard, "urn") == 0 && K.copies == 0); break;
    case 3: CHECK(strcmp(clipboard, BY_ACTION) == 0 && K.copies == 1); break;
    case 4:
        CHECK(strcmp(entry, "abc") == 0 && strcmp(search, "defg") == 0);
        CHECK(focus_in(K.win, K.search));
        break;
    case 5: CHECK(K.refreshes == 1 && K.quits == 1); break;
    case 6: check_dialog(clipboard, search); break;
    case 7:
    case 8:
    case 9:
    case 10:
    case 11:
    case 12: check_escape(); break;
    case 13: check_urls(); break;
    case 14: check_tabs(); break;
    default: break;
    }
}

static void on_clipboard(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    char *text = gdk_clipboard_read_text_finish(GDK_CLIPBOARD(src), res, NULL);
    check_step(text ? text : "");
    g_free(text);
    if(K.step < STEPS) {
        K.step++;
        prepare();
        return;
    }
    K.done = TRUE;
    if(K.dialog)
        gtk_window_destroy(K.dialog);
    gtk_window_destroy(ogui_shell_window(K.shell));
    g_clear_object(&K.session);
    gtk_window_destroy(K.win);
}

/* F12: the keys of this step have all arrived. */
static void next_step(void) {
    gdk_clipboard_read_text_async(gtk_widget_get_clipboard(GTK_WIDGET(K.win)), NULL, on_clipboard,
                                  NULL);
}

static void on_next(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v, (void)data;
    next_step();
}

static gboolean on_next_key(GtkWidget *w, GVariant *args, gpointer data) {
    (void)w, (void)args, (void)data;
    next_step();
    return TRUE;
}

static GtkWidget *keys_page(void) {
    static const ogui_column cols[] = {{"Name", 160, OGUI_COL_TEXT, 0},
                                       {"Application URI", 0, OGUI_COL_MONO, 1}};
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    K.entry = gtk_entry_new();
    gtk_box_append(GTK_BOX(page), K.entry);
    K.table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    const char *const texts[] = {"PLC 1", "urn:plant1:line1:plc1"};
    OguiRow *row = ogui_row_new("plc1", texts, G_N_ELEMENTS(texts));
    g_list_store_append(ogui_table_store(K.table), row);
    g_object_unref(row);
    gtk_widget_set_vexpand(K.table, TRUE);
    gtk_box_append(GTK_BOX(page), K.table);
    return page;
}

static void on_activate_keys(GtkApplication *app, gpointer data) {
    (void)data;
    K.app = app;
    /* a second window with the Manager's pages: the forms are theirs */
    GBytes *none = g_bytes_new(NULL, 0);
    K.session = ogui_session_new(none, none);
    g_bytes_unref(none);
    K.shell = ogui_shell_new(app, "Forms");
    K.m = ogm_manager_new(app, K.shell, K.session);
    OguiShell *s = ogui_shell_new(app, PRODUCT);
    K.shellOfKeys = s;
    K.win = ogui_shell_window(s);
    K.search = GTK_WIDGET(ogui_shell_search(s, "Find thing"));
    ogui_shell_add_tab(s, NULL, "Things", keys_page(), FALSE);
    GtkWidget *props = ogui_props_new();
    ogui_props_group(props, "Application");
    K.value = ogui_props_row(props, "Application URI", "urn:plant1:line1:plc1", OGUI_PROP_MONO);
    ogui_shell_set_properties(s, ogui_panel_new("Properties", props));

    /* the program's own actions, all on: none may take a key from a text field */
    GSimpleAction *copy = g_simple_action_new("copy", NULL);
    g_signal_connect(copy, "activate", G_CALLBACK(on_copy), NULL);
    g_action_map_add_action(G_ACTION_MAP(K.win), G_ACTION(copy));
    g_object_unref(copy);
    add_counter(G_ACTION_MAP(K.win), "refresh", &K.refreshes);
    add_counter(G_ACTION_MAP(app), "quit", &K.quits);
    GSimpleAction *next = g_simple_action_new("next", NULL);
    g_signal_connect(next, "activate", G_CALLBACK(on_next), NULL);
    g_action_map_add_action(G_ACTION_MAP(K.win), G_ACTION(next));
    g_object_unref(next);
    const char *const f12[] = {"F12", NULL};
    gtk_application_set_accels_for_action(app, "win.next", f12);

    gtk_window_present(K.win);
    K.step = 1;
    prepare();
}

int main(int argc, char **argv) {
    gboolean keys = argc > 1 && strcmp(argv[1], "--keys") == 0;
    /* the trusted certificates of this run are removed again and again: a
     * settings folder of its own, never the user's */
    char *config = g_dir_make_tmp("ogui-shell-XXXXXX", NULL);
    if(!config || !g_setenv("XDG_CONFIG_HOME", config, TRUE))
        return 1;
    g_free(config);
    GtkApplication *app = gtk_application_new("org.opengds.ui.ShellTest", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app, "activate", G_CALLBACK(keys ? on_activate_keys : on_activate), NULL);
    int rc = g_application_run(G_APPLICATION(app), 1, argv);
    g_object_unref(app);
    if(keys && !K.done) {
        printf("the keys of step %d did not arrive\n", K.step);
        rc = 1;
    }
    int failed = CHECK_DONE();
    return failed ? failed : rc;
}
