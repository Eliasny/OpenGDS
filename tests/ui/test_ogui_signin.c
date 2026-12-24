/* OpenGDS frontends' shared base: the sign-in dialog (src/ui/ogui_signin.c)
 * in a window with the OpenGDS Manager's pages, against a real opengdsd
 * (run_ogui_signin.sh). The server is stopped while its answer has to be
 * held back, so the order of the answers does not depend on the machine.
 *
 *   1. a sign-in is cancelled while it still runs and the person signs in
 *      again: the second session stays, and the window shows it
 *   2. the program has signed in by itself (--connect) while the dialog is
 *      open, and the dialog's sign-in fails: the window says Not connected
 *   3. the dialog's sign-in starts before the program's own is answered,
 *      and fails: the late answer changes nothing
 *   4. the page Applications says that the reading failed only after it
 *      failed, and no longer once a new reading starts (the failure is set
 *      by hand)
 * In 1 the page must never have said so.
 * Before them, with nothing trusted yet:
 *   0. "Trust this server" leads to a connection without a CA file, and the
 *      same for a certificate trusted before without its CA's
 *   12. a revocation list that is of no CA of the server: said, and the
 *      connection once the field is cleared
 *   10. an address the certificate does not name: the dialog refuses it and
 *       says which names the certificate has, the question about an unknown
 *       certificate offers no trust for it, and --connect connects only
 *       with --suppress-hostname-invalid
 *   11. what the dialog says: each missing thing in a sentence of its own, a
 *       wrong password, and a server (in this program) that is trusted but
 *       did not send its CA's certificate
 * With "close" as the last argument, instead:
 *   5. a form open over the manager's pages goes with their window
 *   6. the window of embedded pages is destroyed while their calls are not
 *      answered; the session, which the embedder keeps, answers afterwards
 *   7. the sign-in dialog is destroyed while its sign-in runs: no session
 *   8. a sign-in without a session is cancelled, then accepted: no session
 *   9. the dialog is cancelled under the question about the server's
 *      certificate: answering it leaves the program's session alone
 * 5 to 7 are about memory that is gone: they prove it under ASan.
 * Usage: test_ogui_signin URL CA_DER CRL_DER PASSWORD_FILE SERVER_PID [close]
 * SPDX-License-Identifier: MPL-2.0 */
#include <gtk/gtk.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogm.h"
#include "ogm_internal.h"
#include "ogui_props.h"
#include "ogui_pki.h"
#include "ogui_session.h"
#include "ogui_shell.h"
#include "ogui_signin.h"
#include "ui_certs.h"

#include "common/banned.h"

#define PRODUCT "Sign-in test"
#define TITLE "Connect to the test server"
#define WIDGETS_MAX 100000u
#define WAIT_SECONDS 30
#define FAILED "The applications could not be read."
#define READING "Reading the applications…"

static struct {
    const char *url, *ca, *crl;
    char *password;
    pid_t server;
    gboolean close; /* steps 5 to 9 */
    GtkApplication *app;
    OguiShell *shell;
    OguiSession *session;
    OgmManager *m;
} T;

/* ---- the widgets ---- */

typedef gboolean (*widget_test)(GtkWidget *w, const char *what);

static GtkWidget *first_widget(GtkWidget *root, widget_test test, const char *what) {
    GtkWidget *w = root;
    for(guint n = 0; w && n < WIDGETS_MAX; n++) {
        if(test(w, what))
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

static gboolean has_placeholder(GtkWidget *w, const char *text) {
    return GTK_IS_ENTRY(w) && g_strcmp0(gtk_entry_get_placeholder_text(GTK_ENTRY(w)), text) == 0;
}

static gboolean is_password(GtkWidget *w, const char *unused) {
    (void)unused;
    return GTK_IS_PASSWORD_ENTRY(w);
}

static gboolean has_label(GtkWidget *w, const char *text) {
    return GTK_IS_LABEL(w) && strcmp(gtk_label_get_text(GTK_LABEL(w)), text) == 0;
}

static gboolean has_text(GtkWidget *w, const char *part) {
    return GTK_IS_LABEL(w) && strstr(gtk_label_get_text(GTK_LABEL(w)), part) != NULL;
}

static gboolean has_class(GtkWidget *w, const char *name) {
    return gtk_widget_has_css_class(w, name);
}

/* The entry the label "User _name" belongs to. */
static gboolean is_user_label(GtkWidget *w, const char *unused) {
    (void)unused;
    return GTK_IS_LABEL(w) && strcmp(gtk_label_get_text(GTK_LABEL(w)), "User name") == 0;
}

/* The visible dialog with this title, else NULL. */
static GtkWindow *dialog_titled(const char *title) {
    GtkWindow *found = NULL;
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *w = g_list_model_get_item(tops, i);
        if(gtk_widget_get_visible(GTK_WIDGET(w)) && g_strcmp0(gtk_window_get_title(w), title) == 0)
            found = w;
        g_object_unref(w);
    }
    return found;
}

/* The visible windows besides the program's own: dialogs. */
static guint dialogs(void) {
    guint n = 0;
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops); i++) {
        GtkWindow *w = g_list_model_get_item(tops, i);
        if(w != ogui_shell_window(T.shell) && gtk_widget_get_visible(GTK_WIDGET(w)))
            n++;
        g_object_unref(w);
    }
    return n;
}

/* The first tool of the window reads `label`. */
static gboolean tool_is(const char *label) {
    GtkWidget *tool = first_widget(GTK_WIDGET(ogui_shell_window(T.shell)), has_class, "ogui-tool");
    return tool && first_widget(tool, has_label, label);
}

/* How often a label of the window has been given the FAILED text. */
static guint saidFailed;

static void on_label(GtkLabel *l, GParamSpec *ps, gpointer data) {
    (void)ps, (void)data;
    if(strcmp(gtk_label_get_text(l), FAILED) == 0)
        saidFailed++;
}

static guint watched;

static gboolean watch(GtkWidget *w, const char *unused) {
    (void)unused;
    if(GTK_IS_LABEL(w)) {
        g_signal_connect(w, "notify::label", G_CALLBACK(on_label), NULL);
        watched++;
    }
    return FALSE; /* every widget */
}

static gboolean window_says(const char *text) {
    return first_widget(GTK_WIDGET(ogui_shell_window(T.shell)), has_label, text) != NULL;
}

/* ---- waiting ---- */

typedef gboolean (*state_test)(void);

/* Run the main loop until `state`, at most WAIT_SECONDS. */
static gboolean wait_for(state_test state) {
    gint64 end = g_get_monotonic_time() + (gint64)WAIT_SECONDS * G_USEC_PER_SEC;
    while(!state()) {
        if(g_get_monotonic_time() > end)
            return FALSE;
        if(!g_main_context_iteration(NULL, FALSE))
            g_usleep(10000);
    }
    return TRUE;
}

static gboolean idle(void) {
    return ogm_manager_idle(T.m);
}

static gboolean no_dialog(void) {
    return dialogs() == 0;
}

static gboolean connected(void) {
    return ogui_session_is_connected(T.session);
}

/* ---- the sign-in ---- */

static void on_signed_in(gboolean ok, gpointer data) {
    (void)data;
    if(ok)
        ogm_manager_connected(T.m);
}

typedef struct {
    GtkWindow *win; /* weak: NULL once the dialog has finished */
    GtkWidget *cancel, *connect;
} dialog;

static gboolean fill(GtkWidget *root, const char *placeholder, const char *text) {
    GtkWidget *e = first_widget(root, has_placeholder, placeholder);
    if(e)
        gtk_editable_set_text(GTK_EDITABLE(e), text);
    return e != NULL;
}

/* The dialog shows why its sign-in failed. */
static gboolean dialog_answered(void) {
    GtkWindow *w = dialog_titled(TITLE);
    GtkWidget *e = w ? first_widget(GTK_WIDGET(w), has_class, "ogui-error") : NULL;
    return e && gtk_widget_get_visible(e);
}

/* Open the sign-in dialog and fill it in. */
static gboolean open_dialog(dialog *d, const char *password) {
    ogui_signin_dialog(ogui_shell_window(T.shell), T.session, "signin-test", TITLE, on_signed_in, NULL);
    GtkWindow *w = dialog_titled(TITLE);
    if(!CHECK(w != NULL))
        return FALSE;
    g_set_weak_pointer(&d->win, w);
    GtkWidget *root = GTK_WIDGET(w);
    GtkWidget *user = first_widget(root, is_user_label, NULL);
    user = user ? gtk_label_get_mnemonic_widget(GTK_LABEL(user)) : NULL;
    GtkWidget *pw = first_widget(root, is_password, NULL);
    GtkWidget *cancel = first_widget(root, has_label, "Cancel");
    d->cancel = cancel ? gtk_widget_get_ancestor(cancel, GTK_TYPE_BUTTON) : NULL;
    d->connect = gtk_window_get_default_widget(w);
    if(!CHECK(user && pw && d->cancel && d->connect && fill(root, "opc.tcp://host:4840", T.url) &&
              fill(root, "CA certificate of the server (optional)", T.ca) &&
              fill(root, "Its revocation list (optional)", T.crl)))
        return FALSE;
    gtk_editable_set_text(GTK_EDITABLE(user), "admin");
    gtk_editable_set_text(GTK_EDITABLE(pw), password);
    return TRUE;
}

static void press(GtkWidget *button) {
    g_signal_emit_by_name(button, "clicked");
}

/* Open the sign-in dialog, fill it in and press Connect. */
static gboolean sign_in(dialog *d, const char *password) {
    if(!open_dialog(d, password))
        return FALSE;
    press(d->connect);
    return TRUE;
}

/* The program's own sign-in, as opengds-manager --connect does it. */
static void on_direct(OguiSession *s, guint32 status, gpointer data) {
    (void)s;
    ++*(int *)data;
    if(CHECK(status == 0))
        ogm_manager_connected(T.m);
}

static int directAnswers;

static gboolean direct_answered(void) {
    return directAnswers > 0;
}

static void direct_sign_in(void) {
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(T.url);
    p->kind = OGUI_SIGNIN_USERNAME;
    p->user = g_strdup("admin");
    p->password = g_bytes_new(T.password, strlen(T.password));
    p->events = TRUE;
    GError *e = NULL;
    GBytes *ca = ogui_pki_load_der(T.ca, &e), *crl = e ? NULL : ogui_pki_load_der(T.crl, &e);
    if(CHECK(ca && crl)) {
        g_ptr_array_add(p->trust, ca);
        g_ptr_array_add(p->crls, crl);
        directAnswers = 0;
        ogui_session_connect(T.session, p, on_direct, &directAnswers);
    }
    g_clear_error(&e);
    ogui_connect_params_free(p);
}

static void sign_out(void) {
    ogui_session_disconnect(T.session);
    ogm_manager_disconnected(T.m);
}

static gboolean says_not_connected(void) {
    return tool_is("Connect") &&
           first_widget(GTK_WIDGET(ogui_shell_window(T.shell)), has_label, "Not connected");
}

/* ---- 1. cancel, then sign in again ---- */

static void test_cancel_and_retry(void) {
    printf("=== 1. a cancelled sign-in, then a second one\n");
    dialog first = {0}, second = {0};
    /* the first answer is held back until the second sign-in is on its way */
    if(!CHECK(kill(T.server, SIGSTOP) == 0))
        return;
    gboolean started = sign_in(&first, T.password);
    if(started) {
        g_signal_emit_by_name(first.cancel, "clicked");
        CHECK(first.win && !gtk_widget_get_visible(GTK_WIDGET(first.win)));
        started = sign_in(&second, T.password);
    }
    CHECK(kill(T.server, SIGCONT) == 0);
    if(started) {
        CHECK(wait_for(no_dialog));
        CHECK(!first.win && !second.win);
        CHECK(ogui_session_is_connected(T.session));
        CHECK(wait_for(idle));
        CHECK(tool_is("Disconnect"));
    }
    g_clear_weak_pointer(&first.win);
    g_clear_weak_pointer(&second.win);
}

/* ---- 2. and 3. a failed sign-in while the program signs in by itself ---- */

static void test_failed_over_session(void) {
    printf("=== 2. a failed sign-in over a connected session\n");
    sign_out();
    dialog d = {0};
    if(open_dialog(&d, "not the password")) {
        direct_sign_in();
        CHECK(wait_for(idle));
        CHECK(tool_is("Disconnect"));
        press(d.connect);
        CHECK(wait_for(dialog_answered));
        CHECK(!connected());
        CHECK(says_not_connected());
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);
}

static void test_overtaken(void) {
    printf("=== 3. a sign-in overtaken by one that fails\n");
    sign_out();
    dialog d = {0};
    if(open_dialog(&d, "not the password")) {
        direct_sign_in();
        press(d.connect); /* before the main loop can deliver an answer */
        CHECK(wait_for(dialog_answered));
        CHECK(direct_answered());
        CHECK(!connected());
        CHECK(says_not_connected());
        CHECK_EQ_INT(dialogs(), 1); /* no error of a window that was never signed in */
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);
}

/* ---- 4. the page Applications after a failed reading ---- */

static void test_failed_reading(void) {
    printf("=== 4. a reading that failed, then a new one\n");
    sign_out();
    direct_sign_in();
    CHECK(wait_for(idle));
    g_clear_pointer(&T.m->apps, g_ptr_array_unref);
    T.m->appsStatus = UA_STATUSCODE_BADTIMEOUT;
    ogm_changed(T.m);
    CHECK(window_says(FAILED));
    ogm_reload_apps(T.m);
    CHECK(window_says(READING) && !window_says(FAILED));
    CHECK(wait_for(idle));
    CHECK(!window_says(READING));
}

/* ---- 5. and 6. the window goes first ---- */

#define FORM "Register an application"

typedef struct {
    OguiShell *shell;
    OgmManager *m;
} pages;

static void open_pages(GtkApplication *app, pages *p, gboolean embedded) {
    p->shell = ogui_shell_new(app, PRODUCT);
    if(!embedded) {
        p->m = ogm_manager_new(app, p->shell, T.session);
    } else {
        GtkWidget *nav = ogui_nav_new(), *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
        OgmFrame frame = {.props = ogui_props_new(),
                          .propsPanel = ogui_panel_new("Properties", box),
                          .propsFooter = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8)};
        gtk_box_append(GTK_BOX(box), frame.props);
        gtk_box_append(GTK_BOX(box), frame.propsFooter);
        ogui_shell_set_navigation(p->shell, ogui_panel_new("Plant", nav));
        ogui_shell_set_properties(p->shell, frame.propsPanel);
        p->m = ogm_manager_embed(app, p->shell, T.session, nav, &frame);
    }
    gtk_window_present(ogui_shell_window(p->shell));
    ogm_manager_connected(p->m);
}

static pages other;

static gboolean other_idle(void) {
    return ogm_manager_idle(other.m);
}

static gboolean form_open(void) {
    return dialog_titled(FORM) != NULL;
}

static void test_form(GtkApplication *app) {
    printf("=== 5. a form goes with its window\n");
    sign_out();
    direct_sign_in();
    CHECK(wait_for(idle));
    open_pages(app, &other, FALSE);
    CHECK(wait_for(other_idle));
    CHECK(ogm_manager_open(other.m, "apps"));
    g_action_group_activate_action(G_ACTION_GROUP(ogui_shell_window(other.shell)), "app-register",
                                   NULL);
    CHECK(form_open());
    gtk_window_destroy(ogui_shell_window(other.shell));
    CHECK(!form_open());
}

static UA_StatusCode nothing_to_do(UA_Client *c, gpointer data) {
    (void)c, (void)data;
    return UA_STATUSCODE_GOOD;
}

static gboolean drained;

static void on_drained(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)status, (void)data;
    drained = TRUE;
}

static gboolean is_drained(void) {
    return drained;
}

static void test_closed_while_pending(GtkApplication *app) {
    printf("=== 6. a window destroyed before the answers\n");
    sign_out();
    direct_sign_in();
    CHECK(wait_for(idle));
    open_pages(app, &other, TRUE);
    CHECK(wait_for(other_idle));
    if(!CHECK(kill(T.server, SIGSTOP) == 0))
        return;
    /* a call of every kind the pages make when they read */
    for(guint i = 0; i < other.m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(other.m->pages, i);
        if(p->refresh)
            p->refresh(p);
    }
    ogm_reload_apps(other.m);
    ogm_manager_refresh(other.m);
    CHECK(other.m->busy > 0);
    gtk_window_destroy(ogui_shell_window(other.shell));
    other.m = NULL;
    drained = FALSE; /* behind the others in the session's queue */
    ogui_session_run(T.session, nothing_to_do, NULL, NULL, on_drained, NULL);
    CHECK(kill(T.server, SIGCONT) == 0);
    CHECK(wait_for(is_drained));
    CHECK(connected());
}

/* ---- 7. to 9. a sign-in nobody waits for ---- */

static dialog pending;

static gboolean finished(void) {
    return !pending.win;
}

static void test_destroyed_dialog(void) {
    printf("=== 7. the dialog destroyed while it signs in\n");
    sign_out();
    if(!CHECK(kill(T.server, SIGSTOP) == 0))
        return;
    gboolean started = sign_in(&pending, T.password);
    if(started)
        gtk_window_destroy(pending.win);
    CHECK(kill(T.server, SIGCONT) == 0);
    if(started) {
        CHECK(wait_for(finished));
        CHECK(!connected());
    }
    g_clear_weak_pointer(&pending.win);
}

static void test_cancelled(void) {
    printf("=== 8. a cancelled sign-in that the server accepts\n");
    sign_out();
    if(!CHECK(kill(T.server, SIGSTOP) == 0))
        return;
    gboolean started = sign_in(&pending, T.password);
    if(started)
        press(pending.cancel);
    CHECK(kill(T.server, SIGCONT) == 0);
    if(started) {
        CHECK(wait_for(finished));
        CHECK(!connected());
        CHECK(says_not_connected());
    }
    g_clear_weak_pointer(&pending.win);
}

static gboolean asked(void) {
    return dialog_titled("Trust this server?") != NULL;
}

/* Cancel the dialog, then say "Trust this server" under it. */
static void cancel_then_trust(void) {
    gtk_window_close(pending.win); /* what the window manager sends */
    GtkWidget *w = GTK_WIDGET(dialog_titled("Trust this server?"));
    GtkWidget *label = first_widget(w, has_label, "Trust this server");
    if(CHECK(label != NULL))
        press(gtk_widget_get_ancestor(label, GTK_TYPE_BUTTON));
    CHECK(wait_for(finished));
}

static void test_cancelled_question(void) {
    printf("=== 9. cancelled under the question about the certificate\n");
    sign_out();
    direct_sign_in();
    CHECK(wait_for(idle));
    if(open_dialog(&pending, T.password)) {
        GtkWidget *root = GTK_WIDGET(pending.win);
        CHECK(fill(root, "CA certificate of the server (optional)", "") &&
              fill(root, "Its revocation list (optional)", ""));
        press(pending.connect);
        if(CHECK(wait_for(asked))) {
            cancel_then_trust();
            drained = FALSE;
            ogui_session_run(T.session, nothing_to_do, NULL, NULL, on_drained, NULL);
            CHECK(wait_for(is_drained));
            CHECK(connected());
            CHECK(tool_is("Disconnect"));
        }
    }
    g_clear_weak_pointer(&pending.win);
}

/* ---- 10. an address the certificate does not name ---- */

static guint32 refusal;

static void on_refusal(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)data;
    refusal = status;
    ++directAnswers;
}

/* opengds-manager --connect, with or without --suppress-hostname-invalid */
static guint32 connect_by(const char *url, gboolean suppress) {
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(url);
    p->kind = OGUI_SIGNIN_USERNAME;
    p->user = g_strdup("admin");
    p->password = g_bytes_new(T.password, strlen(T.password));
    p->suppressHostNameInvalid = suppress;
    GError *e = NULL;
    GBytes *ca = ogui_pki_load_der(T.ca, &e), *crl = e ? NULL : ogui_pki_load_der(T.crl, &e);
    refusal = 1;
    directAnswers = 0;
    if(CHECK(ca && crl)) {
        g_ptr_array_add(p->trust, ca);
        g_ptr_array_add(p->crls, crl);
        ogui_session_connect(T.session, p, on_refusal, NULL);
        CHECK(wait_for(direct_answered));
    }
    g_clear_error(&e);
    ogui_connect_params_free(p);
    return refusal;
}

/* The sign-in dialog, with the server's CA to check it against */
static void refused_in_dialog(void) {
    dialog d = {0};
    if(sign_in(&d, T.password) && CHECK(wait_for(dialog_answered))) {
        GtkWidget *error = first_widget(GTK_WIDGET(d.win), has_class, "ogui-error");
        const char *shown = GTK_IS_LABEL(error) ? gtk_label_get_text(GTK_LABEL(error)) : "";
        CHECK(strstr(shown, "does not name the host") != NULL);
        CHECK(strstr(shown, "It names: 127.0.0.1.") != NULL);
        CHECK(strstr(shown, "BadCertificateHostNameInvalid") != NULL);
        CHECK(!connected());
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);
}

/* Nothing to check it with: the question about it offers no trust */
static void refused_in_question(void) {
    if(!open_dialog(&pending, T.password))
        return;
    GtkWidget *root = GTK_WIDGET(pending.win);
    CHECK(fill(root, "CA certificate of the server (optional)", ""));
    CHECK(fill(root, "Its revocation list (optional)", ""));
    press(pending.connect);
    if(CHECK(wait_for(asked))) {
        GtkWindow *w = dialog_titled("Trust this server?");
        GtkWidget *label = first_widget(GTK_WIDGET(w), has_label, "Trust this server");
        GtkWidget *trust = label ? gtk_widget_get_ancestor(label, GTK_TYPE_BUTTON) : NULL;
        CHECK(trust && !gtk_widget_get_sensitive(trust));
        gtk_window_close(w);
        CHECK(!connected());
        press(pending.cancel);
    }
    g_clear_weak_pointer(&pending.win);
}

/* Spaces around an address are not part of it: the question about the
 * certificate offers to trust it and speaks of no wrong host. Without a port
 * the address is that of the second server, on 4840 */
static void asked_with_spaces(const char *address) {
    const char *url = T.url;
    T.url = address;
    const gboolean opened = open_dialog(&pending, T.password);
    T.url = url;
    if(!opened)
        return;
    GtkWidget *root = GTK_WIDGET(pending.win);
    CHECK(fill(root, "CA certificate of the server (optional)", ""));
    CHECK(fill(root, "Its revocation list (optional)", ""));
    press(pending.connect);
    if(CHECK(wait_for(asked))) {
        GtkWindow *w = dialog_titled("Trust this server?");
        GtkWidget *label = first_widget(GTK_WIDGET(w), has_label, "Trust this server");
        GtkWidget *trust = label ? gtk_widget_get_ancestor(label, GTK_TYPE_BUTTON) : NULL;
        CHECK(trust && gtk_widget_get_sensitive(trust));
        CHECK(!first_widget(GTK_WIDGET(w), has_text, "does not name the host"));
        gtk_window_close(w);
        press(pending.cancel);
    }
    g_clear_weak_pointer(&pending.win);
}

/* A refusal that a disconnect has overtaken: the names the session holds are
 * those of an earlier connect, and the dialog shows none */
static void refused_and_overtaken(void) {
    dialog d = {0};
    if(sign_in(&d, T.password)) {
        ogui_session_disconnect(T.session); /* before the answer is delivered */
        CHECK(wait_for(dialog_answered));
        GtkWidget *root = GTK_WIDGET(d.win);
        CHECK(first_widget(root, has_text, "does not name the host") != NULL);
        CHECK(first_widget(root, has_text, "It names") == NULL);
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);
}

static void test_wrong_host(void) {
    printf("=== 10. an address the certificate does not name\n");
    sign_out();
    /* "127.1" is the server's address and in no name of its certificate */
    char **part = g_strsplit(T.url, "127.0.0.1", 2);
    char *byAddress = g_strconcat(part[0], "127.1", part[1], NULL);
    const char *right = T.url;
    T.url = byAddress;
    refused_in_dialog();
    refused_in_question();
    CHECK_EQ_INT(connect_by(byAddress, FALSE), UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID);
    CHECK(g_strcmp0(ogui_session_host_names(T.session), "127.0.0.1") == 0);
    CHECK(!connected());
    refused_and_overtaken();
    CHECK_EQ_INT(connect_by(byAddress, TRUE), UA_STATUSCODE_GOOD);
    CHECK(connected());
    CHECK(g_strcmp0(ogui_session_host_names(T.session), "127.0.0.1") == 0); /* to be said */
    sign_out();
    T.url = right;
    CHECK_EQ_INT(connect_by(right, FALSE), UA_STATUSCODE_GOOD);
    CHECK(ogui_session_host_names(T.session) == NULL);
    sign_out();
    char *spaced = g_strconcat(" ", right, NULL);
    asked_with_spaces(spaced);
    asked_with_spaces("opc.tcp://127.0.0.1 ");
    g_free(spaced);
    g_free(byAddress);
    g_strfreev(part);
}

/* ---- 11. what the dialog says ---- */

/* The dialog's error, "" while it shows none. */
static const char *said(void) {
    GtkWindow *w = dialog_titled(TITLE);
    GtkWidget *e = w ? first_widget(GTK_WIDGET(w), has_class, "ogui-error") : NULL;
    return e && gtk_widget_get_visible(e) ? gtk_label_get_text(GTK_LABEL(e)) : "";
}

static void check_said(const char *want) {
    CHECK(wait_for(dialog_answered));
    if(!CHECK(strcmp(said(), want) == 0))
        printf("the dialog says \"%s\", not \"%s\"\n", said(), want);
}

/* ---- 0. and 12. trust without a CA file ---- */

#define NO_CRL                                                                            \
    "A revocation list is missing for a CA of this server's certificate: none of the "    \
    "lists in the field Revocation list comes from that CA. Choose that CA's revocation " \
    "list, or clear the field, and connect again."

/* The dialog with the fields Trust and Revocation list as given */
static gboolean open_with(dialog *d, const char *ca, const char *crl) {
    if(!open_dialog(d, T.password))
        return FALSE;
    GtkWidget *root = GTK_WIDGET(d->win);
    GtkWidget *byPassword = first_widget(root, has_label, "User name and password");
    byPassword = byPassword ? gtk_widget_get_ancestor(byPassword, GTK_TYPE_CHECK_BUTTON) : NULL;
    if(CHECK(byPassword != NULL))
        gtk_check_button_set_active(GTK_CHECK_BUTTON(byPassword), TRUE);
    return CHECK(fill(root, "CA certificate of the server (optional)", ca) &&
                 fill(root, "Its revocation list (optional)", crl));
}

/* The button with this label in the question about the certificate */
static GtkWidget *answer(const char *label) {
    GtkWindow *w = dialog_titled("Trust this server?");
    GtkWidget *l = w ? first_widget(GTK_WIDGET(w), has_label, label) : NULL;
    return l ? gtk_widget_get_ancestor(l, GTK_TYPE_BUTTON) : NULL;
}

/* The thumbprint the question shows, without its spaces; g_free it */
static char *shown_thumbprint(void) {
    GtkWindow *w = dialog_titled("Trust this server?");
    GtkWidget *l = w ? first_widget(GTK_WIDGET(w), has_class, "ogui-fingerprint") : NULL;
    const char *t = GTK_IS_LABEL(l) ? gtk_label_get_text(GTK_LABEL(l)) : "";
    char **part = g_strsplit(t, " ", -1);
    char *joined = g_strjoinv("", part);
    g_strfreev(part);
    return joined;
}

static void trust_the_server(void) {
    dialog d = {0};
    if(open_with(&d, "", "")) {
        press(d.connect);
        GtkWidget *trust = NULL;
        if(CHECK(wait_for(asked)) && CHECK((trust = answer("Trust this server")) != NULL))
            press(trust);
        CHECK(wait_for(no_dialog));
        CHECK(connected());
    }
    g_clear_weak_pointer(&d.win);
}

static void sign_in_without_question(void) {
    dialog d = {0};
    sign_out();
    if(open_with(&d, "", "")) {
        press(d.connect);
        CHECK(wait_for(no_dialog)); /* a question would wait for its answer */
        CHECK(connected());
    }
    g_clear_weak_pointer(&d.win);
}

static void decline_once(const dialog *d, char **print) {
    press(d->connect);
    if(!CHECK(wait_for(asked)))
        return;
    GtkWidget *trust = answer("Trust this server"), *cancel = answer("Cancel");
    CHECK(trust && gtk_widget_get_sensitive(trust));
    *print = shown_thumbprint();
    if(CHECK(cancel != NULL))
        press(cancel);
    check_said("Not connected: the server's certificate was not trusted.");
}

/* Declines the question once, then trusts; *print: what the dialog showed */
static void trust_on_second_try(char **print) {
    dialog d = {0};
    if(open_with(&d, "", "")) {
        decline_once(&d, print);
        press(d.connect);
        GtkWidget *trust = NULL;
        if(CHECK(wait_for(asked)) && CHECK((trust = answer("Trust this server")) != NULL))
            press(trust);
        CHECK(wait_for(no_dialog));
        CHECK(connected());
    }
    g_clear_weak_pointer(&d.win);
}

/* The pin is named by the thumbprint the dialog showed */
static void check_pin(const char *print) {
    char *name = g_strdup_printf("%s.der", print ? print : "");
    char *file = g_build_filename(g_get_user_config_dir(), "opengds", "pki", "trusted", name, NULL);
    CHECK(g_file_test(file, G_FILE_TEST_EXISTS));
    g_free(file);
    g_free(name);
}

static void test_trust_without_file(void) {
    printf("=== 0. trust without a CA file\n");
    test_pki_empty();
    sign_out();
    char *print = NULL;
    trust_on_second_try(&print);
    CHECK_EQ_INT(test_pki("trusted", FALSE), 1);
    CHECK_EQ_INT(test_pki("issuers", FALSE), 1);
    check_pin(print);
    g_free(print);
    sign_in_without_question();

    /* as after the click of an older version: the certificate, no CA */
    (void)test_pki("issuers", TRUE);
    sign_in_without_question();
    CHECK_EQ_INT(test_pki("issuers", FALSE), 1);
    sign_out();
    test_pki_empty();
}

/* Files of a CA that is not the server's, with its revocation list */
static gboolean foreign_files(char **ca, char **crl) {
    test_cert c = {0};
    *ca = g_build_filename(g_get_user_config_dir(), "foreign-ca.der", NULL);
    *crl = g_build_filename(g_get_user_config_dir(), "foreign-ca.crl", NULL);
    gboolean ok = test_cert_make(&c, "Foreign CA", NULL, NULL, -60, 0);
    GBytes *list = ok ? test_crl_make(&c) : NULL;
    gsize cl = 0, ll = 0;
    const void *cd = c.der ? g_bytes_get_data(c.der, &cl) : NULL;
    const void *ld = list ? g_bytes_get_data(list, &ll) : NULL;
    ok = cd && ld && g_file_set_contents(*ca, cd, (gssize)cl, NULL) &&
         g_file_set_contents(*crl, ld, (gssize)ll, NULL);
    if(list)
        g_bytes_unref(list);
    test_cert_free(&c);
    return ok;
}

static void missing_list_then_cleared(const char *ca, const char *crl) {
    dialog d = {0};
    sign_out();
    if(open_with(&d, ca, crl)) {
        press(d.connect);
        check_said(NO_CRL);
        CHECK(!asked());
        CHECK(fill(GTK_WIDGET(d.win), "Its revocation list (optional)", ""));
        press(d.connect);
        CHECK(wait_for(no_dialog));
        CHECK(connected());
    }
    g_clear_weak_pointer(&d.win);
}

static void test_missing_crl(void) {
    printf("=== 12. a revocation list of no CA of the server\n");
    char *ca = NULL, *crl = NULL;
    if(CHECK(foreign_files(&ca, &crl))) {
        test_pki_empty();
        sign_out();
        trust_the_server();
        missing_list_then_cleared(ca, crl);
        test_pki_empty(); /* nothing trusted, the GDS's CA in the field Trust */
        missing_list_then_cleared(T.ca, crl);
        sign_out();
        test_pki_empty();
    }
    g_free(ca);
    g_free(crl);
}

/* ---- a server that does not send its CA's certificate ---- */

#define PLAIN_URL "opc.tcp://127.0.0.1:5904"
#define PLAIN_URI "urn:opengds:test:ui-signin:plain"

static UA_Server *plain;
static gint plainRunning;

static gpointer plain_loop(gpointer data) {
    (void)data;
    while(g_atomic_int_get(&plainRunning))
        (void)UA_Server_run_iterate(plain, true);
    return NULL;
}

/* An open62541 server with a certificate of a CA made here */
static gboolean plain_start(void) {
    test_cert ca = {0}, leaf = {0};
    unsigned char *kd = NULL;
    int kl = -1;
    if(test_cert_make(&ca, "Plain CA", NULL, NULL, -60, 0) &&
       test_cert_make(&leaf, "Plain server", &ca, PLAIN_URI, -60, 0))
        kl = i2d_PrivateKey(leaf.key, &kd);
    gboolean ok = kl > 0;
    if(ok) {
        gsize cl = 0;
        const void *cd = g_bytes_get_data(leaf.der, &cl);
        const UA_ByteString cert = {cl, (UA_Byte *)(uintptr_t)cd}, key = {(size_t)kl, kd};
        UA_ServerConfig sc;
        memset(&sc, 0, sizeof(sc));
        static const UA_UsernamePasswordLogin login = {UA_STRING_STATIC("admin"),
                                                       UA_STRING_STATIC("unused")};
        ok = UA_ServerConfig_setDefaultWithSecurityPolicies(&sc, 5904, &cert, &key, NULL, 0, NULL,
                                                            0, NULL, 0) == UA_STATUSCODE_GOOD &&
             UA_AccessControl_default(&sc, false, NULL, 1, &login) == UA_STATUSCODE_GOOD;
        UA_String_clear(&sc.applicationDescription.applicationUri);
        sc.applicationDescription.applicationUri = UA_STRING_ALLOC(PLAIN_URI);
        if(ok) {
            plain = UA_Server_newWithConfig(&sc);
            ok = plain && UA_Server_run_startup(plain) == UA_STATUSCODE_GOOD;
        } else {
            UA_ServerConfig_clear(&sc);
        }
    }
    OPENSSL_free(kd);
    test_cert_free(&leaf);
    test_cert_free(&ca);
    return ok;
}

static void trust_without_ca(void) {
    static const char needsCa[] =
        "The server's certificate is trusted, but the server did not send all CA certificates "
        "above it. Choose the missing CA certificate in the field Trust and connect again, or "
        "ask the server's administrator for it.";
    test_pki_empty();
    if(!CHECK(plain_start()))
        return;
    g_atomic_int_set(&plainRunning, 1);
    GThread *t = g_thread_new("plain", plain_loop, NULL);
    const char *right = T.url;
    T.url = PLAIN_URL;
    dialog d = {0};
    if(open_with(&d, "", "")) {
        press(d.connect);
        GtkWidget *trust = NULL;
        if(CHECK(wait_for(asked)) && CHECK((trust = answer("Trust this server")) != NULL)) {
            press(trust);
            check_said(needsCa); /* the first failure after it says what is missing */
            /* and Connect again: one more fetch, and no endless round */
            press(d.connect);
            check_said(needsCa);
            CHECK(!asked());
        }
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);
    T.url = right;
    g_atomic_int_set(&plainRunning, 0);
    g_thread_join(t);
    (void)UA_Server_run_shutdown(plain);
    UA_Server_delete(plain);
    test_pki_empty();
}

static void test_texts(void) {
    printf("=== 11. what the dialog says\n");
    sign_out();
    dialog d = {0};
    if(open_dialog(&d, "")) {
        GtkWidget *root = GTK_WIDGET(d.win);
        CHECK(fill(root, "opc.tcp://host:4840", ""));
        press(d.connect);
        CHECK(strcmp(said(), "Enter your user name and password. Write the server address as "
                             "opc.tcp://host:port.") == 0);
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);

    if(open_dialog(&d, "not the password")) {
        press(d.connect);
        check_said("Connecting failed: the user name or password is wrong, or this user may not "
                   "sign in here. After too many failed sign-ins OpenGDS refuses the right "
                   "password too, for five minutes or longer. (BadUserAccessDenied)");
        press(d.cancel);
    }
    g_clear_weak_pointer(&d.win);

    trust_without_ca();
}

/* ---- the program ---- */

static void nothing(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v, (void)data;
}

static void on_activate(GtkApplication *app, gpointer data) {
    (void)data;
    static const char *const names[] = {"connect", "disconnect"};
    for(size_t i = 0; i < G_N_ELEMENTS(names); i++) {
        GSimpleAction *a = g_simple_action_new(names[i], NULL);
        g_signal_connect(a, "activate", G_CALLBACK(nothing), NULL);
        g_action_map_add_action(G_ACTION_MAP(app), G_ACTION(a));
        g_object_unref(a);
    }
    GBytes *own = NULL, *key = NULL;
    GError *e = NULL;
    if(!CHECK(ogui_pki_own("signin-test", &own, &key, &e))) {
        g_clear_error(&e);
        return;
    }
    T.session = ogui_session_new(own, key);
    g_bytes_unref(own);
    g_bytes_unref(key);
    T.shell = ogui_shell_new(app, PRODUCT);
    T.m = ogm_manager_new(app, T.shell, T.session);
    gtk_window_present(ogui_shell_window(T.shell));
    (void)first_widget(GTK_WIDGET(ogui_shell_window(T.shell)), watch, NULL);
    CHECK(watched > 0);

    if(T.close) {
        test_form(app);
        test_closed_while_pending(app);
        test_destroyed_dialog();
        test_cancelled();
        test_cancelled_question();
    } else {
        test_trust_without_file();
        test_cancel_and_retry();
        CHECK_EQ_INT(saidFailed, 0);
        test_failed_over_session();
        test_overtaken();
        test_failed_reading();
        test_wrong_host();
        test_texts();
        test_missing_crl();
    }

    gtk_window_destroy(ogui_shell_window(T.shell));
    g_object_unref(T.session);
}

int main(int argc, char **argv) {
    if(argc != 6 && !(argc == 7 && strcmp(argv[6], "close") == 0)) {
        fprintf(stderr,
                "usage: test_ogui_signin URL CA_DER CRL_DER PASSWORD_FILE SERVER_PID [close]\n");
        return 2;
    }
    T.url = argv[1];
    T.close = argc == 7;
    T.ca = argv[2];
    T.crl = argv[3];
    T.server = (pid_t)g_ascii_strtoll(argv[5], NULL, 10);
    CHECK(T.server > 1);
    CHECK(g_file_get_contents(argv[4], &T.password, NULL, NULL));
    if(T.server <= 1 || !T.password)
        return CHECK_DONE();
    g_strchomp(T.password);
    T.app = gtk_application_new("org.opengds.SigninTest", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(T.app, "activate", G_CALLBACK(on_activate), NULL);
    CHECK_EQ_INT(g_application_run(G_APPLICATION(T.app), 1, argv), 0);
    g_object_unref(T.app);
    g_free(T.password);
    return CHECK_DONE();
}
