/* OpenGDS Manager's pages (src/ui/gds) in a window of the test process,
 * against a real opengdsd (run_ogm_pages.sh, which makes the certificates
 * and lists and leaves two requests waiting). It drives the widgets as a
 * person does; a second session of its own is the other administrator.
 *
 *   T1  a form stays open until the server has accepted what it holds
 *   T2  the trust list: certificates, CAs and revocation lists, the texts of
 *       the refusals, and the lists as the server holds them afterwards
 *   T3  the search field shows the page's own filter
 *   T4  Pause changes its own button
 *   T5  the comment belongs to one request, and Reject sends it
 *   T8  an export that fails says so: the trust list's, the audit log's and
 *       the certificate viewer's
 *   T9  an empty view says why, a collapsed tree item and the Enable label
 *   T10 the columns of the applications, the requests and the audit log at
 *       1360 px
 *   T12 a form that waits for its answer: Cancel, Disconnect, another
 *       sign-in and a lost connection
 *
 * The server is stopped (SIGSTOP) while an answer has to be held back, and
 * the last step kills it. With OGM_SHOTS set, pictures of the forms and
 * messages go to that directory.
 * Usage: test_ogm_pages URL CA_DER CRL_DER PASSWORD_FILE SERVER_PID PKI_DIR
 * SPDX-License-Identifier: MPL-2.0 */
#include <gtk/gtk.h>
#include <glib/gstdio.h>

#include <open62541/client_highlevel.h>

#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogm.h"
#include "ogm_internal.h"
#include "ogui_cert.h"
#include "ogui_dialog.h"
#include "ogui_nav.h"
#include "ogui_pki.h"
#include "ogui_session.h"
#include "ogui_shell.h"

#include "common/banned.h"

#define WIDGETS_MAX 100000u
#define WAIT_SECONDS 30
#define PW16 "a-password-of-16"
#define NAME_TAKEN "A user with this name exists already."
#define NAME_REFUSED                                                                             \
    "The server refused the user name or the description. OpenGDS allows letters, digits and . " \
    "_ - @ in a name, at most 64 characters."
/* columns of the trust list's and the applications' tables */
#define T_CRL 4
#define C_NAME 1
#define C_STATUS 6
#define C_URI 3
/* of the requests' table */
#define R_APP 1
#define R_URI 2
/* and of the audit log's */
#define A_TIME 0
#define A_RESULT 5

static struct {
    const char *url, *ca, *crl, *pki;
    char *password;
    pid_t server;
    GBytes *own, *key;
    GtkApplication *app;
    OguiShell *shell;
    OguiSession *session, *second;
    OgmManager *m;
    /* what the job observer saw */
    guint jobs;
    int tlOp;       /* the last trust list job's op, -1: none */
    int response;   /* the last answer to a request, -1: none */
    char comment[64];
    guint reported; /* waiting requests the session has reported, see sign_in_late */
} T;

/* ---- widgets and windows ---- */

typedef gboolean (*widget_test)(GtkWidget *w, const char *what);

/* The next widget of `root`'s tree after `w`, parents before children. */
static GtkWidget *next_widget(GtkWidget *root, GtkWidget *w) {
    GtkWidget *next = gtk_widget_get_first_child(w);
    while(!next && w != root) {
        next = gtk_widget_get_next_sibling(w);
        w = gtk_widget_get_parent(w);
    }
    return next;
}

/* The n-th widget (from 0) that passes, or NULL. */
static GtkWidget *nth_widget(GtkWidget *root, widget_test test, const char *what, guint n) {
    GtkWidget *w = root;
    for(guint i = 0; w && i < WIDGETS_MAX; i++, w = next_widget(root, w))
        if(test(w, what) && n-- == 0)
            return w;
    return NULL;
}

static guint count_widgets(GtkWidget *root, widget_test test, const char *what) {
    guint n = 0;
    GtkWidget *w = root;
    for(guint i = 0; w && i < WIDGETS_MAX; i++, w = next_widget(root, w))
        if(test(w, what))
            n++;
    return n;
}

static gboolean is_entry(GtkWidget *w, const char *u) {
    (void)u;
    return GTK_IS_ENTRY(w);
}

static gboolean is_password(GtkWidget *w, const char *u) {
    (void)u;
    return GTK_IS_PASSWORD_ENTRY(w);
}

static gboolean is_drop_down(GtkWidget *w, const char *u) {
    (void)u;
    return GTK_IS_DROP_DOWN(w);
}

static gboolean is_grid(GtkWidget *w, const char *u) {
    (void)u;
    return GTK_IS_GRID(w);
}

static gboolean has_class(GtkWidget *w, const char *name) {
    return gtk_widget_has_css_class(w, name);
}

static gboolean has_label(GtkWidget *w, const char *text) {
    return GTK_IS_LABEL(w) && strcmp(gtk_label_get_text(GTK_LABEL(w)), text) == 0;
}

static gboolean has_placeholder(GtkWidget *w, const char *text) {
    return GTK_IS_ENTRY(w) && g_strcmp0(gtk_entry_get_placeholder_text(GTK_ENTRY(w)), text) == 0;
}

static GtkWindow *main_window(void) {
    return ogui_shell_window(T.shell);
}

/* The n-th visible window besides the program's own. */
static GtkWindow *extra(guint n) {
    GtkWindow *found = NULL;
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops) && !found; i++) {
        GtkWindow *w = g_list_model_get_item(tops, i);
        if(w != main_window() && gtk_widget_get_visible(GTK_WIDGET(w)) && n-- == 0)
            found = w;
        g_object_unref(w);
    }
    return found;
}

static guint extras(void) {
    guint n = 0;
    while(n < 16 && extra(n))
        n++;
    return n;
}

static void close_extras(void) {
    for(guint i = 0; i < 16 && extra(0); i++)
        gtk_window_destroy(extra(0));
}

/* The window shows a label with exactly this text. */
static gboolean shows(GtkWindow *w, const char *text) {
    return w && nth_widget(GTK_WIDGET(w), has_label, text, 0);
}

/* Some label of the window holds this text. */
static gboolean holds(GtkWindow *win, const char *text) {
    GtkWidget *root = GTK_WIDGET(win), *w = root;
    for(guint i = 0; w && i < WIDGETS_MAX; i++, w = next_widget(root, w))
        if(GTK_IS_LABEL(w) && strstr(gtk_label_get_text(GTK_LABEL(w)), text))
            return TRUE;
    return FALSE;
}

static GtkWidget *button(GtkWindow *w, const char *label) {
    GtkWidget *l = w ? nth_widget(GTK_WIDGET(w), has_label, label, 0) : NULL;
    return l ? gtk_widget_get_ancestor(l, GTK_TYPE_BUTTON) : NULL;
}

static gboolean press(GtkWindow *w, const char *label) {
    GtkWidget *b = button(w, label);
    if(b)
        g_signal_emit_by_name(b, "clicked");
    return b != NULL;
}

/* A picture of the window, for a person to look at. */
static void shot(GtkWindow *win, const char *name) {
    const char *dir = g_getenv("OGM_SHOTS");
    if(!dir || !win)
        return;
    GtkWidget *w = GTK_WIDGET(win);
    for(int i = 0; i < 40; i++) { /* laid out and drawn */
        (void)g_main_context_iteration(NULL, FALSE);
        g_usleep(10000);
    }
    int width = gtk_widget_get_width(w), height = gtk_widget_get_height(w);
    if(width <= 0 || height <= 0)
        return;
    GdkPaintable *pt = gtk_widget_paintable_new(w);
    GtkSnapshot *s = gtk_snapshot_new();
    gdk_paintable_snapshot(pt, s, width, height);
    GskRenderNode *node = gtk_snapshot_free_to_node(s);
    GskRenderer *r = gtk_native_get_renderer(GTK_NATIVE(win));
    if(node && r) {
        graphene_rect_t rect = GRAPHENE_RECT_INIT(0, 0, (float)width, (float)height);
        GdkTexture *t = gsk_renderer_render_texture(r, node, &rect);
        char *path = g_strdup_printf("%s/%s.png", dir, name);
        CHECK(gdk_texture_save_to_png(t, path));
        g_free(path);
        g_object_unref(t);
    }
    if(node)
        gsk_render_node_unref(node);
    g_object_unref(pt);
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

static void run_for(guint ms) {
    gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;
    while(g_get_monotonic_time() < end)
        if(!g_main_context_iteration(NULL, FALSE))
            g_usleep(5000);
}

static gboolean idle(void) {
    return ogm_manager_idle(T.m);
}

static gboolean settled(void) {
    return !T.m->busy;
}

static gboolean settle(void) {
    gboolean ok = CHECK(wait_for(idle));
    run_for(50);
    return ok;
}

static gboolean two_requests(void) {
    return idle() && g_hash_table_size(T.m->pending) == 2;
}

/* the request's dialog has gone, which an event says */
static gboolean one_request(void) {
    return idle() && g_hash_table_size(T.m->pending) == 1;
}

/* ---- the sessions ---- */

typedef struct {
    gboolean done;
    guint32 status;
} answer;

static void on_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s;
    answer *a = data;
    a->done = TRUE;
    a->status = status;
}

static answer *waiting; /* for answered() */

static gboolean answered(void) {
    return waiting->done;
}

static UA_StatusCode wait_answer(answer *a) {
    waiting = a;
    UA_StatusCode r = CHECK(wait_for(answered)) ? a->status : UA_STATUSCODE_BADTIMEOUT;
    waiting = NULL; /* a is the caller's, on its stack */
    return r;
}

/* A job of the other administrator. */
static UA_StatusCode other_run(OguiJobFunc job, gpointer data) {
    answer a = {0};
    ogui_session_run(T.second, job, data, NULL, on_done, &a);
    return wait_answer(&a);
}

static void connect_as(OguiSession *s, const char *user, answer *a) {
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(T.url);
    p->kind = OGUI_SIGNIN_USERNAME;
    p->user = g_strdup(user);
    p->password = g_bytes_new(T.password, strlen(T.password));
    p->events = TRUE;
    GError *e = NULL;
    GBytes *ca = ogui_pki_load_der(T.ca, &e), *crl = e ? NULL : ogui_pki_load_der(T.crl, &e);
    if(CHECK(ca && crl)) {
        g_ptr_array_add(p->trust, ca);
        g_ptr_array_add(p->crls, crl);
        ogui_session_connect(s, p, on_done, a);
    } else {
        a->done = TRUE;
    }
    g_clear_error(&e);
    ogui_connect_params_free(p);
}

static void on_reported(OguiSession *s, OguiEvent *e, gpointer data) {
    (void)s, (void)data;
    if(e->conditionId && e->retain && g_strcmp0(e->conditionName, "CertificateRequest") == 0)
        T.reported++;
}

static gboolean both_reported(void) {
    return T.reported >= 2;
}

/* A program that embeds the pages may call ogm_manager_connected a moment
 * after its sign-in was answered. The server reports the waiting requests
 * right after the sign-in: they must still be known afterwards. */
static void sign_in_late(const char *user) {
    answer a = {0};
    T.reported = 0;
    connect_as(T.session, user, &a);
    CHECK_EQ_INT(wait_answer(&a), UA_STATUSCODE_GOOD);
    CHECK(wait_for(both_reported));
    ogm_manager_connected(T.m);
    (void)settle();
}

static void sign_out(void) {
    ogui_session_disconnect(T.session);
    ogm_manager_disconnected(T.m);
}

static void sign_in(const char *user) {
    answer a = {0};
    connect_as(T.session, user, &a);
    CHECK_EQ_INT(wait_answer(&a), UA_STATUSCODE_GOOD);
    ogm_manager_connected(T.m);
    (void)settle();
}

static void observe(OguiJobFunc job, gpointer data, gpointer unused) {
    (void)unused;
    T.jobs++;
    if(job == ogm_job_trust_list) {
        T.tlOp = (int)((const ogm_tl_job *)data)->op;
    } else if(job == ogm_job_respond) {
        const ogm_respond_job *j = data;
        T.response = (int)j->response;
        (void)g_strlcpy(T.comment, j->comment ? j->comment : "", sizeof(T.comment));
    }
}

/* ---- pages and tables ---- */

static OgmPage *page(const char *id) {
    return ogm_find_page(T.m, id);
}

static GtkWidget *table_of(const char *pageId) {
    return g_object_get_data(G_OBJECT(page(pageId)->widget), "ogm-table");
}

static guint rows(const char *pageId) {
    return g_list_model_get_n_items(G_LIST_MODEL(ogui_table_store(table_of(pageId))));
}

/* The row's id, or "" when there is none. */
static const char *row_id(const char *pageId, guint i) {
    static char id[256];
    OguiRow *r = g_list_model_get_item(G_LIST_MODEL(ogui_table_store(table_of(pageId))), i);
    (void)g_strlcpy(id, r ? ogui_row_get_id(r) : "", sizeof(id));
    g_clear_object(&r);
    return id;
}

/* The row, borrowed, or NULL. */
static OguiRow *row_at(const char *pageId, guint i) {
    OguiRow *r = g_list_model_get_item(G_LIST_MODEL(ogui_table_store(table_of(pageId))), i);
    if(r)
        g_object_unref(r); /* the store keeps it */
    return r;
}

static gboolean has_row(const char *pageId, const char *id) {
    return ogui_table_find(table_of(pageId), id, NULL) != NULL;
}

/* Is there a row whose text in `column` is this? */
static gboolean has_text(const char *pageId, guint column, const char *text) {
    GListModel *st = G_LIST_MODEL(ogui_table_store(table_of(pageId)));
    gboolean found = FALSE;
    for(guint i = 0; i < g_list_model_get_n_items(st) && !found; i++) {
        OguiRow *r = g_list_model_get_item(st, i);
        found = g_strcmp0(ogui_row_get_text(r, column), text) == 0;
        g_object_unref(r);
    }
    return found;
}

static void act(const char *action) {
    g_action_group_activate_action(G_ACTION_GROUP(main_window()), action, NULL);
}

static gboolean can(const char *action) {
    return g_action_group_get_action_enabled(G_ACTION_GROUP(main_window()), action);
}

static void open_page(const char *nav) {
    CHECK(ogm_manager_open(T.m, nav));
    (void)settle();
}

/* ---- forms ---- */

static GtkWindow *form(void) {
    return extra(0);
}

static void set_entry(GtkWindow *w, widget_test kind, guint n, const char *text) {
    GtkWidget *e = w ? nth_widget(GTK_WIDGET(w), kind, NULL, n) : NULL;
    if(CHECK(e != NULL))
        gtk_editable_set_text(GTK_EDITABLE(e), text);
}

static const char *entry_text(GtkWindow *w, guint n) {
    GtkWidget *e = w ? nth_widget(GTK_WIDGET(w), is_entry, NULL, n) : NULL;
    return e ? gtk_editable_get_text(GTK_EDITABLE(e)) : "";
}

/* The text under the fields, "" when there is none. */
static const char *hint_text(GtkWindow *w) {
    GtkWidget *h = w ? nth_widget(GTK_WIDGET(w), has_class, "ogui-fail", 0) : NULL;
    return h && gtk_widget_get_visible(h) ? gtk_label_get_text(GTK_LABEL(h)) : "";
}

static void ok(GtkWindow *w) {
    if(CHECK(w != NULL)) {
        GtkWidget *b = gtk_window_get_default_widget(w);
        if(CHECK(b != NULL))
            g_signal_emit_by_name(b, "clicked");
    }
}

/* Name, both passwords, OK; then everything the server has to say. */
static void add_user(GtkWindow *w, const char *name, const char *password) {
    set_entry(w, is_entry, 0, name);
    set_entry(w, is_password, 0, password);
    set_entry(w, is_password, 1, password);
    T.jobs = 0;
    ok(w);
}

static void open_user_form(void) {
    close_extras();
    act("user-add");
    CHECK_EQ_INT(extras(), 1);
}

/* The form is still open, with this under its fields. */
static void check_refused(const char *want) {
    (void)settle();
    CHECK_EQ_INT(extras(), 1);
    if(!CHECK(strcmp(hint_text(form()), want) == 0))
        printf("the hint is \"%s\", not \"%s\"\n", hint_text(form()), want);
}

/* A new client, ready for OK. */
static void fill_register(const char *name, const char *uri) {
    close_extras();
    act("app-register");
    GtkWidget *type = form() ? nth_widget(GTK_WIDGET(form()), is_drop_down, NULL, 0) : NULL;
    if(CHECK(type != NULL))
        gtk_drop_down_set_selected(GTK_DROP_DOWN(type), 1); /* Client */
    set_entry(form(), is_entry, 0, name);
    set_entry(form(), is_entry, 1, uri);
}

/* ---- T1 ---- */

#define PASSWORD_REFUSED "The server refused the password: it is too short or too long."

/* The other forms: a server whose PasswordLength is not known, a password,
 * and a registration that is changed. */
static void more_forms(void) {
    ogm_user_form(T.m, 0, 0, NULL, NULL);
    CHECK(!shows(form(), "At least 15 characters."));
    add_user(form(), "jo2", "");
    CHECK_EQ_INT(T.jobs, 0);
    CHECK(strcmp(hint_text(form()), "Enter a password.") == 0);
    add_user(form(), "jo2", "abc");
    check_refused(PASSWORD_REFUSED);
    close_extras();

    open_page("access.users");
    CHECK(ogm_manager_select(T.m, "1:jo"));
    run_for(100);
    act("user-password");
    set_entry(form(), is_password, 0, "123456789");
    set_entry(form(), is_password, 1, "123456789");
    T.jobs = 0;
    ok(form());
    CHECK_EQ_INT(T.jobs, 0);
    CHECK(strcmp(hint_text(form()), "Use a password of 15 characters or more.") == 0);
    set_entry(form(), is_password, 0, PW16);
    set_entry(form(), is_password, 1, PW16);
    ok(form());
    (void)settle();
    CHECK_EQ_INT(extras(), 0);
    close_extras();
    ogm_password_form(T.m, "jo", 0, 0, NULL, NULL);
    set_entry(form(), is_password, 0, "abc");
    set_entry(form(), is_password, 1, "abc");
    ok(form());
    check_refused(PASSWORD_REFUSED);
    close_extras();

    open_page("apps");
    GListModel *st = G_LIST_MODEL(ogui_table_store(table_of("apps")));
    for(guint i = 0; i < g_list_model_get_n_items(st); i++) {
        OguiRow *r = g_list_model_get_item(st, i);
        if(strcmp(ogui_row_get_text(r, C_NAME), "Pump station 7") == 0)
            CHECK(ogui_table_select(table_of("apps"), ogui_row_get_id(r)));
        g_object_unref(r);
    }
    run_for(100);
    act("app-edit");
    set_entry(form(), is_entry, 0, "  Pump station 9  ");
    ok(form());
    (void)settle();
    CHECK_EQ_INT(extras(), 0);
    CHECK(has_text("apps", C_NAME, "Pump station 9"));
    close_extras();
}

static void test_forms(void) {
    printf("=== T1. forms\n");
    open_page("access.users");
    char pw9[10] = "123456789";

    open_user_form();
    CHECK(shows(form(), "At least 15 characters."));
    CHECK(shows(form(), "Letters, digits and . _ - @, at most 64 characters."));
    add_user(form(), "admin", PW16);
    check_refused(NAME_TAKEN);
    CHECK(strcmp(entry_text(form(), 0), "admin") == 0);
    shot(form(), "form-user-taken");
    add_user(form(), "a<b", PW16); /* the same form, what was typed stays */
    check_refused(NAME_REFUSED);
    shot(form(), "form-user-refused");

    add_user(form(), "jo", pw9);
    CHECK_EQ_INT(T.jobs, 0);
    CHECK(strcmp(hint_text(form()), "Use a password of 15 characters or more.") == 0);
    shot(form(), "form-user-short-password");
    /* eight characters in sixteen bytes: the server counts characters */
    add_user(form(), "jo", "\xc3\xa4\xc3\xa4\xc3\xa4\xc3\xa4\xc3\xa4\xc3\xa4\xc3\xa4\xc3\xa4");
    CHECK_EQ_INT(T.jobs, 0);
    CHECK(strcmp(hint_text(form()), "Use a password of 15 characters or more.") == 0);
    char pw257[258];
    memset(pw257, 'x', sizeof(pw257) - 1);
    pw257[sizeof(pw257) - 1] = '\0';
    add_user(form(), "jo", pw257);
    CHECK_EQ_INT(T.jobs, 0);
    CHECK(strcmp(hint_text(form()), "Use a password of at most 256 characters.") == 0);

    add_user(form(), "jo", PW16);
    (void)settle();
    CHECK_EQ_INT(extras(), 0);
    CHECK(has_row("access.users", "1:jo"));
    close_extras();

    open_page("apps");
    fill_register("Pump ", "urn:test:pump 7"); /* the server refuses the space */
    ok(form());
    (void)settle();
    CHECK_EQ_INT(extras(), 1);
    CHECK(*hint_text(form()) != '\0');
    shot(form(), "form-register-refused");
    GtkWidget *name = form() ? nth_widget(GTK_WIDGET(form()), is_entry, NULL, 0) : NULL;
    if(CHECK(name != NULL)) {
        int pos = -1;
        gtk_editable_insert_text(GTK_EDITABLE(name), "station 7", -1, &pos);
        if(!CHECK(strcmp(entry_text(form(), 0), "Pump station 7") == 0))
            printf("the name field reads \"%s\"\n", entry_text(form(), 0));
        set_entry(form(), is_entry, 1, "urn:test:pump7");
        ok(form());
        (void)settle();
        CHECK_EQ_INT(extras(), 0);
        CHECK(has_text("apps", C_NAME, "Pump station 7"));
    }
    close_extras();
    more_forms();
}

/* ---- T2 ---- */

/* The certificates and lists the script made (DER). */
static GBytes *pki(const char *name, gboolean crl) {
    char *path = g_build_filename(T.pki, name, NULL);
    GFile *f = g_file_new_for_path(path);
    GError *e = NULL;
    GBytes *b = ogm_load_pki_file(f, crl, &e);
    if(!CHECK(b != NULL)) {
        printf("%s: %s\n", path, e ? e->message : "?");
        b = g_bytes_new(NULL, 0);
    }
    g_clear_error(&e);
    g_object_unref(f);
    g_free(path);
    return b;
}

static struct {
    GBytes *ca1, *ca1b, *gdslike, *gdsca, *ca2, *leaf, *leaf2, *other, *oldca, *sub;
    GBytes *crl1, *crl2, *crl4, *delta3, *crlb, *deltaCa2, *crlCa2, *crlGdslike, *crlLost;
} K;

static void load_pki(void) {
    static const struct {
        GBytes **to;
        const char *file;
        gboolean crl;
    } files[] = {
        {&K.ca1, "ca1.der", FALSE},          {&K.ca1b, "ca1b.der", FALSE},
        {&K.gdslike, "gdslike.der", FALSE},  {&K.ca2, "ca2.der", FALSE},
        {&K.leaf, "leaf.der", FALSE},        {&K.leaf2, "leaf2.der", FALSE},
        {&K.other, "other.der", FALSE},      {&K.oldca, "oldca.der", FALSE},
        {&K.sub, "sub.der", FALSE},          {&K.crl1, "crl1.der", TRUE},
        {&K.crl2, "crl2.der", TRUE},         {&K.crl4, "crl4.der", TRUE},
        {&K.delta3, "delta3.der", TRUE},     {&K.crlb, "crlb.der", TRUE},
        {&K.deltaCa2, "delta-ca2.der", TRUE}, {&K.crlCa2, "crl-ca2.der", TRUE},
        {&K.crlGdslike, "crl-gdslike.der", TRUE}, {&K.crlLost, "crl-lost.der", TRUE},
    };
    for(size_t i = 0; i < G_N_ELEMENTS(files); i++)
        *files[i].to = pki(files[i].file, files[i].crl);
    GFile *f = g_file_new_for_path(T.ca);
    K.gdsca = ogm_load_pki_file(f, FALSE, NULL);
    CHECK(K.gdsca != NULL);
    g_object_unref(f);
}

static void thumb(GBytes *der, char *out, size_t len) {
    gsize n = 0;
    const unsigned char *d = g_bytes_get_data(der, &n);
    ogui_cert_info c;
    CHECK(ogui_cert_parse(d, n, &c));
    (void)g_strlcpy(out, c.sha1, len);
}

static UA_TrustListDataType seen; /* the list as the other administrator read it */
static gboolean listRead;

static void on_list(UA_TrustListDataType *tl, guint32 status, gpointer data) {
    (void)data;
    CHECK_EQ_INT(status, UA_STATUSCODE_GOOD);
    UA_TrustListDataType_clear(&seen);
    if(tl) {
        seen = *tl;
        UA_free(tl);
    }
    listRead = TRUE;
}

static gboolean list_read(void) {
    return listRead;
}

static void read_list(void) {
    listRead = FALSE;
    ogui_session_read_trust_list(T.second, ogm_trust_list_id(T.m->ns), on_list, NULL);
    CHECK(wait_for(list_read));
}

static gboolean among(const UA_ByteString *a, size_t n, GBytes *b) {
    gsize len = 0;
    const void *d = g_bytes_get_data(b, &len);
    for(size_t i = 0; i < n; i++)
        if(a[i].length == len && memcmp(a[i].data, d, len) == 0)
            return TRUE;
    return FALSE;
}

#define TRUSTED_CERT(b) among(seen.trustedCertificates, seen.trustedCertificatesSize, b)
#define ISSUER_CERT(b) among(seen.issuerCertificates, seen.issuerCertificatesSize, b)
#define TRUSTED_CRL(b) among(seen.trustedCrls, seen.trustedCrlsSize, b)
#define ISSUER_CRL(b) among(seen.issuerCrls, seen.issuerCrlsSize, b)

/* How many lists of the trusted part the CA signed. */
static guint signed_by(GBytes *ca) {
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(ca, &len);
    guint n = 0;
    for(size_t i = 0; i < seen.trustedCrlsSize; i++)
        if(ogui_crl_signed_by(seen.trustedCrls[i].data, seen.trustedCrls[i].length, d, len))
            n++;
    return n;
}

/* The certificate's "Revocation list" cell reads exactly this. */
static void cell(GBytes *ca, const char *want, const char *who) {
    char id[OGUI_THUMB_MAX];
    thumb(ca, id, sizeof(id));
    OguiRow *r = ogui_table_find(table_of("groups.app"), id, NULL);
    const char *got = r ? ogui_row_get_text(r, T_CRL) : "(no row)";
    gboolean right = g_strcmp0(got, want) == 0;
    /* "Current, empty, <more>" is not what is asked for */
    if(!CHECK(right))
        printf("%s: the cell reads \"%s\", not \"%s\"\n", who, got, want);
}

static void add_bytes(UA_ByteString **a, size_t *n, GBytes *b) {
    gsize len = 0;
    const void *d = g_bytes_get_data(b, &len);
    UA_ByteString s = {len, (UA_Byte *)(uintptr_t)d};
    CHECK_EQ_INT(UA_Array_appendCopy((void **)a, n, &s, &UA_TYPES[UA_TYPES_BYTESTRING]),
                 UA_STATUSCODE_GOOD);
}

/* The page's choice with this label, for this certificate. */
static void add_as(GBytes *der, gboolean isCa, const char *label) {
    ogm_tl_choice c[2];
    guint n = ogm_tl_add_choices(isCa, T.m->may, c);
    for(guint i = 0; i < n; i++)
        if(strcmp(c[i].label, label) == 0) {
            T.tlOp = -1;
            ogm_trust_add_chosen(page("groups.app"), der, &c[i]);
            (void)settle();
            return;
        }
    printf("no choice \"%s\"\n", label);
    CHECK(FALSE); /* the choice is not offered */
}

static void add_crl(GBytes *crl) {
    T.tlOp = -1;
    ogm_trust_add_crl(page("groups.app"), crl);
    (void)settle();
}

/* One message window, with this heading and text; then it is closed. */
static void check_message(const char *heading, const char *text, const char *picture) {
    GtkWindow *w = extra(0);
    if(CHECK(w != NULL)) {
        if(!CHECK(shows(w, heading) && holds(w, text)))
            printf("the window \"%s\" does not say \"%s\" / \"%s\"\n", gtk_window_get_title(w),
                   heading, text);
        shot(w, picture);
    } else {
        printf("no window says \"%s\"\n", text);
    }
    CHECK_EQ_INT(extras(), 1);
    close_extras();
}

static void quiet(void) {
    if(!CHECK_EQ_INT(extras(), 0))
        shot(extra(0), "unexpected");
    close_extras();
}

/* The row's "Remove", and yes. */
static void remove_cert(GBytes *der) {
    char id[OGUI_THUMB_MAX];
    thumb(der, id, sizeof(id));
    if(!CHECK(ogui_table_select(table_of("groups.app"), id)))
        return;
    run_for(50);
    act("tl-remove");
    CHECK(press(extra(0), "Remove"));
    (void)settle();
}

static void seed(void) {
    read_list();
    ogm_tl_job *j = g_new0(ogm_tl_job, 1);
    j->ns = T.m->ns;
    j->op = OGM_TL_WRITE;
    CHECK_EQ_INT(UA_TrustListDataType_copy(&seen, &j->tl), UA_STATUSCODE_GOOD);
    add_bytes(&j->tl.trustedCertificates, &j->tl.trustedCertificatesSize, K.ca1);
    add_bytes(&j->tl.trustedCertificates, &j->tl.trustedCertificatesSize, K.ca1b);
    add_bytes(&j->tl.issuerCertificates, &j->tl.issuerCertificatesSize, K.gdslike);
    j->tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    CHECK_EQ_INT(other_run(ogm_job_trust_list, j), UA_STATUSCODE_GOOD);
    ogm_tl_job_free(j);
    page("groups.app")->refresh(page("groups.app"));
    (void)settle();
    cell(K.ca1, "Missing", "ca1");
    cell(K.ca1b, "Missing", "ca1b");
    cell(K.gdslike, "Missing", "gdslike");
}

static void other_then_crl(OguiSession *s, guint32 status, gpointer data) {
    on_done(s, status, data);
    ogm_trust_add_crl(page("groups.app"), K.crl1);
}

/* (b) the page's copy is older than the list: nothing of it is written back */
static void lost_update(void) {
    (void)settle();
    g_signal_handler_block(T.m->session, T.m->eventHandler);
    ogm_tl_job *j = g_new0(ogm_tl_job, 1);
    j->ns = T.m->ns;
    j->op = OGM_TL_ADD_CERT;
    j->cert = g_bytes_ref(K.other);
    j->trusted = TRUE;
    answer a = {0};
    T.tlOp = -1;
    ogui_session_run(T.second, ogm_job_trust_list, j, NULL, other_then_crl, &a);
    CHECK_EQ_INT(wait_answer(&a), UA_STATUSCODE_GOOD);
    (void)settle();
    g_signal_handler_unblock(T.m->session, T.m->eventHandler);
    ogm_tl_job_free(j);
    CHECK_EQ_INT(T.tlOp, OGM_TL_ADD_CRL);
    read_list();
    CHECK(TRUSTED_CRL(K.crl1));
    CHECK(TRUSTED_CERT(K.other));
    cell(K.ca1, "Current, empty", "ca1");
    cell(K.ca1b, "Missing", "ca1b");
    quiet();
}

/* (g) what is there already, and what cannot be done now */
typedef struct {
    UA_Byte mode; /* Open's: 0x01 Read, 0x06 Write and EraseExisting */
    UA_UInt32 handle;
    gboolean open;
} hold_job;

/* Open, or Close what is open: while a handle is open nobody can write, and
 * while one is open for writing nobody can read (OPC 10000-12 §7.8.2.2). */
static UA_StatusCode hold(UA_Client *c, gpointer data) {
    hold_job *h = data;
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    if(h->open)
        UA_Variant_setScalar(&in, &h->handle, &UA_TYPES[UA_TYPES_UINT32]);
    else
        UA_Variant_setScalar(&in, &h->mode, &UA_TYPES[UA_TYPES_BYTE]);
    UA_NodeId method = UA_NODEID_NUMERIC(0, h->open ? UA_NS0ID_FILETYPE_CLOSE
                                                    : UA_NS0ID_FILETYPE_OPEN);
    UA_StatusCode r = UA_Client_call(c, ogm_trust_list_id(T.m->ns), method, 1, &in, &outN, &out);
    if(r == UA_STATUSCODE_GOOD && !h->open && outN == 1 &&
       UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_UINT32]))
        h->handle = *(UA_UInt32 *)out[0].data;
    if(out)
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static void already_and_refused(void) {
    OgmPage *p = page("groups.app");
    ogm_trust_add_cert(p, K.ca1);
    check_message("The certificate is in the list already", "It is there as Trusted.",
                  "message-already-trusted");
    ogm_trust_add_cert(p, K.ca2);
    check_message("The certificate is in the list already",
                  "It is there as Issuer only. Remove it first to change that.",
                  "message-already-issuer");
    /* what the page does not know of: the job sees it */
    add_as(K.ca2, TRUE, "Add as issuer only");
    check_message("The certificate is in the list already", "Nothing was changed.",
                  "message-nothing-changed");
    add_as(K.ca2, TRUE, "Add as trusted");
    check_message("Adding the certificate", "The certificate is in the other part of the list.",
                  "message-other-part");
    add_as(K.sub, TRUE, "Add as issuer only");
    check_message("Adding the certificate", "The CA that issued this certificate is not in the list.",
                  "message-no-issuer");
    add_crl(K.crlLost);
    check_message("Adding the revocation list", "No authority in this trust list signed it.",
                  "message-no-signer");
    add_crl(K.crlCa2);
    check_message("The revocation list was not added",
                  "The trust list already holds this revocation list or a newer one",
                  "message-crl-already");
    hold_job h = {0x01, 0, FALSE}; /* another administrator reads it */
    CHECK_EQ_INT(other_run(hold, &h), UA_STATUSCODE_GOOD);
    h.open = TRUE;
    add_as(K.sub, TRUE, "Add as trusted");
    check_message("Adding the certificate", "Someone has the trust list open.", "message-open");
    add_crl(K.delta3); /* there already: nothing has to be written */
    check_message("The revocation list was not added", "already holds", "message-crl-already-open");
    CHECK_EQ_INT(other_run(hold, &h), UA_STATUSCODE_GOOD);
}

static void ca_then_lists(void) {
    printf("--- (a) a CA through the file, then its lists\n");
    add_as(K.ca2, TRUE, "Add as issuer only");
    CHECK_EQ_INT(T.tlOp, OGM_TL_ADD_CA);
    quiet();
    read_list();
    CHECK(ISSUER_CERT(K.ca2));
    cell(K.ca2, "Missing", "ca2");
    ogm_tl_job *j = g_new0(ogm_tl_job, 1);
    j->ns = T.m->ns;
    j->op = OGM_TL_ADD_CERT;
    j->cert = g_bytes_ref(K.ca2);
    CHECK_EQ_INT(other_run(ogm_job_trust_list, j), UA_STATUSCODE_BADCERTIFICATEINVALID);
    ogm_tl_job_free(j);
    add_crl(K.deltaCa2);
    quiet();
    read_list();
    CHECK(ISSUER_CRL(K.deltaCa2));
    cell(K.ca2, "Partial", "ca2");
    char id[OGUI_THUMB_MAX];
    thumb(K.ca2, id, sizeof(id));
    CHECK(ogui_table_select(table_of("groups.app"), id));
    run_for(100);
    CHECK(shows(main_window(), "The revocation lists of this authority in the trust list are a "
                               "delta or belong to one distribution point. They may not cover all "
                               "its certificates."));
    shot(main_window(), "trust-partial");
    add_crl(K.crlCa2);
    quiet();
    read_list();
    CHECK(ISSUER_CRL(K.deltaCa2) && ISSUER_CRL(K.crlCa2));
    cell(K.ca2, "Current, empty", "ca2");
}

static void test_trust(void) {
    printf("=== T2. the trust list\n");
    load_pki();
    open_page("groups.app");
    printf("--- seed\n");
    seed();

    ca_then_lists();

    printf("--- (b) another administrator in between\n");
    lost_update();

    printf("--- (c) a newer list replaces the older one\n");
    add_crl(K.crl2);
    quiet();
    read_list();
    CHECK(TRUSTED_CRL(K.crl2));
    CHECK_EQ_INT(signed_by(K.ca1), 1);
    cell(K.ca1, "Current, 1 entry", "ca1");
    add_crl(K.crlb);
    quiet();
    read_list();
    CHECK(TRUSTED_CRL(K.crl2) && TRUSTED_CRL(K.crlb));
    cell(K.ca1, "Current, 1 entry", "ca1");
    cell(K.ca1b, "Current, empty", "ca1b");
    add_crl(K.delta3);
    quiet();
    read_list();
    CHECK(TRUSTED_CRL(K.crl2) && TRUSTED_CRL(K.delta3) && TRUSTED_CRL(K.crlb));
    cell(K.ca1, "Current, 1 entry", "ca1");
    shot(main_window(), "trust-list");

    printf("--- (d) an older list\n");
    size_t lists = seen.trustedCrlsSize;
    add_crl(K.crl1);
    check_message("The revocation list was not added",
                  "The trust list already holds this revocation list or a newer one of the same "
                  "authority.",
                  "message-crl-older");
    read_list();
    CHECK(seen.trustedCrlsSize == lists && !TRUSTED_CRL(K.crl1));

    printf("--- (e) an end-entity certificate, and refusals of the whole list\n");
    /* the question, with the one way there is for it */
    ogm_trust_add_cert(page("groups.app"), K.leaf);
    run_for(200);
    shot(extra(0), "question-leaf");
    CHECK(!button(extra(0), "Add as issuer only"));
    T.tlOp = -1;
    CHECK(press(extra(0), "Add as trusted"));
    (void)settle();
    CHECK_EQ_INT(T.tlOp, OGM_TL_ADD_CERT);
    quiet();
    read_list();
    CHECK(TRUSTED_CERT(K.leaf));
    add_crl(K.crl4);
    check_message("Adding the revocation list",
                  "The list revokes a certificate that is in this trust list. Remove that "
                  "certificate first, then add the list again.",
                  "message-crl-revokes");
    add_as(K.leaf2, FALSE, "Add as trusted");
    check_message("Adding the certificate",
                  "A revocation list in this trust list names this certificate as revoked. It was "
                  "not added.",
                  "message-revoked");
    add_as(K.oldca, TRUE, "Add as issuer only");
    check_message("Adding the certificate",
                  "A certificate has expired or is not valid yet: the new one, or one that is in "
                  "this trust list already.",
                  "message-expired");
    read_list();
    CHECK(!TRUSTED_CRL(K.crl4) && !TRUSTED_CERT(K.leaf2) && !ISSUER_CERT(K.oldca));

    printf("--- (f) a list under the name of one of the server's CAs\n");
    add_crl(K.crlGdslike);
    check_message("The revocation list was not added", "names one of them as its issuer",
                  "message-server-keeps");
    read_list();
    CHECK(!ISSUER_CRL(K.crlGdslike));
    cell(K.gdslike, "Missing", "gdslike");

    printf("--- (g) there already, or not now\n");
    already_and_refused();

    printf("--- (h) removing\n");
    const char *keeps = "The server keeps this certificate: it is one of the GDS's own CA "
                        "certificates, or another certificate in the list was issued by it.";
    remove_cert(K.ca1); /* the leaf is still there */
    check_message("Removing the certificate", keeps, "message-remove-issuer");
    GBytes *const all[] = {K.leaf, K.ca1, K.ca1b, K.ca2, K.gdslike};
    for(size_t i = 0; i < G_N_ELEMENTS(all); i++) {
        remove_cert(all[i]);
        quiet();
    }
    read_list();
    CHECK(!TRUSTED_CERT(K.ca1) && !TRUSTED_CERT(K.ca1b) && !ISSUER_CERT(K.ca2));
    CHECK(!TRUSTED_CRL(K.crl2) && !TRUSTED_CRL(K.delta3) && !TRUSTED_CRL(K.crlb) &&
          !ISSUER_CRL(K.crlCa2) && !ISSUER_CRL(K.deltaCa2));
    remove_cert(K.gdsca);
    check_message("Removing the certificate", keeps, "message-remove-gds-ca");

    printf("--- (i) users who may not change it\n");
    static const char *const users[] = {"operator", "approver"};
    for(size_t i = 0; i < G_N_ELEMENTS(users); i++) {
        sign_out();
        sign_in(users[i]);
        open_page("groups.app");
        CHECK(!can("tl-add-cert") && !can("tl-add-crl"));
        ogm_trust_add_cert(page("groups.app"), K.ca2);
        check_message("The certificate cannot be added",
                      "A CA certificate goes in by writing the trust list, which this user may not "
                      "do.",
                      "message-no-right");
    }
    sign_out();
    sign_in("admin");
}

/* ---- T3 ---- */

static GtkEditable *search(void) {
    return GTK_EDITABLE(ogui_shell_search(T.shell, NULL));
}

static void type(const char *text) {
    int pos = gtk_editable_get_position(search());
    gtk_editable_insert_text(search(), text, -1, &pos);
    gtk_editable_set_position(search(), pos);
}

static const char *typed(void) {
    return gtk_editable_get_text(search());
}

static const char *wanted; /* for found() */

static gboolean found(void) {
    return g_strcmp0(page("apps")->findText, wanted) == 0;
}

static void test_search(void) {
    printf("=== T3. the search field\n");
    close_extras();
    open_page("apps");
    guint all = rows("apps");
    gtk_editable_set_text(search(), "");
    type("zz");
    wanted = "zz";
    CHECK(wait_for(found));
    CHECK_EQ_INT(gtk_editable_get_position(search()), 2);
    type("z");
    CHECK(strcmp(typed(), "zzz") == 0);
    wanted = "zzz";
    CHECK(wait_for(found));
    open_page("access.users");
    open_page("apps");
    CHECK(strcmp(typed(), "zzz") == 0);
    CHECK_EQ_INT(rows("apps"), 0);

    open_page("access.users");
    gtk_editable_set_text(search(), "");
    run_for(300);
    type("adm");
    CHECK(ogm_manager_open(T.m, "access.roles")); /* before the field has reported */
    CHECK(strcmp(typed(), "") == 0);
    run_for(300);
    open_page("access.users");
    CHECK(strcmp(typed(), "adm") == 0);
    gtk_editable_set_text(search(), "");
    run_for(300);

    open_page("requests");
    const char *first = row_id("requests", 0);
    CHECK(ogm_manager_select(T.m, first));
    run_for(100);
    CHECK(can("req-goto-app"));
    act("req-goto-app");
    (void)settle();
    CHECK(strcmp(typed(), "") == 0);
    CHECK_EQ_INT(rows("apps"), all);
    OguiRow *sel = ogui_table_selected(table_of("apps"));
    CHECK(sel && (strcmp(ogui_row_get_text(sel, C_NAME), "Press 2, hall B") == 0 ||
                  strcmp(ogui_row_get_text(sel, C_NAME), "Operator HMI 1") == 0));
    run_for(300);
}

/* ---- T4 ---- */

static void test_pause(void) {
    printf("=== T4. pause\n");
    open_page("audit");
    GtkWidget *win = GTK_WIDGET(main_window());
    guint before = count_widgets(win, has_class, "ogui-tool");
    for(int i = 0; i < 3; i++)
        act("audit-pause");
    CHECK_EQ_INT(count_widgets(win, has_class, "ogui-tool"), before);
    CHECK(shows(main_window(), "Resume live view"));
    act("audit-pause");
    CHECK(shows(main_window(), "Pause live view"));
    CHECK_EQ_INT(count_widgets(win, has_class, "ogui-tool"), before);
}

/* ---- T10: columns ---- */

static GtkColumnView *view_of(const char *pageId) {
    return ogui_table_view(table_of(pageId));
}

/* A label of the table with exactly `text` that the window draws. */
static GtkLabel *cell_label(const char *pageId, const char *text) {
    GtkWidget *l = nth_widget(GTK_WIDGET(view_of(pageId)), has_label, text, 0);
    return l ? GTK_LABEL(l) : NULL;
}

static void read_whole(const char *pageId, const char *text) {
    GtkLabel *l = cell_label(pageId, text);
    if(!CHECK(l && !pango_layout_is_ellipsized(gtk_label_get_layout(l))))
        printf("%s: \"%s\" is %s\n", pageId, text, l ? "cut" : "not on the screen");
}

/* Every column is in the window: nothing to scroll to sideways. */
static void all_columns(const char *pageId) {
    GtkWidget *sw = table_of(pageId);
    GtkAdjustment *h = gtk_scrolled_window_get_hadjustment(GTK_SCROLLED_WINDOW(sw));
    double over = gtk_adjustment_get_upper(h) - gtk_adjustment_get_page_size(h);
    if(!CHECK(over < 1))
        printf("%s: %.0f px of its columns are off the screen\n", pageId, over);
}

static void cut_in_the_middle(const char *pageId, const char *text) {
    GtkLabel *l = cell_label(pageId, text);
    if(!CHECK(l && gtk_label_get_ellipsize(l) == PANGO_ELLIPSIZE_MIDDLE))
        printf("%s: \"%s\" %s\n", pageId, text, l ? "is cut at its end" : "is not on the screen");
}

static void test_columns(void) {
    printf("=== T10. columns\n");
    open_page("apps");
    run_for(300);
    char text[256];
    (void)g_strlcpy(text, ogui_row_get_text(row_at("apps", 0), C_URI), sizeof(text));
    cut_in_the_middle("apps", text);
    shot(main_window(), "columns-applications");

    open_page("requests");
    CHECK(ogm_manager_select(T.m, row_id("requests", 0)));
    run_for(300);
    all_columns("requests");
    OguiRow *r = row_at("requests", 0);
    for(guint c = 0; r && c < 6; c++) {
        (void)g_strlcpy(text, ogui_row_get_text(r, c), sizeof(text));
        if(c == R_URI)
            cut_in_the_middle("requests", text);
        else if(c != R_APP)
            read_whole("requests", text);
    }
    read_whole("requests", "Waiting");
    /* the comparison's URI, too */
    GtkWidget *cmp = nth_widget(page("requests")->widget, has_label, "Device sent", 0);
    GtkWidget *view = cmp ? gtk_widget_get_ancestor(cmp, GTK_TYPE_COLUMN_VIEW) : NULL;
    if(CHECK(view != NULL)) {
        (void)g_strlcpy(text, ogui_row_get_text(r, R_URI), sizeof(text));
        guint n = 0;
        for(GtkWidget *l; (l = nth_widget(view, has_label, text, n)) && n < 4; n++)
            CHECK(gtk_label_get_ellipsize(GTK_LABEL(l)) == PANGO_ELLIPSIZE_MIDDLE);
        CHECK(n == 2);
    }
    shot(main_window(), "columns-requests");

    open_page("audit");
    run_for(300);
    r = row_at("audit", 0);
    if(CHECK(r != NULL)) {
        (void)g_strlcpy(text, ogui_row_get_text(r, A_TIME), sizeof(text));
        /* a day and a time */
        if(!CHECK(g_regex_match_simple("^\\d\\d\\.\\d\\d\\.\\d{4} \\d\\d:\\d\\d:\\d\\d$", text, 0, 0)))
            printf("the time reads \"%s\"\n", text);
        read_whole("audit", text);
        (void)g_strlcpy(text, ogui_row_get_text(r, A_RESULT), sizeof(text));
        read_whole("audit", text);
    }
    all_columns("audit");
    shot(main_window(), "columns-audit");
}

/* ---- T5 ---- */

static GtkEditable *comment_entry(void) {
    GtkWidget *e = nth_widget(page("requests")->widget, has_placeholder, "Written to the audit log",
                              0);
    return GTK_EDITABLE(e);
}

static const char *comment(void) {
    return gtk_editable_get_text(comment_entry());
}

static void select_request(const char *id) {
    CHECK(ogm_manager_select(T.m, id));
    run_for(100);
}

static gboolean is_text_field(GtkWidget *w, const char *u) {
    (void)u;
    return GTK_IS_ENTRY(w) || GTK_IS_TEXT_VIEW(w);
}

static void test_comment(void) {
    printf("=== T5. the comment of a request\n");
    open_page("requests");
    char one[256], two[256];
    (void)g_strlcpy(one, row_id("requests", 0), sizeof(one));
    (void)g_strlcpy(two, row_id("requests", 1), sizeof(two));
    if(!CHECK(*one && *two))
        return;
    select_request(one);
    gtk_editable_set_text(comment_entry(), "");
    act("req-reject");
    CHECK(extra(0) && holds(extra(0), "No comment."));
    CHECK(press(extra(0), "Cancel"));
    run_for(100);

    gtk_editable_set_text(comment_entry(), "ab");
    gtk_editable_set_position(comment_entry(), 1);
    ogm_reload_apps(T.m); /* the table is filled again */
    (void)settle();
    CHECK(strcmp(comment(), "ab") == 0);
    CHECK_EQ_INT(gtk_editable_get_position(comment_entry()), 1);
    select_request(two);
    CHECK(strcmp(comment(), "") == 0);
    gtk_editable_set_text(comment_entry(), "c<d& \"e\"");
    act("req-reject");
    CHECK(extra(0) && holds(extra(0), "Comment for the audit log: c<d& \"e\""));
    CHECK(press(extra(0), "Cancel"));
    run_for(100);
    select_request(one);
    CHECK(strcmp(comment(), "ab") == 0);

    act("req-reject");
    GtkWindow *w = extra(0);
    if(!CHECK(w != NULL))
        return;
    CHECK_EQ_INT(count_widgets(GTK_WIDGET(w), is_text_field, NULL), 0);
    CHECK(holds(w, "Comment for the audit log: ab"));
    CHECK(holds(w, "This cannot be undone."));
    CHECK(gtk_window_get_focus(w) == button(w, "Cancel"));
    CHECK(gtk_window_get_default_widget(w) == NULL);
    shot(w, "question-reject");
    T.response = -1;
    T.comment[0] = '\0';
    CHECK(press(w, "Reject"));
    CHECK(wait_for(one_request));
    CHECK_EQ_INT(T.response, 1);
    CHECK(strcmp(T.comment, "ab") == 0);
    CHECK_EQ_INT(g_hash_table_size(T.m->pending), 1);
    CHECK(!has_row("requests", one));
    quiet();
    /* the other one still has its own, and Approve sends it */
    select_request(two);
    CHECK(strcmp(comment(), "c<d& \"e\"") == 0);
    shot(main_window(), "requests");
    T.response = -1;
    act("req-approve");
    (void)settle();
    CHECK_EQ_INT(T.response, 0);
    CHECK(strcmp(T.comment, "c<d& \"e\"") == 0);
    quiet();
}

/* ---- T12 ---- */

/* The server answers nothing until resume(). */
static gboolean stop_server(void) {
    return CHECK(kill(T.server, SIGSTOP) == 0);
}

static void resume_server(void) {
    CHECK(kill(T.server, SIGCONT) == 0);
}

static void check_waiting(void) {
    run_for(200);
    GtkWindow *w = form();
    if(!CHECK(w != NULL && extras() == 1))
        return;
    GtkWidget *grid = nth_widget(GTK_WIDGET(w), is_grid, NULL, 0);
    CHECK(grid && !gtk_widget_get_sensitive(grid));
    CHECK(!gtk_widget_get_sensitive(gtk_window_get_default_widget(w)));
    CHECK(gtk_widget_get_sensitive(button(w, "Cancel")));
}

/* A user form that waits, with this name. */
static gboolean waiting_form(const char *name) {
    open_page("access.users");
    open_user_form();
    if(!stop_server())
        return FALSE;
    add_user(form(), name, PW16);
    check_waiting();
    return TRUE;
}

static void cancelled(const char *name) {
    if(!waiting_form(name))
        return;
    (void)press(form(), "Cancel");
    CHECK_EQ_INT(extras(), 0);
    resume_server();
    (void)settle();
    quiet();
}

static gboolean disconnected(void) {
    return !T.m->connected;
}

static void test_waiting(void) {
    printf("=== T12. a form that waits for its answer\n");
    close_extras();
    cancelled("t12a");
    CHECK(has_row("access.users", "1:t12a"));
    guint users = rows("access.users");
    cancelled("admin"); /* refused: still nothing is shown */
    CHECK_EQ_INT(rows("access.users"), users);

    if(waiting_form("t12c")) { /* File > Disconnect */
        sign_out();
        CHECK_EQ_INT(extras(), 0);
        resume_server();
        CHECK(wait_for(settled));
        run_for(200);
        quiet();
        sign_in("admin");
    }
    if(waiting_form("t12d")) { /* another sign-in replaces the session */
        answer a = {0};
        connect_as(T.session, "admin", &a);
        run_for(100);
        CHECK_EQ_INT(extras(), 0);
        resume_server();
        CHECK_EQ_INT(wait_answer(&a), UA_STATUSCODE_GOOD);
        ogm_manager_connected(T.m);
        (void)settle();
        quiet();
    }
    /* an embedder may report a new connection without the old one's end */
    open_page("access.users");
    open_user_form();
    ogm_manager_connected(T.m);
    CHECK_EQ_INT(extras(), 0);
    (void)settle();
    static const char *const made[] = {"jo", "t12a", "t12c", "t12d"};
    for(size_t i = 0; i < G_N_ELEMENTS(made); i++) {
        ogm_user_job *j = ogm_user_job_new(OGM_USER_REMOVE, made[i]);
        UA_StatusCode r = other_run(ogm_job_user, j);
        /* a form that went with its connection may not have reached the server */
        CHECK(r == UA_STATUSCODE_GOOD || i >= 2);
        ogm_user_job_free(j);
    }

    /* the connection is lost: the last step that needs the server */
    open_page("apps");
    fill_register("Pump 8", "urn:test:pump8");
    if(!stop_server())
        return;
    ok(form());
    check_waiting();
    CHECK(kill(T.server, SIGKILL) == 0);
    CHECK(wait_for(disconnected));
    run_for(200);
    CHECK_EQ_INT(extras(), 1);
    CHECK(extra(0) && holds(extra(0), "The connection to the server"));
    close_extras();
}

/* ---- the rights that could not be read ---- */

/* The session ends before the job that reads the rights runs. */
static void lose_rights_read(OguiJobFunc job, gpointer data, gpointer unused) {
    observe(job, data, unused);
    if(job == ogm_job_rights)
        ogui_session_disconnect(T.session);
}

static gboolean says_read_failed(void) {
    return shows(main_window(), "Reading what this user may do failed. Choose Refresh.");
}

/* A user who holds the Role, and a request that is listed: the page does
 * not say that only that Role may decide it. */
static void test_rights_unread_listed(void) {
    const char *only = "Only a RegistrationAuthorityAdmin can read and decide requests.";
    sign_in("approver");
    CHECK(wait_for(two_requests));
    open_page("requests");
    CHECK(!says_read_failed());
    ogm_set_job_observer(T.m, lose_rights_read, NULL);
    ogm_manager_refresh(T.m);
    CHECK(wait_for(settled));
    ogm_set_job_observer(T.m, observe, NULL);
    CHECK_EQ_INT(g_hash_table_size(T.m->pending), 2);
    CHECK(says_read_failed()); /* the request whose details were read */
    /* one that came after the failure has none */
    GHashTableIter it;
    gpointer v;
    g_hash_table_iter_init(&it, T.m->pending);
    while(g_hash_table_iter_next(&it, NULL, &v)) {
        ogm_pending *q = v;
        CHECK(q->detail != NULL);
        ogm_request_job_free(q->detail);
        q->detail = NULL;
    }
    page("requests")->refresh(page("requests"));
    CHECK(says_read_failed() && !shows(main_window(), only));
    close_extras();
}

/* A session that may answer a request and may not read it (a server can give
 * the two Methods to different Roles) keeps the comment and its buttons. */
static void test_answer_without_read(void) {
    const char *only = "Only a RegistrationAuthorityAdmin can read and decide requests.";
    sign_in("approver");
    CHECK(wait_for(two_requests));
    open_page("requests");
    CHECK(wait_for(settled));
    const guint may = T.m->may;
    CHECK((may & OGM_MAY_RESPOND) != 0 && (may & OGM_MAY_READ_REQUEST) != 0);
    T.m->may = may & ~OGM_MAY_READ_REQUEST;
    GHashTableIter it;
    gpointer v;
    g_hash_table_iter_init(&it, T.m->pending);
    while(g_hash_table_iter_next(&it, NULL, &v)) {
        ogm_pending *q = v;
        if(q->detail)
            ogm_request_job_free(q->detail);
        q->detail = NULL;
    }
    page("requests")->refresh(page("requests"));
    CHECK(!shows(main_window(), only));
    CHECK(shows(main_window(), "Not shown to this user"));
    CHECK(can("req-approve") && can("req-reject"));
    CHECK(nth_widget(GTK_WIDGET(main_window()), has_placeholder, "Written to the audit log", 0) != NULL);
    /* with neither right the sentence stands in their place */
    T.m->may = may & ~(OGM_MAY_READ_REQUEST | OGM_MAY_RESPOND);
    page("requests")->refresh(page("requests"));
    CHECK(shows(main_window(), only) && !can("req-approve"));
    T.m->may = may;
    page("requests")->refresh(page("requests"));
    close_extras();
}

static void test_rights_unread(void) {
    printf("=== the rights could not be read\n");
    const char *others = "Waiting requests are shown to a RegistrationAuthorityAdmin or a "
                         "SecurityAdmin.";
    sign_out();
    sign_in("operator");
    open_page("requests");
    CHECK(shows(main_window(), others) && !says_read_failed());
    ogm_set_job_observer(T.m, lose_rights_read, NULL);
    ogm_manager_refresh(T.m);
    CHECK(wait_for(settled));
    ogm_set_job_observer(T.m, observe, NULL);
    CHECK(says_read_failed() && !shows(main_window(), others));
    close_extras();
    sign_out();
    test_rights_unread_listed();
    sign_out();
    test_answer_without_read();
    sign_out();
    sign_in("admin");
}

/* ---- a Role given to an open session ---- */

static gboolean no_requests(void) {
    return idle() && g_hash_table_size(T.m->pending) == 0;
}

static void set_approver(const UA_NodeId *role, ogm_user_op op) {
    ogm_user_job *j = ogm_user_job_new(op, "operator");
    CHECK_EQ_INT(UA_NodeId_copy(role, &j->role), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(other_run(ogm_job_user, j), UA_STATUSCODE_GOOD);
    ogm_user_job_free(j);
}

/* The rows of the Events panel that say a request awaits approval. */
static guint listed_requests(void) {
    GListModel *st = G_LIST_MODEL(ogui_table_store(T.m->events));
    guint n = 0;
    for(guint i = 0; i < g_list_model_get_n_items(st); i++) {
        OguiRow *r = g_list_model_get_item(st, i);
        const char *message = ogui_row_get_text(r, 3);
        n += message && strstr(message, "awaits approval") != NULL;
        g_object_unref(r);
    }
    return n;
}

/* The waiting requests are told to two Roles only: a session that gets one
 * sees them after Refresh, and one that loses it shows no stale list. */
static void test_role_given(void) {
    printf("=== requests and a Role given to an open session\n");
    ogm_access_job *a = g_new0(ogm_access_job, 1);
    UA_NodeId role = UA_NODEID_NULL;
    CHECK_EQ_INT(other_run(ogm_job_load_access, a), UA_STATUSCODE_GOOD);
    for(guint i = 0; a->roles && i < a->roles->len; i++) {
        const ogm_role *r = g_ptr_array_index(a->roles, i);
        if(g_strcmp0(r->name, "RegistrationAuthorityAdmin") == 0)
            CHECK_EQ_INT(UA_NodeId_copy(&r->id, &role), UA_STATUSCODE_GOOD);
    }
    ogm_access_job_free(a);
    sign_out();
    sign_in("operator");
    CHECK(no_requests() && !ogm_knows_requests(T.m));
    set_approver(&role, OGM_ROLE_ADD_IDENTITY);
    ogm_manager_refresh(T.m);
    CHECK(wait_for(two_requests));
    set_approver(&role, OGM_ROLE_REMOVE_IDENTITY);
    ogm_manager_refresh(T.m);
    CHECK(wait_for(no_requests));
    CHECK(!ogm_knows_requests(T.m));
    /* given again: the server replays what the Events panel has listed */
    CHECK_EQ_INT(listed_requests(), 2);
    set_approver(&role, OGM_ROLE_ADD_IDENTITY);
    ogm_manager_refresh(T.m);
    CHECK(wait_for(two_requests));
    run_for(200);
    CHECK_EQ_INT(listed_requests(), 2);
    set_approver(&role, OGM_ROLE_REMOVE_IDENTITY);
    ogm_manager_refresh(T.m);
    CHECK(wait_for(no_requests));
    UA_NodeId_clear(&role);
    sign_out();
    sign_in("admin");
}

/* SecurityAdmin alone is told of the requests too: the server reports them,
 * and a Refresh leaves the list as it is. */
static void test_secadmin(void) {
    printf("=== requests and a user with SecurityAdmin only\n");
    sign_out();
    sign_in("secadmin");
    CHECK(wait_for(two_requests));
    CHECK(ogm_knows_requests(T.m));
    ogm_manager_refresh(T.m);
    (void)settle();
    CHECK_EQ_INT(g_hash_table_size(T.m->pending), 2);
    CHECK(ogm_knows_requests(T.m));
    /* a second ConditionRefresh with both known: neither dropped nor doubled */
    T.reported = 0;
    ogui_session_condition_refresh(T.session);
    CHECK(wait_for(both_reported));
    run_for(200);
    CHECK_EQ_INT(g_hash_table_size(T.m->pending), 2);
    CHECK_EQ_INT(listed_requests(), 2);
    sign_out();
    sign_in("admin");
}

/* ---- T8 ---- */

static gboolean is_chooser(GtkWidget *w, const char *u) {
    (void)u;
    return GTK_IS_FILE_CHOOSER(w);
}

/* The file chooser among the windows, or NULL. */
static GtkWindow *chooser(void) {
    for(guint i = 0; i < 16 && extra(i); i++)
        if(nth_widget(GTK_WIDGET(extra(i)), is_chooser, NULL, 0))
            return extra(i);
    return NULL;
}

static gboolean chooser_open(void) {
    return chooser() != NULL;
}

static gboolean chooser_closed(void) {
    return chooser() == NULL;
}

/* The message window with this heading, or NULL. */
static GtkWindow *saying(const char *heading) {
    for(guint i = 0; i < 16 && extra(i); i++)
        if(shows(extra(i), heading))
            return extra(i);
    return NULL;
}

/* Save as `dir`/`name` in the open file chooser. */
static void save_as(const char *dir, const char *name) {
    if(!CHECK(wait_for(chooser_open)))
        return;
    GtkWindow *w = chooser();
    run_for(1000); /* it reads its folder first */
    GFile *folder = g_file_new_for_path(dir);
    G_GNUC_BEGIN_IGNORE_DEPRECATIONS /* GtkFileDialog's own window */
    CHECK(gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(w), folder, NULL));
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(w), name);
    run_for(500);
    gtk_dialog_response(GTK_DIALOG(w), GTK_RESPONSE_ACCEPT);
    G_GNUC_END_IGNORE_DEPRECATIONS
    g_object_unref(folder);
    CHECK(wait_for(chooser_closed));
    run_for(500);
}

static void open_trust_export(void) {
    act("tl-export");
}

static void open_audit_export(void) {
    act("audit-export");
}

static void open_viewer_export(void) {
    act("tl-view");
    run_for(200);
    CHECK(press(extra(0), "Export…"));
}

/* Once into a directory that takes it, once where nothing can be made. */
static void export_twice(void (*start)(void), const char *name, const char *begins,
                         const char *picture) {
    const char *heading = "The file was not written";
    char *dir = g_dir_make_tmp("ogm-export-XXXXXX", NULL);
    if(!CHECK(dir != NULL))
        return;
    char *path = g_build_filename(dir, name, NULL);
    start();
    save_as(dir, name);
    char *got = NULL;
    gsize len = 0;
    CHECK(g_file_get_contents(path, &got, &len, NULL));
    CHECK(got && len > strlen(begins) && memcmp(got, begins, strlen(begins)) == 0);
    CHECK(saying(heading) == NULL);
    close_extras();

    start();
    save_as("/proc", name);
    GtkWindow *w = saying(heading);
    if(!CHECK(w != NULL))
        printf("%s: nothing says that the file was not written\n", picture);
    shot(w, picture);
    close_extras();

    (void)g_remove(path);
    CHECK(g_rmdir(dir) == 0);
    g_free(got);
    g_free(path);
    g_free(dir);
}

static void test_export(void) {
    printf("=== T8. exports\n");
    close_extras();
    open_page("groups.app");
    char id[OGUI_THUMB_MAX]; /* the server's own CA is still there */
    thumb(K.gdsca, id, sizeof(id));
    CHECK(ogui_table_select(table_of("groups.app"), id));
    run_for(100);
    export_twice(open_trust_export, "trust.der", "\x30\x82", "message-export-trust");
    export_twice(open_viewer_export, "viewer.der", "\x30\x82", "message-export-viewer");
    export_twice(open_viewer_export, "viewer.pem", "-----BEGIN CERTIFICATE-----\n",
                 "message-export-pem");
    open_page("audit");
    export_twice(open_audit_export, "audit.csv", "Time,EventType,", "message-export-audit");
}

/* ---- T9 ---- */

static gboolean is_visible_label(GtkWidget *w, const char *text) {
    return has_label(w, text) && gtk_widget_get_mapped(w);
}

/* The main window has this label on the screen. */
static gboolean on_screen(const char *text) {
    return nth_widget(GTK_WIDGET(main_window()), is_visible_label, text, 0) != NULL;
}

static void find_on(const char *nav, const char *text) {
    open_page(nav);
    gtk_editable_set_text(search(), text);
    run_for(300);
}

/* What a user who is not told everything sees, with two requests waiting. */
static void test_notes(void) {
    printf("=== T9. empty views\n");
    const char *roles = "What each role may do";
    const char *only = "Only a RegistrationAuthorityAdmin can read and decide requests.";
    const char *certs = "The server does not show this application's certificates to this user.";
    sign_out();
    sign_in("operator");
    open_page("access.users");
    CHECK(on_screen("Only a SecurityAdmin sees the users."));
    CHECK(on_screen(roles));
    shot(main_window(), "users-operator");
    open_page("apps");
    CHECK(has_text("apps", C_STATUS, "Certificate not shown"));
    CHECK(ogui_table_select(table_of("apps"), row_id("apps", 0)));
    run_for(100);
    CHECK(on_screen(certs));
    shot(main_window(), "apps-operator");

    sign_out();
    sign_in("secadmin");
    CHECK(wait_for(two_requests));
    open_page("access.users");
    CHECK(!on_screen("Only a SecurityAdmin sees the users."));
    CHECK(rows("access.users") > 0);
    open_page("requests");
    CHECK_EQ_INT(rows("requests"), 2);
    for(guint i = 0; i < 2; i++) {
        OguiRow *r = ogui_table_find(table_of("requests"), row_id("requests", i), NULL);
        CHECK(r && strcmp(ogui_row_get_text(r, R_APP), "") == 0);
    }
    CHECK(on_screen(only));
    CHECK(!on_screen("Certificate to issue"));
    shot(main_window(), "requests-secadmin");

    sign_out();
    sign_in("admin");
    CHECK(wait_for(two_requests));
    open_page("requests");
    CHECK(!on_screen(only) && on_screen("Certificate to issue"));
    find_on("access.users", "zzz");
    CHECK(on_screen("No user matches.") && on_screen(roles));
    find_on("access.users", "");
    CHECK(!on_screen("No user matches."));
    find_on("access.roles", "zzz");
    CHECK(on_screen("No role matches."));
    find_on("access.roles", "");
    CHECK(!on_screen("No role matches."));
}

/* The toolbar's button of the selected user. */
static void user_tool(const char *id, const char *label, const char *not) {
    CHECK(ogm_manager_select(T.m, id));
    run_for(100);
    if(!CHECK(on_screen(label) && !on_screen(not)))
        printf("%s: the button does not say \"%s\"\n", id, label);
}

static void other_user(ogm_user_op op) {
    ogm_user_job *j = ogm_user_job_new(op, "t9off");
    if(op == OGM_USER_ADD) {
        j->password = g_strdup(PW16);
    } else if(op == OGM_USER_MODIFY) {
        j->setConfig = TRUE;
        j->config = 0x2; /* Disabled (OPC 10000-18 §5.2.2) */
    }
    CHECK_EQ_INT(other_run(ogm_job_user, j), UA_STATUSCODE_GOOD);
    ogm_user_job_free(j);
}

/* A collapsed item, and the button of a disabled user. */
static void test_states(void) {
    printf("=== T9. a collapsed item and a disabled user\n");
    close_extras();
    other_user(OGM_USER_ADD);
    other_user(OGM_USER_MODIFY);
    open_page("access.users");
    page("access.users")->refresh(page("access.users"));
    (void)settle();
    user_tool("1:t9off", "Enable", "Disable");
    user_tool("1:approver", "Disable", "Enable");
    user_tool("1:t9off", "Enable", "Disable");
    other_user(OGM_USER_REMOVE);

    open_page("apps");
    guint all = rows("apps");
    open_page("apps.clients");
    CHECK(rows("apps") < all);
    GtkWidget *nav = ogm_manager_nav(T.m);
    ogui_nav_item_set_expanded(ogui_nav_find(nav, "apps"), FALSE);
    run_for(200);
    CHECK_EQ_INT(rows("apps"), all);
    CHECK(g_strcmp0(ogui_nav_selected(nav), "apps") == 0);
    ogui_nav_item_set_expanded(ogui_nav_find(nav, "apps"), TRUE);
    run_for(200);
    open_page("apps.clients");
    guint clients = rows("apps");
    /* with the whole tree closed the page stays as it is */
    ogui_nav_item_set_expanded(ogui_nav_find(nav, "server"), FALSE);
    run_for(200);
    CHECK(!ogui_nav_is_shown(nav, "apps"));
    CHECK_EQ_INT(rows("apps"), clients);
    ogui_nav_item_set_expanded(ogui_nav_find(nav, "server"), TRUE);
    run_for(200);
    open_page("apps");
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
    GError *e = NULL;
    if(!CHECK(ogui_pki_own("pages-test", &T.own, &T.key, &e))) {
        g_clear_error(&e);
        return;
    }
    T.session = ogui_session_new(T.own, T.key);
    g_signal_connect(T.session, "event", G_CALLBACK(on_reported), NULL);
    T.second = ogui_session_new(T.own, T.key);
    T.shell = ogui_shell_new(app, "Pages test");
    gtk_window_set_default_size(main_window(), 1360, 860);
    T.m = ogm_manager_new(app, T.shell, T.session);
    ogm_set_job_observer(T.m, observe, NULL);
    gtk_window_present(main_window());

    answer a = {0};
    connect_as(T.second, "admin", &a);
    CHECK_EQ_INT(wait_answer(&a), UA_STATUSCODE_GOOD);
    sign_in_late("admin");
    const gboolean ready = CHECK(wait_for(two_requests));
    if(ready) {
        test_role_given();
        CHECK(wait_for(two_requests));
        test_secadmin();
        CHECK(wait_for(two_requests));
        test_rights_unread();
        CHECK(wait_for(two_requests));
        test_notes();
        CHECK(wait_for(two_requests));
        test_forms();
        close_extras();
        test_trust();
        test_export();
        test_states();
        test_search();
        test_pause();
        test_columns();
        test_comment();
        test_waiting();
        /* the server is gone */
        CHECK(ogm_manager_open(T.m, "audit"));
        run_for(300);
        CHECK(on_screen("Not connected."));
    }

    UA_TrustListDataType_clear(&seen);
    /* closing with every tab still open: none of them may switch pages over
     * widgets that are gone */
    CHECK(!ready || gtk_notebook_get_n_pages(ogui_shell_tabs(T.shell)) > 2);
    gtk_window_destroy(main_window());
    g_object_unref(T.session);
    g_object_unref(T.second);
    g_bytes_unref(T.own);
    g_bytes_unref(T.key);
}

int main(int argc, char **argv) {
    if(argc != 7) {
        fprintf(stderr,
                "usage: test_ogm_pages URL CA_DER CRL_DER PASSWORD_FILE SERVER_PID PKI_DIR\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    T.url = argv[1];
    T.ca = argv[2];
    T.crl = argv[3];
    T.server = (pid_t)g_ascii_strtoll(argv[5], NULL, 10);
    T.pki = argv[6];
    CHECK(T.server > 1);
    CHECK(g_file_get_contents(argv[4], &T.password, NULL, NULL));
    if(T.server <= 1 || !T.password)
        return CHECK_DONE();
    g_strchomp(T.password);
    T.app = gtk_application_new("org.opengds.PagesTest", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(T.app, "activate", G_CALLBACK(on_activate), NULL);
    CHECK_EQ_INT(g_application_run(G_APPLICATION(T.app), 1, argv), 0);
    g_object_unref(T.app);
    g_free(T.password);
    return CHECK_DONE();
}
