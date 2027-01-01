/* OpenGDS frontends, shared base - the sign-in dialog (ogui_signin.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_signin.h"

#include <string.h>

#include "ogui_certview.h"
#include "ogui_dialog.h"
#include "ogui_pki.h"
#include "ogui_shell.h"
#include "ogui_style.h"
#include "ogui_text.h"

#include "client/gdsc_session.h"
#include "common/url_host.h"
#include "common/banned.h"

#define RECENT_MAX 8
#define GROUP "signin"

typedef struct {
    GtkWindow *win;
    OguiSession *session;
    char *program;
    OguiSigninFunc done;
    gpointer data;
    GtkWidget *url, *recentBox, *byPassword, *byCert, *user, *password, *cert, *key, *ca, *crl;
    GtkWidget *passwordRows, *certRows;
    GtkWidget *error, *spinner, *busyLabel, *connect, *cancel;
    gboolean busy, cancelled, finished, askedTrust;
    gboolean addedIssuers; /* since Connect was pressed: tried once only */
    gboolean certSignin; /* what the last connect signed in with */
    /* The program destroyed the window. A call to the session holds a
     * reference to it, so this struct is still there for the answer. */
    gboolean destroyed;
    guint32 lastStatus; /* of the last connect */
    GtkWidget *notice; /* the renewals trusted without asking */
    /* what the status bar is to say of them once connected, kept from one
     * Connect to the next; NULL: there was none */
    char *renewed;
} signin;

/* ---- settings ---- */

static char *settings_path(const char *program) {
    char *name = g_strdup_printf("%s.ini", program);
    char *p = g_build_filename(g_get_user_config_dir(), "opengds", name, NULL);
    g_free(name);
    return p;
}

static void load_settings(signin *st) {
    GKeyFile *k = g_key_file_new();
    char *p = settings_path(st->program);
    if(g_key_file_load_from_file(k, p, G_KEY_FILE_NONE, NULL)) {
        struct {
            const char *key;
            GtkWidget *w;
        } f[] = {{"url", st->url}, {"user", st->user}, {"cert", st->cert},
                 {"key", st->key}, {"ca", st->ca},     {"crl", st->crl}};
        for(size_t i = 0; i < G_N_ELEMENTS(f); i++) {
            char *v = g_key_file_get_string(k, GROUP, f[i].key, NULL);
            if(v)
                gtk_editable_set_text(GTK_EDITABLE(f[i].w), v);
            g_free(v);
        }
        char *kind = g_key_file_get_string(k, GROUP, "kind", NULL);
        if(g_strcmp0(kind, "certificate") == 0)
            gtk_check_button_set_active(GTK_CHECK_BUTTON(st->byCert), TRUE);
        g_free(kind);
    }
    g_key_file_unref(k);
    g_free(p);
}

static char **recent_urls(const char *program, gsize *n) {
    GKeyFile *k = g_key_file_new();
    char *p = settings_path(program);
    char **l = NULL;
    if(g_key_file_load_from_file(k, p, G_KEY_FILE_NONE, NULL))
        l = g_key_file_get_string_list(k, GROUP, "recent", n, NULL);
    g_key_file_unref(k);
    g_free(p);
    if(!l) {
        *n = 0;
        l = g_new0(char *, 1);
    }
    return l;
}

static void save_settings(signin *st) {
    GKeyFile *k = g_key_file_new();
    char *p = settings_path(st->program);
    (void)g_key_file_load_from_file(k, p, G_KEY_FILE_KEEP_COMMENTS, NULL);
    const char *url = gtk_editable_get_text(GTK_EDITABLE(st->url));
    g_key_file_set_string(k, GROUP, "url", url);
    g_key_file_set_string(k, GROUP, "user", gtk_editable_get_text(GTK_EDITABLE(st->user)));
    g_key_file_set_string(k, GROUP, "cert", gtk_editable_get_text(GTK_EDITABLE(st->cert)));
    g_key_file_set_string(k, GROUP, "key", gtk_editable_get_text(GTK_EDITABLE(st->key)));
    g_key_file_set_string(k, GROUP, "ca", gtk_editable_get_text(GTK_EDITABLE(st->ca)));
    g_key_file_set_string(k, GROUP, "crl", gtk_editable_get_text(GTK_EDITABLE(st->crl)));
    g_key_file_set_string(k, GROUP, "kind",
                          gtk_check_button_get_active(GTK_CHECK_BUTTON(st->byCert)) ? "certificate"
                                                                                     : "password");
    gsize n = 0;
    char **old = recent_urls(st->program, &n);
    GPtrArray *nl = g_ptr_array_new();
    g_ptr_array_add(nl, (gpointer)(uintptr_t)url);
    for(gsize i = 0; i < n && nl->len < RECENT_MAX; i++)
        if(g_strcmp0(old[i], url) != 0)
            g_ptr_array_add(nl, old[i]);
    g_key_file_set_string_list(k, GROUP, "recent", (const char *const *)nl->pdata, nl->len);
    g_ptr_array_unref(nl);
    g_strfreev(old);
    char *dir = g_path_get_dirname(p);
    if(g_mkdir_with_parents(dir, 0700) == 0)
        (void)g_key_file_save_to_file(k, p, NULL);
    g_free(dir);
    g_key_file_unref(k);
    g_free(p);
}

/* ---- busy, errors, finish ---- */

static void set_busy(signin *st, gboolean busy, const char *what) {
    st->busy = busy;
    gtk_widget_set_sensitive(st->connect, !busy);
    gtk_widget_set_visible(st->spinner, busy);
    gtk_spinner_set_spinning(GTK_SPINNER(st->spinner), busy);
    gtk_label_set_text(GTK_LABEL(st->busyLabel), busy && what ? what : "");
}

static void show_error(signin *st, const char *text) {
    gtk_label_set_text(GTK_LABEL(st->error), text ? text : "");
    gtk_widget_set_visible(st->error, text && *text);
}

static void finish(signin *st, gboolean connected) {
    if(st->finished)
        return;
    st->finished = TRUE;
    if(st->done)
        st->done(connected, st->data);
    gtk_window_destroy(st->win);
}

static void signin_free(gpointer p) {
    signin *st = p;
    g_object_unref(st->session);
    g_free(st->program);
    g_free(st->renewed);
    g_free(st);
}

/* ---- connect ---- */

/* The trusted server's certificate comes from a CA that nobody sent. */
#define NEEDS_CA                                                                            \
    "The server's certificate is trusted, but the server did not send all CA certificates " \
    "above it. Choose the missing CA certificate in the field Trust and connect again, or "  \
    "ask the server's administrator for it."

/* A list in the field Revocation list is used for every CA */
#define NO_CRL                                                                            \
    "A revocation list is missing for a CA of this server's certificate: none of the "    \
    "lists in the field Revocation list comes from that CA. Choose that CA's revocation " \
    "list, or clear the field, and connect again."

/* Each thing that is missing is a sentence of its own. */
static void add_err(GString *err, const char *text) {
    if(err->len)
        g_string_append_c(err, ' ');
    g_string_append(err, text);
}

static void add_files(GPtrArray *out, const char *list, GString *err) {
    char **paths = g_strsplit(list ? list : "", ";", -1);
    for(char **p = paths; *p; p++) {
        char *path = g_strstrip(*p);
        if(!*path)
            continue;
        GError *e = NULL;
        GBytes *b = ogui_pki_load_der(path, &e);
        if(b)
            g_ptr_array_add(out, b);
        else
            add_err(err, e ? e->message : path);
        g_clear_error(&e);
    }
    g_strfreev(paths);
}

static void start_connect(signin *st);
static void on_connected(OguiSession *s, guint32 status, gpointer data);
static void on_fetched(GBytes *der, guint32 status, gpointer data);

/* "destroy" waits for the last reference; a destroyed window unrealizes at
 * once (set_visible FALSE does not). */
static void on_unrealize(GtkWidget *w, gpointer data) {
    (void)w;
    ((signin *)data)->destroyed = TRUE;
}

/* The address as typed, without the spaces around it; g_free it */
static char *address(const signin *st) {
    return g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(st->url))));
}

static void fetch_cert(signin *st, const char *url) {
    g_object_ref(st->win);
    ogui_session_fetch_server_cert(st->session, url, 10000, on_fetched, st);
}

static gboolean finish_cancelled(gpointer data) {
    signin *st = data;
    GtkWindow *w = st->win;
    if(!st->destroyed)
        finish(st, FALSE);
    g_object_unref(w);
    return G_SOURCE_REMOVE;
}

/* `line` below the lines of `before`, which may be NULL or empty; g_free it */
static char *with_line(const char *before, const char *line) {
    return before && *before ? g_strconcat(before, "\n", line, NULL) : g_strdup(line);
}

/* The first certificate of `chain` has taken the place of a trusted one without
 * a question, for the server at url: the dialog says so at once, and the text
 * for the status bar is kept */
static void note_renewed(signin *st, const char *url, GBytes *chain) {
    GPtrArray *a = ogui_pki_split_chain(chain);
    gsize len = 0;
    const unsigned char *der = a->len ? g_bytes_get_data(a->pdata[0], &len) : NULL;
    ogui_cert_info c = {0};
    char until[32] = "";
    if(der && ogui_cert_parse(der, len, &c))
        ogui_format_date(c.notAfter, FALSE, until, sizeof(until));
    g_ptr_array_unref(a);
    char *here = g_strdup_printf("The server's certificate was renewed by the CA that issued "
                                 "the one you trusted (fingerprint %s, valid until %s). It is "
                                 "trusted now in its place.", c.sha1, until);
    char *lines = with_line(gtk_label_get_text(GTK_LABEL(st->notice)), here);
    gtk_label_set_text(GTK_LABEL(st->notice), lines);
    gtk_widget_set_visible(st->notice, TRUE);
    g_free(lines);
    g_free(here);
    char *later = g_strdup_printf("The server at %s has a renewed certificate (fingerprint %s, "
                                  "valid until %s). The CA that issued the one you trusted issued "
                                  "this one too; it is trusted now in its place.",
                                  url, c.sha1, until);
    char *all = with_line(st->renewed, later);
    g_free(st->renewed);
    st->renewed = all;
    g_free(later);
}

/* Trusts the server's certificate and connects again. renewedAt: the address,
 * when it is a renewal that nobody is asked about, else NULL */
static void trust_and_connect(signin *st, GBytes *der, const char *renewedAt) {
    GError *e = NULL;
    if(ogui_pki_trust(der, &e)) {
        if(renewedAt)
            note_renewed(st, renewedAt, der);
        start_connect(st);
    } else {
        show_error(st, e ? e->message : "The certificate could not be saved.");
        set_busy(st, FALSE, NULL);
    }
    g_clear_error(&e);
}

static void on_trust_answer(gboolean trust, gpointer data) {
    signin *st = data;
    if(st->destroyed)
        return;
    if(st->cancelled) { /* cancelled under the question: no trust, no sign-in */
        /* not from in here: the question is a child of the window, and
         * closes itself after this call */
        g_object_ref(st->win);
        g_idle_add(finish_cancelled, st);
        return;
    }
    GBytes *der = g_object_steal_data(G_OBJECT(st->win), "ogui-fetched");
    if(trust && der) {
        trust_and_connect(st, der, NULL);
    } else {
        set_busy(st, FALSE, NULL);
        show_error(st, "Not connected: the server's certificate was not trusted.");
    }
    if(der)
        g_bytes_unref(der);
}

/* The certificate does not name the host of url: what it names, and what to
 * do about it. There is no way past this in the dialog */
static char *host_refused_text(const char *url, const char *names) {
    /* NULL: the names of this answer are not known any more */
    char *listed = names ? g_strdup_printf(" It names: %s.", *names ? names : "no host")
                         : g_strdup("");
    char *text = g_strdup_printf("The server's certificate does not name the host of %s.%s "
                                 "Connect with %s, or have the server's certificate name this "
                                 "address (opengdsd: hostname in opengds.conf).",
                                 url, listed, names ? "one of these names" : "a name it has");
    g_free(listed);
    return text;
}

/* In the status bar of the window the dialog is for, which does not stop the
 * person; NULL hides an earlier text. A window that is not of the shell has no
 * place for it */
static void say_renewed(const signin *st, const char *text) {
    GtkWindow *parent = gtk_window_get_transient_for(st->win);
    OguiShell *shell = parent ? ogui_shell_from_window(parent) : NULL;
    if(!shell)
        return;
    GtkLabel *l = g_object_get_data(G_OBJECT(parent), "ogui-renewed");
    if(!l && text) {
        l = ogui_shell_add_status(shell, "info", FALSE);
        /* all of it, in as many lines as the window's width needs */
        gtk_label_set_ellipsize(l, PANGO_ELLIPSIZE_NONE);
        gtk_label_set_wrap(l, TRUE);
        gtk_label_set_wrap_mode(l, PANGO_WRAP_WORD_CHAR);
        gtk_label_set_xalign(l, 0);
        gtk_label_set_selectable(l, TRUE);
        g_object_set_data(G_OBJECT(parent), "ogui-renewed", l);
    }
    if(l) {
        gtk_label_set_text(l, text ? text : "");
        gtk_widget_set_visible(gtk_widget_get_parent(GTK_WIDGET(l)), text != NULL);
    }
}

static void take_cert(signin *st, GBytes *der, guint32 status) {
    if(st->cancelled) {
        finish(st, FALSE);
        return;
    }
    if(!der) {
        char line[512];
        ogui_status_line(status, "Reading the server's certificate", line, sizeof(line));
        show_error(st, line);
        set_busy(st, FALSE, NULL);
        return;
    }
    if(ogui_pki_is_trusted(der)) {
        /* Trusted already, without the CA certificates the server sends: they
         * only complete its chain, so they are taken without a question */
        GError *e = NULL;
        if(ogui_pki_add_issuers(der, &e) > 0 && !st->addedIssuers) {
            st->addedIssuers = TRUE;
            g_clear_error(&e);
            start_connect(st);
            return;
        }
        /* trusted already, yet refused: something else is wrong */
        if(e)
            show_error(st, e->message);
        else if((st->lastStatus & 0xFFFF0000u) == 0x810D0000u)
            show_error(st, NEEDS_CA);
        else
            show_error(st, "The server's certificate is trusted, but the secure connection still "
                           "failed. Check the clocks of both computers and the server's log.");
        g_clear_error(&e);
        set_busy(st, FALSE, NULL);
        return;
    }
    st->askedTrust = TRUE;
    char *url = address(st);
    gsize len = 0;
    const guint8 *d = g_bytes_get_data(der, &len);
    const gds_buf leaf = {(uint8_t *)(uintptr_t)d, len};
    const gboolean named = gdsc_cert_names_host(&leaf, url, false);
    ogui_cert_info old;
    /* a renewal by the CA of the trusted certificate stands for the answer
     * "Trust this server", which is not offered for another host's */
    if(named && ogui_pki_is_renewal(der, &old)) {
        trust_and_connect(st, der, url);
        g_free(url);
        return;
    }
    g_object_set_data_full(G_OBJECT(st->win), "ogui-fetched", g_bytes_ref(der),
                           (GDestroyNotify)g_bytes_unref);
    set_busy(st, TRUE, "Waiting for your answer…");
    /* a certificate that does not name the address is said to be one before
     * anyone trusts it */
    char *wrong = NULL;
    if(!named) {
        char names[512];
        gds_cert_host_list(d, len, names, sizeof(names));
        char *what = host_refused_text(url, names);
        wrong = g_strdup_printf("%s It cannot be trusted for this address.", what);
        g_free(what);
    }
    ogui_cert_trust_dialog_unusable(st->win, url, der, wrong, on_trust_answer, st);
    g_free(wrong);
    g_free(url);
}

static void on_fetched(GBytes *der, guint32 status, gpointer data) {
    signin *st = data;
    GtkWindow *w = st->win;
    if(!st->destroyed)
        take_cert(st, der, status);
    g_object_unref(w);
}

static gboolean untrusted(guint32 status) {
    switch(status & 0xFFFF0000u) {
    case 0x801A0000u: /* BadCertificateUntrusted */
    case 0x810D0000u: /* BadCertificateChainIncomplete */
    case 0x80130000u: /* BadSecurityChecksFailed */
    case 0x80120000u: /* BadCertificateInvalid */
        return TRUE;
    default:
        return FALSE;
    }
}

/* The answer to a sign-in nobody waits for. Every dialog shares the
 * session. After a newer sign-in this answer comes with status 0 although
 * the session is not connected, and a disconnect would close the newer one. */
static void drop_session(signin *st, guint32 status) {
    if(status == 0 && ogui_session_is_connected(st->session))
        ogui_session_disconnect(st->session);
}

static void take_answer(signin *st, guint32 status) {
    if(st->cancelled) {
        drop_session(st, status);
        finish(st, FALSE);
        return;
    }
    if(status == 0) {
        save_settings(st);
        gtk_editable_set_text(GTK_EDITABLE(st->password), "");
        say_renewed(st, st->renewed);
        finish(st, TRUE);
        return;
    }
    st->lastStatus = status;
    if(untrusted(status) && !st->askedTrust) {
        set_busy(st, TRUE, "Reading the server's certificate…");
        char *url = address(st);
        fetch_cert(st, url);
        g_free(url);
        return;
    }
    char line[512];
    ogui_status_line(status, "Connecting", line, sizeof(line));
    const char *text = line;
    /* a server answers a wrong password with BadUserAccessDenied, whose own
     * text is about Roles */
    if((status & 0xFFFF0000u) == 0x801F0000u)
        text = st->certSignin ? "Connecting failed: the server does not accept this user "
                                "certificate. After too many failed sign-ins OpenGDS refuses "
                                "the right one too, for five minutes or longer. "
                                "(BadUserAccessDenied)"
                              : "Connecting failed: the user name or password is wrong, or this "
                                "user may not sign in here. After too many failed sign-ins "
                                "OpenGDS refuses the right password too, for five minutes or "
                                "longer. (BadUserAccessDenied)";
    else if((status & 0xFFFF0000u) == 0x810D0000u && st->askedTrust)
        text = NEEDS_CA; /* right after "Trust this server" */
    else if(((status & 0xFFFF0000u) == 0x801B0000u || (status & 0xFFFF0000u) == 0x801C0000u) &&
            *gtk_editable_get_text(GTK_EDITABLE(st->crl)))
        text = NO_CRL; /* Bad_Certificate(Issuer)RevocationUnknown */
    if((status & 0xFFFF0000u) == 0x80160000u) { /* BadCertificateHostNameInvalid */
        char *url = address(st);
        char *what = host_refused_text(url, ogui_session_host_names(st->session));
        g_free(url);
        char *all = g_strdup_printf("%s (BadCertificateHostNameInvalid)", what);
        show_error(st, all);
        g_free(all);
        g_free(what);
    } else {
        show_error(st, text);
    }
    set_busy(st, FALSE, NULL);
}

static void on_connected(OguiSession *s, guint32 status, gpointer data) {
    (void)s;
    signin *st = data;
    GtkWindow *w = st->win;
    if(st->destroyed)
        drop_session(st, status); /* without `done`: its data may be gone too */
    else
        take_answer(st, status);
    g_object_unref(w);
}

static void start_connect(signin *st) {
    show_error(st, NULL);
    OguiConnectParams *p = ogui_connect_params_new();
    GString *err = g_string_new(NULL);
    char *url = address(st);
    p->url = url;
    st->certSignin = gtk_check_button_get_active(GTK_CHECK_BUTTON(st->byCert));
    if(st->certSignin) {
        p->kind = OGUI_SIGNIN_CERTIFICATE;
        GError *e = NULL;
        const char *cp = gtk_editable_get_text(GTK_EDITABLE(st->cert));
        const char *kp = gtk_editable_get_text(GTK_EDITABLE(st->key));
        p->userCert = *cp ? ogui_pki_load_der(cp, &e) : NULL;
        if(e)
            add_err(err, e->message);
        g_clear_error(&e);
        p->userKey = *kp ? ogui_pki_load_der(kp, &e) : NULL;
        if(e)
            add_err(err, e->message);
        g_clear_error(&e);
        if(!*cp || !*kp)
            add_err(err, "Choose your user certificate and its key.");
    } else {
        p->kind = OGUI_SIGNIN_USERNAME;
        p->user = g_strdup(gtk_editable_get_text(GTK_EDITABLE(st->user)));
        const char *pw = gtk_editable_get_text(GTK_EDITABLE(st->password));
        p->password = g_bytes_new(pw, strlen(pw));
        if(!*p->user || !*pw)
            add_err(err, "Enter your user name and password.");
    }
    add_files(p->trust, gtk_editable_get_text(GTK_EDITABLE(st->ca)), err);
    add_files(p->crls, gtk_editable_get_text(GTK_EDITABLE(st->crl)), err);
    GPtrArray *pinned = ogui_pki_trusted();
    for(guint i = 0; i < pinned->len; i++)
        g_ptr_array_add(p->trust, g_bytes_ref(pinned->pdata[i]));
    g_ptr_array_unref(pinned);
    GPtrArray *issuers = ogui_pki_issuers();
    for(guint i = 0; i < issuers->len; i++)
        g_ptr_array_add(p->issuers, g_bytes_ref(issuers->pdata[i]));
    g_ptr_array_unref(issuers);
    if(!g_str_has_prefix(url, "opc.tcp://"))
        add_err(err, "Write the server address as opc.tcp://host:port.");
    if(err->len) {
        show_error(st, err->str);
        set_busy(st, FALSE, NULL);
    } else if(p->trust->len == 0 && !st->askedTrust) {
        /* nothing vouches for any server yet: ask about this one */
        set_busy(st, TRUE, "Reading the server's certificate…");
        fetch_cert(st, url);
    } else {
        set_busy(st, TRUE, "Connecting…");
        g_object_ref(st->win);
        ogui_session_connect(st->session, p, on_connected, st);
    }
    g_string_free(err, TRUE);
    ogui_connect_params_free(p);
}

static void on_connect(GtkButton *b, gpointer data) {
    (void)b;
    signin *st = data;
    st->askedTrust = st->addedIssuers = FALSE;
    start_connect(st);
}

static void on_cancel(GtkButton *b, gpointer data) {
    (void)b;
    signin *st = data;
    if(st->busy) {
        /* an answer is on its way: hide now, finish when it arrives */
        st->cancelled = TRUE;
        gtk_widget_set_visible(GTK_WIDGET(st->win), FALSE);
        return;
    }
    finish(st, FALSE);
}

static gboolean on_close_request(GtkWindow *w, gpointer data) {
    (void)w;
    on_cancel(NULL, data);
    return TRUE;
}

/* ---- layout ---- */

static void on_kind(GtkCheckButton *b, gpointer data) {
    (void)b;
    signin *st = data;
    gboolean cert = gtk_check_button_get_active(GTK_CHECK_BUTTON(st->byCert));
    gtk_widget_set_visible(st->passwordRows, !cert);
    gtk_widget_set_visible(st->certRows, cert);
}

static void on_file_chosen(GObject *src, GAsyncResult *res, gpointer entry) {
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    if(f) {
        char *p = g_file_get_path(f);
        const char *old = gtk_editable_get_text(GTK_EDITABLE(entry));
        gboolean multi = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(entry), "ogui-multi"));
        if(multi && *old) {
            char *joined = g_strdup_printf("%s;%s", old, p);
            gtk_editable_set_text(GTK_EDITABLE(entry), joined);
            g_free(joined);
        } else {
            gtk_editable_set_text(GTK_EDITABLE(entry), p);
        }
        g_free(p);
        g_object_unref(f);
    }
    g_object_unref(entry);
}

static void on_choose(GtkButton *b, gpointer entry) {
    GtkFileDialog *fd = gtk_file_dialog_new();
    gtk_file_dialog_set_title(fd, g_object_get_data(G_OBJECT(entry), "ogui-title"));
    gtk_file_dialog_open(fd, GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(b))), NULL, on_file_chosen,
                         g_object_ref(entry));
    g_object_unref(fd);
}

static GtkWidget *label(const char *text, GtkWidget *mnemonic) {
    GtkWidget *l = gtk_label_new_with_mnemonic(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    if(mnemonic)
        gtk_label_set_mnemonic_widget(GTK_LABEL(l), mnemonic);
    return l;
}

static GtkWidget *file_row(GtkWidget **entry, const char *placeholder, const char *title,
                           gboolean multi) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    *entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(*entry), placeholder);
    gtk_widget_set_hexpand(*entry, TRUE);
    g_object_set_data(G_OBJECT(*entry), "ogui-title", (gpointer)(uintptr_t)title);
    g_object_set_data(G_OBJECT(*entry), "ogui-multi", GINT_TO_POINTER(multi));
    GtkWidget *btn = ogui_button_new(NULL, "Choose…", FALSE);
    g_signal_connect(btn, "clicked", G_CALLBACK(on_choose), *entry);
    gtk_box_append(GTK_BOX(box), *entry);
    gtk_box_append(GTK_BOX(box), btn);
    return box;
}

static void on_recent(GtkListBox *lb, GtkListBoxRow *row, gpointer data) {
    (void)lb;
    signin *st = data;
    GtkWidget *l = gtk_list_box_row_get_child(row);
    gtk_editable_set_text(GTK_EDITABLE(st->url), gtk_label_get_text(GTK_LABEL(l)));
    GtkWidget *pop = gtk_widget_get_ancestor(GTK_WIDGET(row), GTK_TYPE_POPOVER);
    if(pop)
        gtk_popover_popdown(GTK_POPOVER(pop));
}

static GtkWidget *url_row(signin *st) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    st->url = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->url), "opc.tcp://host:4840");
    gtk_widget_set_hexpand(st->url, TRUE);
    gtk_entry_set_activates_default(GTK_ENTRY(st->url), TRUE);
    gtk_box_append(GTK_BOX(box), st->url);
    gsize n = 0;
    char **recent = recent_urls(st->program, &n);
    if(n) {
        GtkWidget *mb = gtk_menu_button_new();
        gtk_menu_button_set_label(GTK_MENU_BUTTON(mb), "Recent");
        GtkWidget *lb = gtk_list_box_new();
        for(gsize i = 0; i < n; i++) {
            GtkWidget *l = gtk_label_new(recent[i]);
            gtk_label_set_xalign(GTK_LABEL(l), 0);
            gtk_widget_add_css_class(l, "ogui-mono");
            gtk_list_box_append(GTK_LIST_BOX(lb), l);
        }
        g_signal_connect(lb, "row-activated", G_CALLBACK(on_recent), st);
        GtkWidget *pop = gtk_popover_new();
        gtk_popover_set_child(GTK_POPOVER(pop), lb);
        gtk_menu_button_set_popover(GTK_MENU_BUTTON(mb), pop);
        gtk_box_append(GTK_BOX(box), mb);
    }
    g_strfreev(recent);
    return box;
}

void ogui_signin_dialog(GtkWindow *parent, OguiSession *session, const char *program,
                        const char *title, OguiSigninFunc done, gpointer data) {
    ogui_style_init();
    signin *st = g_new0(signin, 1);
    st->session = g_object_ref(session);
    st->program = g_strdup(program ? program : "frontend");
    st->done = done;
    st->data = data;
    st->win = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(st->win, title ? title : "Connect");
    gtk_window_set_modal(st->win, TRUE);
    gtk_window_set_resizable(st->win, FALSE);
    if(parent)
        gtk_window_set_transient_for(st->win, parent);
    gtk_widget_add_css_class(GTK_WIDGET(st->win), "ogui");
    gtk_widget_add_css_class(GTK_WIDGET(st->win), "ogui-dialog");
    gtk_window_set_default_size(st->win, 620, -1);
    g_object_set_data_full(G_OBJECT(st->win), "ogui-signin", st, signin_free);
    g_signal_connect(st->win, "close-request", G_CALLBACK(on_close_request), st);
    g_signal_connect(st->win, "unrealize", G_CALLBACK(on_unrealize), st);
    ogui_dialog_escape(st->win);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *grid = gtk_grid_new();
    gtk_widget_add_css_class(grid, "ogui-form");
    gtk_grid_set_row_spacing(GTK_GRID(grid), 9);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    int r = 0;
    GtkWidget *ur = url_row(st);
    gtk_grid_attach(GTK_GRID(grid), label("Server _address", st->url), 0, r, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), ur, 1, r++, 1, 1);

    GtkWidget *kinds = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 18);
    st->byPassword = gtk_check_button_new_with_mnemonic("User name and _password");
    st->byCert = gtk_check_button_new_with_mnemonic("User _certificate");
    gtk_check_button_set_group(GTK_CHECK_BUTTON(st->byCert), GTK_CHECK_BUTTON(st->byPassword));
    gtk_check_button_set_active(GTK_CHECK_BUTTON(st->byPassword), TRUE);
    gtk_box_append(GTK_BOX(kinds), st->byPassword);
    gtk_box_append(GTK_BOX(kinds), st->byCert);
    gtk_grid_attach(GTK_GRID(grid), label("Sign in with", NULL), 0, r, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), kinds, 1, r++, 1, 1);

    st->passwordRows = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(st->passwordRows), 9);
    gtk_grid_set_column_spacing(GTK_GRID(st->passwordRows), 12);
    st->user = gtk_entry_new();
    st->password = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(st->password), TRUE);
    g_object_set(st->password, "activates-default", TRUE, NULL);
    gtk_widget_set_hexpand(st->user, TRUE);
    gtk_grid_attach(GTK_GRID(st->passwordRows), label("_User name", st->user), 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(st->passwordRows), st->user, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(st->passwordRows), label("Pass_word", st->password), 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(st->passwordRows), st->password, 1, 1, 1, 1);
    st->certRows = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(st->certRows), 9);
    gtk_grid_set_column_spacing(GTK_GRID(st->certRows), 12);
    GtkWidget *cr = file_row(&st->cert, "DER or PEM file", "Your user certificate", FALSE);
    GtkWidget *kr = file_row(&st->key, "DER or PEM file, without a password", "Its private key", FALSE);
    gtk_grid_attach(GTK_GRID(st->certRows), label("Certificate", st->cert), 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(st->certRows), cr, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(st->certRows), label("Private _key", st->key), 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(st->certRows), kr, 1, 1, 1, 1);
    gtk_widget_set_visible(st->certRows, FALSE);
    /* the labels line up with the outer grid: same first column width */
    GtkSizeGroup *sg = gtk_size_group_new(GTK_SIZE_GROUP_HORIZONTAL);
    gtk_grid_attach(GTK_GRID(grid), st->passwordRows, 0, r++, 2, 1);
    gtk_grid_attach(GTK_GRID(grid), st->certRows, 0, r++, 2, 1);

    GtkWidget *car = file_row(&st->ca, "CA certificate of the server (optional)",
                              "CA certificate that vouches for the server", TRUE);
    GtkWidget *crlr = file_row(&st->crl, "Its revocation list (optional)", "Revocation list", TRUE);
    gtk_grid_attach(GTK_GRID(grid), label("_Trust", st->ca), 0, r, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), car, 1, r++, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), label("Revocation _list", st->crl), 0, r, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), crlr, 1, r++, 1, 1);
    GtkWidget *hint = gtk_label_new("Without a CA certificate you are shown the server's own "
                                    "certificate and asked whether to trust it. A server whose "
                                    "certificate comes from a CA has to send that CA's "
                                    "certificate with its own, as an OpenGDS server does; "
                                    "otherwise choose the CA certificate here.");
    gtk_label_set_xalign(GTK_LABEL(hint), 0);
    gtk_label_set_wrap(GTK_LABEL(hint), TRUE);
    gtk_widget_add_css_class(hint, "ogui-dim");
    gtk_grid_attach(GTK_GRID(grid), hint, 1, r++, 1, 1);
    for(GtkWidget *c = gtk_widget_get_first_child(grid); c; c = gtk_widget_get_next_sibling(c)) {
        int col = 0;
        gtk_grid_query_child(GTK_GRID(grid), c, &col, NULL, NULL, NULL);
        if(col == 0 && GTK_IS_LABEL(c))
            gtk_size_group_add_widget(sg, c);
    }
    for(GtkWidget *g = st->passwordRows; g; g = g == st->passwordRows ? st->certRows : NULL)
        for(GtkWidget *c = gtk_widget_get_first_child(g); c; c = gtk_widget_get_next_sibling(c)) {
            int col = 0;
            gtk_grid_query_child(GTK_GRID(g), c, &col, NULL, NULL, NULL);
            if(col == 0)
                gtk_size_group_add_widget(sg, c);
        }
    g_object_unref(sg);

    st->notice = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(st->notice), 0);
    gtk_label_set_wrap(GTK_LABEL(st->notice), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(st->notice), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(st->notice), TRUE);
    gtk_widget_set_visible(st->notice, FALSE);
    gtk_grid_attach(GTK_GRID(grid), st->notice, 0, r++, 2, 1);

    st->error = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(st->error), 0);
    gtk_label_set_wrap(GTK_LABEL(st->error), TRUE);
    /* it shows names from the server's certificate: a long one wraps too */
    gtk_label_set_wrap_mode(GTK_LABEL(st->error), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(st->error), TRUE);
    gtk_widget_add_css_class(st->error, "ogui-error");
    gtk_widget_set_visible(st->error, FALSE);
    gtk_grid_attach(GTK_GRID(grid), st->error, 0, r++, 2, 1);
    gtk_box_append(GTK_BOX(root), grid);

    GtkWidget *bar = ogui_button_bar_new();
    st->spinner = gtk_spinner_new();
    gtk_widget_set_visible(st->spinner, FALSE);
    st->busyLabel = gtk_label_new("");
    gtk_widget_add_css_class(st->busyLabel, "ogui-dim");
    gtk_box_append(GTK_BOX(bar), st->spinner);
    gtk_box_append(GTK_BOX(bar), st->busyLabel);
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(bar), spacer);
    st->cancel = ogui_button_new(NULL, "_Cancel", FALSE);
    st->connect = ogui_button_new("plug-zap", "C_onnect", TRUE);
    g_signal_connect(st->cancel, "clicked", G_CALLBACK(on_cancel), st);
    g_signal_connect(st->connect, "clicked", G_CALLBACK(on_connect), st);
    gtk_box_append(GTK_BOX(bar), st->cancel);
    gtk_box_append(GTK_BOX(bar), st->connect);
    gtk_box_append(GTK_BOX(root), bar);
    gtk_window_set_child(st->win, root);
    gtk_window_set_default_widget(st->win, st->connect);

    g_signal_connect(st->byPassword, "toggled", G_CALLBACK(on_kind), st);
    g_signal_connect(st->byCert, "toggled", G_CALLBACK(on_kind), st);
    load_settings(st);
    on_kind(NULL, st);
    gtk_window_present(st->win);
    const char *u = gtk_editable_get_text(GTK_EDITABLE(st->url));
    gtk_widget_grab_focus(!*u ? st->url
                          : gtk_check_button_get_active(GTK_CHECK_BUTTON(st->byCert)) ? st->connect
                          : *gtk_editable_get_text(GTK_EDITABLE(st->user)) ? st->password
                                                                           : st->user);
}

void ogui_signin_status(OguiSession *s, GtkLabel *endpoint, GtkLabel *security, GtkLabel *user) {
    gboolean on = s && ogui_session_is_connected(s);
    if(endpoint)
        gtk_label_set_text(endpoint, on ? ogui_session_url(s) : "Not connected");
    if(security) {
        char *t = on ? g_strdup_printf("SignAndEncrypt, %s", ogui_session_policy(s)) : g_strdup("");
        gtk_label_set_text(security, t);
        g_free(t);
    }
    if(user)
        gtk_label_set_text(user, on ? ogui_session_user(s) : "");
}
