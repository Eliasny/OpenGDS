/* OpenGDS frontends, shared base - certificate viewer and trust list
 * comparison (ogui_certview.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_certview.h"

#include "ogui_dialog.h"

#include <stdint.h>
#include <string.h>

#include "ogui_pki.h"
#include "ogui_props.h"
#include "ogui_shell.h"
#include "ogui_style.h"
#include "ogui_table.h"

#include "common/banned.h"

/* ---- viewer ---- */

GtkWidget *ogui_certview_new(void) {
    return ogui_props_new();
}

static void usage_text(const ogui_cert_info *c, GString *s) {
    struct {
        gboolean on;
        const char *t;
    } u[] = {
        {c->digitalSignature, "sign"},         {c->nonRepudiation, "non-repudiation"},
        {c->keyEncipherment, "encrypt keys"},  {c->dataEncipherment, "encrypt data"},
        {c->keyCertSign, "sign certificates"}, {c->crlSign, "sign revocation lists"},
    };
    for(size_t i = 0; i < G_N_ELEMENTS(u); i++)
        if(u[i].on)
            g_string_append_printf(s, "%s%s", s->len ? ", " : "", u[i].t);
    if(!s->len)
        g_string_append(s, "Not limited");
    char *first = g_utf8_strup(s->str, 1);
    g_string_overwrite_len(s, 0, first, (gssize)strlen(first));
    g_free(first);
}

gboolean ogui_certview_set(GtkWidget *view, GBytes *der) {
    ogui_props_clear(view);
    ogui_cert_info c;
    gsize len = 0;
    const unsigned char *d = der ? g_bytes_get_data(der, &len) : NULL;
    if(!d || !ogui_cert_parse(d, len, &c)) {
        ogui_props_group(view, "Certificate");
        ogui_props_note(view, "This is not a certificate that can be read.");
        return FALSE;
    }
    char from[32], to[32], status[64];
    ogui_format_date(c.notBefore, FALSE, from, sizeof(from));
    ogui_format_date(c.notAfter, FALSE, to, sizeof(to));
    ogui_validity_text(&c, time(NULL), OGUI_EXPIRY_WARN_DAYS, status, sizeof(status));
    ogui_validity v = ogui_cert_validity(&c, time(NULL), OGUI_EXPIRY_WARN_DAYS);

    ogui_props_group(view, "General");
    ogui_props_row(view, "Subject", c.subject, OGUI_PROP_WRAP);
    ogui_props_row(view, "Issuer", c.selfSigned ? "Itself (self-signed)" : c.issuer, OGUI_PROP_WRAP);
    ogui_props_row(view, "Serial number", c.serial, OGUI_PROP_MONO);
    ogui_props_row(view, "Valid from", from, OGUI_PROP_TEXT);
    ogui_props_row(view, "Valid to", to, OGUI_PROP_TEXT);
    ogui_props_row(view, "Status", status,
                   v == OGUI_VALIDITY_OK ? OGUI_PROP_DIM
                   : v == OGUI_VALIDITY_EXPIRING ? OGUI_PROP_TEXT : OGUI_PROP_FAIL);

    if(c.applicationUri[0] || c.dnsN || c.ipN) {
        ogui_props_group(view, "Application");
        if(c.applicationUri[0])
            ogui_props_row(view, "Application URI", c.applicationUri, OGUI_PROP_MONO);
        for(size_t i = 0; i < c.dnsN; i++)
            ogui_props_row(view, i ? "" : "Host name", c.dns[i], OGUI_PROP_MONO);
        for(size_t i = 0; i < c.ipN; i++)
            ogui_props_row(view, i ? "" : "IP address", c.ip[i], OGUI_PROP_MONO);
    }

    ogui_props_group(view, "Key");
    ogui_props_row(view, "Algorithm", c.key, OGUI_PROP_TEXT);
    ogui_props_row(view, "Signature", c.signature, OGUI_PROP_TEXT);

    ogui_props_group(view, "Use");
    ogui_props_row(view, "Authority", c.isCa ? "Yes" : "No", OGUI_PROP_TEXT);
    GString *u = g_string_new(NULL);
    usage_text(&c, u);
    ogui_props_row(view, "Key usage", u->str, OGUI_PROP_WRAP);
    g_string_free(u, TRUE);

    ogui_props_group(view, "Fingerprints");
    ogui_props_row(view, "SHA-1", c.sha1, OGUI_PROP_MONO | OGUI_PROP_WRAP);
    ogui_props_row(view, "SHA-256", c.sha256, OGUI_PROP_MONO | OGUI_PROP_WRAP);
    return TRUE;
}

gboolean ogui_certview_set_crl(GtkWidget *view, GBytes *der) {
    ogui_props_clear(view);
    ogui_crl_info c;
    gsize len = 0;
    const unsigned char *d = der ? g_bytes_get_data(der, &len) : NULL;
    if(!d || !ogui_crl_parse(d, len, &c)) {
        ogui_props_group(view, "Revocation list");
        ogui_props_note(view, "This is not a revocation list that can be read.");
        return FALSE;
    }
    char upd[32], next[32], num[32], n[32];
    ogui_format_date(c.thisUpdate, TRUE, upd, sizeof(upd));
    ogui_format_date(c.nextUpdate, TRUE, next, sizeof(next));
    (void)g_snprintf(num, sizeof(num), "%" G_GUINT64_FORMAT, (guint64)c.crlNumber);
    (void)g_snprintf(n, sizeof(n), "%" G_GSIZE_FORMAT, c.entries);
    ogui_props_group(view, "Revocation list");
    ogui_props_row(view, "Issuer", c.issuer, OGUI_PROP_WRAP);
    ogui_props_row(view, "Issued", upd, OGUI_PROP_TEXT);
    ogui_props_row(view, "Next update", c.nextUpdate ? next : "Not given", OGUI_PROP_TEXT);
    ogui_props_row(view, "Number", c.hasCrlNumber ? num : "Not given", OGUI_PROP_TEXT);
    ogui_props_row(view, "Revoked certificates", n, OGUI_PROP_TEXT);
    return TRUE;
}

/* ---- dialogs ---- */

static GtkWindow *viewer_window(GtkWindow *parent, const char *title) {
    ogui_style_init();
    GtkWindow *w = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(w, title);
    gtk_window_set_modal(w, TRUE);
    if(parent)
        gtk_window_set_transient_for(w, parent);
    gtk_window_set_destroy_with_parent(w, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(w), "ogui");
    gtk_widget_add_css_class(GTK_WIDGET(w), "ogui-dialog");
    gtk_window_set_default_size(w, 560, 600);
    ogui_dialog_escape(w);
    return w;
}

static void on_close(GtkButton *b, gpointer w) {
    (void)b;
    gtk_window_destroy(GTK_WINDOW(w));
}

/* What the file dialog's answer needs: it may come after the window went. */
typedef struct {
    GBytes *der;
    GtkWindow *win; /* weak */
} export_ctx;

static GBytes *pem_of(GBytes *der) {
    gsize len = 0;
    const guint8 *d = g_bytes_get_data(der, &len);
    char *b64 = g_base64_encode(d, len);
    GString *pem = g_string_new("-----BEGIN CERTIFICATE-----\n");
    for(size_t i = 0, n = strlen(b64); i < n; i += 64)
        g_string_append_printf(pem, "%.64s\n", b64 + i);
    g_string_append(pem, "-----END CERTIFICATE-----\n");
    g_free(b64);
    return g_string_free_to_bytes(pem);
}

static void export_free(export_ctx *c) {
    g_clear_weak_pointer(&c->win);
    g_bytes_unref(c->der);
    g_free(c);
}

/* What goes into the file: PEM for a name that asks for it, else DER. */
static GBytes *export_bytes(GFile *f, GBytes *der) {
    char *name = g_file_get_basename(f);
    GBytes *out = name && g_str_has_suffix(name, ".pem") ? pem_of(der) : g_bytes_ref(der);
    g_free(name);
    return out;
}

static void on_saved(GObject *src, GAsyncResult *res, gpointer data) {
    export_ctx *c = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    if(f) {
        GBytes *out = export_bytes(f, c->der);
        (void)ogui_save_bytes(f, out, c->win); /* it has told the user */
        g_bytes_unref(out);
        g_object_unref(f);
    }
    export_free(c);
}

static void on_export(GtkButton *b, gpointer data) {
    export_ctx *c = g_new0(export_ctx, 1);
    c->der = g_bytes_ref(data);
    g_set_weak_pointer(&c->win, GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(b))));
    GtkFileDialog *fd = gtk_file_dialog_new();
    gtk_file_dialog_set_title(fd, "Export certificate");
    gtk_file_dialog_set_initial_name(fd, "certificate.der");
    gtk_file_dialog_save(fd, c->win, NULL, on_saved, c);
    g_object_unref(fd);
}

void ogui_cert_dialog(GtkWindow *parent, const char *title, GBytes *der) {
    GtkWindow *w = viewer_window(parent, title ? title : "Certificate");
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *view = ogui_certview_new();
    gboolean ok = ogui_certview_set(view, der);
    gtk_box_append(GTK_BOX(root), view);
    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *exp = ogui_button_new("download", "_Export…", FALSE);
    gtk_widget_set_sensitive(exp, ok);
    g_object_set_data_full(G_OBJECT(w), "ogui-der", g_bytes_ref(der), (GDestroyNotify)g_bytes_unref);
    g_signal_connect(exp, "clicked", G_CALLBACK(on_export), der);
    gtk_box_append(GTK_BOX(bar), exp);
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(bar), spacer);
    GtkWidget *close = ogui_button_new(NULL, "_Close", TRUE);
    g_signal_connect(close, "clicked", G_CALLBACK(on_close), w);
    gtk_box_append(GTK_BOX(bar), close);
    gtk_box_append(GTK_BOX(root), bar);
    gtk_window_set_child(w, root);
    gtk_window_set_default_widget(w, close);
    gtk_window_present(w);
}

typedef struct {
    OguiTrustFunc done;
    gpointer data;
    gboolean answered;
} trust_state;

static void trust_answer(GtkWidget *any, gboolean yes) {
    GtkWindow *w = GTK_WINDOW(gtk_widget_get_root(any));
    trust_state *st = g_object_get_data(G_OBJECT(w), "ogui-trust");
    if(st && !st->answered) {
        st->answered = TRUE;
        if(st->done)
            st->done(yes, st->data);
    }
    gtk_window_destroy(w);
}

static void on_trust(GtkButton *b, gpointer d) {
    (void)d;
    trust_answer(GTK_WIDGET(b), TRUE);
}

static void on_dont(GtkButton *b, gpointer d) {
    (void)d;
    trust_answer(GTK_WIDGET(b), FALSE);
}

static void trust_free(gpointer p) {
    trust_state *st = p;
    if(!st->answered && st->done)
        st->done(FALSE, st->data);
    g_free(st);
}

void ogui_cert_trust_dialog(GtkWindow *parent, const char *url, GBytes *der, OguiTrustFunc done,
                            gpointer data) {
    ogui_cert_trust_dialog_unusable(parent, url, der, NULL, done, data);
}

/* What the question begins with; another certificate of an application that
 * is trusted already is said to be one */
static GtkWidget *trust_banner(const char *url, GBytes *der) {
    ogui_cert_info old;
    ogui_same_ca ca = OGUI_CA_UNKNOWN;
    gboolean newer = FALSE;
    const char *at = url ? url : "this address";
    if(!ogui_pki_known_application(der, &old, &ca, &newer)) {
        /* a renewal by the CA of this one is accepted without asking */
        const char *then = ogui_pki_can_renew(der)
                               ? "this certificate, and a newer one that the same CA issues for "
                                 "this server, without asking again."
                               : "this certificate, and only this one, from now on.";
        char *markup = g_markup_printf_escaped(
            "<b>Nothing vouches for the server at %s yet.</b> Compare the fingerprint below with "
            "the one the server shows on its own screen or in its documentation. Trust it only if "
            "they are the same: this program will then accept %s", at, then);
        GtkWidget *b = ogui_banner_new(0, markup);
        g_free(markup);
        return b;
    }
    char until[32];
    ogui_format_date(old.notAfter, FALSE, until, sizeof(until));
    char *markup;
    if(ca == OGUI_CA_UNKNOWN) /* a renewal and an impostor look the same here: it warns */
        markup = g_markup_printf_escaped(
            "<b>The server at %s shows a different certificate than the one you trusted.</b> "
            "Whether the same CA issued the earlier one (fingerprint %s, valid until %s) cannot "
            "be told: the server sent no CA certificate that issued either. Expect this only if "
            "a self-signed certificate was renewed, if the server was set up anew, or if two "
            "servers use the same ApplicationUri. Compare the fingerprint below with the one the "
            "server shows; if in doubt, do not trust it.", at, old.sha1, until);
    else if(ca == OGUI_CA_SAME && newer)
        markup = g_markup_printf_escaped(
            "<b>The server at %s shows a new certificate.</b> You trusted another certificate of "
            "this application before (fingerprint %s, valid until %s). The same CA issued both, "
            "as happens when a certificate is renewed. Compare the fingerprint below with the one "
            "the server shows on its own screen or in its documentation.", at, old.sha1, until);
    else if(ca == OGUI_CA_SAME)
        markup = g_markup_printf_escaped(
            "<b>The server at %s shows another certificate of an application you trust.</b> The "
            "certificate you trusted (fingerprint %s, valid until %s) comes from the same CA and "
            "is the later one. Compare the fingerprint below with the one the server shows; if in "
            "doubt, do not trust it.", at, old.sha1, until);
    else
        markup = g_markup_printf_escaped(
            "<b>The server at %s shows a different certificate than the one you trusted.</b> The "
            "earlier one (fingerprint %s, valid until %s) does not come from the same CA. Expect "
            "this only if the server was set up anew, or if two servers use the same "
            "ApplicationUri. Compare the fingerprint below with the one the server shows; if in "
            "doubt, do not trust it.", at, old.sha1, until);
    const guint removed = ogui_pki_would_remove(der);
    if(removed) {
        char *first = markup;
        markup = removed == 1
                     ? g_strconcat(first, " Trusting it removes 1 older trusted certificate of "
                                          "this application.", NULL)
                     : g_strdup_printf("%s Trusting it removes %u older trusted certificates of "
                                       "this application.", first, removed);
        g_free(first);
    }
    GtkWidget *b = ogui_banner_new(ca == OGUI_CA_SAME ? 0 : 1, markup);
    g_free(markup);
    return b;
}

void ogui_cert_trust_dialog_unusable(GtkWindow *parent, const char *url, GBytes *der,
                                     const char *unusable, OguiTrustFunc done, gpointer data) {
    GtkWindow *w = viewer_window(parent, "Trust this server?");
    gtk_window_set_default_size(w, 600, 680);
    trust_state *st = g_new0(trust_state, 1);
    st->done = done;
    st->data = data;
    g_object_set_data_full(G_OBJECT(w), "ogui-trust", st, trust_free);
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    ogui_cert_info c;
    /* the question is about the server's certificate, not its CA's after it */
    GPtrArray *chain = ogui_pki_split_chain(der);
    GBytes *leaf = chain->len ? chain->pdata[0] : der;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(leaf, &len);
    gboolean parsed = ogui_cert_parse(d, len, &c);
    gtk_box_append(GTK_BOX(root), trust_banner(url, der));
    if(unusable) {
        char *wrong = g_markup_printf_escaped("%s", unusable);
        gtk_box_append(GTK_BOX(root), ogui_banner_new(1, wrong));
        g_free(wrong);
    }
    const gboolean isCa = ogui_cert_is_ca(leaf);
    if(isCa)
        gtk_box_append(GTK_BOX(root),
                       ogui_banner_new(1, "This is a CA certificate, not a server's certificate. "
                                          "Trusting it would accept every certificate that this "
                                          "CA issues. To check servers against a CA, give its "
                                          "file under Trust in the sign-in dialog."));
    if(parsed) {
        GtkWidget *fp = gtk_label_new(c.sha1);
        gtk_label_set_selectable(GTK_LABEL(fp), TRUE);
        gtk_label_set_wrap(GTK_LABEL(fp), TRUE);
        gtk_widget_add_css_class(fp, "ogui-mono");
        gtk_widget_add_css_class(fp, "ogui-fingerprint");
        gtk_box_append(GTK_BOX(root), ogui_subheader_new("SHA-1 fingerprint (the OPC UA thumbprint)"));
        gtk_box_append(GTK_BOX(root), fp);
    }
    GtkWidget *view = ogui_certview_new();
    ogui_certview_set(view, leaf);
    g_ptr_array_unref(chain);
    gtk_box_append(GTK_BOX(root), view);
    GtkWidget *bar = ogui_button_bar_new();
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(bar), spacer);
    GtkWidget *cancel = ogui_button_new(NULL, "_Cancel", FALSE);
    GtkWidget *trust = ogui_button_new("shield-check", "_Trust this server", TRUE);
    gtk_widget_set_sensitive(trust, parsed && !unusable && !isCa);
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_dont), NULL);
    g_signal_connect(trust, "clicked", G_CALLBACK(on_trust), NULL);
    gtk_box_append(GTK_BOX(bar), cancel);
    gtk_box_append(GTK_BOX(bar), trust);
    gtk_box_append(GTK_BOX(root), bar);
    gtk_window_set_child(w, root);
    gtk_window_present(w);
    gtk_widget_grab_focus(cancel); /* a deliberate choice, not Enter */
}

/* ---- trust list comparison ---- */

typedef struct {
    char *nameA, *nameB;
    GPtrArray *keep; /* GBytes of both lists, alive as long as the rows */
    ogui_trust_diff diff;
    GtkWidget *summary, *table, *viewer;
} tv_state;

enum { TV_NAME = 0, TV_KIND, TV_PART, TV_DATE, TV_STATE, TV_N };

static void tv_free(gpointer p) {
    tv_state *t = p;
    ogui_trust_diff_clear(&t->diff);
    g_ptr_array_unref(t->keep);
    g_free(t->nameA);
    g_free(t->nameB);
    g_free(t);
}

static void tv_select(GtkWidget *table, OguiRow *row, gpointer data) {
    (void)table;
    tv_state *t = data;
    const ogui_diff_row *r = row ? ogui_row_get_data(row) : NULL;
    if(!r) {
        ogui_props_clear(t->viewer);
        return;
    }
    const ogui_blob *b = r->a.len ? &r->a : &r->b;
    GBytes *der = g_bytes_new_static(b->data, b->len);
    if(r->isCrl)
        ogui_certview_set_crl(t->viewer, der);
    else
        ogui_certview_set(t->viewer, der);
    g_bytes_unref(der);
}

GtkWidget *ogui_trustview_new(const char *nameA, const char *nameB) {
    tv_state *t = g_new0(tv_state, 1);
    t->nameA = g_strdup(nameA);
    t->nameB = g_strdup(nameB);
    t->keep = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(root, "ogui-trustview");
    t->summary = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(t->summary), 0);
    gtk_label_set_wrap(GTK_LABEL(t->summary), TRUE);
    gtk_widget_add_css_class(t->summary, "ogui-pad");
    gtk_box_append(GTK_BOX(root), t->summary);
    static ogui_column cols[TV_N] = {
        {"Name", 0, OGUI_COL_TEXT, TV_NAME},     {"Kind", 150, OGUI_COL_TEXT, TV_KIND},
        {"Part", 110, OGUI_COL_TEXT, TV_PART},   {"Valid to, next update", 150, OGUI_COL_TEXT, TV_DATE},
        {"Comparison", 190, OGUI_COL_TEXT, TV_STATE},
    };
    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(paned, "ogui-split");
    t->table = ogui_table_new(cols, TV_N);
    gtk_widget_set_size_request(t->table, -1, 160);
    t->viewer = ogui_certview_new();
    gtk_widget_set_size_request(t->viewer, -1, 160);
    gtk_paned_set_start_child(GTK_PANED(paned), t->table);
    GtkWidget *lower = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append(GTK_BOX(lower), ogui_subheader_new("Selected entry"));
    gtk_box_append(GTK_BOX(lower), t->viewer);
    gtk_paned_set_end_child(GTK_PANED(paned), lower);
    gtk_paned_set_position(GTK_PANED(paned), 280);
    gtk_widget_set_vexpand(paned, TRUE);
    gtk_box_append(GTK_BOX(root), paned);
    ogui_table_on_select(t->table, tv_select, t);
    g_object_set_data_full(G_OBJECT(root), "ogui-trustview", t, tv_free);
    return root;
}

static ogui_blob *copy_part(tv_state *t, const ogui_blob *src, size_t n) {
    ogui_blob *out = g_new0(ogui_blob, n ? n : 1);
    for(size_t i = 0; i < n; i++) {
        GBytes *b = g_bytes_new(src[i].data, src[i].len);
        g_ptr_array_add(t->keep, b);
        gsize len = 0;
        out[i].data = g_bytes_get_data(b, &len);
        out[i].len = len;
    }
    return out;
}

static void copy_list(tv_state *t, const ogui_trust_list *in, ogui_trust_list *out,
                      ogui_blob **parts) {
    parts[0] = copy_part(t, in->trustedCerts, in->trustedCertsN);
    parts[1] = copy_part(t, in->trustedCrls, in->trustedCrlsN);
    parts[2] = copy_part(t, in->issuerCerts, in->issuerCertsN);
    parts[3] = copy_part(t, in->issuerCrls, in->issuerCrlsN);
    *out = (ogui_trust_list){parts[0], in->trustedCertsN, parts[1], in->trustedCrlsN,
                             parts[2], in->issuerCertsN,  parts[3], in->issuerCrlsN};
}

static char *entry_name(const ogui_diff_row *r) {
    if(!r->parsed)
        return g_strdup(r->isCrl ? "Revocation list that cannot be read"
                                 : "Certificate that cannot be read");
    if(r->isCrl)
        return g_strdup_printf("Revocation list of %s",
                               r->crl.issuerCommonName[0] ? r->crl.issuerCommonName : r->crl.issuer);
    return g_strdup(r->cert.commonName[0] ? r->cert.commonName : r->cert.subject);
}

gboolean ogui_trustview_set(GtkWidget *view, const ogui_trust_list *a, const ogui_trust_list *b) {
    tv_state *t = g_object_get_data(G_OBJECT(view), "ogui-trustview");
    ogui_trust_diff_clear(&t->diff);
    GListStore *st = ogui_table_store(t->table);
    g_list_store_remove_all(st);
    g_ptr_array_set_size(t->keep, 0);
    ogui_blob *pa[4], *pb[4];
    ogui_trust_list ca, cb;
    copy_list(t, a, &ca, pa);
    copy_list(t, b, &cb, pb);
    gboolean ok = ogui_trust_diff_compute(&ca, &cb, &t->diff);
    for(int i = 0; i < 4; i++) {
        g_free(pa[i]);
        g_free(pb[i]);
    }
    if(!ok)
        return FALSE;
    for(size_t i = 0; i < t->diff.n; i++) {
        const ogui_diff_row *r = &t->diff.rows[i];
        char *name = entry_name(r);
        char date[32] = "", state[128];
        const char *kind;
        if(r->isCrl) {
            kind = "Revocation list";
            ogui_format_date(r->crl.nextUpdate, FALSE, date, sizeof(date));
        } else {
            kind = !r->parsed ? "Certificate" : r->cert.isCa ? (r->cert.selfSigned ? "Root authority" : "Authority")
                                                              : "Certificate";
            ogui_format_date(r->cert.notAfter, FALSE, date, sizeof(date));
        }
        ogui_diff_state_text(r->state, t->nameA, t->nameB, state, sizeof(state));
        const char *texts[TV_N] = {name, kind, r->part == OGUI_TL_TRUSTED ? "Trusted" : "Issuer only",
                                   date, state};
        char id[24];
        (void)g_snprintf(id, sizeof(id), "%" G_GSIZE_FORMAT, i);
        OguiRow *row = ogui_row_new(id, texts, TV_N);
        ogui_row_set_data(row, (gpointer)(uintptr_t)r, NULL); /* lives in t->diff */
        g_list_store_append(st, row);
        g_object_unref(row);
        g_free(name);
    }
    char *sum;
    guint diff = (guint)(t->diff.onlyA + t->diff.onlyB + t->diff.changed);
    if(!t->diff.n)
        sum = g_strdup("Both trust lists are empty.");
    else if(!diff)
        sum = g_markup_printf_escaped("<b>The trust lists are the same.</b> %s and %s hold the same %"
                              G_GSIZE_FORMAT " entries.", t->nameA, t->nameB, t->diff.same);
    else
        sum = g_markup_printf_escaped("<b>The trust lists differ in %u entr%s.</b> %" G_GSIZE_FORMAT
                                      " the same, %" G_GSIZE_FORMAT " only at %s, %" G_GSIZE_FORMAT
                                      " only at %s, %" G_GSIZE_FORMAT " in another version.",
                                      diff, diff == 1 ? "y" : "ies", t->diff.same, t->diff.onlyA,
                                      t->nameA, t->diff.onlyB, t->nameB, t->diff.changed);
    gtk_label_set_markup(GTK_LABEL(t->summary), sum);
    g_free(sum);
    ogui_props_clear(t->viewer);
    /* show the first difference at once */
    for(size_t i = 0; i < t->diff.n; i++)
        if(t->diff.rows[i].state != OGUI_DIFF_SAME) {
            char id[24];
            (void)g_snprintf(id, sizeof(id), "%" G_GSIZE_FORMAT, i);
            ogui_table_select(t->table, id);
            break;
        }
    return TRUE;
}

void ogui_trustview_counts(GtkWidget *view, guint *same, guint *different) {
    tv_state *t = g_object_get_data(G_OBJECT(view), "ogui-trustview");
    if(same)
        *same = (guint)t->diff.same;
    if(different)
        *different = (guint)(t->diff.onlyA + t->diff.onlyB + t->diff.changed);
}
