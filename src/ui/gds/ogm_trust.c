/* OpenGDS Manager pages - the DefaultApplicationGroup trust list
 * (ui-drawings 7): what every application of the group accepts, read with
 * Open/Read/Close (OPC 10000-12 §7.8.2.1) and changed with AddCertificate,
 * RemoveCertificate (§7.8.2.6-7). CA certificates and revocation lists, which
 * AddCertificate does not take, go in by writing their one list with
 * Open/Write/CloseAndUpdate (§7.8.2.2-3, §7.8.2.5).
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>
#include <time.h>

#include "ogm_internal.h"

#include "common/banned.h"

enum { T_NAME = 0, T_KIND, T_KEY, T_TO, T_CRL, T_N };

typedef struct {
    GBytes *der;
    gboolean trusted; /* or issuer */
    gboolean isCrl;
} tl_entry;

typedef struct {
    GtkWidget *table, *stack, *note, *exportBtn;
    UA_TrustListDataType *tl; /* the last read */
    UA_StatusCode status;
    gboolean loading;
    char *find;
    guint generation;
} tl_page;

static tl_page *P(OgmPage *p) {
    return p->priv;
}

static void entry_free(gpointer p) {
    tl_entry *e = p;
    g_bytes_unref(e->der);
    g_free(e);
}

static tl_entry *selected(OgmPage *p) {
    OguiRow *r = ogui_table_selected(P(p)->table);
    return r && !ogui_row_get_group(r) ? ogui_row_get_data(r) : NULL;
}

/* The newest full revocation list in tl that `ca` signed; a list of another
 * authority with the same name is not this one's. NULL with *partial: there
 * are only deltas or partitions of this CA's. */
static const UA_ByteString *crl_of(const UA_TrustListDataType *tl, const UA_ByteString *ca,
                                   ogui_crl_info *info, gboolean *partial) {
    const UA_ByteString *best = NULL;
    const struct {
        const UA_ByteString *a;
        size_t n;
    } parts[] = {{tl->trustedCrls, tl->trustedCrlsSize}, {tl->issuerCrls, tl->issuerCrlsSize}};
    *partial = FALSE;
    for(size_t k = 0; k < 2; k++) {
        for(size_t i = 0; i < parts[k].n; i++) {
            const UA_ByteString *c = &parts[k].a[i];
            ogui_crl_info ci;
            if(!ogui_crl_signed_by(c->data, c->length, ca->data, ca->length) ||
               !ogui_crl_parse(c->data, c->length, &ci))
                continue;
            if(ci.partial) {
                *partial = TRUE;
            } else if(!best || ogui_crl_newer(&ci, info)) {
                best = c;
                *info = ci;
            }
        }
    }
    if(best)
        *partial = FALSE;
    return best;
}

static void crl_text(const ogui_crl_info *ci, char *out, size_t len, gboolean *stale) {
    *stale = ci->nextUpdate && ci->nextUpdate < time(NULL);
    const char *state = *stale ? "Out of date" : "Current";
    if(ci->entries == 0)
        (void)g_snprintf(out, len, "%s, empty", state);
    else
        (void)g_snprintf(out, len, "%s, %zu entr%s", state, ci->entries, ci->entries == 1 ? "y" : "ies");
}

static void add_group(GListStore *st, const char *id, const char *title) {
    const char *t[T_N] = {title, "", "", "", ""};
    OguiRow *r = ogui_row_new(id, t, T_N);
    ogui_row_set_group(r, TRUE);
    g_list_store_append(st, r);
    g_object_unref(r);
}

static gboolean find_hit(const char *find, const ogui_cert_info *c) {
    if(!find || !*find)
        return TRUE;
    char *f = g_utf8_casefold(find, -1), *s = g_utf8_casefold(c->subject, -1);
    gboolean hit = strstr(s, f) != NULL || g_ascii_strncasecmp(c->sha1, find, strlen(find)) == 0;
    g_free(f);
    g_free(s);
    return hit;
}

/* The Revocation list column of a CA. */
static void crl_cell(const UA_TrustListDataType *tl, const UA_ByteString *ca, char *out,
                     size_t len) {
    ogui_crl_info ci;
    memset(&ci, 0, sizeof(ci));
    gboolean stale = FALSE, partial = FALSE;
    if(crl_of(tl, ca, &ci, &partial))
        crl_text(&ci, out, len, &stale);
    else
        (void)g_strlcpy(out, partial ? "Partial" : "Missing", len);
}

static guint add_certs(OgmPage *p, GListStore *st, const UA_ByteString *certs, size_t n,
                       gboolean trusted) {
    const UA_TrustListDataType *tl = P(p)->tl;
    guint added = 0;
    for(size_t i = 0; i < n; i++) {
        ogui_cert_info c;
        if(!ogui_cert_parse(certs[i].data, certs[i].length, &c) || !find_hit(P(p)->find, &c))
            continue;
        char to[32], crl[64] = "";
        ogui_format_date(c.notAfter, FALSE, to, sizeof(to));
        const char *kind = !trusted ? "Issuer"
                           : c.isCa ? (c.selfSigned ? "Certificate authority" : "Intermediate authority")
                                    : "Single certificate";
        int prio = 0;
        guint32 dim = 0;
        if(c.isCa) {
            crl_cell(tl, &certs[i], crl, sizeof(crl));
        } else {
            (void)g_strlcpy(crl, "Not needed", sizeof(crl));
            dim |= 1u << T_CRL;
        }
        const char *name = c.commonName[0] ? c.commonName : c.subject;
        const char *t[T_N] = {name, kind, c.key, to, crl};
        OguiRow *r = ogui_row_new(c.sha1, t, T_N);
        ogui_row_set_priority(r, prio);
        ogui_row_set_dimmed(r, dim);
        tl_entry *e = g_new0(tl_entry, 1);
        e->der = g_bytes_new(certs[i].data, certs[i].length);
        e->trusted = trusted;
        ogui_row_set_data(r, e, entry_free);
        g_list_store_append(st, r);
        g_object_unref(r);
        added++;
    }
    return added;
}

static void show_props(OgmPage *p);

static void fill(OgmPage *p) {
    tl_page *tp = P(p);
    OguiRow *sel = ogui_table_selected(tp->table);
    char *keep = sel ? g_strdup(ogui_row_get_id(sel)) : NULL;
    GListStore *st = ogui_table_store(tp->table);
    g_list_store_remove_all(st);
    const char *note = NULL;
    char line[512];
    if(!p->m->connected) {
        note = "Not connected.";
    } else if(!tp->tl && tp->loading) {
        note = "Reading the trust list…";
    } else if(!tp->tl) {
        ogui_status_line(tp->status, "Reading the trust list", line, sizeof(line));
        note = line;
    } else {
        add_group(st, "#trusted", "Trusted");
        guint n = add_certs(p, st, tp->tl->trustedCertificates, tp->tl->trustedCertificatesSize, TRUE);
        if(tp->tl->issuerCertificatesSize) {
            add_group(st, "#issuers", "Issuers only, not trusted by themselves");
            n += add_certs(p, st, tp->tl->issuerCertificates, tp->tl->issuerCertificatesSize, FALSE);
        }
        if(n == 0 && tp->find && *tp->find)
            note = "No certificate matches.";
    }
    gtk_label_set_text(GTK_LABEL(tp->note), note ? note : "");
    gtk_stack_set_visible_child_name(GTK_STACK(tp->stack), note ? "note" : "table");
    if(!keep || !ogui_table_select(tp->table, keep)) {
        /* the first certificate, not the group header */
        if(g_list_model_get_n_items(G_LIST_MODEL(st)) > 1)
            gtk_selection_model_select_item(
                GTK_SELECTION_MODEL(gtk_column_view_get_model(ogui_table_view(tp->table))), 1, TRUE);
    }
    g_free(keep);
    show_props(p);
}

/* Each button by the method it calls (OGM_MAY_*); a CA certificate and a
 * revocation list go in with Open, Write and CloseAndUpdate, and
 * CloseAndUpdate changes the list. */
static void update_actions(OgmPage *p) {
    guint32 may = p->m->may;
    gboolean have = P(p)->tl != NULL;
    tl_entry *e = selected(p);
    /* a certificate goes in with AddCertificate, a CA with the list's write */
    ogm_action_enable(p->m, "tl-add-cert", (may & (OGM_MAY_TL_ADD | OGM_MAY_TL_UPDATE)) && have);
    ogm_action_enable(p->m, "tl-add-crl", (may & OGM_MAY_TL_UPDATE) && have);
    ogm_action_enable(p->m, "tl-remove", (may & OGM_MAY_TL_REMOVE) && e);
    ogm_action_enable(p->m, "tl-view", e != NULL);
    ogm_action_enable(p->m, "tl-export", e != NULL);
}

static const char *no_crl_note(gboolean partial) {
    return partial ? "The revocation lists of this authority in the trust list are a delta or "
                     "belong to one distribution point. They may not cover all its certificates."
                   : "The list holds no revocation list of this authority.";
}

static void show_props(OgmPage *p) {
    OgmManager *m = p->m;
    if(m->current != p)
        return;
    update_actions(p);
    tl_entry *e = selected(p);
    ogm_props_begin(m, "Certificate");
    gtk_widget_set_visible(P(p)->exportBtn, e != NULL);
    if(!e)
        return;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(e->der, &len);
    ogui_cert_info c;
    if(!ogui_cert_parse(d, len, &c))
        return;
    GtkWidget *g = m->props;
    char from[32], to[32];
    ogui_format_date(c.notBefore, FALSE, from, sizeof(from));
    ogui_format_date(c.notAfter, FALSE, to, sizeof(to));
    char *serial = ogm_thumb_short(c.serial), *thumb = ogm_thumb_short(c.sha1);
    ogui_props_group(g, "General");
    ogui_props_row(g, "Subject", c.subject, OGUI_PROP_TEXT);
    ogui_props_row(g, "Issuer", c.issuer, OGUI_PROP_TEXT);
    ogui_props_row(g, "Serial number", serial, OGUI_PROP_MONO);
    ogui_props_row(g, "Valid from", from, OGUI_PROP_TEXT);
    ogui_props_row(g, "Valid to", to, OGUI_PROP_TEXT);
    ogui_props_row(g, "Thumbprint", thumb, OGUI_PROP_MONO);
    ogui_props_group(g, "Key");
    ogui_props_row(g, "Algorithm", c.key, OGUI_PROP_TEXT);
    ogui_props_row(g, "Signature", c.signature, OGUI_PROP_TEXT);
    ogui_props_group(g, "Use");
    ogui_props_row(g, "Authority", c.isCa ? "Yes" : "No", OGUI_PROP_TEXT);
    GString *ku = g_string_new(NULL);
    if(c.keyCertSign)
        g_string_append(ku, "Sign certificates");
    if(c.crlSign)
        g_string_append(ku, ku->len ? ", CRLs" : "Sign CRLs");
    if(c.digitalSignature)
        g_string_append(ku, ku->len ? ", signatures" : "Signatures");
    if(c.keyEncipherment)
        g_string_append(ku, ku->len ? ", key encipherment" : "Key encipherment");
    ogui_props_row(g, "Key usage", ku->str, OGUI_PROP_TEXT);
    g_string_free(ku, TRUE);
    ogui_props_row(g, "In this list as", e->trusted ? "Trusted" : "Issuer only", OGUI_PROP_TEXT);
    if(c.isCa && P(p)->tl) {
        UA_ByteString self = {len, (UA_Byte *)(uintptr_t)d};
        ogui_crl_info ci;
        memset(&ci, 0, sizeof(ci));
        ogui_props_group(g, "Revocation list");
        gboolean partial = FALSE;
        if(crl_of(P(p)->tl, &self, &ci, &partial)) {
            char issued[32], next[32], n[16];
            ogui_format_date(ci.thisUpdate, TRUE, issued, sizeof(issued));
            ogui_format_date(ci.nextUpdate, FALSE, next, sizeof(next));
            (void)g_snprintf(n, sizeof(n), "%zu", ci.entries);
            ogui_props_row(g, "Issued", issued, OGUI_PROP_TEXT);
            gboolean stale = ci.nextUpdate && ci.nextUpdate < time(NULL);
            ogui_props_row(g, "Next update", ci.nextUpdate ? next : "Not given",
                           stale ? OGUI_PROP_FAIL : OGUI_PROP_TEXT);
            ogui_props_row(g, "Entries", n, OGUI_PROP_TEXT);
        } else {
            ogui_props_note(g, no_crl_note(partial));
        }
    }
    g_free(serial);
    g_free(thumb);
}

static void on_select(GtkWidget *t, OguiRow *r, gpointer data) {
    (void)t, (void)r;
    show_props(data);
}

/* ---- reading ---- */

typedef struct {
    OgmPage *p; /* freed once `gone` is cancelled */
    GCancellable *gone;
    guint generation;
} read_ctx;

static void on_read(UA_TrustListDataType *tl, guint32 status, gpointer data) {
    read_ctx *c = data;
    OgmPage *p = c->p;
    gboolean current = !g_cancellable_is_cancelled(c->gone);
    if(current) {
        p->m->busy--;
        current = c->generation == P(p)->generation && c->generation == p->m->generation;
    }
    g_object_unref(c->gone);
    g_free(c);
    if(!current) {
        if(tl)
            UA_TrustListDataType_delete(tl);
        return;
    }
    P(p)->loading = FALSE;
    P(p)->status = status;
    if(P(p)->tl)
        UA_TrustListDataType_delete(P(p)->tl);
    P(p)->tl = status == UA_STATUSCODE_GOOD ? tl : NULL;
    if(status != UA_STATUSCODE_GOOD && tl)
        UA_TrustListDataType_delete(tl);
    fill(p);
}

static void reload(OgmPage *p) {
    if(!p->m->connected || !p->m->ns)
        return;
    P(p)->loading = TRUE;
    P(p)->generation = p->m->generation;
    read_ctx *c = g_new0(read_ctx, 1);
    c->p = p;
    c->gone = g_object_ref(p->m->gone);
    c->generation = p->m->generation;
    p->m->busy++;
    ogui_session_read_trust_list(p->m->session, ogm_trust_list_id(p->m->ns), on_read, c);
}

/* ---- changing ---- */

static void on_changed(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    const ogm_tl_job *j = job;
    const char *heading = NULL, *text = NULL;
    ogm_tl_message(j->op, j->result, status, &heading, &text);
    if(status == UA_STATUSCODE_GOOD) {
        if(text)
            ogui_show_message(ogm_window(m), heading, text);
    } else if(text) {
        ogui_show_error_text(ogm_window(m), heading, text, status);
    } else {
        ogm_error(m, heading, status);
    }
    reload(data);
}

typedef struct {
    OgmPage *p;
    GBytes *der;
    ogm_tl_choice choices[2];
    guint n;
} add_ctx;

void ogm_trust_add_chosen(OgmPage *p, GBytes *der, const ogm_tl_choice *c) {
    if(!p->m->connected)
        return;
    ogm_tl_job *j = g_new0(ogm_tl_job, 1);
    j->ns = p->m->ns;
    j->op = c->op;
    j->cert = g_bytes_ref(der);
    j->trusted = c->trusted;
    ogm_run(p->m, ogm_job_trust_list, j, ogm_tl_job_free, on_changed, p);
}

static void on_add_choice(GObject *src, GAsyncResult *res, gpointer data) {
    add_ctx *c = data;
    int b = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, NULL);
    if(b >= 1 && (guint)b <= c->n)
        ogm_trust_add_chosen(c->p, c->der, &c->choices[b - 1]);
    g_bytes_unref(c->der);
    g_free(c);
}

void ogm_trust_add_cert(OgmPage *p, GBytes *der) {
    if(!p->m->connected || !P(p)->tl)
        return;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(der, &len);
    ogui_cert_info c;
    (void)ogui_cert_parse(d, len, &c);
    UA_ByteString self = {len, (UA_Byte *)(uintptr_t)d};
    const UA_TrustListDataType *tl = P(p)->tl;
    const char *there = NULL;
    for(size_t i = 0; !there && i < tl->trustedCertificatesSize; i++)
        if(UA_ByteString_equal(&tl->trustedCertificates[i], &self))
            there = "It is there as Trusted.";
    for(size_t i = 0; !there && i < tl->issuerCertificatesSize; i++)
        if(UA_ByteString_equal(&tl->issuerCertificates[i], &self))
            there = "It is there as Issuer only. Remove it first to change that.";
    if(there) {
        ogui_show_message(ogm_window(p->m), "The certificate is in the list already", there);
        return;
    }
    add_ctx *ac = g_new0(add_ctx, 1);
    ac->p = p;
    ac->der = g_bytes_ref(der);
    ac->n = ogm_tl_add_choices(c.isCa, p->m->may, ac->choices);
    if(!ac->n) {
        ogui_show_message(ogm_window(p->m), "The certificate cannot be added",
                          c.isCa ? "A CA certificate goes in by writing the trust list, which "
                                   "this user may not do."
                                 : "This user may add CA certificates only.");
        g_bytes_unref(ac->der);
        g_free(ac);
        return;
    }
    char *title = g_strdup_printf("Add %s to DefaultApplicationGroup?", c.commonName[0] ? c.commonName : c.subject);
    GtkAlertDialog *dlg = gtk_alert_dialog_new("%s", title);
    gtk_alert_dialog_set_detail(
        dlg, c.isCa ? "Trusted: every application of the group accepts every certificate this "
                      "authority signs. Issuer only: it completes chains but vouches for nothing. "
                      "Add its revocation list afterwards with Add revocation list."
                    : "Trusted: every application of the group accepts this one certificate.");
    const char *buttons[4] = {"Cancel"};
    for(guint i = 0; i < ac->n; i++)
        buttons[i + 1] = ac->choices[i].label;
    gtk_alert_dialog_set_buttons(dlg, buttons);
    gtk_alert_dialog_set_cancel_button(dlg, 0);
    gtk_alert_dialog_set_default_button(dlg, 0);
    gtk_alert_dialog_choose(dlg, ogm_window(p->m), p->m->gone, on_add_choice, ac);
    g_object_unref(dlg);
    g_free(title);
}

/* The bytes of the file the dialog gave, or NULL: none chosen, or the
 * message said why. */
static GBytes *chosen_file(OgmPage *p, GObject *src, GAsyncResult *res, gboolean crl,
                           const char *heading) {
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    if(!f)
        return NULL;
    GError *err = NULL;
    GBytes *der = ogm_load_pki_file(f, crl, &err);
    g_object_unref(f);
    if(!der) {
        ogui_show_message(ogm_window(p->m), heading, err->message);
        g_error_free(err);
    }
    return der;
}

static void on_cert_file(GObject *src, GAsyncResult *res, gpointer data) {
    OgmPage *p = data;
    GBytes *der = chosen_file(p, src, res, FALSE, "The certificate cannot be added");
    if(!der)
        return;
    ogm_trust_add_cert(p, der);
    g_bytes_unref(der);
}

static GtkFileDialog *file_dialog(const char *title, const char *patterns) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, title);
    GtkFileFilter *f = gtk_file_filter_new();
    gtk_file_filter_set_name(f, patterns);
    char **pats = g_strsplit(patterns, " ", -1);
    for(char **x = pats; *x; x++)
        gtk_file_filter_add_pattern(f, *x);
    g_strfreev(pats);
    GListStore *fl = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(fl, f);
    gtk_file_dialog_set_filters(d, G_LIST_MODEL(fl));
    g_object_unref(fl);
    g_object_unref(f);
    return d;
}

static void on_add_cert(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    GtkFileDialog *d = file_dialog("Add certificate", "*.der *.cer *.crt *.pem");
    gtk_file_dialog_open(d, ogm_window(p->m), p->m->gone, on_cert_file, p);
    g_object_unref(d);
}

void ogm_trust_add_crl(OgmPage *p, GBytes *der) {
    if(!p->m->connected)
        return;
    ogm_tl_job *j = g_new0(ogm_tl_job, 1);
    j->ns = p->m->ns;
    j->op = OGM_TL_ADD_CRL;
    j->crl = g_bytes_ref(der);
    ogm_run(p->m, ogm_job_trust_list, j, ogm_tl_job_free, on_changed, p);
}

static void on_crl_file(GObject *src, GAsyncResult *res, gpointer data) {
    OgmPage *p = data;
    GBytes *der = chosen_file(p, src, res, TRUE, "The revocation list cannot be added");
    if(!der)
        return;
    ogm_trust_add_crl(p, der);
    g_bytes_unref(der);
}

static void on_add_crl(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    GtkFileDialog *d = file_dialog("Add revocation list", "*.crl *.der *.pem");
    gtk_file_dialog_open(d, ogm_window(p->m), p->m->gone, on_crl_file, p);
    g_object_unref(d);
}

typedef struct {
    OgmPage *p;
    char *thumb;
    gboolean trusted;
} rm_ctx;

static void remove_confirmed(gboolean ok, const char *comment, gpointer data) {
    (void)comment;
    rm_ctx *c = data;
    if(ok) {
        ogm_tl_job *j = g_new0(ogm_tl_job, 1);
        j->ns = c->p->m->ns;
        j->op = OGM_TL_REMOVE_CERT;
        j->thumbprint = g_strdup(c->thumb);
        j->trusted = c->trusted;
        ogm_run(c->p->m, ogm_job_trust_list, j, ogm_tl_job_free, on_changed, c->p);
    }
    g_free(c->thumb);
    g_free(c);
}

static void on_remove(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    tl_entry *e = selected(p);
    if(!e)
        return;
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(e->der, &len);
    ogui_cert_info c;
    if(!ogui_cert_parse(d, len, &c))
        return;
    /* RemoveCertificate takes the SHA-1 thumbprint as hex (12 §7.8.2.7) */
    GString *hex = g_string_new(NULL);
    for(const char *s = c.sha1; *s; s++)
        if(*s != ' ')
            g_string_append_c(hex, *s);
    char *title = g_strdup_printf("Remove %s from DefaultApplicationGroup?",
                                  c.commonName[0] ? c.commonName : c.subject);
    ogui_confirm_spec spec = {
        .title = title,
        .body = c.isCa ? "Applications of the group stop accepting the certificates this "
                         "authority signed once they read the new trust list. Its revocation "
                         "lists go with it."
                       : "Applications of the group stop accepting this certificate once they "
                         "read the new trust list.",
        .confirm = "Remove",
        .confirmIcon = "trash-2"};
    rm_ctx *rc = g_new0(rm_ctx, 1);
    rc->p = p;
    rc->thumb = g_string_free(hex, FALSE);
    rc->trusted = e->trusted;
    ogui_confirm(ogm_window(p->m), &spec, remove_confirmed, rc);
    g_free(title);
}

static void on_view(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    tl_entry *e = selected(p);
    if(e)
        ogui_cert_dialog(ogm_window(p->m), "Certificate", e->der);
}

static void on_saved(GObject *src, GAsyncResult *res, gpointer data) {
    GBytes *der = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    if(f) {
        gsize len = 0;
        const void *d = g_bytes_get_data(der, &len);
        (void)g_file_replace_contents(f, d, len, NULL, FALSE, G_FILE_CREATE_NONE, NULL, NULL, NULL);
        g_object_unref(f);
    }
    g_bytes_unref(der);
}

static void on_export(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    tl_entry *e = selected(p);
    if(!e)
        return;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Export certificate");
    gtk_file_dialog_set_initial_name(d, "certificate.der");
    gtk_file_dialog_save(d, ogm_window(p->m), NULL, on_saved, g_bytes_ref(e->der));
    g_object_unref(d);
}

/* ---- page ---- */

static void activate(OgmPage *p) {
    OgmManager *m = p->m;
    ogui_shell_add_tool(m->shell, "plus", "Add certificate", "win.tl-add-cert", NULL);
    ogui_shell_add_tool(m->shell, "list-plus", "Add revocation list", "win.tl-add-crl", NULL);
    ogui_shell_add_tool(m->shell, "trash-2", "Remove", "win.tl-remove", NULL);
    ogui_shell_add_tool_separator(m->shell);
    ogui_shell_add_tool(m->shell, "file-badge", "View certificate", "win.tl-view", NULL);
    if(!P(p)->tl && !P(p)->loading)
        reload(p);
    show_props(p);
}

static void refresh(OgmPage *p) {
    reload(p);
}

static void find(OgmPage *p, const char *text) {
    g_free(P(p)->find);
    P(p)->find = g_strdup(text);
    fill(p);
}

static void connected(OgmPage *p, gboolean on) {
    if(!on && P(p)->tl) {
        UA_TrustListDataType_delete(P(p)->tl);
        P(p)->tl = NULL;
    }
    P(p)->loading = FALSE;
    fill(p);
}

static void event(OgmPage *p, const OguiEvent *e) {
    /* TrustListUpdatedAuditEventType: someone changed it */
    if(!e->refresh && e->eventType && strstr(e->eventType, "TrustListUpdated"))
        reload(p);
}

static void page_free(OgmPage *p) {
    if(P(p)->tl)
        UA_TrustListDataType_delete(P(p)->tl);
    g_free(P(p)->find);
    g_free(P(p));
}

OgmPage *ogm_trust_page_new(OgmManager *m) {
    static const ogui_column cols[] = {
        {"Name", 0, OGUI_COL_TEXT, T_NAME},        {"Kind", 190, OGUI_COL_TEXT, T_KIND},
        {"Key", 100, OGUI_COL_TEXT, T_KEY},        {"Valid to", 110, OGUI_COL_TEXT, T_TO},
        {"Revocation list", 190, OGUI_COL_TEXT, T_CRL},
    };
    OgmPage *p = g_new0(OgmPage, 1);
    tl_page *tp = g_new0(tl_page, 1);
    p->priv = tp;
    p->m = m;
    p->id = "groups.app";
    p->icon = "file-badge";
    p->title = g_strdup("DefaultApplicationGroup");
    p->closable = TRUE;
    p->findPlaceholder = "Find certificate";
    p->activate = activate;
    p->refresh = refresh;
    p->find = find;
    p->connected = connected;
    p->event = event;
    p->free = page_free;
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *intro = gtk_label_new("Every application in this group accepts the certificates below.");
    gtk_label_set_xalign(GTK_LABEL(intro), 0);
    gtk_widget_set_margin_start(intro, 12);
    gtk_widget_set_margin_top(intro, 8);
    gtk_widget_set_margin_bottom(intro, 8);
    gtk_box_append(GTK_BOX(box), intro);
    tp->table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    gtk_widget_set_vexpand(tp->table, TRUE);
    ogui_table_on_select(tp->table, on_select, p);
    tp->note = gtk_label_new("");
    gtk_widget_add_css_class(tp->note, "ogui-dim");
    gtk_label_set_wrap(GTK_LABEL(tp->note), TRUE);
    tp->stack = gtk_stack_new();
    gtk_widget_set_vexpand(tp->stack, TRUE);
    gtk_stack_add_named(GTK_STACK(tp->stack), tp->table, "table");
    gtk_stack_add_named(GTK_STACK(tp->stack), tp->note, "note");
    gtk_box_append(GTK_BOX(box), tp->stack);
    p->widget = box;
    g_object_set_data(G_OBJECT(box), "ogm-table", tp->table);
    /* Export sits at the foot of the properties panel, as drawn */
    tp->exportBtn = ogui_button_new("download", "Export", FALSE);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(tp->exportBtn), "win.tl-export");
    gtk_widget_set_halign(tp->exportBtn, GTK_ALIGN_END);
    gtk_widget_set_valign(tp->exportBtn, GTK_ALIGN_END);
    gtk_widget_set_margin_end(tp->exportBtn, 12);
    gtk_widget_set_margin_bottom(tp->exportBtn, 10);
    gtk_widget_set_visible(tp->exportBtn, FALSE);
    gtk_box_append(GTK_BOX(m->propsFooter), tp->exportBtn);

    ogm_action(m, "tl-add-cert", G_CALLBACK(on_add_cert), p);
    ogm_action(m, "tl-add-crl", G_CALLBACK(on_add_crl), p);
    ogm_action(m, "tl-remove", G_CALLBACK(on_remove), p);
    ogm_action(m, "tl-view", G_CALLBACK(on_view), p);
    ogm_action(m, "tl-export", G_CALLBACK(on_export), p);
    return p;
}
