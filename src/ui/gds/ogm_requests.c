/* OpenGDS Manager pages - Certificate requests (ui-drawings 2): the
 * requests that wait for an administrator (Part 9 DialogConditions under
 * Approvals), what each device sent next to its registration
 * (Approvals.GetCertificateRequest, FindApplications/GetApplication), and
 * Approve or Reject with a comment (Respond2, OPC 10000-9 §5.6.4; the
 * comment lands in the AuditConditionRespondEvent).
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>

#include <string.h>

#include "ogm_internal.h"

#include "common/banned.h"

enum { R_RECEIVED = 0, R_APP, R_URI, R_KIND, R_GROUP, R_WAITING, R_N };
enum { F_FIELD = 0, F_REG, F_SENT, F_RESULT, F_N };

typedef struct {
    GtkWidget *table, *detail, *header, *cmp, *certType, *comment, *empty, *stack, *bar;
    char *find;
    char *shownId;        /* the request whose comment the entry holds; NULL: none */
    gulong commentChanged;
    gboolean filling;     /* the table is being filled: its selection means nothing */
} req_page;

static req_page *P(OgmPage *p) {
    return p->priv;
}

/* ---- the request (PKCS #10) ---- */

typedef struct {
    char subject[512];
    char uri[512];
    char dns[512];  /* comma-separated */
    char key[OGUI_SHORT_MAX]; /* "RSA 2048", "P-256", "Ed25519" */
    int keyBits;
    gboolean rsa, ec;
    gboolean signatureOk;
} csr_info;

static void add_list(char *buf, size_t len, const char *v) {
    if(buf[0])
        (void)g_strlcat(buf, ", ", len);
    (void)g_strlcat(buf, v, len);
}

static gboolean csr_parse(GBytes *der, csr_info *out) {
    memset(out, 0, sizeof(*out));
    gsize len = 0;
    const unsigned char *p = g_bytes_get_data(der, &len);
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)len);
    if(!req)
        return FALSE;
    BIO *b = BIO_new(BIO_s_mem());
    if(b && X509_NAME_print_ex(b, X509_REQ_get_subject_name(req), 0, XN_FLAG_RFC2253) >= 0) {
        int n = BIO_read(b, out->subject, (int)sizeof(out->subject) - 1);
        out->subject[n > 0 ? n : 0] = '\0';
    }
    BIO_free(b);
    STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(req);
    GENERAL_NAMES *gens = exts ? X509V3_get_d2i(exts, NID_subject_alt_name, NULL, NULL) : NULL;
    for(int i = 0; gens && i < sk_GENERAL_NAME_num(gens); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(gens, i);
        if(g->type == GEN_URI && !out->uri[0])
            (void)g_strlcpy(out->uri, (const char *)ASN1_STRING_get0_data(g->d.uniformResourceIdentifier),
                            sizeof(out->uri));
        else if(g->type == GEN_DNS)
            add_list(out->dns, sizeof(out->dns), (const char *)ASN1_STRING_get0_data(g->d.dNSName));
    }
    GENERAL_NAMES_free(gens);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    ogui_key_kind kind = OGUI_KEY_UNKNOWN;
    if(ogui_csr_key(g_bytes_get_data(der, NULL), len, out->key, &kind, &out->keyBits)) {
        out->rsa = kind == OGUI_KEY_RSA;
        out->ec = kind == OGUI_KEY_EC;
    }
    EVP_PKEY *key = X509_REQ_get0_pubkey(req);
    if(key)
        out->signatureOk = X509_REQ_verify(req, key) == 1;
    X509_REQ_free(req);
    return TRUE;
}

/* The key a CertificateType asks for (OPC 10000-12 §7.8.4.8, §7.8.4.9,
 * §7.8.4.11 to §7.8.4.16) and whether the request's key is one. */
static const char *type_key(const UA_NodeId *t, const csr_info *c, gboolean *fits) {
    int rsa = c->rsa ? c->keyBits : 0;
    *fits = FALSE;
    if(t->namespaceIndex != 0 || t->identifierType != UA_NODEIDTYPE_NUMERIC)
        return NULL;
    switch(t->identifier.numeric) {
    case UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE:
        *fits = rsa == 2048 || rsa == 3072 || rsa == 4096;
        return "RSA 2048, 3072 or 4096";
    case UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE:
        *fits = rsa == 1024 || rsa == 2048;
        return "RSA 1024 or 2048";
    case UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE:
        *fits = c->ec && strcmp(c->key, "P-256") == 0;
        return "P-256";
    case UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE:
        *fits = c->ec && strcmp(c->key, "P-384") == 0;
        return "P-384";
    case UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE:
        *fits = c->ec && strcmp(c->key, "Brainpool 256") == 0;
        return "Brainpool 256";
    case UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE:
        *fits = c->ec && strcmp(c->key, "Brainpool 384") == 0;
        return "Brainpool 384";
    case UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE:
        *fits = strcmp(c->key, "Ed25519") == 0;
        return "Ed25519";
    case UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE:
        *fits = strcmp(c->key, "Ed448") == 0;
        return "Ed448";
    default:
        return NULL;
    }
}

static const char *type_name(const UA_NodeId *t) {
    if(t->namespaceIndex != 0 || t->identifierType != UA_NODEIDTYPE_NUMERIC)
        return NULL;
    switch(t->identifier.numeric) {
    case UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE:
        return "RsaSha256ApplicationCertificateType";
    case UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE:
        return "RsaMinApplicationCertificateType";
    case UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE:
        return "EccNistP256ApplicationCertificateType";
    case UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE:
        return "EccNistP384ApplicationCertificateType";
    case UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE:
        return "EccBrainpoolP256r1ApplicationCertificateType";
    case UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE:
        return "EccBrainpoolP384r1ApplicationCertificateType";
    case UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE:
        return "EccCurve25519ApplicationCertificateType";
    case UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE:
        return "EccCurve448ApplicationCertificateType";
    default:
        return NULL;
    }
}

static char *group_name(OgmManager *m, const UA_NodeId *g) {
    if(g->namespaceIndex == m->ns && g->identifierType == UA_NODEIDTYPE_NUMERIC &&
       g->identifier.numeric == UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP)
        return g_strdup("DefaultApplicationGroup");
    UA_String s = UA_STRING_NULL;
    char *out = UA_NodeId_print(g, &s) == UA_STATUSCODE_GOOD ? g_strndup((char *)s.data, s.length)
                                                              : g_strdup("");
    UA_String_clear(&s);
    return out;
}

/* Hosts in the registration's DiscoveryUrls: the names the GDS puts in the
 * certificate, none for a Client (docs/ca.md). */
static char *reg_hosts(const UA_ApplicationRecordDataType *rec) {
    GString *s = g_string_new(NULL);
    size_t n = rec->applicationType == UA_APPLICATIONTYPE_CLIENT ? 0 : rec->discoveryUrlsSize;
    for(size_t i = 0; i < n; i++) {
        char *url = g_strndup((char *)rec->discoveryUrls[i].data, rec->discoveryUrls[i].length);
        GUri *u = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
        const char *h = u ? g_uri_get_host(u) : NULL;
        if(h && *h && !strstr(s->str, h)) {
            if(s->len)
                g_string_append(s, ", ");
            g_string_append(s, h);
        }
        if(u)
            g_uri_unref(u);
        g_free(url);
    }
    return g_string_free(s, FALSE);
}

static char *rec_name(const UA_ApplicationRecordDataType *rec) {
    for(size_t i = 0; i < rec->applicationNamesSize; i++)
        if(rec->applicationNames[i].text.length)
            return g_strndup((char *)rec->applicationNames[i].text.data, rec->applicationNames[i].text.length);
    return g_strndup((char *)rec->applicationUri.data, rec->applicationUri.length);
}

/* ---- the list ---- */

static gint by_time(gconstpointer a, gconstpointer b) {
    const ogm_pending *x = *(ogm_pending *const *)a, *y = *(ogm_pending *const *)b;
    return x->time < y->time ? -1 : x->time > y->time;
}

static ogm_pending *selected(OgmPage *p) {
    OguiRow *r = ogui_table_selected(P(p)->table);
    return r ? g_hash_table_lookup(p->m->pending, ogui_row_get_id(r)) : NULL;
}

static char *waiting_text(gint64 since) {
    gint64 s = (g_get_real_time() - since) / G_USEC_PER_SEC;
    if(s < 60)
        return g_strdup("Just now");
    if(s < 3600)
        return g_strdup_printf("%" G_GINT64_FORMAT " min", s / 60);
    if(s < 86400)
        return g_strdup_printf("%" G_GINT64_FORMAT " h %" G_GINT64_FORMAT " min", s / 3600, (s % 3600) / 60);
    return g_strdup_printf("%" G_GINT64_FORMAT " days", s / 86400);
}

static void row_texts(OgmManager *m, const ogm_pending *q, char **t) {
    t[R_RECEIVED] = ogm_time_text(q->time, TRUE);
    t[R_WAITING] = waiting_text(q->time);
    const ogm_request_job *d = q->detail;
    if(!d) {
        /* "…" while it loads; nothing is loaded for who may not read it */
        t[R_APP] = g_strdup((m->may & OGM_MAY_READ_REQUEST) && q->detailStatus == UA_STATUSCODE_GOOD
                                ? "…"
                                : "");
        t[R_URI] = g_strdup("");
        t[R_KIND] = g_strdup("");
        t[R_GROUP] = g_strdup("");
        return;
    }
    t[R_APP] = d->hasRec ? rec_name(&d->rec) : g_strdup("");
    t[R_URI] = d->hasRec ? g_strndup((char *)d->rec.applicationUri.data, d->rec.applicationUri.length)
                         : g_strdup("");
    t[R_KIND] = g_strdup(d->certs && d->certs->len ? "Renewal" : "First certificate");
    t[R_GROUP] = group_name(m, &d->group);
}

static gboolean matches(req_page *rp, char **t) {
    if(!rp->find || !*rp->find)
        return TRUE;
    char *f = g_utf8_casefold(rp->find, -1);
    gboolean hit = FALSE;
    for(int i = 0; i < R_N && !hit; i++) {
        char *c = g_utf8_casefold(t[i], -1);
        hit = strstr(c, f) != NULL;
        g_free(c);
    }
    g_free(f);
    return hit;
}

static void show_detail(OgmPage *p);

static void fill(OgmPage *p) {
    req_page *rp = P(p);
    OgmManager *m = p->m;
    OguiRow *sel = ogui_table_selected(rp->table);
    char *keep = sel ? g_strdup(ogui_row_get_id(sel)) : NULL;
    GListStore *st = ogui_table_store(rp->table);
    rp->filling = TRUE;
    g_list_store_remove_all(st);
    GPtrArray *list = g_hash_table_get_values_as_ptr_array(m->pending);
    g_ptr_array_sort(list, by_time);
    for(guint i = 0; i < list->len; i++) {
        const ogm_pending *q = g_ptr_array_index(list, i);
        char *t[R_N] = {0};
        row_texts(m, q, t);
        if(matches(rp, t)) {
            OguiRow *r = ogui_row_new(q->conditionId, (const char *const *)t, R_N);
            g_list_store_append(st, r);
            g_object_unref(r);
        }
        for(int k = 0; k < R_N; k++)
            g_free(t[k]);
    }
    g_ptr_array_unref(list);
    if(!keep || !ogui_table_select(rp->table, keep)) {
        if(g_list_model_get_n_items(G_LIST_MODEL(st)) > 0)
            gtk_selection_model_select_item(
                GTK_SELECTION_MODEL(gtk_column_view_get_model(ogui_table_view(rp->table))), 0, TRUE);
    }
    g_free(keep);
    rp->filling = FALSE;
    show_detail(p);
}

/* ---- the comparison ---- */

static void cmp_row(GListStore *st, const char *field, const char *reg, const char *sent,
                    const char *result, gboolean dimSent) {
    const char *t[F_N] = {field, reg, sent, result};
    OguiRow *r = ogui_row_new(field, t, F_N);
    if(dimSent)
        ogui_row_set_dimmed(r, 1u << F_SENT);
    g_list_store_append(st, r);
    g_object_unref(r);
}

static void update_actions(OgmPage *p) {
    ogm_pending *q = selected(p);
    /* Approve and Reject are Respond2 */
    gboolean respond = (p->m->may & OGM_MAY_RESPOND) != 0;
    ogm_action_enable(p->m, "req-approve", respond && q);
    ogm_action_enable(p->m, "req-reject", respond && q);
    ogm_action_enable(p->m, "req-view", q && q->detail && q->detail->csr);
    ogm_action_enable(p->m, "req-goto-app", q && q->detail && q->detail->hasRec);
}

/* The comment belongs to the request: another one brings its own. The same
 * one again leaves the entry, and its cursor, alone. */
static void show_comment(OgmPage *p, const ogm_pending *q) {
    req_page *rp = P(p);
    const char *id = q ? q->conditionId : NULL;
    if(g_strcmp0(id, rp->shownId) == 0)
        return;
    g_free(rp->shownId);
    rp->shownId = g_strdup(id);
    g_signal_handler_block(rp->comment, rp->commentChanged);
    gtk_editable_set_text(GTK_EDITABLE(rp->comment), q && q->comment ? q->comment : "");
    g_signal_handler_unblock(rp->comment, rp->commentChanged);
}

static void on_comment(GtkEditable *e, gpointer data) {
    OgmPage *p = data;
    ogm_pending *q = P(p)->shownId ? g_hash_table_lookup(p->m->pending, P(p)->shownId) : NULL;
    if(!q)
        return;
    g_free(q->comment);
    q->comment = g_strdup(gtk_editable_get_text(e));
}

static const char rights_unread[] = "Reading what this user may do failed. Choose Refresh.";

/* What the page says while no request is selected. */
static const char *empty_text(OgmManager *m) {
    if(!m->connected)
        return "Not connected.";
    if(g_hash_table_size(m->pending))
        return "Select a request.";
    if(!m->rightsRead) /* who is told of them is not known either */
        return rights_unread;
    return ogm_knows_requests(m) ? "No certificate request is waiting for approval."
                                 : "Waiting requests are shown to a RegistrationAuthorityAdmin "
                                   "or a SecurityAdmin.";
}

/* What stands in place of the details and their buttons, NULL: show them. */
static const char *instead_of_detail(OgmManager *m, const ogm_pending *q) {
    if(!q)
        return empty_text(m);
    /* Neither GetCertificateRequest nor Respond2 is this session's to call.
     * One that may answer and not read keeps the comment and its buttons. */
    if(!q->detail && !(m->may & (OGM_MAY_READ_REQUEST | OGM_MAY_RESPOND)))
        return m->rightsRead ? "Only a RegistrationAuthorityAdmin can read and decide requests."
                             : rights_unread;
    return NULL;
}

static void show_detail(OgmPage *p) {
    req_page *rp = P(p);
    OgmManager *m = p->m;
    ogm_pending *q = selected(p);
    show_comment(p, q);
    update_actions(p);
    GListStore *st = ogui_table_store(rp->cmp);
    g_list_store_remove_all(st);
    const char *nothing = instead_of_detail(m, q);
    if(nothing) {
        gtk_label_set_text(GTK_LABEL(rp->empty), nothing);
        gtk_stack_set_visible_child_name(GTK_STACK(rp->stack), "empty");
        return;
    }
    gtk_stack_set_visible_child_name(GTK_STACK(rp->stack), "detail");
    const ogm_request_job *d = q->detail;
    char *name = d && d->hasRec ? rec_name(&d->rec) : NULL;
    char *head = g_strdup_printf("Request from %s", name ? name : "an application");
    gtk_label_set_text(GTK_LABEL(rp->header), head);
    g_free(head);
    if(!d) {
        char line[512] = "Reading the request…";
        if(!(m->may & OGM_MAY_READ_REQUEST)) /* the cell is narrow */
            (void)g_strlcpy(line, "Not shown to this user", sizeof(line));
        else if(q->detailStatus != UA_STATUSCODE_GOOD)
            ogui_status_line(q->detailStatus, "Reading the request", line, sizeof(line));
        cmp_row(st, "Request", "", "", line, FALSE);
        gtk_label_set_text(GTK_LABEL(rp->certType), "");
        g_free(name);
        return;
    }
    csr_info c;
    gboolean parsed = d->csr && csr_parse(d->csr, &c);
    char *regUri = d->hasRec ? g_strndup((char *)d->rec.applicationUri.data, d->rec.applicationUri.length)
                             : g_strdup("");
    if(!m->rightsRead) /* why Approve and Reject are off */
        cmp_row(st, "Rights", "", "", rights_unread, FALSE);
    if(!parsed) {
        cmp_row(st, "Request", "", "(not a certificate request)", "✕ Cannot be read", FALSE);
    } else {
        /* the certificate always takes its names from the registration
         * (docs/architecture.md G5): what the device sent only informs. The
         * GDS refuses a request without the registration's URI, or with a
         * key that does not fit, when it arrives (OPC 10000-12 §7.9.3); one
         * that has waited since before it did can still show either. */
        gboolean uriSame = c.uri[0] && strcmp(c.uri, regUri) == 0;
        cmp_row(st, "Application URI", regUri, c.uri[0] ? c.uri : "(not in request)",
                !c.uri[0] ? "ⓘ Registration is used" : uriSame ? "✓ Match" : "✕ Different",
                !c.uri[0]);
        char *hosts = d->hasRec ? reg_hosts(&d->rec) : g_strdup("");
        gboolean hostSame = c.dns[0] && g_ascii_strcasecmp(c.dns, hosts) == 0;
        cmp_row(st, "Host name", hosts, c.dns[0] ? c.dns : "(not in request)",
                !c.dns[0] ? "ⓘ Registration is used" : hostSame ? "✓ Match" : "ⓘ Registration is used",
                !c.dns[0]);
        char *subj = g_strdup_printf("CN=%s", name ? name : "");
        cmp_row(st, "Subject", subj, c.subject[0] ? c.subject : "(empty)", "ⓘ Registration is used", FALSE);
        gboolean keyOk = FALSE;
        const char *want = type_key(&d->certType, &c, &keyOk);
        cmp_row(st, "Key", want ? want : "", c.key, keyOk ? "✓ Match" : "✕ Does not fit the type", FALSE);
        cmp_row(st, "Signature of request", "Valid proof of key", c.signatureOk ? "Valid" : "Invalid",
                c.signatureOk ? "✓ Match" : "✕ Does not verify", FALSE);
        g_free(subj);
        g_free(hosts);
    }
    const char *tn = type_name(&d->certType);
    char *g = group_name(m, &d->group);
    char *ct = g_strdup_printf("%s in %s", tn ? tn : "Certificate", g);
    gtk_label_set_text(GTK_LABEL(rp->certType), ct);
    g_free(ct);
    g_free(g);
    g_free(regUri);
    g_free(name);
}

static void on_select(GtkWidget *t, OguiRow *r, gpointer data) {
    (void)t, (void)r;
    if(!P((OgmPage *)data)->filling)
        show_detail(data);
}

/* ---- actions ---- */

static void on_responded(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    ogm_respond_job *j = job;
    (void)data;
    if(status != UA_STATUSCODE_GOOD)
        ogm_error(m, j->response == 0 ? "Approving the request" : "Rejecting the request", status);
    ogm_reload_apps(m);
}

typedef struct {
    OgmPage *p;
    char *cid;
    char *comment; /* copied: the request can go while the dialog is open */
} answer_ctx;

static void answer(OgmPage *p, const char *cid, UA_Int32 response, const char *comment) {
    ogm_respond_job *j = g_new0(ogm_respond_job, 1);
    if(UA_NodeId_parse(&j->condition, UA_STRING((char *)(uintptr_t)cid)) != UA_STATUSCODE_GOOD) {
        g_free(j);
        return;
    }
    j->response = response;
    j->comment = g_strdup(comment);
    ogm_run(p->m, ogm_job_respond, j, ogm_respond_job_free, on_responded, NULL);
}

static void reject_confirmed(gboolean ok, const char *unused, gpointer data) {
    (void)unused; /* the dialog has no comment field: the page's is sent */
    answer_ctx *c = data;
    if(ok)
        answer(c->p, c->cid, 1, c->comment);
    g_free(c->comment);
    g_free(c->cid);
    g_free(c);
}

static void on_approve(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ogm_pending *q = selected(p);
    if(q)
        answer(p, q->conditionId, 0, q->comment ? q->comment : "");
}

static void on_reject(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ogm_pending *q = selected(p);
    if(!q)
        return;
    char *name = q->detail && q->detail->hasRec ? rec_name(&q->detail->rec) : g_strdup("this application");
    char *title = g_strdup_printf("Reject the request of %s?", name);
    const char *comment = q->comment ? q->comment : "";
    char *body = g_markup_printf_escaped(
        "The application gets no certificate: its next FinishRequest answers "
        "Bad_RequestNotAllowed. It can send a new request.\n\n%s%s",
        *comment ? "Comment for the audit log: " : "No comment.", comment);
    /* cannotUndo: no default button, so Enter does not reject */
    ogui_confirm_spec spec = {.title = title,
                              .body = body,
                              .confirm = "Reject",
                              .confirmIcon = "ban",
                              .cannotUndo = TRUE,
                              .comment = OGUI_COMMENT_NONE};
    answer_ctx *c = g_new0(answer_ctx, 1);
    c->p = p;
    c->cid = g_strdup(q->conditionId);
    c->comment = g_strdup(comment);
    ogui_confirm(ogm_window(p->m), &spec, reject_confirmed, c);
    g_free(body);
    g_free(title);
    g_free(name);
}

static void on_view(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ogm_pending *q = selected(p);
    if(!q || !q->detail || !q->detail->csr)
        return;
    csr_info c;
    if(!csr_parse(q->detail->csr, &c)) {
        ogui_show_message(ogm_window(p->m), "The request cannot be read",
                          "The device sent data that is not a PKCS #10 certificate request.");
        return;
    }
    gsize len = 0;
    const unsigned char *d = g_bytes_get_data(q->detail->csr, &len);
    GChecksum *h = g_checksum_new(G_CHECKSUM_SHA256);
    g_checksum_update(h, d, (gssize)len);
    char *text = g_strdup_printf("Subject: %s\nApplication URI: %s\nHost names: %s\nKey: %s\n"
                                 "Signature: %s\nSize: %zu bytes\nSHA-256: %s",
                                 c.subject[0] ? c.subject : "(empty)", c.uri[0] ? c.uri : "(none)",
                                 c.dns[0] ? c.dns : "(none)", c.key,
                                 c.signatureOk ? "valid" : "does not verify", (size_t)len,
                                 g_checksum_get_string(h));
    ogui_show_message(ogm_window(p->m), "Certificate request", text);
    g_free(text);
    g_checksum_free(h);
}

static void on_goto(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ogm_pending *q = selected(p);
    if(!q || !q->detail)
        return;
    const ogm_app *app = ogm_app_by_id(p->m, &q->detail->appId);
    /* the application must be in the list */
    ogm_page_set_find(ogm_find_page(p->m, "apps"), "");
    ogm_manager_open(p->m, "apps");
    if(app)
        ogm_manager_select(p->m, app->idText);
}

/* ---- page ---- */

static void activate(OgmPage *p) {
    OgmManager *m = p->m;
    ogui_shell_add_tool(m->shell, "check", "Approve", "win.req-approve", "Issue the certificate");
    ogui_shell_add_tool(m->shell, "ban", "Reject", "win.req-reject", "Refuse the request");
    ogui_shell_add_tool_separator(m->shell);
    ogui_shell_add_tool(m->shell, "file-text", "View request", "win.req-view", NULL);
    ogui_shell_add_tool(m->shell, "app-window", "Go to application", "win.req-goto-app", NULL);
    update_actions(p);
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
    g_free(P(p)->shownId);
    g_free(P(p));
}

static GtkWidget *labelled(const char *label, GtkWidget *value) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *l = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_widget_set_size_request(l, 200, -1);
    gtk_box_append(GTK_BOX(box), l);
    gtk_widget_set_hexpand(value, TRUE);
    gtk_box_append(GTK_BOX(box), value);
    gtk_widget_set_margin_start(box, 12);
    gtk_widget_set_margin_end(box, 12);
    gtk_widget_set_margin_top(box, 6);
    return box;
}

OgmPage *ogm_requests_page_new(OgmManager *m) {
    static const ogui_column cols[] = {
        {"Waiting since", 150, OGUI_COL_TEXT, R_RECEIVED}, {"Application", 150, OGUI_COL_TEXT, R_APP},
        {"Application URI", 0, OGUI_COL_URI, R_URI}, {"Kind", 120, OGUI_COL_TEXT, R_KIND},
        {"Certificate group", 180, OGUI_COL_TEXT, R_GROUP}, {"Waiting", 80, OGUI_COL_TEXT, R_WAITING},
    };
    static const ogui_column cmpCols[] = {
        {"Field", 190, OGUI_COL_TEXT, F_FIELD}, {"Registration", 0, OGUI_COL_URI, F_REG},
        {"Device sent", 0, OGUI_COL_URI, F_SENT}, {"Result", 200, OGUI_COL_TEXT, F_RESULT},
    };
    OgmPage *p = g_new0(OgmPage, 1);
    req_page *rp = g_new0(req_page, 1);
    p->priv = rp;
    p->m = m;
    p->id = "requests";
    p->icon = "inbox";
    p->title = g_strdup("Certificate requests");
    p->closable = TRUE;
    p->findPlaceholder = "Find request";
    p->activate = activate;
    p->refresh = refresh;
    p->find = find;
    p->connected = connected;
    p->free = page_free;

    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    rp->table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    gtk_widget_set_size_request(rp->table, -1, 140);
    ogui_table_on_select(rp->table, on_select, p);
    gtk_paned_set_start_child(GTK_PANED(paned), rp->table);
    gtk_paned_set_resize_start_child(GTK_PANED(paned), FALSE);

    GtkWidget *detail = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    rp->header = ogui_subheader_new("Request"); /* a label */
    gtk_box_append(GTK_BOX(detail), rp->header);
    GtkWidget *note = gtk_label_new("Compare what the device sent with its registration. "
                                    "The certificate always takes its names from the registration.");
    gtk_label_set_xalign(GTK_LABEL(note), 0);
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);
    gtk_widget_set_margin_start(note, 12);
    gtk_widget_set_margin_top(note, 8);
    gtk_widget_set_margin_bottom(note, 8);
    gtk_box_append(GTK_BOX(detail), note);
    rp->cmp = ogui_table_new(cmpCols, G_N_ELEMENTS(cmpCols));
    gtk_widget_set_size_request(rp->cmp, -1, 210);
    gtk_box_append(GTK_BOX(detail), rp->cmp);
    rp->certType = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(rp->certType), 0);
    gtk_box_append(GTK_BOX(detail), labelled("Certificate to issue", rp->certType));
    rp->comment = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(rp->comment), "Written to the audit log");
    gtk_entry_set_max_length(GTK_ENTRY(rp->comment), 1024);
    rp->commentChanged = g_signal_connect(rp->comment, "changed", G_CALLBACK(on_comment), p);
    gtk_box_append(GTK_BOX(detail), labelled("Comment", rp->comment));
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_vexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(detail), spacer);
    rp->bar = ogui_button_bar_new();
    GtkWidget *view = ogui_button_new("file-text", "View request", FALSE);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(view), "win.req-view");
    gtk_widget_set_hexpand(view, FALSE);
    GtkWidget *gap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(gap, TRUE);
    GtkWidget *reject = ogui_button_new(NULL, "Reject", FALSE);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(reject), "win.req-reject");
    GtkWidget *approve = ogui_button_new("check", "Approve", TRUE);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(approve), "win.req-approve");
    gtk_box_append(GTK_BOX(rp->bar), view);
    gtk_box_append(GTK_BOX(rp->bar), gap);
    gtk_box_append(GTK_BOX(rp->bar), reject);
    gtk_box_append(GTK_BOX(rp->bar), approve);
    gtk_box_append(GTK_BOX(detail), rp->bar);

    rp->empty = gtk_label_new("");
    gtk_widget_add_css_class(rp->empty, "ogui-dim");
    gtk_label_set_wrap(GTK_LABEL(rp->empty), TRUE);
    rp->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(rp->stack), detail, "detail");
    gtk_stack_add_named(GTK_STACK(rp->stack), rp->empty, "empty");
    gtk_paned_set_end_child(GTK_PANED(paned), rp->stack);
    gtk_paned_set_position(GTK_PANED(paned), 160);
    p->widget = paned;
    g_object_set_data(G_OBJECT(paned), "ogm-table", rp->table);

    ogm_action(m, "req-approve", G_CALLBACK(on_approve), p);
    ogm_action(m, "req-reject", G_CALLBACK(on_reject), p);
    ogm_action(m, "req-view", G_CALLBACK(on_view), p);
    ogm_action(m, "req-goto-app", G_CALLBACK(on_goto), p);
    return p;
}
