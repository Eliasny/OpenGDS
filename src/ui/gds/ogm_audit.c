/* OpenGDS Manager pages - Audit log (ui-drawings 9): who did what. Past
 * records come from HistoryRead of the Server object's events (OPC
 * 10000-11 §6.5, ReadEventDetails; OpenGDS serves them from its audit
 * table), live ones from the session's event subscription. Only audit
 * events (AuditEventType and its subtypes, OPC 10000-5 §6.4.3) are shown;
 * a SecurityAdmin sees all of them.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "ogm_internal.h"

#include "common/banned.h"

enum { A_TIME = 0, A_EVENT, A_OBJECT, A_DETAIL, A_USER, A_RESULT, A_N };

#define ALL "All"
#define MAX_RECORDS 10000u

typedef struct {
    GtkWidget *table, *from, *to, *event, *user, *banner, *bannerText, *stack, *note;
    GtkStringList *events, *users;
    GPtrArray *records;   /* ogm_audit_record, newest first */
    gboolean loading, paused, historyOk, more;
    UA_StatusCode status;
    char *find;
    guint fills;
    GtkWidget *pauseTool; /* weak: the toolbar's, while this page's tools are in it */
} audit_page;

static audit_page *P(OgmPage *p) {
    return p->priv;
}

/* AuditEventType and its subtypes by name: "Audit..." (OPC 10000-5) or
 * "...AuditEventType" (OPC 10000-12, e.g. CertificateDeliveredAuditEventType) */
static gboolean is_audit(const char *type) {
    return type && strstr(type, "Audit") != NULL;
}

/* "AuditCertificateRevokedEventType" -> "CertificateRevoked",
 * "CertificateDeliveredAuditEventType" -> "CertificateDelivered" */
static char *event_short(const char *type) {
    const char *s = g_str_has_prefix(type, "Audit") ? type + 5 : type;
    size_t n = strlen(s);
    if(n > 14 && g_str_has_suffix(s, "AuditEventType"))
        n -= 14;
    else if(n > 9 && g_str_has_suffix(s, "EventType"))
        n -= 9;
    return g_strndup(s, n);
}

/* dd.mm.yyyy, local midnight; 0 if the text is not a date */
static gint64 parse_date(const char *t) {
    int d = 0, mo = 0, y = 0;
    if(sscanf(t, "%d.%d.%d", &d, &mo, &y) != 3) /* NOLINT: fixed format, checked */
        return 0;
    GDateTime *dt = g_date_time_new_local(y, mo, d, 0, 0, 0);
    if(!dt)
        return 0;
    gint64 us = g_date_time_to_unix_usec(dt);
    g_date_time_unref(dt);
    return us;
}

static char *today_text(void) {
    GDateTime *now = g_date_time_new_now_local();
    char *t = g_date_time_format(now, "%d.%m.%Y");
    g_date_time_unref(now);
    return t;
}

static const char *dropdown_text(GtkWidget *dd) {
    GtkStringObject *o = GTK_STRING_OBJECT(gtk_drop_down_get_selected_item(GTK_DROP_DOWN(dd)));
    return o ? gtk_string_object_get_string(o) : ALL;
}

static ogm_audit_record *selected(OgmPage *p) {
    OguiRow *r = ogui_table_selected(P(p)->table);
    return r ? ogui_row_get_data(r) : NULL;
}

static void show_props(OgmPage *p) {
    OgmManager *m = p->m;
    if(m->current != p)
        return;
    ogm_action_enable(m, "audit-export", P(p)->records->len > 0);
    ogm_action_enable(m, "audit-pause", TRUE);
    ogm_props_begin(m, "Event");
    ogm_audit_record *a = selected(p);
    if(!a)
        return;
    GtkWidget *g = m->props;
    char *t = ogm_time_text(a->time, TRUE), *kind = event_short(a->eventType ? a->eventType : "");
    ogui_props_group(g, "Event");
    ogui_props_row(g, "Time", t, OGUI_PROP_TEXT);
    ogui_props_row(g, "Kind", kind, OGUI_PROP_TEXT);
    ogui_props_row(g, "Event type", a->eventType, OGUI_PROP_MONO | OGUI_PROP_DIM);
    if(a->statusKnown)
        ogui_props_row(g, "Result", a->status ? "Success" : "Refused",
                       a->status ? OGUI_PROP_TEXT : OGUI_PROP_FAIL);
    ogui_props_group(g, "Who");
    ogui_props_row(g, "User", a->clientUserId && *a->clientUserId ? a->clientUserId : "(not given)",
                   OGUI_PROP_TEXT);
    ogui_props_group(g, "What");
    ogui_props_row(g, "Object", a->sourceName ? a->sourceName : "", OGUI_PROP_MONO);
    ogui_props_row(g, "Detail", a->message ? a->message : "", OGUI_PROP_WRAP);
    g_free(t);
    g_free(kind);
}

static void on_select(GtkWidget *t, OguiRow *r, gpointer data) {
    (void)t, (void)r;
    show_props(data);
}

static gboolean in_list(GtkStringList *l, const char *s) {
    guint n = g_list_model_get_n_items(G_LIST_MODEL(l));
    for(guint i = 0; i < n; i++)
        if(g_strcmp0(gtk_string_list_get_string(l, i), s) == 0)
            return TRUE;
    return FALSE;
}

static gboolean shown(audit_page *ap, const ogm_audit_record *a, const char *ev, const char *user,
                      gint64 from, gint64 to) {
    if(from && a->time < from)
        return FALSE;
    if(to && a->time >= to)
        return FALSE;
    char *k = event_short(a->eventType ? a->eventType : "");
    gboolean ok = g_strcmp0(ev, ALL) == 0 || g_strcmp0(ev, k) == 0;
    g_free(k);
    if(ok && g_strcmp0(user, ALL) != 0)
        ok = g_strcmp0(user, a->clientUserId) == 0;
    if(ok && ap->find && *ap->find) {
        char *f = g_utf8_casefold(ap->find, -1);
        const char *fields[] = {a->eventType, a->sourceName, a->message, a->clientUserId};
        ok = FALSE;
        for(size_t i = 0; i < G_N_ELEMENTS(fields) && !ok; i++) {
            char *c = g_utf8_casefold(fields[i] ? fields[i] : "", -1);
            ok = strstr(c, f) != NULL;
            g_free(c);
        }
        g_free(f);
    }
    return ok;
}

static void fill(OgmPage *p) {
    audit_page *ap = P(p);
    ap->fills++;
    /* the choice lists grow with what was seen */
    for(guint i = 0; i < ap->records->len; i++) {
        const ogm_audit_record *a = g_ptr_array_index(ap->records, i);
        char *k = event_short(a->eventType ? a->eventType : "");
        if(!in_list(ap->events, k))
            gtk_string_list_append(ap->events, k);
        g_free(k);
        if(a->clientUserId && *a->clientUserId && !in_list(ap->users, a->clientUserId))
            gtk_string_list_append(ap->users, a->clientUserId);
    }
    const char *ev = dropdown_text(ap->event), *user = dropdown_text(ap->user);
    gint64 from = parse_date(gtk_editable_get_text(GTK_EDITABLE(ap->from)));
    gint64 to = parse_date(gtk_editable_get_text(GTK_EDITABLE(ap->to)));
    if(to)
        to += (gint64)86400 * G_USEC_PER_SEC;
    OguiRow *sel = ogui_table_selected(ap->table);
    char *keep = sel ? g_strdup(ogui_row_get_id(sel)) : NULL;
    GListStore *st = ogui_table_store(ap->table);
    g_list_store_remove_all(st);
    for(guint i = 0; i < ap->records->len; i++) {
        ogm_audit_record *a = g_ptr_array_index(ap->records, i);
        if(!shown(ap, a, ev, user, from, to))
            continue;
        char *t = ogm_time_text(a->time, FALSE), *k = event_short(a->eventType ? a->eventType : "");
        const char *texts[A_N] = {t, k, a->sourceName, a->message, a->clientUserId,
                                  !a->statusKnown ? "" : a->status ? "Success" : "Refused"};
        char id[48];
        (void)g_snprintf(id, sizeof(id), "%p", (void *)a);
        OguiRow *r = ogui_row_new(id, texts, A_N);
        if(a->statusKnown && a->status)
            ogui_row_set_dimmed(r, 1u << A_RESULT);
        ogui_row_set_data(r, a, NULL); /* owned by records */
        g_list_store_append(st, r);
        g_object_unref(r);
        g_free(t);
        g_free(k);
    }
    if(keep)
        ogui_table_select(ap->table, keep);
    g_free(keep);
    const char *note = NULL;
    char line[512];
    if(!p->m->connected)
        note = "Not connected.";
    else if(ap->loading && ap->records->len == 0)
        note = "Reading the audit log…";
    else if(g_list_model_get_n_items(G_LIST_MODEL(st)) == 0)
        /* the server's own answer to the HistoryRead */
        note = ap->status == UA_STATUSCODE_BADUSERACCESSDENIED
                   ? "Only a SecurityAdmin sees the audit log."
                   : "No audit record in this range.";
    gtk_label_set_text(GTK_LABEL(ap->note), note ? note : "");
    gtk_stack_set_visible_child_name(GTK_STACK(ap->stack), note ? "note" : "table");
    /* a server without history, or a cut list, says so */
    gboolean banner = p->m->connected && !ap->loading && (!ap->historyOk || ap->more);
    if(banner) {
        if(!ap->historyOk) {
            ogui_status_line(ap->status, "Reading past records", line, sizeof(line));
            char *t = g_markup_printf_escaped("<b>Live records only.</b> %s", line);
            gtk_label_set_markup(GTK_LABEL(ap->bannerText), t);
            g_free(t);
        } else {
            gtk_label_set_markup(GTK_LABEL(ap->bannerText),
                                 "<b>The range holds more records than shown.</b> "
                                 "Choose a shorter range.");
        }
    }
    gtk_widget_set_visible(ap->banner, banner);
    show_props(p);
}

/* ---- reading ---- */

static gint newest_first(gconstpointer a, gconstpointer b) {
    const ogm_audit_record *x = *(ogm_audit_record *const *)a, *y = *(ogm_audit_record *const *)b;
    return x->time > y->time ? -1 : x->time < y->time;
}

static void on_history(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)m;
    OgmPage *p = data;
    audit_page *ap = P(p);
    ogm_history_job *j = job;
    ap->loading = FALSE;
    ap->status = status;
    ap->historyOk = status == UA_STATUSCODE_GOOD;
    if(ap->historyOk) {
        /* live records that arrived while reading stay; history replaces the rest */
        g_ptr_array_set_size(ap->records, 0);
        for(guint i = 0; i < j->records->len; i++) {
            ogm_audit_record *a = g_ptr_array_index(j->records, i);
            /* the server's event history is its audit log: every record */
            g_ptr_array_add(ap->records, a);
            g_ptr_array_index(j->records, i) = NULL;
        }
        g_ptr_array_set_free_func(j->records, NULL);
        ap->more = j->more;
        g_ptr_array_sort(ap->records, newest_first);
    }
    fill(p);
}

static void reload(OgmPage *p) {
    audit_page *ap = P(p);
    if(!p->m->connected || ap->loading)
        return;
    gint64 from = parse_date(gtk_editable_get_text(GTK_EDITABLE(ap->from)));
    gint64 to = parse_date(gtk_editable_get_text(GTK_EDITABLE(ap->to)));
    if(!from || !to) {
        ogui_show_message(ogm_window(p->m), "The dates cannot be read",
                          "Write the dates as day.month.year, for example 22.12.2026.");
        return;
    }
    ap->loading = TRUE;
    ogm_history_job *j = g_new0(ogm_history_job, 1);
    j->from = from;
    j->to = to + (gint64)86400 * G_USEC_PER_SEC;
    j->max = MAX_RECORDS;
    ogm_run(p->m, ogm_job_history, j, ogm_history_job_free, on_history, p);
    fill(p);
}

/* ---- live ---- */

static void event(OgmPage *p, const OguiEvent *e) {
    audit_page *ap = P(p);
    if(e->refresh || !is_audit(e->eventType))
        return;
    ogm_audit_record *a = g_new0(ogm_audit_record, 1);
    a->time = e->time;
    a->eventType = g_strdup(e->eventType);
    a->sourceName = g_strdup(e->sourceName);
    a->message = g_strdup(e->message);
    a->clientUserId = g_strdup(e->clientUserId);
    a->statusKnown = e->statusKnown;
    a->status = e->status;
    a->severity = e->severity;
    g_ptr_array_insert(ap->records, 0, a);
    while(ap->records->len > MAX_RECORDS)
        g_ptr_array_remove_index(ap->records, ap->records->len - 1);
    if(!ap->paused)
        fill(p);
}

/* ---- actions ---- */

static const struct {
    const char *icon, *label;
} pauseFaces[2] = {{"pause", "Pause live view"}, {"play", "Resume live view"}};

static void on_pause(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    P(p)->paused = !P(p)->paused;
    size_t i = P(p)->paused ? 1 : 0;
    if(P(p)->pauseTool)
        ogui_shell_set_tool(P(p)->pauseTool, pauseFaces[i].icon, pauseFaces[i].label,
                            "win.audit-pause", NULL);
    if(!P(p)->paused)
        fill(p);
}

static char *csv_field(const char *s) {
    if(!s)
        return g_strdup("");
    if(!strpbrk(s, ",\"\n\r") && s[0] != '=' && s[0] != '+' && s[0] != '-' && s[0] != '@')
        return g_strdup(s);
    /* quoted; a leading formula character is neutralised for spreadsheets */
    GString *o = g_string_new("\"");
    if(s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@')
        g_string_append_c(o, '\'');
    for(const char *c = s; *c; c++) {
        if(*c == '"')
            g_string_append_c(o, '"');
        g_string_append_c(o, *c);
    }
    g_string_append_c(o, '"');
    return g_string_free(o, FALSE);
}

static void on_saved(GObject *src, GAsyncResult *res, gpointer data) {
    GBytes *csv = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    if(f) {
        gsize len = 0;
        const void *d = g_bytes_get_data(csv, &len);
        (void)g_file_replace_contents(f, d, len, NULL, FALSE, G_FILE_CREATE_NONE, NULL, NULL, NULL);
        g_object_unref(f);
    }
    g_bytes_unref(csv);
}

static void on_export(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    GListStore *st = ogui_table_store(P(p)->table);
    GString *csv = g_string_new("Time,EventType,SourceName,Message,ClientUserId,Status\r\n");
    guint n = g_list_model_get_n_items(G_LIST_MODEL(st));
    for(guint i = 0; i < n; i++) {
        OguiRow *r = g_list_model_get_item(G_LIST_MODEL(st), i);
        const ogm_audit_record *rec = ogui_row_get_data(r);
        GDateTime *t = g_date_time_new_from_unix_utc_usec(rec->time);
        char *iso = t ? g_date_time_format_iso8601(t) : g_strdup("");
        const char *f[] = {iso, rec->eventType, rec->sourceName, rec->message, rec->clientUserId,
                           !rec->statusKnown ? "" : rec->status ? "true" : "false"};
        for(size_t k = 0; k < G_N_ELEMENTS(f); k++) {
            char *c = csv_field(f[k]);
            g_string_append(csv, c);
            g_string_append(csv, k + 1 < G_N_ELEMENTS(f) ? "," : "\r\n");
            g_free(c);
        }
        g_free(iso);
        if(t)
            g_date_time_unref(t);
        g_object_unref(r);
    }
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Export the audit log");
    gtk_file_dialog_set_initial_name(d, "audit-log.csv");
    gtk_file_dialog_save(d, ogm_window(p->m), NULL, on_saved, g_string_free_to_bytes(csv));
    g_object_unref(d);
}

static void on_filter(GObject *o, GParamSpec *ps, gpointer data) {
    (void)o, (void)ps;
    fill(data);
}

static void on_dates(GtkEntry *e, gpointer data) {
    (void)e;
    reload(data);
}

/* ---- page ---- */

static void activate(OgmPage *p) {
    OgmManager *m = p->m;
    ogui_shell_add_tool(m->shell, "download", "Export", "win.audit-export",
                        "Save the records shown as CSV");
    ogui_shell_add_tool_separator(m->shell);
    size_t i = P(p)->paused ? 1 : 0;
    g_set_weak_pointer(&P(p)->pauseTool,
                       ogui_shell_add_tool(m->shell, pauseFaces[i].icon, pauseFaces[i].label,
                                           "win.audit-pause", NULL));
    if(P(p)->fills == 0 || (!P(p)->historyOk && !P(p)->loading && P(p)->status == UA_STATUSCODE_GOOD))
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
    audit_page *ap = P(p);
    if(on) {
        g_ptr_array_set_size(ap->records, 0);
        ap->fills = 0;
        ap->historyOk = TRUE;
        ap->more = FALSE;
        ap->status = UA_STATUSCODE_GOOD; /* the last user's answer is not this one's */
    }
    ap->loading = FALSE;
    fill(p);
}

static void page_free(OgmPage *p) {
    g_clear_weak_pointer(&P(p)->pauseTool);
    g_ptr_array_unref(P(p)->records);
    g_free(P(p)->find);
    g_free(P(p));
}

static GtkWidget *filter_label(const char *t) {
    GtkWidget *l = gtk_label_new(t);
    gtk_widget_set_margin_start(l, 4);
    return l;
}

OgmPage *ogm_audit_page_new(OgmManager *m) {
    static const ogui_column cols[] = {
        {"Time", 100, OGUI_COL_TEXT, A_TIME},     {"Event", 210, OGUI_COL_TEXT, A_EVENT},
        {"Object", 110, OGUI_COL_MONO, A_OBJECT}, {"Detail", 200, OGUI_COL_TEXT, A_DETAIL},
        {"User", 130, OGUI_COL_TEXT, A_USER},     {"Result", 100, OGUI_COL_TEXT, A_RESULT},
    };
    OgmPage *p = g_new0(OgmPage, 1);
    audit_page *ap = g_new0(audit_page, 1);
    ap->records = g_ptr_array_new_with_free_func(ogm_audit_record_free);
    ap->historyOk = TRUE;
    p->priv = ap;
    p->m = m;
    p->id = "audit";
    p->icon = "scroll-text";
    p->title = g_strdup("Audit log");
    p->closable = TRUE;
    p->findPlaceholder = "Find in log";
    p->activate = activate;
    p->refresh = refresh;
    p->find = find;
    p->event = event;
    p->connected = connected;
    p->free = page_free;

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_add_css_class(bar, "ogui-filterbar");
    gtk_widget_set_margin_start(bar, 10);
    gtk_widget_set_margin_end(bar, 10);
    gtk_widget_set_margin_top(bar, 6);
    gtk_widget_set_margin_bottom(bar, 6);
    char *today = today_text();
    ap->from = gtk_entry_new();
    ap->to = gtk_entry_new();
    gtk_editable_set_text(GTK_EDITABLE(ap->from), today);
    gtk_editable_set_text(GTK_EDITABLE(ap->to), today);
    gtk_editable_set_width_chars(GTK_EDITABLE(ap->from), 11);
    gtk_editable_set_width_chars(GTK_EDITABLE(ap->to), 11);
    g_free(today);
    g_signal_connect(ap->from, "activate", G_CALLBACK(on_dates), p);
    g_signal_connect(ap->to, "activate", G_CALLBACK(on_dates), p);
    const char *all[] = {ALL, NULL};
    ap->events = gtk_string_list_new(all);
    ap->users = gtk_string_list_new(all);
    ap->event = gtk_drop_down_new(G_LIST_MODEL(ap->events), NULL);
    ap->user = gtk_drop_down_new(G_LIST_MODEL(ap->users), NULL);
    gtk_widget_set_size_request(ap->event, 220, -1);
    gtk_widget_set_size_request(ap->user, 160, -1);
    g_signal_connect(ap->event, "notify::selected", G_CALLBACK(on_filter), p);
    g_signal_connect(ap->user, "notify::selected", G_CALLBACK(on_filter), p);
    gtk_box_append(GTK_BOX(bar), filter_label("From"));
    gtk_box_append(GTK_BOX(bar), ap->from);
    gtk_box_append(GTK_BOX(bar), filter_label("To"));
    gtk_box_append(GTK_BOX(bar), ap->to);
    gtk_box_append(GTK_BOX(bar), filter_label("Event"));
    gtk_box_append(GTK_BOX(bar), ap->event);
    gtk_box_append(GTK_BOX(bar), filter_label("User"));
    gtk_box_append(GTK_BOX(bar), ap->user);
    gtk_box_append(GTK_BOX(box), bar);
    ap->banner = ogui_banner_new(0, "");
    /* the banner's text label is its last child */
    for(GtkWidget *c = gtk_widget_get_first_child(ap->banner); c; c = gtk_widget_get_next_sibling(c))
        if(GTK_IS_LABEL(c))
            ap->bannerText = c;
    gtk_widget_set_visible(ap->banner, FALSE);
    gtk_box_append(GTK_BOX(box), ap->banner);
    ap->table = ogui_table_new(cols, G_N_ELEMENTS(cols));
    ogui_table_on_select(ap->table, on_select, p);
    ap->note = gtk_label_new("");
    gtk_widget_add_css_class(ap->note, "ogui-dim");
    ap->stack = gtk_stack_new();
    gtk_widget_set_vexpand(ap->stack, TRUE);
    gtk_stack_add_named(GTK_STACK(ap->stack), ap->table, "table");
    gtk_stack_add_named(GTK_STACK(ap->stack), ap->note, "note");
    gtk_box_append(GTK_BOX(box), ap->stack);
    p->widget = box;
    g_object_set_data(G_OBJECT(box), "ogm-table", ap->table);
    ogm_action(m, "audit-export", G_CALLBACK(on_export), p);
    ogm_action(m, "audit-pause", G_CALLBACK(on_pause), p);
    return p;
}
