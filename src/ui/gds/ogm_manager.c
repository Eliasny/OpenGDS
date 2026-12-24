/* OpenGDS Manager pages - the window's frame for one GDS: tree, tabs,
 * properties, events and status bar (ogm.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>
#include <time.h>

#include "ogm_internal.h"

#include "common/banned.h"

#define TYPE_ALL (-1)

typedef struct {
    OgmNavFunc f;
    gpointer data;
} nav_hook;

static nav_hook navHook; /* one embedder per process */

GtkWindow *ogm_window(OgmManager *m) {
    return ogui_shell_window(m->shell);
}

void ogm_error(OgmManager *m, const char *action, UA_StatusCode status) {
    ogui_show_error(ogm_window(m), action, status);
}

/* The file dialog answers later, perhaps after the window went. */
typedef struct {
    GBytes *bytes;
    GtkWindow *win; /* weak */
} save_ctx;

static void on_save_chosen(GObject *src, GAsyncResult *res, gpointer data) {
    save_ctx *c = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    if(f) {
        (void)ogui_save_bytes(f, c->bytes, c->win); /* it has told the user */
        g_object_unref(f);
    }
    g_clear_weak_pointer(&c->win);
    g_bytes_unref(c->bytes);
    g_free(c);
}

void ogm_save_as(OgmManager *m, const char *title, const char *name, GBytes *bytes) {
    save_ctx *c = g_new0(save_ctx, 1);
    c->bytes = bytes;
    g_set_weak_pointer(&c->win, ogm_window(m));
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, title);
    gtk_file_dialog_set_initial_name(d, name);
    gtk_file_dialog_save(d, c->win, NULL, on_save_chosen, c);
    g_object_unref(d);
}

char *ogm_time_text(gint64 unixUsec, gboolean withDate) {
    if(unixUsec <= 0)
        return g_strdup("");
    GDateTime *t = g_date_time_new_from_unix_local_usec(unixUsec);
    if(!t)
        return g_strdup("");
    char *s = g_date_time_format(t, withDate ? "%d.%m.%Y %H:%M:%S" : "%H:%M:%S");
    g_date_time_unref(t);
    return s;
}

char *ogm_thumb_short(const char *thumb) {
    if(!thumb)
        return g_strdup("");
    return strlen(thumb) > 14 ? g_strdup_printf("%.14s …", thumb) : g_strdup(thumb);
}

/* ---- jobs ---- */

typedef struct {
    OgmManager *m; /* freed once `gone` is cancelled */
    GCancellable *gone;
    guint generation;
    OgmDone done;
    gpointer data;
    GDestroyNotify freeData;
    gpointer job;
} run_ctx;

static void on_job_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s;
    run_ctx *c = data;
    if(!g_cancellable_is_cancelled(c->gone)) {
        c->m->busy--;
        if(c->m->generation == c->generation && c->done)
            c->done(c->m, status, c->job, c->data);
    }
    if(c->freeData)
        c->freeData(c->data);
    g_object_unref(c->gone);
    g_free(c);
}

void ogm_run_owned(OgmManager *m, OguiJobFunc job, gpointer jobData, GDestroyNotify freeJob,
                   OgmDone done, gpointer data, GDestroyNotify freeData) {
    run_ctx *c = g_new0(run_ctx, 1);
    c->m = m;
    c->gone = g_object_ref(m->gone);
    c->generation = m->generation;
    c->done = done;
    c->data = data;
    c->freeData = freeData;
    c->job = jobData;
    m->busy++;
    ogui_session_run(m->session, job, jobData, freeJob, on_job_done, c);
}

void ogm_run(OgmManager *m, OguiJobFunc job, gpointer jobData, GDestroyNotify freeJob, OgmDone done,
             gpointer data) {
    if(m->observer)
        m->observer(job, jobData, m->observerData);
    ogm_run_owned(m, job, jobData, freeJob, done, data, NULL);
}

void ogm_set_job_observer(OgmManager *m, OgmJobObserver f, gpointer data) {
    m->observer = f;
    m->observerData = data;
}

/* ---- pages, tools, properties ---- */

static void on_tool_action(GSimpleAction *a, GVariant *v, gpointer data);

GSimpleAction *ogm_action(OgmManager *m, const char *name, GCallback cb, gpointer data) {
    GtkWindow *w = ogm_window(m);
    GAction *have = g_action_map_lookup_action(G_ACTION_MAP(w), name);
    if(have)
        return G_SIMPLE_ACTION(have);
    GSimpleAction *a = g_simple_action_new(name, NULL);
    g_signal_connect(a, "activate", cb ? cb : G_CALLBACK(on_tool_action), data);
    g_action_map_add_action(G_ACTION_MAP(w), G_ACTION(a));
    g_object_unref(a);
    return a;
}

void ogm_action_enable(OgmManager *m, const char *name, gboolean enabled) {
    GAction *a = g_action_map_lookup_action(G_ACTION_MAP(ogm_window(m)), name);
    if(a)
        g_simple_action_set_enabled(G_SIMPLE_ACTION(a), enabled && m->connected);
}

static void on_tool_action(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v, (void)data;
}

/* The session's tool, without a session and with one. */
static const struct {
    const char *icon, *label, *action, *tooltip;
} sessionTools[2] = {{"plug-zap", "Connect", "app.connect", "Sign in to a server"},
                     {"plug", "Disconnect", "app.disconnect", "Close the session"}};

void ogm_tools_begin(OgmManager *m) {
    ogui_shell_clear_tools(m->shell);
    /* an embedder's Connect and Disconnect are its own: its tool stays */
    size_t i = (m->embedded || ogui_session_is_connected(m->session)) ? 1 : 0;
    GtkWidget *tool = ogui_shell_add_tool(m->shell, sessionTools[i].icon, sessionTools[i].label,
                                          sessionTools[i].action, sessionTools[i].tooltip);
    if(!m->embedded)
        g_set_weak_pointer(&m->sessionTool, tool);
    ogui_shell_add_tool(m->shell, "refresh-cw", "Refresh", "win.refresh", "Read everything again");
    ogui_shell_add_tool_separator(m->shell);
}

static void app_action_enable(OgmManager *m, const char *name, gboolean enabled) {
    GtkApplication *app = gtk_window_get_application(ogm_window(m));
    GAction *a = app ? g_action_map_lookup_action(G_ACTION_MAP(app), name) : NULL;
    if(a && G_IS_SIMPLE_ACTION(a))
        g_simple_action_set_enabled(G_SIMPLE_ACTION(a), enabled);
}

/* The session opened or ended: the program's app.connect is on only
 * without a session and app.disconnect only with one, so that the File
 * menu follows, and the first tool is the one of the two that applies. */
static void session_changed(OgmManager *m) {
    if(m->embedded)
        return;
    gboolean on = ogui_session_is_connected(m->session);
    app_action_enable(m, "connect", !on);
    app_action_enable(m, "disconnect", on);
    size_t i = on ? 1 : 0;
    if(m->sessionTool)
        ogui_shell_set_tool(m->sessionTool, sessionTools[i].icon, sessionTools[i].label,
                            sessionTools[i].action, sessionTools[i].tooltip);
}

void ogm_props_begin(OgmManager *m, const char *title) {
    ogui_panel_set_title(m->propsPanel, title ? title : "Properties");
    ogui_props_clear(m->props);
}

void ogm_add_page(OgmManager *m, OgmPage *p) {
    p->m = m;
    g_object_ref_sink(p->widget);
    g_object_set_data(G_OBJECT(p->widget), "ogm-page", p);
    g_ptr_array_add(m->pages, p);
}

OgmPage *ogm_find_page(OgmManager *m, const char *id) {
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(m->pages, i);
        if(g_strcmp0(p->id, id) == 0)
            return p;
    }
    return NULL;
}

/* ---- the search field: each page keeps what it is filtered by ---- */

static const char *find_text(const OgmPage *p) {
    return p && p->findText ? p->findText : "";
}

void ogm_page_set_find(OgmPage *p, const char *text) {
    char *own = g_strdup(text); /* text may be the old findText or the entry's own */
    g_free(p->findText);
    p->findText = own;
    if(p->find)
        p->find(p, p->findText);
}

/* What the field holds goes to the page that is open. "search-changed" comes
 * a moment after the last key, so this also runs before the page changes. */
static void keep_typed(OgmManager *m) {
    if(!m->current || !m->current->find)
        return;
    const char *typed = gtk_editable_get_text(GTK_EDITABLE(ogui_shell_search(m->shell, NULL)));
    if(strcmp(typed, find_text(m->current)) != 0)
        ogm_page_set_find(m->current, typed);
}

static void activate_page(OgmManager *m, OgmPage *p) {
    keep_typed(m);
    m->current = p;
    ogm_tools_begin(m);
    GtkSearchEntry *e = ogui_shell_search(m->shell, p && p->findPlaceholder ? p->findPlaceholder : "Find");
    /* set only when it differs: typing goes on where the cursor is */
    if(g_strcmp0(gtk_editable_get_text(GTK_EDITABLE(e)), find_text(p)) != 0) {
        char *text = g_strdup(find_text(p)); /* setting it reports an empty field first */
        gtk_editable_set_text(GTK_EDITABLE(e), text);
        g_free(text);
    }
    ogm_props_begin(m, "Properties");
    for(GtkWidget *c = gtk_widget_get_first_child(m->propsFooter); c; c = gtk_widget_get_next_sibling(c))
        gtk_widget_set_visible(c, FALSE);
    if(p && p->activate)
        p->activate(p);
    if(p && p->id)
        ogui_nav_select(m->nav, p->nav ? p->nav : p->id);
}

void ogm_open_page(OgmManager *m, OgmPage *p) {
    GtkNotebook *nb = ogui_shell_tabs(m->shell);
    int i = gtk_notebook_page_num(nb, p->widget);
    if(i < 0)
        i = ogui_shell_add_tab(m->shell, p->icon, p->title, p->widget, p->closable);
    if(gtk_notebook_get_current_page(nb) == i)
        activate_page(m, p);
    else
        gtk_notebook_set_current_page(nb, i);
}

static void on_switch_page(GtkNotebook *nb, GtkWidget *w, guint n, gpointer data) {
    (void)n;
    /* A window that closes takes its tabs away one by one, and each removal
     * opens the next tab: by then the tree and the search field are gone. */
    if(!gtk_widget_get_root(GTK_WIDGET(nb)))
        return;
    OgmManager *m = data;
    OgmPage *p = g_object_get_data(G_OBJECT(w), "ogm-page");
    if(!p && m->embedded) {
        keep_typed(m);
        m->current = NULL; /* the embedder's own tab: its tools, its properties */
        return;
    }
    activate_page(m, p);
}

static void on_search(GtkSearchEntry *e, gpointer data) {
    (void)e;
    keep_typed(data);
}

static void set_user_text(OgmManager *m);
static void fetch_details(OgmManager *m);

/* The Roles whose sessions receive the requests' dialogs, as far as the
 * answers prove them. */
static gboolean told_requests(guint32 may) {
    return (may & (OGM_MAY_RESPOND | OGM_MAY_ADD_USER)) != 0;
}

/* What the session may call came back: only now the pages read again,
 * because each sets its buttons when it fills. */
static void on_rights(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)data;
    const ogm_rights_job *j = job;
    gboolean told = told_requests(m->may);
    /* no answer proves nothing: no button until the next one */
    m->may = status == UA_STATUSCODE_GOOD ? j->may : 0;
    m->rightsRead = status == UA_STATUSCODE_GOOD;
    /* A Role taken away or given (OPC 10000-18 §4.4.1): the list is no
     * longer current, or the dialogs that wait were never sent */
    if(status == UA_STATUSCODE_GOOD && !told_requests(m->may)) {
        g_hash_table_remove_all(m->pending);
        ogm_changed(m);
    } else if(!told && told_requests(m->may)) {
        ogui_session_condition_refresh(m->session);
    }
    set_user_text(m);
    fetch_details(m);
    ogm_reload_apps(m);
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(m->pages, i);
        if(p->refresh)
            p->refresh(p);
    }
}

/* A session's Roles can change while it is open (OPC 10000-18 §4.4.1), so
 * a Refresh asks first what the session may call, then reads the lists. */
void ogm_manager_refresh(OgmManager *m) {
    if(!m->connected)
        return;
    ogm_rights_job *j = g_new0(ogm_rights_job, 1);
    j->ns = m->ns;
    ogm_run(m, ogm_job_rights, j, g_free, on_rights, NULL);
}

static void on_refresh(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    ogm_manager_refresh(data);
}

/* ---- the tree ---- */

static const struct {
    const char *id, *parent, *icon, *label;
} navItems[] = {
    {"requests", "server", "inbox", "Certificate requests"},
    {"apps", "server", "app-window", "Applications"},
    {"apps.servers", "apps", "server", "Servers"},
    {"apps.clients", "apps", "monitor", "Clients"},
    {"apps.both", "apps", "arrow-left-right", "Client and server"},
    {"groups", "server", "shield", "Certificate groups"},
    {"groups.app", "groups", "file-badge", "DefaultApplicationGroup"},
    {"access", "server", "lock-keyhole", "Access"},
    {"access.users", "access", "users", "Users"},
    {"access.roles", "access", "user-cog", "Roles"},
    {"audit", "server", "scroll-text", "Audit log"},
};

static void on_nav(GtkWidget *nav, const char *id, gpointer data) {
    OgmManager *m = data;
    if(!m->connected)
        return;
    if(!id) {
        /* The selected item went with its collapsed parent, the page's own:
         * show all of the page, not a filter nothing shows */
        if(m->current && m->current->nav && ogui_nav_is_shown(nav, m->current->id))
            (void)ogm_manager_open(m, m->current->id);
        return;
    }
    if(!ogm_manager_open(m, id) && navHook.f)
        navHook.f(m, id, navHook.data);
}

gboolean ogm_manager_open(OgmManager *m, const char *navId) {
    if(g_str_has_prefix(navId, "apps")) {
        OgmPage *p = ogm_find_page(m, "apps");
        int t = g_strcmp0(navId, "apps.servers") == 0   ? (int)UA_APPLICATIONTYPE_SERVER
                : g_strcmp0(navId, "apps.clients") == 0 ? (int)UA_APPLICATIONTYPE_CLIENT
                : g_strcmp0(navId, "apps.both") == 0    ? (int)UA_APPLICATIONTYPE_CLIENTANDSERVER
                                                        : TYPE_ALL;
        ogm_apps_page_filter(p, t);
        p->nav = t == TYPE_ALL ? NULL : g_intern_string(navId);
        ogm_open_page(m, p);
        return TRUE;
    }
    const char *id = g_strcmp0(navId, "groups") == 0 ? "groups.app"
                     : g_strcmp0(navId, "access") == 0 ? "access.users"
                                                       : navId;
    OgmPage *p = ogm_find_page(m, id);
    if(!p)
        return FALSE;
    ogm_open_page(m, p);
    return TRUE;
}

GtkWidget *ogm_manager_nav(OgmManager *m) {
    return m->nav;
}

void ogm_manager_on_nav(OgmManager *m, OgmNavFunc f, gpointer data) {
    (void)m;
    navHook.f = f;
    navHook.data = data;
}

static void build_nav(OgmManager *m) {
    ogui_nav_add(m->nav, NULL, "server", "server", "Not connected");
    for(size_t i = 0; i < G_N_ELEMENTS(navItems); i++)
        ogui_nav_add(m->nav, ogui_nav_find(m->nav, navItems[i].parent), navItems[i].id,
                     navItems[i].icon, navItems[i].label);
}

static void update_counts(OgmManager *m);

void ogm_manager_add_nav(OgmManager *m, OguiNavItem *parent, const char *const *ids) {
    for(size_t i = 0; i < G_N_ELEMENTS(navItems); i++) {
        /* an item asked for, or a child of one */
        gboolean top = g_strcmp0(navItems[i].parent, "server") == 0, wanted = FALSE;
        for(size_t k = 0; ids && ids[k]; k++)
            wanted = wanted || g_strcmp0(ids[k], top ? navItems[i].id : navItems[i].parent) == 0;
        OguiNavItem *under = top ? parent : ogui_nav_find(m->nav, navItems[i].parent);
        if(wanted && (top || under))
            ogui_nav_add(m->nav, under, navItems[i].id, navItems[i].icon, navItems[i].label);
    }
    update_counts(m);
}

static void set_count(OgmManager *m, const char *id, guint n, gboolean known) {
    OguiNavItem *it = ogui_nav_find(m->nav, id);
    if(!it)
        return;
    char buf[16];
    (void)g_snprintf(buf, sizeof(buf), "%u", n);
    ogui_nav_item_set_count(it, known ? buf : NULL);
}

/* ---- the shared lists: applications and waiting requests ---- */

const ogm_app *ogm_app_by_id(OgmManager *m, const UA_NodeId *id) {
    for(guint i = 0; m->apps && i < m->apps->len; i++) {
        const ogm_app *a = g_ptr_array_index(m->apps, i);
        if(UA_NodeId_equal(&a->id, id))
            return a;
    }
    return NULL;
}

const ogm_app *ogm_app_by_uri(OgmManager *m, const char *uri) {
    for(guint i = 0; m->apps && uri && i < m->apps->len; i++) {
        const ogm_app *a = g_ptr_array_index(m->apps, i);
        if(g_strcmp0(a->uri, uri) == 0)
            return a;
    }
    return NULL;
}

static gboolean app_has_request(OgmManager *m, const ogm_app *a) {
    GHashTableIter it;
    gpointer v;
    g_hash_table_iter_init(&it, m->pending);
    while(g_hash_table_iter_next(&it, NULL, &v)) {
        const ogm_pending *p = v;
        if(p->detail && UA_NodeId_equal(&p->detail->appId, &a->id))
            return TRUE;
    }
    return FALSE;
}

void ogm_app_status(OgmManager *m, const ogm_app *a, ogui_cert_info *ci, gboolean *hasCert,
                    char *status, size_t statusLen, int *priority) {
    *hasCert = FALSE;
    *priority = 0;
    memset(ci, 0, sizeof(*ci));
    /* the certificate that expires last stands for the application */
    for(guint i = 0; i < a->certs->len; i++) {
        gsize len = 0;
        const unsigned char *d = g_bytes_get_data(g_ptr_array_index(a->certs, i), &len);
        ogui_cert_info c;
        if(ogui_cert_parse(d, len, &c) && (!*hasCert || c.notAfter > ci->notAfter)) {
            *ci = c;
            *hasCert = TRUE;
        }
    }
    if(app_has_request(m, a))
        (void)g_strlcpy(status, "Request waiting", statusLen);
    else if(*hasCert)
        ogui_validity_text(ci, time(NULL), OGUI_EXPIRY_WARN_DAYS, status, statusLen);
    else if(a->certsStatus == UA_STATUSCODE_BADUSERACCESSDENIED) /* the column is narrow */
        (void)g_strlcpy(status, "Certificate not shown", statusLen);
    else if(a->certsStatus != UA_STATUSCODE_GOOD)
        (void)g_strlcpy(status, "Certificate not readable", statusLen);
    else
        (void)g_strlcpy(status, "No certificate", statusLen);
}

gboolean ogm_knows_requests(const OgmManager *m) {
    return m->connected && (g_hash_table_size(m->pending) > 0 || told_requests(m->may));
}

static void update_counts(OgmManager *m) {
    guint n = m->apps ? m->apps->len : 0, servers = 0, clients = 0, both = 0;
    for(guint i = 0; i < n; i++) {
        const ogm_app *a = g_ptr_array_index(m->apps, i);
        if(a->type == UA_APPLICATIONTYPE_CLIENT)
            clients++;
        else if(a->type == UA_APPLICATIONTYPE_CLIENTANDSERVER)
            both++;
        else
            servers++;
    }
    gboolean known = m->apps != NULL;
    if(!m->stApps) { /* embedded: the tree's counts only */
        set_count(m, "apps", n, known);
        set_count(m, "apps.servers", servers, known);
        set_count(m, "apps.clients", clients, known);
        set_count(m, "apps.both", both, known);
        set_count(m, "requests", g_hash_table_size(m->pending), ogm_knows_requests(m));
        return;
    }
    set_count(m, "apps", n, known);
    set_count(m, "apps.servers", servers, known);
    set_count(m, "apps.clients", clients, known);
    set_count(m, "apps.both", both, known);
    guint req = g_hash_table_size(m->pending);
    set_count(m, "requests", req, ogm_knows_requests(m));
    char buf[64] = "";
    if(known)
        (void)g_snprintf(buf, sizeof(buf), "%u application%s", n, n == 1 ? "" : "s");
    gtk_label_set_text(m->stApps, buf);
    (void)g_snprintf(buf, sizeof(buf), "%u request%s waiting", req, req == 1 ? "" : "s");
    gtk_label_set_text(m->stRequests, ogm_knows_requests(m) ? buf : "");
    OgmPage *rp = ogm_find_page(m, "requests");
    if(rp) {
        char *t = req ? g_strdup_printf("Certificate requests (%u)", req)
                      : g_strdup("Certificate requests");
        ogui_shell_set_tab_title(m->shell, rp->widget, t);
        g_free(rp->title);
        rp->title = t;
    }
}

void ogm_changed(OgmManager *m) {
    update_counts(m);
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(m->pages, i);
        if(p->refresh && (g_str_has_prefix(p->id, "apps") || g_strcmp0(p->id, "requests") == 0))
            p->refresh(p);
    }
}

static void on_apps(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)data;
    ogm_apps_job *j = job;
    m->appsLoading = FALSE;
    m->appsStatus = status;
    if(status == UA_STATUSCODE_GOOD) {
        if(m->apps)
            g_ptr_array_unref(m->apps);
        m->apps = j->apps;
        j->apps = NULL;
    } else {
        ogm_error(m, "Reading the applications", status);
    }
    ogm_changed(m);
}

void ogm_reload_apps(OgmManager *m) {
    if(!m->connected || m->appsLoading)
        return;
    m->appsLoading = TRUE;
    if(m->appsStatus != UA_STATUSCODE_GOOD) {
        m->appsStatus = UA_STATUSCODE_GOOD;
        ogm_changed(m); /* the page said that the last reading failed */
    }
    ogm_apps_job *j = g_new0(ogm_apps_job, 1);
    j->ns = m->ns;
    ogm_run(m, ogm_job_load_apps, j, ogm_apps_job_free, on_apps, NULL);
}

/* ---- waiting requests, from their dialogs' events ---- */

static void pending_free(gpointer p) {
    ogm_pending *q = p;
    g_free(q->conditionId);
    g_free(q->message);
    ogm_request_job_free(q->detail);
    g_free(q->comment);
    g_free(q);
}

static void on_request_detail(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    ogm_pending *q = g_hash_table_lookup(m->pending, data);
    if(!q)
        return; /* decided meanwhile */
    q->detailStatus = status;
    if(status == UA_STATUSCODE_GOOD) {
        /* keep the job's results: the session frees the struct, not its contents */
        ogm_request_job *j = job, *keep = g_new0(ogm_request_job, 1);
        *keep = *j;
        memset(j, 0, sizeof(*j));
        ogm_request_job_free(q->detail);
        q->detail = keep;
    }
    ogm_changed(m);
}

static void fetch_detail(OgmManager *m, ogm_pending *q) {
    ogm_request_job *j = g_new0(ogm_request_job, 1);
    j->ns = m->ns;
    if(UA_NodeId_parse(&j->requestId, UA_STRING(q->conditionId)) != UA_STATUSCODE_GOOD) {
        g_free(j);
        return;
    }
    ogm_run_owned(m, ogm_job_request, j, ogm_request_job_free, on_request_detail,
                  g_strdup(q->conditionId), g_free);
}

static gboolean is_request_dialog(const OguiEvent *e) {
    return e->conditionId && g_strcmp0(e->conditionName, "CertificateRequest") == 0;
}

/* The event list shows what happens; a refresh replays what was there, and
 * a later one (a Role gained) also what is listed already. */
static void list_event(OgmManager *m, const OguiEvent *e) {
    if(m->events &&
       (!e->refresh ||
        (e->retain && !(e->conditionId && g_hash_table_contains(m->listed, e->conditionId)))))
        ogui_event_list_add(m->events, e);
    if(e->conditionId && e->retain) {
        g_hash_table_insert(m->listed, g_strdup(e->conditionId), NULL); /* the set frees it */
    } else if(e->conditionId) {
        g_hash_table_remove(m->listed, e->conditionId);
    }
}

static void on_event(OguiSession *s, OguiEvent *e, gpointer data) {
    (void)s;
    OgmManager *m = data;
    if(is_request_dialog(e)) {
        ogm_pending *q = g_hash_table_lookup(m->pending, e->conditionId);
        if(e->retain && !q) {
            q = g_new0(ogm_pending, 1);
            q->conditionId = g_strdup(e->conditionId);
            q->time = e->time;
            q->message = g_strdup(e->message);
            q->connection = ogui_session_connection(m->session);
            g_hash_table_insert(m->pending, q->conditionId, q);
            if(m->may & OGM_MAY_READ_REQUEST)
                fetch_detail(m, q);
            ogm_changed(m);
        } else if(e->retain) {
            q->connection = ogui_session_connection(m->session); /* reported again */
        } else if(q) {
            g_hash_table_remove(m->pending, e->conditionId);
            ogm_changed(m);
        }
    }
    list_event(m, e);
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(m->pages, i);
        if(p->event)
            p->event(p, e);
    }
}

/* The details of the waiting requests that have none yet, when the
 * session may read them. */
static void fetch_details(OgmManager *m) {
    GHashTableIter it;
    gpointer v;
    if(!(m->may & OGM_MAY_READ_REQUEST))
        return;
    g_hash_table_iter_init(&it, m->pending);
    while(g_hash_table_iter_next(&it, NULL, &v))
        if(!((ogm_pending *)v)->detail)
            fetch_detail(m, v);
}

/* ---- connection ---- */

static gboolean of_another_connection(gpointer key, gpointer value, gpointer data) {
    (void)key;
    const OgmManager *m = data;
    return ((const ogm_pending *)value)->connection != ogui_session_connection(m->session);
}

/* A form belongs to the connection it was opened on. */
static void close_form(OgmManager *m) {
    if(m->form)
        gtk_window_destroy(GTK_WINDOW(m->form));
}

/* The status bar's user (an embedder has its own status bar). */
static void set_user_text(OgmManager *m) {
    if(!m->stUser)
        return;
    char *t = ogm_user_text(ogui_session_user(m->session), m->may);
    gtk_label_set_text(m->stUser, t);
    g_free(t);
}

static void set_connected(OgmManager *m, gboolean on) {
    m->connected = on;
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(m->pages, i);
        if(p->connected)
            p->connected(p, on);
    }
    if(!m->embedded) /* an embedder's Refresh is its own */
        g_simple_action_set_enabled(
            G_SIMPLE_ACTION(g_action_map_lookup_action(G_ACTION_MAP(ogm_window(m)), "refresh")), on);
}

static void on_server(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)data;
    ogm_server_job *j = job;
    if(status != UA_STATUSCODE_GOOD) {
        m->may = 0;
        m->rightsRead = FALSE;
        ogm_error(m, "Reading the server", status);
        return;
    }
    m->ns = j->ns;
    m->may = j->roles;
    m->rightsRead = j->rightsRead;
    g_free(m->serverName);
    const char *name = ogui_session_server_name(m->session);
    m->serverName = g_strdup(name && *name ? name : j->serverName);
    if(m->embedded) {
        set_connected(m, TRUE);
        fetch_details(m);
        ogm_reload_apps(m);
        for(guint i = 0; i < m->pages->len; i++) {
            OgmPage *p = g_ptr_array_index(m->pages, i);
            if(p->refresh && p != ogm_find_page(m, "apps"))
                p->refresh(p);
        }
        if(m->current)
            activate_page(m, m->current);
        return;
    }
    char *root = g_strdup_printf("%s (OpenGDS)", m->serverName ? m->serverName : "GDS");
    ogui_nav_item_set_label(ogui_nav_find(m->nav, "server"), root);
    g_free(root);
    ogui_shell_set_context(m->shell, m->serverName);
    set_user_text(m);
    set_connected(m, TRUE);
    /* requests the dialogs announced before the namespace was known */
    fetch_details(m);
    ogm_reload_apps(m);
    OgmPage *first = m->current ? m->current : ogm_find_page(m, "apps");
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *p = g_ptr_array_index(m->pages, i);
        if(p->refresh && p != ogm_find_page(m, "apps"))
            p->refresh(p);
    }
    ogm_open_page(m, first);
}

static void server_job_free(gpointer p) {
    ogm_server_job *j = p;
    g_free(j->serverName);
    g_free(j);
}

void ogm_manager_connected(OgmManager *m) {
    /* the answer of a sign-in that a newer one has overtaken is Good, but
     * the session is not connected */
    if(!m->embedded && !ogui_session_is_connected(m->session))
        return;
    m->generation++;
    close_form(m);
    session_changed(m);
    m->ns = 0;
    m->appsStatus = UA_STATUSCODE_GOOD;
    m->may = 0; /* the last user's answers are not this one's */
    /* The server reports the waiting requests right after the sign-in, and
     * a program may call this a moment later: what this connection has
     * reported stays, what an earlier one left goes. */
    g_hash_table_foreach_remove(m->pending, of_another_connection, m);
    if(m->events)
        ogui_event_list_clear(m->events);
    g_hash_table_remove_all(m->listed);
    ogui_signin_status(m->session, m->stEndpoint, m->stSecurity, m->stUser);
    ogm_server_job *j = g_new0(ogm_server_job, 1);
    ogm_run(m, ogm_job_server, j, server_job_free, on_server, NULL);
}

void ogm_manager_disconnected(OgmManager *m) {
    m->generation++;
    close_form(m);
    m->may = 0;
    set_connected(m, FALSE);
    session_changed(m);
    if(m->apps)
        g_ptr_array_unref(m->apps);
    m->apps = NULL;
    m->appsLoading = FALSE;
    m->appsStatus = UA_STATUSCODE_GOOD;
    g_hash_table_remove_all(m->pending);
    ogui_signin_status(m->session, m->stEndpoint, m->stSecurity, m->stUser);
    if(!m->embedded) {
        ogui_nav_item_set_label(ogui_nav_find(m->nav, "server"), "Not connected");
        ogui_shell_set_context(m->shell, NULL);
    }
    ogm_changed(m);
    if(m->current)
        activate_page(m, m->current);
}

/* Another sign-in closes the session, and it may fail. */
static void on_replaced(OguiSession *s, gpointer data) {
    (void)s;
    ogm_manager_disconnected(data);
}

static void on_lost(OguiSession *s, guint status, gpointer data) {
    (void)s;
    OgmManager *m = data;
    ogm_manager_disconnected(m);
    ogm_error(m, "The connection to the server", status);
}

gboolean ogm_manager_idle(OgmManager *m) {
    if(!m->connected || m->appsLoading || !m->apps || m->busy)
        return FALSE;
    GHashTableIter it;
    gpointer v;
    g_hash_table_iter_init(&it, m->pending);
    while(g_hash_table_iter_next(&it, NULL, &v)) {
        const ogm_pending *q = v;
        if((m->may & OGM_MAY_READ_REQUEST) && !q->detail && q->detailStatus == UA_STATUSCODE_GOOD)
            return FALSE;
    }
    return TRUE;
}

gboolean ogm_manager_select(OgmManager *m, const char *rowId) {
    if(!m->current)
        return FALSE;
    GtkWidget *t = g_object_get_data(G_OBJECT(m->current->widget), "ogm-table");
    if(!t)
        return FALSE;
    const ogm_app *a = ogm_app_by_uri(m, rowId);
    return ogui_table_select(t, a ? a->idText : rowId);
}

/* ---- build ---- */

static void manager_free(gpointer p) {
    OgmManager *m = p;
    g_cancellable_cancel(m->gone); /* first: late answers, open file dialogs */
    close_form(m);
    g_clear_weak_pointer(&m->form);
    g_clear_weak_pointer(&m->sessionTool);
    if(m->eventHandler)
        g_signal_handler_disconnect(m->session, m->eventHandler);
    if(m->lostHandler)
        g_signal_handler_disconnect(m->session, m->lostHandler);
    if(m->replacedHandler)
        g_signal_handler_disconnect(m->session, m->replacedHandler);
    for(guint i = 0; i < m->pages->len; i++) {
        OgmPage *pg = g_ptr_array_index(m->pages, i);
        if(pg->free)
            pg->free(pg);
        g_free(pg->title);
        g_free(pg->findText);
        g_object_unref(pg->widget);
        g_free(pg);
    }
    g_ptr_array_unref(m->pages);
    if(m->apps)
        g_ptr_array_unref(m->apps);
    g_hash_table_unref(m->pending);
    g_hash_table_unref(m->listed);
    g_free(m->serverName);
    g_object_unref(m->session);
    g_object_unref(m->gone);
    g_free(m);
}

static OgmManager *manager_alloc(GtkApplication *app, OguiShell *shell, OguiSession *session) {
    OgmManager *m = g_new0(OgmManager, 1);
    m->app = app;
    m->shell = shell;
    m->session = g_object_ref(session);
    m->gone = g_cancellable_new();
    m->pages = g_ptr_array_new();
    m->pending = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, pending_free);
    m->listed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_object_set_data_full(G_OBJECT(ogui_shell_window(shell)), "ogm-manager", m, manager_free);
    return m;
}

static void add_pages(OgmManager *m) {
    OgmPage *pages[] = {ogm_apps_page_new(m),  ogm_requests_page_new(m), ogm_trust_page_new(m),
                        ogm_users_page_new(m), ogm_roles_page_new(m),    ogm_audit_page_new(m)};
    for(size_t i = 0; i < G_N_ELEMENTS(pages); i++)
        ogm_add_page(m, pages[i]);
    m->eventHandler = g_signal_connect(m->session, "event", G_CALLBACK(on_event), m);
    g_signal_connect(ogui_shell_tabs(m->shell), "switch-page", G_CALLBACK(on_switch_page), m);
    g_signal_connect(ogui_shell_search(m->shell, "Find application"), "search-changed",
                     G_CALLBACK(on_search), m);
    set_connected(m, FALSE);
}

OgmManager *ogm_manager_embed(GtkApplication *app, OguiShell *shell, OguiSession *session, GtkWidget *nav,
                              const OgmFrame *frame) {
    OgmManager *m = manager_alloc(app, shell, session);
    m->embedded = TRUE;
    m->nav = nav;
    m->props = frame->props;
    m->propsPanel = frame->propsPanel;
    m->propsFooter = frame->propsFooter;
    add_pages(m);
    return m;
}

gboolean ogm_manager_owns(OgmManager *m, GtkWidget *page) {
    OgmPage *p = page ? g_object_get_data(G_OBJECT(page), "ogm-page") : NULL;
    return p && p->m == m;
}

OgmManager *ogm_manager_new(GtkApplication *app, OguiShell *shell, OguiSession *session) {
    OgmManager *m = manager_alloc(app, shell, session);
    GtkWindow *w = ogui_shell_window(shell);

    m->nav = ogui_nav_new();
    build_nav(m);
    ogui_nav_on_select(m->nav, on_nav, m);
    ogui_shell_set_navigation(shell, ogui_panel_new("Server", m->nav));
    m->props = ogui_props_new();
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), m->props);
    gtk_widget_set_vexpand(scroll, TRUE);
    GtkWidget *pbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append(GTK_BOX(pbox), scroll);
    m->propsFooter = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(m->propsFooter, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(pbox), m->propsFooter);
    m->propsPanel = ogui_panel_new("Properties", pbox);
    ogui_shell_set_properties(shell, m->propsPanel);
    m->events = ogui_event_list_new(1000);
    ogui_shell_set_bottom(shell, ogui_panel_new("Events", m->events));

    m->stEndpoint = ogui_shell_add_status(shell, "plug-zap", FALSE);
    m->stSecurity = ogui_shell_add_status(shell, "lock", FALSE);
    m->stUser = ogui_shell_add_status(shell, "user", FALSE);
    m->stApps = ogui_shell_add_status(shell, NULL, TRUE);
    m->stRequests = ogui_shell_add_status(shell, NULL, TRUE);
    ogui_signin_status(session, m->stEndpoint, m->stSecurity, m->stUser);

    GSimpleAction *refresh = g_simple_action_new("refresh", NULL);
    g_signal_connect(refresh, "activate", G_CALLBACK(on_refresh), m);
    g_action_map_add_action(G_ACTION_MAP(w), G_ACTION(refresh));
    g_object_unref(refresh);

    add_pages(m);
    m->lostHandler = g_signal_connect(session, "connection-lost", G_CALLBACK(on_lost), m);
    m->replacedHandler =
        g_signal_connect(session, "connection-replaced", G_CALLBACK(on_replaced), m);
    ogm_open_page(m, ogm_find_page(m, "apps"));
    update_counts(m);
    session_changed(m);
    return m;
}
