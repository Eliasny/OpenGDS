/* OpenGDS Manager pages - Users and Roles (ui-drawings 8): who may sign
 * in and what each may do, from OPC 10000-18: UserManagement (§5: Users,
 * AddUser, ModifyUser, RemoveUser) and the RoleSet (§4: each Role's
 * Identities, AddIdentity, RemoveIdentity). A user is a UserManagement
 * user (a password) or a certificate identity of a Role (Thumbprint or
 * X509Subject rule); its Roles are those whose Identities name it.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "ogm_internal.h"

#include "common/banned.h"

/* UserConfigurationMask (OPC 10000-18 §5.2.2) */
#define UC_NO_DELETE 0x1u
#define UC_DISABLED 0x2u
#define UC_NO_CHANGE_BY_USER 0x4u

enum { U_NAME = 0, U_SIGNIN, U_ROLES, U_STATE, U_N };
enum { RL_ROLE = 0, RL_ALLOWS, RL_USERS, RL_N };

typedef struct {
    UA_IdentityCriteriaType type;
    char *criteria;      /* user name, thumbprint or subject */
    gboolean password;   /* a UserManagement user */
    UA_UInt32 config;
    char *description;
} ident;

typedef struct {
    gboolean roles;     /* the Roles tab, not the Users tab */
    GtkWidget *users, *rolesTable, *stack, *note;
    GtkWidget *usersStack, *usersNote; /* in place of the users' table only */
    ogm_access_job *data; /* the last read */
    UA_StatusCode status;
    gboolean loading;
    GPtrArray *checks;  /* GtkCheckButton per role, in the properties */
    GtkWidget *save, *cancel;
    GtkWidget *disableTool; /* "Disable" or "Enable", weak */
    char *find;
} users_page;

static users_page *P(OgmPage *p) {
    return p->priv;
}

static void ident_free(gpointer p) {
    ident *i = p;
    g_free(i->criteria);
    g_free(i->description);
    g_free(i);
}

/* What a Role allows, from its definition (OPC 10000-3 §4.9.2, OPC
 * 10000-12 §6.2, §7.2, §8.2, §9.2, OPC 10000-14 §8.4, OPC 10000-18 §4). */
static const char *role_allows(const char *name) {
    static const struct {
        const char *role, *allows;
    } t[] = {
        {"Anonymous", "Sessions without a user; OpenGDS grants it nothing that changes data"},
        {"AuthenticatedUser", "Every signed-in user"},
        {"TrustedApplication", "Sessions over a trusted application certificate"},
        {"Observer", "Browse, read and subscribe; change nothing"},
        {"Operator", "Read and change live values"},
        {"Engineer", "Change the configuration of the address space"},
        {"Supervisor", "Change the operating state"},
        {"ConfigureAdmin", "Change the server's non-security configuration"},
        {"SecurityAdmin", "Manage users and roles, read the audit log"},
        {"DiscoveryAdmin", "Register, change and remove applications"},
        {"RegistrationAuthorityAdmin", "Approve or reject certificate requests"},
        {"CertificateAuthorityAdmin", "Revoke certificates, change trust lists"},
        {"KeyCredentialAdmin", "Approve and revoke key credentials"},
        {"AuthorizationServiceAdmin", "Configure the authorization service"},
        {"SecurityKeyServerAdmin", "Manage security groups and their keys"},
        {"SecurityKeyServerPush", "Have group keys pushed to it"},
        {"SecurityKeyServerAccess", "Read group keys"},
    };
    for(size_t i = 0; i < G_N_ELEMENTS(t); i++)
        if(strcmp(t[i].role, name) == 0)
            return t[i].allows;
    return "";
}

static gboolean is_person_rule(UA_IdentityCriteriaType t) {
    return t == UA_IDENTITYCRITERIATYPE_USERNAME || t == UA_IDENTITYCRITERIATYPE_THUMBPRINT ||
           t == UA_IDENTITYCRITERIATYPE_X509SUBJECT;
}

static char *ua_text(const UA_String *s) {
    return g_strndup((const char *)s->data, s->length);
}

/* Every person: UserManagement users, then certificate identities. */
static GPtrArray *identities(const ogm_access_job *d) {
    GPtrArray *out = g_ptr_array_new_with_free_func(ident_free);
    for(size_t i = 0; d && i < d->usersN; i++) {
        ident *u = g_new0(ident, 1);
        u->type = UA_IDENTITYCRITERIATYPE_USERNAME;
        u->criteria = ua_text(&d->users[i].userName);
        u->password = TRUE;
        u->config = d->users[i].userConfiguration;
        u->description = ua_text(&d->users[i].description);
        g_ptr_array_add(out, u);
    }
    for(guint r = 0; d && d->roles && r < d->roles->len; r++) {
        const ogm_role *role = g_ptr_array_index(d->roles, r);
        for(size_t k = 0; k < role->idsN; k++) {
            const UA_IdentityMappingRuleType *m = &role->ids[k];
            if(!is_person_rule(m->criteriaType))
                continue;
            char *c = ua_text(&m->criteria);
            gboolean seen = FALSE;
            for(guint x = 0; x < out->len && !seen; x++) {
                const ident *o = g_ptr_array_index(out, x);
                seen = o->type == m->criteriaType && g_ascii_strcasecmp(o->criteria, c) == 0;
            }
            /* a UserName rule for a user UserManagement does not know: a
             * name with a Role but no password here */
            if(!seen) {
                ident *u = g_new0(ident, 1);
                u->type = m->criteriaType;
                u->criteria = c;
                g_ptr_array_add(out, u);
            } else {
                g_free(c);
            }
        }
    }
    return out;
}

static char *ident_name(const ident *u) {
    if(u->type == UA_IDENTITYCRITERIATYPE_THUMBPRINT)
        return ogm_thumb_short(u->criteria);
    return g_strdup(u->criteria);
}

static const char *ident_signin(const ident *u) {
    if(u->type == UA_IDENTITYCRITERIATYPE_THUMBPRINT || u->type == UA_IDENTITYCRITERIATYPE_X509SUBJECT)
        return "Certificate";
    return u->password ? "Password" : "User name";
}

static char *ident_roles(const ogm_access_job *d, const ident *u) {
    GString *s = g_string_new(NULL);
    for(guint r = 0; d && d->roles && r < d->roles->len; r++) {
        const ogm_role *role = g_ptr_array_index(d->roles, r);
        if(ogm_role_has_identity(role, u->type, u->criteria)) {
            if(s->len)
                g_string_append(s, ", ");
            g_string_append(s, role->name);
        }
    }
    return g_string_free(s, FALSE);
}

static const char *ident_state(const ident *u) {
    if(!u->password)
        return "Active";
    if(u->config & UC_DISABLED)
        return "Disabled";
    return "Active";
}

static guint role_people(const ogm_role *r) {
    guint n = 0;
    for(size_t i = 0; i < r->idsN; i++)
        if(is_person_rule(r->ids[i].criteriaType))
            n++;
    return n;
}

/* ---- the lists ---- */

static ident *selected_ident(OgmPage *p) {
    OguiRow *r = P(p)->users ? ogui_table_selected(P(p)->users) : NULL;
    return r ? ogui_row_get_data(r) : NULL;
}

static const ogm_role *selected_role(OgmPage *p) {
    OguiRow *r = ogui_table_selected(P(p)->rolesTable);
    const ogm_access_job *d = P(p)->data;
    for(guint i = 0; r && d && d->roles && i < d->roles->len; i++) {
        const ogm_role *role = g_ptr_array_index(d->roles, i);
        if(strcmp(role->name, ogui_row_get_id(r)) == 0)
            return role;
    }
    return NULL;
}

static void show_props(OgmPage *p);

static gboolean hit(const char *find, const char *a, const char *b) {
    if(!find || !*find)
        return TRUE;
    char *f = g_utf8_casefold(find, -1), *x = g_utf8_casefold(a ? a : "", -1),
         *y = g_utf8_casefold(b ? b : "", -1);
    gboolean h = strstr(x, f) || strstr(y, f);
    g_free(f);
    g_free(x);
    g_free(y);
    return h;
}

/* Why the users' table is empty. */
static void show_users_note(users_page *up) {
    const ogm_access_job *d = up->data;
    const char *note = NULL;
    char line[512];
    if(d && g_list_model_get_n_items(G_LIST_MODEL(ogui_table_store(up->users))) == 0) {
        /* Users is readable by a SecurityAdmin only (OPC 10000-18 §5.2.1) */
        if(d->usersStatus == UA_STATUSCODE_BADUSERACCESSDENIED) {
            note = "Only a SecurityAdmin sees the users.";
        } else if(d->usersStatus != UA_STATUSCODE_GOOD) {
            ogui_status_line(d->usersStatus, "Reading the users", line, sizeof(line));
            note = line;
        } else if(up->find && *up->find) {
            note = "No user matches.";
        }
    }
    gtk_label_set_text(GTK_LABEL(up->usersNote), note ? note : "");
    gtk_stack_set_visible_child_name(GTK_STACK(up->usersStack), note ? "note" : "table");
}

/* The Roles page whose search has no hit; rows: what its table holds. */
static gboolean no_role_matches(const users_page *up, GListStore *rows) {
    return up->roles && up->find && *up->find && g_list_model_get_n_items(G_LIST_MODEL(rows)) == 0;
}

static void fill(OgmPage *p) {
    users_page *up = P(p);
    const ogm_access_job *d = up->data;
    const char *note = NULL;
    char line[512];
    if(!p->m->connected)
        note = "Not connected.";
    else if(!d && up->loading)
        note = "Reading the users and roles…";
    else if(!d) {
        ogui_status_line(up->status, "Reading the users and roles", line, sizeof(line));
        note = line;
    }
    if(up->users) {
        OguiRow *sel = ogui_table_selected(up->users);
        char *keep = sel ? g_strdup(ogui_row_get_id(sel)) : NULL;
        GListStore *st = ogui_table_store(up->users);
        g_list_store_remove_all(st);
        GPtrArray *ids = identities(d);
        for(guint i = 0; i < ids->len; i++) {
            ident *u = g_ptr_array_index(ids, i);
            char *name = ident_name(u), *roles = ident_roles(d, u);
            if(hit(up->find, name, roles)) {
                const char *t[U_N] = {name, ident_signin(u), roles, ident_state(u)};
                char *id = g_strdup_printf("%d:%s", (int)u->type, u->criteria);
                OguiRow *r = ogui_row_new(id, t, U_N);
                if(u->password && (u->config & UC_DISABLED))
                    ogui_row_set_dimmed(r, OGUI_ROW_DIM_ALL);
                else
                    ogui_row_set_dimmed(r, 1u << U_STATE);
                g_ptr_array_index(ids, i) = NULL;
                ogui_row_set_data(r, u, ident_free);
                g_list_store_append(st, r);
                g_object_unref(r);
                g_free(id);
            }
            g_free(name);
            g_free(roles);
        }
        g_ptr_array_set_free_func(ids, NULL);
        for(guint i = 0; i < ids->len; i++)
            if(g_ptr_array_index(ids, i))
                ident_free(g_ptr_array_index(ids, i));
        g_ptr_array_unref(ids);
        if(keep)
            ogui_table_select(up->users, keep);
        g_free(keep);
        show_users_note(up);
    }
    OguiRow *rsel = ogui_table_selected(up->rolesTable);
    char *rkeep = rsel ? g_strdup(ogui_row_get_id(rsel)) : NULL;
    GListStore *rst = ogui_table_store(up->rolesTable);
    g_list_store_remove_all(rst);
    for(guint i = 0; d && d->roles && i < d->roles->len; i++) {
        const ogm_role *role = g_ptr_array_index(d->roles, i);
        if(up->roles && !hit(up->find, role->name, role_allows(role->name)))
            continue;
        char n[16];
        (void)g_snprintf(n, sizeof(n), "%u", role_people(role));
        const char *t[RL_N] = {role->name, role_allows(role->name),
                               role->idsStatus == UA_STATUSCODE_GOOD ? n : "Not listed"};
        OguiRow *r = ogui_row_new(role->name, t, RL_N);
        if(role->idsStatus != UA_STATUSCODE_GOOD) /* the server keeps no list for it */
            ogui_row_set_dimmed(r, 1u << RL_USERS);
        g_list_store_append(rst, r);
        g_object_unref(r);
    }
    if(rkeep)
        ogui_table_select(up->rolesTable, rkeep);
    g_free(rkeep);
    if(!note && no_role_matches(up, rst))
        note = "No role matches.";
    gtk_label_set_text(GTK_LABEL(up->note), note ? note : "");
    gtk_stack_set_visible_child_name(GTK_STACK(up->stack), note ? "note" : "lists");
    show_props(p);
}

/* ---- loading ---- */

static void on_access(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    OgmPage *p = data;
    (void)m;
    users_page *up = P(p);
    up->loading = FALSE;
    up->status = status;
    if(up->data)
        ogm_access_job_free(up->data);
    up->data = NULL;
    if(status == UA_STATUSCODE_GOOD) {
        ogm_access_job *j = job, *keep = g_new0(ogm_access_job, 1);
        *keep = *j;
        memset(j, 0, sizeof(*j));
        up->data = keep;
    }
    fill(p);
}

static void reload(OgmPage *p) {
    if(!p->m->connected || P(p)->loading)
        return;
    P(p)->loading = TRUE;
    ogm_run(p->m, ogm_job_load_access, g_new0(ogm_access_job, 1), ogm_access_job_free, on_access, p);
}

/* ---- changes: a list of user jobs, stopping at the first failure ---- */

static UA_StatusCode run_all(UA_Client *c, gpointer data) {
    GPtrArray *jobs = data;
    for(guint i = 0; i < jobs->len; i++) {
        UA_StatusCode r = ogm_job_user(c, g_ptr_array_index(jobs, i));
        if(r != UA_STATUSCODE_GOOD)
            return r;
    }
    return UA_STATUSCODE_GOOD;
}

typedef struct {
    OgmPage *p;
    const char *what;
} change_ctx;

/* both tabs show the same data */
static void reload_both(OgmManager *m) {
    OgmPage *u = ogm_find_page(m, "access.users"), *r = ogm_find_page(m, "access.roles");
    if(u)
        reload(u);
    if(r)
        reload(r);
}

static void on_changed(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data) {
    (void)job;
    change_ctx *c = data;
    if(status != UA_STATUSCODE_GOOD)
        ogm_error(m, c->what, status);
    reload_both(m);
}

static void run_changes(OgmPage *p, GPtrArray *jobs, const char *what) {
    if(jobs->len == 0) {
        g_ptr_array_unref(jobs);
        return;
    }
    change_ctx *c = g_new0(change_ctx, 1);
    c->p = p;
    c->what = what;
    ogm_run_owned(p->m, run_all, jobs, (GDestroyNotify)g_ptr_array_unref, on_changed, c, g_free);
}

static GPtrArray *job_list(void) {
    return g_ptr_array_new_with_free_func(ogm_user_job_free);
}

/* ---- properties ---- */

/* Each button by the method it calls (OGM_MAY_*): Set password and
 * Disable are ModifyUser. */
static void update_actions(OgmPage *p) {
    guint32 may = p->m->may;
    gboolean modify = (may & OGM_MAY_MODIFY_USER) != 0;
    ident *u = selected_ident(p);
    gboolean pw = u && u->password;
    gboolean fileUser = pw && (u->config & UC_NO_DELETE) && (u->config & UC_NO_CHANGE_BY_USER) &&
                        g_strcmp0(u->description, "users file") == 0;
    ogm_action_enable(p->m, "user-add", (may & OGM_MAY_ADD_USER) != 0);
    ogm_action_enable(p->m, "user-password", modify && pw && !fileUser);
    ogm_action_enable(p->m, "user-disable", modify && pw && !fileUser);
    if(P(p)->disableTool) {
        gboolean off = pw && (u->config & UC_DISABLED);
        ogui_shell_set_tool(P(p)->disableTool, off ? "user-plus" : "user-x",
                            off ? "Enable" : "Disable", "win.user-disable",
                            "Disable or enable the user");
    }
    ogm_action_enable(p->m, "user-remove",
                      (may & OGM_MAY_REMOVE_USER) && pw && !(u->config & UC_NO_DELETE));
    ogm_action_enable(p->m, "user-roles", TRUE);
}

static void on_check_toggled(GtkCheckButton *b, gpointer data) {
    (void)b;
    OgmPage *p = data;
    gboolean changed = FALSE;
    for(guint i = 0; i < P(p)->checks->len; i++) {
        GtkCheckButton *c = g_ptr_array_index(P(p)->checks, i);
        changed |= gtk_check_button_get_active(c) !=
                   GPOINTER_TO_INT(g_object_get_data(G_OBJECT(c), "ogm-was"));
    }
    gtk_widget_set_sensitive(P(p)->save, changed);
    gtk_widget_set_sensitive(P(p)->cancel, changed);
}

static void show_user_props(OgmPage *p) {
    OgmManager *m = p->m;
    users_page *up = P(p);
    ident *u = selected_ident(p);
    g_ptr_array_set_size(up->checks, 0);
    char *name = u ? ident_name(u) : NULL;
    ogm_props_begin(m, name ? name : "User");
    g_free(name);
    gtk_widget_set_visible(up->save, u != NULL);
    gtk_widget_set_visible(up->cancel, u != NULL);
    if(!u)
        return;
    GtkWidget *g = m->props;
    ogui_props_group(g, "User");
    if(u->type == UA_IDENTITYCRITERIATYPE_THUMBPRINT)
        ogui_props_row(g, "Thumbprint", u->criteria, OGUI_PROP_MONO | OGUI_PROP_WRAP);
    else
        ogui_props_row(g, u->type == UA_IDENTITYCRITERIATYPE_X509SUBJECT ? "Subject" : "Name",
                       u->criteria, OGUI_PROP_TEXT);
    ogui_props_row(g, "Signs in with", ident_signin(u), OGUI_PROP_TEXT);
    ogui_props_row(g, "State", ident_state(u), OGUI_PROP_TEXT);
    if(u->password && u->description && *u->description)
        ogui_props_row(g, "Description", u->description, OGUI_PROP_TEXT);
    if(u->password && (u->config & UC_NO_DELETE))
        ogui_props_row(g, "Removable", "No", OGUI_PROP_TEXT);
    if(!u->password && u->type == UA_IDENTITYCRITERIATYPE_USERNAME)
        ogui_props_note(g, "This name has Roles but no password on this server.");
    ogui_props_group(g, "Roles");
    const ogm_access_job *d = up->data;
    for(guint i = 0; d && d->roles && i < d->roles->len; i++) {
        const ogm_role *role = g_ptr_array_index(d->roles, i);
        /* §4.3: these Roles take no identity rules of people */
        if(!strcmp(role->name, "Anonymous") || !strcmp(role->name, "AuthenticatedUser") ||
           !strcmp(role->name, "TrustedApplication"))
            continue;
        gboolean has = ogm_role_has_identity(role, u->type, u->criteria);
        GtkWidget *c = gtk_check_button_new_with_label(role->name);
        gtk_check_button_set_active(GTK_CHECK_BUTTON(c), has);
        /* a tick goes with RemoveIdentity and comes with AddIdentity */
        gtk_widget_set_sensitive(c, has ? role->mayRemove : role->mayAdd);
        g_object_set_data(G_OBJECT(c), "ogm-was", GINT_TO_POINTER(has));
        g_object_set_data(G_OBJECT(c), "ogm-role", (gpointer)(uintptr_t)role);
        g_signal_connect(c, "toggled", G_CALLBACK(on_check_toggled), p);
        ogui_props_row_widget(g, "", c);
        g_ptr_array_add(up->checks, c);
    }
    gtk_widget_set_sensitive(up->save, FALSE);
    gtk_widget_set_sensitive(up->cancel, FALSE);
}

static void show_role_props(OgmPage *p) {
    OgmManager *m = p->m;
    const ogm_role *r = selected_role(p);
    ogm_props_begin(m, r ? r->name : "Role");
    if(!r)
        return;
    GtkWidget *g = m->props;
    ogui_props_group(g, "Role");
    ogui_props_row(g, "Name", r->name, OGUI_PROP_TEXT);
    UA_String id = UA_STRING_NULL;
    if(UA_NodeId_print(&r->id, &id) == UA_STATUSCODE_GOOD) {
        char *t = ua_text(&id);
        ogui_props_row(g, "NodeId", t, OGUI_PROP_MONO | OGUI_PROP_DIM);
        g_free(t);
    }
    UA_String_clear(&id);
    if(*role_allows(r->name))
        ogui_props_row(g, "Allows", role_allows(r->name), OGUI_PROP_WRAP);
    ogui_props_group(g, "Identities");
    if(r->idsStatus != UA_STATUSCODE_GOOD) {
        char line[512];
        ogui_status_line(r->idsStatus, "Reading the identities", line, sizeof(line));
        ogui_props_note(g, line);
        return;
    }
    if(r->idsN == 0)
        ogui_props_note(g, "No identity has this Role.");
    for(size_t i = 0; i < r->idsN; i++) {
        static const char *kinds[] = {"", "User name", "Thumbprint", "Role", "Group",
                                      "Anonymous", "Authenticated user", "Application", "X.509 subject",
                                      "Trusted application"};
        UA_IdentityCriteriaType t = r->ids[i].criteriaType;
        const char *k = (size_t)t < G_N_ELEMENTS(kinds) ? kinds[t] : "Rule";
        char *c = ua_text(&r->ids[i].criteria);
        ogui_props_row(g, k, *c ? c : "—",
                       t == UA_IDENTITYCRITERIATYPE_THUMBPRINT ? OGUI_PROP_MONO | OGUI_PROP_WRAP
                                                               : OGUI_PROP_TEXT);
        g_free(c);
    }
}

static void show_props(OgmPage *p) {
    if(p->m->current != p)
        return;
    update_actions(p);
    if(P(p)->roles)
        show_role_props(p);
    else
        show_user_props(p);
}

static void on_select(GtkWidget *t, OguiRow *r, gpointer data) {
    (void)t, (void)r;
    show_props(data);
}

static void on_save(GtkButton *b, gpointer data) {
    (void)b;
    OgmPage *p = data;
    ident *u = selected_ident(p);
    if(!u)
        return;
    GPtrArray *jobs = job_list();
    for(guint i = 0; i < P(p)->checks->len; i++) {
        GtkCheckButton *c = g_ptr_array_index(P(p)->checks, i);
        gboolean now = gtk_check_button_get_active(c),
                 was = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(c), "ogm-was"));
        if(now == was)
            continue;
        const ogm_role *role = g_object_get_data(G_OBJECT(c), "ogm-role");
        ogm_user_job *j = ogm_user_job_new(now ? OGM_ROLE_ADD_IDENTITY : OGM_ROLE_REMOVE_IDENTITY,
                                           u->criteria);
        j->criteriaType = u->type;
        (void)UA_NodeId_copy(&role->id, &j->role);
        g_ptr_array_add(jobs, j);
    }
    run_changes(p, jobs, "Changing the Roles");
}

static void on_cancel(GtkButton *b, gpointer data) {
    (void)b;
    show_props(data);
}

/* ---- actions ---- */

/* whatever the server answered to a form, the lists show what it has now */
static void form_answered(OgmManager *m, UA_StatusCode status, gpointer data) {
    (void)status, (void)data;
    reload_both(m);
}

static void on_add(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    const ogm_access_job *d = P(p)->data;
    ogm_user_form(p->m, d && d->pwKnown ? d->pwMin : 0, d && d->pwKnown ? d->pwMax : 0,
                  form_answered, NULL);
}

static void on_password(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    const ogm_access_job *d = P(p)->data;
    ident *u = selected_ident(p);
    if(u)
        ogm_password_form(p->m, u->criteria, d && d->pwKnown ? d->pwMin : 0,
                          d && d->pwKnown ? d->pwMax : 0, form_answered, NULL);
}

typedef struct {
    OgmPage *p;
    char *user;
    UA_UInt32 config;
    ogm_user_op op;
} confirm_ctx;

static void user_confirmed(gboolean ok, const char *comment, gpointer data) {
    (void)comment;
    confirm_ctx *c = data;
    if(ok) {
        GPtrArray *jobs = job_list();
        ogm_user_job *j = ogm_user_job_new(c->op, c->user);
        j->setConfig = TRUE;
        j->config = c->config;
        g_ptr_array_add(jobs, j);
        run_changes(c->p, jobs, c->op == OGM_USER_REMOVE ? "Removing the user" : "Changing the user");
    }
    g_free(c->user);
    g_free(c);
}

static void on_disable(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ident *u = selected_ident(p);
    if(!u || !u->password)
        return;
    gboolean disabled = (u->config & UC_DISABLED) != 0;
    char *title = g_strdup_printf(disabled ? "Enable %s?" : "Disable %s?", u->criteria);
    ogui_confirm_spec spec = {
        .title = title,
        .body = disabled ? "The user can sign in again with the same password and Roles."
                         : "The user can no longer sign in. Sessions open now are closed by "
                           "the server. The user keeps its Roles for when it is enabled again.",
        .confirm = disabled ? "Enable" : "Disable",
        .confirmIcon = disabled ? "user-plus" : "user-x"};
    confirm_ctx *c = g_new0(confirm_ctx, 1);
    c->p = p;
    c->user = g_strdup(u->criteria);
    c->op = OGM_USER_MODIFY;
    c->config = disabled ? (u->config & ~UC_DISABLED) : (u->config | UC_DISABLED);
    ogui_confirm(ogm_window(p->m), &spec, user_confirmed, c);
    g_free(title);
}

static void on_remove(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OgmPage *p = data;
    ident *u = selected_ident(p);
    if(!u || !u->password)
        return;
    char *title = g_strdup_printf("Remove %s?", u->criteria);
    ogui_confirm_spec spec = {.title = title,
                              .body = "The user and its password are deleted. Its Roles stay "
                                      "with the name until you remove them.",
                              .confirm = "Remove",
                              .confirmIcon = "trash-2",
                              .cannotUndo = TRUE,
                              .typeToConfirm = u->criteria};
    confirm_ctx *c = g_new0(confirm_ctx, 1);
    c->p = p;
    c->user = g_strdup(u->criteria);
    c->op = OGM_USER_REMOVE;
    ogui_confirm(ogm_window(p->m), &spec, user_confirmed, c);
    g_free(title);
}

static void on_roles(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    ogm_manager_open(((OgmPage *)data)->m, "access.roles");
}

/* ---- page ---- */

static void activate(OgmPage *p) {
    OgmManager *m = p->m;
    if(!P(p)->roles) {
        ogui_shell_add_tool(m->shell, "user-plus", "Add user", "win.user-add", NULL);
        ogui_shell_add_tool(m->shell, "key-round", "Set password", "win.user-password", NULL);
        g_set_weak_pointer(&P(p)->disableTool,
                           ogui_shell_add_tool(m->shell, "user-x", "Disable", "win.user-disable",
                                               "Disable or enable the user"));
        ogui_shell_add_tool(m->shell, "trash-2", "Remove", "win.user-remove", NULL);
        ogui_shell_add_tool_separator(m->shell);
    }
    ogui_shell_add_tool(m->shell, "user-cog", "Roles", "win.user-roles", NULL);
    if(!P(p)->data && !P(p)->loading)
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
    if(!on && P(p)->data) {
        ogm_access_job_free(P(p)->data);
        P(p)->data = NULL;
    }
    P(p)->loading = FALSE;
    fill(p);
}

static void event(OgmPage *p, const OguiEvent *e) {
    /* someone else changed a user or a Role */
    if(!e->refresh && e->eventType &&
       (strstr(e->eventType, "RoleMappingRuleChanged") ||
        (e->message && strstr(e->message, "UserManagement"))))
        reload(p);
}

static void page_free(OgmPage *p) {
    g_clear_weak_pointer(&P(p)->disableTool);
    if(P(p)->data)
        ogm_access_job_free(P(p)->data);
    g_ptr_array_unref(P(p)->checks);
    g_free(P(p)->find);
    g_free(P(p));
}

static GtkWidget *note_label(void) {
    GtkWidget *l = gtk_label_new("");
    gtk_widget_add_css_class(l, "ogui-dim");
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    return l;
}

static OgmPage *page_new(OgmManager *m, gboolean roles) {
    static const ogui_column ucols[] = {
        {"Name", 200, OGUI_COL_TEXT, U_NAME},
        {"Signs in with", 130, OGUI_COL_TEXT, U_SIGNIN},
        {"Roles", 0, OGUI_COL_TEXT, U_ROLES},
        {"State", 170, OGUI_COL_TEXT, U_STATE},
    };
    static const ogui_column rcols[] = {
        {"Role", 300, OGUI_COL_TEXT, RL_ROLE},
        {"Allows", 0, OGUI_COL_TEXT, RL_ALLOWS},
        {"Users", 100, OGUI_COL_TEXT, RL_USERS},
    };
    OgmPage *p = g_new0(OgmPage, 1);
    users_page *up = g_new0(users_page, 1);
    up->roles = roles;
    up->checks = g_ptr_array_new();
    p->priv = up;
    p->m = m;
    p->id = roles ? "access.roles" : "access.users";
    p->icon = roles ? "user-cog" : "users";
    p->title = g_strdup(roles ? "Roles" : "Users");
    p->closable = TRUE;
    p->findPlaceholder = roles ? "Find role" : "Find user";
    p->activate = activate;
    p->refresh = refresh;
    p->find = find;
    p->connected = connected;
    p->event = event;
    p->free = page_free;
    up->rolesTable = ogui_table_new(rcols, G_N_ELEMENTS(rcols));
    GtkWidget *lists;
    if(roles) {
        ogui_table_on_select(up->rolesTable, on_select, p);
        lists = up->rolesTable;
    } else {
        up->users = ogui_table_new(ucols, G_N_ELEMENTS(ucols));
        ogui_table_on_select(up->users, on_select, p);
        GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
        up->usersNote = note_label();
        up->usersStack = gtk_stack_new();
        gtk_stack_add_named(GTK_STACK(up->usersStack), up->users, "table");
        gtk_stack_add_named(GTK_STACK(up->usersStack), up->usersNote, "note");
        gtk_paned_set_start_child(GTK_PANED(paned), up->usersStack);
        GtkWidget *bottom = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
        gtk_box_append(GTK_BOX(bottom), ogui_subheader_new("What each role may do"));
        gtk_widget_set_vexpand(up->rolesTable, TRUE);
        gtk_box_append(GTK_BOX(bottom), up->rolesTable);
        gtk_paned_set_end_child(GTK_PANED(paned), bottom);
        gtk_paned_set_position(GTK_PANED(paned), 280);
        lists = paned;
    }
    up->note = note_label();
    up->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(up->stack), lists, "lists");
    gtk_stack_add_named(GTK_STACK(up->stack), up->note, "note");
    p->widget = up->stack;
    g_object_set_data(G_OBJECT(up->stack), "ogm-table", roles ? up->rolesTable : up->users);
    up->cancel = ogui_button_new(NULL, "Cancel", FALSE);
    up->save = ogui_button_new(NULL, "Save", TRUE);
    g_signal_connect(up->cancel, "clicked", G_CALLBACK(on_cancel), p);
    g_signal_connect(up->save, "clicked", G_CALLBACK(on_save), p);
    gtk_widget_set_margin_bottom(up->save, 10);
    gtk_widget_set_margin_bottom(up->cancel, 10);
    gtk_widget_set_margin_end(up->save, 12);
    gtk_widget_set_visible(up->save, FALSE);
    gtk_widget_set_visible(up->cancel, FALSE);
    if(!roles) {
        gtk_box_append(GTK_BOX(m->propsFooter), up->cancel);
        gtk_box_append(GTK_BOX(m->propsFooter), up->save);
    } else {
        g_object_ref_sink(up->cancel);
        g_object_ref_sink(up->save);
    }
    if(!roles) {
        ogm_action(m, "user-add", G_CALLBACK(on_add), p);
        ogm_action(m, "user-password", G_CALLBACK(on_password), p);
        ogm_action(m, "user-disable", G_CALLBACK(on_disable), p);
        ogm_action(m, "user-remove", G_CALLBACK(on_remove), p);
        ogm_action(m, "user-roles", G_CALLBACK(on_roles), p);
    }
    return p;
}

OgmPage *ogm_users_page_new(OgmManager *m) {
    return page_new(m, FALSE);
}

OgmPage *ogm_roles_page_new(OgmManager *m) {
    return page_new(m, TRUE);
}
