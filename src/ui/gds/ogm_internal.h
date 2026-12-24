/* OpenGDS Manager pages - what the pages share inside the library.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGM_INTERNAL_H
#define OPENGDS_UI_OGM_INTERNAL_H

#include "ogm.h"
#include "ogm_data.h"
#include "ogui.h"

G_BEGIN_DECLS

typedef struct OgmPage OgmPage;

/* One page: a tab's content with its tools, properties and search. */
struct OgmPage {
    OgmManager *m;
    const char *id;     /* the navigation item that opens it; never changes, ogm_find_page */
    const char *nav;    /* the item below id that filters it now ("apps.clients"), or NULL */
    const char *icon;
    char *title;
    GtkWidget *widget;  /* kept while the manager lives: a closed tab can come back */
    gboolean closable;
    /* the tab became current: add the tools, fill the properties */
    void (*activate)(OgmPage *p);
    void (*refresh)(OgmPage *p);       /* data changed or Refresh */
    void (*find)(OgmPage *p, const char *text);
    void (*event)(OgmPage *p, const OguiEvent *e); /* every server event */
    void (*connected)(OgmPage *p, gboolean connected);
    void (*free)(OgmPage *p);
    const char *findPlaceholder;
    char *findText;     /* what this page is filtered by; NULL: "" */
    gpointer priv;
};

/* A waiting certificate request, from its DialogCondition's events. */
typedef struct {
    char *conditionId;     /* "ns=1;g=..." */
    gint64 time;           /* when the request arrived (the dialog's Time) */
    char *message;
    ogm_request_job *detail; /* GetCertificateRequest result, or NULL while it loads */
    UA_StatusCode detailStatus;
    char *comment;         /* typed for Approve or Reject; NULL: none */
    guint connection;      /* ogui_session_connection() when the dialog was last reported */
} ogm_pending;

/* Sees every job of ogm_run on the main thread before it starts. Only tests
 * set one. */
typedef void (*OgmJobObserver)(OguiJobFunc job, gpointer jobData, gpointer data);

struct _OgmManager {
    GtkApplication *app;
    OguiShell *shell;
    OguiSession *session;
    GtkWidget *nav, *props, *propsPanel, *propsFooter, *events;
    GtkLabel *stEndpoint, *stSecurity, *stUser, *stApps, *stRequests;
    gboolean connected;
    gboolean embedded;          /* ogm_manager_embed: the frame is the embedder's */
    UA_UInt16 ns;
    /* OGM_MAY_*: what the server lets this session call. 0 until the
     * server answered, after a disconnect and when it did not answer. */
    guint32 may;
    gboolean rightsRead; /* may is the server's answer, not a failed read's 0 */
    char *serverName;
    GPtrArray *pages;           /* OgmPage */
    OgmPage *current;
    GPtrArray *apps;            /* ogm_app, the last load */
    UA_StatusCode appsStatus;
    gboolean appsLoading;
    GHashTable *pending;        /* conditionId -> ogm_pending */
    GHashTable *listed;         /* ConditionIds the Events panel has listed on this connection */
    GPtrArray *listeners;       /* OgmPage, told when apps or requests change */
    gulong eventHandler, lostHandler, replacedHandler;
    guint generation;           /* bumped on every connect: late job results are dropped */
    guint busy;                 /* server calls not yet answered (ogm_manager_idle) */
    /* Cancelled when the manager is freed, with the shell's window. The
     * session and GTK's dialogs answer later: whatever waits for them holds
     * a reference and, once it is cancelled, touches neither the manager
     * nor its pages. */
    GCancellable *gone;
    GtkWidget *sessionTool;     /* the first tool, Connect or Disconnect; NULL when embedded */
    GtkWidget *form;            /* the open form (ogm_forms.c), weak; NULL: none */
    OgmJobObserver observer;    /* NULL: none */
    gpointer observerData;
};

/* ---- the manager (ogm_manager.c) ---- */
void ogm_add_page(OgmManager *m, OgmPage *p);
OgmPage *ogm_find_page(OgmManager *m, const char *id);
void ogm_open_page(OgmManager *m, OgmPage *p);
/* Filter the page by text (kept in findText). The search field is not
 * touched: it shows the page's text when the page becomes current. */
void ogm_page_set_find(OgmPage *p, const char *text);
/* Tools of the current page: the session's tool and Refresh come first.
 * The session's tool is Connect while there is no session and Disconnect
 * while there is one; an embedder's is always its own Disconnect. */
void ogm_tools_begin(OgmManager *m);
GSimpleAction *ogm_action(OgmManager *m, const char *name, GCallback cb, gpointer data);
void ogm_action_enable(OgmManager *m, const char *name, gboolean enabled);
/* The property panel's title and grid. */
void ogm_props_begin(OgmManager *m, const char *title);
/* Run a job; `done` runs only if the manager still lives and the session is
 * still the same connection. The session frees jobData with freeJob either
 * way. What `data` owns is freed by ogm_run_owned's freeData, not by `done`. */
typedef void (*OgmDone)(OgmManager *m, UA_StatusCode status, gpointer job, gpointer data);
void ogm_run(OgmManager *m, OguiJobFunc job, gpointer jobData, GDestroyNotify freeJob, OgmDone done,
             gpointer data);
void ogm_run_owned(OgmManager *m, OguiJobFunc job, gpointer jobData, GDestroyNotify freeJob,
                   OgmDone done, gpointer data, GDestroyNotify freeData);
void ogm_set_job_observer(OgmManager *m, OgmJobObserver f, gpointer data); /* NULL: none */
void ogm_reload_apps(OgmManager *m);
void ogm_changed(OgmManager *m);         /* apps or requests: tell the pages */
/* Is it known what waits? The GDS sends the requests' dialogs only to
 * RegistrationAuthorityAdmin and SecurityAdmin (docs/opengdsd.md). */
gboolean ogm_knows_requests(const OgmManager *m);
const ogm_app *ogm_app_by_id(OgmManager *m, const UA_NodeId *id);
const ogm_app *ogm_app_by_uri(OgmManager *m, const char *uri);
/* A short date-and-time "22.12.2026 10:14", and a time-of-day today. */
char *ogm_time_text(gint64 unixUsec, gboolean withDate);
char *ogm_thumb_short(const char *thumb); /* "4F 1A 9C 72 E0 …" */
GtkWindow *ogm_window(OgmManager *m);
void ogm_error(OgmManager *m, const char *action, UA_StatusCode status);
/* Ask where to, and write bytes there (ogui_save_bytes). Takes bytes. */
void ogm_save_as(OgmManager *m, const char *title, const char *name, GBytes *bytes);

/* ---- the pages ---- */
OgmPage *ogm_apps_page_new(OgmManager *m);
void ogm_apps_page_filter(OgmPage *p, int typeFilter); /* -1: all; else the nav filter */
OgmPage *ogm_requests_page_new(OgmManager *m);
OgmPage *ogm_trust_page_new(OgmManager *m);
OgmPage *ogm_users_page_new(OgmManager *m);
OgmPage *ogm_roles_page_new(OgmManager *m);
OgmPage *ogm_audit_page_new(OgmManager *m);

/* the trust list page's steps after a file was read (ogm_trust.c); each does
 * nothing without a connection */
void ogm_trust_add_cert(OgmPage *p, GBytes *der);    /* checks, then the question */
void ogm_trust_add_chosen(OgmPage *p, GBytes *der, const ogm_tl_choice *c);
void ogm_trust_add_crl(OgmPage *p, GBytes *der);

/* the forms (ogm_forms.c). A form builds and runs its own job and stays open
 * until the server has accepted it. Its window owns what it holds; the call
 * it waits for owns only itself and a weak pointer to the window, never the
 * manager. A form closed while it waits shows nothing of the answer. The
 * manager closes the form of a connection that ends (m->form). `after` (NULL:
 * none) runs after every answer of the same connection, to read the list
 * again. pwMin, pwMax: the server's PasswordLength, 0 and 0 if not known. */
typedef void (*OgmFormAfter)(OgmManager *m, UA_StatusCode status, gpointer data);
void ogm_app_form(OgmManager *m, const ogm_app *app, OgmFormAfter after, gpointer data);
void ogm_user_form(OgmManager *m, guint pwMin, guint pwMax, OgmFormAfter after, gpointer data);
void ogm_password_form(OgmManager *m, const char *user, guint pwMin, guint pwMax,
                       OgmFormAfter after, gpointer data);

/* Status texts of an application's certificate, as in the list. */
void ogm_app_status(OgmManager *m, const ogm_app *a, ogui_cert_info *ci, gboolean *hasCert,
                    char *status, size_t statusLen, int *priority);

G_END_DECLS

#endif
