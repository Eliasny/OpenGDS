/* OpenGDS frontends, shared base - the connection to a server
 * (docs/ui-base.md, "Connection and sign-in").
 *
 * An OguiSession owns one OPC UA client session on a worker thread of its
 * own, so the window never waits for the network. Everything the program
 * sees of it arrives on the main thread: the answer to connect, the result
 * of each job, the server's events and a lost connection.
 *
 * Security is fixed: SignAndEncrypt with the strongest non-deprecated
 * policy the server offers (libgdsclient, gdsc_session.h), and the server's
 * certificate is checked against an explicit trust list: the CA files the
 * person chose and the server certificates they trusted one by one in the
 * sign-in dialog (ogui_signin.h). The program's own ApplicationInstance
 * certificate is made on first use (ogui_pki.h).
 *
 * Events: after connecting, the session subscribes to every event of the
 * Server object and calls ConditionRefresh (OPC 10000-9 §5.5.7), so the
 * alarms and approval dialogs that were active before are delivered too
 * (OguiEvent.refresh TRUE). The user's Roles decide which events the
 * server sends.
 *
 * Jobs: ogui_session_run hands a function the UA_Client on the worker
 * thread (call methods, read, browse) and reports its StatusCode on the
 * main thread. A job must not keep the client, and must return quickly;
 * open62541 calls are synchronous with the session's timeout.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_SESSION_H
#define OPENGDS_UI_OGUI_SESSION_H

#include <gio/gio.h>
#include <open62541/client.h>

#include "ogui_alarm.h"

G_BEGIN_DECLS

typedef enum {
    OGUI_SIGNIN_USERNAME = 0,  /* user name and password */
    OGUI_SIGNIN_CERTIFICATE    /* a user certificate and its private key */
} ogui_signin_kind;

typedef struct {
    char *url;                 /* opc.tcp://host:port */
    ogui_signin_kind kind;
    char *user;                /* OGUI_SIGNIN_USERNAME */
    GBytes *password;          /* OGUI_SIGNIN_USERNAME; wiped after use */
    GBytes *userCert, *userKey; /* OGUI_SIGNIN_CERTIFICATE, DER */
    GPtrArray *trust;          /* GBytes, DER: CAs and pinned server certificates */
    GPtrArray *crls;           /* GBytes, DER */
    GPtrArray *issuers;        /* GBytes, DER: CAs that only complete a pinned server's chain */
    guint timeoutMs;           /* per request; 0 = 10 s */
    gboolean events;           /* subscribe to the Server's events */
    /* Connect also when the server's certificate does not name the host of
     * url (OPC 10000-4 §6.1.3 Table 100); ogui_session_host_names then says
     * so, and the program has to report it */
    gboolean suppressHostNameInvalid;
} OguiConnectParams;

OguiConnectParams *ogui_connect_params_new(void);
void ogui_connect_params_free(OguiConnectParams *p); /* wipes the password */

#define OGUI_TYPE_SESSION (ogui_session_get_type())
G_DECLARE_FINAL_TYPE(OguiSession, ogui_session, OGUI, SESSION, GObject)

/* The program's own certificate and key (DER) for the secure channel,
 * usually from ogui_pki_own. */
OguiSession *ogui_session_new(GBytes *appCert, GBytes *appKey);

typedef void (*OguiDoneFunc)(OguiSession *s, guint32 status, gpointer data);

/* Connect, sign in and (with params->events) subscribe. `done` runs on the
 * main thread with Good or the reason. The params are copied. Connecting a
 * connected session disconnects it first. */
void ogui_session_connect(OguiSession *s, const OguiConnectParams *params, OguiDoneFunc done,
                          gpointer data);
void ogui_session_disconnect(OguiSession *s);

/* For the end of a program, after its main loop: end the worker thread,
 * whoever still holds a reference to the session, and wait at most
 * `timeoutMs` for it. Nothing of the session runs afterwards. FALSE: the
 * worker is still in a call to a server that does not answer, or an
 * ogui_fetch_server_cert or ogui_session_fetch_server_cert is (that one is not waited for). The program must
 * then leave with _exit: exit and a return from main take down state,
 * OpenSSL's for one, that the call still uses. */
gboolean ogui_session_shutdown(OguiSession *s, guint timeoutMs);
gboolean ogui_session_is_connected(OguiSession *s);
/* A number that changes with every sign-in and sign-out (it stays when a
 * connection is lost): what was learned under another number belongs to
 * another connection. An "event" always belongs to the current one. */
guint ogui_session_connection(OguiSession *s);

/* Facts of the connected session, for the status bar (NULL when not
 * connected): the URL, the user ("dana" or the certificate's CN), the
 * SecurityPolicy's short name ("Basic256Sha256") and the server's
 * certificate (DER) and ApplicationName. */
const char *ogui_session_url(OguiSession *s);
const char *ogui_session_user(OguiSession *s);
const char *ogui_session_policy(OguiSession *s);
GBytes *ogui_session_server_cert(OguiSession *s);
const char *ogui_session_server_name(OguiSession *s);
/* After a connect, on the main thread: the names and addresses in the
 * server's certificate if none of them is the host of the URL, else NULL.
 * With the refusal BadCertificateHostNameInvalid, and with a session that
 * suppressHostNameInvalid let pass. A new connect or a disconnect forgets
 * them: an answer that one of those has overtaken has NULL */
const char *ogui_session_host_names(OguiSession *s);

/* Run `job` on the worker thread with the client; `done` gets its result
 * on the main thread. `free_data` (if any) frees job_data on the main
 * thread after `done`. Without a connection `done` gets BadNotConnected
 * and the job does not run. */
typedef UA_StatusCode (*OguiJobFunc)(UA_Client *c, gpointer job_data);
void ogui_session_run(OguiSession *s, OguiJobFunc job, gpointer job_data,
                      GDestroyNotify free_data, OguiDoneFunc done, gpointer data);

/* Calls ConditionRefresh (OPC 10000-9 §5.5.7) again: every Condition the
 * user may now receive is delivered as after connecting. */
void ogui_session_condition_refresh(OguiSession *s);

/* Signals (main thread):
 *   "event"            (OguiEvent *e)  every event of the Server object
 *   "connection-lost"  (guint status)  the session ended without
 *                                      ogui_session_disconnect
 *   "connection-replaced"              ogui_session_connect closes the
 *                                      session that was connected
 */

/* Fetch the server's certificate without trusting it (GetEndpoints over a
 * channel without security, which the server always offers for discovery,
 * OPC 10000-4 §5.4.4), for the "Trust this server?" question. `done` gets
 * the server's certificate (DER) of the SignAndEncrypt endpoint with the
 * strongest policy, without anything that follows it in that field, or NULL
 * and the status. */
typedef void (*OguiCertFunc)(GBytes *der, guint32 status, gpointer data);
void ogui_fetch_server_cert(const char *url, guint timeoutMs, OguiCertFunc done, gpointer data);
/* As ogui_fetch_server_cert, and then reads the CA certificates the server
 * sends in its OpenSecureChannel answer, with this session's certificate:
 * `done` then gets the server's certificate followed by them (DER, one after
 * the other). A server that sends none, or does not open that channel, gives
 * the certificate alone: CA certificates are taken from that answer only,
 * which is signed with the certificate's key. */
void ogui_session_fetch_server_cert(OguiSession *s, const char *url, guint timeoutMs,
                                    OguiCertFunc done, gpointer data);

/* Read a TrustList (OPC 10000-12 §7.8.2: Open for reading, Read until the
 * end, Close) on the worker thread. `trustList` is the NodeId of the
 * TrustList object, e.g. ServerConfiguration.CertificateGroups.
 * DefaultApplicationGroup.TrustList (ns=0;i=12642). The result is the
 * decoded TrustListDataType; free it with UA_TrustListDataType_delete. */
typedef void (*OguiTrustListFunc)(UA_TrustListDataType *tl, guint32 status, gpointer data);
void ogui_session_read_trust_list(OguiSession *s, UA_NodeId trustList, OguiTrustListFunc done,
                                  gpointer data);

G_END_DECLS

#endif
