/* OpenGDS Manager pages - what the pages read from and do on a GDS, as
 * jobs for OguiSession (ogui_session_run): each runs on the session's
 * worker thread with the UA_Client, fills its job struct and returns a
 * StatusCode; the page reads the struct in the done callback on the main
 * thread. No GTK here, so the tests run the jobs against a real opengdsd.
 *
 * Everything is standard OPC UA, except GetCertificateRequest, OpenGDS's
 * read of a waiting request (docs/opengdsd.md, "Approvals"):
 *   applications  OPC 10000-12 §6.5 Directory: QueryApplications,
 *                 FindApplications, RegisterApplication,
 *                 UpdateApplication, UnregisterApplication
 *   certificates  §7.9 GetCertificates, RevokeCertificate
 *   requests      OPC 10000-9 §5.6 DialogCondition Respond2
 *   trust list    §7.8.2 TrustListType AddCertificate, RemoveCertificate,
 *                 Open / Write / CloseAndUpdate (reading: ogui_session)
 *   users, roles  OPC 10000-18 §5 UserManagement, §4 RoleSet
 *   audit history OPC 10000-11 §6.5 HistoryRead of events (ReadEventDetails)
 * The UASM Manager uses the same jobs on its cluster.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGM_DATA_H
#define OPENGDS_UI_OGM_DATA_H

#include <gio/gio.h>
#include <glib.h>
#include <open62541/client.h>
#include <open62541/types_gds_generated.h>

G_BEGIN_DECLS

/* ---- the server ---- */

typedef struct {
    UA_UInt16 ns;        /* the GDS namespace (http://opcfoundation.org/UA/GDS/) */
    char *serverName;    /* the GDS's ApplicationName, for the tree */
    guint32 roles;       /* OGM_MAY_*: what the session may call (the field keeps its first name) */
    gboolean rightsRead; /* FALSE: reading them failed, roles is 0 */
} ogm_server_job;

/* What the session may call: one bit per method, TRUE when the server
 * answers TRUE for the method's UserExecutable attribute (OPC 10000-3
 * §5.7.1: "currently executable taking user access rights into account").
 * A bit says that and no more: a button is enabled by the bit of the
 * method it calls, and no Role is read from a bit except by
 * ogm_user_text. A node the server does not have leaves its bit clear. */
#define OGM_MAY_REGISTER (1u << 0)     /* Directory RegisterApplication */
#define OGM_MAY_REVOKE (1u << 1)       /* Directory RevokeCertificate */
#define OGM_MAY_RESPOND (1u << 2)      /* DialogConditionType Respond2 */
#define OGM_MAY_ADD_USER (1u << 3)     /* UserManagement AddUser */
#define OGM_MAY_UPDATE (1u << 4)       /* Directory UpdateApplication */
#define OGM_MAY_UNREGISTER (1u << 5)   /* Directory UnregisterApplication */
#define OGM_MAY_TL_ADD (1u << 6)       /* TrustList AddCertificate */
#define OGM_MAY_TL_REMOVE (1u << 7)    /* TrustList RemoveCertificate */
#define OGM_MAY_TL_UPDATE (1u << 8)    /* TrustList CloseAndUpdate */
#define OGM_MAY_READ_REQUEST (1u << 9) /* Approvals GetCertificateRequest */
#define OGM_MAY_MODIFY_USER (1u << 10) /* UserManagement ModifyUser */
#define OGM_MAY_REMOVE_USER (1u << 11) /* UserManagement RemoveUser */
/* Set with OGM_MAY_REGISTER, on a server that answers that bit for others
 * than DiscoveryAdmins too: its Property Directory.RegisterNeedsDiscoveryAdmin
 * reads FALSE, or whether it has one could not be read. */
#define OGM_REGISTER_PROVES_NO_ROLE (1u << 12)
/* The first names of four of the bits, for programs that still use them. */
#define OGM_ROLE_DISCOVERY_ADMIN OGM_MAY_REGISTER
#define OGM_ROLE_CA_ADMIN OGM_MAY_REVOKE
#define OGM_ROLE_RA_ADMIN OGM_MAY_RESPOND
#define OGM_ROLE_SECURITY_ADMIN OGM_MAY_ADD_USER

/* Bind the GDS namespace and its DataTypes to the client, read the GDS's
 * name and what the session may call. First job after connecting. */
UA_StatusCode ogm_job_server(UA_Client *c, gpointer job);

typedef struct {
    UA_UInt16 ns;  /* the GDS namespace */
    guint32 may;   /* OGM_MAY_*, out */
} ogm_rights_job;

/* What the session may call, read again (Refresh): a session's Roles can
 * change while it is open (OPC 10000-18 §4.4.1). */
UA_StatusCode ogm_job_rights(UA_Client *c, gpointer job);

/* The status bar's text for the user: the name and, in brackets, the
 * administrator Roles the bits prove, "dana (DiscoveryAdmin,
 * SecurityAdmin)". An OpenGDS server that answers per session
 * (docs/opengds-manager.md) lets only one Role call each of these:
 * RegisterApplication DiscoveryAdmin, Respond2 on a certificate request
 * RegistrationAuthorityAdmin, RevokeCertificate CertificateAuthorityAdmin,
 * AddUser SecurityAdmin. No method proves another Role, so no other is
 * named. With OGM_REGISTER_PROVES_NO_ROLE RegisterApplication proves none.
 * Free the text with g_free. */
char *ogm_user_text(const char *user, guint32 may);

/* ---- applications ---- */

typedef struct {
    UA_NodeId id;           /* ApplicationId */
    char *idText;
    char *name, *uri, *productUri;
    UA_ApplicationType type;
    GStrv discoveryUrls;
    GStrv capabilities;
    GPtrArray *certs;       /* GBytes DER: current certificates (GetCertificates) */
    UA_StatusCode certsStatus; /* why certs is empty, when it is */
} ogm_app;

void ogm_app_free(gpointer app);
const char *ogm_app_type_text(UA_ApplicationType t);

typedef struct {
    UA_UInt16 ns;
    GPtrArray *apps; /* ogm_app, out, sorted by name */
} ogm_apps_job;

/* Every registered application with its record and current certificates. */
UA_StatusCode ogm_job_load_apps(UA_Client *c, gpointer job);
void ogm_apps_job_free(gpointer job);

typedef enum { OGM_APP_REGISTER = 0, OGM_APP_UPDATE, OGM_APP_UNREGISTER } ogm_app_op;

typedef struct {
    UA_UInt16 ns;
    ogm_app_op op;
    UA_ApplicationRecordDataType rec; /* REGISTER, UPDATE; UNREGISTER uses applicationId */
    UA_NodeId newId;                  /* REGISTER: out */
} ogm_app_edit_job;

ogm_app_edit_job *ogm_app_edit_job_new(UA_UInt16 ns, ogm_app_op op);
/* Fill rec from the form's texts; discovery URLs and capabilities are
 * comma- or line-separated. */
gboolean ogm_app_edit_set(ogm_app_edit_job *j, const char *name, const char *uri,
                          const char *productUri, UA_ApplicationType type,
                          const char *discoveryUrls, const char *capabilities);
UA_StatusCode ogm_job_app_edit(UA_Client *c, gpointer job);
void ogm_app_edit_job_free(gpointer job);

typedef struct {
    UA_UInt16 ns;
    UA_NodeId appId;
    GBytes *cert;
} ogm_revoke_job;

UA_StatusCode ogm_job_revoke(UA_Client *c, gpointer job);
void ogm_revoke_job_free(gpointer job);

/* ---- certificate requests ---- */

typedef struct {
    UA_UInt16 ns;
    UA_NodeId requestId;   /* the dialog's ConditionId, ns=1;g=<RequestId> */
    /* out */
    UA_NodeId appId, group, certType;
    GBytes *csr;
    UA_ApplicationRecordDataType rec; /* the registration (FindApplications) */
    gboolean hasRec;
    GPtrArray *certs;      /* GBytes: the application's current certificates */
} ogm_request_job;

/* GetCertificateRequest, then the registration and current certificates
 * of its application. */
UA_StatusCode ogm_job_request(UA_Client *c, gpointer job);
void ogm_request_job_free(gpointer job);

typedef struct {
    UA_NodeId condition;
    UA_Int32 response;     /* 0 Approve, 1 Reject (OpenGDS ResponseOptionSet) */
    char *comment;
} ogm_respond_job;

UA_StatusCode ogm_job_respond(UA_Client *c, gpointer job);
void ogm_respond_job_free(gpointer job);

/* ---- trust list ---- */

UA_NodeId ogm_trust_list_id(UA_UInt16 ns); /* Directory DefaultApplicationGroup */

typedef enum {
    OGM_TL_ADD_CERT = 0, /* AddCertificate */
    OGM_TL_REMOVE_CERT,  /* RemoveCertificate */
    OGM_TL_WRITE,        /* the lists of tl, by its SpecifiedLists */
    OGM_TL_ADD_CA,       /* a CA certificate, by writing its list */
    OGM_TL_ADD_CRL       /* a revocation list, by writing its list */
} ogm_tl_op;

/* What a job that answers Good did. */
typedef enum { OGM_TL_WRITTEN = 0, OGM_TL_ALREADY, OGM_TL_SERVER_KEEPS } ogm_tl_result;

typedef struct {
    UA_UInt16 ns;
    ogm_tl_op op;
    GBytes *cert;           /* ADD_CERT, ADD_CA */
    GBytes *crl;            /* ADD_CRL */
    char *thumbprint;       /* REMOVE_CERT: SHA-1, hex without spaces */
    gboolean trusted;       /* ADD_CERT, ADD_CA, REMOVE_CERT: trusted, or issuer */
    UA_TrustListDataType tl; /* WRITE: the lists */
    ogm_tl_result result;   /* out */
} ogm_tl_job;

UA_StatusCode ogm_job_trust_list(UA_Client *c, gpointer job);
void ogm_tl_job_free(gpointer job);

/* A way to add a certificate: the button's text and the job's op. */
typedef struct {
    const char *label;
    ogm_tl_op op;
    gboolean trusted;
} ogm_tl_choice;

/* The ways this session (OGM_MAY_*) can add the certificate: fills out and
 * returns their number. */
guint ogm_tl_add_choices(gboolean isCa, guint32 may, ogm_tl_choice out[2]);

/* What to say after a job of op: the message's heading and, when there is a
 * sentence of its own for the outcome, the text (NULL: the status code's). */
void ogm_tl_message(ogm_tl_op op, ogm_tl_result result, UA_StatusCode status,
                    const char **heading, const char **text);

/* A certificate or revocation list from a file, DER or PEM, as DER. A file
 * longer than the cap is not read; more DER than a server takes is refused. */
#define OGM_MAX_CERT_FILE ((size_t)256 * 1024)
#define OGM_MAX_CRL_FILE ((size_t)8 * 1024 * 1024)
GBytes *ogm_load_pki_file(GFile *f, gboolean crl, GError **err);

/* ---- users and roles ---- */

typedef struct {
    UA_NodeId id;
    char *name;                       /* BrowseName */
    UA_IdentityMappingRuleType *ids;  /* Identities */
    size_t idsN;
    UA_StatusCode idsStatus;
    /* may the session call the Role's AddIdentity, RemoveIdentity (their
     * UserExecutable attribute)? */
    gboolean mayAdd, mayRemove;
} ogm_role;

void ogm_role_free(gpointer role);

typedef struct {
    UA_UserManagementDataType *users;
    size_t usersN;
    UA_StatusCode usersStatus;
    GPtrArray *roles; /* ogm_role */
    /* the server's PasswordLength (ogm_pw_range) */
    gboolean pwKnown;
    guint pwMin, pwMax;
} ogm_access_job;

/* The bounds of a PasswordLength (OPC 10000-18 §5.2.1) a form can name:
 * whole numbers, 0 <= low <= high, 1 <= high <= 4096. */
gboolean ogm_pw_range(const UA_Range *r, guint *low, guint *high);

UA_StatusCode ogm_job_load_access(UA_Client *c, gpointer job);
void ogm_access_job_free(gpointer job);

/* Does the role have this identity rule (OPC 10000-18 §4.4.2)? A
 * Thumbprint compares without regard to case. */
gboolean ogm_role_has_identity(const ogm_role *r, UA_IdentityCriteriaType type,
                               const char *criteria);

typedef enum {
    OGM_USER_ADD = 0,
    OGM_USER_MODIFY,
    OGM_USER_REMOVE,
    OGM_ROLE_ADD_IDENTITY,
    OGM_ROLE_REMOVE_IDENTITY
} ogm_user_op;

typedef struct {
    ogm_user_op op;
    char *user;
    char *password;          /* ADD, MODIFY (setPassword): wiped when freed */
    gboolean setPassword, setConfig, setDescription;
    UA_UInt32 config;        /* UserConfigurationMask */
    char *description;
    UA_NodeId role;          /* ROLE_*: the role object */
    UA_IdentityCriteriaType criteriaType; /* ROLE_*: UserName or Thumbprint */
} ogm_user_job;

ogm_user_job *ogm_user_job_new(ogm_user_op op, const char *user);
UA_StatusCode ogm_job_user(UA_Client *c, gpointer job);
void ogm_user_job_free(gpointer job);

/* ---- audit history ---- */

typedef struct {
    gint64 time;          /* Unix microseconds */
    char *eventType;      /* BrowseName of the EventType */
    char *sourceName;
    char *message;
    char *clientUserId;
    gboolean statusKnown, status;
    guint16 severity;
} ogm_audit_record;

void ogm_audit_record_free(gpointer rec);

typedef struct {
    gint64 from, to;      /* Unix microseconds; the range to read */
    guint max;            /* most records (0: 10,000) */
    GPtrArray *records;   /* ogm_audit_record, out, oldest first */
    gboolean more;        /* out: the server has more in the range */
} ogm_history_job;

/* HistoryRead of the Server object's audit events in [from, to). */
UA_StatusCode ogm_job_history(UA_Client *c, gpointer job);
void ogm_history_job_free(gpointer job);

G_END_DECLS

#endif
