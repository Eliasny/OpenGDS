/* OpenGDS Manager's data (src/ui/gds/ogm_data.h): what each user may call,
 * against a real opengdsd (tests/ui/run_manager.sh starts it and writes the
 * users).
 *   1. ogm_job_server and ogm_job_rights for admin, registrar, approver and
 *      operator: the bits, and the status bar's text for them
 *   2. the Role list offers AddIdentity and RemoveIdentity to the admin only
 *   3. the admin gives the operator a Role and takes it away again (OPC
 *      10000-18 §4.4.5, §4.4.6): the operator's open session reads the change
 * Usage: test_ogm_rights URL CA_DER CRL_DER PASSWORD_FILE
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/types.h>

#include <stdio.h>
#include <string.h>

#include "check.h"
#include "ogm_data.h"
#include "ogui_pki.h"
#include "ogui_session.h"

#include "common/banned.h"

#define ALL_MAY                                                                          \
    (OGM_MAY_REGISTER | OGM_MAY_UPDATE | OGM_MAY_UNREGISTER | OGM_MAY_REVOKE |           \
     OGM_MAY_TL_ADD | OGM_MAY_TL_REMOVE | OGM_MAY_TL_UPDATE | OGM_MAY_RESPOND |          \
     OGM_MAY_READ_REQUEST | OGM_MAY_ADD_USER | OGM_MAY_MODIFY_USER | OGM_MAY_REMOVE_USER)
#define CA_MAY (OGM_MAY_REVOKE | OGM_MAY_TL_ADD | OGM_MAY_TL_REMOVE | OGM_MAY_TL_UPDATE)

static const struct {
    const char *user;
    guint32 may;
    const char *text;
} users[] = {
    {"admin", ALL_MAY,
     "admin (DiscoveryAdmin, RegistrationAuthorityAdmin, CertificateAuthorityAdmin, "
     "SecurityAdmin)"},
    {"registrar", OGM_MAY_REGISTER | OGM_MAY_UPDATE | OGM_MAY_UNREGISTER | CA_MAY,
     "registrar (DiscoveryAdmin, CertificateAuthorityAdmin)"},
    {"approver", OGM_MAY_RESPOND | OGM_MAY_READ_REQUEST,
     "approver (RegistrationAuthorityAdmin)"},
    {"operator", 0, "operator"},
};
#define N_USERS (sizeof(users) / sizeof(users[0]))

static GMainLoop *loop;
static guint32 lastStatus;

static gboolean on_timeout(gpointer data) {
    (void)data;
    printf("timed out\n");
    lastStatus = UA_STATUSCODE_BADTIMEOUT;
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

static void on_done(OguiSession *s, guint32 status, gpointer data) {
    (void)s, (void)data;
    lastStatus = status;
    g_main_loop_quit(loop);
}

static void wait_loop(void) {
    guint t = g_timeout_add_seconds(30, on_timeout, NULL);
    g_main_loop_run(loop);
    g_source_remove(t);
}

static UA_StatusCode run(OguiSession *s, OguiJobFunc job, gpointer data) {
    ogui_session_run(s, job, data, NULL, on_done, NULL);
    wait_loop();
    return lastStatus;
}

static OguiSession *sign_in(const char *url, const char *user, const char *pw, GBytes *ca,
                            GBytes *crl, GBytes *own, GBytes *key) {
    OguiConnectParams *p = ogui_connect_params_new();
    p->url = g_strdup(url);
    p->kind = OGUI_SIGNIN_USERNAME;
    p->user = g_strdup(user);
    p->password = g_bytes_new(pw, strlen(pw));
    g_ptr_array_add(p->trust, g_bytes_ref(ca));
    g_ptr_array_add(p->crls, g_bytes_ref(crl));
    OguiSession *s = ogui_session_new(own, key);
    ogui_session_connect(s, p, on_done, NULL);
    ogui_connect_params_free(p);
    wait_loop();
    if(!CHECK_EQ_INT(lastStatus, UA_STATUSCODE_GOOD))
        printf("%s cannot sign in: %s\n", user, UA_StatusCode_name(lastStatus));
    return s;
}

/* The bits read again, as a Refresh does. */
static guint32 rights(OguiSession *s, UA_UInt16 ns) {
    ogm_rights_job j = {.ns = ns, .may = G_MAXUINT32};
    CHECK_EQ_INT(run(s, ogm_job_rights, &j), UA_STATUSCODE_GOOD);
    return j.may;
}

static void check_text(const char *user, guint32 may, const char *want) {
    char *t = ogm_user_text(user, may);
    printf("status bar: %s\n", t);
    CHECK(strcmp(t, want) == 0);
    g_free(t);
}

/* The first job after connecting; the GDS namespace goes to *ns. */
static void check_user(OguiSession *s, size_t i, UA_UInt16 *ns) {
    ogm_server_job j = {0};
    CHECK_EQ_INT(run(s, ogm_job_server, &j), UA_STATUSCODE_GOOD);
    *ns = j.ns;
    if(!CHECK_EQ_INT(j.roles, users[i].may))
        printf("%s may 0x%x, expected 0x%x\n", users[i].user, j.roles, users[i].may);
    CHECK_EQ_INT(rights(s, j.ns), users[i].may);
    check_text(users[i].user, j.roles, users[i].text);
    g_free(j.serverName);
}

/* The Role CertificateAuthorityAdmin, and whether the session may change the
 * identities of the Roles that have any, or of none. */
static UA_NodeId ca_role(OguiSession *s, gboolean may) {
    ogm_access_job *j = g_new0(ogm_access_job, 1);
    UA_NodeId id = UA_NODEID_NULL;
    CHECK_EQ_INT(run(s, ogm_job_load_access, j), UA_STATUSCODE_GOOD);
    CHECK(j->roles && j->roles->len > 0);
    for(guint i = 0; j->roles && i < j->roles->len; i++) {
        const ogm_role *r = g_ptr_array_index(j->roles, i);
        /* §4.3: these three take no identity rules of people */
        gboolean can = may && g_strcmp0(r->name, "Anonymous") != 0 &&
                       g_strcmp0(r->name, "AuthenticatedUser") != 0 &&
                       g_strcmp0(r->name, "TrustedApplication") != 0;
        if(!CHECK(!r->mayAdd == !can && !r->mayRemove == !can))
            printf("%s: mayAdd %d, mayRemove %d\n", r->name, r->mayAdd, r->mayRemove);
        if(g_strcmp0(r->name, "CertificateAuthorityAdmin") == 0)
            CHECK_EQ_INT(UA_NodeId_copy(&r->id, &id), UA_STATUSCODE_GOOD);
    }
    ogm_access_job_free(j);
    return id;
}

static void change_identity(OguiSession *admin, ogm_user_op op, const UA_NodeId *role) {
    ogm_user_job *j = ogm_user_job_new(op, "operator");
    CHECK_EQ_INT(UA_NodeId_copy(role, &j->role), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(run(admin, ogm_job_user, j), UA_STATUSCODE_GOOD);
    ogm_user_job_free(j);
}

int main(int argc, char **argv) {
    if(argc != 5) {
        fprintf(stderr, "usage: test_ogm_rights URL CA_DER CRL_DER PASSWORD_FILE\n");
        return 2;
    }
    GError *e = NULL;
    GBytes *ca = ogui_pki_load_der(argv[2], &e);
    g_clear_error(&e);
    GBytes *crl = ogui_pki_load_der(argv[3], &e);
    g_clear_error(&e);
    char *pw = NULL;
    GBytes *own = NULL, *key = NULL;
    CHECK(ca && crl && g_file_get_contents(argv[4], &pw, NULL, NULL));
    CHECK(ogui_pki_own("rights-test", &own, &key, &e));
    g_clear_error(&e);
    if(!ca || !crl || !pw || !own || !key)
        return CHECK_DONE();
    g_strchomp(pw);
    loop = g_main_loop_new(NULL, FALSE);

    /* every bit and no bit; the texts of each user's bits are checked below */
    check_text("root", ALL_MAY,
               "root (DiscoveryAdmin, RegistrationAuthorityAdmin, CertificateAuthorityAdmin, "
               "SecurityAdmin)");
    check_text("nobody", 0, "nobody");
    check_text("x", OGM_MAY_REGISTER, "x (DiscoveryAdmin)");
    check_text("x", OGM_MAY_REGISTER | OGM_REGISTER_PROVES_NO_ROLE, "x");

    OguiSession *s[N_USERS];
    UA_UInt16 ns = 0;
    for(size_t i = 0; i < N_USERS; i++) {
        s[i] = sign_in(argv[1], users[i].user, pw, ca, crl, own, key);
        check_user(s[i], i, &ns);
    }
    OguiSession *admin = s[0], *operator = s[N_USERS - 1];

    UA_NodeId none = ca_role(operator, FALSE);
    UA_NodeId role = ca_role(admin, TRUE);
    CHECK(!UA_NodeId_isNull(&role));

    change_identity(admin, OGM_ROLE_ADD_IDENTITY, &role);
    CHECK_EQ_INT(rights(operator, ns), CA_MAY);
    check_text("operator", rights(operator, ns), "operator (CertificateAuthorityAdmin)");
    change_identity(admin, OGM_ROLE_REMOVE_IDENTITY, &role);
    CHECK_EQ_INT(rights(operator, ns), 0);

    UA_NodeId_clear(&none);
    UA_NodeId_clear(&role);
    for(size_t i = 0; i < N_USERS; i++) {
        ogui_session_disconnect(s[i]);
        g_object_unref(s[i]);
    }
    g_bytes_unref(own);
    g_bytes_unref(key);
    g_bytes_unref(ca);
    g_bytes_unref(crl);
    g_free(pw);
    g_main_loop_unref(loop);
    return CHECK_DONE();
}
