/* OpenGDS Manager pages - jobs on a GDS (ogm_data.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogm_data.h"

#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <string.h>

#include "client/gdsc_gds.h"
#include "common/limits.h"
#include "common/banned.h"

#define APP_NS 1 /* the server's own namespace: Approvals */
#define GET_REQUEST "Approvals.GetCertificateRequest"
#define QUERY_PAGE 200u
#define MAX_PROBES 16 /* UserExecutable attributes in one Read */
#define TL_METHOD(ns, m) UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_##m)

static char *ua_strdup(const UA_String *s) {
    return s && s->data ? g_strndup((const char *)s->data, s->length) : g_strdup("");
}

static char *nodeid_text(const UA_NodeId *id) {
    UA_String s = UA_STRING_NULL;
    if(UA_NodeId_print(id, &s) != UA_STATUSCODE_GOOD)
        return g_strdup("");
    char *out = ua_strdup(&s);
    UA_String_clear(&s);
    return out;
}

static GStrv strv_from(const UA_String *a, size_t n) {
    GStrv v = g_new0(char *, n + 1);
    for(size_t i = 0; i < n; i++)
        v[i] = ua_strdup(&a[i]);
    return v;
}

static GPtrArray *bytes_array(void) {
    return g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
}

/* ---- the server ---- */

/* One Read of the UserExecutable attribute of n methods (n <= MAX_PROBES):
 * out[i] is TRUE only when the server answered TRUE for ids[i]. */
static UA_StatusCode read_some(UA_Client *c, const UA_NodeId *ids, size_t n, gboolean *out) {
    UA_ReadValueId rv[MAX_PROBES];
    for(size_t i = 0; i < n; i++) {
        UA_ReadValueId_init(&rv[i]);
        rv[i].nodeId = ids[i]; /* borrowed */
        rv[i].attributeId = UA_ATTRIBUTEID_USEREXECUTABLE;
    }
    UA_ReadRequest req;
    UA_ReadRequest_init(&req);
    req.timestampsToReturn = UA_TIMESTAMPSTORETURN_NEITHER;
    req.nodesToRead = rv;
    req.nodesToReadSize = n;
    UA_ReadResponse res = UA_Client_Service_read(c, req);
    UA_StatusCode r = res.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD && res.resultsSize != n)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        const UA_DataValue *dv = &res.results[i];
        out[i] = (!dv->hasStatus || dv->status == UA_STATUSCODE_GOOD) && dv->hasValue &&
                 UA_Variant_hasScalarType(&dv->value, &UA_TYPES[UA_TYPES_BOOLEAN]) &&
                 *(const UA_Boolean *)dv->value.data;
    }
    UA_ReadResponse_clear(&res);
    return r;
}

/* The same, also for a server that takes fewer nodes in one Read
 * (Bad_TooManyOperations, its MaxNodesPerRead): one at a time then. */
static UA_StatusCode read_user_executable(UA_Client *c, const UA_NodeId *ids, size_t n,
                                          gboolean *out) {
    for(size_t i = 0; i < n; i++)
        out[i] = FALSE;
    if(n == 0 || n > MAX_PROBES)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_StatusCode r = read_some(c, ids, n, out);
    if(r != UA_STATUSCODE_BADTOOMANYOPERATIONS)
        return r;
    r = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < n && r == UA_STATUSCODE_GOOD; i++)
        r = read_some(c, &ids[i], 1, &out[i]);
    return r;
}

/* What the session may call (OGM_MAY_*): the methods behind the buttons,
 * each asked for itself. On failure nothing is proven and *may is 0. */
static UA_StatusCode read_rights(UA_Client *c, UA_UInt16 ns, guint32 *may) {
    const struct {
        UA_NodeId method;
        guint32 bit;
    } probes[] = {
        {UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION), OGM_MAY_REGISTER},
        {UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_UPDATEAPPLICATION), OGM_MAY_UPDATE},
        {UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION), OGM_MAY_UNREGISTER},
        {UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_REVOKECERTIFICATE), OGM_MAY_REVOKE},
        {TL_METHOD(ns, ADDCERTIFICATE), OGM_MAY_TL_ADD},
        {TL_METHOD(ns, REMOVECERTIFICATE), OGM_MAY_TL_REMOVE},
        {TL_METHOD(ns, CLOSEANDUPDATE), OGM_MAY_TL_UPDATE},
        {UA_NODEID_NUMERIC(0, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2), OGM_MAY_RESPOND},
        {UA_NODEID_STRING(APP_NS, GET_REQUEST), OGM_MAY_READ_REQUEST},
        {UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT_ADDUSER), OGM_MAY_ADD_USER},
        {UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT_MODIFYUSER), OGM_MAY_MODIFY_USER},
        {UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT_REMOVEUSER), OGM_MAY_REMOVE_USER},
    };
    UA_NodeId ids[G_N_ELEMENTS(probes)];
    gboolean yes[G_N_ELEMENTS(probes)];
    for(size_t i = 0; i < G_N_ELEMENTS(probes); i++)
        ids[i] = probes[i].method;
    *may = 0;
    UA_StatusCode r = read_user_executable(c, ids, G_N_ELEMENTS(probes), yes);
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < G_N_ELEMENTS(probes); i++)
        if(yes[i])
            *may |= probes[i].bit;
    return r;
}

UA_StatusCode ogm_job_server(UA_Client *c, gpointer data) {
    ogm_server_job *j = data;
    UA_StatusCode r = gdsc_gds_bind(c, &j->ns);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Variant v;
    UA_Variant_init(&v);
    if(UA_Client_readValueAttribute(c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_BUILDINFO_PRODUCTNAME),
                                    &v) == UA_STATUSCODE_GOOD &&
       UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_STRING]))
        j->serverName = ua_strdup(v.data);
    UA_Variant_clear(&v);
    if(read_rights(c, j->ns, &j->roles) != UA_STATUSCODE_GOOD)
        j->roles = 0; /* nothing proven: no button until a Refresh answers */
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode ogm_job_rights(UA_Client *c, gpointer data) {
    ogm_rights_job *j = data;
    return read_rights(c, j->ns, &j->may);
}

char *ogm_user_text(const char *user, guint32 may) {
    static const struct {
        guint32 bit;
        const char *role;
    } proves[] = {{OGM_MAY_REGISTER, "DiscoveryAdmin"},
                  {OGM_MAY_RESPOND, "RegistrationAuthorityAdmin"},
                  {OGM_MAY_REVOKE, "CertificateAuthorityAdmin"},
                  {OGM_MAY_ADD_USER, "SecurityAdmin"}};
    const char *roles[G_N_ELEMENTS(proves) + 1] = {NULL};
    size_t n = 0;
    for(size_t i = 0; i < G_N_ELEMENTS(proves); i++)
        if(may & proves[i].bit)
            roles[n++] = proves[i].role;
    const char *name = user ? user : "";
    if(n == 0)
        return g_strdup(name);
    char *list = g_strjoinv(", ", (char **)(uintptr_t)roles);
    char *t = g_strdup_printf("%s (%s)", name, list);
    g_free(list);
    return t;
}

/* ---- applications ---- */

void ogm_app_free(gpointer p) {
    ogm_app *a = p;
    if(!a)
        return;
    UA_NodeId_clear(&a->id);
    g_free(a->idText);
    g_free(a->name);
    g_free(a->uri);
    g_free(a->productUri);
    g_strfreev(a->discoveryUrls);
    g_strfreev(a->capabilities);
    if(a->certs)
        g_ptr_array_unref(a->certs);
    g_free(a);
}

const char *ogm_app_type_text(UA_ApplicationType t) {
    switch(t) {
    case UA_APPLICATIONTYPE_SERVER:
        return "Server";
    case UA_APPLICATIONTYPE_CLIENT:
        return "Client";
    case UA_APPLICATIONTYPE_CLIENTANDSERVER:
        return "ClientAndServer";
    case UA_APPLICATIONTYPE_DISCOVERYSERVER:
        return "DiscoveryServer";
    case __UA_APPLICATIONTYPE_FORCE32BIT:
    default:
        return "";
    }
}

static const UA_LocalizedText *first_name(const UA_LocalizedText *n, size_t len) {
    for(size_t i = 0; i < len; i++)
        if(n[i].text.length)
            return &n[i];
    return NULL;
}

static ogm_app *app_from_record(const UA_ApplicationRecordDataType *rec) {
    ogm_app *a = g_new0(ogm_app, 1);
    (void)UA_NodeId_copy(&rec->applicationId, &a->id);
    a->idText = nodeid_text(&rec->applicationId);
    const UA_LocalizedText *n = first_name(rec->applicationNames, rec->applicationNamesSize);
    a->uri = ua_strdup(&rec->applicationUri);
    a->name = n ? ua_strdup(&n->text) : g_strdup(a->uri);
    a->productUri = ua_strdup(&rec->productUri);
    a->type = rec->applicationType;
    a->discoveryUrls = strv_from(rec->discoveryUrls, rec->discoveryUrlsSize);
    a->capabilities = strv_from(rec->serverCapabilities, rec->serverCapabilitiesSize);
    a->certs = bytes_array();
    return a;
}

static GPtrArray *current_certs(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                UA_StatusCode *status) {
    GPtrArray *out = bytes_array();
    UA_NodeId *types = NULL;
    UA_ByteString *certs = NULL;
    size_t n = 0;
    *status = gdsc_get_certificates(c, ns, appId, NULL, &types, &certs, &n);
    for(size_t i = 0; i < n; i++)
        if(certs[i].length)
            g_ptr_array_add(out, g_bytes_new(certs[i].data, certs[i].length));
    if(n) {
        UA_Array_delete(types, n, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Array_delete(certs, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    return out;
}

static gint by_name(gconstpointer a, gconstpointer b) {
    const ogm_app *x = *(ogm_app *const *)a, *y = *(ogm_app *const *)b;
    return g_utf8_collate(x->name, y->name);
}

UA_StatusCode ogm_job_load_apps(UA_Client *c, gpointer data) {
    ogm_apps_job *j = data;
    j->apps = g_ptr_array_new_with_free_func(ogm_app_free);
    UA_UInt32 start = 0;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    do {
        UA_ApplicationDescription *d = NULL;
        size_t n = 0;
        UA_UInt32 next = 0;
        r = gdsc_query_applications(c, j->ns, start, QUERY_PAGE, &d, &n, &next);
        for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
            char *uri = ua_strdup(&d[i].applicationUri);
            UA_ApplicationRecordDataType *recs = NULL;
            size_t rn = 0;
            /* the record holds the ApplicationId, product, capabilities */
            if(gdsc_find_applications(c, j->ns, uri, &recs, &rn) == UA_STATUSCODE_GOOD) {
                for(size_t k = 0; k < rn; k++) {
                    ogm_app *a = app_from_record(&recs[k]);
                    g_ptr_array_unref(a->certs);
                    a->certs = current_certs(c, j->ns, &a->id, &a->certsStatus);
                    g_ptr_array_add(j->apps, a);
                }
                if(rn)
                    UA_Array_delete(recs, rn, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
            }
            g_free(uri);
        }
        if(n)
            UA_Array_delete(d, n, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
        /* NextRecordId continues; a server that repeats itself ends here */
        start = next > start ? next : 0;
    } while(r == UA_STATUSCODE_GOOD && start != 0 && j->apps->len < 100000);
    g_ptr_array_sort(j->apps, by_name);
    return r;
}

void ogm_apps_job_free(gpointer p) {
    ogm_apps_job *j = p;
    if(j && j->apps)
        g_ptr_array_unref(j->apps);
    g_free(j);
}

ogm_app_edit_job *ogm_app_edit_job_new(UA_UInt16 ns, ogm_app_op op) {
    ogm_app_edit_job *j = g_new0(ogm_app_edit_job, 1);
    j->ns = ns;
    j->op = op;
    UA_ApplicationRecordDataType_init(&j->rec);
    return j;
}

static UA_StatusCode split_into(const char *text, UA_String **out, size_t *n) {
    *out = NULL;
    *n = 0;
    if(!text)
        return UA_STATUSCODE_GOOD;
    char **parts = g_regex_split_simple("[,\\n]", text, 0, 0);
    size_t k = 0;
    for(char **p = parts; *p; p++)
        k++;
    UA_String *arr = k ? UA_Array_new(k, &UA_TYPES[UA_TYPES_STRING]) : NULL;
    size_t m = 0;
    for(char **p = parts; arr && *p; p++) {
        char *t = g_strstrip(*p);
        if(*t)
            arr[m++] = UA_STRING_ALLOC(t);
    }
    g_strfreev(parts);
    if(m == 0) {
        if(arr)
            UA_Array_delete(arr, k, &UA_TYPES[UA_TYPES_STRING]);
        return UA_STATUSCODE_GOOD;
    }
    *out = arr;
    *n = m; /* the unused tail is empty: UA_Array_delete with n frees what is set */
    return UA_STATUSCODE_GOOD;
}

gboolean ogm_app_edit_set(ogm_app_edit_job *j, const char *name, const char *uri,
                          const char *productUri, UA_ApplicationType type,
                          const char *discoveryUrls, const char *capabilities) {
    UA_ApplicationRecordDataType *r = &j->rec;
    UA_String_clear(&r->applicationUri);
    UA_String_clear(&r->productUri);
    if(r->applicationNamesSize)
        UA_Array_delete(r->applicationNames, r->applicationNamesSize, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(r->discoveryUrlsSize)
        UA_Array_delete(r->discoveryUrls, r->discoveryUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
    if(r->serverCapabilitiesSize)
        UA_Array_delete(r->serverCapabilities, r->serverCapabilitiesSize, &UA_TYPES[UA_TYPES_STRING]);
    r->applicationNames = NULL;
    r->applicationNamesSize = 0;
    r->applicationUri = UA_STRING_ALLOC(uri ? uri : "");
    r->productUri = UA_STRING_ALLOC(productUri ? productUri : "");
    r->applicationType = type;
    if(name && *name) {
        r->applicationNames = UA_LocalizedText_new();
        if(!r->applicationNames)
            return FALSE;
        *r->applicationNames = UA_LOCALIZEDTEXT_ALLOC("en", name);
        r->applicationNamesSize = 1;
    }
    return split_into(discoveryUrls, &r->discoveryUrls, &r->discoveryUrlsSize) == UA_STATUSCODE_GOOD &&
           split_into(capabilities, &r->serverCapabilities, &r->serverCapabilitiesSize) ==
               UA_STATUSCODE_GOOD;
}

UA_StatusCode ogm_job_app_edit(UA_Client *c, gpointer data) {
    ogm_app_edit_job *j = data;
    switch(j->op) {
    case OGM_APP_REGISTER:
        return gdsc_register_application(c, j->ns, &j->rec, &j->newId);
    case OGM_APP_UPDATE:
        return gdsc_update_application(c, j->ns, &j->rec);
    case OGM_APP_UNREGISTER:
        return gdsc_unregister_application(c, j->ns, &j->rec.applicationId);
    default:
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    }
}

void ogm_app_edit_job_free(gpointer p) {
    ogm_app_edit_job *j = p;
    if(!j)
        return;
    UA_ApplicationRecordDataType_clear(&j->rec);
    UA_NodeId_clear(&j->newId);
    g_free(j);
}

UA_StatusCode ogm_job_revoke(UA_Client *c, gpointer data) {
    ogm_revoke_job *j = data;
    gsize len = 0;
    const void *d = g_bytes_get_data(j->cert, &len);
    gds_buf b = {(uint8_t *)(uintptr_t)d, len};
    return gdsc_revoke_certificate(c, j->ns, &j->appId, &b);
}

void ogm_revoke_job_free(gpointer p) {
    ogm_revoke_job *j = p;
    if(!j)
        return;
    UA_NodeId_clear(&j->appId);
    if(j->cert)
        g_bytes_unref(j->cert);
    g_free(j);
}

/* ---- certificate requests ---- */

/* HistoryRead: open62541 has the client service only with
 * UA_ENABLE_HISTORIZING, which OpenGDS builds with (the server serves its
 * audit history). Without it the page shows live records only. */
static UA_HistoryReadResponse history_read(UA_Client *c, const UA_HistoryReadRequest *req) {
#ifdef UA_ENABLE_HISTORIZING
    return UA_Client_Service_historyRead(c, *req);
#else
    (void)c, (void)req;
    UA_HistoryReadResponse res;
    UA_HistoryReadResponse_init(&res);
    res.responseHeader.serviceResult = UA_STATUSCODE_BADSERVICEUNSUPPORTED;
    return res;
#endif
}

static UA_StatusCode out_nodeid(const UA_Variant *v, UA_NodeId *out) {
    if(!UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_NODEID]))
        return UA_STATUSCODE_BADUNEXPECTEDERROR;
    return UA_NodeId_copy(v->data, out);
}

UA_StatusCode ogm_job_request(UA_Client *c, gpointer data) {
    ogm_request_job *j = data;
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, &j->requestId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_STRING(APP_NS, "Approvals"),
                                     UA_NODEID_STRING(APP_NS, GET_REQUEST), 1, &in, &outN, &out);
    if(r == UA_STATUSCODE_GOOD && outN < 4)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD)
        r = out_nodeid(&out[0], &j->appId);
    if(r == UA_STATUSCODE_GOOD)
        r = out_nodeid(&out[1], &j->group);
    if(r == UA_STATUSCODE_GOOD)
        r = out_nodeid(&out[2], &j->certType);
    if(r == UA_STATUSCODE_GOOD) {
        if(!UA_Variant_hasScalarType(&out[3], &UA_TYPES[UA_TYPES_BYTESTRING]))
            r = UA_STATUSCODE_BADUNEXPECTEDERROR;
        else {
            const UA_ByteString *b = out[3].data;
            j->csr = g_bytes_new(b->data, b->length);
        }
    }
    if(out)
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* GetApplication (§6.5.7) is not in every GDS: FindApplications by the
     * request's application, matched by ApplicationId */
    UA_Variant appIn, *appOut = NULL;
    size_t appOutN = 0;
    UA_Variant_setScalar(&appIn, &j->appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode g = UA_Client_call(c, UA_NODEID_NUMERIC(j->ns, UA_GDSID_DIRECTORY),
                                     UA_NODEID_NUMERIC(j->ns, UA_GDSID_DIRECTORY_GETAPPLICATION), 1,
                                     &appIn, &appOutN, &appOut);
    if(g == UA_STATUSCODE_GOOD && appOutN >= 1 &&
       UA_Variant_hasScalarType(&appOut[0], &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]) &&
       UA_ApplicationRecordDataType_copy(appOut[0].data, &j->rec) == UA_STATUSCODE_GOOD)
        j->hasRec = TRUE;
    if(appOut)
        UA_Array_delete(appOut, appOutN, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_StatusCode cs = UA_STATUSCODE_GOOD;
    j->certs = current_certs(c, j->ns, &j->appId, &cs);
    return UA_STATUSCODE_GOOD;
}

void ogm_request_job_free(gpointer p) {
    ogm_request_job *j = p;
    if(!j)
        return;
    UA_NodeId_clear(&j->requestId);
    UA_NodeId_clear(&j->appId);
    UA_NodeId_clear(&j->group);
    UA_NodeId_clear(&j->certType);
    if(j->csr)
        g_bytes_unref(j->csr);
    UA_ApplicationRecordDataType_clear(&j->rec);
    if(j->certs)
        g_ptr_array_unref(j->certs);
    g_free(j);
}

UA_StatusCode ogm_job_respond(UA_Client *c, gpointer data) {
    ogm_respond_job *j = data;
    UA_LocalizedText comment = j->comment && *j->comment
                                   ? UA_LOCALIZEDTEXT("en", j->comment)
                                   : (UA_LocalizedText){UA_STRING_NULL, UA_STRING_NULL};
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], &j->response, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&in[1], &comment, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    UA_StatusCode r = UA_Client_call(c, j->condition,
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2), 2,
                                     in, &outN, &out);
    if(out)
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

void ogm_respond_job_free(gpointer p) {
    ogm_respond_job *j = p;
    if(!j)
        return;
    UA_NodeId_clear(&j->condition);
    g_free(j->comment);
    g_free(j);
}

/* ---- trust list ---- */

UA_NodeId ogm_trust_list_id(UA_UInt16 ns) {
    return UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
}

static UA_StatusCode tl_call(UA_Client *c, UA_UInt16 ns, UA_NodeId method, size_t inN,
                             UA_Variant *in, UA_Variant **out, size_t *outN) {
    *out = NULL;
    *outN = 0;
    return UA_Client_call(c, ogm_trust_list_id(ns), method, inN, in, outN, out);
}

static void out_free(UA_Variant *out, size_t n) {
    if(out)
        UA_Array_delete(out, n, &UA_TYPES[UA_TYPES_VARIANT]);
}

/* Open(Write + EraseExisting), Write in chunks, CloseAndUpdate (OPC
 * 10000-12 §7.8.2.2-3, OPC 10000-20 §4.2). */
static UA_StatusCode tl_write(UA_Client *c, UA_UInt16 ns, const UA_TrustListDataType *tl) {
    UA_ByteString file = UA_BYTESTRING_NULL;
    UA_StatusCode r = UA_encodeBinary(tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &file, NULL);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Byte mode = 0x06; /* Write | EraseExisting */
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], &mode, &UA_TYPES[UA_TYPES_BYTE]);
    r = tl_call(c, ns, TL_METHOD(ns, OPEN), 1, in, &out, &outN);
    UA_UInt32 handle = 0;
    if(r == UA_STATUSCODE_GOOD && (outN < 1 || !UA_Variant_hasScalarType(&out[0], &UA_TYPES[UA_TYPES_UINT32])))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD)
        handle = *(UA_UInt32 *)out[0].data;
    out_free(out, outN);
    const size_t chunk = 32 * 1024;
    for(size_t off = 0; r == UA_STATUSCODE_GOOD && off < file.length; off += chunk) {
        UA_ByteString part = {MIN(chunk, file.length - off), file.data + off};
        UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
        UA_Variant_setScalar(&in[1], &part, &UA_TYPES[UA_TYPES_BYTESTRING]);
        r = tl_call(c, ns, TL_METHOD(ns, WRITE), 2, in, &out, &outN);
        out_free(out, outN);
    }
    if(handle) {
        UA_Variant_setScalar(&in[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
        if(r == UA_STATUSCODE_GOOD) {
            r = tl_call(c, ns, TL_METHOD(ns, CLOSEANDUPDATE), 1, in, &out, &outN);
        } else { /* give the handle back; the list stays as it was */
            (void)tl_call(c, ns, TL_METHOD(ns, CLOSE), 1, in, &out, &outN);
        }
        out_free(out, outN);
    }
    UA_ByteString_clear(&file);
    return r;
}

UA_StatusCode ogm_job_trust_list(UA_Client *c, gpointer data) {
    ogm_tl_job *j = data;
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Boolean trusted = j->trusted != FALSE;
    UA_StatusCode r;
    switch(j->op) {
    case OGM_TL_ADD_CERT: {
        gsize len = 0;
        const void *d = g_bytes_get_data(j->cert, &len);
        UA_ByteString b = {len, (UA_Byte *)(uintptr_t)d};
        UA_Variant_setScalar(&in[0], &b, &UA_TYPES[UA_TYPES_BYTESTRING]);
        UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
        r = tl_call(c, j->ns, TL_METHOD(j->ns, ADDCERTIFICATE), 2, in, &out, &outN);
        break;
    }
    case OGM_TL_REMOVE_CERT: {
        UA_String t = UA_STRING(j->thumbprint);
        UA_Variant_setScalar(&in[0], &t, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[1], &trusted, &UA_TYPES[UA_TYPES_BOOLEAN]);
        r = tl_call(c, j->ns, TL_METHOD(j->ns, REMOVECERTIFICATE), 2, in, &out, &outN);
        break;
    }
    case OGM_TL_WRITE:
        return tl_write(c, j->ns, &j->tl);
    case OGM_TL_ADD_CA:
    case OGM_TL_ADD_CRL:
        return UA_STATUSCODE_BADNOTIMPLEMENTED;
    default:
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    }
    out_free(out, outN);
    return r;
}

void ogm_tl_job_free(gpointer p) {
    ogm_tl_job *j = p;
    if(!j)
        return;
    if(j->cert)
        g_bytes_unref(j->cert);
    if(j->crl)
        g_bytes_unref(j->crl);
    g_free(j->thumbprint);
    UA_TrustListDataType_clear(&j->tl);
    g_free(j);
}

guint ogm_tl_add_choices(gboolean isCa, guint32 may, ogm_tl_choice out[2]) {
    (void)isCa;
    if(!(may & OGM_MAY_TL_ADD))
        return 0;
    out[0] = (ogm_tl_choice){"Add as issuer only", OGM_TL_ADD_CERT, FALSE};
    out[1] = (ogm_tl_choice){"Add as trusted", OGM_TL_ADD_CERT, TRUE};
    return 2;
}

GBytes *ogm_load_pki_file(GFile *f, gboolean crl, GError **err) {
    char *data = NULL;
    gsize len = 0;
    if(!g_file_load_contents(f, NULL, &data, &len, NULL, err))
        return NULL;
    GBytes *out = NULL;
    const unsigned char *p = (const unsigned char *)data;
    if(crl) {
        X509_CRL *x = d2i_X509_CRL(NULL, &p, (long)len);
        if(!x) {
            BIO *b = BIO_new_mem_buf(data, (int)len);
            x = b ? PEM_read_bio_X509_CRL(b, NULL, NULL, NULL) : NULL;
            BIO_free(b);
        }
        unsigned char *der = NULL;
        int n = x ? i2d_X509_CRL(x, &der) : -1;
        if(n > 0)
            out = g_bytes_new(der, (gsize)n);
        OPENSSL_free(der);
        X509_CRL_free(x);
    } else {
        X509 *x = d2i_X509(NULL, &p, (long)len);
        if(!x) {
            BIO *b = BIO_new_mem_buf(data, (int)len);
            x = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
            BIO_free(b);
        }
        unsigned char *der = NULL;
        int n = x ? i2d_X509(x, &der) : -1;
        if(n > 0)
            out = g_bytes_new(der, (gsize)n);
        OPENSSL_free(der);
        X509_free(x);
    }
    g_free(data);
    if(!out)
        g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                    crl ? "The file holds no revocation list (DER or PEM)."
                        : "The file holds no certificate (DER or PEM).");
    return out;
}

/* ---- users and roles ---- */

void ogm_role_free(gpointer p) {
    ogm_role *r = p;
    if(!r)
        return;
    UA_NodeId_clear(&r->id);
    g_free(r->name);
    if(r->idsN)
        UA_Array_delete(r->ids, r->idsN, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
    g_free(r);
}

/* The child of `node` with BrowseName ns0:name. */
static UA_StatusCode child(UA_Client *c, const UA_NodeId *node, const char *name, UA_NodeId *out) {
    UA_RelativePathElement el;
    UA_RelativePathElement_init(&el);
    el.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    el.includeSubtypes = true;
    el.targetName = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)name);
    UA_BrowsePath bp;
    UA_BrowsePath_init(&bp);
    bp.startingNode = *node;
    bp.relativePath.elements = &el;
    bp.relativePath.elementsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePaths = &bp;
    req.browsePathsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsResponse res = UA_Client_Service_translateBrowsePathsToNodeIds(c, req);
    UA_StatusCode r = res.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD)
        r = res.resultsSize == 1 ? res.results[0].statusCode : UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD)
        r = res.results[0].targetsSize >= 1
                ? UA_NodeId_copy(&res.results[0].targets[0].targetId.nodeId, out)
                : UA_STATUSCODE_BADNOMATCH;
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&res);
    return r;
}

static UA_StatusCode read_identities(UA_Client *c, ogm_role *role) {
    UA_NodeId prop;
    UA_StatusCode r = child(c, &role->id, "Identities", &prop);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Variant v;
    UA_Variant_init(&v);
    r = UA_Client_readValueAttribute(c, prop, &v);
    UA_NodeId_clear(&prop);
    if(r == UA_STATUSCODE_GOOD && !UA_Variant_isEmpty(&v)) {
        if(v.type != &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE] || UA_Variant_isScalar(&v))
            r = UA_STATUSCODE_BADTYPEMISMATCH;
        else if(v.arrayLength) {
            role->ids = v.data;
            role->idsN = v.arrayLength;
            v.data = NULL;
            v.arrayLength = 0;
        }
    }
    UA_Variant_clear(&v);
    return r;
}

/* The children of `node` with these BrowseNames (namespace 0), in one
 * request (n <= MAX_PROBES); out[i] stays null for one it does not have. */
static UA_StatusCode children(UA_Client *c, const UA_NodeId *node, const char *const *names,
                              size_t n, UA_NodeId *out) {
    UA_RelativePathElement el[MAX_PROBES];
    UA_BrowsePath bp[MAX_PROBES];
    for(size_t i = 0; i < n; i++)
        UA_NodeId_init(&out[i]);
    if(n == 0 || n > MAX_PROBES)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    for(size_t i = 0; i < n; i++) {
        UA_RelativePathElement_init(&el[i]);
        el[i].referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
        el[i].includeSubtypes = true;
        el[i].targetName = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)names[i]);
        UA_BrowsePath_init(&bp[i]);
        bp[i].startingNode = *node; /* borrowed */
        bp[i].relativePath.elements = &el[i];
        bp[i].relativePath.elementsSize = 1;
    }
    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePaths = bp;
    req.browsePathsSize = n;
    UA_TranslateBrowsePathsToNodeIdsResponse res = UA_Client_Service_translateBrowsePathsToNodeIds(c, req);
    UA_StatusCode r = res.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD && res.resultsSize != n)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        const UA_BrowsePathResult *b = &res.results[i];
        if(b->statusCode == UA_STATUSCODE_GOOD && b->targetsSize >= 1)
            r = UA_NodeId_copy(&b->targets[0].targetId.nodeId, &out[i]);
    }
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&res);
    return r;
}

/* May the session change the Role's Identities? The UserExecutable of its
 * AddIdentity and RemoveIdentity (OPC 10000-18 §4.4.5, §4.4.6); FALSE for
 * a method the Role does not offer. */
static void read_identity_rights(UA_Client *c, ogm_role *role) {
    static const char *const names[2] = {"AddIdentity", "RemoveIdentity"};
    UA_NodeId m[2];
    gboolean yes[2] = {FALSE, FALSE};
    if(children(c, &role->id, names, 2, m) == UA_STATUSCODE_GOOD &&
       read_user_executable(c, m, 2, yes) == UA_STATUSCODE_GOOD) {
        role->mayAdd = yes[0];
        role->mayRemove = yes[1];
    }
    UA_NodeId_clear(&m[0]);
    UA_NodeId_clear(&m[1]);
}

static gint role_order(gconstpointer a, gconstpointer b) {
    return g_strcmp0((*(ogm_role *const *)a)->name, (*(ogm_role *const *)b)->name);
}

gboolean ogm_pw_range(const UA_Range *r, guint *low, guint *high) {
    /* a NaN fails every comparison */
    if(!(r->low >= 0 && r->low <= r->high && r->high >= 1 && r->high <= 4096))
        return FALSE;
    guint l = (guint)r->low, h = (guint)r->high;
    if(r->low > (double)l || r->high > (double)h)
        return FALSE;
    *low = l;
    *high = h;
    return TRUE;
}

static void read_password_length(UA_Client *c, ogm_access_job *j) {
    UA_Variant v;
    UA_Variant_init(&v);
    if(UA_Client_readValueAttribute(c, UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT_PASSWORDLENGTH),
                                    &v) == UA_STATUSCODE_GOOD &&
       UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_RANGE]))
        j->pwKnown = ogm_pw_range(v.data, &j->pwMin, &j->pwMax);
    UA_Variant_clear(&v);
}

UA_StatusCode ogm_job_load_access(UA_Client *c, gpointer data) {
    ogm_access_job *j = data;
    j->roles = g_ptr_array_new_with_free_func(ogm_role_free);
    UA_Variant v;
    UA_Variant_init(&v);
    j->usersStatus = UA_Client_readValueAttribute(c, UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT_USERS), &v);
    if(j->usersStatus == UA_STATUSCODE_GOOD && !UA_Variant_isEmpty(&v)) {
        if(v.type != &UA_TYPES[UA_TYPES_USERMANAGEMENTDATATYPE] || UA_Variant_isScalar(&v))
            j->usersStatus = UA_STATUSCODE_BADTYPEMISMATCH;
        else if(v.arrayLength) {
            j->users = v.data;
            j->usersN = v.arrayLength;
            v.data = NULL;
            v.arrayLength = 0;
        }
    }
    UA_Variant_clear(&v);
    read_password_length(c, j);

    /* the Roles: components of ServerCapabilities/RoleSet (OPC 10000-18 §4.2) */
    UA_BrowseRequest br;
    UA_BrowseRequest_init(&br);
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERCAPABILITIES_ROLESET);
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    bd.includeSubtypes = true;
    bd.nodeClassMask = UA_NODECLASS_OBJECT;
    bd.resultMask = UA_BROWSERESULTMASK_BROWSENAME;
    br.nodesToBrowse = &bd;
    br.nodesToBrowseSize = 1;
    UA_BrowseResponse res = UA_Client_Service_browse(c, br);
    UA_StatusCode r = res.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD && res.resultsSize == 1)
        r = res.results[0].statusCode;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && res.resultsSize == 1 && i < res.results[0].referencesSize; i++) {
        const UA_ReferenceDescription *rd = &res.results[0].references[i];
        ogm_role *role = g_new0(ogm_role, 1);
        (void)UA_NodeId_copy(&rd->nodeId.nodeId, &role->id);
        role->name = ua_strdup(&rd->browseName.name);
        role->idsStatus = read_identities(c, role);
        read_identity_rights(c, role);
        g_ptr_array_add(j->roles, role);
    }
    UA_BrowseResponse_clear(&res);
    g_ptr_array_sort(j->roles, role_order);
    return r;
}

void ogm_access_job_free(gpointer p) {
    ogm_access_job *j = p;
    if(!j)
        return;
    if(j->usersN)
        UA_Array_delete(j->users, j->usersN, &UA_TYPES[UA_TYPES_USERMANAGEMENTDATATYPE]);
    if(j->roles)
        g_ptr_array_unref(j->roles);
    g_free(j);
}

gboolean ogm_role_has_identity(const ogm_role *r, UA_IdentityCriteriaType type,
                               const char *criteria) {
    size_t n = criteria ? strlen(criteria) : 0;
    for(size_t i = 0; r && criteria && i < r->idsN; i++) {
        const UA_IdentityMappingRuleType *m = &r->ids[i];
        if(m->criteriaType != type || m->criteria.length != n)
            continue;
        if(type == UA_IDENTITYCRITERIATYPE_THUMBPRINT
               ? g_ascii_strncasecmp((const char *)m->criteria.data, criteria, n) == 0
               : memcmp(m->criteria.data, criteria, n) == 0)
            return TRUE;
    }
    return FALSE;
}

ogm_user_job *ogm_user_job_new(ogm_user_op op, const char *user) {
    ogm_user_job *j = g_new0(ogm_user_job, 1);
    j->op = op;
    j->user = g_strdup(user ? user : "");
    j->criteriaType = UA_IDENTITYCRITERIATYPE_USERNAME;
    return j;
}

static UA_StatusCode um_call(UA_Client *c, UA_UInt32 method, size_t n, UA_Variant *in) {
    UA_Variant *out = NULL;
    size_t outN = 0;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT),
                                     UA_NODEID_NUMERIC(0, method), n, in, &outN, &out);
    out_free(out, outN);
    return r;
}

UA_StatusCode ogm_job_user(UA_Client *c, gpointer data) {
    ogm_user_job *j = data;
    UA_String name = UA_STRING(j->user);
    UA_String pw = UA_STRING(j->password ? j->password : (char *)(uintptr_t)"");
    UA_String desc = UA_STRING(j->description ? j->description : (char *)(uintptr_t)"");
    UA_Boolean setPw = j->setPassword != FALSE, setCfg = j->setConfig != FALSE,
               setDesc = j->setDescription != FALSE;
    UA_Variant in[7];
    switch(j->op) {
    case OGM_USER_ADD:
        UA_Variant_setScalar(&in[0], &name, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[1], &pw, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[2], &j->config, &UA_TYPES[UA_TYPES_USERCONFIGURATIONMASK]);
        UA_Variant_setScalar(&in[3], &desc, &UA_TYPES[UA_TYPES_STRING]);
        return um_call(c, UA_NS0ID_USERMANAGEMENT_ADDUSER, 4, in);
    case OGM_USER_MODIFY:
        UA_Variant_setScalar(&in[0], &name, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[1], &setPw, &UA_TYPES[UA_TYPES_BOOLEAN]);
        UA_Variant_setScalar(&in[2], &pw, &UA_TYPES[UA_TYPES_STRING]);
        UA_Variant_setScalar(&in[3], &setCfg, &UA_TYPES[UA_TYPES_BOOLEAN]);
        UA_Variant_setScalar(&in[4], &j->config, &UA_TYPES[UA_TYPES_USERCONFIGURATIONMASK]);
        UA_Variant_setScalar(&in[5], &setDesc, &UA_TYPES[UA_TYPES_BOOLEAN]);
        UA_Variant_setScalar(&in[6], &desc, &UA_TYPES[UA_TYPES_STRING]);
        return um_call(c, UA_NS0ID_USERMANAGEMENT_MODIFYUSER, 7, in);
    case OGM_USER_REMOVE:
        UA_Variant_setScalar(&in[0], &name, &UA_TYPES[UA_TYPES_STRING]);
        return um_call(c, UA_NS0ID_USERMANAGEMENT_REMOVEUSER, 1, in);
    case OGM_ROLE_ADD_IDENTITY:
    case OGM_ROLE_REMOVE_IDENTITY: {
        UA_NodeId method;
        UA_StatusCode r = child(c, &j->role,
                                j->op == OGM_ROLE_ADD_IDENTITY ? "AddIdentity" : "RemoveIdentity",
                                &method);
        if(r != UA_STATUSCODE_GOOD)
            return r;
        UA_IdentityMappingRuleType rule;
        UA_IdentityMappingRuleType_init(&rule);
        rule.criteriaType = j->criteriaType;
        rule.criteria = name;
        UA_Variant_setScalar(&in[0], &rule, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
        UA_Variant *out = NULL;
        size_t outN = 0;
        r = UA_Client_call(c, j->role, method, 1, in, &outN, &out);
        out_free(out, outN);
        UA_NodeId_clear(&method);
        return r;
    }
    default:
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    }
}

void ogm_user_job_free(gpointer p) {
    ogm_user_job *j = p;
    if(!j)
        return;
    g_free(j->user);
    if(j->password) {
        memset(j->password, 0, strlen(j->password));
        g_free(j->password);
    }
    g_free(j->description);
    UA_NodeId_clear(&j->role);
    g_free(j);
}

/* ---- audit history ---- */

void ogm_audit_record_free(gpointer p) {
    ogm_audit_record *a = p;
    if(!a)
        return;
    g_free(a->eventType);
    g_free(a->sourceName);
    g_free(a->message);
    g_free(a->clientUserId);
    g_free(a);
}

enum { H_TYPE = 0, H_SOURCE, H_TIME, H_MESSAGE, H_SEVERITY, H_USER, H_STATUS, H_N };

static char *type_name(UA_Client *c, const UA_Variant *v, GHashTable *cache) {
    if(!UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_NODEID]))
        return g_strdup("");
    char *key = nodeid_text(v->data);
    const char *hit = g_hash_table_lookup(cache, key);
    if(hit) {
        g_free(key);
        return g_strdup(hit);
    }
    UA_QualifiedName qn;
    UA_QualifiedName_init(&qn);
    char *name = UA_Client_readBrowseNameAttribute(c, *(UA_NodeId *)v->data, &qn) == UA_STATUSCODE_GOOD
                     ? ua_strdup(&qn.name)
                     : g_strdup(key);
    UA_QualifiedName_clear(&qn);
    g_hash_table_insert(cache, key, g_strdup(name));
    return name;
}

static char *text_of(const UA_Variant *v) {
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_STRING]))
        return ua_strdup(v->data);
    if(UA_Variant_hasScalarType(v, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]))
        return ua_strdup(&((UA_LocalizedText *)v->data)->text);
    return NULL;
}

UA_StatusCode ogm_job_history(UA_Client *c, gpointer data) {
    ogm_history_job *j = data;
    j->records = g_ptr_array_new_with_free_func(ogm_audit_record_free);
    guint max = j->max ? j->max : 10000;
    static const struct {
        const char *name;
        UA_UInt32 type;
    } fields[H_N] = {
        [H_TYPE] = {"EventType", UA_NS0ID_BASEEVENTTYPE},
        [H_SOURCE] = {"SourceName", UA_NS0ID_BASEEVENTTYPE},
        [H_TIME] = {"Time", UA_NS0ID_BASEEVENTTYPE},
        [H_MESSAGE] = {"Message", UA_NS0ID_BASEEVENTTYPE},
        [H_SEVERITY] = {"Severity", UA_NS0ID_BASEEVENTTYPE},
        [H_USER] = {"ClientUserId", UA_NS0ID_AUDITEVENTTYPE},
        [H_STATUS] = {"Status", UA_NS0ID_AUDITEVENTTYPE},
    };
    UA_SimpleAttributeOperand sel[H_N];
    UA_QualifiedName paths[H_N];
    for(size_t i = 0; i < H_N; i++) {
        UA_SimpleAttributeOperand_init(&sel[i]);
        sel[i].typeDefinitionId = UA_NODEID_NUMERIC(0, fields[i].type);
        paths[i] = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)fields[i].name);
        sel[i].browsePath = &paths[i];
        sel[i].browsePathSize = 1;
        sel[i].attributeId = UA_ATTRIBUTEID_VALUE;
    }
    UA_ReadEventDetails det;
    UA_ReadEventDetails_init(&det);
    det.startTime = UA_DateTime_fromUnixTime(0) + j->from * UA_DATETIME_USEC;
    det.endTime = UA_DateTime_fromUnixTime(0) + j->to * UA_DATETIME_USEC;
    det.numValuesPerNode = MIN(max, 1000u);
    det.filter.selectClauses = sel;
    det.filter.selectClausesSize = H_N;
    UA_HistoryReadValueId id;
    UA_HistoryReadValueId_init(&id);
    id.nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER);
    UA_HistoryReadRequest req;
    UA_HistoryReadRequest_init(&req);
    UA_ExtensionObject_setValue(&req.historyReadDetails, &det, &UA_TYPES[UA_TYPES_READEVENTDETAILS]);
    req.timestampsToReturn = UA_TIMESTAMPSTORETURN_NEITHER;
    req.nodesToRead = &id;
    req.nodesToReadSize = 1;
    GHashTable *types = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    UA_ByteString cp = UA_BYTESTRING_NULL;
    do {
        id.continuationPoint = cp;
        UA_HistoryReadResponse res = history_read(c, &req);
        UA_ByteString_clear(&cp);
        r = res.responseHeader.serviceResult;
        if(r == UA_STATUSCODE_GOOD)
            r = res.resultsSize == 1 ? res.results[0].statusCode : UA_STATUSCODE_BADUNEXPECTEDERROR;
        const UA_HistoryEvent *he = NULL;
        if(UA_StatusCode_isGood(r) && res.results[0].historyData.content.decoded.type ==
                                          &UA_TYPES[UA_TYPES_HISTORYEVENT])
            he = res.results[0].historyData.content.decoded.data;
        for(size_t i = 0; he && i < he->eventsSize; i++) {
            const UA_HistoryEventFieldList *fl = &he->events[i];
            if(fl->eventFieldsSize < H_N)
                continue;
            const UA_Variant *f = fl->eventFields;
            ogm_audit_record *a = g_new0(ogm_audit_record, 1);
            a->eventType = type_name(c, &f[H_TYPE], types);
            a->sourceName = text_of(&f[H_SOURCE]);
            a->message = text_of(&f[H_MESSAGE]);
            a->clientUserId = text_of(&f[H_USER]);
            if(UA_Variant_hasScalarType(&f[H_TIME], &UA_TYPES[UA_TYPES_DATETIME]) ||
               UA_Variant_hasScalarType(&f[H_TIME], &UA_TYPES[UA_TYPES_UTCTIME]))
                a->time = (*(UA_DateTime *)f[H_TIME].data - UA_DATETIME_UNIX_EPOCH) / UA_DATETIME_USEC;
            if(UA_Variant_hasScalarType(&f[H_SEVERITY], &UA_TYPES[UA_TYPES_UINT16]))
                a->severity = *(UA_UInt16 *)f[H_SEVERITY].data;
            if(UA_Variant_hasScalarType(&f[H_STATUS], &UA_TYPES[UA_TYPES_BOOLEAN])) {
                a->statusKnown = TRUE;
                a->status = *(UA_Boolean *)f[H_STATUS].data;
            }
            g_ptr_array_add(j->records, a);
        }
        if(UA_StatusCode_isGood(r) && res.results[0].continuationPoint.length)
            (void)UA_ByteString_copy(&res.results[0].continuationPoint, &cp);
        UA_HistoryReadResponse_clear(&res);
    } while(UA_StatusCode_isGood(r) && cp.length && j->records->len < max);
    j->more = cp.length != 0;
    if(cp.length) { /* release the server's continuation point */
        id.continuationPoint = cp;
        req.releaseContinuationPoints = true;
        UA_HistoryReadResponse res = history_read(c, &req);
        UA_HistoryReadResponse_clear(&res);
        UA_ByteString_clear(&cp);
    }
    g_hash_table_unref(types);
    return UA_StatusCode_isGood(r) ? UA_STATUSCODE_GOOD : r;
}

void ogm_history_job_free(gpointer p) {
    ogm_history_job *j = p;
    if(!j)
        return;
    if(j->records)
        g_ptr_array_unref(j->records);
    g_free(j);
}
