/* OpenGDS Auditor - mock GDS, --break: the Directory and the
 * CertificateManager (mock_gds.h lists the variants).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/server_config_default.h>

#include <stdio.h>
#include <string.h>

#include "mock_gds.h"
#include "common/banned.h"

static const char *const names[MV_COUNT] = {
    [MV_FULL] = "full",
    [MV_NONE_SESSION] = "none-session",
    [MV_NONE_REGISTER] = "none-register",
    [MV_NONE_SIGN] = "none-sign",
    [MV_NONE_TRUSTLIST] = "none-trustlist",
    [MV_VISITOR_MAY] = "visitor-may",
    [MV_VISITOR_HIDDEN] = "visitor-hidden",
    [MV_VISITOR_QUEUED] = "visitor-queued",
    [MV_REGISTER_DENIED] = "register-denied",
    [MV_DIR_DENIED] = "dir-denied",
    [MV_GET_DENIED] = "get-denied",
    [MV_CA_DENIED] = "ca-denied",
    [MV_CA_LATE_DENIED] = "ca-late-denied",
    [MV_TL_DENIED] = "tl-denied",
    [MV_ROLES_DENIED] = "roles-denied",
    [MV_QUERY_PAGED] = "query-paged",
    [MV_QUERY_DENIED] = "query-denied",
    [MV_KC_FINISH_DENIED] = "kc-finish-denied",
    [MV_KC_REVOKE_DENIED] = "kc-revoke-denied",
    [MV_PLAIN_DIRECTORY] = "plain-directory",
    [MV_NO_STATUS_METHOD] = "no-status-method",
    [MV_SERVER_NEEDS_URLS] = "server-needs-urls",
    [MV_QUERY_SCAN] = "query-scan",
    [MV_QUERY_ENDLESS] = "query-endless",
    [MV_QUERY_LOST] = "query-lost",
    [MV_ECC_ONLY] = "ecc-only",
    [MV_NO_GROUPS] = "no-groups",
    [MV_KEYPAIR_NOT_ALLOWED] = "keypair-not-allowed",
    [MV_KEYPAIR_DENIED] = "keypair-denied",
    [MV_SIGN_NOT_ALLOWED] = "sign-not-allowed",
    [MV_SIGN_DENIED] = "sign-denied",
    [MV_SIGN_BROKEN] = "sign-broken",
    [MV_FINISH_REJECTED] = "finish-rejected",
    [MV_ISSUER_ORDER] = "issuer-order",
    [MV_ISSUER_WRONG] = "issuer-wrong",
    [MV_ISSUER_NO_ROOT] = "issuer-no-root",
    [MV_TRUSTLIST_EMPTY] = "trustlist-empty",
    [MV_TRUSTLIST_GARBAGE] = "trustlist-garbage",
    [MV_CHECK_RESULT] = "check-result",
    [MV_CHECK_ANY] = "check-any",
    [MV_KC_NO_RSA] = "kc-no-rsa",
    [MV_KC_DENIED] = "kc-denied",
    [MV_KC_OWN_CERT] = "kc-own-cert",
    [MV_KC_NO_CERT] = "kc-no-cert",
    [MV_KC_POLICY_ALONE] = "kc-policy-alone",
    [MV_KC_BROKEN] = "kc-broken",
    [MV_AZ_LEAF] = "az-leaf",
    [MV_AZ_OTHER_CERT] = "az-other-cert",
    [MV_AZ_NO_DESCRIPTION] = "az-no-description",
    [MV_AZ_UNKNOWN] = "az-unknown",
    [MV_AZ_DENIED] = "az-denied",
    [MV_AZ_OPEN] = "az-open",
    [MV_JWT_SPACED] = "jwt-spaced",
    [MV_JWT_PS256] = "jwt-ps256",
    [MV_JWT_NO_ISS] = "jwt-no-iss",
    [MV_JWT_UNSIGNED] = "jwt-unsigned",
    [MV_JWT_FORGED] = "jwt-forged",
    [MV_JWT_EXPIRED] = "jwt-expired",
    [MV_JWT_OTHER_AUD] = "jwt-other-aud",
    [MV_AUDIT_HIDDEN] = "audit-hidden",
    [MV_AUDIT_PARTIAL] = "audit-partial",
    [MV_AUDIT_REFUSED] = "audit-refused",
};
static bool on[MV_COUNT];

bool mock_is(mock_variant v) {
    return on[v];
}

static bool set_one(const char *name, size_t len) {
    for(size_t i = 0; i < MV_COUNT; i++) {
        if(strlen(names[i]) == len && memcmp(names[i], name, len) == 0) {
            on[i] = true;
            return true;
        }
    }
    fprintf(stderr, "--break %.*s: there is no such variant\n", (int)len, name);
    return false;
}

bool mock_set_variants(const char *list) {
    on[MV_FULL] = true;
    for(const char *p = list;;) {
        size_t len = strcspn(p, ",");
        if(!set_one(p, len))
            return false;
        if(p[len] == '\0')
            break;
        p += len + 1;
    }
    on[MV_NONE_SESSION] |= on[MV_NONE_REGISTER] || on[MV_NONE_SIGN] || on[MV_NONE_TRUSTLIST];
    return true;
}

/* The library's None is for GetEndpoints and FindServers only: an endpoint
 * for Sessions is added (docs/upstream/02-secure-policies-none-discovery.md). */
UA_StatusCode mock_config_variants(UA_ServerConfig *config) {
    if(!mock_is(MV_NONE_SESSION))
        return UA_STATUSCODE_GOOD;
    config->securityPolicyNoneDiscoveryOnly = false;
    return UA_ServerConfig_addEndpoint(
        config, UA_STRING("http://opcfoundation.org/UA/SecurityPolicy#None"),
        UA_MESSAGESECURITYMODE_NONE);
}

/* ---- the Directory ---- */

METHOD(unregisterApplication) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_NodeId, appId);
    mock_app *a = mock_find_app(appId);
    if(!a)
        return UA_STATUSCODE_BADNOTFOUND;
    a->gone = true;
    mock_audit(server, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE);
    return UA_STATUSCODE_GOOD;
}

/* Stands for a Method of which the tests look at the result only */
METHOD(answerGood) {
    UNUSED_ARGS;
    return UA_STATUSCODE_GOOD;
}

/* The ApplicationUri filter: a LIKE pattern with one '%' at its end, or the
 * whole URI. The other filters of §6.5.10 are ignored. */
static bool uri_like(const UA_String *uri, const UA_String *pattern) {
    if(pattern->length == 0)
        return true;
    size_t n = pattern->length - 1;
    if(pattern->data[n] != '%')
        return UA_String_equal(uri, pattern);
    return uri->length >= n && memcmp(uri->data, pattern->data, n) == 0;
}

static UA_StatusCode describe(const mock_app *a, UA_ApplicationDescription *d) {
    d->applicationType = a->rec.applicationType;
    UA_StatusCode r = UA_String_copy(&a->rec.applicationUri, &d->applicationUri);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_String_copy(&a->rec.productUri, &d->productUri);
    return r;
}

/* The applications with a record id above start that match, at most max (0:
 * all). *looked is the last record id that was looked at. */
static UA_StatusCode query_page(UA_UInt32 start, UA_UInt32 max, const UA_String *pattern,
                                UA_ApplicationDescription *list, size_t *n, size_t *looked) {
    size_t counted = 0, i = start;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    bool scan = mock_is(MV_QUERY_SCAN);
    if(mock_is(MV_QUERY_PAGED)) {
        max = 1;
        scan = true;
    }
    for(; i < mock.appsN && r == UA_STATUSCODE_GOOD && (max == 0 || counted < max); i++) {
        const mock_app *a = &mock.apps[i];
        bool match = !a->gone && !a->hidden && uri_like(&a->rec.applicationUri, pattern);
        counted += match || scan;
        if(match)
            r = describe(a, &list[(*n)++]);
    }
    *looked = i;
    return r;
}

METHOD(queryApplications) {
    UNUSED_ARGS;
    NEED_INPUTS(7);
    ARG(0, UA_UInt32, start);
    ARG(1, UA_UInt32, max);
    ARG(3, UA_String, pattern);
    if(mock_is(MV_QUERY_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    const UA_DataType *type = &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION];
    UA_ApplicationDescription *list = UA_Array_new(MOCK_MAX_APPS, type);
    if(!list)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    size_t n = 0, looked = 0;
    UA_StatusCode r = query_page(*start, *max, pattern, list, &n, &looked);
    UA_UInt32 next = looked < mock.appsN ? (UA_UInt32)looked : 0;
    if(next > 0 && mock_is(MV_QUERY_LOST))
        next++;
    if(next == 0 && mock_is(MV_QUERY_ENDLESS))
        next = *start + 1;
    UA_DateTime reset = 0;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[0], &reset, &UA_TYPES[UA_TYPES_DATETIME]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &next, &UA_TYPES[UA_TYPES_UINT32]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setArrayCopy(&output[2], list, n, type);
    UA_Array_delete(list, MOCK_MAX_APPS, type);
    return r;
}

/* A GDS that is no CertificateManager: another type, and without the members
 * of CertificateDirectoryType (§7.9.2) */
static UA_StatusCode make_plain(UA_Server *server) {
    static const UA_UInt32 members[] = {
        UA_GDSID_DIRECTORY_CERTIFICATEGROUPS,      UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST,
        UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, UA_GDSID_DIRECTORY_FINISHREQUEST,
        UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS,   UA_GDSID_DIRECTORY_GETTRUSTLIST,
        UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS};
    const UA_NodeId dir = mock_node(UA_GDSID_DIRECTORY),
                    typeRef = UA_NODEID_NUMERIC(0, UA_NS0ID_HASTYPEDEFINITION);
    UA_StatusCode r = UA_Server_deleteReference(
        server, dir, typeRef, true,
        UA_EXPANDEDNODEID_NUMERIC(mock.ns, UA_GDSID_CERTIFICATEDIRECTORYTYPE), true);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_addReference(server, dir, typeRef,
                                   UA_EXPANDEDNODEID_NUMERIC(mock.ns, UA_GDSID_DIRECTORYTYPE), true);
    for(size_t i = 0; i < GDS_ARRAY_SIZE(members) && r == UA_STATUSCODE_GOOD; i++)
        r = UA_Server_deleteNode(server, mock_node(members[i]), true);
    return r;
}

/* ---- the CertificateManager ---- */

static testca_t sub, foreign; /* MV_ISSUER_*: an intermediate CA; a CA that signs nothing */

const testca_t *mock_signer(void) {
    return mock_is(MV_ISSUER_ORDER) || mock_is(MV_ISSUER_NO_ROOT) ? &sub : &mock.ca;
}

size_t mock_issuers(const testca_t *out[2]) {
    out[0] = mock_is(MV_ISSUER_NO_ROOT) ? &sub : &mock.ca;
    if(mock_is(MV_ISSUER_WRONG))
        out[0] = &foreign;
    out[1] = &sub;
    return mock_is(MV_ISSUER_ORDER) ? 2 : 1;
}

static UA_StatusCode make_cas(void) {
    gds_status s = GDS_OK;
    if(mock_is(MV_ISSUER_ORDER) || mock_is(MV_ISSUER_NO_ROOT))
        s = testca_create_sub(&sub, &mock.ca, "OpenGDS Auditor TEST intermediate CA");
    if(s == GDS_OK && mock_is(MV_ISSUER_WRONG)) /* one that signed nothing the mock issues */
        s = testca_create_sub(&foreign, &mock.ca, "OpenGDS Auditor TEST foreign CA");
    return gds_status_to_ua(s);
}

METHOD(startNewKeyPairRequest) {
    UNUSED_ARGS;
    if(mock_is(MV_KEYPAIR_NOT_ALLOWED))
        return UA_STATUSCODE_BADREQUESTNOTALLOWED;
    return mock_is(MV_KEYPAIR_DENIED) ? UA_STATUSCODE_BADUSERACCESSDENIED
                                      : UA_STATUSCODE_BADINTERNALERROR; /* the mock makes no keys */
}

/* CheckRevocationStatus(Certificate) -> CertificateStatus, ValidityTime: only
 * the signature is checked; the CRL of the mock is empty. */
METHOD(checkRevocationStatus) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    const UA_ByteString *cert = NULL;
    UA_StatusCode r = gds_arg_bytes(&input[0], GDS_MAX_CERT_SIZE, &cert);
    gds_buf issuer = {0};
    if(r == UA_STATUSCODE_GOOD)
        r = gds_status_to_ua(testca_cert_der(mock_signer(), &issuer));
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const gds_buf der = {cert->data, cert->length};
    UA_StatusCode status = x509_signed_by(&der, &issuer) || mock_is(MV_CHECK_ANY)
                               ? UA_STATUSCODE_GOOD
                               : UA_STATUSCODE_BADCERTIFICATEINVALID;
    gds_buf_free(&issuer);
    if(status != UA_STATUSCODE_GOOD && mock_is(MV_CHECK_RESULT))
        return status;
    UA_DateTime until = UA_DateTime_now() + 3600 * UA_DATETIME_SEC;
    r = UA_Variant_setScalarCopy(&output[0], &status, &UA_TYPES[UA_TYPES_STATUSCODE]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &until, &UA_TYPES[UA_TYPES_DATETIME]);
    return r;
}

/* ---- the address space ---- */

static UA_UInt32 type_of(char letter, bool *array) {
    static const struct {
        char letter;
        bool array;
        UA_UInt32 type;
    } types[] = {{'s', false, UA_NS0ID_STRING},     {'S', true, UA_NS0ID_STRING},
                 {'b', false, UA_NS0ID_BYTESTRING}, {'n', false, UA_NS0ID_NODEID},
                 {'N', true, UA_NS0ID_NODEID},      {'g', false, UA_NS0ID_GUID},
                 {'B', false, UA_NS0ID_BOOLEAN},    {'u', false, UA_NS0ID_UINT32},
                 {'t', false, UA_NS0ID_DATETIME},   {'c', false, UA_NS0ID_STATUSCODE},
                 {'x', false, UA_NS0ID_STRUCTURE},  {'d', false, UA_NS0ID_SIGNATUREDATA},
                 {'P', true, UA_NS0ID_USERTOKENPOLICY}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(types); i++) {
        *array = types[i].array;
        if(types[i].letter == letter)
            return types[i].type;
    }
    return UA_NS0ID_BASEDATATYPE;
}

#define MAX_ARGS 8

static size_t make_args(const char *letters, UA_Argument out[MAX_ARGS]) {
    static char argNames[MAX_ARGS][8] = {"Arg1", "Arg2", "Arg3", "Arg4",
                                         "Arg5", "Arg6", "Arg7", "Arg8"};
    size_t n = 0;
    for(; n < MAX_ARGS && letters[n]; n++) {
        bool array = false;
        UA_Argument_init(&out[n]);
        out[n].name = UA_STRING(argNames[n]);
        out[n].dataType = UA_NODEID_NUMERIC(0, type_of(letters[n], &array));
        out[n].valueRank = array ? UA_VALUERANK_ONE_DIMENSION : UA_VALUERANK_SCALAR;
    }
    return n;
}

UA_StatusCode mock_add_methods(UA_Server *server, UA_NodeId parent, const mock_method *m,
                               size_t n) {
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < n && r == UA_STATUSCODE_GOOD; i++) {
        UA_Argument in[MAX_ARGS], out[MAX_ARGS];
        size_t nIn = make_args(m[i].in, in), nOut = make_args(m[i].out, out);
        UA_MethodAttributes attr = UA_MethodAttributes_default;
        attr.displayName = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)m[i].name);
        attr.executable = true;
        attr.userExecutable = true;
        r = UA_Server_addMethodNode(server, m[i].id ? mock_node(m[i].id) : UA_NODEID_NULL, parent,
                                    UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT),
                                    UA_QUALIFIEDNAME(mock.ns, (char *)(uintptr_t)m[i].name), attr,
                                    m[i].cb, nIn, in, nOut, out, NULL, NULL);
    }
    return r;
}

/* MV_ROLES_DENIED: the library gives these Methods of Part 18 no callback,
 * and it has no UserManagement; without both nothing could be refused */
static UA_StatusCode make_role_methods(UA_Server *server) {
    static const UA_UInt32 observer[] = {UA_NS0ID_WELLKNOWNROLE_OBSERVER_ADDIDENTITY,
                                         UA_NS0ID_WELLKNOWNROLE_OBSERVER_ADDAPPLICATION,
                                         UA_NS0ID_WELLKNOWNROLE_OBSERVER_ADDENDPOINT};
    const UA_NodeId users = UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT),
                    component = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(observer) && r == UA_STATUSCODE_GOOD; i++)
        r = UA_Server_setMethodNodeCallback(server, UA_NODEID_NUMERIC(0, observer[i]), answerGood);
    UA_ObjectAttributes object = UA_ObjectAttributes_default;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_addObjectNode(server, users, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER),
                                    component, UA_QUALIFIEDNAME(0, "UserManagement"),
                                    UA_NODEID_NUMERIC(0, UA_NS0ID_BASEOBJECTTYPE), object, NULL,
                                    NULL);
    UA_MethodAttributes method = UA_MethodAttributes_default;
    method.executable = method.userExecutable = true;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_addMethodNode(server, UA_NODEID_NULL, users, component,
                                    UA_QUALIFIEDNAME(0, "AddUser"), method, answerGood, 0, NULL, 0,
                                    NULL, NULL, NULL);
    return r;
}

UA_StatusCode mock_install_variants(UA_Server *server) {
    static const struct {
        UA_UInt32 id;
        UA_MethodCallback cb;
    } directory[] = {
        {UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, unregisterApplication},
        {UA_GDSID_DIRECTORY_UPDATEAPPLICATION, answerGood},
        {UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, queryApplications},
        {UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, startNewKeyPairRequest},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_ADDCERTIFICATE,
         answerGood},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_REMOVECERTIFICATE,
         answerGood},
    };
    /* Optional in CertificateDirectoryType, so the Directory has no nodes for them */
    static const mock_method optional[] = {
        {UA_GDSID_DIRECTORY_GETCERTIFICATES, "GetCertificates", "nn", "", answerGood},
        {UA_GDSID_DIRECTORY_REVOKECERTIFICATE, "RevokeCertificate", "nb", "", answerGood},
        {UA_GDSID_DIRECTORY_CHECKREVOCATIONSTATUS, "CheckRevocationStatus", "b", "ct",
         checkRevocationStatus}};
    UA_StatusCode r = make_cas();
    for(size_t i = 0; i < GDS_ARRAY_SIZE(directory) && r == UA_STATUSCODE_GOOD; i++)
        r = UA_Server_setMethodNodeCallback(server, mock_node(directory[i].id), directory[i].cb);
    if(r == UA_STATUSCODE_GOOD)
        r = mock_add_methods(server, mock_node(UA_GDSID_DIRECTORY), optional,
                             GDS_ARRAY_SIZE(optional));
    if(r == UA_STATUSCODE_GOOD && mock_is(MV_ROLES_DENIED))
        r = make_role_methods(server);
    if(r == UA_STATUSCODE_GOOD && mock_is(MV_PLAIN_DIRECTORY))
        r = make_plain(server);
    if(r == UA_STATUSCODE_GOOD && mock_is(MV_NO_STATUS_METHOD))
        r = UA_Server_deleteNode(server, mock_node(UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS), true);
    return r;
}

void mock_clear_variants(void) {
    testca_free(&sub);
    testca_free(&foreign);
}
