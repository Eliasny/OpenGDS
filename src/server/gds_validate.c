/* OpenGDS - method input checks and the ApplicationRecord rules
 * (OPC 10000-12 §6.5.6 RegisterApplication, §6.5.7 UpdateApplication),
 * and the wiring of the GDS methods with their callers.
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include "ca_x509.h"
#include "common/limits.h"
#include "gds_internal.h"
#include "common/banned.h"

#define MAX_LOCALE 64
/* the identifiers of Annex D are short words */
#define MAX_CAPABILITY 32

UA_StatusCode gds_in_nodeid(size_t inputSize, const UA_Variant *input, size_t i,
                            const UA_NodeId **out) {
    if(inputSize <= i)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    const void *p = NULL;
    UA_StatusCode r = gds_arg_scalar(&input[i], &UA_TYPES[UA_TYPES_NODEID], &p);
    *out = p;
    return r == UA_STATUSCODE_GOOD ? r : UA_STATUSCODE_BADINVALIDARGUMENT;
}

UA_StatusCode gds_in_guid(const gds_server *s, size_t inputSize, const UA_Variant *input,
                          size_t i, UA_Guid *out) {
    const UA_NodeId *id = NULL;
    UA_StatusCode r = gds_in_nodeid(inputSize, input, i, &id);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* ids we hand out are GUIDs in the GDS namespace; anything else is unknown */
    if(id->identifierType != UA_NODEIDTYPE_GUID || id->namespaceIndex != s->ns)
        return UA_STATUSCODE_BADNOTFOUND;
    *out = id->identifier.guid;
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode gds_in_record(size_t inputSize, const UA_Variant *input, size_t i,
                            const UA_ApplicationRecordDataType **out) {
    if(inputSize <= i)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    const void *p = NULL;
    UA_StatusCode r =
        gds_arg_scalar(&input[i], &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE], &p);
    *out = p;
    return r == UA_STATUSCODE_GOOD ? r : UA_STATUSCODE_BADINVALIDARGUMENT;
}

static bool string_ok(const UA_String *s, size_t min, size_t max) {
    return s->length >= min && s->length <= max && (s->length == 0 || !memchr(s->data, 0, s->length));
}

/* The URI goes into an IA5String SAN: printable ASCII without spaces. */
bool gds_uri_ok(const UA_String *u) {
    if(u->length == 0 || u->length > GDS_MAX_APPLICATION_URI)
        return false;
    for(size_t i = 0; i < u->length; i++)
        if(u->data[i] < 0x21 || u->data[i] > 0x7e)
            return false;
    return memchr(u->data, ':', u->length) != NULL;
}

static bool names_ok(const UA_ApplicationRecordDataType *rec) {
    if(rec->applicationNamesSize == 0 || rec->applicationNamesSize > GDS_MAX_ARRAY_FIELD)
        return false;
    for(size_t i = 0; i < rec->applicationNamesSize; i++) {
        const UA_LocalizedText *n = &rec->applicationNames[i];
        if(!string_ok(&n->text, 1, GDS_MAX_STRING) || !string_ok(&n->locale, 0, MAX_LOCALE))
            return false;
    }
    return true;
}

static bool is_server_type(UA_ApplicationType t) {
    return t == UA_APPLICATIONTYPE_SERVER || t == UA_APPLICATIONTYPE_CLIENTANDSERVER ||
           t == UA_APPLICATIONTYPE_DISCOVERYSERVER;
}

/* A URL with "rcp+" in front is one the application takes reverse connections
 * on (OPC 10000-12 §4.4.3); the rest of it is a URL like any other. */
static bool urls_ok(const UA_ApplicationRecordDataType *rec) {
    if(rec->discoveryUrlsSize > GDS_MAX_ARRAY_FIELD)
        return false;
    /* a Server must say where it can be reached */
    if(is_server_type(rec->applicationType) && rec->discoveryUrlsSize == 0)
        return false;
    for(size_t i = 0; i < rec->discoveryUrlsSize; i++) {
        char host[256];
        bool isIp = false;
        if(!string_ok(&rec->discoveryUrls[i], 1, GDS_MAX_STRING))
            return false;
        UA_String url = cax_forward_url(&rec->discoveryUrls[i]);
        if(cax_url_host(&url, host, sizeof(host), &isIp) != GDS_OK)
            return false;
    }
    return true;
}

static bool has_capability(const UA_ApplicationRecordDataType *rec, const char *cap) {
    UA_String want = UA_STRING((char *)(uintptr_t)cap);
    for(size_t i = 0; i < rec->serverCapabilitiesSize; i++)
        if(UA_String_equal(&rec->serverCapabilities[i], &want))
            return true;
    return false;
}

/* §6.5.5: a Client that supports reverse connect has the capability RCP, and
 * all of its DiscoveryUrls begin with "rcp+". For a ClientAndServer the text
 * requires neither. */
static bool reverse_ok(const UA_ApplicationRecordDataType *rec) {
    if(rec->applicationType != UA_APPLICATIONTYPE_CLIENT)
        return true;
    size_t reverse = 0;
    for(size_t i = 0; i < rec->discoveryUrlsSize; i++)
        if(cax_forward_url(&rec->discoveryUrls[i]).length != rec->discoveryUrls[i].length)
            reverse++;
    bool rcp = has_capability(rec, "RCP");
    return (reverse == 0 && !rcp) || (rcp && reverse == rec->discoveryUrlsSize);
}

/* No empty identifier, no space, comma or control character: the mDNS TXT
 * record joins the identifiers with commas (Annex C). Identifiers that Annex D
 * does not list are accepted, as its CSV changes without the specification. */
static bool capability_ok(const UA_String *c) {
    if(c->length == 0 || c->length > MAX_CAPABILITY)
        return false;
    for(size_t i = 0; i < c->length; i++) {
        UA_Byte b = c->data[i];
        bool c1 = b == 0xc2 && i + 1 < c->length && c->data[i + 1] >= 0x80 &&
                  c->data[i + 1] <= 0x9f; /* U+0080 to U+009F */
        if(b <= 0x20 || b == 0x7f || b == ',' || c1)
            return false;
    }
    return true;
}

/* Annex D: NA "cannot be used in combination with any other capability"; the
 * CSV says the same of LDS. */
static bool capabilities_ok(const UA_ApplicationRecordDataType *rec) {
    if(rec->serverCapabilitiesSize > GDS_MAX_ARRAY_FIELD)
        return false;
    static const UA_String alone[] = {{2, (UA_Byte *)(uintptr_t)"NA"},
                                      {3, (UA_Byte *)(uintptr_t)"LDS"}};
    bool other[2] = {false, false}, has[2] = {false, false};
    for(size_t i = 0; i < rec->serverCapabilitiesSize; i++) {
        if(!capability_ok(&rec->serverCapabilities[i]))
            return false;
        for(size_t k = 0; k < 2; k++) {
            bool is = UA_String_equal(&rec->serverCapabilities[i], &alone[k]);
            has[k] = has[k] || is;
            other[k] = other[k] || !is;
        }
    }
    return !(has[0] && other[0]) && !(has[1] && other[1]);
}

UA_StatusCode gds_validate_record(const UA_ApplicationRecordDataType *rec) {
    if((int)rec->applicationType < (int)UA_APPLICATIONTYPE_SERVER ||
       (int)rec->applicationType > (int)UA_APPLICATIONTYPE_DISCOVERYSERVER)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(!gds_uri_ok(&rec->applicationUri) ||
       !string_ok(&rec->productUri, 0, GDS_MAX_APPLICATION_URI) || !names_ok(rec) ||
       !urls_ok(rec) || !capabilities_ok(rec) || !reverse_ok(rec))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode gds_load_app(gds_server *s, const UA_Guid *id, UA_ApplicationRecordDataType *out) {
    gds_lock(s);
    gds_status r = gds_store_app_get(s->store, id, out);
    gds_unlock(s);
    if(r != GDS_OK)
        return gds_status_to_ua(r);
    out->applicationId = UA_NODEID_GUID(s->ns, *id);
    return UA_STATUSCODE_GOOD;
}

/* ---- method wiring ---- */

/* The place of a method not every session may call; s->nRoleMethods if it is
 * none. */
static size_t role_method(const gds_server *s, const UA_NodeId *method) {
    for(size_t i = 0; i < s->nRoleMethods; i++)
        if(UA_NodeId_equal(&s->roleMethods[i].id, method))
            return i;
    return s->nRoleMethods;
}

UA_StatusCode gds_bind_method(gds_server *s, const UA_NodeId *method, UA_MethodCallback cb,
                              gds_callers callers, unsigned roles) {
    bool forRoles = callers == GDS_CALLERS_ROLES || callers == GDS_CALLERS_ROLES_OR_APP;
    /* the callers are not stated, or the Roles do not fit them */
    if((!forRoles && callers != GDS_CALLERS_ANY) || forRoles != (roles != 0) ||
       method->namespaceIndex != s->ns)
        return UA_STATUSCODE_BADINTERNALERROR;
    /* the table is read without a lock once the server runs */
    if(__atomic_load_n(&s->started, __ATOMIC_ACQUIRE))
        return UA_STATUSCODE_BADINVALIDSTATE;
    size_t i = role_method(s, method);
    if(forRoles && i == s->nRoleMethods && i == GDS_MAX_ROLE_METHODS)
        return UA_STATUSCODE_BADINTERNALERROR; /* raise GDS_MAX_ROLE_METHODS */
    UA_StatusCode r = UA_Server_setMethodNodeCallback(s->ua, *method, cb);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setNodeContext(s->ua, *method, s);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(!forRoles) {
        if(i < s->nRoleMethods) { /* bound again, now for every session */
            UA_NodeId_clear(&s->roleMethods[i].id);
            s->roleMethods[i] = s->roleMethods[--s->nRoleMethods];
            memset(&s->roleMethods[s->nRoleMethods], 0, sizeof(s->roleMethods[0]));
        }
        return UA_STATUSCODE_GOOD;
    }
    if(i == s->nRoleMethods) {
        r = UA_NodeId_copy(method, &s->roleMethods[i].id);
        if(r != UA_STATUSCODE_GOOD)
            return r;
        s->nRoleMethods++;
    }
    s->roleMethods[i].roles = roles;
    s->roleMethods[i].apps = callers == GDS_CALLERS_ROLES_OR_APP;
    return UA_STATUSCODE_GOOD;
}

int gds_own_user_executable(const gds_server *s, const void *sessionContext,
                            const UA_NodeId *methodId) {
    if(!s)
        return -1;
    size_t i = role_method(s, methodId);
    if(i == s->nRoleMethods)
        return -1;
    const gds_role_method *m = &s->roleMethods[i];
    return gds_session_has(sessionContext, m->roles) ||
                   (m->apps && gds_session_app_uri(sessionContext))
               ? 1
               : 0;
}

void gds_methods_free(gds_server *s) {
    for(size_t i = 0; i < s->nRoleMethods; i++)
        UA_NodeId_clear(&s->roleMethods[i].id);
    s->nRoleMethods = 0;
}

UA_StatusCode gds_install_methods(gds_server *s, const gds_method_entry *m, size_t n) {
    for(size_t i = 0; i < n; i++) {
        UA_NodeId id = UA_NODEID_NUMERIC(s->ns, m[i].id);
        UA_StatusCode r = gds_bind_method(s, &id, m[i].cb, m[i].callers, m[i].roles);
        if(r != UA_STATUSCODE_GOOD)
            return r;
    }
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode make_args(const gds_method_arg *a, size_t n, UA_Argument *out) {
    for(size_t i = 0; i < n; i++) {
        UA_Argument_init(&out[i]);
        out[i].name = UA_STRING((char *)(uintptr_t)a[i].name);
        out[i].dataType = UA_NODEID_NUMERIC(0, a[i].dataType);
        out[i].valueRank = a[i].array ? UA_VALUERANK_ONE_DIMENSION : UA_VALUERANK_SCALAR;
    }
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode gds_add_method(gds_server *s, UA_NodeId node, UA_NodeId parent, const char *name,
                             const gds_method_arg *in, size_t nIn, UA_NodeId inId,
                             const gds_method_arg *out, size_t nOut, UA_NodeId outId) {
    UA_Argument inArgs[4], outArgs[4];
    if(nIn > GDS_ARRAY_SIZE(inArgs) || nOut > GDS_ARRAY_SIZE(outArgs))
        return UA_STATUSCODE_BADINTERNALERROR;
    (void)make_args(in, nIn, inArgs);
    (void)make_args(out, nOut, outArgs);
    UA_MethodAttributes ma = UA_MethodAttributes_default;
    ma.displayName = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)name);
    ma.executable = true;
    ma.userExecutable = true;
    return UA_Server_addMethodNodeEx(s->ua, node, parent, UA_NS0ID(HASCOMPONENT),
                                     UA_QUALIFIEDNAME(s->ns, (char *)(uintptr_t)name), ma, NULL,
                                     nIn, inArgs, inId, NULL, nOut, outArgs, outId, NULL, NULL,
                                     NULL);
}

UA_StatusCode gds_add_directory_method(gds_server *s, UA_UInt32 id, const char *name,
                                       const gds_method_arg *in, size_t nIn,
                                       const gds_method_arg *out, size_t nOut) {
    UA_NodeId node = UA_NODEID_NUMERIC(s->ns, id);
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    if(UA_Server_readNodeClass(s->ua, node, &nc) == UA_STATUSCODE_GOOD)
        return nc == UA_NODECLASS_METHOD ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADNODECLASSINVALID;
    return gds_add_method(s, node, UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY), name, in, nIn,
                          UA_NODEID_NULL, out, nOut, UA_NODEID_NULL);
}
