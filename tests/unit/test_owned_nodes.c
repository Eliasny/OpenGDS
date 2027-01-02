/* OpenGDS unit test: the nodes that OpenGDS owns (gds_node_owned, issue
 * #49).
 *
 * An embedder may add, bind, re-permission and remove nodes of its own while
 * the server runs, but none that OpenGDS created or bound for itself: with
 * one certificate request waiting for approval, every kind of such a node
 * refuses every call of the embedder API, and the request is read back and
 * approved as if nothing had happened. What is the embedder's stays its to
 * change: its nodes in namespace 1, its own dialog below the Approvals
 * object (also over a change of the node role) and a FileType method it
 * bound before the first plugin trust list. Removing an embedder object that
 * references OpenGDS's nodes leaves them in place.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "common/buf.h"
#include "csr.h"
#include "gds_internal.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:owned"
#define EMBED_NS "urn:opengds:test:owned:embedder"
#define OWN_OBJ 1
#define ROLE_OBJ 2
#define TL_GROUP 3
#define NODESET_ROLE 4
#define FRESH 100 /* never created */

static gds_session admin, approver;
static UA_UInt16 ns;

/* ---- certificate requests (as test_approvals.c) ---- */

static UA_CallMethodResult call_on(gds_server *s, gds_session *as, UA_NodeId obj, UA_NodeId method,
                                   UA_Variant *in, size_t n) {
    UA_Server_setAdminSessionContext(gds_server_ua(s), as);
    UA_CallMethodRequest req;
    UA_CallMethodRequest_init(&req);
    req.objectId = obj;
    req.methodId = method;
    req.inputArguments = in;
    req.inputArgumentsSize = n;
    UA_CallMethodResult res = UA_Server_call(gds_server_ua(s), &req);
    UA_Server_setAdminSessionContext(gds_server_ua(s), NULL);
    return res;
}

static UA_CallMethodResult directory(gds_server *s, UA_UInt32 method, UA_Variant *in, size_t n) {
    return call_on(s, &admin, UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY),
                   UA_NODEID_NUMERIC(s->ns, method), in, n);
}

/* The call's NodeId output, moved to *out. */
static bool nodeid_result(UA_CallMethodResult *res, UA_NodeId *out) {
    bool ok = CHECK_EQ_INT(res->statusCode, UA_STATUSCODE_GOOD) &&
              CHECK(res->outputArgumentsSize == 1 &&
                    UA_Variant_hasScalarType(&res->outputArguments[0], &UA_TYPES[UA_TYPES_NODEID]) &&
                    UA_NodeId_copy(res->outputArguments[0].data, out) == UA_STATUSCODE_GOOD);
    UA_CallMethodResult_clear(res);
    return ok;
}

static bool register_app(gds_server *s, UA_NodeId *appId) {
    UA_LocalizedText name = UA_LOCALIZEDTEXT("en", "Owned nodes app");
    UA_String disc = UA_STRING("opc.tcp://localhost:4840");
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    rec.applicationUri = UA_STRING(TEST_URI ":app");
    rec.applicationType = UA_APPLICATIONTYPE_SERVER;
    rec.productUri = UA_STRING("urn:opengds:test:product");
    rec.applicationNames = &name;
    rec.applicationNamesSize = 1;
    rec.discoveryUrls = &disc;
    rec.discoveryUrlsSize = 1;
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE]);
    UA_CallMethodResult res = directory(s, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, &in, 1);
    return nodeid_result(&res, appId);
}

static bool make_csr(UA_ByteString *out) {
    gds_buf der = {0};
    bool ok = csr_rsa(TEST_URI ":app", &der) == GDS_OK;
    UA_ByteString bs = {der.len, der.data};
    ok = ok && UA_ByteString_copy(&bs, out) == UA_STATUSCODE_GOOD;
    gds_buf_free(&der);
    return ok;
}

static bool start_signing(gds_server *s, const UA_NodeId *appId, UA_NodeId *reqId) {
    UA_ByteString csr = UA_BYTESTRING_NULL;
    if(!CHECK(make_csr(&csr)))
        return false;
    UA_NodeId group =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId type = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_CallMethodResult res = directory(s, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, in, 4);
    UA_ByteString_clear(&csr);
    return nodeid_result(&res, reqId);
}

/* FinishRequest until it stops answering Bad_NothingToDo (the worker signs). */
static UA_StatusCode finish(gds_server *s, const UA_NodeId *appId, const UA_NodeId *reqId) {
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)reqId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = UA_STATUSCODE_BADNOTHINGTODO;
    for(int i = 0; i < 500 && r == UA_STATUSCODE_BADNOTHINGTODO; i++) {
        UA_CallMethodResult res = directory(s, UA_GDSID_DIRECTORY_FINISHREQUEST, in, 2);
        r = res.statusCode;
        UA_CallMethodResult_clear(&res);
        if(r == UA_STATUSCODE_BADNOTHINGTODO)
            (void)usleep(20000);
    }
    return r;
}

static UA_NodeId dialog_of(const UA_NodeId *reqId) {
    return UA_NODEID_GUID(1, reqId->identifier.guid);
}

static UA_NodeId approvals(void) {
    return UA_NODEID_STRING(1, "Approvals");
}

static UA_NodeId get_request_method(void) {
    return UA_NODEID_STRING(1, "Approvals.GetCertificateRequest");
}

/* GetCertificateRequest and Respond2 as the administrator who approves. */
static UA_StatusCode get_request(gds_server *s, const UA_NodeId *reqId) {
    UA_NodeId rid = dialog_of(reqId);
    UA_Variant in;
    UA_Variant_setScalar(&in, &rid, &UA_TYPES[UA_TYPES_NODEID]);
    UA_CallMethodResult res = call_on(s, &approver, approvals(), get_request_method(), &in, 1);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

static UA_StatusCode approve(gds_server *s, const UA_NodeId *reqId) {
    UA_Int32 resp = 0;
    UA_LocalizedText c = UA_LOCALIZEDTEXT("en", "known device");
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&in[1], &c, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    UA_CallMethodResult res =
        call_on(s, &approver, dialog_of(reqId), UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND2), in, 2);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* ---- the embedder ---- */

static UA_StatusCode nothing(void *ctx, const gds_caller *c, const UA_NodeId *objectId,
                             size_t nIn, const UA_Variant *in, size_t nOut, UA_Variant *out) {
    (void)ctx, (void)c, (void)objectId, (void)nIn, (void)in, (void)nOut, (void)out;
    return UA_STATUSCODE_GOOD;
}

static const UA_NodeId operator = {0, UA_NODEIDTYPE_NUMERIC, {UA_NS0ID_WELLKNOWNROLE_OPERATOR}};

static gds_method_def method_def(UA_NodeId id, UA_NodeId parent) {
    gds_method_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.methodId = id;
    d.parentId = parent;
    d.browseName = "Do";
    d.roles = &operator;
    d.rolesSize = 1;
    d.fn = nothing;
    return d;
}

static gds_property_def property_def(UA_NodeId object, UA_UInt32 *value) {
    gds_property_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.objectId = object;
    d.nsIndex = ns;
    d.name = "Note";
    d.dataType = UA_NS0ID(UINT32);
    d.valueRank = UA_VALUERANK_SCALAR;
    UA_Variant_setScalar(&d.value, value, &UA_TYPES[UA_TYPES_UINT32]);
    return d;
}

static bool exists(gds_server *s, UA_NodeId id) {
    UA_NodeClass nc;
    return UA_Server_readNodeClass(gds_server_ua(s), id, &nc) == UA_STATUSCODE_GOOD;
}

/* A child by its BrowseName in namespace nameNs, or that child's own child
 * b (NULL: none). The translate call starts from a Method too. */
static UA_NodeId child(gds_server *s, UA_NodeId parent, UA_UInt16 nameNs, const char *a,
                       const char *b) {
    UA_RelativePathElement e[2];
    memset(e, 0, sizeof(e));
    for(size_t i = 0; i < 2; i++) {
        e[i].referenceTypeId = UA_NS0ID(HIERARCHICALREFERENCES);
        e[i].includeSubtypes = true;
    }
    e[0].targetName = UA_QUALIFIEDNAME(nameNs, (char *)(uintptr_t)a);
    e[1].targetName = UA_QUALIFIEDNAME(nameNs, (char *)(uintptr_t)(b ? b : ""));
    UA_BrowsePath path;
    UA_BrowsePath_init(&path);
    path.startingNode = parent;
    path.relativePath.elements = e;
    path.relativePath.elementsSize = b ? 2 : 1;
    UA_BrowsePathResult bp = UA_Server_translateBrowsePathToNodeIds(gds_server_ua(s), &path);
    UA_NodeId id = UA_NODEID_NULL;
    if(bp.statusCode == UA_STATUSCODE_GOOD && bp.targetsSize > 0 &&
       UA_NodeId_copy(&bp.targets[0].targetId.nodeId, &id) != UA_STATUSCODE_GOOD)
        id = UA_NODEID_NULL;
    UA_BrowsePathResult_clear(&bp);
    return id;
}

static bool has_method(gds_server *s, UA_NodeId parent, UA_NodeId method) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = parent;
    bd.referenceTypeId = UA_NS0ID(HASCOMPONENT);
    bd.includeSubtypes = true;
    UA_BrowseResult br = UA_Server_browse(gds_server_ua(s), 0, &bd);
    bool found = false;
    for(size_t i = 0; i < br.referencesSize; i++)
        found = found || UA_NodeId_equal(&br.references[i].nodeId.nodeId, &method);
    UA_BrowseResult_clear(&br);
    return found;
}

/* ---- cases ---- */

/* Every call on one of OpenGDS's nodes, and every way to add one below it. */
static void refused(gds_server *s, const char *what, UA_NodeId id) {
    int before = check_failures;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    CHECK(UA_Server_readNodeClass(gds_server_ua(s), id, &nc) == UA_STATUSCODE_GOOD);
    gds_role_permission rp = {operator, UA_PERMISSIONTYPE_CALL};
    CHECK(gds_server_remove_node(s, &id) == GDS_EDENIED);
    CHECK(gds_server_set_role_permissions(s, &id, &rp, 1) == GDS_EDENIED);
    CHECK(gds_server_set_role_permissions(s, &id, NULL, 0) == GDS_EDENIED);
    CHECK(gds_server_set_role_boolean(s, &id, &operator, 1) == GDS_EDENIED);
    UA_NodeId fresh = UA_NODEID_NUMERIC(ns, FRESH);
    gds_method_def m = method_def(id, UA_NODEID_NUMERIC(ns, OWN_OBJ));
    /* what is not a method cannot be bound at all */
    CHECK(gds_server_bind_method(s, &m) ==
          (nc == UA_NODECLASS_METHOD ? GDS_EDENIED : GDS_EINVAL));
    CHECK(gds_server_add_method(s, &m) == GDS_EDENIED);
    m = method_def(fresh, id);
    CHECK(gds_server_add_method(s, &m) == GDS_EDENIED);
    CHECK(gds_server_add_object(s, &fresh, &id, "Below", NULL) == GDS_EDENIED);
    UA_UInt32 v = 1;
    gds_property_def p = property_def(id, &v);
    p.propertyId = fresh;
    CHECK(gds_server_add_property(s, &p) == GDS_EDENIED);
    CHECK(gds_server_set_property_value(s, &id, ns, "Note", &p.value) == GDS_EDENIED);
    CHECK(!exists(s, fresh));
    CHECK(exists(s, id));
    if(check_failures != before)
        fprintf(stderr, "  ... on %s\n", what);
}

/* A child of one of OpenGDS's nodes; NULL b for a direct one. */
static void refused_child(gds_server *s, UA_NodeId parent, const char *a, const char *b) {
    UA_NodeId id = child(s, parent, 0, a, b);
    refused(s, b ? b : a, id);
    UA_NodeId_clear(&id);
}

static void test_approval_nodes(gds_server *s, const UA_NodeId *reqId) {
    UA_NodeId dialog = dialog_of(reqId);
    refused(s, "Approvals", approvals());
    refused(s, "GetCertificateRequest", get_request_method());
    refused_child(s, get_request_method(), "InputArguments", NULL);
    refused(s, "the dialog of a request", dialog);
    refused_child(s, dialog, "Prompt", NULL);
    refused_child(s, dialog, "DialogState", NULL);
    refused_child(s, dialog, "DialogState", "Id");
}

static void test_ns0_nodes(gds_server *s) {
    static const struct {
        const char *name;
        UA_UInt32 id;
    } nodes[] = {
        {"Respond", UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND},
        {"Respond2", UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2},
        {"Acknowledge", UA_NS0ID_ACKNOWLEDGEABLECONDITIONTYPE_ACKNOWLEDGE},
        {"ServiceLevel", UA_NS0ID_SERVER_SERVICELEVEL},
        {"EstimatedReturnTime", UA_NS0ID_SERVER_ESTIMATEDRETURNTIME},
        {"Auditing", UA_NS0ID_SERVER_AUDITING},
        {"UserManagement", UA_NS0ID_USERMANAGEMENT},
        {"AddUser", UA_NS0ID_USERMANAGEMENT_ADDUSER},
        {"Users", UA_NS0ID_USERMANAGEMENT_USERS},
        {"PasswordLength", UA_NS0ID_USERMANAGEMENT_PASSWORDLENGTH},
        {"SecurityAdmin", UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN},
        {"Anonymous", UA_NS0ID_WELLKNOWNROLE_ANONYMOUS},
        {"FileType Open", UA_NS0ID_FILETYPE_OPEN},
        {"TrustListType AddCertificate", UA_NS0ID_TRUSTLISTTYPE_ADDCERTIFICATE},
    };
    for(size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++)
        refused(s, nodes[i].name, UA_NODEID_NUMERIC(0, nodes[i].id));
    refused_child(s, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND2), "InputArguments", NULL);
    refused_child(s, UA_NS0ID(WELLKNOWNROLE_SECURITYADMIN), "AddIdentity", NULL);
    refused_child(s, UA_NS0ID(WELLKNOWNROLE_SECURITYADMIN), "Identities", NULL);
}

/* The GDS's own nodes, and an embedder's Role, whose methods and Properties
 * OpenGDS answers too. */
static void test_other_nodes(gds_server *s) {
    refused(s, "Directory", UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY));
    refused(s, "DiscoveryAdmin", UA_NODEID_NUMERIC(s->ns, UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN));
    refused(s, "RegisterNeedsDiscoveryAdmin",
            UA_NODEID_STRING(1, "Directory.RegisterNeedsDiscoveryAdmin"));
    /* a Property of a GDS object that open62541 numbered in namespace 0 */
    UA_NodeId policies = child(s, UA_NODEID_STRING(s->ns, "KeyCredentialManagement/mqtt"), s->ns,
                               "SecurityPolicyUris", NULL);
    CHECK_EQ_INT(policies.namespaceIndex, 0);
    refused(s, "SecurityPolicyUris", policies);
    UA_NodeId role = UA_NODEID_NUMERIC(ns, ROLE_OBJ);
    refused(s, "an embedder Role", role);
    refused_child(s, role, "Identities", NULL);
    /* a Role that came with its methods, outside namespaces 0 and 1 */
    UA_NodeId nodeset = UA_NODEID_NUMERIC(ns, NODESET_ROLE);
    UA_NodeId args = child(s, nodeset, 0, "RemoveIdentity", "InputArguments");
    CHECK(args.namespaceIndex == ns);
    refused(s, "its InputArguments", args);
    UA_NodeId_clear(&args);
    /* the Property the vendor gave that Role is still the embedder's */
    UA_NodeId note = UA_NODEID_NUMERIC(ns, NODESET_ROLE + 3);
    gds_role_permission rp = {operator, UA_PERMISSIONTYPE_READ};
    CHECK(gds_server_set_role_permissions(s, &note, &rp, 1) == GDS_OK);
    CHECK(gds_server_set_role_permissions(s, &note, NULL, 0) == GDS_OK);
    CHECK(gds_server_remove_node(s, &note) == GDS_OK);
    CHECK(!exists(s, note));
    /* the header's older promises */
    UA_NodeId gdsNode = UA_NODEID_NUMERIC(s->ns, FRESH), objects = UA_NS0ID(OBJECTSFOLDER);
    CHECK(gds_server_add_object(s, &gdsNode, &objects, "Gds", NULL) == GDS_EINVAL);
    UA_NodeId server = UA_NS0ID(SERVER);
    CHECK(gds_server_remove_node(s, &server) == GDS_EDENIED);
}

/* The embedder bound GetPosition before its trust list took FileType's
 * methods over, so it is still its own to manage. */
static void test_file_methods(gds_server *s) {
    gds_role_permission rp = {operator, UA_PERMISSIONTYPE_CALL};
    UA_NodeId getPosition = UA_NS0ID(FILETYPE_GETPOSITION);
    gds_method_def m = method_def(getPosition, UA_NODEID_NULL);
    CHECK(gds_server_bind_method(s, &m) == GDS_EEXISTS);
    CHECK(gds_server_set_role_permissions(s, &getPosition, &rp, 1) == GDS_OK);
    CHECK(gds_server_set_role_permissions(s, &getPosition, NULL, 0) == GDS_OK);
}

/* The methods of a plugin trust list are those of the types, shared by
 * every list, so they are OpenGDS's once it answers them. The list's objects
 * are the embedder's. */
static void test_trust_list_methods(gds_server *s) {
    UA_NodeId group = UA_NODEID_NUMERIC(ns, TL_GROUP);
    static const char *const methods[] = {"Open", "Read", "CloseAndUpdate", "AddCertificate"};
    for(size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++)
        refused_child(s, group, "TrustList", methods[i]);
    /* nor can a method of the embedder's take the place of one */
    UA_NodeId list = child(s, group, 0, "TrustList", NULL);
    for(size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        UA_NodeId of = child(s, list, 0, methods[i], NULL);
        gds_method_def m = method_def(UA_NODEID_NUMERIC(ns, FRESH), list);
        m.browseName = methods[i];
        m.flags = GDS_METHOD_BROWSENAME_NS(0);
        CHECK(gds_server_add_method(s, &m) == GDS_EDENIED);
        CHECK(!exists(s, m.methodId));
        CHECK(has_method(s, list, of));
        UA_NodeId_clear(&of);
    }
    UA_NodeId_clear(&list);
}

/* An object with a method, a Property and RolePermissions, then removed. */
static void usable(gds_server *s, UA_NodeId id, UA_NodeId method) {
    UA_NodeId objects = UA_NS0ID(OBJECTSFOLDER);
    gds_role_permission rp = {operator, UA_PERMISSIONTYPE_CALL};
    UA_UInt32 v = 7;
    CHECK(gds_server_remove_node(s, &id) == GDS_ENOTFOUND);
    CHECK(gds_server_set_role_permissions(s, &id, &rp, 1) == GDS_ENOTFOUND);
    CHECK(gds_server_set_role_boolean(s, &id, &operator, 1) == GDS_ENOTFOUND);
    CHECK(gds_server_add_object(s, &id, &objects, "Mine", NULL) == GDS_OK);
    CHECK(gds_server_add_object(s, &id, &objects, "Mine", NULL) == GDS_EEXISTS);
    gds_method_def m = method_def(method, id);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    gds_property_def p = property_def(id, &v);
    CHECK(gds_server_add_property(s, &p) == GDS_OK);
    CHECK(gds_server_set_property_value(s, &id, ns, "Note", &p.value) == GDS_OK);
    CHECK(gds_server_set_role_permissions(s, &id, &rp, 1) == GDS_OK);
    CHECK(gds_server_set_role_permissions(s, &method, &rp, 1) == GDS_OK);
    CHECK(gds_server_remove_node(s, &id) == GDS_OK);
    CHECK(!exists(s, id) && !exists(s, method));
    CHECK_EQ_INT(s->nPerms, 0);
}

/* Namespace 1 is the embedder's as well: a string NodeId, and a GUID like
 * those of the approval dialogs. */
static void test_own_nodes(gds_server *s) {
    usable(s, UA_NODEID_STRING(1, "Mine"), UA_NODEID_STRING(1, "Mine.Do"));
    usable(s, UA_NODEID_GUID(1, UA_Guid_random()), UA_NODEID_NUMERIC(1, 77));
}

/* An embedder object that references OpenGDS's nodes (only the raw handle
 * can do that) goes alone. */
static void test_shared_children(gds_server *s, const UA_NodeId *reqId) {
    UA_Server *ua = gds_server_ua(s);
    UA_NodeId id = UA_NODEID_NUMERIC(ns, 50), objects = UA_NS0ID(OBJECTSFOLDER);
    CHECK(gds_server_add_object(s, &id, &objects, "Parent", NULL) == GDS_OK);
    UA_ExpandedNodeId t[3];
    memset(t, 0, sizeof(t));
    t[0].nodeId = approvals();
    t[1].nodeId = get_request_method();
    t[2].nodeId = dialog_of(reqId);
    for(size_t i = 0; i < 3; i++)
        CHECK_EQ_INT(UA_Server_addReference(ua, id, UA_NS0ID(HASCOMPONENT), t[i], true),
                     UA_STATUSCODE_GOOD);
    CHECK(gds_server_remove_node(s, &id) == GDS_OK);
    CHECK(!exists(s, id));
    for(size_t i = 0; i < 3; i++)
        CHECK(exists(s, t[i].nodeId));
}

static UA_StatusCode on_respond(void *ctx, const gds_caller *caller, const UA_NodeId *dialogId,
                                int32_t selected, const UA_LocalizedText *comment) {
    (void)ctx, (void)caller, (void)dialogId, (void)selected, (void)comment;
    return UA_STATUSCODE_GOOD;
}

static gds_status add_own_dialog(gds_server *s, UA_NodeId want, UA_NodeId *id) {
    static const char *const options[] = {"Yes", "No"};
    gds_dialog_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.sourceNode = approvals();
    d.dialogId = want;
    d.name = "Own";
    d.prompt = "Mine?";
    d.responseOptions = options;
    d.responseOptionsSize = 2;
    d.cancelResponse = 1;
    d.severity = 300;
    d.respondRoles = &operator;
    d.respondRolesSize = 1;
    d.respond = on_respond;
    return gds_server_add_dialog(s, &d, id);
}

static void iterate(gds_server *s) {
    for(int i = 0; i < 20; i++)
        (void)UA_Server_run_iterate(gds_server_ua(s), false);
}

/* The embedder's dialog looks like one of OpenGDS's (ns=1, a GUID, below
 * Approvals). A STANDBY hides the dialogs of the requests, not this one. */
static void test_own_dialog(gds_server *s, const UA_NodeId *reqId) {
    UA_NodeId want = UA_NODEID_GUID(1, UA_Guid_random()), id = UA_NODEID_NULL;
    if(!CHECK(add_own_dialog(s, want, &id) == GDS_OK) || !CHECK(UA_NodeId_equal(&id, &want)))
        return;
    gds_role_permission rp = {operator, UA_PERMISSIONTYPE_CALL};
    CHECK(gds_server_set_role_permissions(s, &id, &rp, 1) == GDS_OK);
    CHECK(gds_server_set_role_permissions(s, &id, NULL, 0) == GDS_OK);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 100, 0) == GDS_OK);
    iterate(s);
    CHECK(!exists(s, dialog_of(reqId)));
    CHECK(exists(s, id));
    CHECK(gds_server_set_role(s, GDS_NODE_PRIMARY, 255, 0) == GDS_OK);
    iterate(s);
    CHECK(exists(s, dialog_of(reqId)));
    CHECK(exists(s, id));
    refused(s, "the dialog raised again", dialog_of(reqId));
    CHECK(gds_server_remove_dialog(s, &id) == GDS_OK);
    CHECK(!exists(s, id));
    UA_NodeId_clear(&id);
}

static UA_StatusCode respond(gds_server *s, const UA_NodeId *reqId) {
    UA_Int32 resp = 0;
    UA_Variant in;
    UA_Variant_setScalar(&in, &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_CallMethodResult res =
        call_on(s, &approver, dialog_of(reqId), UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND), &in, 1);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    return r;
}

/* A method added to a type under the BrowseName of one of its own leaves
 * that one: later dialogs are answered with Respond and Respond2. */
static void test_method_under_type(gds_server *s, const UA_NodeId *appId) {
    UA_NodeId type = UA_NS0ID(DIALOGCONDITIONTYPE);
    gds_method_def m = method_def(UA_NODEID_NUMERIC(ns, 101), type);
    m.browseName = "Respond";
    m.flags = GDS_METHOD_BROWSENAME_NS(0);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK(has_method(s, type, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND)));
    UA_NodeId second = UA_NODEID_NULL, third = UA_NODEID_NULL;
    if(CHECK(start_signing(s, appId, &second)) && CHECK(start_signing(s, appId, &third))) {
        CHECK_EQ_INT(respond(s, &second), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(finish(s, appId, &second), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(approve(s, &third), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(finish(s, appId, &third), UA_STATUSCODE_GOOD);
    }
    UA_NodeId_clear(&second);
    UA_NodeId_clear(&third);
}

static UA_StatusCode acknowledge(gds_server *s, const UA_NodeId *condition, gds_alarm *a) {
    static gds_session secAdmin;
    secAdmin = admin;
    secAdmin.roles = GDS_ROLE_SECURITY_ADMIN;
    UA_ByteString eventId = UA_BYTESTRING_NULL;
    UA_LocalizedText comment = UA_LOCALIZEDTEXT("en", "seen");
    CHECK(gds_alarm_last_event_id(a, &eventId) == UA_STATUSCODE_GOOD);
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &eventId, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_Variant_setScalar(&in[1], &comment, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    UA_CallMethodResult res = call_on(s, &secAdmin, *condition,
                                      UA_NS0ID(ACKNOWLEDGEABLECONDITIONTYPE_ACKNOWLEDGE), in, 2);
    UA_StatusCode r = res.statusCode;
    UA_CallMethodResult_clear(&res);
    UA_ByteString_clear(&eventId);
    return r;
}

static gds_alarm *active_alarm(gds_server *s, UA_NodeId id, const char *name) {
    static const UA_NodeId secAdmin = {0, UA_NODEIDTYPE_NUMERIC,
                                       {UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN}};
    gds_alarm_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.alarmId = id;
    d.sourceNode = UA_NODEID_NUMERIC(ns, OWN_OBJ);
    d.name = name;
    d.ackRoles = &secAdmin;
    d.ackRolesSize = 1;
    gds_alarm *a = NULL;
    if(!CHECK(gds_server_add_alarm(s, &d, &a) == GDS_OK) ||
       !CHECK(gds_server_set_alarm(a, true, 500, "Raised") == GDS_OK))
        return NULL;
    iterate(s);
    return a;
}

/* The same for an alarm's Acknowledge. */
static void test_acknowledge_under_type(gds_server *s) {
    UA_NodeId type = UA_NS0ID(ACKNOWLEDGEABLECONDITIONTYPE);
    UA_NodeId first = UA_NODEID_NUMERIC(ns, 102), later = UA_NODEID_NUMERIC(ns, 103);
    if(!active_alarm(s, first, "First"))
        return;
    gds_method_def m = method_def(UA_NODEID_NUMERIC(ns, 104), type);
    m.browseName = "Acknowledge";
    m.flags = GDS_METHOD_BROWSENAME_NS(0);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK(has_method(s, type, UA_NS0ID(ACKNOWLEDGEABLECONDITIONTYPE_ACKNOWLEDGE)));
    gds_alarm *a = active_alarm(s, later, "Later");
    if(a)
        CHECK_EQ_INT(acknowledge(s, &later, a), UA_STATUSCODE_GOOD);
}

/* An object of a type's declaration keeps its method too, although its
 * NodeClass is Object. */
static void test_method_under_declaration(gds_server *s) {
    UA_Server *ua = gds_server_ua(s);
    UA_NodeId type = UA_NODEID_NUMERIC(ns, 110), part = UA_NODEID_NUMERIC(ns, 111);
    UA_NodeId go = UA_NODEID_NUMERIC(ns, 112), instance = UA_NODEID_NUMERIC(ns, 113);
    UA_NodeId objects = UA_NS0ID(OBJECTSFOLDER), mandatory = UA_NS0ID(MODELLINGRULE_MANDATORY);
    UA_ExpandedNodeId rule = {mandatory, UA_STRING_NULL, 0};
    UA_ObjectTypeAttributes ta = UA_ObjectTypeAttributes_default;
    UA_ObjectAttributes oa = UA_ObjectAttributes_default;
    UA_MethodAttributes ma = UA_MethodAttributes_default;
    CHECK(UA_Server_addObjectTypeNode(ua, type, UA_NS0ID(BASEOBJECTTYPE), UA_NS0ID(HASSUBTYPE),
                                      UA_QUALIFIEDNAME(ns, "DeviceType"), ta, NULL, NULL) ==
          UA_STATUSCODE_GOOD);
    CHECK(UA_Server_addObjectNode(ua, part, type, UA_NS0ID(HASCOMPONENT),
                                  UA_QUALIFIEDNAME(ns, "Part"), UA_NS0ID(BASEOBJECTTYPE), oa,
                                  NULL, NULL) == UA_STATUSCODE_GOOD);
    CHECK(UA_Server_addReference(ua, part, UA_NS0ID(HASMODELLINGRULE), rule, true) ==
          UA_STATUSCODE_GOOD);
    CHECK(UA_Server_addMethodNode(ua, go, part, UA_NS0ID(HASCOMPONENT),
                                  UA_QUALIFIEDNAME(ns, "Go"), ma, NULL, 0, NULL, 0, NULL, NULL,
                                  NULL) == UA_STATUSCODE_GOOD);
    CHECK(UA_Server_addReference(ua, go, UA_NS0ID(HASMODELLINGRULE), rule, true) ==
          UA_STATUSCODE_GOOD);
    /* the instance's Part shares the method */
    CHECK(UA_Server_addObjectNode(ua, instance, objects, UA_NS0ID(ORGANIZES),
                                  UA_QUALIFIEDNAME(ns, "Device"), type, oa, NULL, NULL) ==
          UA_STATUSCODE_GOOD);
    gds_method_def m = method_def(UA_NODEID_NUMERIC(ns, 114), part);
    m.browseName = "Go";
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK(has_method(s, part, go));
}

/* ---- setup ---- */

static bool no_registration(void *ctx, const gds_caller *c, const gds_registration_change *ch) {
    (void)ctx, (void)c, (void)ch;
    return false;
}

static void setup(gds_server *s, const char *dir) {
    /* its Property is a node of OpenGDS as well */
    CHECK(gds_server_set_registration_rights_hook(s, no_registration, NULL) == GDS_OK);
    CHECK(gds_server_add_namespace(s, EMBED_NS, &ns) == GDS_OK);
    UA_NodeId obj = UA_NODEID_NUMERIC(ns, OWN_OBJ), objects = UA_NS0ID(OBJECTSFOLDER);
    CHECK(gds_server_add_object(s, &obj, &objects, "Embedder", NULL) == GDS_OK);
    UA_NodeId role = UA_NODEID_NUMERIC(ns, ROLE_OBJ);
    CHECK(gds_server_add_role(s, "RegistrarAdmin", &role) == GDS_OK);
    /* as a NodeSet defines a Role: the Object with a method of its own */
    UA_NodeId nodeset = UA_NODEID_NUMERIC(ns, NODESET_ROLE);
    CHECK(gds_server_add_object(s, &nodeset, &objects, "SoftwareUpdateAdmin", NULL) == GDS_OK);
    UA_Argument in;
    UA_Argument_init(&in);
    in.name = UA_STRING("RuleToRemove");
    in.dataType = UA_NS0ID(UINT32);
    in.valueRank = UA_VALUERANK_SCALAR;
    /* its InputArguments has a NodeId of that namespace, as theirs have */
    CHECK(UA_Server_addMethodNodeEx(
              gds_server_ua(s), UA_NODEID_NUMERIC(ns, NODESET_ROLE + 1), nodeset,
              UA_NS0ID(HASCOMPONENT), UA_QUALIFIEDNAME(0, "RemoveIdentity"),
              UA_MethodAttributes_default, NULL, 1, &in,
              UA_NODEID_NUMERIC(ns, NODESET_ROLE + 2), NULL, 0, NULL, UA_NODEID_NULL, NULL, NULL,
              NULL) == UA_STATUSCODE_GOOD);
    /* and a Property that is the vendor's, not one of RoleType's */
    UA_UInt32 level = 3;
    gds_property_def note = property_def(nodeset, &level);
    note.propertyId = UA_NODEID_NUMERIC(ns, NODESET_ROLE + 3);
    CHECK(gds_server_add_property(s, &note) == GDS_OK);
    CHECK(gds_server_add_role(s, "SoftwareUpdateAdmin", &nodeset) == GDS_OK);
    gds_method_def m = method_def(UA_NS0ID(FILETYPE_GETPOSITION), UA_NODEID_NULL);
    CHECK(gds_server_bind_method(s, &m) == GDS_OK);
    char pki[1024];
    CHECK(gds_path(pki, sizeof(pki), "%s/pki", dir) == GDS_OK);
    gds_trust_list_def t;
    memset(&t, 0, sizeof(t));
    t.abi_major = GDS_PLUGIN_ABI_MAJOR;
    t.abi_minor = GDS_PLUGIN_ABI_MINOR;
    t.struct_size = sizeof(t);
    t.groupId = UA_NODEID_NUMERIC(ns, TL_GROUP);
    t.parentId = approvals();
    t.name = "Targets";
    t.pkiDir = pki;
    t.roles = &operator;
    t.rolesSize = 1;
    CHECK(gds_server_add_trust_list(s, &t) == GDS_EDENIED);
    t.parentId = obj;
    CHECK(gds_server_add_trust_list(s, &t) == GDS_OK);
}

static void run(gds_server *s, const char *dir) {
    UA_NodeId appId = UA_NODEID_NULL, reqId = UA_NODEID_NULL;
    setup(s, dir);
    if(CHECK_EQ_INT(UA_Server_run_startup(gds_server_ua(s)), UA_STATUSCODE_GOOD) &&
       register_app(s, &appId) && start_signing(s, &appId, &reqId)) {
        test_approval_nodes(s, &reqId);
        test_ns0_nodes(s);
        test_other_nodes(s);
        test_file_methods(s);
        test_trust_list_methods(s);
        test_own_nodes(s);
        test_shared_children(s, &reqId);
        test_own_dialog(s, &reqId);
        test_method_under_type(s, &appId);
        test_acknowledge_under_type(s);
        test_method_under_declaration(s);
        /* nothing of this changed how a request is decided, or by whom */
        CHECK_EQ_INT(get_request(s, &reqId), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(approve(s, &reqId), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(finish(s, &appId, &reqId), UA_STATUSCODE_GOOD);
        CHECK(!exists(s, dialog_of(&reqId)));
    }
    (void)UA_Server_run_shutdown(gds_server_ua(s));
    UA_NodeId_clear(&appId);
    UA_NodeId_clear(&reqId);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "owned-nodes-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) || !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD))
        return CHECK_DONE();

    admin.roles = GDS_ROLE_DISCOVERY_ADMIN | GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN;
    admin.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(admin.user, "registrar", sizeof("registrar"));
    approver.roles = GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN;
    approver.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    memcpy(approver.user, "approver", sizeof("approver"));

    static gds_users users;
    static const char *const profiles[] = {
        "http://opcfoundation.org/UA-Profile/Authentication/mqtt-username"};
    static const gds_keycred_service services[] = {{"mqtt", "mqtts://broker.example:8883", profiles, 1}};
    gds_server_config cfg = {0};
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS owned nodes test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_MANUAL;
    cfg.keyCredServices = services;
    cfg.keyCredServicesSize = 1;
    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s)
        run(s, argv[1]);
    gds_server_delete(s);

    gds_store_close(st);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_ca_close(ca);
    return CHECK_DONE();
}
