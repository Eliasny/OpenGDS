/* OpenGDS - the GDS's own ServerConfiguration Object (OPC 10000-12
 * §7.10.4).
 *
 * The GDS does not support push management of itself: it renews its own
 * certificate (docs/opengdsd.md), and any client certificate opens a
 * SecureChannel (gds_server.c), so there is no trust list to change. The
 * push Methods are for a Server that "supports PushManagement" (§7.10.1),
 * but open62541 offers them on every server. They are taken out here, with
 * the empty KeyCredentialConfiguration folder (§8.6). The Object stays:
 * MulticastDnsEnabled and OPC 10000-18's UserManagement are in it.
 *
 * With a list of trusted user certificates (userPkiDir) a SecurityAdmin
 * manages that list here: DefaultUserTokenGroup, ApplyChanges and
 * GetRejectedList stay. GetRejectedList asks the group of the SecureChannels
 * too, so the accept-all group has list functions.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <open62541/plugin/certificategroup_default.h>

#include <string.h>

#include "gds_internal.h"
#include "common/limits.h"
#include "common/banned.h"

/* ---- the accept-all CertificateGroup ---- */

static UA_StatusCode no_get(UA_CertificateGroup *g, UA_TrustListDataType *list) {
    (void)g, (void)list;
    return UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode no_change(UA_CertificateGroup *g, const UA_TrustListDataType *list) {
    (void)g, (void)list;
    return UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode no_crls(UA_CertificateGroup *g, const UA_ByteString *cert,
                             const UA_Boolean trusted, UA_ByteString **crls, size_t *n) {
    (void)g, (void)cert, (void)trusted, (void)crls, (void)n;
    return UA_STATUSCODE_BADNOTSUPPORTED;
}

/* This group rejects no certificate, so none is in its list (§7.10.12). */
static UA_StatusCode none_rejected(UA_CertificateGroup *g, UA_ByteString **list, size_t *n) {
    (void)g;
    *list = NULL;
    *n = 0;
    return UA_STATUSCODE_GOOD;
}

void gds_own_accept_all(UA_CertificateGroup *g) {
    UA_CertificateGroup_AcceptAll(g);
    g->getTrustList = no_get;
    g->setTrustList = no_change;
    g->addToTrustList = no_change;
    g->removeFromTrustList = no_change;
    g->getRejectedList = none_rejected;
    g->getCertificateCrls = no_crls;
}

/* ---- the Object ---- */

/* The Objects and Methods that stay. A list of what goes would let through
 * whatever a newer information model adds. */
static bool stays(const UA_NodeId *id) {
    if(id->namespaceIndex != 0 || id->identifierType != UA_NODEIDTYPE_NUMERIC)
        return false;
    switch(id->identifier.numeric) {
    case UA_NS0ID_USERMANAGEMENT:        /* OPC 10000-18 (gds_users.c) */
    case UA_NS0ID_AUTHORIZATIONSERVICES: /* §9.7, not push management */
        return true;
    case UA_NS0ID_SERVERCONFIGURATION_APPLYCHANGES:
    case UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST:
    case UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS:
    case UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP:
        return gds_access_x509_users();
    default:
        return false;
    }
}

/* Takes out every other Object and Method of parent, with all below it. */
static UA_StatusCode leave_out(UA_Server *ua, UA_UInt32 parent) {
    UA_BrowseDescription d;
    UA_BrowseDescription_init(&d);
    d.nodeId = UA_NODEID_NUMERIC(0, parent);
    d.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    d.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    d.includeSubtypes = true;
    d.nodeClassMask = UA_NODECLASS_OBJECT | UA_NODECLASS_METHOD;
    UA_BrowseResult b = UA_Server_browse(ua, 0, &d);
    UA_StatusCode r = b.statusCode;
    for(size_t i = 0; i < b.referencesSize && r == UA_STATUSCODE_GOOD; i++)
        if(!stays(&b.references[i].nodeId.nodeId))
            r = UA_Server_deleteNode(ua, b.references[i].nodeId.nodeId, true);
    UA_BrowseResult_clear(&b);
    return r;
}

/* OPC 10000-12, GetRejectedList of the ServerConfiguration: "Servers should
 * omit older entries from the list returned if the maximum message size is not
 * large enough to allow the entire list to be returned." The library returns
 * all it holds, the oldest first. */
static GDS_METHOD(rejected_list) {
    gds_server *s = gds_ctx(methodContext);
    UA_StatusCode r = s->libraryRejectedList(server, sessionId, sessionContext, methodId,
                                             methodContext, objectId, objectContext, inputSize,
                                             input, outputSize, output);
    if(r != UA_STATUSCODE_GOOD || outputSize != 1 ||
       output[0].type != &UA_TYPES[UA_TYPES_BYTESTRING] || output[0].arrayLength == 0)
        return r;
    UA_ByteString *a = output[0].data;
    const size_t n = output[0].arrayLength, budget = gds_page_bytes(s);
    size_t keep = 0, bytes = 0;
    while(keep < n && a[n - 1 - keep].length + 4 <= budget - bytes)
        bytes += a[n - 1 - keep++].length + 4; /* 4: its length on the wire */
    if(keep == n)
        return r;
    for(size_t i = 0; i < n - keep; i++)
        UA_ByteString_clear(&a[i]);
    memmove(a, a + (n - keep), keep * sizeof(*a));
    output[0].arrayLength = keep;
    if(keep == 0) {
        UA_free(a);
        output[0].data = UA_EMPTY_ARRAY_SENTINEL;
    }
    return r;
}

static UA_StatusCode bound_rejected_list(gds_server *s) {
    const UA_NodeId m =
        UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST);
    UA_StatusCode r = UA_Server_getMethodNodeCallback(s->ua, m, &s->libraryRejectedList);
    if(r == UA_STATUSCODE_GOOD && !s->libraryRejectedList)
        r = UA_STATUSCODE_BADINTERNALERROR;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setNodeContext(s->ua, m, s);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setMethodNodeCallback(s->ua, m, rejected_list);
    return r;
}

UA_StatusCode gds_own_config_install(gds_server *s) {
    UA_StatusCode r = leave_out(s->ua, UA_NS0ID_SERVERCONFIGURATION);
    if(r == UA_STATUSCODE_GOOD && gds_access_x509_users())
        r = leave_out(s->ua, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS);
    if(r == UA_STATUSCODE_GOOD && gds_access_x509_users())
        r = bound_rejected_list(s);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* §7.10.3: "The array is empty if the Server does not allow external
     * Clients to update the PrivateKey." */
    UA_Variant none;
    UA_Variant_setArray(&none, UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    return UA_Server_writeValue(
        s->ua, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_SUPPORTEDPRIVATEKEYFORMATS), none);
}
