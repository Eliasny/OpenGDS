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

UA_StatusCode gds_own_config_install(gds_server *s) {
    UA_StatusCode r = leave_out(s->ua, UA_NS0ID_SERVERCONFIGURATION);
    if(r == UA_STATUSCODE_GOOD && gds_access_x509_users())
        r = leave_out(s->ua, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* §7.10.3: "The array is empty if the Server does not allow external
     * Clients to update the PrivateKey." */
    UA_Variant none;
    UA_Variant_setArray(&none, UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    return UA_Server_writeValue(
        s->ua, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_SUPPORTEDPRIVATEKEYFORMATS), none);
}
