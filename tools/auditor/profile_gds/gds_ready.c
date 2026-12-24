/* OpenGDS Auditor GDS profile - what the target offers, and which tests can
 * run on it. A GDS need not be a CertificateManager (12 §3.1.8: "a GDS may
 * also be a CertificateManager"), and a CertificateManager chooses the
 * CertificateTypes of its groups. Both are read once, over the
 * administrator's Session, and decided here for every test.
 * SPDX-License-Identifier: MPL-2.0 */
#include "gds_target.h"

#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <string.h>

#include "common/banned.h"

#define MAX_TYPE_DEPTH 16 /* HasSubtype steps from the Directory's type upwards */

/* The target of the one reference of this type and direction from node */
static bool one_target(UA_Client *c, UA_NodeId node, UA_UInt32 refType, UA_BrowseDirection dir,
                       UA_NodeId *out) {
    UA_NodeId_init(out);
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = node;
    bd.browseDirection = dir;
    bd.referenceTypeId = UA_NODEID_NUMERIC(0, refType);
    bd.resultMask = UA_BROWSERESULTMASK_NONE;
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.nodesToBrowse = &bd;
    req.nodesToBrowseSize = 1;
    UA_BrowseResponse resp = UA_Client_Service_browse(c, req);
    bool ok = resp.responseHeader.serviceResult == UA_STATUSCODE_GOOD && resp.resultsSize == 1 &&
              resp.results[0].statusCode == UA_STATUSCODE_GOOD &&
              resp.results[0].referencesSize > 0;
    if(ok) {
        const UA_ExpandedNodeId *x = &resp.results[0].references[0].nodeId;
        ok = x->serverIndex == 0 && x->namespaceUri.length == 0 &&
             UA_NodeId_copy(&x->nodeId, out) == UA_STATUSCODE_GOOD;
    }
    UA_BrowseResponse_clear(&resp);
    return ok;
}

gt_dir_kind gt_directory_kind(gds_target *t) {
    if(t->dirKind != GT_DIR_UNREAD || gt_session(t) != UA_STATUSCODE_GOOD)
        return t->dirKind;
    const UA_NodeId manager = gt_node(t, UA_GDSID_CERTIFICATEDIRECTORYTYPE),
                    plain = gt_node(t, UA_GDSID_DIRECTORYTYPE);
    UA_NodeId type;
    bool more = one_target(t->client, gt_node(t, UA_GDSID_DIRECTORY), UA_NS0ID_HASTYPEDEFINITION,
                           UA_BROWSEDIRECTION_FORWARD, &type);
    t->dirKind = GT_DIR_OTHER;
    for(size_t i = 0; more && i < MAX_TYPE_DEPTH; i++) {
        if(UA_NodeId_equal(&type, &manager))
            t->dirKind = GT_DIR_MANAGER;
        else if(UA_NodeId_equal(&type, &plain))
            t->dirKind = GT_DIR_PLAIN;
        if(t->dirKind != GT_DIR_OTHER)
            break;
        UA_NodeId up;
        more = one_target(t->client, type, UA_NS0ID_HASSUBTYPE, UA_BROWSEDIRECTION_INVERSE, &up);
        UA_NodeId_clear(&type);
        type = up;
    }
    UA_NodeId_clear(&type);
    return t->dirKind;
}

UA_StatusCode gt_group_types(gds_target *t, size_t *n, bool *rsa) {
    *n = 0;
    *rsa = false;
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId ct;
    UA_Variant v;
    UA_Variant_init(&v);
    r = uac_find_child(t->client, gt_default_group(t), "CertificateTypes", &ct);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_readValueAttribute(t->client, ct, &v);
    UA_NodeId_clear(&ct);
    if(r == UA_STATUSCODE_GOOD && v.type != &UA_TYPES[UA_TYPES_NODEID])
        r = UA_STATUSCODE_BADTYPEMISMATCH;
    if(r == UA_STATUSCODE_GOOD) {
        const UA_NodeId want = gt_rsa_type(), *list = v.data;
        *n = UA_Variant_isScalar(&v) ? 1 : v.arrayLength;
        for(size_t i = 0; i < *n; i++)
            *rsa |= UA_NodeId_equal(&list[i], &want);
    }
    UA_Variant_clear(&v);
    return r;
}

/* What a test needs beyond the Directory of 12 §6.5 */
#define NEEDS_MANAGER 0x1u /* it tests the Methods and CertificateGroups of §7.9 */
#define NEEDS_CLIENT  0x2u /* its Client gets a certificate from the GDS first */
#define NEEDS_RSA     0x4u /* it requests an RsaSha256 certificate of the default group */

/* The first prefix that matches counts. A new gds.cm. or gds.acc. test needs
 * a certificate unless a line above says that it does not. */
static unsigned needs(const char *id) {
    static const struct {
        const char *prefix;
        unsigned needs;
    } rules[] = {{"gds.acc.unregister_other", 0},
                 {"gds.acc.update_other", 0},
                 {"gds.acc.tl_add_needs_ca_admin", NEEDS_MANAGER},
                 {"gds.acc.", NEEDS_MANAGER | NEEDS_RSA},
                 {"gds.cm.groups", NEEDS_MANAGER},
                 {"gds.cm.finish_unknown", NEEDS_MANAGER},
                 {"gds.cm.get_certificates_unknown", NEEDS_MANAGER},
                 {"gds.cm.get_certificates_bad_group", NEEDS_MANAGER},
                 {"gds.cm.sign_bad_type", NEEDS_MANAGER},
                 {"gds.cm.", NEEDS_MANAGER | NEEDS_RSA},
                 {"gds.dir.unregister_revokes", NEEDS_MANAGER | NEEDS_RSA},
                 {"gds.ev.certificate_", NEEDS_MANAGER | NEEDS_RSA},
                 {"gds.ev.trustlist_updated", NEEDS_MANAGER},
                 {"gds.ev.group_alarms", NEEDS_MANAGER},
                 {"gds.model.certificate_group", NEEDS_MANAGER},
                 {"gds.tl.", NEEDS_MANAGER},
                 {"gds.az.token_", NEEDS_CLIENT | NEEDS_RSA},
                 {"gds.az.audit_", NEEDS_CLIENT | NEEDS_RSA}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(rules); i++)
        if(strncmp(id, rules[i].prefix, strlen(rules[i].prefix)) == 0)
            return rules[i].needs;
    return 0;
}

bool gt_ready(ga_ctx *ctx, const ga_test *test, void *profile) {
    gds_target *t = profile;
    unsigned need = needs(test->id);
    if((need & (NEEDS_MANAGER | NEEDS_CLIENT)) && gt_directory_kind(t) == GT_DIR_PLAIN) {
        if(need & NEEDS_MANAGER)
            ga_not_supported(ctx, "the Directory is a plain DirectoryType (12 §6.5.3): this GDS "
                                  "is no CertificateManager");
        else
            ga_not_tested(ctx, "the test's Client gets its certificate from the GDS, and this "
                               "GDS is no CertificateManager");
        return false;
    }
    if((need & NEEDS_RSA) && !t->rsaKnown) {
        size_t n = 0;
        /* unreadable CertificateTypes: the tests show what the GDS accepts */
        t->rsaKnown = gt_group_types(t, &n, &t->rsaListed) == UA_STATUSCODE_GOOD;
    }
    if((need & NEEDS_RSA) && t->rsaKnown && !t->rsaListed) {
        ga_not_tested(ctx, "DefaultApplicationGroup.CertificateTypes does not list "
                           "RsaSha256ApplicationCertificateType, the only type the Auditor can "
                           "request (12 §7.8.3.3 leaves the type open)");
        return false;
    }
    return true;
}
