/* OpenGDS - the built-in approval policy: which certificate requests are
 * approved on arrival (gds_server_config.approval, opengds.conf
 * `approval`). The rest wait for an administrator (gds_approvals.c).
 * SPDX-License-Identifier: MPL-2.0 */
#include <time.h>

#include "ca_x509.h"
#include "gds_internal.h"
#include "common/banned.h"

/* Would the certificate issued now name no more than der does, and be one
 * for a server only if der is? The record it is built from may have changed
 * since, also by the application itself (UpdateApplication). Names that only
 * disappear are fine: the new certificate can do less than the old one. */
static gds_status names_no_more(gds_server *s, const UA_Guid *appId, const gds_buf *der,
                                bool *out) {
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gds_lock(s);
    gds_status r = gds_store_app_get(s->store, appId, &rec);
    gds_unlock(s);
    bool covered = false;
    if(r == GDS_OK)
        r = cax_names_in_cert(&rec, der, &covered);
    *out = r == GDS_OK && covered;
    UA_ApplicationRecordDataType_clear(&rec);
    return r;
}

/* A renewal by the holder of the prior certificate (docs/architecture.md):
 * the application's newest unrevoked certificate of this group and type has
 * not expired, the caller's secure channel uses it, and the new one would
 * name no more (names_no_more). A request made by an administrator, or over an older or
 * revoked certificate, waits. */
static gds_status is_renewal(gds_server *s, const void *sessionContext, const gds_request *q,
                             bool *out) {
    gds_buf der = {0};
    int64_t notAfter = 0;
    *out = false;
    gds_lock(s);
    gds_status r = gds_store_cert_latest(s->store, &q->appId, q->groupId, q->certType, &der,
                                         &notAfter);
    gds_unlock(s);
    if(r == GDS_OK && notAfter > (int64_t)time(NULL) &&
       gds_session_holds_cert(sessionContext, &der)) /* takes storeLock */
        r = names_no_more(s, &q->appId, &der, out);
    gds_buf_free(&der);
    return r == GDS_ENOTFOUND ? GDS_OK : r;
}

gds_status gds_policy_initial_state(gds_server *s, const void *sessionContext, const gds_request *q,
                                    gds_req_state *out) {
    *out = GDS_REQ_PENDING;
    switch(s->approval) {
    case GDS_APPROVE_ALL:
        *out = GDS_REQ_RECEIVED;
        return GDS_OK;
    case GDS_APPROVE_RENEWALS: {
        bool renewal = false;
        gds_status r = is_renewal(s, sessionContext, q, &renewal);
        if(renewal)
            *out = GDS_REQ_RECEIVED;
        return r;
    }
    case GDS_APPROVE_MANUAL:
        return GDS_OK;
    default:
        return GDS_EINVAL;
    }
}
