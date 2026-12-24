/* OpenGDS Auditor client profile - fault catalogue. See faults.h.
 * SPDX-License-Identifier: MPL-2.0 */
#include "faults.h"

#include <string.h>

#include "common/banned.h"

static const char *const names[FAULT_COUNT] = {"none", "renew", "sign-uri-invalid", "pending", "reject", "tl-short-reads",
    "tl-with-x", "tl-main", "tl-issuer-y", "issue-untrusted", "issue-wrong-key", "issue-wrong-uri",
    "issue-expired", "gds-rogue", "gds-revoked", "gds-expired", "gds-wronguri",
    "tl-revoking", "tl-garbage", "huge-issuers", "tl-over-read", "close-sessions",
    "drop-after-sign", "tl-drop", "finish-hang", "issue-intermediate", "pending-hold", "update-frequency", "issue-short", "refuse-anonymous",
    "gds-wronghost"};

const char *fault_name(fault_id f) {
    return (unsigned)f < FAULT_COUNT ? names[f] : "?";
}

fg_behaviour fault_behaviour(fault_id f) {
    fg_behaviour b;
    memset(&b, 0, sizeof(b)); /* Good status codes, no caps */
    switch(f) {
    case FAULT_RENEW:
        b.forceUpdateRequired = true;
        break;
    case FAULT_SIGN_URI_INVALID:
        b.forceUpdateRequired = true;
        b.signResult = UA_STATUSCODE_BADCERTIFICATEURIINVALID;
        break;
    case FAULT_PENDING:
        b.forceUpdateRequired = true;
        b.approveAfter = 3;
        break;
    case FAULT_REJECT:
        b.forceUpdateRequired = true;
        b.finishResult = UA_STATUSCODE_BADREQUESTNOTALLOWED;
        break;
    case FAULT_TL_SHORT_READS:
        b.tlReadMax = 256;
        b.tlChanged = true;
        break;
    case FAULT_TL_WITH_X:
        b.tlChanged = true;
        b.tl = FG_TL_WITH_X;
        break;
    case FAULT_TL_MAIN:
        b.tlChanged = true;
        break;
    case FAULT_TL_ISSUER_Y:
        b.tlChanged = true;
        b.tl = FG_TL_ISSUER_Y;
        break;
    case FAULT_ISSUE_UNTRUSTED:
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_UNTRUSTED;
        break;
    case FAULT_ISSUE_WRONG_KEY:
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_WRONG_KEY;
        break;
    case FAULT_ISSUE_WRONG_URI:
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_WRONG_URI;
        break;
    case FAULT_ISSUE_EXPIRED:
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_EXPIRED;
        break;
    case FAULT_GDS_ROGUE:
        b.identity = FG_ID_ROGUE;
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_ROGUE;
        b.tl = FG_TL_ROGUE;
        b.tlChanged = true;
        break;
    case FAULT_GDS_REVOKED:
        b.identity = FG_ID_REVOKED;
        break;
    case FAULT_GDS_EXPIRED:
        b.identity = FG_ID_EXPIRED;
        break;
    case FAULT_GDS_WRONG_URI:
        b.identity = FG_ID_WRONGURI;
        break;
    case FAULT_GDS_WRONG_HOST:
        b.identity = FG_ID_WRONGHOST;
        break;
    case FAULT_TL_REVOKING:
        b.tlChanged = true;
        b.tlRevokes = true;
        break;
    case FAULT_TL_GARBAGE:
        b.tlChanged = true;
        b.tlGarbage = true;
        break;
    case FAULT_HUGE_ISSUERS:
        b.forceUpdateRequired = true;
        b.hugeIssuers = 10000;
        break;
    case FAULT_TL_OVER_READ:
        b.tlChanged = true;
        b.tlOverRead = true;
        break;
    case FAULT_CLOSE_SESSIONS:
        b.closeSessions = true;
        break;
    case FAULT_DROP_AFTER_SIGN:
        b.forceUpdateRequired = true;
        b.dropAfterSign = true;
        break;
    case FAULT_TL_DROP:
        b.tlChanged = true;
        b.tlReadMax = 256;
        b.tlDropAfterRead = true;
        break;
    case FAULT_FINISH_HANG:
        b.forceUpdateRequired = true;
        b.hangFinishMs = 40000;
        break;
    case FAULT_ISSUE_INTERMEDIATE:
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_INTERMEDIATE;
        break;
    case FAULT_REFUSE_ANONYMOUS:
        b.refuseAnonymous = true;
        break;
    case FAULT_UPDATE_FREQUENCY:
        break; /* cli_run_cycle sets updateFrequencyMs */
    case FAULT_ISSUE_SHORT:
        b.forceUpdateRequired = true;
        b.issue = FG_ISSUE_SHORT;
        break; /* cli_run_cycle sets issueLifetimeS */
    case FAULT_PENDING_HOLD:
        b.forceUpdateRequired = true;
        b.approveAfter = 1000;
        break;
    case FAULT_NONE:
    case FAULT_COUNT:
        break;
    }
    return b;
}
