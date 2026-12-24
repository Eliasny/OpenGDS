/* OpenGDS - when a certificate is due (see renew.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "renew.h"

#include "banned.h"

int64_t gds_renew_at(int64_t notBefore, int64_t notAfter, uint32_t leadDays) {
    if(notAfter <= notBefore)
        return notBefore;
    /* unsigned: the lifetime may exceed INT64_MAX */
    uint64_t life = (uint64_t)notAfter - (uint64_t)notBefore;
    uint64_t twoThirds = life / 3 * 2 + life % 3 * 2 / 3;
    int64_t earliest = (int64_t)((uint64_t)notBefore + twoThirds);
    int64_t lead = (int64_t)leadDays * 86400;
    int64_t byLead = notAfter < INT64_MIN + lead ? INT64_MIN : notAfter - lead;
    return byLead > earliest ? byLead : earliest;
}
