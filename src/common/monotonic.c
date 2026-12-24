/* OpenGDS - timed waits on a condition variable that do not follow the wall
 * clock: a clock that is set back would make such a wait that much longer.
 * SPDX-License-Identifier: MPL-2.0 */
#include "monotonic.h"

#include "banned.h"

gds_status gds_cond_init_monotonic(pthread_cond_t *c) {
    pthread_condattr_t a;
    if(pthread_condattr_init(&a) != 0)
        return GDS_ENOMEM;
    gds_status r = GDS_OK;
    if(pthread_condattr_setclock(&a, CLOCK_MONOTONIC) != 0 || pthread_cond_init(c, &a) != 0)
        r = GDS_ENOMEM;
    (void)pthread_condattr_destroy(&a);
    return r;
}

void gds_deadline_in_ms(uint64_t ms, struct timespec *out) {
    struct timespec now = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    const uint64_t ns = (uint64_t)now.tv_nsec + ms % 1000u * 1000000u;
    out->tv_sec = now.tv_sec + (time_t)(ms / 1000u + ns / 1000000000u);
    out->tv_nsec = (long)(ns % 1000000000u);
}
