/* OpenGDS - timed waits on a condition variable that do not follow the wall
 * clock (monotonic.c).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_MONOTONIC_H
#define OPENGDS_COMMON_MONOTONIC_H

#include <pthread.h>
#include <stdint.h>
#include <time.h>

#include "compiler.h"
#include "errors.h"

/* A condition variable whose timed waits run on CLOCK_MONOTONIC. */
GDS_MUST_CHECK gds_status gds_cond_init_monotonic(pthread_cond_t *c);
/* The deadline of such a wait, ms from now. */
void gds_deadline_in_ms(uint64_t ms, struct timespec *out);

#endif
