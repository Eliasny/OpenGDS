/* OpenGDS - when an application certificate is due for renewal.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_RENEW_H
#define OPENGDS_COMMON_RENEW_H

#include <stdint.h>

/* The time, in Unix seconds, from which a certificate is due: leadDays
 * before notAfter, but not before two thirds of its lifetime, or a short-lived
 * certificate would be due as soon as it is issued. With notAfter <=
 * notBefore: notBefore. */
int64_t gds_renew_at(int64_t notBefore, int64_t notAfter, uint32_t leadDays);

#endif
