/* OpenGDS Auditor GDS profile - the checks of a JWT AccessToken
 * (OPC 10000-6 §6.5.2.3).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_GDS_JWT_H
#define GDSAUDIT_GDS_JWT_H

#include <open62541/types.h>

#include "harness.h"

typedef struct {
    const UA_ByteString *cert; /* the ServiceCertificate; its first one signs the tokens */
    const UA_String *issuer;   /* the ServiceUri */
    const char *resource;      /* the ResourceId the token was requested for */
} gjwt_want;

/* The token's signature and its claims iss, aud and exp. GA_PASS, or GA_FAIL
 * or GA_WARN with the reason in why. The clause names no signature
 * algorithm: one the Auditor cannot check (it knows RS256, ES256 and ES384)
 * is a Warn, unless a claim is wrong. */
ga_verdict gjwt_check(const UA_String *token, const gjwt_want *want, char *why, size_t whyLen);

#endif
