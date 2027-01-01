/* OpenGDS libgdsclient - KeyCredential wrappers (OPC 10000-12 v1.05.07 §8).
 * SPDX-License-Identifier: MPL-2.0
 *
 * Two sides:
 *   - the GDS (§8.5, pull): find a KeyCredentialService by name, request a
 *     credential for an application (StartRequest, FinishRequest) and
 *     revoke one (Revoke). The caller needs KeyCredentialAdmin, or is the
 *     application itself (§8.2);
 *   - a managed Server (§8.6, push): the KeyCredentialConfiguration
 *     Objects (find by ResourceUri, CreateCredential, GetEncryptingKey,
 *     UpdateCredential, DeleteCredential). The caller needs SecurityAdmin
 *     and an encrypted channel.
 *
 * Every function returns the OPC UA status of the call. Results are
 * checked (type, shape, length) before use: the peer may be hostile
 * (docs/architecture.md, "Input validation and limits"). Inputs are
 * borrowed; outputs are initialised by the callee and owned by the caller. */
#ifndef OPENGDS_CLIENT_GDSC_KEYCRED_H
#define OPENGDS_CLIENT_GDSC_KEYCRED_H

#include <open62541/client.h>

#include <stdbool.h>
#include <stddef.h>

#include "common/buf.h"
#include "common/compiler.h"

/* Bounds of what a peer may return */
#define GDSC_KC_ID_MAX 128          /* CredentialId */
#define GDSC_KC_URI_MAX 1024        /* ResourceUri, ProfileUri, SecurityPolicyUri */
#define GDSC_KC_SECRET_MAX 4096     /* a plaintext secret */
#define GDSC_KC_MAX_OBJECTS 64      /* KeyCredentialConfiguration Objects looked at */
#define GDSC_KC_ENCRYPTED_MAX 9216  /* an EncryptedSecret */
#define GDSC_KC_THUMB_MAX 64        /* CertificateThumbprint */

/* ---- The GDS (§8.5) ---- */

/* A KeyCredentialService Object under KeyCredentialManagement (§8.5.3) */
typedef struct {
    UA_NodeId node;
    UA_UInt16 ns; /* the GDS namespace */
    char resourceUri[GDSC_KC_URI_MAX + 1];
    char profileUri[GDSC_KC_URI_MAX + 1]; /* the first of its ProfileUris */
} gdsc_kc_service;

/* The service with BrowseName ns:name. Bad_NotFound: no such service. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_service_find(UA_Client *c, UA_UInt16 ns, const char *name,
                                                  gdsc_kc_service *out);
void gdsc_kc_service_clear(gdsc_kc_service *s);

/* StartRequest(applicationUri, no PublicKey, no SecurityPolicyUri, no
 * roles) and FinishRequest until the GDS has an answer, polling for up to
 * pollSeconds while it has none yet (gdsc_kc_not_yet).
 * The secret comes back in plain text inside the encrypted session; wipe
 * it with gds_buf_free_secret. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_request(UA_Client *c, const gdsc_kc_service *svc,
                                             const char *applicationUri, unsigned pollSeconds,
                                             char credentialId[GDSC_KC_ID_MAX + 1],
                                             gds_buf *secret);

/* What FinishRequest returns (§8.5.6) */
typedef struct {
    char id[GDSC_KC_ID_MAX + 1];           /* CredentialId */
    gds_buf secret;                        /* CredentialSecret, as received */
    char thumbprint[GDSC_KC_THUMB_MAX + 1]; /* CertificateThumbprint, "" none */
    char policy[GDSC_KC_URI_MAX + 1];      /* SecurityPolicyUri; "": the secret is plain */
} gdsc_kc_credential;

/* Wipes the secret */
void gdsc_kc_credential_clear(gdsc_kc_credential *c);

/* The SecurityPolicy to ask the service to encrypt a secret with: one of its
 * SecurityPolicyUris that gds_enc_secret supports, channelPolicy (the policy
 * of the channel to whoever receives the secret, may be NULL) before the
 * others. A service without that Property: gdsPolicy, that of the Session
 * with the GDS (§8.5.4). Bad_SecurityPolicyRejected: there is no such
 * policy. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_service_policy(UA_Client *c, const gdsc_kc_service *svc,
                                                    const UA_String *channelPolicy,
                                                    const UA_String *gdsPolicy,
                                                    char policy[GDSC_KC_URI_MAX + 1]);

/* StartRequest (§8.5.5), no roles. publicKey: the DER certificate to encrypt
 * the secret for, with policy; NULL and "" for a plain secret. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_start(UA_Client *c, const gdsc_kc_service *svc,
                                           const char *applicationUri, const gds_buf *publicKey,
                                           const char *policy, UA_NodeId *requestId);

/* How gdsc_kc_finish came to its status */
typedef struct {
    bool answered; /* the last call returned Good: a failure is then a check of
                    * what it returned */
    bool waited;   /* an earlier call said "not yet" */
} gdsc_kc_finish_state;

/* FinishRequest (§8.5.6), repeated for up to pollSeconds while the service
 * has no answer yet; 0 calls it once. Same client certificate as
 * gdsc_kc_start. *out is cleared with gdsc_kc_credential_clear; state may be
 * NULL. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_finish(UA_Client *c, const gdsc_kc_service *svc,
                                            const UA_NodeId *requestId, unsigned pollSeconds,
                                            gdsc_kc_credential *out,
                                            gdsc_kc_finish_state *state);

/* Is r FinishRequest's "not yet"? §8.5.4 names Bad_NothingToDo, §8.5.6
 * Bad_RequestNotComplete. */
bool gdsc_kc_not_yet(UA_StatusCode r);

/* Revoke(CredentialId) (§8.5.7) */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_revoke(UA_Client *c, const gdsc_kc_service *svc,
                                            const char *credentialId);

/* ---- A managed Server (§8.6) ---- */

/* The KeyCredentialConfiguration Object whose ResourceUri is resourceUri.
 * Bad_NotFound: none; Bad_NotSupported: the Server has no
 * KeyCredentialConfiguration Object (§8.6.4). */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_find(UA_Client *c, const char *resourceUri,
                                                 UA_NodeId *out);

/* CreateCredential (§8.6.3) */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_create(UA_Client *c, const char *name,
                                                   const char *resourceUri,
                                                   const char *profileUri,
                                                   const char *const *endpointUrls,
                                                   size_t endpointUrlsN, UA_NodeId *out);

/* GetEncryptingKey (§8.6.6): *key is the PublicKey (bounded by
 * GDS_MAX_CERT_SIZE), policy the RevisedSecurityPolicyUri. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_key(UA_Client *c, const UA_NodeId *obj,
                                                const char *credentialId,
                                                const char *requestedPolicy, gds_buf *key,
                                                char policy[GDSC_KC_URI_MAX + 1]);

/* UpdateCredential (§8.6.7). thumbprint and policy "" for a plaintext
 * secret. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_update(UA_Client *c, const UA_NodeId *obj,
                                                   const char *credentialId,
                                                   const gds_buf *secret, const char *thumbprint,
                                                   const char *policy);

/* The UserExecutable attribute of the Object's UpdateCredential for this
 * session's user. Bad_NotFound: the Object has no such Method. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_may_update(UA_Client *c, const UA_NodeId *obj,
                                                       bool *may);

/* DeleteCredential (§8.6.8) */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_delete(UA_Client *c, const UA_NodeId *obj);

/* The CredentialId Property of the Object (Optional, §8.6.5): "" when the
 * Server has none or leaves it empty. */
GDS_MUST_CHECK UA_StatusCode gdsc_kc_config_id(UA_Client *c, const UA_NodeId *obj,
                                               char id[GDSC_KC_ID_MAX + 1]);

#endif
