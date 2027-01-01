/* OpenGDS push - KeyCredentials to a managed Server (OPC 10000-12 v1.05.07
 * §8.4, §8.6) on one open session.
 * SPDX-License-Identifier: MPL-2.0
 *
 * push_keycred_run, as the administration component of §8.4:
 *   1. find the KeyCredentialConfiguration Object for the ResourceUri, or
 *      make one with CreateCredential (§8.6.3);
 *   2. get the credential (CredentialId and secret) from the issue
 *      callback: gdsadm asks the GDS (StartRequest/FinishRequest, §8.5);
 *      the GDS keeps only a hash of the secret;
 *   3. GetEncryptingKey (§8.6.6, Optional) for an RSA SecurityPolicy;
 *   4. encrypt the secret for the Server's certificate as an
 *      RsaEncryptedSecret (OPC 10000-4 §7.40.2.4). The PublicKey of step 3
 *      is that certificate; when it is not one, or the Object has no
 *      GetEncryptingKey, the certificate the Server
 *      presented on the channel is used (§8.4: "uses the GetEndpoints
 *      Service to read the Certificate"). A secret is never sent in plain
 *      text, although §8.6.7 would allow it inside the encrypted channel;
 *   5. UpdateCredential (§8.6.7).
 * Steps 1 and 3 come before and after 2 so that the GDS issues a new
 * credential (which replaces the application's earlier one, §8.5.6) only
 * when the Server is reachable and lets the caller manage credentials.
 *
 * push_keycred_run_cert, the same when the credential service encrypts the
 * secret itself (§8.4: "with a key only known to the intended recipient"),
 * so that the administration component never has it in plain text:
 *   1. as above;
 *   2. read whether the user may execute UpdateCredential: FALSE stops
 *      before anything is asked of the service;
 *   3. StartRequest with the Server's certificate as PublicKey,
 *      FinishRequest;
 *   4. UpdateCredential with the secret, thumbprint and policy as received,
 *      unless the thumbprint names another certificate than the Server's or
 *      is none: 40 hex digits, whatever their case, with or without ':', '-'
 *      and spaces (§8.5.6 fixes no layout).
 * Where the certificate is not RSA, or the service answers with a plain
 * secret all the same, steps 3 and 4 of push_keycred_run do the encryption.
 *
 * push_keycred_delete: DeleteCredential (§8.6.8) on the Object for the
 * ResourceUri; its CredentialId is returned so the caller can Revoke it
 * on the GDS (§8.5.7). */
#ifndef OPENGDS_PUSH_KEYCRED_H
#define OPENGDS_PUSH_KEYCRED_H

#include <open62541/client.h>

#include <stdbool.h>

#include "client/gdsc_keycred.h"
#include "common/buf.h"
#include "common/compiler.h"
#include "common/enc_secret.h"
#include "common/errors.h"

/* Issues the credential the Server is to hold. credentialId is
 * NUL-terminated; *secret is the plain secret (wiped by the caller with
 * gds_buf_free_secret). */
typedef gds_status (*push_kc_issue_fn)(void *ctx, char credentialId[GDSC_KC_ID_MAX + 1],
                                       gds_buf *secret);

typedef struct {
    const char *name;        /* BrowseName of a new Object (CreateCredential) */
    const char *resourceUri; /* of the KeyCredentialService */
    const char *profileUri;
    const char *const *endpointUrls; /* the resource's URLs, for a new Object */
    size_t endpointUrlsN;
    push_kc_issue_fn issue;
    void *issueCtx;
    /* the certificate the Server presented on this session's channel (DER,
     * a chain may follow), used when GetEncryptingKey is missing or returns
     * no certificate; may be NULL */
    const gds_buf *serverCert;
} push_kc_job;

typedef enum {
    PUSH_KC_STEP_NONE = 0,
    PUSH_KC_STEP_FIND,
    PUSH_KC_STEP_CREATE,
    PUSH_KC_STEP_ISSUE,
    PUSH_KC_STEP_KEY,
    PUSH_KC_STEP_ENCRYPT,
    PUSH_KC_STEP_UPDATE,
    PUSH_KC_STEP_DELETE,
    PUSH_KC_STEP_POLICY, /* no SecurityPolicy to have the secret encrypted with */
    PUSH_KC_STEP_ACCESS, /* UpdateCredential is not the user's to call */
    PUSH_KC_STEP_CERTIFICATE, /* the secret was encrypted for another certificate */
    PUSH_KC_STEP_THUMBPRINT   /* CertificateThumbprint cannot be read */
} push_kc_step;

typedef struct {
    push_kc_step failedStep;  /* PUSH_KC_STEP_NONE on success */
    UA_StatusCode failedCode; /* status of the failed step */
    bool created;             /* CreateCredential made the Object */
    bool updated;             /* UpdateCredential returned Good */
    bool deleted;             /* DeleteCredential returned Good */
    char credentialId[GDSC_KC_ID_MAX + 1]; /* the one pushed, or the deleted one's */
    char policy[GDSC_KC_URI_MAX + 1];      /* the SecurityPolicy the secret used */
} push_kc_report;

GDS_MUST_CHECK gds_status push_keycred_run(UA_Client *c, const push_kc_job *job,
                                           push_kc_report *rep);
/* Has the credential service issue the credential (push_keycred_run_cert).
 * publicKey is the one DER certificate to encrypt the secret for, with
 * policy; NULL and "" ask for a plain secret. A request made earlier is only
 * finished. *out is cleared by the caller. */
typedef UA_StatusCode (*push_kc_request_fn)(void *ctx, const gds_buf *publicKey,
                                            const char *policy, gdsc_kc_credential *out);

/* job as for push_keycred_run, its issue unused: request gets job->issueCtx,
 * job->serverCert is the channel's (a chain may follow the certificate).
 * policy: what to have the secret encrypted with (gdsc_kc_service_policy),
 * "" if there is none, NULL if the request is already made. */
GDS_MUST_CHECK gds_status push_keycred_run_cert(UA_Client *c, const push_kc_job *job,
                                                const char *policy, push_kc_request_fn request,
                                                push_kc_report *rep);
GDS_MUST_CHECK gds_status push_keycred_delete(UA_Client *c, const char *resourceUri,
                                              push_kc_report *rep);
const char *push_kc_step_name(push_kc_step s);

/* A status the client gives a call that has no answer from the server: the
 * server may or may not have run it */
bool push_keycred_no_answer(UA_StatusCode r);

/* What is known of a request after FinishRequest */
typedef enum {
    PUSH_KC_END_ANSWERED, /* Good: completed and handed out (§8.5.6) */
    PUSH_KC_END_WAITING,  /* not completed yet */
    PUSH_KC_END_LOST,     /* connection or Session lost while it waited */
    PUSH_KC_END_REFUSED,  /* the caller was refused; the request stands */
    PUSH_KC_END_REJECTED, /* Bad_RequestNotAllowed */
    PUSH_KC_END_GONE,     /* Bad_InvalidArgument: not a valid request */
    PUSH_KC_END_UNKNOWN   /* nothing shows whether it ended */
} push_kc_end;

/* How to go on */
typedef enum {
    PUSH_KC_NEXT_NONE,       /* the status says it */
    PUSH_KC_NEXT_AGAIN,      /* run the command again */
    PUSH_KC_NEXT_WITHOUT_ID, /* run it without --request-id */
    PUSH_KC_NEXT_AS_IT_IS,   /* again; if the request is then not valid,
                              * without --request-id */
    PUSH_KC_NEXT_COMMAND     /* the command that has the RequestId */
} push_kc_next;

typedef struct {
    push_kc_end end;
    push_kc_next next;
    bool maybeCompleted; /* the service may have completed the request unseen, and
                          * with that replaced the Server's credential */
} push_kc_advice;

/* For a run that ends without a usable answer of FinishRequest, or whose
 * answer was not delivered. r and state are those of gdsc_kc_finish; resumed:
 * the RequestId was given to this run, not returned by its StartRequest. */
push_kc_advice push_keycred_advice(UA_StatusCode r, const gdsc_kc_finish_state *state,
                                   bool resumed);
/* The thumbprint of the Server certificate in what a channel showed (DER, a
 * chain may follow it). GDS_EINVAL: it starts with none. */
GDS_MUST_CHECK gds_status push_keycred_thumbprint(const gds_buf *channel,
                                                  char out[GDS_SHA1_HEX]);

#endif
