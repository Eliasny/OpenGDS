/* OpenGDS push - KeyCredentials to a managed Server (OPC 10000-12 v1.05.07
 * §8.4, §8.6).
 * SPDX-License-Identifier: MPL-2.0 */
#include "push_keycred.h"

#include <openssl/err.h>
#include <openssl/x509.h>

#include <limits.h>
#include <string.h>
#include <strings.h>

#include "common/enc_secret.h"
#include "common/limits.h"
#include "common/ua_args.h"
#include "common/banned.h"

/* The policy asked for first: OAEP-SHA256 (12 §8.6.6 lets the Server revise it) */
#define REQUESTED_POLICY GDS_POLICY_AES256_RSAPSS

const char *push_kc_step_name(push_kc_step s) {
    switch(s) {
    case PUSH_KC_STEP_NONE: return "none";
    case PUSH_KC_STEP_FIND: return "find the KeyCredentialConfiguration Object";
    case PUSH_KC_STEP_CREATE: return "CreateCredential";
    case PUSH_KC_STEP_ISSUE: return "issue the credential";
    case PUSH_KC_STEP_KEY: return "GetEncryptingKey";
    case PUSH_KC_STEP_ENCRYPT: return "encrypt the secret";
    case PUSH_KC_STEP_UPDATE: return "UpdateCredential";
    case PUSH_KC_STEP_DELETE: return "DeleteCredential";
    case PUSH_KC_STEP_POLICY: return "choose the SecurityPolicy";
    case PUSH_KC_STEP_ACCESS: return "check the right to call UpdateCredential";
    case PUSH_KC_STEP_CERTIFICATE: return "compare the certificate";
    case PUSH_KC_STEP_THUMBPRINT: return "read the certificate thumbprint";
    default: return "?";
    }
}

bool push_keycred_no_answer(UA_StatusCode r) {
    static const UA_StatusCode lost[] = {
        UA_STATUSCODE_BADTIMEOUT,
        UA_STATUSCODE_BADCONNECTIONCLOSED,
        UA_STATUSCODE_BADSECURECHANNELCLOSED,
        UA_STATUSCODE_BADSERVERNOTCONNECTED,
        UA_STATUSCODE_BADNOTCONNECTED,
        UA_STATUSCODE_BADSHUTDOWN,
        UA_STATUSCODE_BADDISCONNECT,
        UA_STATUSCODE_BADCONNECTIONREJECTED,
        UA_STATUSCODE_BADCOMMUNICATIONERROR,
        UA_STATUSCODE_BADSECURITYCHECKSFAILED,
        UA_STATUSCODE_BADSECURECHANNELIDINVALID,
        UA_STATUSCODE_BADSECURECHANNELTOKENUNKNOWN,
        UA_STATUSCODE_BADTCPMESSAGETYPEINVALID,
        UA_STATUSCODE_BADDECODINGERROR,
        UA_STATUSCODE_BADRESPONSETOOLARGE,
    };
    for(size_t i = 0; i < GDS_ARRAY_SIZE(lost); i++)
        if(r == lost[i])
            return true;
    return false;
}

static push_kc_end request_end(UA_StatusCode r, const gdsc_kc_finish_state *state) {
    if(state->answered)
        return PUSH_KC_END_ANSWERED;
    if(gdsc_kc_not_yet(r))
        return PUSH_KC_END_WAITING;
    if(state->waited && (push_keycred_no_answer(r) || r == UA_STATUSCODE_BADSESSIONIDINVALID ||
                         r == UA_STATUSCODE_BADSESSIONCLOSED))
        return PUSH_KC_END_LOST;
    switch(r) {
    case UA_STATUSCODE_BADUSERACCESSDENIED:
    case UA_STATUSCODE_BADNOTFOUND: return PUSH_KC_END_REFUSED;
    case UA_STATUSCODE_BADREQUESTNOTALLOWED: return PUSH_KC_END_REJECTED;
    case UA_STATUSCODE_BADINVALIDARGUMENT: return PUSH_KC_END_GONE;
    default: return PUSH_KC_END_UNKNOWN;
    }
}

push_kc_advice push_keycred_advice(UA_StatusCode r, const gdsc_kc_finish_state *state,
                                   bool resumed) {
    push_kc_advice a = {request_end(r, state), PUSH_KC_NEXT_NONE, false};
    a.maybeCompleted = a.end == PUSH_KC_END_LOST || a.end == PUSH_KC_END_UNKNOWN;
    switch(a.end) {
    case PUSH_KC_END_ANSWERED:
    case PUSH_KC_END_GONE:
        a.next = resumed ? PUSH_KC_NEXT_WITHOUT_ID : PUSH_KC_NEXT_AGAIN;
        break;
    case PUSH_KC_END_WAITING:
    case PUSH_KC_END_LOST: a.next = PUSH_KC_NEXT_COMMAND; break;
    case PUSH_KC_END_REFUSED:
        a.next = resumed ? PUSH_KC_NEXT_NONE : PUSH_KC_NEXT_COMMAND;
        break;
    case PUSH_KC_END_UNKNOWN:
        a.next = resumed ? PUSH_KC_NEXT_AS_IT_IS : PUSH_KC_NEXT_COMMAND;
        break;
    case PUSH_KC_END_REJECTED: break;
    }
    return a;
}

static gds_status failed(push_kc_report *rep, push_kc_step step, UA_StatusCode r) {
    rep->failedStep = step;
    rep->failedCode = r;
    return GDS_EREMOTE;
}

/* Is der exactly one DER certificate? */
static bool is_cert(const gds_buf *der) {
    if(!der->len || der->len > GDS_MAX_CERT_SIZE)
        return false;
    const unsigned char *p = der->data;
    X509 *x = d2i_X509(NULL, &p, (long)der->len);
    bool ok = x && p == der->data + der->len;
    X509_free(x);
    ERR_clear_error();
    return ok;
}

/* The first certificate of what the channel showed (a Server may send its CA
 * certificates after it); empty if that is none. Borrows from der. */
static gds_buf leaf_of(const gds_buf *der) {
    gds_buf leaf = {0};
    if(!der || !der->len || der->len > LONG_MAX)
        return leaf;
    const unsigned char *p = der->data;
    X509 *x = d2i_X509(NULL, &p, (long)der->len);
    if(x && (size_t)(p - der->data) <= GDS_MAX_CERT_SIZE) {
        leaf.data = der->data;
        leaf.len = (size_t)(p - der->data);
    }
    X509_free(x);
    ERR_clear_error();
    return leaf;
}

gds_status push_keycred_thumbprint(const gds_buf *channel, char out[GDS_SHA1_HEX]) {
    gds_buf leaf = leaf_of(channel);
    return leaf.len ? gds_sha1_hex(&leaf, out) : GDS_EINVAL;
}

/* The hex digits of a CertificateThumbprint, into out. false: it does not
 * hold exactly those of a SHA1 hash. */
static bool thumbprint_digits(const char *thumb, char out[GDS_SHA1_HEX]) {
    size_t n = 0;
    for(const char *p = thumb; *p; p++) {
        if(*p == ':' || *p == '-' || *p == ' ')
            continue;
        if(n + 1 >= GDS_SHA1_HEX || !strchr("0123456789abcdefABCDEF", *p))
            return false;
        out[n++] = *p;
    }
    out[n] = '\0';
    return n + 1 == GDS_SHA1_HEX;
}

/* Can a secret be encrypted for cert with this policy? */
static bool usable(const char *policy, const gds_buf *cert) {
    return cert->len && gds_enc_secret_check(policy, strlen(policy), cert) == GDS_OK;
}

/* Step 1: the Object for the ResourceUri, made if missing */
static gds_status object(UA_Client *c, const push_kc_job *job, UA_NodeId *obj,
                         push_kc_report *rep) {
    UA_StatusCode r = gdsc_kc_config_find(c, job->resourceUri, obj);
    if(r == UA_STATUSCODE_GOOD)
        return GDS_OK;
    if(r != UA_STATUSCODE_BADNOTFOUND)
        return failed(rep, PUSH_KC_STEP_FIND, r);
    r = gdsc_kc_config_create(c, job->name, job->resourceUri, job->profileUri, job->endpointUrls,
                              job->endpointUrlsN, obj);
    if(r != UA_STATUSCODE_GOOD)
        return failed(rep, PUSH_KC_STEP_CREATE, r);
    rep->created = true;
    return GDS_OK;
}

/* The key to encrypt for: GetEncryptingKey's answer, or the channel's
 * certificate where the Object has no such Method (§8.6.5: Optional) */
static gds_status encrypting_key(UA_Client *c, const UA_NodeId *obj, const char *preferred,
                                 gds_buf *key, push_kc_report *rep) {
    UA_StatusCode r =
        gdsc_kc_config_key(c, obj, rep->credentialId, REQUESTED_POLICY, key, rep->policy);
    if(r == UA_STATUSCODE_BADNOTFOUND) {
        const char *p = preferred && preferred[0] ? preferred : REQUESTED_POLICY;
        size_t n = strlen(p);
        if(n < sizeof(rep->policy)) {
            memcpy(rep->policy, p, n + 1);
            r = UA_STATUSCODE_GOOD;
        }
    }
    return r == UA_STATUSCODE_GOOD ? GDS_OK : failed(rep, PUSH_KC_STEP_KEY, r);
}

/* Steps 3 and 4: the secret as an RsaEncryptedSecret for the Server */
static gds_status encrypt(UA_Client *c, const push_kc_job *job, const char *preferred,
                          const UA_NodeId *obj, const gds_buf *secret, gds_buf *blob,
                          char thumb[GDS_SHA1_HEX], push_kc_report *rep) {
    gds_buf key = {0};
    gds_status s = encrypting_key(c, obj, preferred, &key, rep);
    if(s != GDS_OK)
        return s;
    gds_buf channel = leaf_of(job->serverCert);
    const gds_buf *cert = is_cert(&key) ? &key : &channel;
    UA_StatusCode r;
    if(!gds_enc_secret_policy_ok(rep->policy, strlen(rep->policy))) {
        r = UA_STATUSCODE_BADSECURITYPOLICYREJECTED; /* ECC or RSA-DH: not supported here */
    } else if(!cert->len) {
        r = UA_STATUSCODE_BADCERTIFICATEINVALID;
    } else {
        s = gds_sha1_hex(cert, thumb);
        if(s == GDS_OK)
            s = gds_enc_secret_rsa(rep->policy, strlen(rep->policy), cert, secret, blob);
        r = s == GDS_OK ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADCERTIFICATEINVALID;
    }
    gds_buf_free(&key);
    return r == UA_STATUSCODE_GOOD ? GDS_OK : failed(rep, PUSH_KC_STEP_ENCRYPT, r);
}

/* Step 5 */
static gds_status update(UA_Client *c, const UA_NodeId *obj, const gds_buf *blob,
                         const char *thumb, push_kc_report *rep) {
    UA_StatusCode r =
        gdsc_kc_config_update(c, obj, rep->credentialId, blob, thumb, rep->policy);
    if(r != UA_STATUSCODE_GOOD)
        return failed(rep, PUSH_KC_STEP_UPDATE, r);
    rep->updated = true;
    return GDS_OK;
}

gds_status push_keycred_run(UA_Client *c, const push_kc_job *job, push_kc_report *rep) {
    memset(rep, 0, sizeof(*rep));
    if(!c || !job || !job->name || !job->resourceUri || !job->profileUri || !job->issue)
        return GDS_EINVAL;
    UA_NodeId obj;
    UA_NodeId_init(&obj);
    gds_status s = object(c, job, &obj, rep);
    gds_buf secret = {0}, blob = {0};
    char thumb[GDS_SHA1_HEX] = "";
    if(s == GDS_OK) {
        s = job->issue(job->issueCtx, rep->credentialId, &secret);
        if(s != GDS_OK)
            (void)failed(rep, PUSH_KC_STEP_ISSUE, gds_status_to_ua(s));
    }
    if(s == GDS_OK)
        s = encrypt(c, job, NULL, &obj, &secret, &blob, thumb, rep);
    gds_buf_free_secret(&secret);
    if(s == GDS_OK)
        s = update(c, &obj, &blob, thumb, rep);
    gds_buf_free(&blob);
    UA_NodeId_clear(&obj);
    return s;
}

/* Step 2: an answer other than FALSE lets the push go on, but a Method that
 * is not there cannot be called */
static gds_status may_update(UA_Client *c, const UA_NodeId *obj, push_kc_report *rep) {
    bool may = false;
    UA_StatusCode r = gdsc_kc_config_may_update(c, obj, &may);
    if(r == UA_STATUSCODE_GOOD && !may)
        r = UA_STATUSCODE_BADUSERACCESSDENIED;
    else if(r != UA_STATUSCODE_BADNOTFOUND)
        r = UA_STATUSCODE_GOOD;
    return r == UA_STATUSCODE_GOOD ? GDS_OK : failed(rep, PUSH_KC_STEP_ACCESS, r);
}

/* Steps 3 and 4: what the service answered, to the Server */
static gds_status deliver(UA_Client *c, const push_kc_job *job, const char *policy,
                          const UA_NodeId *obj, const gdsc_kc_credential *cred,
                          push_kc_report *rep) {
    memcpy(rep->credentialId, cred->id, sizeof(rep->credentialId));
    if(cred->policy[0]) { /* encrypted by the service: passed on unchanged */
        char own[GDS_SHA1_HEX] = "", named[GDS_SHA1_HEX] = "";
        if(cred->thumbprint[0] && !thumbprint_digits(cred->thumbprint, named))
            return failed(rep, PUSH_KC_STEP_THUMBPRINT, UA_STATUSCODE_BADCERTIFICATEINVALID);
        /* of no use to a Server with another certificate */
        if(named[0] && push_keycred_thumbprint(job->serverCert, own) == GDS_OK &&
           strcasecmp(own, named) != 0)
            return failed(rep, PUSH_KC_STEP_CERTIFICATE, UA_STATUSCODE_BADCERTIFICATEINVALID);
        memcpy(rep->policy, cred->policy, sizeof(rep->policy));
        return update(c, obj, &cred->secret, cred->thumbprint, rep);
    }
    gds_buf blob = {0};
    char thumb[GDS_SHA1_HEX] = "";
    gds_status s = encrypt(c, job, policy, obj, &cred->secret, &blob, thumb, rep);
    if(s == GDS_OK)
        s = update(c, obj, &blob, thumb, rep);
    gds_buf_free(&blob);
    return s;
}

gds_status push_keycred_run_cert(UA_Client *c, const push_kc_job *job, const char *policy,
                                 push_kc_request_fn request, push_kc_report *rep) {
    if(!rep)
        return GDS_EINVAL;
    memset(rep, 0, sizeof(*rep));
    if(!c || !job || !job->name || !job->resourceUri || !job->profileUri || !request)
        return GDS_EINVAL;
    gds_buf channel = leaf_of(job->serverCert);
    if(policy && !policy[0] && usable(GDS_POLICY_AES256_RSAPSS, &channel))
        return failed(rep, PUSH_KC_STEP_POLICY, UA_STATUSCODE_BADSECURITYPOLICYREJECTED);
    UA_NodeId obj;
    UA_NodeId_init(&obj);
    gds_status s = object(c, job, &obj, rep);
    if(s == GDS_OK)
        s = may_update(c, &obj, rep);
    gdsc_kc_credential cred;
    memset(&cred, 0, sizeof(cred));
    if(s == GDS_OK) {
        const gds_buf *key = policy && policy[0] && usable(policy, &channel) ? &channel : NULL;
        UA_StatusCode r = request(job->issueCtx, key, key ? policy : "", &cred);
        s = r == UA_STATUSCODE_GOOD ? GDS_OK : failed(rep, PUSH_KC_STEP_ISSUE, r);
    }
    if(s == GDS_OK)
        s = deliver(c, job, policy, &obj, &cred, rep);
    gdsc_kc_credential_clear(&cred);
    UA_NodeId_clear(&obj);
    return s;
}

gds_status push_keycred_delete(UA_Client *c, const char *resourceUri, push_kc_report *rep) {
    memset(rep, 0, sizeof(*rep));
    if(!c || !resourceUri)
        return GDS_EINVAL;
    UA_NodeId obj;
    UA_StatusCode r = gdsc_kc_config_find(c, resourceUri, &obj);
    if(r != UA_STATUSCODE_GOOD)
        return failed(rep, PUSH_KC_STEP_FIND, r);
    r = gdsc_kc_config_id(c, &obj, rep->credentialId);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_kc_config_delete(c, &obj);
    UA_NodeId_clear(&obj);
    if(r != UA_STATUSCODE_GOOD)
        return failed(rep, PUSH_KC_STEP_DELETE, r);
    rep->deleted = true;
    return GDS_OK;
}
