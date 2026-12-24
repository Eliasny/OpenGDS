/* OpenGDS - the exchange of the GDS's own certificate while the server runs
 * (gds_server.h, gds_server_set_own_cert; OPC 10000-12 §7.10.9).
 *
 * What a SecurityPolicy holds is read on the server's thread, so the change
 * is made there, from a timed callback, and no answer mixes old and new; the
 * caller waits. The job is shared until both sides let go (refs), so a caller
 * that timed out never frees it under the callback.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>

#include "common/der_first.h"
#include "common/limits.h"
#include "common/monotonic.h"
#include "gds_internal.h"
#include "common/banned.h"

#define WAIT_MS 10000u

struct gds_cert_job {
    gds_server *s;
    gds_buf cert, key; /* cert: the certificate alone */
    gds_buf authzCert; /* a copy made ahead, so that the callback cannot fail on it */
    /* the CA certificates to send after cert, one copy for each policy */
    UA_ByteString issuers[GDS_SECURE_POLICIES];
    gds_cert_job *next;
    UA_StatusCode result;
    bool done;
    int refs;
    pthread_mutex_t lock;
    pthread_cond_t cond;
};

static void release(gds_cert_job *j) {
    pthread_mutex_lock(&j->lock);
    bool last = --j->refs == 0;
    pthread_mutex_unlock(&j->lock);
    if(!last)
        return;
    gds_buf_free(&j->cert);
    gds_buf_free_secret(&j->key);
    gds_buf_free(&j->authzCert);
    for(size_t i = 0; i < GDS_SECURE_POLICIES; i++)
        UA_ByteString_clear(&j->issuers[i]);
    pthread_mutex_destroy(&j->lock);
    pthread_cond_destroy(&j->cond);
    free(j);
}

/* The library leaves SecurityPolicy None out, as it has no CertificateType,
 * and GetEndpoints would show the old certificate for that endpoint. */
static UA_StatusCode set_none_policy(UA_Server *ua, const UA_ByteString *cert) {
    UA_ServerConfig *c = UA_Server_getConfig(ua);
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < c->securityPoliciesSize && r == UA_STATUSCODE_GOOD; i++) {
        UA_SecurityPolicy *p = &c->securityPolicies[i];
        if(UA_String_equal(&p->policyUri, &UA_SECURITY_POLICY_NONE_URI))
            r = p->updateCertificate(p, *cert, UA_BYTESTRING_NULL);
    }
    return r;
}

/* Does every SecurityPolicy hold cert already? */
static bool in_place(UA_Server *ua, const UA_ByteString *cert) {
    const UA_ServerConfig *c = UA_Server_getConfig(ua);
    for(size_t i = 0; i < c->securityPoliciesSize; i++)
        if(!UA_ByteString_equal(&c->securityPolicies[i].localCertificate, cert))
            return false;
    return c->securityPoliciesSize > 0;
}

/* The CA certificates for each policy that holds the job's certificate, so
 * that they belong to the certificate beside them also when the library
 * stopped half way. The library does not touch them. */
static void give_issuers(gds_cert_job *j) {
    UA_ServerConfig *c = UA_Server_getConfig(j->s->ua);
    const UA_ByteString cert = {j->cert.len, j->cert.data};
    size_t next = 0;
    for(size_t i = 0; i < c->securityPoliciesSize && next < GDS_SECURE_POLICIES; i++) {
        UA_SecurityPolicy *p = &c->securityPolicies[i];
        if(UA_String_equal(&p->policyUri, &UA_SECURITY_POLICY_NONE_URI) ||
           !UA_ByteString_equal(&p->localCertificate, &cert))
            continue;
        UA_ByteString_clear(&p->localCertificateIssuers);
        p->localCertificateIssuers = j->issuers[next];
        j->issuers[next++] = UA_BYTESTRING_NULL;
    }
}

static UA_StatusCode exchange(gds_cert_job *j) {
    UA_ByteString cert = {j->cert.len, j->cert.data};
    UA_ByteString key = {j->key.len, j->key.data};
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    /* the library closes the SecureChannels even when nothing changes */
    if(!in_place(j->s->ua, &cert)) {
        r = UA_Server_updateCertificate(
            j->s->ua,
            UA_NODEID_NUMERIC(
                0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP),
            UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE), cert, &key);
        if(r == UA_STATUSCODE_GOOD)
            r = set_none_policy(j->s->ua, &cert);
    }
    give_issuers(j);
    if(r == UA_STATUSCODE_GOOD)
        gds_authz_set_own_cert(j->s, &j->authzCert);
    return r;
}

static void unlink_job(gds_server *s, const gds_cert_job *j) {
    pthread_mutex_lock(&s->certLock);
    for(gds_cert_job **p = &s->certJobs; *p; p = &(*p)->next) {
        if(*p == j) {
            *p = j->next;
            break;
        }
    }
    pthread_mutex_unlock(&s->certLock);
}

static void set_cert_cb(UA_Server *ua, void *data) {
    (void)ua;
    gds_cert_job *j = data;
    gds_server *s = j->s;
    unlink_job(s, j);
    /* UA_Server_delete may run what is left in the queue */
    UA_StatusCode r = __atomic_load_n(&s->stopping, __ATOMIC_ACQUIRE) ? UA_STATUSCODE_BADSHUTDOWN
                                                                      : exchange(j);
    pthread_mutex_lock(&j->lock);
    j->result = r;
    j->done = true;
    pthread_cond_signal(&j->cond);
    pthread_mutex_unlock(&j->lock);
    release(j);
}

/* A server that does not run drops its timed callbacks without calling them */
void gds_own_cert_jobs_free(gds_server *s) {
    while(s->certJobs) {
        gds_cert_job *j = s->certJobs;
        s->certJobs = j->next;
        release(j);
    }
}

/* DER, an RSA key, and the certificate's */
static bool pair_ok(const gds_buf *cert, const gds_buf *key) {
    const unsigned char *pc = cert->data, *pk = key->data;
    X509 *x = d2i_X509(NULL, &pc, (long)cert->len);
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &pk, (long)key->len);
    bool ok = x && k && pc == cert->data + cert->len && pk == key->data + key->len &&
              EVP_PKEY_is_a(k, "RSA") && X509_check_private_key(x, k) == 1;
    X509_free(x);
    EVP_PKEY_free(k);
    return ok;
}

static bool sized(const gds_buf *b, size_t max) {
    return b && b->data && b->len > 0 && b->len <= max;
}

/* The job, queued. One at a time: GDS_EREMOTE while another waits for the
 * server's thread. */
static gds_status queue_job(gds_server *s, const gds_buf *cert, const gds_buf *key,
                            const gds_buf *issuers, gds_cert_job **out) {
    gds_cert_job *j = calloc(1, sizeof(*j));
    if(!j)
        return GDS_ENOMEM;
    j->s = s;
    j->refs = 2; /* the caller and the callback */
    pthread_mutex_init(&j->lock, NULL);
    gds_status st = gds_cond_init_monotonic(&j->cond);
    if(st != GDS_OK) {
        pthread_mutex_destroy(&j->lock);
        free(j);
        return st;
    }
    if(gds_buf_dup(cert->data, cert->len, &j->cert) != GDS_OK ||
       gds_buf_dup(key->data, key->len, &j->key) != GDS_OK ||
       gds_buf_dup(cert->data, cert->len, &j->authzCert) != GDS_OK)
        st = GDS_ENOMEM;
    const UA_ByteString view = {issuers->len, issuers->data};
    for(size_t i = 0; st == GDS_OK && issuers->len && i < GDS_SECURE_POLICIES; i++)
        if(UA_ByteString_copy(&view, &j->issuers[i]) != UA_STATUSCODE_GOOD)
            st = GDS_ENOMEM;
    if(st == GDS_OK) {
        pthread_mutex_lock(&s->certLock);
        if(s->certJobs) {
            st = GDS_EREMOTE;
        } else {
            j->next = NULL;
            s->certJobs = j;
        }
        pthread_mutex_unlock(&s->certLock);
    }
    if(st == GDS_OK && UA_Server_addTimedCallback(s->ua, set_cert_cb, j, UA_DateTime_nowMonotonic(),
                                                  NULL) != UA_STATUSCODE_GOOD) {
        unlink_job(s, j);
        st = GDS_ENOMEM;
    }
    if(st != GDS_OK) {
        j->refs = 1;
        release(j);
        return st;
    }
    *out = j;
    return GDS_OK;
}

gds_status gds_server_set_own_cert(gds_server *s, const gds_buf *cert, const gds_buf *key) {
    gds_buf leaf, extra, issuers = {0};
    bool complete = false;
    if(!s || !sized(cert, GDS_MAX_CERT_SIZE * GDS_MAX_CHAIN_LEN) ||
       !sized(key, GDS_MAX_CERT_SIZE) || gds_own_split(cert, &leaf, &extra) != GDS_OK ||
       !pair_ok(&leaf, key))
        return GDS_EINVAL;
    /* the CA's certificates are read once, at gds_server_new */
    gds_status st = gds_own_issuers(&leaf, &extra, s->issuerCert, GDS_CA_ISSUERS, &issuers,
                                    &complete);
    if(st != GDS_OK)
        return st;
    gds_cert_job *j = NULL;
    st = queue_job(s, &leaf, key, &issuers, &j);
    gds_buf_free(&issuers);
    if(st != GDS_OK)
        return st;
    struct timespec until;
    gds_deadline_in_ms(WAIT_MS, &until);
    pthread_mutex_lock(&j->lock);
    while(!j->done && pthread_cond_timedwait(&j->cond, &j->lock, &until) == 0) {
    }
    bool done = j->done;
    UA_StatusCode r = j->result;
    pthread_mutex_unlock(&j->lock);
    release(j);
    if(!done || r == UA_STATUSCODE_BADSHUTDOWN)
        return GDS_EREMOTE;
    if(r == UA_STATUSCODE_BADTRANSACTIONPENDING)
        return GDS_ESTATE;
    if(r == UA_STATUSCODE_GOOD) {
        if(!complete)
            fprintf(stderr, "opengds: own certificate: its CA chain is not complete; clients "
                            "need the missing CA certificate in their trust list\n");
        return GDS_OK;
    }
    fprintf(stderr, "opengds: exchanging the server's certificate failed: %s\n",
            UA_StatusCode_name(r));
    return GDS_EIO;
}
