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
#include <time.h>

#include "common/limits.h"
#include "gds_internal.h"
#include "common/banned.h"

#define WAIT_SECONDS 10

struct gds_cert_job {
    gds_server *s;
    gds_buf cert, key;
    gds_buf authzCert; /* a copy made ahead, so that the callback cannot fail on it */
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

static UA_StatusCode exchange(gds_cert_job *j) {
    UA_ByteString cert = {j->cert.len, j->cert.data};
    UA_ByteString key = {j->key.len, j->key.data};
    UA_StatusCode r = UA_Server_updateCertificate(
        j->s->ua,
        UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP),
        UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE), cert, &key);
    if(r == UA_STATUSCODE_GOOD)
        r = set_none_policy(j->s->ua, &cert);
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

static bool sized(const gds_buf *b) {
    return b && b->data && b->len > 0 && b->len <= GDS_MAX_CERT_SIZE;
}

/* The job, queued; NULL: out of memory */
static gds_cert_job *queue_job(gds_server *s, const gds_buf *cert, const gds_buf *key) {
    gds_cert_job *j = calloc(1, sizeof(*j));
    if(!j)
        return NULL;
    j->s = s;
    j->refs = 2; /* the caller and the callback */
    pthread_mutex_init(&j->lock, NULL);
    pthread_cond_init(&j->cond, NULL);
    bool ok = gds_buf_dup(cert->data, cert->len, &j->cert) == GDS_OK &&
              gds_buf_dup(key->data, key->len, &j->key) == GDS_OK &&
              gds_buf_dup(cert->data, cert->len, &j->authzCert) == GDS_OK;
    if(ok) {
        pthread_mutex_lock(&s->certLock);
        j->next = s->certJobs;
        s->certJobs = j;
        pthread_mutex_unlock(&s->certLock);
        ok = UA_Server_addTimedCallback(s->ua, set_cert_cb, j, UA_DateTime_nowMonotonic(), NULL) ==
             UA_STATUSCODE_GOOD;
        if(!ok)
            unlink_job(s, j);
    }
    if(!ok) {
        j->refs = 1;
        release(j);
        return NULL;
    }
    return j;
}

gds_status gds_server_set_own_cert(gds_server *s, const gds_buf *cert, const gds_buf *key) {
    if(!s || !sized(cert) || !sized(key) || !pair_ok(cert, key))
        return GDS_EINVAL;
    gds_cert_job *j = queue_job(s, cert, key);
    if(!j)
        return GDS_ENOMEM;
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += WAIT_SECONDS;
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
    if(r == UA_STATUSCODE_GOOD)
        return GDS_OK;
    fprintf(stderr, "opengds: exchanging the server's certificate failed: %s\n",
            UA_StatusCode_name(r));
    return GDS_EIO;
}
