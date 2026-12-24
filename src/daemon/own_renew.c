/* OpenGDS - the renewal of the GDS's own certificate while opengdsd runs.
 *
 * One thread sleeps until the certificate is due (common/renew.h), at most an
 * hour at a time so that a change of the clock is noticed. Then it makes a new
 * key and request, has the server sign it (the server's own locks: nothing
 * here touches the store or the CA), writes data_dir/own/ and hands the pair to
 * the server and to the push engine. A failure leaves the old certificate in
 * use.
 * SPDX-License-Identifier: MPL-2.0 */
#include "own_renew.h"

#include <open62541/nodeids.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "gds_plugin.h"
#include "common/banned.h"

#define OWN_ACTOR "opengds-own-certificate" /* ClientUserId of the audit events */
#define SIGN_TIMEOUT_MS 40000u /* above what the signer is waited for */
#define HOUR 3600
#define MINUTE 60

struct gdsd_renew {
    gdsd_renew_cfg cfg;
    gds_buf cert;            /* in use */
    gds_buf newCert, newKey; /* made and not yet taken over */
    bool serverHasIt;        /* the server took newCert; the push engine not yet */
    bool wanted;             /* a new one before the old one is due */
    int64_t notEarlier;      /* Unix seconds: no attempt before */
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    bool stop; /* lock */
};

static int64_t unix_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (int64_t)t.tv_sec;
}

static void failed(const char *what, gds_status st, const char *then) {
    fprintf(stderr, "opengdsd: renewing the GDS's own certificate: %s: %s; %s\n", what,
            gds_status_name(st), then);
}

static void drop_new(gdsd_renew *r) {
    gds_buf_free(&r->newCert);
    gds_buf_free_secret(&r->newKey);
    r->serverHasIt = false;
}

/* A new key, its certificate and both files; *what names the step that failed */
static gds_status make_pair(gdsd_renew *r, const char **what) {
    gds_buf key = {0}, csr = {0}, cert = {0};
    UA_NodeId app = UA_NODEID_NULL;
    UA_ByteString der = UA_BYTESTRING_NULL;
    UA_ByteString *issuers = NULL;
    size_t nIssuers = 0;
    *what = "a new key";
    gds_status st = gdsd_own_key_csr(&key, &csr);
    if(st == GDS_OK) {
        *what = "the GDS's record";
        st = gdsd_own_register(r->cfg.params, r->cfg.server, OWN_ACTOR, &app);
    }
    if(st == GDS_OK) {
        *what = "signing";
        const UA_ByteString req = {csr.len, csr.data};
        const UA_NodeId type = UA_NODEID_NUMERIC(0, UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
        st = gds_server_sign_request(r->cfg.server, OWN_ACTOR, &app, NULL, &type, &req,
                                     SIGN_TIMEOUT_MS, &der, &issuers, &nIssuers);
    }
    if(st == GDS_OK)
        st = gds_buf_dup(der.data, der.length, &cert);
    if(st == GDS_OK) {
        *what = "writing data_dir/own/";
        st = gdsd_own_write(r->cfg.params, &cert, &key);
    }
    if(st == GDS_OK) {
        r->newCert = cert;
        r->newKey = key;
    } else {
        gds_buf_free(&cert);
        gds_buf_free_secret(&key);
    }
    gds_buf_free(&csr);
    UA_ByteString_clear(&der);
    UA_Array_delete(issuers, nIssuers, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_NodeId_clear(&app);
    return st;
}

/* One attempt; returns the seconds before the next one may start */
static int attempt(gdsd_renew *r) {
    static const char hour[] = "the old certificate stays in use, next try in an hour";
    static const char minute[] = "handing the same pair over again in a minute";
    if(r->newCert.len == 0) {
        const char *what = "";
        gds_status st = make_pair(r, &what);
        if(st != GDS_OK) {
            failed(what, st, hour);
            return HOUR;
        }
    }
    if(!r->serverHasIt) {
        gds_status st = gds_server_set_own_cert(r->cfg.server, &r->newCert, &r->newKey);
        if(st == GDS_ESTATE || st == GDS_EREMOTE) {
            failed("the server", st, minute);
            return MINUTE;
        }
        if(st != GDS_OK) {
            failed("the server", st, hour);
            drop_new(r);
            return HOUR;
        }
        r->serverHasIt = true;
    }
    if(r->cfg.push) {
        gds_status st = push_engine_set_cert(r->cfg.push, &r->newCert, &r->newKey);
        if(st != GDS_OK) {
            failed("the push engine", st, minute);
            return MINUTE;
        }
    }
    char until[32];
    if(gdsd_own_not_after(&r->newCert, until, sizeof(until)) != GDS_OK)
        until[0] = '\0';
    fprintf(stderr, "opengdsd: the GDS's own certificate was renewed; valid until %s\n", until);
    gds_buf_free(&r->cert);
    r->cert = r->newCert;
    r->newCert = (gds_buf){0};
    r->wanted = false;
    drop_new(r);
    return HOUR; /* also the least between two renewals */
}

/* When to act next, Unix seconds */
static int64_t next_attempt(gdsd_renew *r, int64_t now) {
    if(r->notEarlier > now + HOUR)
        r->notEarlier = now + HOUR; /* the clock was set back */
    int64_t due = 0;
    if(r->newCert.len == 0 && !r->wanted)
        due = gdsd_own_renew_at(&r->cert, r->cfg.params->renewBeforeDays);
    return due > r->notEarlier ? due : r->notEarlier;
}

static void *renew_main(void *p) {
    gdsd_renew *r = p;
    pthread_mutex_lock(&r->lock);
    while(!r->stop) {
        const int64_t now = unix_now(), at = next_attempt(r, now);
        if(now < at) {
            struct timespec until = {(time_t)(at - now > HOUR ? now + HOUR : at), 0};
            (void)pthread_cond_timedwait(&r->cond, &r->lock, &until);
            continue;
        }
        pthread_mutex_unlock(&r->lock);
        const int wait = attempt(r);
        r->notEarlier = unix_now() + wait;
        pthread_mutex_lock(&r->lock);
    }
    pthread_mutex_unlock(&r->lock);
    return NULL;
}

static void renew_free(gdsd_renew *r) {
    drop_new(r);
    gds_buf_free(&r->cert);
    pthread_cond_destroy(&r->cond);
    pthread_mutex_destroy(&r->lock);
    free(r);
}

gds_status gdsd_renew_start(const gdsd_renew_cfg *cfg, gdsd_renew **out) {
    *out = NULL;
    gdsd_renew *r = calloc(1, sizeof(*r));
    if(!r)
        return GDS_ENOMEM;
    r->cfg = *cfg;
    r->wanted = cfg->later;
    if(cfg->later)
        r->notEarlier = unix_now() + HOUR; /* the start has just tried */
    pthread_mutex_init(&r->lock, NULL);
    pthread_cond_init(&r->cond, NULL);
    gds_status st = gds_buf_dup(cfg->cert->data, cfg->cert->len, &r->cert);
    if(st == GDS_OK && pthread_create(&r->thread, NULL, renew_main, r) != 0)
        st = GDS_ENOMEM;
    if(st != GDS_OK) {
        renew_free(r);
        return st;
    }
    *out = r;
    return GDS_OK;
}

void gdsd_renew_stop(gdsd_renew *r) {
    if(!r)
        return;
    pthread_mutex_lock(&r->lock);
    r->stop = true;
    pthread_cond_signal(&r->cond);
    pthread_mutex_unlock(&r->lock);
    pthread_join(r->thread, NULL);
    renew_free(r);
}
