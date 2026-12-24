/* OpenGDS - failed identity checks (OPC 10000-4 §7.40.2.1: "lock out Client
 * applications after five failures"; §5.7.3.1: on a secured channel the
 * Client is its application instance).
 *
 * One table for ActivateSession (gds_access.c) and the token service
 * (gds_authz.c), keyed by the SHA-256 of the SecureChannel's client
 * certificate: after LOCKOUT_FAILS refused UserName or X.509 identities its
 * passwords and user certificates are not looked at for LOCKOUT_TIME. Only a
 * checked identity that succeeds clears the count.
 *
 * Any certificate opens a SecureChannel (gds_server.c), so a new one for
 * every guess would get around the table. Unknown certificates
 * (gds_access_cert_known says which) therefore also share one count: after
 * LOCKOUT_FAILS failures one identity of theirs is checked every SLOT_TIME
 * and the others are refused unseen, until QUIET_TIME passes without a
 * failure. Nothing waits: the server has one network thread.
 *
 * In memory only: a restart forgets all of it.
 * SPDX-License-Identifier: MPL-2.0 */
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gds_internal.h"
#include "common/banned.h"

#define LOCKOUT_FAILS 5
#define LOCKOUT_TIME  ((UA_DateTime)300 * UA_DATETIME_SEC)
#define SLOT_TIME     ((UA_DateTime)10 * UA_DATETIME_SEC)
#define QUIET_TIME    ((UA_DateTime)300 * UA_DATETIME_SEC)

typedef struct {
    uint8_t client[32];
    unsigned fails;
    UA_DateTime last;  /* the last failure */
    UA_DateTime until; /* locked until then */
} entry;

struct gds_lockout {
    pthread_mutex_t lock; /* leaf */
    gds_clock_fn now;     /* monotonic */
    entry e[GDS_MAX_LOCKOUTS];
    /* all unknown certificates together */
    unsigned fails;
    bool limiting;
    UA_DateTime last, next; /* the last failure; the next one checked */
    unsigned long refused;
};

gds_lockout *gds_lockout_new(void) {
    gds_lockout *l = calloc(1, sizeof(*l));
    if(!l)
        return NULL;
    if(pthread_mutex_init(&l->lock, NULL) != 0) {
        free(l);
        return NULL;
    }
    l->now = UA_DateTime_nowMonotonic;
    return l;
}

void gds_lockout_free(gds_lockout *l) {
    if(!l)
        return;
    pthread_mutex_destroy(&l->lock);
    free(l);
}

void gds_lockout_set_clock(gds_lockout *l, gds_clock_fn now) {
    pthread_mutex_lock(&l->lock);
    l->now = now;
    pthread_mutex_unlock(&l->lock);
}

/* ---- the table; lock held ---- */

static bool in_use(const entry *e, UA_DateTime now) {
    return e->fails > 0 || e->until > now;
}

static entry *find(gds_lockout *l, const uint8_t client[32], UA_DateTime now) {
    for(size_t i = 0; i < GDS_MAX_LOCKOUTS; i++)
        if(in_use(&l->e[i], now) && CRYPTO_memcmp(l->e[i].client, client, 32) == 0)
            return &l->e[i];
    return NULL;
}

/* 0 empty, 1 has failures, 2 locked */
static int rank(const entry *e, UA_DateTime now) {
    return e->until > now ? 2 : e->fails > 0 ? 1 : 0;
}

/* Which of two entries goes first when the table is full: the lower rank;
 * with failures the one with fewer, then the older; of two locked ones the
 * one that ends first. */
static bool goes_before(const entry *a, const entry *b, UA_DateTime now) {
    int ra = rank(a, now), rb = rank(b, now);
    if(ra != rb)
        return ra < rb;
    if(ra == 2)
        return a->until < b->until;
    return a->fails != b->fails ? a->fails < b->fails : a->last < b->last;
}

static entry *take(gds_lockout *l, const uint8_t client[32], UA_DateTime now) {
    entry *e = find(l, client, now);
    if(e)
        return e;
    e = &l->e[0];
    for(size_t i = 1; i < GDS_MAX_LOCKOUTS; i++)
        if(goes_before(&l->e[i], e, now))
            e = &l->e[i];
    memset(e, 0, sizeof(*e));
    memcpy(e->client, client, 32);
    return e;
}

static void limit_expire(gds_lockout *l, UA_DateTime now) {
    if(l->fails == 0 || now - l->last < QUIET_TIME)
        return;
    if(l->limiting)
        fprintf(stderr, "opengds: sign-in: the limit for unknown certificates has ended; "
                        "%lu attempts were refused\n", l->refused);
    l->limiting = false;
    l->fails = 0;
    l->refused = 0;
}

/* ---- the rules ---- */

bool gds_lockout_locked(gds_lockout *l, const uint8_t client[32]) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    entry *e = find(l, client, now);
    bool locked = e && e->until > now;
    pthread_mutex_unlock(&l->lock);
    return locked;
}

bool gds_lockout_limiting(gds_lockout *l) {
    pthread_mutex_lock(&l->lock);
    limit_expire(l, l->now());
    bool limiting = l->limiting;
    pthread_mutex_unlock(&l->lock);
    return limiting;
}

bool gds_lockout_slot(gds_lockout *l) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    limit_expire(l, now);
    bool check = !l->limiting || now >= l->next;
    if(!check && l->refused < ULONG_MAX)
        l->refused++;
    else if(check && l->limiting)
        l->next = now + SLOT_TIME;
    pthread_mutex_unlock(&l->lock);
    return check;
}

void gds_lockout_failed(gds_lockout *l, const uint8_t client[32], bool unknown,
                        const char *who) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    entry *e = take(l, client, now);
    e->last = now;
    if(e->until <= now && ++e->fails >= LOCKOUT_FAILS) {
        e->until = now + LOCKOUT_TIME;
        e->fails = 0;
        fprintf(stderr, "opengds: sign-in: %s is locked out for %d minutes after %d failed "
                        "identity checks\n", who,
                (int)(LOCKOUT_TIME / (60 * UA_DATETIME_SEC)), LOCKOUT_FAILS);
    }
    if(unknown) {
        limit_expire(l, now);
        l->last = now;
        if(l->fails < LOCKOUT_FAILS)
            l->fails++;
        if(l->fails == LOCKOUT_FAILS && !l->limiting) {
            l->limiting = true;
            l->next = now + SLOT_TIME;
            fprintf(stderr, "opengds: sign-in: %d failed identity checks from unknown "
                            "certificates: one of their attempts every %d seconds is checked\n",
                    LOCKOUT_FAILS, (int)(SLOT_TIME / UA_DATETIME_SEC));
        }
    }
    pthread_mutex_unlock(&l->lock);
}

void gds_lockout_succeeded(gds_lockout *l, const uint8_t client[32]) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    entry *e = find(l, client, now);
    if(e && e->until <= now)
        memset(e, 0, sizeof(*e));
    pthread_mutex_unlock(&l->lock);
}

/* ---- for a client certificate ---- */

static bool key_of(const UA_ByteString *cert, uint8_t out[32]) {
    static const uint8_t none = 0;
    unsigned len = 0;
    size_t n = cert ? cert->length : 0;
    return EVP_Digest(n ? cert->data : &none, n, out, &len, EVP_sha256(), NULL) == 1 &&
           len == 32;
}

bool gds_signin_refused(gds_server *s, const UA_ByteString *cert) {
    uint8_t key[32];
    if(!key_of(cert, key) || gds_lockout_locked(s->lockout, key))
        return true;
    /* asked only while the limit is on: it reads the store */
    return gds_lockout_limiting(s->lockout) && !gds_access_cert_known(s, cert, NULL, 0) &&
           !gds_lockout_slot(s->lockout);
}

void gds_signin_failed(gds_server *s, const UA_ByteString *cert) {
    uint8_t key[32];
    if(!key_of(cert, key))
        return;
    char uri[GDS_MAX_APPLICATION_URI + 1], hex[2 * sizeof(key) + 1], who[sizeof(uri) + 16];
    bool known = gds_access_cert_known(s, cert, uri, sizeof(uri));
    if(uri[0])
        (void)snprintf(who, sizeof(who), "%s", uri);
    else if(gds_hex(key, sizeof(key), hex, sizeof(hex)) == GDS_OK)
        (void)snprintf(who, sizeof(who), "certificate %s", hex);
    else
        (void)snprintf(who, sizeof(who), "a client");
    gds_lockout_failed(s->lockout, key, !known, who);
}

void gds_signin_succeeded(gds_server *s, const UA_ByteString *cert) {
    uint8_t key[32];
    if(key_of(cert, key))
        gds_lockout_succeeded(s->lockout, key);
}
