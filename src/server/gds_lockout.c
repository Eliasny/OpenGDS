/* OpenGDS - failed identity checks (OPC 10000-4 §7.40.2.1: "lock out Client
 * applications after five failures"; §5.7.3.1: on a secured channel the
 * Client is its application instance).
 *
 * ActivateSession (gds_access.c), the token service (gds_authz.c) and
 * ChangePassword (gds_users.c) share the counts. A client is the application
 * that its SecureChannel's certificate names, so a renewed or re-encoded
 * certificate keeps the count; any other certificate is its bytes
 * (signin_key). After LOCKOUT_FAILS refused UserName or X.509 identities
 * within LOCKOUT_TIME its passwords and user certificates are not looked at
 * for LOCKOUT_TIME. A checked identity that succeeds forgets the failures of
 * that identity only: several people can use one program, and the one who
 * has an account must not reset the count of his guesses at another's.
 *
 * open62541 refuses some tokens before it asks the access control plugin;
 * gds_access.c counts those from the server's notifications and needs the
 * channel's certificate, which is kept here.
 *
 * Any certificate opens a SecureChannel (gds_server.c), so a new one for
 * every guess would get around the count. Unknown certificates
 * (gds_access_cert_known says which) therefore also share one count: after
 * LOCKOUT_FAILS failures one identity of theirs is checked every SLOT_TIME
 * and the others are refused unseen, until QUIET_TIME passes without a
 * failure. Nothing waits: the server has one network thread. They have a
 * table of their own, so that they cannot push out what is counted for a
 * known client.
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
    UA_DateTime at;
    uint8_t mark[GDS_MARK_LEN]; /* the identity that was refused */
} failure;

typedef struct {
    uint8_t client[32];
    failure f[LOCKOUT_FAILS]; /* those that still count, oldest first */
    unsigned n;
    UA_DateTime until; /* locked until then */
} entry;

typedef struct {
    uint64_t opened; /* the order of opening; 0: free */
    uint32_t id;
    UA_ByteString cert;
    char url[GDS_ENDPOINT_URL_LEN];
} channel;

struct gds_lockout {
    /* the server thread only, so not under the lock */
    channel channels[GDS_MAX_CHANNELS];
    uint64_t lastOpened;
    pthread_mutex_t lock; /* leaf */
    gds_clock_fn now;     /* monotonic */
    entry known[GDS_MAX_LOCKOUTS], unknown[GDS_MAX_LOCKOUTS];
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
    for(size_t i = 0; i < GDS_MAX_CHANNELS; i++)
        UA_ByteString_clear(&l->channels[i].cert);
    pthread_mutex_destroy(&l->lock);
    free(l);
}

void gds_lockout_set_clock(gds_lockout *l, gds_clock_fn now) {
    pthread_mutex_lock(&l->lock);
    l->now = now;
    pthread_mutex_unlock(&l->lock);
}

/* ---- the channels' certificates and Endpoint URLs ---- */

void gds_lockout_channel_closed(gds_lockout *l, uint32_t id) {
    for(size_t i = 0; i < GDS_MAX_CHANNELS; i++) {
        channel *c = &l->channels[i];
        if(c->opened && c->id == id) {
            UA_ByteString_clear(&c->cert);
            c->opened = 0;
        }
    }
}

void gds_lockout_channel_opened(gds_lockout *l, uint32_t id, const UA_ByteString *cert,
                                const char *endpointUrl) {
    channel *c = &l->channels[0];
    for(size_t i = 1; i < GDS_MAX_CHANNELS && c->opened; i++)
        if(l->channels[i].opened < c->opened)
            c = &l->channels[i];
    UA_ByteString_clear(&c->cert);
    c->opened = 0;
    /* out of memory: as a channel that is not in the table */
    if(cert->length == 0 || UA_ByteString_copy(cert, &c->cert) != UA_STATUSCODE_GOOD)
        return;
    (void)snprintf(c->url, sizeof(c->url), "%s", endpointUrl);
    c->id = id;
    c->opened = ++l->lastOpened;
}

const UA_ByteString *gds_lockout_channel_cert(const gds_lockout *l, uint32_t id) {
    for(size_t i = 0; i < GDS_MAX_CHANNELS; i++)
        if(l->channels[i].opened && l->channels[i].id == id)
            return &l->channels[i].cert;
    return NULL;
}

const char *gds_lockout_channel_url(const gds_lockout *l, uint32_t id) {
    for(size_t i = 0; i < GDS_MAX_CHANNELS; i++)
        if(l->channels[i].opened && l->channels[i].id == id)
            return l->channels[i].url;
    return "";
}

/* ---- a table; lock held ---- */

/* Forgets the failures that are older than LOCKOUT_TIME, or that have this
 * mark. */
static void forget(entry *e, UA_DateTime now, const uint8_t *mark) {
    unsigned kept = 0;
    for(unsigned i = 0; i < e->n; i++)
        if(now - e->f[i].at < LOCKOUT_TIME &&
           !(mark && CRYPTO_memcmp(e->f[i].mark, mark, GDS_MARK_LEN) == 0))
            e->f[kept++] = e->f[i];
    e->n = kept;
}

static bool in_use(const entry *e, UA_DateTime now) {
    return e->n > 0 || e->until > now;
}

/* NULL: every entry has been through forget(). */
static entry *find(entry *t, const uint8_t client[32], UA_DateTime now) {
    for(size_t i = 0; i < GDS_MAX_LOCKOUTS; i++) {
        forget(&t[i], now, NULL);
        if(in_use(&t[i], now) && CRYPTO_memcmp(t[i].client, client, 32) == 0)
            return &t[i];
    }
    return NULL;
}

/* 0 empty, 1 has failures, 2 locked */
static int rank(const entry *e, UA_DateTime now) {
    return e->until > now ? 2 : e->n > 0 ? 1 : 0;
}

/* Which of two entries goes first when the table is full: the lower rank;
 * with failures the one with fewer, then the one whose newest is older; of
 * two locked ones the one that ends first. */
static bool goes_before(const entry *a, const entry *b, UA_DateTime now) {
    int ra = rank(a, now), rb = rank(b, now);
    if(ra != rb)
        return ra < rb;
    if(ra == 2)
        return a->until < b->until;
    if(ra == 0)
        return false;
    return a->n != b->n ? a->n < b->n : a->f[a->n - 1].at < b->f[b->n - 1].at;
}

static entry *take(entry *t, const uint8_t client[32], UA_DateTime now) {
    entry *e = find(t, client, now);
    if(e)
        return e;
    e = &t[0];
    for(size_t i = 1; i < GDS_MAX_LOCKOUTS; i++)
        if(goes_before(&t[i], e, now))
            e = &t[i];
    memset(e, 0, sizeof(*e));
    memcpy(e->client, client, 32);
    return e;
}

static entry *table(gds_lockout *l, bool unknown) {
    return unknown ? l->unknown : l->known;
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

bool gds_lockout_locked(gds_lockout *l, const uint8_t client[32], bool unknown) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    entry *e = find(table(l, unknown), client, now);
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
                        const uint8_t mark[GDS_MARK_LEN], const char *who) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    entry *e = take(table(l, unknown), client, now);
    /* Locked out already: only what open62541 refuses itself still comes
     * here (gds_access.c on_service). It counts for nothing, as an identity
     * that is refused unseen: neither for the client's next lock-out nor for
     * the count that unknown certificates share. */
    if(e->until > now) {
        pthread_mutex_unlock(&l->lock);
        return;
    }
    e->f[e->n].at = now;
    memcpy(e->f[e->n].mark, mark, GDS_MARK_LEN);
    if(++e->n >= LOCKOUT_FAILS) {
        e->until = now + LOCKOUT_TIME;
        e->n = 0;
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

void gds_lockout_succeeded(gds_lockout *l, const uint8_t client[32], bool unknown,
                           const uint8_t mark[GDS_MARK_LEN]) {
    pthread_mutex_lock(&l->lock);
    UA_DateTime now = l->now();
    entry *e = find(table(l, unknown), client, now);
    if(e)
        forget(e, now, mark); /* a locked one has no failures */
    pthread_mutex_unlock(&l->lock);
}

/* ---- for a client certificate ---- */

/* SHA-256 over one byte and then the data */
static bool tagged_sha256(uint8_t tag, const UA_Byte *data, size_t n, uint8_t out[32]) {
    unsigned len = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    bool ok = c && EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(c, &tag, 1) == 1 && (n == 0 || EVP_DigestUpdate(c, data, n) == 1) &&
              EVP_DigestFinal_ex(c, out, &len) == 1 && len == 32;
    EVP_MD_CTX_free(c);
    return ok;
}

typedef struct {
    uint8_t key[32];
    bool unknown;
    char uri[GDS_MAX_APPLICATION_URI + 1]; /* of an application, else empty */
} client_id;

/* What a certificate is counted under and in which table, both from one
 * answer of gds_access_cert_known: an application's by its ApplicationUri
 * (§5.7.3.1), any other by its bytes, as the trust list compares it. Runs on
 * every sign-in with a user name or user certificate, before and after the
 * check: it parses the certificate, verifies the GDS CA's signature, may ask
 * the CA for its CRL and, for one that is no application's, reads the trust
 * list. */
static bool signin_key(gds_server *s, const UA_ByteString *cert, client_id *c) {
    c->unknown = !gds_access_cert_known(s, cert, c->uri, sizeof(c->uri));
    if(c->uri[0])
        return tagged_sha256('A', (const UA_Byte *)c->uri, strlen(c->uri), c->key);
    return tagged_sha256('C', cert ? cert->data : NULL, cert ? cert->length : 0, c->key);
}

static bool mark_of(gds_id_kind kind, const UA_ByteString *id, uint8_t out[GDS_MARK_LEN]) {
    uint8_t h[32];
    if(!tagged_sha256((uint8_t)kind, id->data, id->length, h))
        return false;
    memcpy(out, h, GDS_MARK_LEN);
    return true;
}

bool gds_signin_refused(gds_server *s, const UA_ByteString *cert) {
    client_id c;
    if(!signin_key(s, cert, &c) || gds_lockout_locked(s->lockout, c.key, c.unknown))
        return true;
    return c.unknown && !gds_lockout_slot(s->lockout);
}

void gds_signin_failed(gds_server *s, const UA_ByteString *cert, gds_id_kind kind,
                       const UA_ByteString *id) {
    client_id c;
    uint8_t mark[GDS_MARK_LEN];
    if(!signin_key(s, cert, &c) || !mark_of(kind, id, mark))
        return;
    char hex[2 * sizeof(c.key) + 1], who[sizeof(c.uri) + 16];
    uint8_t md[32];
    unsigned len = 0;
    if(c.uri[0])
        (void)snprintf(who, sizeof(who), "%s", c.uri);
    else if(cert && EVP_Digest(cert->data, cert->length, md, &len, EVP_sha256(), NULL) == 1 &&
            gds_hex(md, sizeof(md), hex, sizeof(hex)) == GDS_OK)
        (void)snprintf(who, sizeof(who), "certificate %s", hex);
    else
        (void)snprintf(who, sizeof(who), "a client");
    gds_lockout_failed(s->lockout, c.key, c.unknown, mark, who);
}

void gds_signin_succeeded(gds_server *s, const UA_ByteString *cert, gds_id_kind kind,
                          const UA_ByteString *id) {
    client_id c;
    uint8_t mark[GDS_MARK_LEN];
    if(signin_key(s, cert, &c) && mark_of(kind, id, mark))
        gds_lockout_succeeded(s->lockout, c.key, c.unknown, mark);
}
