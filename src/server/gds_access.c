/* OpenGDS - users, roles and sessions.
 * SPDX-License-Identifier: MPL-2.0 */
#include "gds_access.h"
#include "gds_roles.h"

#include <open62541/nodeids.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <limits.h>

#include "common/ids.h"
#include "common/safeint.h"
#include "gds_internal.h"
#include "common/banned.h"

#define MAX_USERS_FILE ((size_t)64 * 1024)
#define MIN_ITER 10000
#define MAX_ITER 10000000

/* ---- users file ---- */

static int hexval(char c) {
    if(c >= '0' && c <= '9')
        return c - '0';
    if(c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if(c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool unhex(const char *s, size_t sLen, uint8_t *out, size_t outLen) {
    if(sLen != 2 * outLen)
        return false;
    for(size_t i = 0; i < outLen; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if(hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

typedef struct {
    const char *p;
    size_t n;
} span;

/* Next field separated by `sep` from *s (of *len bytes). */
static span next_field(const char **s, size_t *len, char sep) {
    while(*len > 0 && **s == sep) {
        (*s)++;
        (*len)--;
    }
    span f = {*s, 0};
    while(*len > 0 && **s != sep) {
        (*s)++;
        (*len)--;
        f.n++;
    }
    return f;
}

static bool span_eq(span f, const char *lit) {
    return f.n == strlen(lit) && memcmp(f.p, lit, f.n) == 0;
}

static bool parse_name(span f, gds_user *u) {
    if(f.n == 0 || f.n > GDS_MAX_USER_NAME)
        return false;
    for(size_t i = 0; i < f.n; i++) {
        char c = f.p[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-' || c == '@';
        if(!ok)
            return false;
    }
    memcpy(u->name, f.p, f.n);
    u->name[f.n] = '\0';
    return true;
}

static const gds_role_info roleTable[] = {
    {"DiscoveryAdmin", GDS_ROLE_DISCOVERY_ADMIN, true, UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN},
    {"CertificateAuthorityAdmin", GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN, true,
     UA_GDSID_WELLKNOWNROLE_CERTIFICATEAUTHORITYADMIN},
    {"SecurityAdmin", GDS_ROLE_SECURITY_ADMIN, false, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN},
    {"Observer", GDS_ROLE_OBSERVER, false, UA_NS0ID_WELLKNOWNROLE_OBSERVER},
    {"Operator", GDS_ROLE_OPERATOR, false, UA_NS0ID_WELLKNOWNROLE_OPERATOR},
    {"Engineer", GDS_ROLE_ENGINEER, false, UA_NS0ID_WELLKNOWNROLE_ENGINEER},
    {"Supervisor", GDS_ROLE_SUPERVISOR, false, UA_NS0ID_WELLKNOWNROLE_SUPERVISOR},
    {"ConfigureAdmin", GDS_ROLE_CONFIGURE_ADMIN, false, UA_NS0ID_WELLKNOWNROLE_CONFIGUREADMIN},
    {"RegistrationAuthorityAdmin", GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN, true,
     UA_GDSID_WELLKNOWNROLE_REGISTRATIONAUTHORITYADMIN},
    {"KeyCredentialAdmin", GDS_ROLE_KEY_CREDENTIAL_ADMIN, true,
     UA_GDSID_WELLKNOWNROLE_KEYCREDENTIALADMIN},
    {"AuthorizationServiceAdmin", GDS_ROLE_AUTHORIZATION_SERVICE_ADMIN, true,
     UA_GDSID_WELLKNOWNROLE_AUTHORIZATIONSERVICEADMIN},
    {"SecurityKeyServerAdmin", GDS_ROLE_SKS_ADMIN, false,
     UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERADMIN},
    {"SecurityKeyServerPush", GDS_ROLE_SKS_PUSH, false,
     UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERPUSH},
    {"SecurityKeyServerAccess", GDS_ROLE_SKS_ACCESS, false,
     UA_NS0ID_WELLKNOWNROLE_SECURITYKEYSERVERACCESS},
};

const gds_role_info *gds_role_table(size_t *n) {
    *n = sizeof(roleTable) / sizeof(roleTable[0]);
    return roleTable;
}

/* ---- embedder Roles (A10) ----
 * Added on the server thread before the server runs and read after, so
 * they need no lock; gds_access_uninstall clears them. */
typedef struct {
    char name[GDS_MAX_ROLE_NAME + 1];
    UA_NodeId id;
} embed_role;
static embed_role embedRoles[GDS_MAX_EMBED_ROLES];
static size_t nEmbedRoles;
static const gds_users *installedUsers;

_Static_assert(sizeof(roleTable) / sizeof(roleTable[0]) == GDS_ROLE_BUILTIN_COUNT,
               "GDS_ROLE_BUILTIN_COUNT");
_Static_assert(GDS_ROLE_EMBED_FIRST_BIT + GDS_MAX_EMBED_ROLES <= 31, "role bits");

size_t gds_role_count(void) {
    return GDS_ROLE_BUILTIN_COUNT + nEmbedRoles;
}

void gds_role_at(size_t i, UA_UInt16 gdsNs, UA_NodeId *id, unsigned *bit, const char **name) {
    if(i < GDS_ROLE_BUILTIN_COUNT) {
        const gds_role_info *r = &roleTable[i];
        *id = UA_NODEID_NUMERIC(r->gdsNamespace ? gdsNs : 0, r->id);
        *bit = r->bit;
        *name = r->name;
        return;
    }
    const embed_role *e = &embedRoles[i - GDS_ROLE_BUILTIN_COUNT];
    *id = e->id;
    *bit = 1u << (GDS_ROLE_EMBED_FIRST_BIT + (i - GDS_ROLE_BUILTIN_COUNT));
    *name = e->name;
}

unsigned gds_role_bit(UA_UInt16 gdsNs, const UA_NodeId *id) {
    for(size_t i = 0; i < gds_role_count(); i++) {
        UA_NodeId r;
        unsigned bit = 0;
        const char *name = NULL;
        gds_role_at(i, gdsNs, &r, &bit, &name);
        if(UA_NodeId_equal(&r, id))
            return bit;
    }
    return 0;
}

static bool role_name_ok(span f) {
    if(f.n == 0 || f.n > GDS_MAX_ROLE_NAME || span_eq(f, "Anonymous") ||
       span_eq(f, "AuthenticatedUser") || span_eq(f, "-"))
        return false;
    for(size_t i = 0; i < f.n; i++) {
        char c = f.p[i];
        if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
             c == '.' || c == '_' || c == '-'))
            return false;
    }
    return true;
}

static unsigned role_by_name(span f) {
    for(size_t i = 0; i < gds_role_count(); i++) {
        UA_NodeId id;
        unsigned bit = 0;
        const char *name = NULL;
        gds_role_at(i, 0, &id, &bit, &name);
        if(span_eq(f, name))
            return bit;
    }
    return 0;
}

unsigned gds_role_bit_by_name(const char *name) {
    if(!name)
        return 0;
    span f = {name, strlen(name)};
    return role_by_name(f);
}

gds_status gds_access_add_role(const char *name, const UA_NodeId *id, UA_UInt16 gdsNs) {
    if(!name || !id || UA_NodeId_isNull(id))
        return GDS_EINVAL;
    span f = {name, strlen(name)};
    if(f.n > GDS_MAX_ROLE_NAME || !role_name_ok(f))
        return span_eq(f, "Anonymous") || span_eq(f, "AuthenticatedUser") ? GDS_EEXISTS
                                                                            : GDS_EINVAL;
    const UA_NodeId anon = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_ANONYMOUS);
    const UA_NodeId auth = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_AUTHENTICATEDUSER);
    if(role_by_name(f) || gds_role_bit(gdsNs, id) || UA_NodeId_equal(id, &anon) ||
       UA_NodeId_equal(id, &auth))
        return GDS_EEXISTS;
    if(nEmbedRoles == GDS_MAX_EMBED_ROLES)
        return GDS_ETOOBIG;
    embed_role *e = &embedRoles[nEmbedRoles];
    if(UA_NodeId_copy(id, &e->id) != UA_STATUSCODE_GOOD)
        return GDS_ENOMEM;
    memcpy(e->name, name, f.n);
    e->name[f.n] = '\0';
    nEmbedRoles++;
    return GDS_OK;
}

void gds_access_drop_last_role(void) {
    if(nEmbedRoles == 0)
        return;
    nEmbedRoles--;
    UA_NodeId_clear(&embedRoles[nEmbedRoles].id);
    memset(&embedRoles[nEmbedRoles], 0, sizeof(embedRoles[0]));
}

static void embed_roles_clear(void) {
    for(size_t i = 0; i < nEmbedRoles; i++)
        UA_NodeId_clear(&embedRoles[i].id);
    memset(embedRoles, 0, sizeof(embedRoles));
    nEmbedRoles = 0;
}

/* The embedder Role bits of a user; 0 for names that are no Role. */
static unsigned embed_bits(const gds_user *u) {
    unsigned bits = 0;
    for(size_t i = 0; i < u->nEmbedRoles; i++) {
        span f = {u->embedRoles[i], strlen(u->embedRoles[i])};
        bits |= role_by_name(f);
    }
    return bits;
}

unsigned gds_user_roles(const gds_user *u) {
    return u ? u->roles | embed_bits(u) : 0u;
}

const gds_users *gds_access_users(void) {
    return installedUsers;
}

const gds_user *gds_users_find(const gds_users *u, const char *name) {
    for(size_t i = 0; u && name && i < u->n; i++)
        if(strcmp(u->users[i].name, name) == 0)
            return &u->users[i];
    return NULL;
}

gds_status gds_access_check_users(void) {
    const gds_users *users = installedUsers;
    for(size_t i = 0; users && i < users->n; i++) {
        const gds_user *u = &users->users[i];
        for(size_t k = 0; k < u->nEmbedRoles; k++) {
            span f = {u->embedRoles[k], strlen(u->embedRoles[k])};
            if(!role_by_name(f)) {
                fprintf(stderr, "users file: user %s: %s is not a Role\n", u->name,
                        u->embedRoles[k]);
                return GDS_EINVAL;
            }
        }
    }
    return GDS_OK;
}

/* Built-in names become bits; any other well-formed name is kept for
 * the embedder Roles, which may be added after the file is loaded. */
static bool parse_roles(span f, gds_user *u) {
    u->roles = 0;
    u->nEmbedRoles = 0;
    if(span_eq(f, "-"))
        return true;
    const char *p = f.p;
    size_t len = f.n;
    while(len > 0) {
        span r = next_field(&p, &len, ',');
        if(r.n == 0)
            break;
        unsigned bit = 0;
        for(size_t i = 0; i < GDS_ROLE_BUILTIN_COUNT && !bit; i++)
            if(span_eq(r, roleTable[i].name))
                bit = roleTable[i].bit;
        if(bit) {
            u->roles |= bit;
            continue;
        }
        if(!role_name_ok(r) || u->nEmbedRoles == GDS_MAX_EMBED_ROLES)
            return false;
        bool dup = false;
        for(size_t i = 0; i < u->nEmbedRoles && !dup; i++)
            dup = span_eq(r, u->embedRoles[i]);
        if(dup)
            continue;
        memcpy(u->embedRoles[u->nEmbedRoles], r.p, r.n);
        u->embedRoles[u->nEmbedRoles++][r.n] = '\0';
    }
    return true;
}

/* pbkdf2-sha256:<iterations>:<salt hex>:<hash hex> or x509-sha256:<hex> */
static bool parse_credential(span f, gds_user *u) {
    const char *p = f.p;
    size_t len = f.n;
    span algo = next_field(&p, &len, ':');
    if(span_eq(algo, "x509-sha256")) {
        span thumb = next_field(&p, &len, ':');
        u->x509 = true;
        return len == 0 && unhex(thumb.p, thumb.n, u->thumbprint, sizeof(u->thumbprint));
    }
    span iter = next_field(&p, &len, ':');
    span salt = next_field(&p, &len, ':');
    span hash = next_field(&p, &len, ':');
    if(!span_eq(algo, "pbkdf2-sha256") || len != 0 || iter.n == 0 || iter.n > 8)
        return false;
    char num[9];
    memcpy(num, iter.p, iter.n);
    num[iter.n] = '\0';
    long it = 0;
    if(!gds_parse_long(num, MIN_ITER, MAX_ITER, &it))
        return false;
    u->iterations = (uint32_t)it;
    return unhex(salt.p, salt.n, u->salt, sizeof(u->salt)) &&
           unhex(hash.p, hash.n, u->hash, sizeof(u->hash));
}

/* One line; *blank is set for blank and comment lines. */
static bool parse_line(const char *line, size_t len, gds_user *u, bool *blank) {
    const char *hash = memchr(line, '#', len);
    if(hash)
        len = (size_t)(hash - line);
    while(len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t' || line[len - 1] == '\r'))
        len--;
    span name = next_field(&line, &len, ' ');
    *blank = name.n == 0;
    if(*blank)
        return true;
    span roles = next_field(&line, &len, ' ');
    span cred = next_field(&line, &len, ' ');
    span extra = next_field(&line, &len, ' ');
    memset(u, 0, sizeof(*u));
    return extra.n == 0 && parse_name(name, u) && parse_roles(roles, u) &&
           parse_credential(cred, u);
}

gds_status gds_users_load(const char *path, gds_users *out) {
    memset(out, 0, sizeof(*out));
    struct stat sb;
    if(stat(path, &sb) != 0)
        return GDS_ENOTFOUND;
    if(sb.st_mode & 0007) {
        fprintf(stderr, "users file %s is readable by others: refusing it\n", path);
        return GDS_EDENIED;
    }
    gds_buf b = {0};
    gds_status r = gds_file_read(path, MAX_USERS_FILE, &b);
    size_t pos = 0, lineNo = 0;
    while(r == GDS_OK && pos < b.len) {
        const char *line = (const char *)b.data + pos;
        const char *nl = memchr(line, '\n', b.len - pos);
        size_t len = nl ? (size_t)(nl - line) : b.len - pos;
        pos += len + 1;
        lineNo++;
        bool blank = false;
        gds_user u;
        if(!parse_line(line, len, &u, &blank)) {
            fprintf(stderr, "users file %s:%zu: malformed line\n", path, lineNo);
            r = GDS_EINVAL;
        } else if(!blank && out->n == GDS_MAX_USERS) {
            r = GDS_ETOOBIG;
        } else if(!blank) {
            for(size_t i = 0; i < out->n && r == GDS_OK; i++)
                if(strcmp(out->users[i].name, u.name) == 0 ||
                   (u.x509 && out->users[i].x509 &&
                    memcmp(out->users[i].thumbprint, u.thumbprint, sizeof(u.thumbprint)) == 0))
                    r = GDS_EEXISTS;
            if(r == GDS_OK)
                out->users[out->n++] = u;
        }
        OPENSSL_cleanse(&u, sizeof(u));
    }
    gds_buf_free_secret(&b);
    if(r != GDS_OK)
        OPENSSL_cleanse(out, sizeof(*out));
    return r;
}

static bool pbkdf2(const uint8_t *pw, size_t len, const uint8_t *salt, uint32_t iter,
                   uint8_t out[GDS_PBKDF2_HASH]) {
    if(len > INT32_MAX)
        return false;
    return PKCS5_PBKDF2_HMAC((const char *)pw, (int)len, salt, GDS_PBKDF2_SALT, (int)iter,
                             EVP_sha256(), GDS_PBKDF2_HASH, out) == 1;
}

gds_status gds_password_hash(const uint8_t *pw, size_t len, uint32_t iterations, char *out,
                             size_t outLen) {
    uint8_t salt[GDS_PBKDF2_SALT], hash[GDS_PBKDF2_HASH];
    if(iterations < MIN_ITER || iterations > MAX_ITER || len == 0)
        return GDS_EINVAL;
    if(RAND_bytes(salt, sizeof(salt)) != 1 || !pbkdf2(pw, len, salt, iterations, hash))
        return GDS_ECRYPTO;
    char sh[2 * GDS_PBKDF2_SALT + 1], hh[2 * GDS_PBKDF2_HASH + 1];
    gds_status r = gds_hex(salt, sizeof(salt), sh, sizeof(sh));
    if(r == GDS_OK)
        r = gds_hex(hash, sizeof(hash), hh, sizeof(hh));
    if(r == GDS_OK)
        r = gds_path(out, outLen, "pbkdf2-sha256:%u:%s:%s", iterations, sh, hh);
    OPENSSL_cleanse(hash, sizeof(hash));
    return r;
}

const gds_user *gds_users_check_cert(const gds_users *u, const UA_ByteString *certDer) {
    uint8_t thumb[GDS_X509_THUMBPRINT];
    unsigned len = 0;
    if(!u || !certDer || certDer->length == 0 ||
       EVP_Digest(certDer->data, certDer->length, thumb, &len, EVP_sha256(), NULL) != 1 ||
       len != sizeof(thumb))
        return NULL;
    for(size_t i = 0; i < u->n; i++)
        if(u->users[i].x509 &&
           CRYPTO_memcmp(u->users[i].thumbprint, thumb, sizeof(thumb)) == 0)
            return &u->users[i];
    return NULL;
}

const gds_user *gds_users_check(const gds_users *u, const UA_String *name, const UA_ByteString *pw) {
    const gds_user *found = NULL;
    for(size_t i = 0; i < u->n && !found; i++)
        if(!u->users[i].x509 && name->length == strlen(u->users[i].name) &&
           memcmp(name->data, u->users[i].name, name->length) == 0)
            found = &u->users[i];
    /* unknown users cost the same PBKDF2 as known ones */
    static const uint8_t dummySalt[GDS_PBKDF2_SALT] = {0};
    const uint8_t *salt = found ? found->salt : dummySalt;
    uint32_t iter = found ? found->iterations : GDS_PBKDF2_DEFAULT_ITER;
    uint8_t h[GDS_PBKDF2_HASH];
    bool ok = pw->length > 0 && pbkdf2(pw->data, pw->length, salt, iter, h) && found &&
              CRYPTO_memcmp(h, found->hash, sizeof(h)) == 0;
    OPENSSL_cleanse(h, sizeof(h));
    return ok ? found : NULL;
}

bool gds_password_verify(const char *credential, const UA_ByteString *pw) {
    gds_user u;
    memset(&u, 0, sizeof(u));
    span f = {credential ? credential : "", credential ? strlen(credential) : 0};
    bool parsed = f.n > 0 && parse_credential(f, &u) && !u.x509;
    /* a malformed credential costs the same as a good one */
    static const uint8_t dummySalt[GDS_PBKDF2_SALT] = {0};
    uint8_t h[GDS_PBKDF2_HASH];
    bool ok = pw && pw->length > 0 &&
              pbkdf2(pw->data, pw->length, parsed ? u.salt : dummySalt,
                     parsed ? u.iterations : GDS_PBKDF2_DEFAULT_ITER, h) &&
              parsed && CRYPTO_memcmp(h, u.hash, sizeof(h)) == 0;
    OPENSSL_cleanse(h, sizeof(h));
    OPENSSL_cleanse(&u, sizeof(u));
    return ok;
}

/* ---- sessions ---- */

/* Activated sessions, for audit event visibility (gds_audit.c). Written on
 * the server thread (activate, close), read from workers; sessLock is a
 * leaf lock and never held across a call into open62541. */
#define MAX_LIVE_SESSIONS 1024
typedef struct {
    UA_NodeId id;
    bool anonymous;
    unsigned roles, appRoles;
    gds_app_cert appCert;
    UA_DateTime notAfter;
    gds_session *ctx; /* server thread only */
} live_session;
static live_session live[MAX_LIVE_SESSIONS];
static size_t nLive;
static pthread_mutex_t sessLock = PTHREAD_MUTEX_INITIALIZER;

static void live_remove(const UA_NodeId *id) {
    pthread_mutex_lock(&sessLock);
    for(size_t i = 0; i < nLive; i++) {
        if(!UA_NodeId_equal(&live[i].id, id))
            continue;
        UA_NodeId_clear(&live[i].id);
        live[i] = live[--nLive];
        memset(&live[nLive], 0, sizeof(live[nLive]));
        break;
    }
    pthread_mutex_unlock(&sessLock);
}

static void live_set(const UA_NodeId *id, const gds_session *s) {
    live_remove(id);
    pthread_mutex_lock(&sessLock);
    if(nLive < MAX_LIVE_SESSIONS && UA_NodeId_copy(id, &live[nLive].id) == UA_STATUSCODE_GOOD) {
        live[nLive].anonymous = s->anonymous;
        live[nLive].roles = s->roles;
        live[nLive].appRoles = s->appRoles;
        live[nLive].appCert = s->appCert;
        live[nLive].notAfter = s->notAfter;
        live[nLive].ctx = (gds_session *)(uintptr_t)s;
        nLive++;
    }
    pthread_mutex_unlock(&sessLock);
}

/* Drops the ids whose certificate no longer counts; ids[i] hangs on
 * certs[i]. Returns how many are left. */
static size_t keep_in_force(UA_NodeId *ids, const gds_app_cert *certs, size_t n) {
    size_t k = 0;
    for(size_t i = 0; i < n; i++) {
        UA_NodeId id = ids[i];
        UA_NodeId_init(&ids[i]);
        if(gds_app_cert_ok(&certs[i]))
            ids[k++] = id;
        else
            UA_NodeId_clear(&id);
    }
    return k;
}

size_t gds_access_sessions_with(unsigned roles, bool anonymous, bool authenticated,
                                UA_NodeId *out, size_t max) {
    size_t n = 0;
    UA_DateTime now = UA_DateTime_now();
    /* of the matches that only an application's certificate makes: looked up
     * after sessLock; without memory for them they do not match */
    gds_app_cert *certs = NULL;
    pthread_mutex_lock(&sessLock);
    for(size_t i = 0; i < nLive && n < max; i++) {
        const live_session *l = &live[i];
        bool expired = l->notAfter != 0 && now > l->notAfter;
        bool anon = l->anonymous || expired;
        unsigned hit = expired ? 0u : l->roles & roles;
        bool match = anonymous || (authenticated && !anon) || (hit & ~l->appRoles) != 0;
        bool byCert = !match && hit != 0;
        if(byCert && !certs)
            certs = calloc(max, sizeof(*certs));
        if((match || (byCert && certs)) && UA_NodeId_copy(&l->id, &out[n]) == UA_STATUSCODE_GOOD) {
            if(byCert)
                certs[n] = l->appCert;
            n++;
        }
    }
    pthread_mutex_unlock(&sessLock);
    if(certs)
        n = keep_in_force(out, certs, n);
    free(certs);
    return n;
}

bool gds_access_session_live(const UA_NodeId *sessionId) {
    bool found = false;
    pthread_mutex_lock(&sessLock);
    for(size_t i = 0; i < nLive && !found; i++)
        found = UA_NodeId_equal(&live[i].id, sessionId);
    pthread_mutex_unlock(&sessLock);
    return found;
}

/* Roles of a session: the users file's and the mapping rules' */
static void evaluate(gds_session *s) {
    unsigned without = gds_roles_evaluate(s, s->fileRoles, NULL);
    s->roles = s->clientAppUri.length > 0
                   ? gds_roles_evaluate(s, s->fileRoles, &s->clientAppUri)
                   : without;
    s->appRoles = s->roles & ~without;
}

bool gds_identity_roles(gds_session *who) {
    evaluate(who);
    return !who->ruleOnly || gds_session_roles(who) != 0;
}

void gds_identity_on(const gds_session *conn, gds_session *who) {
    who->securityMode = conn->securityMode;
    who->securityPolicyUri = conn->securityPolicyUri;
    memcpy(who->endpointUrl, conn->endpointUrl, sizeof(who->endpointUrl));
    memcpy(who->transportProfileUri, conn->transportProfileUri, sizeof(who->transportProfileUri));
    who->clientAppUri = conn->clientAppUri;
    who->appCert = conn->appCert;
}

unsigned gds_session_roles(const gds_session *s) {
    if(!s || gds_session_expired(s))
        return 0;
    return s->appRoles == 0 || gds_app_cert_ok(&s->appCert) ? s->roles : s->roles & ~s->appRoles;
}

bool gds_session_has(const void *sessionContext, unsigned roles) {
    const gds_session *s = sessionContext;
    if(!s || gds_session_expired(s) || !(s->roles & roles))
        return false;
    return (s->roles & ~s->appRoles & roles) != 0 || gds_app_cert_ok(&s->appCert);
}

void gds_access_reevaluate(void) {
    pthread_mutex_lock(&sessLock);
    for(size_t i = 0; i < nLive; i++) {
        if(!live[i].ctx)
            continue;
        evaluate(live[i].ctx);
        live[i].roles = live[i].ctx->roles;
        live[i].appRoles = live[i].ctx->appRoles;
    }
    pthread_mutex_unlock(&sessLock);
}

void gds_access_close_user_sessions(UA_Server *ua, const char *user, const UA_NodeId *keep) {
    UA_NodeId ids[64];
    for(;;) {
        size_t n = 0;
        pthread_mutex_lock(&sessLock);
        for(size_t i = 0; i < nLive && n < GDS_ARRAY_SIZE(ids); i++) {
            const gds_session *c = live[i].ctx;
            if(!c || c->token != GDS_TOKEN_USERNAME || !c->managedUser ||
               strcmp(c->user, user) != 0 || (keep && UA_NodeId_equal(&live[i].id, keep)))
                continue;
            if(UA_NodeId_copy(&live[i].id, &ids[n]) == UA_STATUSCODE_GOOD)
                n++;
        }
        pthread_mutex_unlock(&sessLock);
        for(size_t i = 0; i < n; i++) {
            /* closeSession runs close_session, which drops the entry */
            if(UA_Server_closeSession(ua, &ids[i]) != UA_STATUSCODE_GOOD)
                live_remove(&ids[i]);
            UA_NodeId_clear(&ids[i]);
        }
        if(n < GDS_ARRAY_SIZE(ids))
            break;
    }
}

static void live_clear(void) {
    pthread_mutex_lock(&sessLock);
    for(size_t i = 0; i < nLive; i++)
        UA_NodeId_clear(&live[i].id);
    nLive = 0;
    pthread_mutex_unlock(&sessLock);
}

static gds_session_free_fn sessionFreeHook;

void gds_access_on_session_free(gds_session_free_fn fn) {
    sessionFreeHook = fn;
}

static void session_free(gds_session *s) {
    if(!s)
        return;
    if(sessionFreeHook)
        sessionFreeHook(s);
    UA_String_clear(&s->clientAppUri);
    UA_ByteString_clear(&s->clientCert);
    UA_String_clear(&s->securityPolicyUri);
    for(size_t i = 0; i < GDS_SESSION_TL_HANDLES; i++)
        UA_ByteString_clear(&s->tl[i].file);
    free(s);
}

static X509 *gdsCa; /* the GDS CA, for the ApplicationSelfAdmin check */

static bool issued_by_ca(X509 *x) {
    if(!gdsCa)
        return false;
    X509_STORE *st = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    bool ok = st && ctx && X509_STORE_add_cert(st, gdsCa) == 1 &&
              X509_STORE_CTX_init(ctx, st, x, NULL) == 1 && X509_verify_cert(ctx) == 1;
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(st);
    return ok;
}

/* The certificate's notAfter, 0 if it cannot be read. */
static UA_DateTime not_after(const X509 *x) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    return x && ASN1_TIME_to_tm(X509_get0_notAfter(x), &tm) == 1
               ? UA_DateTime_fromUnixTime((UA_Int64)timegm(&tm))
               : 0;
}

/* SAN URI of a DER certificate that the GDS CA issued, or an empty string:
 * the channel accepts any certificate (applications come for their first
 * one), so a self-made certificate must not claim an application. *which
 * gets the serial and the end: a revoked or expired one gives no rights
 * either (gds_app_cert_ok). */
static UA_String cert_app_uri(const UA_ByteString *der, gds_app_cert *which) {
    UA_String out = UA_STRING_NULL;
    if(!der || der->length == 0 || der->length > GDS_MAX_CERT_SIZE)
        return out;
    const unsigned char *p = der->data;
    X509 *x = d2i_X509(NULL, &p, (long)der->length);
    if(x && (p != der->data + der->length || !issued_by_ca(x))) {
        X509_free(x);
        x = NULL;
    }
    which->serialLen = x ? gds_cert_serial(x, which->serial) : 0;
    which->notAfter = not_after(x);
    GENERAL_NAMES *gens = x ? X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL) : NULL;
    for(int i = 0; gens && i < sk_GENERAL_NAME_num(gens) && out.length == 0; i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(gens, i);
        if(g->type == GEN_URI && g->d.ia5->length > 0 &&
           (size_t)g->d.ia5->length <= GDS_MAX_APPLICATION_URI) {
            UA_String v = {(size_t)g->d.ia5->length, g->d.ia5->data};
            if(UA_String_copy(&v, &out) != UA_STATUSCODE_GOOD)
                out = UA_STRING_NULL;
        }
    }
    GENERAL_NAMES_free(gens);
    X509_free(x);
    return out;
}

/* The one place that says which client certificates are unknown to the
 * sign-in limit (gds_lockout.c): not an application's (cert_app_uri,
 * gds_app_cert_ok) and not in the GDS's own trust list. */
bool gds_access_cert_known(gds_server *s, const UA_ByteString *cert, char *appUri, size_t cap) {
    gds_app_cert which;
    memset(&which, 0, sizeof(which));
    which.gds = s;
    UA_String uri = cert_app_uri(cert, &which);
    bool app = uri.length > 0 && gds_app_cert_ok(&which);
    if(appUri && cap > 0) {
        size_t n = app && uri.length < cap ? uri.length : 0;
        if(n)
            memcpy(appUri, uri.data, n);
        appUri[n] = '\0';
    }
    UA_String_clear(&uri);
    return app || gds_trustlist_holds(s, cert);
}

const UA_String *gds_session_app_uri(const gds_session *s) {
    return s && s->clientAppUri.length > 0 && gds_app_cert_ok(&s->appCert) ? &s->clientAppUri
                                                                            : NULL;
}

bool gds_session_is_app(const void *sessionContext, const UA_String *applicationUri) {
    const gds_session *s = sessionContext;
    return s && s->clientAppUri.length > 0 && UA_String_equal(&s->clientAppUri, applicationUri) &&
           gds_app_cert_ok(&s->appCert);
}

bool gds_session_holds_cert(const void *sessionContext, const gds_buf *der) {
    const gds_session *s = sessionContext;
    return s && der && s->clientAppUri.length > 0 && s->clientCert.length > 0 &&
           s->clientCert.length == der->len &&
           memcmp(s->clientCert.data, der->data, der->len) == 0 && gds_app_cert_ok(&s->appCert);
}

bool gds_session_cert_hash(const void *sessionContext, uint8_t out[GDS_X509_THUMBPRINT]) {
    const gds_session *s = sessionContext;
    unsigned int n = 0;
    return s && s->clientCert.length > 0 &&
           EVP_Digest(s->clientCert.data, s->clientCert.length, out, &n, EVP_sha256(), NULL) == 1 &&
           n == GDS_X509_THUMBPRINT;
}

bool gds_identity_password(const gds_users *users, const UA_String *name,
                           const UA_ByteString *pw, gds_session *who) {
    who->token = GDS_TOKEN_USERNAME;
    const gds_user *u = gds_users_check(users, name, pw);
    if(u) {
        memcpy(who->user, u->name, sizeof(who->user));
        who->fileRoles = gds_user_roles(u);
    } else if(name->length <= GDS_MAX_USER_NAME && gds_musers_login(name, pw)) {
        /* a Part 18 managed user (gds_users.c): Roles only from rules */
        memcpy(who->user, name->data, name->length);
        who->user[name->length] = '\0';
        who->managedUser = true;
    } else {
        return false;
    }
    return true;
}

static UA_StatusCode login_cb(const UA_String *userName, const UA_ByteString *password,
                              size_t n, const UA_UsernamePasswordLogin *list,
                              void **sessionContext, void *loginContext) {
    (void)n, (void)list;
    const gds_users *users = loginContext;
    gds_session *s = calloc(1, sizeof(*s));
    if(!s)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    if(userName->length == 0 && password->length == 0) {
        s->anonymous = true;
    } else if(!gds_identity_password(users, userName, password, s)) {
        free(s);
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    }
    *sessionContext = s;
    return UA_STATUSCODE_GOOD;
}

typedef UA_StatusCode (*activate_fn)(UA_Server *, UA_AccessControl *, const UA_EndpointDescription *,
                                     const UA_ByteString *, const UA_NodeId *,
                                     const UA_ExtensionObject *, void **);
static activate_fn defaultActivate;
static bool x509Enabled;

UA_StatusCode gds_identity_certificate(const gds_users *users, const UA_ByteString *der,
                                       gds_session *who) {
    const gds_user *u = gds_users_check_cert(users, der);
    const unsigned char *p = der->data;
    X509 *x = der->length <= LONG_MAX ? d2i_X509(NULL, &p, (long)der->length) : NULL;
    UA_DateTime end = not_after(x);
    X509_free(x);
    if(end == 0 || UA_DateTime_now() > end)
        return u ? UA_STATUSCODE_BADIDENTITYTOKENREJECTED : UA_STATUSCODE_BADUSERACCESSDENIED;
    who->token = GDS_TOKEN_X509;
    who->notAfter = end;
    gds_roles_cert_facts(der, who);
    if(u) {
        memcpy(who->user, u->name, sizeof(who->user));
        who->fileRoles = gds_user_roles(u);
    } else {
        /* not in the users file: a trusted user certificate that an OPC
         * 10000-18 Thumbprint or X509Subject rule names. The rules need
         * the session's endpoint, so gds_identity_roles checks them. */
        char hex[2 * sizeof(who->certSha1) + 1];
        if(gds_hex(who->certSha1, sizeof(who->certSha1), hex, sizeof(hex)) != GDS_OK)
            return UA_STATUSCODE_BADINTERNALERROR;
        (void)snprintf(who->user, sizeof(who->user), "x509:%s", hex);
        who->ruleOnly = true;
    }
    return UA_STATUSCODE_GOOD;
}

/* An X509IdentityToken: open62541 has already checked userTokenSignature
 * (OPC 10000-4 §5.7.3.2, computed as in §6.1.8) and validated the
 * certificate against config->sessionPKI, the DefaultUserTokenGroup trust
 * list (OPC 10000-12 §7.8.3.3), with the steps of OPC 10000-4 §6.1.3
 * Table 100 (validity period, revocation). */
static UA_StatusCode activate_x509(const UA_X509IdentityToken *t, void **sessionContext) {
    if(!x509Enabled)
        return UA_STATUSCODE_BADIDENTITYTOKENREJECTED;
    gds_session *s = calloc(1, sizeof(*s));
    if(!s)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode r = gds_identity_certificate(installedUsers, &t->certificateData, s);
    if(r != UA_STATUSCODE_GOOD) {
        free(s);
        return r;
    }
    *sessionContext = s;
    return UA_STATUSCODE_GOOD;
}

static void copy_cstr(char *dst, size_t cap, const UA_String *v) {
    size_t n = v->length < cap - 1 ? v->length : 0; /* too long: compares with nothing */
    if(n)
        memcpy(dst, v->data, n);
    dst[n] = '\0';
}

static UA_StatusCode activate_token(UA_Server *server, UA_AccessControl *ac,
                              const UA_EndpointDescription *ep, const UA_ByteString *cert,
                              const UA_NodeId *sessionId, const UA_ExtensionObject *token,
                              void **sessionContext) {
    void *old = *sessionContext;
    UA_StatusCode r = defaultActivate(server, ac, ep, cert, sessionId, token, sessionContext);
    /* the default plugin takes X.509 tokens without a session context */
    if(r == UA_STATUSCODE_GOOD && token->encoding >= UA_EXTENSIONOBJECT_DECODED &&
       token->content.decoded.type == &UA_TYPES[UA_TYPES_X509IDENTITYTOKEN])
        r = activate_x509(token->content.decoded.data, sessionContext);
    if(r != UA_STATUSCODE_GOOD) {
        if(*sessionContext != old) {
            session_free(*sessionContext);
            *sessionContext = old;
        }
        return r;
    }
    gds_session *s = *sessionContext;
    if(!s) {
        s = calloc(1, sizeof(*s));
        if(!s) {
            *sessionContext = old;
            return UA_STATUSCODE_BADOUTOFMEMORY;
        }
        s->anonymous = true;
        *sessionContext = s;
    }
    if(s->clientCert.length == 0 && cert && cert->length > 0) {
        /* any issuer (A14); only a GDS-CA certificate names an application */
        s->appCert.gds = UA_Server_getConfig(server)->context;
        if(UA_ByteString_copy(cert, &s->clientCert) == UA_STATUSCODE_GOOD)
            s->clientAppUri = cert_app_uri(cert, &s->appCert);
    }
    if(ep) {
        s->securityMode = ep->securityMode;
        UA_String_clear(&s->securityPolicyUri);
        if(UA_String_copy(&ep->securityPolicyUri, &s->securityPolicyUri) != UA_STATUSCODE_GOOD)
            s->securityPolicyUri = UA_STRING_NULL;
        /* ep is the configured Endpoint of the channel's mode and policy and
         * has no URL: that is the one the channel's Hello named */
        const gds_server *g = UA_Server_getConfig(server)->context;
        (void)snprintf(s->endpointUrl, sizeof(s->endpointUrl), "%s",
                       gds_lockout_channel_url(g->lockout, g->signinChannel));
        copy_cstr(s->transportProfileUri, sizeof(s->transportProfileUri),
                  &ep->transportProfileUri);
    }
    if(!gds_identity_roles(s)) {
        /* a certificate that neither the users file nor a rule names */
        if(s != old)
            session_free(s);
        *sessionContext = old;
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    }
    if(s != old)
        session_free(old); /* re-activation with a new identity */
    if(sessionId)
        live_set(sessionId, s);
    return UA_STATUSCODE_GOOD;
}

/* The sign-in limit (gds_lockout.c) around activate_token, for UserName and
 * X.509 tokens. A login_cb that is out of memory arrives here as
 * Bad_UserAccessDenied and counts, though nothing was judged: accepted, it
 * takes a process without memory, and the count ends after five minutes.
 * Anonymous is how a locked-out application still renews its
 * certificate. What open62541 refuses itself never comes here
 * (on_service). */
static UA_StatusCode activate(UA_Server *server, UA_AccessControl *ac,
                              const UA_EndpointDescription *ep, const UA_ByteString *cert,
                              const UA_NodeId *sessionId, const UA_ExtensionObject *token,
                              void **sessionContext) {
    gds_server *s = UA_Server_getConfig(server)->context;
    s->signinAsked = true;
    const UA_DataType *type =
        token->encoding >= UA_EXTENSIONOBJECT_DECODED ? token->content.decoded.type : NULL;
    gds_id_kind kind;
    const UA_ByteString *id;
    if(type == &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN]) {
        kind = GDS_ID_USERNAME;
        id = &((const UA_UserNameIdentityToken *)token->content.decoded.data)->userName;
    } else if(type == &UA_TYPES[UA_TYPES_X509IDENTITYTOKEN]) {
        kind = GDS_ID_X509;
        id = &((const UA_X509IdentityToken *)token->content.decoded.data)->certificateData;
    } else {
        return activate_token(server, ac, ep, cert, sessionId, token, sessionContext);
    }
    if(gds_signin_refused(s, cert))
        return UA_STATUSCODE_BADUSERACCESSDENIED; /* as a wrong password */
    UA_StatusCode r = activate_token(server, ac, ep, cert, sessionId, token, sessionContext);
    if(r == UA_STATUSCODE_GOOD)
        gds_signin_succeeded(s, cert, kind, id);
    else if(r == UA_STATUSCODE_BADUSERACCESSDENIED || r == UA_STATUSCODE_BADIDENTITYTOKENREJECTED ||
            r == UA_STATUSCODE_BADIDENTITYTOKENINVALID)
        gds_signin_failed(s, cert, kind, id);
    return r;
}

/* ---- what open62541 refuses before it asks activate() ----
 * OPC 10000-4 §7.40.2.1 counts these failures too: a password that does not
 * decrypt, a user certificate token with a wrong signature and a user
 * certificate that the user trust list refuses. The library adds each to
 * securityRejectedSessionCount and tells nobody why, so an ActivateSession
 * that adds to it without asking activate() counts as one failure. That is
 * also so for a wrong client signature and for an attempt to change the user
 * of an activated Session (Bad_IdentityChangeNotSupported): a client that
 * keeps trying to change it is locked out after five tries in five minutes.
 * Both callbacks run on the server's thread. */

/* Runs before and after every request of every client: any but
 * ActivateSession costs one look-up in the payload and one comparison. It
 * also notes the SecureChannel of the ActivateSession in work, whose Endpoint
 * URL the Session gets (activate_token). */
static void on_service(UA_Server *server, UA_ApplicationNotificationType type,
                       const UA_KeyValueMap payload) {
    const UA_NodeId *service = UA_KeyValueMap_getScalar(
        &payload, UA_QUALIFIEDNAME(0, "service-type"), &UA_TYPES[UA_TYPES_NODEID]);
    if(!service ||
       !UA_NodeId_equal(service, &UA_TYPES[UA_TYPES_ACTIVATESESSIONREQUEST].typeId))
        return;
    gds_server *s = UA_Server_getConfig(server)->context;
    size_t rejections = UA_Server_getStatistics(server).ss.securityRejectedSessionCount;
    const UA_UInt32 *id = UA_KeyValueMap_getScalar(
        &payload, UA_QUALIFIEDNAME(0, "securechannel-id"), &UA_TYPES[UA_TYPES_UINT32]);
    if(type == UA_APPLICATIONNOTIFICATIONTYPE_SERVICE_BEGIN) {
        s->signinAsked = false;
        s->signinRejections = rejections;
        s->signinChannel = id ? *id : 0;
        return;
    }
    if(s->signinAsked || rejections == s->signinRejections)
        return;
    const UA_ByteString *cert = id ? gds_lockout_channel_cert(s->lockout, *id) : NULL;
    if(cert)
        gds_signin_failed(s, cert, GDS_ID_NONE, &UA_BYTESTRING_NULL);
}

static void on_channel(UA_Server *server, UA_ApplicationNotificationType type,
                       const UA_KeyValueMap payload) {
    gds_server *s = UA_Server_getConfig(server)->context;
    const UA_UInt32 *id = UA_KeyValueMap_getScalar(
        &payload, UA_QUALIFIEDNAME(0, "securechannel-id"), &UA_TYPES[UA_TYPES_UINT32]);
    if(!id)
        return;
    if(type == UA_APPLICATIONNOTIFICATIONTYPE_SECURECHANNEL_CLOSED) {
        gds_lockout_channel_closed(s->lockout, *id);
        return;
    }
    const UA_ByteString *cert = UA_KeyValueMap_getScalar(
        &payload, UA_QUALIFIEDNAME(0, "remote-certificate"), &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(type != UA_APPLICATIONNOTIFICATIONTYPE_SECURECHANNEL_OPENED || !cert)
        return;
    /* the Hello's EndpointUrl: what the client says it dialled; a path is
     * dropped, the GDS having one Endpoint for a host and port */
    const UA_String *hello = UA_KeyValueMap_getScalar(
        &payload, UA_QUALIFIEDNAME(0, "endpoint-url"), &UA_TYPES[UA_TYPES_STRING]);
    char url[GDS_ENDPOINT_URL_LEN];
    bool path = false;
    if(!hello || gds_endpoint_url(hello, url, sizeof(url), &path) != GDS_OK)
        url[0] = '\0';
    gds_lockout_channel_opened(s->lockout, *id, cert, url);
}

static void close_session(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                          void *sessionContext) {
    (void)server, (void)ac;
    if(sessionId)
        live_remove(sessionId);
    session_free(sessionContext);
}

/* ---- the address space is read-only to clients ----
 * The default plugin lets every session add and delete nodes and
 * references, and execute every method. OpenGDS clients change nothing but
 * through the GDS methods, which check their own rights. */

static UA_Boolean deny_add_node(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                                void *sctx, const UA_AddNodesItem *item) {
    (void)server, (void)ac, (void)sid, (void)sctx, (void)item;
    return false;
}
static UA_Boolean deny_add_ref(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                               void *sctx, const UA_AddReferencesItem *item) {
    (void)server, (void)ac, (void)sid, (void)sctx, (void)item;
    return false;
}
static UA_Boolean deny_del_node(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                                void *sctx, const UA_DeleteNodesItem *item) {
    (void)server, (void)ac, (void)sid, (void)sctx, (void)item;
    return false;
}
static UA_Boolean deny_del_ref(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                               void *sctx, const UA_DeleteReferencesItem *item) {
    (void)server, (void)ac, (void)sid, (void)sctx, (void)item;
    return false;
}
static UA_UInt32 no_rights(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                           void *sctx, const UA_NodeId *nodeId, void *nctx) {
    (void)server, (void)ac, (void)sid, (void)sctx, (void)nodeId, (void)nctx;
    return 0; /* no attribute writes */
}
char gds_approval_node;

/* The dialogs of waiting requests are for the Roles that receive their
 * events (the Roles the session has now); every other node is for all. */
static bool may_see(const void *sctx, const void *nctx) {
    return nctx != &gds_approval_node ||
           gds_session_has(sctx, GDS_ROLE_SECURITY_ADMIN | GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN);
}

/* Browse (with patch 0014 also of the references that lead to the node),
 * TranslateBrowsePathsToNodeIds and Read of every Attribute but Value and
 * RolePermissions. */
static UA_Boolean may_browse(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                             void *sctx, const UA_NodeId *nodeId, void *nctx) {
    (void)server, (void)ac, (void)sid, (void)nodeId;
    return may_see(sctx, nctx);
}

static UA_Byte read_only(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                         void *sctx, const UA_NodeId *nodeId, void *nctx) {
    (void)server, (void)ac, (void)sid;
    if(!may_see(sctx, nctx))
        return 0;
    /* OPC 10000-18 §4.4.1, §5.2.1: the Role configuration and the Users
     * Property are readable by administrators over an encrypted channel
     * only */
    if(gds_roles_is_secret(nodeId))
        return gds_roles_admin(sctx) ? UA_ACCESSLEVELMASK_READ : 0;
    return UA_ACCESSLEVELMASK_READ;
}

/* Namespace 0 methods every session may call. The ServerConfiguration
 * methods (the list of trusted user certificates, gds_own_config.c) are for
 * SecurityAdmin only; the rest of namespace 0 is not offered. Methods in
 * the GDS namespace check rights themselves. */
static bool ns0_method_open(UA_UInt32 id) {
    return id == UA_NS0ID_SERVER_GETMONITOREDITEMS || id == UA_NS0ID_SERVER_RESENDDATA ||
           id == UA_NS0ID_CONDITIONTYPE_CONDITIONREFRESH ||
           id == UA_NS0ID_CONDITIONTYPE_CONDITIONREFRESH2;
}

#define SC_TL(g, m) UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_##g##_TRUSTLIST_##m
static bool server_configuration_method(UA_UInt32 id) {
    static const UA_UInt32 ids[] = {
        UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST,
        UA_NS0ID_SERVERCONFIGURATION_APPLYCHANGES,
        SC_TL(DEFAULTUSERTOKENGROUP, OPEN),
        SC_TL(DEFAULTUSERTOKENGROUP, OPENWITHMASKS),
        SC_TL(DEFAULTUSERTOKENGROUP, READ),
        SC_TL(DEFAULTUSERTOKENGROUP, WRITE),
        SC_TL(DEFAULTUSERTOKENGROUP, CLOSE),
        SC_TL(DEFAULTUSERTOKENGROUP, CLOSEANDUPDATE),
        SC_TL(DEFAULTUSERTOKENGROUP, GETPOSITION),
        SC_TL(DEFAULTUSERTOKENGROUP, SETPOSITION),
        SC_TL(DEFAULTUSERTOKENGROUP, ADDCERTIFICATE),
        SC_TL(DEFAULTUSERTOKENGROUP, REMOVECERTIFICATE),
    };
    for(size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++)
        if(ids[i] == id)
            return true;
    return false;
}

bool gds_access_x509_users(void) {
    return x509Enabled;
}

bool gds_method_executable(const struct gds_server *s, const void *sessionContext,
                           const UA_NodeId *methodId) {
    /* OPC 10000-18 RoleType and UserManagement methods: they check the
     * caller themselves, so a refusal names its cause (Bad_UserAccessDenied,
     * Bad_SecurityModeInsufficient; ChangePassword is for every USERNAME
     * session, §5.2.8) */
    if(gds_roles_is_method(methodId))
        return true;
    /* reading a waiting request back (gds_approvals.c) */
    if(gds_approvals_is_read_method(methodId))
        return gds_session_has(sessionContext, GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN);
    int d = gds_embed_decide(s, sessionContext, methodId);
    if(d >= 0)
        return d == 1;
    if(methodId->identifierType != UA_NODEIDTYPE_NUMERIC)
        return false;
    UA_UInt32 id = methodId->identifier.numeric;
    if(ns0_method_open(id))
        return true;
    /* answering approval dialogs (gds_approvals.c) */
    if(id == UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND || id == UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2)
        return gds_session_has(sessionContext, GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN);
    return gds_session_has(sessionContext, GDS_ROLE_SECURITY_ADMIN) &&
           server_configuration_method(id);
}

/* The UserExecutable attribute: the rule is in gds_access.h. The first
 * part that knows the method answers. */
bool gds_method_user_executable(struct gds_server *s, const void *sessionContext,
                                const UA_NodeId *methodId) {
    int d = gds_roles_user_executable(sessionContext, methodId);
    if(d < 0)
        d = gds_own_user_executable(s, sessionContext, methodId);
    if(d < 0)
        d = gds_method_executable(s, sessionContext, methodId) ? 1 : 0;
    /* RolePermissions of an embedder's method node, as for a Call (issue #49) */
    return d == 1 && gds_node_call_allowed(s, sessionContext, methodId);
}

/* The attribute read. Not the Call gate (executable_on): that one stays
 * wide, so that the methods refuse with their own codes and audit it. */
static UA_Boolean executable(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                             void *sctx, const UA_NodeId *methodId, void *mctx) {
    (void)ac, (void)sid, (void)mctx;
    return gds_method_user_executable(UA_Server_getConfig(server)->context, sctx, methodId);
}
static UA_Boolean executable_on(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                                void *sctx, const UA_NodeId *methodId, void *mctx,
                                const UA_NodeId *objectId, void *octx) {
    (void)ac, (void)sid, (void)mctx, (void)octx;
    struct gds_server *s = UA_Server_getConfig(server)->context;
    /* Respond / Respond2 on a plugin dialog: its respondRoles (A19) */
    if(gds_dialog_is(s, objectId))
        return gds_dialog_may_call(s, sctx, objectId, methodId);
    /* Acknowledge on a plugin alarm: its ackRoles (gds_alarms.c, A16) */
    if(methodId->namespaceIndex == 0 && methodId->identifierType == UA_NODEIDTYPE_NUMERIC &&
       methodId->identifier.numeric == UA_NS0ID_ACKNOWLEDGEABLECONDITIONTYPE_ACKNOWLEDGE)
        return gds_alarm_may_ack(s, sctx, objectId);

    /* FileType / TrustListType methods on a plugin trust list (A18) */
    if(gds_ptl_is_list(s, objectId, NULL))
        return gds_ptl_is_list(s, objectId, methodId) && gds_ptl_may_call(s, sctx, objectId);
    /* RolePermissions of embedder nodes (issue #49): Call on the object
     * and on the method node */
    return gds_method_executable(s, sctx, methodId) && gds_node_call_allowed(s, sctx, objectId) &&
           gds_node_call_allowed(s, sctx, methodId);
}

/* ReceiveEvents (Part 3, 8.55): the events of a plugin alarm or dialog
 * with visibleTo Roles, and those about it (A19). */
static UA_Boolean receive_event(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sid,
                                void *sctx, const UA_NodeId *source, const UA_NodeId *instance) {
    (void)ac, (void)sid;
    return gds_cond_may_receive(UA_Server_getConfig(server)->context, sctx, source, instance);
}

/* The library numbers the nodes it creates below a new one from 50000 up:
 * a session could try them all, and Bad_UserAccessDenied would tell that
 * requests wait. Below a node with a GUID NodeId in namespace 1 (a waiting
 * request's dialog, and an embedder's own with such a NodeId just so) the
 * NodeIds are random GUIDs too. */
static UA_StatusCode child_node_id(UA_Server *server, const UA_NodeId *sid, void *sctx,
                                   const UA_NodeId *source, const UA_NodeId *parent,
                                   const UA_NodeId *refType, UA_NodeId *target) {
    (void)server, (void)sid, (void)sctx, (void)source, (void)refType;
    if(parent->namespaceIndex != 1 || parent->identifierType != UA_NODEIDTYPE_GUID)
        return UA_STATUSCODE_GOOD;
    UA_Guid g;
    if(gds_guid_random(&g) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    *target = UA_NODEID_GUID(1, g);
    return UA_STATUSCODE_GOOD;
}
/* config points to it; the library neither changes nor frees it */
static UA_GlobalNodeLifecycle nodeLifecycle = {.generateChildNodeId = child_node_id};

void gds_access_uninstall(void) {
    live_clear();
    gds_roles_reset();
    x509Enabled = false;
    embed_roles_clear();
    installedUsers = NULL;
    X509_free(gdsCa);
    gdsCa = NULL;
}

gds_status gds_access_install(UA_ServerConfig *config, const gds_users *users,
                              const gds_buf *caCertDer, bool x509Users) {
    gds_access_uninstall();
    const unsigned char *cp = caCertDer->data;
    gdsCa = caCertDer->len ? d2i_X509(NULL, &cp, (long)caCertDer->len) : NULL;
    if(!gdsCa)
        return GDS_EINVAL;
    /* The default plugin adds the user name policy only with a login list;
     * the entry is never compared because the callback decides. */
    uint8_t rnd[32];
    if(RAND_bytes(rnd, sizeof(rnd)) != 1)
        return GDS_ECRYPTO;
    UA_UsernamePasswordLogin placeholder = {UA_STRING("\x01"), {sizeof(rnd), rnd}};
    if(config->accessControl.clear)
        config->accessControl.clear(&config->accessControl);
    /* user name tokens are encrypted with the channel's policy */
    UA_StatusCode r = UA_AccessControl_defaultWithLoginCallback(
        config, true, NULL, 1, &placeholder, login_cb, (void *)(uintptr_t)users);
    OPENSSL_cleanse(rnd, sizeof(rnd));
    if(r != UA_STATUSCODE_GOOD)
        return GDS_ENOMEM;
    installedUsers = users;
    defaultActivate = config->accessControl.activateSession;
    config->accessControl.activateSession = activate;
    config->serviceNotificationCallback = on_service;
    config->secureChannelNotificationCallback = on_channel;
    config->accessControl.closeSession = close_session;
    config->accessControl.allowAddNode = deny_add_node;
    config->accessControl.allowAddReference = deny_add_ref;
    config->accessControl.allowDeleteNode = deny_del_node;
    config->accessControl.allowDeleteReference = deny_del_ref;
    config->accessControl.getUserRightsMask = no_rights;
    config->accessControl.getUserAccessLevel = read_only;
    config->accessControl.allowBrowseNode = may_browse;
    config->accessControl.getUserExecutable = executable;
    config->accessControl.getUserExecutableOnObject = executable_on;
    config->accessControl.allowReceiveEvent = receive_event; /* patch 0006 */
    config->nodeLifecycle = &nodeLifecycle;
    /* X.509 user tokens only with a user certificate trust list */
    x509Enabled = x509Users;
    UA_AccessControl *ac = &config->accessControl;
    size_t k = 0;
    for(size_t i = 0; i < ac->userTokenPoliciesSize; i++) {
        if(!x509Users && ac->userTokenPolicies[i].tokenType == UA_USERTOKENTYPE_CERTIFICATE) {
            UA_UserTokenPolicy_clear(&ac->userTokenPolicies[i]);
            continue;
        }
        ac->userTokenPolicies[k++] = ac->userTokenPolicies[i];
    }
    ac->userTokenPoliciesSize = k;
    return GDS_OK;
}
