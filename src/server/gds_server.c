/* OpenGDS - the GDS server object: open62541 configuration, the method
 * wiring, the signing worker and the node role / ServiceLevel slot.
 *
 * Channel security (docs/architecture.md, "Transport"):
 *   - sessions only over SignAndEncrypt with Basic256Sha256,
 *     Aes128_Sha256_RsaOaep or Aes256_Sha256_RsaPss;
 *   - SecurityPolicy None for discovery only (FindServers, GetEndpoints);
 *   - any client certificate opens a channel, because applications come
 *     to the GDS for their first certificate. Rights come from the user
 *     token or from a certificate the GDS CA issued (gds_access.c).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/server_config_default.h>

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gds_internal.h"
#include "common/der_first.h"
#include "common/monotonic.h"
#include "common/no_prompt.h"
#include "common/ua_limits.h"
#include "common/banned.h"

#define URL_MAX 600

UA_Server *gds_server_ua(gds_server *s) {
    return s ? s->ua : NULL;
}

/* ---- node role and ServiceLevel (issue #14) ---- */

static bool level_ok(gds_node_role role, UA_Byte level, UA_DateTime ert) {
    if(ert != 0 && level != GDS_SERVICE_LEVEL_MAINTENANCE)
        return false;
    switch(role) {
    case GDS_NODE_STANDALONE:
    case GDS_NODE_PRIMARY:
        return true;
    case GDS_NODE_STANDBY:
        return level < GDS_SERVICE_LEVEL_HEALTHY_MIN;
    default:
        return false;
    }
}

gds_status gds_server_set_role(gds_server *s, gds_node_role role, UA_Byte level,
                               UA_DateTime estimatedReturnTime) {
    if(!s || !level_ok(role, level, estimatedReturnTime))
        return GDS_EINVAL;
    pthread_mutex_lock(&s->roleLock);
    bool changed = s->role != role;
    s->role = role;
    s->serviceLevel = level;
    s->estimatedReturnTime = estimatedReturnTime;
    pthread_mutex_unlock(&s->roleLock);
    if(changed) { /* a STANDBY shows no approvals; a new PRIMARY shows the store's */
        gds_approvals_role_changed(s);
        gds_roles_reload(s); /* the rules and users a new PRIMARY's store holds */
        gds_trustlists_clean_soon(s); /* what the last PRIMARY may not have finished */
    }
    return GDS_OK;
}

gds_status gds_server_set_service_level(gds_server *s, UA_Byte level,
                                        UA_DateTime estimatedReturnTime) {
    if(!s)
        return GDS_EINVAL;
    pthread_mutex_lock(&s->roleLock);
    gds_status r = GDS_EINVAL;
    if(level_ok(s->role, level, estimatedReturnTime)) {
        s->serviceLevel = level;
        s->estimatedReturnTime = estimatedReturnTime;
        r = GDS_OK;
    }
    pthread_mutex_unlock(&s->roleLock);
    return r;
}

gds_node_role gds_server_role(gds_server *s) {
    pthread_mutex_lock(&s->roleLock);
    gds_node_role r = s->role;
    pthread_mutex_unlock(&s->roleLock);
    return r;
}

static UA_StatusCode read_role_value(UA_Server *server, const UA_NodeId *sessionId,
                                     void *sessionContext, const UA_NodeId *nodeId,
                                     void *nodeContext, UA_Boolean includeSourceTimeStamp,
                                     const UA_NumericRange *range, UA_DataValue *value) {
    (void)server, (void)sessionId, (void)sessionContext;
    gds_server *s = nodeContext;
    if(range) {
        value->hasStatus = true;
        value->status = UA_STATUSCODE_BADINDEXRANGEINVALID;
        return UA_STATUSCODE_GOOD;
    }
    pthread_mutex_lock(&s->roleLock);
    UA_Byte level = s->serviceLevel;
    UA_DateTime ert = s->estimatedReturnTime;
    pthread_mutex_unlock(&s->roleLock);
    UA_StatusCode r;
    if(nodeId->identifier.numeric == UA_NS0ID_SERVER_SERVICELEVEL)
        r = UA_Variant_setScalarCopy(&value->value, &level, &UA_TYPES[UA_TYPES_BYTE]);
    else
        r = UA_Variant_setScalarCopy(&value->value, &ert, &UA_TYPES[UA_TYPES_DATETIME]);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    value->hasValue = true;
    if(includeSourceTimeStamp) {
        value->sourceTimestamp = UA_DateTime_now();
        value->hasSourceTimestamp = true;
    }
    return UA_STATUSCODE_GOOD;
}

/* open62541 reports a constant 255 and removes the optional
 * EstimatedReturnTime; both now read the role slot. */
static UA_StatusCode install_role_nodes(gds_server *s) {
    UA_CallbackValueSource src = {read_role_value, NULL};
    UA_NodeId level = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVICELEVEL);
    UA_StatusCode r = UA_Server_setNodeContext(s->ua, level, s);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setVariableNode_callbackValueSource(s->ua, level, src);
    if(r != UA_STATUSCODE_GOOD)
        return r;

    UA_NodeId ert = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_ESTIMATEDRETURNTIME);
    UA_VariableAttributes a = UA_VariableAttributes_default;
    a.displayName = UA_LOCALIZEDTEXT("", "EstimatedReturnTime");
    a.dataType = UA_TYPES[UA_TYPES_DATETIME].typeId;
    a.valueRank = UA_VALUERANK_SCALAR;
    a.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_DateTime zero = 0;
    UA_Variant_setScalar(&a.value, &zero, &UA_TYPES[UA_TYPES_DATETIME]);
    r = UA_Server_addVariableNode(s->ua, ert, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER),
                                  UA_NODEID_NUMERIC(0, UA_NS0ID_HASPROPERTY),
                                  UA_QUALIFIEDNAME(0, "EstimatedReturnTime"),
                                  UA_NODEID_NUMERIC(0, UA_NS0ID_PROPERTYTYPE), a, NULL, NULL);
    if(r == UA_STATUSCODE_BADNODEIDEXISTS)
        r = UA_STATUSCODE_GOOD; /* a future open62541 keeps the node */
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setNodeContext(s->ua, ert, s);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setVariableNode_callbackValueSource(s->ua, ert, src);
    return r;
}

/* ---- configuration ---- */

static UA_StatusCode set_string(UA_String *dst, const char *v) {
    UA_String_clear(dst);
    *dst = UA_String_fromChars(v);
    return dst->length || !*v ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADOUTOFMEMORY;
}

static UA_StatusCode set_description(UA_ServerConfig *c, const gds_server_config *cfg) {
    UA_ApplicationDescription *d = &c->applicationDescription;
    d->applicationType = UA_APPLICATIONTYPE_DISCOVERYSERVER;
    UA_StatusCode r = set_string(&d->applicationUri, cfg->applicationUri);
    r |= set_string(&d->productUri, cfg->productUri);
    r |= set_string(&c->buildInfo.productUri, cfg->productUri);
    UA_LocalizedText_clear(&d->applicationName);
    d->applicationName = UA_LOCALIZEDTEXT_ALLOC("", cfg->applicationName);
    if(!d->applicationName.text.length)
        r |= UA_STATUSCODE_BADOUTOFMEMORY;
    return r;
}

static UA_StatusCode set_listen_url(UA_ServerConfig *c, const gds_server_config *cfg) {
    const char *host = cfg->loopbackOnly ? "127.0.0.1" : cfg->hostname;
    if(!host)
        return UA_STATUSCODE_GOOD; /* opc.tcp://:<port>, all interfaces */
    char url[URL_MAX];
    const bool six = strchr(host, ':') && host[0] != '['; /* an IPv6 literal: in brackets */
    int n = snprintf(url, sizeof(url), "opc.tcp://%s%s%s:%u", six ? "[" : "", host, six ? "]" : "",
                     (unsigned)cfg->port);
    if(n < 0 || (size_t)n >= sizeof(url))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_Array_delete(c->serverUrls, c->serverUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
    c->serverUrls = UA_String_new();
    c->serverUrlsSize = 0;
    if(!c->serverUrls)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    c->serverUrlsSize = 1;
    return set_string(&c->serverUrls[0], url);
}

typedef UA_StatusCode (*add_policy_fn)(UA_ServerConfig *, const UA_ByteString *,
                                       const UA_ByteString *);

static UA_StatusCode find_servers_peers(UA_Server *server, void *context,
                                        UA_ApplicationDescription **out, size_t *n);

/* The mDNS announce (disc_mdns.h); not with loopbackOnly: nothing on the
 * subnet could reach 127.0.0.1. */
static UA_StatusCode configure_mdns(UA_ServerConfig *c, const gds_server_config *cfg) {
    gds_status st = cfg->loopbackOnly
                        ? GDS_EINVAL
                        : gds_disc_mdns_configure(c, &cfg->mdns, cfg->applicationName);
    if(st == GDS_OK)
        return UA_STATUSCODE_GOOD;
    fprintf(stderr, "opengds: mDNS announce: %s%s\n", gds_status_name(st),
            st == GDS_EUNSUPPORTED ? " (built without OPENGDS_WITH_MDNS)"
            : cfg->loopbackOnly    ? " (not with loopback_only)"
                                   : "");
    return UA_STATUSCODE_BADCONFIGURATIONERROR;
}

/* ---- the own certificate and its CA certificates (OPC 10000-6 §6.7.2.3) ---- */

/* The certificate that d is, whole; NULL otherwise */
static X509 *own_parse(const unsigned char *d, size_t len) {
    const unsigned char *p = d;
    X509 *x = len && len <= GDS_MAX_CERT_SIZE ? d2i_X509(NULL, &p, (long)len) : NULL;
    if(x && p == d + len)
        return x;
    X509_free(x);
    return NULL;
}

gds_status gds_own_split(const gds_buf *ownCert, gds_buf *leaf, gds_buf *extra) {
    const size_t n = gds_der_first_len(ownCert->data, ownCert->len);
    X509 *x = n ? own_parse(ownCert->data, n) : NULL;
    if(!x)
        return GDS_EINVAL;
    X509_free(x);
    *leaf = (gds_buf){ownCert->data, n};
    *extra = (gds_buf){ownCert->data + n, ownCert->len - n};
    return GDS_OK;
}

typedef struct {
    X509 *x;
    gds_buf der; /* borrowed */
    bool taken;
} own_ca;

/* A CA that issued x and signed it (RFC 5280 §6.1) */
static bool own_issued(X509 *ca, X509 *x) {
    EVP_PKEY *k = X509_get0_pubkey(ca);
    return k && X509_check_ca(ca) != 0 && X509_check_issued(ca, x) == X509_V_OK &&
           X509_verify(x, k) == 1;
}

static own_ca *own_find(own_ca *l, size_t n, X509 *x) {
    for(size_t i = 0; i < n; i++)
        if(!l[i].taken && own_issued(l[i].x, x))
            return &l[i];
    return NULL;
}

/* The certificates of extra, one after the other */
static gds_status own_extra(const gds_buf *extra, own_ca *l, size_t cap, size_t *n) {
    size_t off = 0;
    while(off < extra->len) {
        const size_t len = gds_der_first_len(extra->data + off, extra->len - off);
        X509 *x = len && *n < cap ? own_parse(extra->data + off, len) : NULL;
        if(!x)
            return GDS_EINVAL;
        l[(*n)++] = (own_ca){x, {extra->data + off, len}, false};
        off += len;
    }
    return GDS_OK;
}

/* Appends the path while it fits after a certificate of leafLen bytes */
static gds_status own_append(own_ca *const *path, size_t n, size_t leafLen, gds_buf *out,
                             bool *complete) {
    for(size_t i = 0; i < n; i++) {
        const gds_buf *d = &path[i]->der;
        if(leafLen > GDS_MAX_SENT_CHAIN_BYTES ||
           d->len > GDS_MAX_SENT_CHAIN_BYTES - leafLen - out->len) {
            *complete = false; /* the last whole certificate that can be added */
            return GDS_OK;
        }
        gds_status st = gds_buf_append(out, d->data, d->len, GDS_MAX_SENT_CHAIN_BYTES);
        if(st != GDS_OK)
            return st;
    }
    return GDS_OK;
}

gds_status gds_own_issuers(const gds_buf *leaf, const gds_buf *extra, const gds_buf *cas,
                           size_t nCas, gds_buf *out, bool *complete) {
    *out = (gds_buf){0};
    *complete = false;
    own_ca given[GDS_MAX_CHAIN_LEN - 1], known[GDS_CA_ISSUERS];
    size_t nGiven = 0, nKnown = 0, n = 0;
    own_ca *path[GDS_MAX_CHAIN_LEN - 1];
    X509 *own = own_parse(leaf->data, leaf->len);
    gds_status st = own ? own_extra(extra, given, GDS_ARRAY_SIZE(given), &nGiven) : GDS_EINVAL;
    for(size_t i = 0; st == GDS_OK && i < nCas && nKnown < GDS_ARRAY_SIZE(known); i++) {
        X509 *x = own_parse(cas[i].data, cas[i].len);
        if(x)
            known[nKnown++] = (own_ca){x, cas[i], false};
    }
    X509 *cur = own;
    while(st == GDS_OK) {
        if(X509_self_signed(cur, 1) == 1) {
            *complete = true;
            break;
        }
        if(n == GDS_ARRAY_SIZE(path))
            break;
        own_ca *next = own_find(given, nGiven, cur);
        if(!next)
            next = own_find(known, nKnown, cur);
        if(!next)
            break;
        next->taken = true;
        path[n++] = next;
        cur = next->x;
    }
    for(size_t i = 0; st == GDS_OK && i < nGiven; i++)
        if(!given[i].taken)
            st = GDS_EINVAL; /* not above the leaf */
    if(st == GDS_OK)
        st = own_append(path, n, leaf->len, out, complete);
    for(size_t i = 0; i < nGiven; i++)
        X509_free(given[i].x);
    for(size_t i = 0; i < nKnown; i++)
        X509_free(known[i].x);
    X509_free(own);
    ERR_clear_error(); /* certificates that did not verify */
    if(st != GDS_OK)
        gds_buf_free(out);
    return st;
}

/* Gives every policy that opens encrypted channels the CA certificates of its
 * certificate; extra is what followed leaf in the configuration */
static UA_StatusCode set_issuers(UA_ServerConfig *c, const gds_buf *leaf, const gds_buf *extra,
                                 const gds_server *s) {
    for(size_t i = 0; i < c->securityPoliciesSize; i++) {
        UA_SecurityPolicy *p = &c->securityPolicies[i];
        if(UA_String_equal(&p->policyUri, &UA_SECURITY_POLICY_NONE_URI))
            continue;
        const gds_buf own = {p->localCertificate.data, p->localCertificate.length};
        const bool isLeaf = own.len == leaf->len && memcmp(own.data, leaf->data, own.len) == 0;
        const gds_buf none = {0};
        gds_buf issuers = {0};
        bool complete = false;
        gds_status st = gds_own_issuers(&own, isLeaf ? extra : &none, s->issuerCert,
                                        GDS_CA_ISSUERS, &issuers, &complete);
        if(st == GDS_EINVAL) {
            fprintf(stderr, "opengds: own certificate: the certificates after the first are not "
                            "its CA chain\n");
            return UA_STATUSCODE_BADINVALIDARGUMENT;
        }
        if(st != GDS_OK)
            return UA_STATUSCODE_BADOUTOFMEMORY;
        if(!complete) {
            const UA_Byte *name = (const UA_Byte *)memchr(p->policyUri.data, '#',
                                                          p->policyUri.length);
            const size_t skip = name ? (size_t)(name - p->policyUri.data) + 1 : 0;
            fprintf(stderr, "opengds: own certificate (%.*s): its CA chain is not complete; "
                            "clients need the missing CA certificate in their trust list\n",
                    (int)(p->policyUri.length - skip), (const char *)p->policyUri.data + skip);
        }
        const UA_ByteString view = {issuers.len, issuers.data};
        UA_StatusCode r = issuers.len
                              ? UA_ByteString_copy(&view, &p->localCertificateIssuers)
                              : UA_STATUSCODE_GOOD;
        gds_buf_free(&issuers);
        if(r != UA_STATUSCODE_GOOD)
            return r;
    }
    return UA_STATUSCODE_GOOD;
}

_Static_assert((size_t)GDS_MSG_MAX_SIZE / 5 * 4 == GDS_MAX_PAGE_BYTES, "gds_page_bytes");
/* what stands around the events of a Publish answer fits into 64 KiB */
_Static_assert((GDS_MAX_AUDIT_BODY + 1024) * GDS_MAX_NOTIFICATIONS <= GDS_MSG_MAX_SIZE - 65536,
               "a Publish answer of the largest events");

size_t gds_page_bytes(const gds_server *s) {
    const UA_UInt32 max = UA_Server_getConfig(s->ua)->tcpMaxMsgSize;
    const size_t page = (size_t)max / 5 * 4;
    return max == 0 || page > GDS_MAX_PAGE_BYTES ? GDS_MAX_PAGE_BYTES : page;
}

static UA_StatusCode configure(UA_ServerConfig *c, const gds_server_config *cfg,
                               const gds_buf *leaf, const gds_buf *extra,
                               const gds_buf *caCert, gds_server *s) {
    UA_StatusCode r = UA_ServerConfig_setBasics_withPort(c, cfg->port);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* open62541's default is 100 of each (docs/perf.md finding 1) */
    c->maxSessions = (UA_UInt16)(cfg->maxSessions ? cfg->maxSessions : GDS_DEFAULT_SESSIONS);
    c->maxSecureChannels = (UA_UInt16)(c->maxSessions + c->maxSessions / 10);
    gds_ua_limits_server(c);
    c->maxNotificationsPerPublish = GDS_MAX_NOTIFICATIONS;
    gds_embed_configure(c, s);
    /* Accept-all at channel level (see the file comment); user
     * certificates only with a DefaultUserTokenGroup trust list. */
    if(c->secureChannelPKI.clear)
        c->secureChannelPKI.clear(&c->secureChannelPKI);
    gds_own_accept_all(&c->secureChannelPKI);
    if(c->sessionPKI.clear)
        c->sessionPKI.clear(&c->sessionPKI);
    if(cfg->userPkiDir) {
        /* user certificates: the DefaultUserTokenGroup trust list */
        UA_NodeId group =
            UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP);
        r = UA_CertificateGroup_Filestore(&c->sessionPKI, &group,
                                          UA_STRING((char *)(uintptr_t)cfg->userPkiDir),
                                          c->logging, NULL);
        if(r != UA_STATUSCODE_GOOD)
            return r;
    } else {
        gds_own_accept_all(&c->sessionPKI);
    }

    UA_ByteString cert = {leaf->len, leaf->data};
    UA_ByteString key = {cfg->ownKey.len, cfg->ownKey.data};
    static const add_policy_fn secure[] = {
        UA_ServerConfig_addSecurityPolicyBasic256Sha256,
        UA_ServerConfig_addSecurityPolicyAes128Sha256RsaOaep,
        UA_ServerConfig_addSecurityPolicyAes256Sha256RsaPss,
    };
    _Static_assert(GDS_ARRAY_SIZE(secure) == GDS_SECURE_POLICIES, "gds_set_cert.c");
    for(size_t i = 0; i < GDS_ARRAY_SIZE(secure) && r == UA_STATUSCODE_GOOD; i++)
        r = secure[i](c, &cert, &key);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* Before None is added: the user token policies are made for the
     * secure policies only, so no password ever travels over None. */
    if(gds_access_install(c, cfg->users, caCert, cfg->userPkiDir != NULL) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    r = UA_ServerConfig_addSecurityPolicyNone(c, &cert);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    r = set_issuers(c, leaf, extra, s);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    c->securityPolicyNoneDiscoveryOnly = true;
    c->allowNonePolicyPassword = false;
    c->findServersPeers = find_servers_peers;
    c->findServersPeersContext = s;
    for(size_t i = 0; i < c->securityPoliciesSize && r == UA_STATUSCODE_GOOD; i++) {
        const UA_SecurityPolicy *p = &c->securityPolicies[i];
        bool none = UA_String_equal(&p->policyUri, &UA_SECURITY_POLICY_NONE_URI);
        r = UA_ServerConfig_addEndpoint(c, p->policyUri,
                                        none ? UA_MESSAGESECURITYMODE_NONE
                                             : UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
    }
    if(r == UA_STATUSCODE_GOOD)
        r = set_description(c, cfg);
    if(r == UA_STATUSCODE_GOOD)
        r = set_listen_url(c, cfg);
    if(r == UA_STATUSCODE_GOOD && cfg->mdns.enabled)
        r = configure_mdns(c, cfg);
    return r;
}

/* ---- FindServers peers (UASM ask A15) ---- */

/* open62541 calls this under its service mutex (patch 0005). */
static UA_StatusCode find_servers_peers(UA_Server *server, void *context,
                                        UA_ApplicationDescription **out, size_t *n) {
    (void)server;
    gds_server *s = context;
    pthread_mutex_lock(&s->peerLock);
    UA_StatusCode r = UA_Array_copy(s->peers, s->nPeers, (void **)out,
                                    &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
    *n = r == UA_STATUSCODE_GOOD ? s->nPeers : 0;
    pthread_mutex_unlock(&s->peerLock);
    return r;
}

static bool peer_ok(const UA_ApplicationDescription *p, const UA_String *self) {
    if(p->applicationUri.length == 0 || p->applicationUri.length > GDS_MAX_APPLICATION_URI ||
       UA_String_equal(&p->applicationUri, self) || p->discoveryUrlsSize == 0 ||
       p->discoveryUrlsSize > GDS_MAX_ARRAY_FIELD)
        return false;
    if(p->applicationType != UA_APPLICATIONTYPE_SERVER &&
       p->applicationType != UA_APPLICATIONTYPE_CLIENTANDSERVER &&
       p->applicationType != UA_APPLICATIONTYPE_DISCOVERYSERVER)
        return false;
    for(size_t i = 0; i < p->discoveryUrlsSize; i++)
        if(p->discoveryUrls[i].length == 0)
            return false;
    return true;
}

gds_status gds_server_set_peer_servers(gds_server *s, const UA_ApplicationDescription *peers,
                                       size_t n) {
    if(!s || (n && !peers))
        return GDS_EINVAL;
    if(n > GDS_MAX_PEER_SERVERS)
        return GDS_ETOOBIG;
    const UA_String *self = &UA_Server_getConfig(s->ua)->applicationDescription.applicationUri;
    for(size_t i = 0; i < n; i++) {
        if(!peer_ok(&peers[i], self))
            return GDS_EINVAL;
        for(size_t j = 0; j < i; j++)
            if(UA_String_equal(&peers[i].applicationUri, &peers[j].applicationUri))
                return GDS_EINVAL;
    }
    UA_ApplicationDescription *copy = NULL;
    if(n && UA_Array_copy(peers, n, (void **)&copy, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]) !=
                UA_STATUSCODE_GOOD)
        return GDS_ENOMEM;
    pthread_mutex_lock(&s->peerLock);
    UA_ApplicationDescription *old = s->peers;
    size_t oldN = s->nPeers;
    s->peers = copy;
    s->nPeers = n;
    pthread_mutex_unlock(&s->peerLock);
    UA_Array_delete(old, oldN, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
    return GDS_OK;
}

/* ---- lifecycle ---- */

static bool config_ok(const gds_server_config *cfg) {
    return cfg && cfg->maxSessions <= GDS_MAX_SESSIONS &&
           cfg->renewBeforeDays <= GDS_MAX_RENEW_BEFORE_DAYS && cfg->applicationUri &&
           cfg->productUri && cfg->applicationName &&
           cfg->ownCert.len && cfg->ownKey.len && cfg->store && cfg->ca && cfg->users &&
           cfg->approval >= GDS_APPROVE_ALL && cfg->approval <= GDS_APPROVE_MANUAL;
}

/* Server.Auditing (OPC 10000-5 §6.3.1, "currently generating audit
 * events"): TRUE with a store that keeps the audit log, which every audit
 * event goes through first. open62541's own source answers FALSE. */
static UA_StatusCode read_auditing(UA_Server *server, const UA_NodeId *sessionId,
                                   void *sessionContext, const UA_NodeId *nodeId,
                                   void *nodeContext, UA_Boolean includeSourceTimeStamp,
                                   const UA_NumericRange *range, UA_DataValue *value) {
    (void)server, (void)sessionId, (void)sessionContext, (void)nodeId;
    const gds_server *s = nodeContext;
    if(range) {
        value->hasStatus = true;
        value->status = UA_STATUSCODE_BADINDEXRANGEINVALID;
        return UA_STATUSCODE_GOOD;
    }
    UA_Boolean on = s && gds_store_has_audit(s->store);
    UA_StatusCode r = UA_Variant_setScalarCopy(&value->value, &on, &UA_TYPES[UA_TYPES_BOOLEAN]);
    value->hasValue = r == UA_STATUSCODE_GOOD;
    if(includeSourceTimeStamp) {
        value->hasSourceTimestamp = true;
        value->sourceTimestamp = UA_DateTime_now();
    }
    return r;
}

static UA_StatusCode install_auditing(gds_server *s) {
    UA_NodeId n = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_AUDITING);
    UA_CallbackValueSource src = {read_auditing, NULL};
    UA_StatusCode r = UA_Server_setNodeContext(s->ua, n, s);
    return r == UA_STATUSCODE_GOOD ? UA_Server_setVariableNode_callbackValueSource(s->ua, n, src)
                                   : r;
}

static void lockout_tick(UA_Server *ua, void *data) {
    (void)ua;
    (void)gds_lockout_limiting(((gds_server *)data)->lockout);
}

static gds_status install(gds_server *s, const gds_authz_config *authz,
                          const gds_buf *ownCert, const gds_users *users) {
    size_t ns = 0;
    UA_String uri = UA_STRING(GDS_NS_URI);
    if(UA_Server_getNamespaceByName(s->ua, uri, &ns) != UA_STATUSCODE_GOOD || ns > UA_UINT16_MAX) {
        fprintf(stderr, "opengds: the GDS information model is not loaded\n");
        return GDS_ENOTFOUND;
    }
    s->ns = (UA_UInt16)ns;
    UA_StatusCode r = gds_directory_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_certmgr_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_revoke_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_trustlist_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_own_config_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_keycred_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = install_role_nodes(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_approvals_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_alarms_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = install_auditing(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_history_install(s);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_authz_install(s, authz, ownCert);
    if(r == UA_STATUSCODE_GOOD) /* so the log says when a limit has ended */
        r = UA_Server_addRepeatedCallback(s->ua, lockout_tick, s, 1000.0, NULL);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_roles_install(s, users);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: installing the GDS methods failed: %s\n", UA_StatusCode_name(r));
        return GDS_ENOTFOUND;
    }
    return GDS_OK;
}

gds_status gds_threads_start(gds_server *s) {
    if(!s->workerStarted) {
        gds_status st = gds_worker_start(s);
        if(st != GDS_OK)
            return st;
        gds_worker_kick(s); /* what waits in the store is signed at once */
    }
    pthread_mutex_lock(&s->plugLock);
    s->threadsUp = true;
    bool wanted = s->plugWanted;
    pthread_mutex_unlock(&s->plugLock);
    return wanted ? gds_embed_pool_start(s) : GDS_OK;
}

static void say_no_threads(gds_status st) {
    fprintf(stderr, "opengds: the server's threads could not be started: %s",
            gds_status_name(st));
}

/* For a program that turns the loop itself: once with its first turn, and
 * every second after that until it has worked. */
static void threads_tick(UA_Server *ua, void *data) {
    gds_server *s = data;
    if(__atomic_load_n(&s->stopping, __ATOMIC_ACQUIRE))
        return;
    gds_status st = gds_threads_start(s);
    if(st == GDS_OK) {
        UA_Server_removeCallback(ua, s->threadsRetry);
    } else {
        say_no_threads(st);
        fprintf(stderr, "; trying again\n");
    }
}

gds_status gds_server_new(const gds_server_config *cfg, gds_server **out) {
    gds_no_prompt();
    *out = NULL;
    if(!config_ok(cfg))
        return GDS_EINVAL;
    gds_server *s = calloc(1, sizeof(*s));
    if(!s)
        return GDS_ENOMEM;
    pthread_mutex_init(&s->storeLock, NULL);
    pthread_mutex_init(&s->workLock, NULL);
    pthread_mutex_init(&s->roleLock, NULL);
    pthread_mutex_init(&s->plugLock, NULL);
    pthread_mutex_init(&s->bindLock, NULL);
    pthread_mutex_init(&s->alarmLock, NULL);
    pthread_mutex_init(&s->visLock, NULL);
    pthread_mutex_init(&s->dialogLock, NULL);
    pthread_mutex_init(&s->holdLock, NULL);
    pthread_mutex_init(&s->peerLock, NULL);
    pthread_mutex_init(&s->certLock, NULL);
    pthread_mutex_init(&s->kpLock, NULL);
    pthread_mutex_init(&s->crlLock, NULL);
    pthread_mutex_init(&s->tlLock, NULL);
    pthread_cond_init(&s->plugCond, NULL);
    s->lockout = gds_lockout_new();
    s->refused = gds_refused_new();
    if(!s->lockout || !s->refused || gds_cond_init_monotonic(&s->workCond) != GDS_OK) {
        gds_server_delete(s);
        return GDS_ENOMEM;
    }
    s->store = cfg->store;
    s->ca = cfg->ca;
    s->approval = cfg->approval;
    s->renewBeforeDays =
        cfg->renewBeforeDays ? cfg->renewBeforeDays : GDS_DEFAULT_RENEW_BEFORE_DAYS;
    s->passwordMinLength = cfg->passwordMinLength;
    s->singleAdmin = cfg->singleAdmin;
    s->counterReset = UA_DateTime_now();
    s->role = GDS_NODE_STANDALONE;
    s->serviceLevel = 255;
    s->crlGen = 1;

    gds_status st = gds_keycred_copy(s, cfg->keyCredServices, cfg->keyCredServicesSize);
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: KeyCredentialServices: %s\n", gds_status_name(st));
        gds_server_delete(s);
        return st;
    }
    st = gds_ca_get_ca_cert(s->ca, &s->caCert);
    for(unsigned i = 0; st == GDS_OK && i < GDS_CA_ISSUERS; i++) {
        st = gds_ca_get_issuer_cert(s->ca, (gds_ca_issuer)i, &s->issuerCert[i]);
        if(st == GDS_ENOTFOUND && i != GDS_CA_ISSUER_RSA)
            st = GDS_OK; /* a CA slot without this issuer: its types are not offered */
    }
    if(st != GDS_OK) {
        fprintf(stderr, "opengds: reading the CA certificate failed: %s\n", gds_status_name(st));
        gds_server_delete(s);
        return st;
    }
    gds_buf leaf, extra;
    if(gds_own_split(&cfg->ownCert, &leaf, &extra) != GDS_OK) {
        fprintf(stderr, "opengds: own certificate: not a DER certificate\n");
        gds_server_delete(s);
        return GDS_EINVAL;
    }
    UA_ServerConfig c;
    memset(&c, 0, sizeof(c));
    UA_StatusCode r = configure(&c, cfg, &leaf, &extra, &s->caCert, s);
    if(r == UA_STATUSCODE_GOOD) {
        s->ua = UA_Server_newWithConfig(&c); /* takes c, also on failure */
        if(!s->ua)
            r = UA_STATUSCODE_BADINTERNALERROR;
    } else {
        UA_ServerConfig_clear(&c);
    }
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: server configuration failed: %s\n", UA_StatusCode_name(r));
        gds_server_delete(s);
        return GDS_EINVAL;
    }
    st = install(s, cfg->authz, &leaf, cfg->users);
    if(st != GDS_OK) {
        gds_server_delete(s);
        return st;
    }
    /* no thread is made here: see gds_server.h */
    r = UA_Server_addRepeatedCallback(s->ua, threads_tick, s, 1000.0, &s->threadsRetry);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_addTimedCallback(s->ua, threads_tick, s, UA_DateTime_nowMonotonic(), NULL);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: server configuration failed: %s\n", UA_StatusCode_name(r));
        gds_server_delete(s);
        return GDS_ENOMEM;
    }
    gds_report_missing_cas(s);
    *out = s;
    return GDS_OK;
}

/* ---- embedder Roles (A10, issue #63) ---- */

/* OPC 10000-18 §4.2: the Server's Roles are the components of
 * ServerCapabilities/RoleSet. A Role node the embedder already loaded (a
 * NodeSet such as Opc.Ua.Onboarding) is linked there; otherwise a RoleType
 * object is created under it. */
static UA_StatusCode role_node(gds_server *s, const char *name, const UA_NodeId *id) {
    const UA_NodeId roleSet = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERCAPABILITIES_ROLESET);
    const UA_NodeId hasComponent = UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT);
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    UA_StatusCode r = UA_Server_readNodeClass(s->ua, *id, &nc);
    if(r == UA_STATUSCODE_GOOD) {
        if(nc != UA_NODECLASS_OBJECT)
            return UA_STATUSCODE_BADNODECLASSINVALID;
        UA_ExpandedNodeId target = UA_EXPANDEDNODEID_NULL;
        target.nodeId = *id;
        r = UA_Server_addReference(s->ua, roleSet, hasComponent, target, true);
        return r == UA_STATUSCODE_BADDUPLICATEREFERENCENOTALLOWED ? UA_STATUSCODE_GOOD : r;
    }
    if(r != UA_STATUSCODE_BADNODEIDUNKNOWN)
        return r;
    UA_ObjectAttributes oa = UA_ObjectAttributes_default;
    oa.displayName = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)name);
    return UA_Server_addObjectNode(s->ua, *id, roleSet, hasComponent,
                                   UA_QUALIFIEDNAME(id->namespaceIndex, (char *)(uintptr_t)name),
                                   UA_NODEID_NUMERIC(0, UA_NS0ID_ROLETYPE), oa, NULL, NULL);
}

gds_status gds_server_add_role(gds_server *s, const char *name, const UA_NodeId *roleId) {
    if(!s || !name || !roleId)
        return GDS_EINVAL;
    if(__atomic_load_n(&s->started, __ATOMIC_ACQUIRE))
        return GDS_ESTATE;
    if(roleId->namespaceIndex == s->ns)
        return GDS_EDENIED; /* the GDS namespace has its own Roles */
    gds_status st = gds_access_add_role(name, roleId, s->ns);
    if(st != GDS_OK)
        return st;
    UA_StatusCode r = role_node(s, name, roleId);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_roles_add_role_node(s, roleId, gds_role_bit(s->ns, roleId));
    if(r == UA_STATUSCODE_GOOD)
        r = gds_authz_roles_changed(s);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: Role %s: %s\n", name, UA_StatusCode_name(r));
        gds_access_drop_last_role();
        return r == UA_STATUSCODE_BADNODECLASSINVALID || r == UA_STATUSCODE_BADNODEIDINVALID
                   ? GDS_EINVAL
                   : GDS_EIO;
    }
    return GDS_OK;
}

gds_status gds_server_run(gds_server *s, volatile UA_Boolean *running) {
    __atomic_store_n(&s->started, true, __ATOMIC_RELEASE);
    gds_status st = gds_access_check_users();
    if(st != GDS_OK)
        return st;
    st = gds_threads_start(s); /* before the first request */
    if(st != GDS_OK) {
        say_no_threads(st);
        fprintf(stderr, "\n");
        return st;
    }
    UA_StatusCode r = UA_Server_run(s->ua, running);
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "opengds: server stopped: %s\n", UA_StatusCode_name(r));
        return GDS_EIO;
    }
    return GDS_OK;
}

void gds_server_delete(gds_server *s) {
    if(!s)
        return;
    gds_worker_stop(s);
    gds_embed_stop(s);
    gds_refused_flush(s); /* while the store is open */
    __atomic_store_n(&s->stopping, true, __ATOMIC_RELEASE);
    if(s->ua)
        UA_Server_delete(s->ua); /* closes every session, cancels plugin calls */
    gds_own_cert_jobs_free(s);
    pthread_mutex_destroy(&s->certLock);
    gds_embed_free(s);
    gds_alarms_free(s);
    gds_ptl_free(s);
    gds_authz_free(s);
    gds_lockout_free(s->lockout);
    gds_refused_free(s->refused);
    gds_access_uninstall();
    gds_buf_free(&s->caCert);
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++)
        gds_buf_free(&s->issuerCert[i]);
    pthread_cond_destroy(&s->plugCond);
    pthread_mutex_destroy(&s->plugLock);
    pthread_mutex_destroy(&s->bindLock);
    pthread_mutex_destroy(&s->alarmLock);
    gds_dialogs_free(s);
    pthread_mutex_destroy(&s->dialogLock);
    gds_cond_vis_free(s);
    pthread_mutex_destroy(&s->visLock);
    gds_holds_free(s);
    pthread_mutex_destroy(&s->holdLock);
    UA_Array_delete(s->peers, s->nPeers, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
    pthread_mutex_destroy(&s->peerLock);
    gds_kp_free(s);
    pthread_mutex_destroy(&s->kpLock);
    gds_crl_free(s);
    pthread_mutex_destroy(&s->crlLock);
    pthread_mutex_destroy(&s->tlLock);
    gds_keycred_free(s);
    gds_methods_free(s);
    pthread_cond_destroy(&s->workCond);
    pthread_mutex_destroy(&s->roleLock);
    pthread_mutex_destroy(&s->workLock);
    pthread_mutex_destroy(&s->storeLock);
    free(s);
}
