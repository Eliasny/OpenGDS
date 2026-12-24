/* OpenGDS - runtime embedder nodes: RolePermissions, removal and the nodes
 * an embedder may not touch (UASM ask A9, issue #49).
 *
 * RolePermissions (OPC 10000-3 §5.2.9; the permission bits are
 * PermissionType, §8.55) are kept in a table here, keyed by NodeId, under
 * the server's bindLock. OpenGDS enforces the Call permission in the
 * getUserExecutableOnObject check (gds_access.c), on the object and on
 * the method node. A node without RolePermissions falls back to the
 * method's own checks: OpenGDS publishes no DefaultRolePermissions
 * (§5.2.9 lets a server leave them out).
 *
 * Role Booleans (UASM ask A17): an embedder Boolean variable whose value
 * is computed per session from its Roles, as UserExecutable is, for
 * example the UserWritable Property of an OPC 10000-20 FileType (§4.2.1).
 * The table is kept under bindLock too.
 *
 * OpenGDS's own nodes (gds_node_owned) are told by the marks OpenGDS
 * leaves where it creates or binds a node, never by the look of a NodeId:
 * an embedder may use namespace 1 too, and may open dialogs of its own
 * below any object.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>

#include <stdlib.h>
#include <string.h>

#include "gds_internal.h"
#include "gds_roles.h"
#include "common/banned.h"

#define MAX_PERM_NODES 4096
#define MAX_ROLE_BOOLEANS 256
#define MAX_OWNER_WALK 16
#define PERMISSION_MASK 0x1FFFFu /* PermissionType bits 0..16 */

typedef struct {
    unsigned roleBits;
    bool anonymous, authenticated;
    uint32_t permissions;
} perm_entry;

struct gds_node_perms {
    UA_NodeId node;
    size_t n;
    perm_entry e[GDS_MAX_ROLE_PERMISSIONS];
};

struct gds_role_bool {
    UA_NodeId node;
    unsigned roleBits;
    bool anonymous, authenticated;
};

/* ---- nodes that OpenGDS owns ---- */

/* The marks: the GDS namespace; the gds_server as node context, on the
 * methods and Variables OpenGDS answers itself in namespace 0, on the
 * UserManagement Object, and in namespace 1 on the Approvals Object and its
 * method; gds_approval_node as node context, on the dialog of every waiting
 * request and the nodes below it (gds_approvals.c); the Roles it serves with
 * the Properties it bound on them; and the FileType and TrustListType
 * methods the plugin trust lists took over, unless the embedder had bound
 * them first (its callback then still answers for its own files). */
static bool is_marked(gds_server *s, const UA_NodeId *id) {
    if(id->namespaceIndex == s->ns)
        return true;
    void *mark = NULL;
    if(UA_Server_getNodeContext(s->ua, *id, &mark) != UA_STATUSCODE_GOOD)
        return false; /* no such node */
    return mark == s || mark == &gds_approval_node || gds_roles_is_role(s, id) ||
           gds_roles_is_secret(id) || (gds_ptl_bound(s, id) && !gds_embed_bound(s, id));
}

typedef struct {
    UA_NodeId todo[MAX_OWNER_WALK]; /* Variables whose parents are still to be seen */
    size_t n;
    bool owned;
} owner_walk;

/* Whether the marked node up owns this Variable of its. A Role outside the
 * GDS namespace owns only what OpenGDS answers on it, which carries a mark
 * of its own: a Variable that another NodeSet put below the Role is the
 * embedder's. */
static bool owns_variable(gds_server *s, const UA_NodeId *up, const UA_NodeId *variable) {
    return variable->namespaceIndex <= 1 || up->namespaceIndex == s->ns ||
           !gds_roles_is_role(s, up);
}

/* The nodes this Variable is a component or Property of: a marked one
 * settles the question, another Variable is looked at next. What cannot be
 * settled counts as owned. */
static void walk_up(gds_server *s, const UA_NodeId *variable, owner_walk *w) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *variable;
    bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
    bd.referenceTypeId = UA_NS0ID(AGGREGATES);
    bd.includeSubtypes = true;
    bd.resultMask = UA_BROWSERESULTMASK_NODECLASS;
    UA_BrowseResult br = UA_Server_browse(s->ua, 0, &bd);
    w->owned = br.statusCode != UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < br.referencesSize && !w->owned; i++) {
        const UA_ReferenceDescription *rd = &br.references[i];
        w->owned = is_marked(s, &rd->nodeId.nodeId) &&
                   owns_variable(s, &rd->nodeId.nodeId, variable);
        if(w->owned || rd->nodeClass != UA_NODECLASS_VARIABLE)
            continue;
        if(w->n < MAX_OWNER_WALK &&
           UA_NodeId_copy(&rd->nodeId.nodeId, &w->todo[w->n]) == UA_STATUSCODE_GOOD)
            w->n++;
        else
            w->owned = true;
    }
    UA_BrowseResult_clear(&br);
}

/* The Variables of a marked node belong to it: the fields of a dialog, a
 * method's arguments, also those of a Role's method in an embedder's
 * namespace. */
bool gds_node_owned(gds_server *s, const UA_NodeId *nodeId) {
    if(is_marked(s, nodeId))
        return true;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    if(UA_Server_readNodeClass(s->ua, *nodeId, &nc) != UA_STATUSCODE_GOOD ||
       nc != UA_NODECLASS_VARIABLE)
        return false;
    owner_walk w;
    memset(&w, 0, sizeof(w));
    walk_up(s, nodeId, &w);
    for(size_t i = 0; i < w.n && !w.owned; i++)
        walk_up(s, &w.todo[i], &w);
    for(size_t i = 0; i < w.n; i++)
        UA_NodeId_clear(&w.todo[i]);
    return w.owned;
}

/* ---- namespace 0 objects of the embedder ---- */

/* bindLock held. The NodeIds of the standard's NodeSet are all numeric, so
 * the number is enough. */
static bool ns0_added_locked(const gds_server *s, UA_UInt32 id) {
    for(size_t i = 0; i < s->nNs0Objects; i++)
        if(s->ns0Objects[i] == id)
            return true;
    return false;
}

static bool is_ns0_number(const UA_NodeId *id) {
    return id->namespaceIndex == 0 && id->identifierType == UA_NODEIDTYPE_NUMERIC;
}

gds_status gds_ns0_object_add(gds_server *s, const UA_NodeId *nodeId) {
    if(!is_ns0_number(nodeId))
        return GDS_OK;
    gds_status st = GDS_OK;
    pthread_mutex_lock(&s->bindLock);
    if(!ns0_added_locked(s, nodeId->identifier.numeric)) {
        if(s->nNs0Objects < GDS_MAX_NS0_OBJECTS)
            s->ns0Objects[s->nNs0Objects++] = nodeId->identifier.numeric;
        else
            st = GDS_ETOOBIG;
    }
    pthread_mutex_unlock(&s->bindLock);
    return st;
}

bool gds_ns0_object_added(gds_server *s, const UA_NodeId *nodeId) {
    if(!is_ns0_number(nodeId))
        return false;
    pthread_mutex_lock(&s->bindLock);
    bool added = ns0_added_locked(s, nodeId->identifier.numeric);
    pthread_mutex_unlock(&s->bindLock);
    return added;
}

bool gds_namespace_exists(gds_server *s, UA_UInt16 nsIndex) {
    UA_String uri = UA_STRING_NULL;
    bool found = UA_Server_getNamespaceByIndex(s->ua, nsIndex, &uri) == UA_STATUSCODE_GOOD;
    UA_String_clear(&uri);
    return found;
}

/* ---- RolePermissions ---- */

/* bindLock held */
static size_t find_perms(const gds_server *s, const UA_NodeId *node) {
    for(size_t i = 0; i < s->nPerms; i++)
        if(UA_NodeId_equal(&s->perms[i].node, node))
            return i;
    return s->nPerms;
}

/* bindLock held */
static void drop_perms(gds_server *s, size_t i) {
    UA_NodeId_clear(&s->perms[i].node);
    s->perms[i] = s->perms[--s->nPerms];
    memset(&s->perms[s->nPerms], 0, sizeof(s->perms[s->nPerms]));
}

/* What the entries grant to a holder of these Roles. */
static uint32_t granted(const gds_node_perms *p, unsigned roles, bool anonymous) {
    uint32_t g = 0;
    for(size_t i = 0; i < p->n; i++) {
        const perm_entry *e = &p->e[i];
        if(e->anonymous || (e->authenticated && !anonymous) || (e->roleBits & roles))
            g |= e->permissions;
    }
    return g;
}

static bool allowed(gds_server *s, const UA_NodeId *node, unsigned roles, bool anonymous,
                    uint32_t want) {
    pthread_mutex_lock(&s->bindLock);
    size_t i = find_perms(s, node);
    bool ok = i == s->nPerms || (granted(&s->perms[i], roles, anonymous) & want) == want;
    pthread_mutex_unlock(&s->bindLock);
    return ok;
}

bool gds_node_call_allowed(gds_server *s, const void *sessionContext, const UA_NodeId *nodeId) {
    const gds_session *ss = gds_session_get(sessionContext);
    if(!s || !nodeId)
        return true;
    if(!ss)
        return allowed(s, nodeId, 0, true, UA_PERMISSIONTYPE_CALL);
    return allowed(s, nodeId, gds_session_roles(ss), gds_session_anonymous(ss),
                   UA_PERMISSIONTYPE_CALL);
}

bool gds_caller_permitted(gds_server *s, const gds_caller *c, const UA_NodeId *nodeId,
                          uint32_t permissions) {
    if(!s || !c || !nodeId)
        return false;
    unsigned roles = 0;
    bool anon = false, auth = false;
    /* every Role of a caller is in the table; Anonymous always is */
    if(gds_role_bits(s, c->roles, c->rolesSize, &roles, &anon, &auth) != GDS_OK)
        return false;
    return allowed(s, nodeId, roles, !auth, permissions);
}

static gds_status to_entries(gds_server *s, const gds_role_permission *p, size_t n,
                             perm_entry *out) {
    for(size_t i = 0; i < n; i++) {
        if((p[i].permissions & ~PERMISSION_MASK) != 0)
            return GDS_EINVAL;
        memset(&out[i], 0, sizeof(out[i]));
        out[i].permissions = p[i].permissions;
        gds_status st = gds_role_bits(s, &p[i].roleId, 1, &out[i].roleBits, &out[i].anonymous,
                                      &out[i].authenticated);
        if(st != GDS_OK)
            return st;
    }
    return GDS_OK;
}

/* bindLock held */
static gds_status put_perms(gds_server *s, const UA_NodeId *node, const perm_entry *e, size_t n) {
    size_t i = find_perms(s, node);
    if(n == 0) {
        if(i < s->nPerms)
            drop_perms(s, i);
        return GDS_OK;
    }
    if(i == s->nPerms) {
        if(s->nPerms == MAX_PERM_NODES)
            return GDS_ETOOBIG;
        if(s->nPerms == s->capPerms) {
            size_t cap = s->capPerms ? s->capPerms * 2 : 16;
            gds_node_perms *g = realloc(s->perms, cap * sizeof(*g));
            if(!g)
                return GDS_ENOMEM;
            s->perms = g;
            s->capPerms = cap;
        }
        memset(&s->perms[i], 0, sizeof(s->perms[i]));
        if(UA_NodeId_copy(node, &s->perms[i].node) != UA_STATUSCODE_GOOD)
            return GDS_ENOMEM;
        s->nPerms++;
    }
    memcpy(s->perms[i].e, e, n * sizeof(*e));
    s->perms[i].n = n;
    return GDS_OK;
}

gds_status gds_server_set_role_permissions(gds_server *s, const UA_NodeId *nodeId,
                                           const gds_role_permission *perms, size_t n) {
    if(!s || !nodeId || UA_NodeId_isNull(nodeId) || n > GDS_MAX_ROLE_PERMISSIONS ||
       (n && !perms))
        return GDS_EINVAL;
    if(gds_node_owned(s, nodeId))
        return GDS_EDENIED;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    if(UA_Server_readNodeClass(s->ua, *nodeId, &nc) != UA_STATUSCODE_GOOD)
        return GDS_ENOTFOUND;
    perm_entry e[GDS_MAX_ROLE_PERMISSIONS];
    gds_status st = to_entries(s, perms, n, e);
    if(st != GDS_OK)
        return st;
    pthread_mutex_lock(&s->bindLock);
    st = put_perms(s, nodeId, e, n);
    pthread_mutex_unlock(&s->bindLock);
    return st;
}

static void prune_bools(gds_server *s);

/* Drops the RolePermissions and Role Booleans of nodes that no longer
 * exist. */
void gds_nodes_prune(gds_server *s) {
    prune_bools(s);
    pthread_mutex_lock(&s->bindLock);
    size_t max = s->nPerms;
    UA_NodeId *ids = max ? calloc(max, sizeof(*ids)) : NULL;
    size_t n = 0;
    for(size_t i = 0; ids && i < max; i++)
        if(UA_NodeId_copy(&s->perms[i].node, &ids[n]) == UA_STATUSCODE_GOOD)
            n++;
    pthread_mutex_unlock(&s->bindLock);
    for(size_t i = 0; i < n; i++) {
        UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
        if(UA_Server_readNodeClass(s->ua, ids[i], &nc) == UA_STATUSCODE_BADNODEIDUNKNOWN) {
            pthread_mutex_lock(&s->bindLock);
            size_t k = find_perms(s, &ids[i]);
            if(k < s->nPerms)
                drop_perms(s, k);
            pthread_mutex_unlock(&s->bindLock);
        }
        UA_NodeId_clear(&ids[i]);
    }
    free(ids);
}

void gds_nodes_free(gds_server *s) {
    for(size_t i = 0; i < s->nPerms; i++)
        UA_NodeId_clear(&s->perms[i].node);
    free(s->perms);
    s->perms = NULL;
    s->nPerms = s->capPerms = 0;
    for(size_t i = 0; i < s->nRoleBools; i++)
        UA_NodeId_clear(&s->roleBools[i].node);
    free(s->roleBools);
    s->roleBools = NULL;
    s->nRoleBools = s->capRoleBools = 0;
}

/* ---- Role Booleans (A17) ---- */

static size_t find_bool(const gds_server *s, const UA_NodeId *node);
static void drop_bool(gds_server *s, size_t i);

static void prune_bools(gds_server *s) {
    pthread_mutex_lock(&s->bindLock);
    size_t max = s->nRoleBools;
    UA_NodeId *ids = max ? calloc(max, sizeof(*ids)) : NULL;
    size_t n = 0;
    for(size_t i = 0; ids && i < max; i++)
        if(UA_NodeId_copy(&s->roleBools[i].node, &ids[n]) == UA_STATUSCODE_GOOD)
            n++;
    pthread_mutex_unlock(&s->bindLock);
    for(size_t i = 0; i < n; i++) {
        UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
        if(UA_Server_readNodeClass(s->ua, ids[i], &nc) == UA_STATUSCODE_BADNODEIDUNKNOWN) {
            pthread_mutex_lock(&s->bindLock);
            size_t k = find_bool(s, &ids[i]);
            if(k < s->nRoleBools)
                drop_bool(s, k);
            pthread_mutex_unlock(&s->bindLock);
        }
        UA_NodeId_clear(&ids[i]);
    }
    free(ids);
}

/* bindLock held */
static size_t find_bool(const gds_server *s, const UA_NodeId *node) {
    for(size_t i = 0; i < s->nRoleBools; i++)
        if(UA_NodeId_equal(&s->roleBools[i].node, node))
            return i;
    return s->nRoleBools;
}

/* bindLock held */
static void drop_bool(gds_server *s, size_t i) {
    UA_NodeId_clear(&s->roleBools[i].node);
    s->roleBools[i] = s->roleBools[--s->nRoleBools];
    memset(&s->roleBools[s->nRoleBools], 0, sizeof(s->roleBools[s->nRoleBools]));
}

static UA_StatusCode read_bool(UA_Server *server, const UA_NodeId *sessionId,
                               void *sessionContext, const UA_NodeId *nodeId, void *nodeContext,
                               UA_Boolean includeSourceTimeStamp, const UA_NumericRange *range,
                               UA_DataValue *value) {
    (void)sessionId, (void)nodeContext, (void)includeSourceTimeStamp;
    gds_server *s = UA_Server_getConfig(server)->context;
    if(range) {
        value->hasStatus = true;
        value->status = UA_STATUSCODE_BADINDEXRANGEINVALID;
        return UA_STATUSCODE_GOOD;
    }
    const gds_session *ss = gds_session_get(sessionContext);
    bool anon = gds_session_anonymous(ss);
    unsigned roles = gds_session_roles(ss);
    UA_Boolean v = false;
    bool found = false;
    pthread_mutex_lock(&s->bindLock);
    size_t i = find_bool(s, nodeId);
    if(i < s->nRoleBools) {
        const gds_role_bool *b = &s->roleBools[i];
        found = true;
        /* no session (an internal read): no Roles */
        v = ss && (b->anonymous || (b->authenticated && !anon) || (b->roleBits & roles) != 0);
    }
    pthread_mutex_unlock(&s->bindLock);
    if(!found) {
        value->hasStatus = true;
        value->status = UA_STATUSCODE_BADNODEIDUNKNOWN;
        return UA_STATUSCODE_GOOD;
    }
    UA_StatusCode r = UA_Variant_setScalarCopy(&value->value, &v, &UA_TYPES[UA_TYPES_BOOLEAN]);
    value->hasValue = r == UA_STATUSCODE_GOOD;
    return r;
}

static bool is_boolean_variable(gds_server *s, const UA_NodeId *nodeId) {
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    UA_NodeId dt = UA_NODEID_NULL;
    UA_NodeId boolean = UA_NODEID_NUMERIC(0, UA_NS0ID_BOOLEAN);
    bool ok = UA_Server_readNodeClass(s->ua, *nodeId, &nc) == UA_STATUSCODE_GOOD &&
              nc == UA_NODECLASS_VARIABLE &&
              UA_Server_readDataType(s->ua, *nodeId, &dt) == UA_STATUSCODE_GOOD &&
              UA_NodeId_equal(&dt, &boolean);
    UA_NodeId_clear(&dt);
    return ok;
}

/* bindLock held */
static gds_status put_bool(gds_server *s, const UA_NodeId *node, const gds_role_bool *b) {
    size_t i = find_bool(s, node);
    if(i == s->nRoleBools) {
        if(s->nRoleBools == MAX_ROLE_BOOLEANS)
            return GDS_ETOOBIG;
        if(s->nRoleBools == s->capRoleBools) {
            size_t cap = s->capRoleBools ? s->capRoleBools * 2 : 8;
            gds_role_bool *g = realloc(s->roleBools, cap * sizeof(*g));
            if(!g)
                return GDS_ENOMEM;
            s->roleBools = g;
            s->capRoleBools = cap;
        }
        memset(&s->roleBools[i], 0, sizeof(s->roleBools[i]));
        if(UA_NodeId_copy(node, &s->roleBools[i].node) != UA_STATUSCODE_GOOD)
            return GDS_ENOMEM;
        s->nRoleBools++;
    }
    s->roleBools[i].roleBits = b->roleBits;
    s->roleBools[i].anonymous = b->anonymous;
    s->roleBools[i].authenticated = b->authenticated;
    return GDS_OK;
}

gds_status gds_server_set_role_boolean(gds_server *s, const UA_NodeId *nodeId,
                                       const UA_NodeId *roles, size_t n) {
    if(!s || !nodeId || UA_NodeId_isNull(nodeId) || n == 0 || !roles ||
       n > GDS_MAX_CALLER_ROLES)
        return GDS_EINVAL;
    if(nodeId->namespaceIndex == 0 || gds_node_owned(s, nodeId))
        return GDS_EDENIED;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    if(UA_Server_readNodeClass(s->ua, *nodeId, &nc) != UA_STATUSCODE_GOOD)
        return GDS_ENOTFOUND;
    if(!is_boolean_variable(s, nodeId))
        return GDS_EINVAL;
    gds_role_bool b;
    memset(&b, 0, sizeof(b));
    gds_status st = gds_role_bits(s, roles, n, &b.roleBits, &b.anonymous, &b.authenticated);
    if(st != GDS_OK)
        return st;
    pthread_mutex_lock(&s->bindLock);
    st = put_bool(s, nodeId, &b);
    pthread_mutex_unlock(&s->bindLock);
    if(st != GDS_OK)
        return st;
    /* no write callback: writes are refused (Bad_NotWritable) */
    UA_CallbackValueSource src = {read_bool, NULL};
    UA_StatusCode r = UA_Server_setVariableNode_callbackValueSource(s->ua, *nodeId, src);
    if(r != UA_STATUSCODE_GOOD) {
        pthread_mutex_lock(&s->bindLock);
        size_t i = find_bool(s, nodeId);
        if(i < s->nRoleBools)
            drop_bool(s, i);
        pthread_mutex_unlock(&s->bindLock);
        return gds_ua_status(r);
    }
    return GDS_OK;
}

gds_status gds_server_remove_node(gds_server *s, const UA_NodeId *nodeId) {
    if(!s || !nodeId || UA_NodeId_isNull(nodeId))
        return GDS_EINVAL;
    if(nodeId->namespaceIndex == 0 || gds_node_owned(s, nodeId))
        return GDS_EDENIED;
    /* open62541 deletes a child only when all its parents go, so a node of
     * OpenGDS's that was referenced from this one stays */
    UA_StatusCode r = UA_Server_deleteNode(s->ua, *nodeId, true);
    if(r != UA_STATUSCODE_GOOD)
        return r == UA_STATUSCODE_BADNODEIDUNKNOWN ? GDS_ENOTFOUND : gds_ua_status(r);
    gds_embed_prune(s);
    gds_nodes_prune(s);
    return GDS_OK;
}
