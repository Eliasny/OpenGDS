/* OpenGDS - Properties of embedder objects (issue #49): adding one and
 * setting its value while the server runs.
 *
 * A Property is a Variable of PropertyType that its object references with
 * HasProperty (OPC 10000-3 §7.8), read-only for clients like the rest of
 * the address space. gds_server_set_property_value finds it by its
 * BrowseName, so it also reaches the Properties that open62541 creates
 * with an object of a type.
 *
 * The value is checked here before open62541 sees it: open62541 changes
 * the type of some values to make them fit and accepts others that do not
 * (an ExtensionObject for any structure, NULL for any ValueRank), while an
 * embedder's mistake has to come back as an error.
 *
 * No lock of ours is held: each step is one open62541 call under its
 * server lock, and the value changes in a single one, so a client reads the
 * old value or the new one.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>

#include <string.h>

#include "common/limits.h"
#include "common/safeint.h"
#include "gds_internal.h"
#include "common/banned.h"

/* ---- does a value fit? ---- */

/* sub is super or a subtype of it. */
static bool is_a(UA_Server *ua, const UA_NodeId *sub, const UA_NodeId *super) {
    if(UA_NodeId_equal(sub, super))
        return true;
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *sub;
    bd.browseDirection = UA_BROWSEDIRECTION_INVERSE;
    bd.referenceTypeId = UA_NS0ID(HASSUBTYPE);
    size_t n = 0;
    UA_ExpandedNodeId *up = NULL;
    if(UA_Server_browseRecursive(ua, &bd, &n, &up) != UA_STATUSCODE_GOOD)
        return false;
    bool found = false;
    for(size_t i = 0; i < n && !found; i++)
        found = UA_NodeId_equal(&up[i].nodeId, super);
    UA_Array_delete(up, n, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    return found;
}

/* The value has the DataType or a subtype of it, or the built-in type that
 * the DataType is encoded as: Double for Duration, Int32 for an enumeration
 * (OPC 10000-3 §5.8.2). */
static bool type_fits(UA_Server *ua, const UA_NodeId *type, const UA_NodeId *dataType) {
    if(is_a(ua, type, dataType))
        return true;
    const UA_NodeId int32 = UA_NS0ID(INT32), enumeration = UA_NS0ID(ENUMERATION);
    if(UA_NodeId_equal(type, &int32) && is_a(ua, dataType, &enumeration))
        return true;
    /* Boolean (i=1) to LocalizedText (i=21): the built-in types after them
     * hold a value of any type, which would go unchecked */
    bool simple = type->namespaceIndex == 0 && type->identifierType == UA_NODEIDTYPE_NUMERIC &&
                  type->identifier.numeric <= UA_NS0ID_LOCALIZEDTEXT;
    return simple && is_a(ua, dataType, type);
}

/* 0 for a scalar; an array without ArrayDimensions has one. */
static size_t dimensions(const UA_Variant *v) {
    if(UA_Variant_isScalar(v))
        return 0;
    return v->arrayDimensionsSize > 0 ? v->arrayDimensionsSize : 1;
}

/* A type, and an array whose ArrayDimensions give its length. */
static bool value_ok(const UA_Variant *v) {
    if(!v->type || dimensions(v) > GDS_MAX_PROPERTY_DIMENSIONS)
        return false;
    if(v->arrayLength > 0 && v->data <= UA_EMPTY_ARRAY_SENTINEL)
        return false;
    if(v->arrayDimensionsSize == 0)
        return true;
    if(UA_Variant_isScalar(v) || !v->arrayDimensions)
        return false;
    size_t len = 1;
    for(size_t i = 0; i < v->arrayDimensionsSize; i++)
        if(gds_mul_size(len, v->arrayDimensions[i], &len))
            return false;
    return len == v->arrayLength;
}

/* OPC 10000-3 §5.6.2, ValueRank */
static bool rank_fits(const UA_Variant *v, UA_Int32 rank) {
    size_t dims = dimensions(v);
    switch(rank) {
    case UA_VALUERANK_SCALAR_OR_ONE_DIMENSION:
        return dims <= 1;
    case UA_VALUERANK_ANY:
        return true;
    case UA_VALUERANK_SCALAR:
        return dims == 0;
    case UA_VALUERANK_ONE_OR_MORE_DIMENSIONS:
        return dims > 0;
    default:
        return rank > 0 && dims == (size_t)rank;
    }
}

static bool value_fits(UA_Server *ua, const UA_Variant *v, const UA_NodeId *dataType,
                       UA_Int32 rank) {
    return value_ok(v) && rank_fits(v, rank) && type_fits(ua, &v->type->typeId, dataType);
}

/* ---- nodes ---- */

static bool name_ok(const char *n) {
    size_t len = n ? strnlen(n, GDS_MAX_STRING + 1) : 0;
    return len > 0 && len <= GDS_MAX_STRING;
}

/* An object whose Properties are the embedder's to change. */
static gds_status check_object(gds_server *s, const UA_NodeId *id) {
    if(gds_node_owned(s, id))
        return GDS_EDENIED;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    if(UA_Server_readNodeClass(s->ua, *id, &nc) != UA_STATUSCODE_GOOD)
        return GDS_ENOTFOUND;
    if(nc != UA_NODECLASS_OBJECT)
        return GDS_EINVAL;
    return id->namespaceIndex != 0 || gds_ns0_object_added(s, id) ? GDS_OK : GDS_EDENIED;
}

/* The object's Property with this BrowseName. On GDS_OK the caller clears
 * *out. */
static gds_status find_property(UA_Server *ua, const UA_NodeId *object,
                                const UA_QualifiedName *name, UA_NodeId *out) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = *object;
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NS0ID(HASPROPERTY);
    bd.includeSubtypes = true;
    bd.nodeClassMask = UA_NODECLASS_VARIABLE;
    bd.resultMask = UA_BROWSERESULTMASK_BROWSENAME;
    UA_BrowseResult br = UA_Server_browse(ua, 0, &bd);
    gds_status st = br.statusCode == UA_STATUSCODE_GOOD ? GDS_ENOTFOUND
                                                        : gds_ua_status(br.statusCode);
    for(size_t i = 0; i < br.referencesSize && st == GDS_ENOTFOUND; i++) {
        const UA_ReferenceDescription *rd = &br.references[i];
        if(UA_QualifiedName_equal(&rd->browseName, name))
            st = UA_NodeId_copy(&rd->nodeId.nodeId, out) == UA_STATUSCODE_GOOD ? GDS_OK
                                                                              : GDS_ENOMEM;
    }
    UA_BrowseResult_clear(&br);
    return st;
}

/* The value with its SourceTimestamp, the time it changed (OPC 10000-4
 * §7.11.3). open62541 keeps the timestamp only of a Variable marked dynamic,
 * which those of a type are not; for the others every read says "now". */
static gds_status write_value(UA_Server *ua, const UA_NodeId *id, const UA_Variant *v) {
    if(UA_Server_setVariableNodeDynamic(ua, *id, true) != UA_STATUSCODE_GOOD)
        return GDS_ENOTFOUND; /* removed since it was found */
    UA_DataValue dv;
    UA_DataValue_init(&dv);
    dv.value = *v; /* borrowed: open62541 copies it */
    dv.hasValue = true;
    dv.sourceTimestamp = UA_DateTime_now();
    dv.hasSourceTimestamp = true;
    return gds_ua_status(UA_Server_writeDataValue(ua, *id, dv));
}

/* ---- the calls ---- */

static bool def_ok(gds_server *s, const gds_property_def *d) {
    if(d->abi_major != GDS_PLUGIN_ABI_MAJOR ||
       d->struct_size < offsetof(gds_property_def, nsIndex) + sizeof(d->nsIndex))
        return false;
    if(!name_ok(d->name) || !gds_namespace_exists(s, d->nsIndex) ||
       UA_NodeId_isNull(&d->objectId))
        return false;
    /* no NodeId of our own making in the standard's namespace */
    if(d->objectId.namespaceIndex == 0 && UA_NodeId_isNull(&d->propertyId))
        return false;
    UA_NodeClass nc = UA_NODECLASS_UNSPECIFIED;
    return UA_Server_readNodeClass(s->ua, d->dataType, &nc) == UA_STATUSCODE_GOOD &&
           nc == UA_NODECLASS_DATATYPE &&
           value_fits(s->ua, &d->value, &d->dataType, d->valueRank);
}

gds_status gds_server_add_property(gds_server *s, const gds_property_def *d) {
    if(!s || !d || !def_ok(s, d))
        return GDS_EINVAL;
    if(gds_node_owned(s, &d->propertyId))
        return GDS_EDENIED;
    gds_status st = check_object(s, &d->objectId);
    if(st != GDS_OK)
        return st;
    UA_QualifiedName bn = UA_QUALIFIEDNAME(d->nsIndex, (char *)(uintptr_t)d->name);
    UA_NodeId id = UA_NODEID_NULL;
    st = find_property(s->ua, &d->objectId, &bn, &id);
    if(st != GDS_ENOTFOUND) {
        UA_NodeId_clear(&id);
        return st == GDS_OK ? GDS_EEXISTS : st;
    }
    static const UA_UInt32 anyLength[GDS_MAX_PROPERTY_DIMENSIONS] = {0}; /* 0: not fixed */
    UA_VariableAttributes va = UA_VariableAttributes_default;
    va.displayName = UA_LOCALIZEDTEXT("", (char *)(uintptr_t)d->name);
    va.dataType = d->dataType;
    va.valueRank = d->valueRank;
    if(d->valueRank > 0) {
        va.arrayDimensions = (UA_UInt32 *)(uintptr_t)anyLength;
        va.arrayDimensionsSize = (size_t)d->valueRank;
    }
    va.value = d->value;
    va.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_NodeId want = UA_NodeId_isNull(&d->propertyId)
                         ? UA_NODEID_NUMERIC(d->objectId.namespaceIndex, 0)
                         : d->propertyId;
    UA_StatusCode r = UA_Server_addVariableNode(s->ua, want, d->objectId, UA_NS0ID(HASPROPERTY),
                                                bn, UA_NS0ID(PROPERTYTYPE), va, NULL, &id);
    if(r != UA_STATUSCODE_GOOD)
        return gds_ua_status(r);
    st = write_value(s->ua, &id, &d->value);
    if(st != GDS_OK)
        (void)UA_Server_deleteNode(s->ua, id, true);
    UA_NodeId_clear(&id);
    return st;
}

gds_status gds_server_set_property_value(gds_server *s, const UA_NodeId *objectId,
                                         UA_UInt16 nsIndex, const char *name,
                                         const UA_Variant *value) {
    if(!s || !objectId || UA_NodeId_isNull(objectId) || !name_ok(name) || !value ||
       !gds_namespace_exists(s, nsIndex))
        return GDS_EINVAL;
    gds_status st = check_object(s, objectId);
    if(st != GDS_OK)
        return st;
    UA_QualifiedName bn = UA_QUALIFIEDNAME(nsIndex, (char *)(uintptr_t)name);
    UA_NodeId id = UA_NODEID_NULL, dataType = UA_NODEID_NULL;
    UA_Int32 rank = UA_VALUERANK_ANY;
    st = find_property(s->ua, objectId, &bn, &id);
    if(st == GDS_OK && gds_node_owned(s, &id))
        st = GDS_EDENIED;
    if(st == GDS_OK)
        st = gds_ua_status(UA_Server_readDataType(s->ua, id, &dataType));
    if(st == GDS_OK)
        st = gds_ua_status(UA_Server_readValueRank(s->ua, id, &rank));
    if(st == GDS_OK && !value_fits(s->ua, value, &dataType, rank))
        st = GDS_EINVAL;
    if(st == GDS_OK)
        st = write_value(s->ua, &id, value);
    UA_NodeId_clear(&dataType);
    UA_NodeId_clear(&id);
    return st;
}
