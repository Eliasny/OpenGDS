/* OpenGDS unit test: an embedder's objects of a type, built while the server
 * runs: their Properties and the methods of the type (issue #49).
 *
 * As the Security Key Service of OPC 10000-14 does it: AddSecurityGroup
 * (§8.5.2) of a SecurityGroupFolderType object, on a plugin worker, creates a
 * SecurityGroupType object (§8.4.1), fills the Mandatory Properties it got
 * from its type, adds a Property of its own and the type's Optional methods
 * InvalidateKeys and ForceKeyRotation (§8.4.2, §8.4.3) under their namespace 0
 * BrowseNames; RemoveSecurityGroup (§8.5.3) deletes it. Real clients with and
 * without the Role read the Properties and call the methods, by the new
 * MethodId and by the type's.
 *
 * Without a client: what a Property accepts as value, name and object, the
 * method flags, and the type's Mandatory method that gives way to the
 * embedder's. With one thread writing a value and a client reading it: never
 * a mix of two values, and a SourceTimestamp that moves with the value.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ca.h"
#include "check.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "gds_internal.h"
#include "gds_plugin.h"
#include "gds_server.h"
#include "store.h"
#include "common/banned.h"

#define TEST_URI "urn:opengds:test:typed"
#define CLIENT_URI "urn:opengds:test:typed:client"
#define SKS_NS "urn:opengds:test:typed:sks"
#define PASSWORD "typed-objects-pw-for-the-test"
#define POLICY "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR"

/* NodeIds in the embedder's namespace */
#define FOLDER 1       /* SecurityGroupFolderType with methods of its own */
#define PLAIN_FOLDER 2 /* the same with the type's methods */
#define SAMPLE 3       /* SecurityGroupType, for the checks without a client */
#define ADD 10
#define REMOVE 11
#define FRESH 100 /* never created */
#define GROUP_BASE 1000
#define INVALIDATE_BASE 2000
#define ROTATE_BASE 3000

#define FILL 512 /* elements of the value that is written while a client reads */
#define READS 200
#define CHANGES 20      /* of the value that the client sees at least */
#define CHANGES_WAIT 60 /* seconds until the test gives up on them */

static UA_UInt16 ns;
static UA_UInt32 groups, rotations, invalidations;
static const UA_NodeId operator = {0, UA_NODEIDTYPE_NUMERIC, {UA_NS0ID_WELLKNOWNROLE_OPERATOR}};

static UA_NodeId node(UA_UInt32 id) {
    return UA_NODEID_NUMERIC(ns, id);
}

static UA_Variant scalar(const void *v, size_t type) {
    UA_Variant var;
    UA_Variant_setScalar(&var, (void *)(uintptr_t)v, &UA_TYPES[type]);
    return var;
}

static UA_Variant array(const void *v, size_t n, size_t type) {
    UA_Variant var;
    UA_Variant_setArray(&var, (void *)(uintptr_t)v, n, &UA_TYPES[type]);
    return var;
}

static UA_Variant empty_array(size_t type) {
    return array(UA_EMPTY_ARRAY_SENTINEL, 0, type);
}

static gds_property_def property(UA_NodeId object, UA_UInt16 nameNs, const char *name,
                                 UA_NodeId dataType, UA_Variant value) {
    gds_property_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.objectId = object;
    d.nsIndex = nameNs;
    d.name = name;
    d.dataType = dataType;
    d.valueRank = UA_Variant_isScalar(&value) ? UA_VALUERANK_SCALAR : UA_VALUERANK_ONE_DIMENSION;
    d.value = value;
    return d;
}

static gds_method_def method(UA_NodeId id, UA_NodeId parent, const char *name, uint32_t flags,
                             gds_method_fn fn, void *ctx) {
    gds_method_def d;
    memset(&d, 0, sizeof(d));
    d.abi_major = GDS_PLUGIN_ABI_MAJOR;
    d.abi_minor = GDS_PLUGIN_ABI_MINOR;
    d.struct_size = sizeof(d);
    d.methodId = id;
    d.parentId = parent;
    d.browseName = name;
    d.roles = &operator;
    d.rolesSize = 1;
    d.flags = flags;
    d.fn = fn;
    d.ctx = ctx;
    return d;
}

/* ---- the embedder's methods (plugin workers) ---- */

static UA_StatusCode as_ua(gds_status st) {
    return st == GDS_OK ? UA_STATUSCODE_GOOD : gds_status_to_ua(st);
}

static UA_StatusCode invalidate(void *ctx, const gds_caller *c, const UA_NodeId *objectId,
                                size_t nIn, const UA_Variant *in, size_t nOut, UA_Variant *out) {
    (void)ctx, (void)c, (void)objectId, (void)nIn, (void)in, (void)nOut, (void)out;
    __atomic_add_fetch(&invalidations, 1, __ATOMIC_RELAXED);
    return UA_STATUSCODE_GOOD;
}

/* Writes a Property of the object it was called on. */
static UA_StatusCode rotate(void *ctx, const gds_caller *c, const UA_NodeId *objectId,
                            size_t nIn, const UA_Variant *in, size_t nOut, UA_Variant *out) {
    (void)c, (void)nIn, (void)in, (void)nOut, (void)out;
    UA_UInt32 n = __atomic_add_fetch(&rotations, 1, __ATOMIC_RELAXED);
    UA_Variant v = scalar(&n, UA_TYPES_UINT32);
    return as_ua(gds_server_set_property_value(ctx, objectId, ns, "Rotations", &v));
}

/* The Mandatory Properties of SecurityGroupType in the order of
 * AddSecurityGroup's arguments. */
static const char *const PROPERTIES[] = {"SecurityGroupId", "KeyLifetime", "SecurityPolicyUri",
                                         "MaxFutureKeyCount", "MaxPastKeyCount"};
#define N_PROPERTIES (sizeof(PROPERTIES) / sizeof(PROPERTIES[0]))

static UA_StatusCode add_group(void *ctx, const gds_caller *c, const UA_NodeId *objectId,
                               size_t nIn, const UA_Variant *in, size_t nOut, UA_Variant *out) {
    (void)c, (void)nOut;
    gds_server *s = ctx;
    const UA_NodeId type = UA_NS0ID(SECURITYGROUPTYPE);
    UA_UInt32 n = __atomic_add_fetch(&groups, 1, __ATOMIC_RELAXED);
    UA_NodeId group = node(GROUP_BASE + n);
    gds_status st = gds_server_add_object(s, &group, objectId, "Group", &type);
    for(size_t i = 0; i < N_PROPERTIES && i < nIn && st == GDS_OK; i++)
        st = gds_server_set_property_value(s, &group, 0, PROPERTIES[i], &in[i]);
    UA_UInt32 zero = 0;
    gds_property_def p = property(group, ns, "Rotations", UA_NS0ID(UINT32),
                                  scalar(&zero, UA_TYPES_UINT32));
    if(st == GDS_OK)
        st = gds_server_add_property(s, &p);
    gds_method_def m = method(node(INVALIDATE_BASE + n), group, "InvalidateKeys",
                              GDS_METHOD_BROWSENAME_NS(0), invalidate, s);
    if(st == GDS_OK)
        st = gds_server_add_method(s, &m);
    m = method(node(ROTATE_BASE + n), group, "ForceKeyRotation", GDS_METHOD_BROWSENAME_NS(0),
               rotate, s);
    if(st == GDS_OK)
        st = gds_server_add_method(s, &m);
    if(st != GDS_OK)
        return as_ua(st);
    UA_StatusCode r = UA_Variant_setScalarCopy(&out[0], in[0].data, &UA_TYPES[UA_TYPES_STRING]);
    return r == UA_STATUSCODE_GOOD
               ? UA_Variant_setScalarCopy(&out[1], &group, &UA_TYPES[UA_TYPES_NODEID])
               : r;
}

static UA_StatusCode remove_group(void *ctx, const gds_caller *c, const UA_NodeId *objectId,
                                  size_t nIn, const UA_Variant *in, size_t nOut,
                                  UA_Variant *out) {
    (void)c, (void)objectId, (void)nIn, (void)nOut, (void)out;
    return as_ua(gds_server_remove_node(ctx, in[0].data));
}

static UA_Argument arg(const char *name, UA_NodeId type) {
    UA_Argument a;
    UA_Argument_init(&a);
    a.name = UA_STRING((char *)(uintptr_t)name);
    a.dataType = type;
    a.valueRank = UA_VALUERANK_SCALAR;
    return a;
}

static void setup(gds_server *s) {
    CHECK(gds_server_add_namespace(s, SKS_NS, &ns) == GDS_OK);
    const UA_NodeId objects = UA_NS0ID(OBJECTSFOLDER), folder = node(FOLDER),
                    plain = node(PLAIN_FOLDER), sample = node(SAMPLE),
                    folderType = UA_NS0ID(SECURITYGROUPFOLDERTYPE),
                    groupType = UA_NS0ID(SECURITYGROUPTYPE);
    CHECK(gds_server_add_object(s, &folder, &objects, "SecurityGroups", &folderType) == GDS_OK);
    CHECK(gds_server_add_object(s, &plain, &objects, "OtherGroups", &folderType) == GDS_OK);
    CHECK(gds_server_add_object(s, &sample, &objects, "Sample", &groupType) == GDS_OK);
    UA_Argument in[] = {arg("SecurityGroupName", UA_NS0ID(STRING)),
                        arg("KeyLifetime", UA_NS0ID(DURATION)),
                        arg("SecurityPolicyUri", UA_NS0ID(STRING)),
                        arg("MaxFutureKeyCount", UA_NS0ID(UINT32)),
                        arg("MaxPastKeyCount", UA_NS0ID(UINT32))};
    UA_Argument out[] = {arg("SecurityGroupId", UA_NS0ID(STRING)),
                         arg("SecurityGroupNodeId", UA_NS0ID(NODEID))};
    gds_method_def m = method(node(ADD), folder, "AddSecurityGroup", GDS_METHOD_BROWSENAME_NS(0),
                              add_group, s);
    m.inputArguments = in;
    m.inputArgumentsSize = N_PROPERTIES;
    m.outputArguments = out;
    m.outputArgumentsSize = 2;
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    m = method(node(REMOVE), folder, "RemoveSecurityGroup", GDS_METHOD_BROWSENAME_NS(0),
               remove_group, s);
    m.inputArguments = &out[1]; /* SecurityGroupNodeId */
    m.inputArgumentsSize = 1;
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
}

/* ---- the address space from inside ---- */

/* How many targets with this BrowseName the node has over refType (and its
 * subtypes); the first of them in *first. */
static size_t targets(gds_server *s, UA_NodeId from, UA_NodeId refType, UA_UInt16 nameNs,
                      const char *name, UA_NodeId *first) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = from;
    bd.referenceTypeId = refType;
    bd.includeSubtypes = true;
    bd.resultMask = UA_BROWSERESULTMASK_BROWSENAME;
    UA_BrowseResult br = UA_Server_browse(gds_server_ua(s), 0, &bd);
    UA_QualifiedName qn = UA_QUALIFIEDNAME(nameNs, (char *)(uintptr_t)name);
    size_t n = 0;
    *first = UA_NODEID_NULL;
    for(size_t i = 0; i < br.referencesSize; i++)
        if(UA_QualifiedName_equal(&br.references[i].browseName, &qn) && n++ == 0)
            *first = br.references[i].nodeId.nodeId; /* numeric: nothing to free */
    UA_BrowseResult_clear(&br);
    return n;
}

/* The object has one method 0:name, and it is this one. */
static bool only_method(gds_server *s, UA_NodeId object, const char *name, UA_NodeId want) {
    UA_NodeId id;
    return targets(s, object, UA_NS0ID(HASCOMPONENT), 0, name, &id) == 1 &&
           UA_NodeId_equal(&id, &want);
}

/* The object's one Property with this BrowseName; null when there is none. */
static UA_NodeId property_id(gds_server *s, UA_NodeId object, UA_UInt16 nameNs, const char *name) {
    UA_NodeId id;
    size_t n = targets(s, object, UA_NS0ID(HASPROPERTY), nameNs, name, &id);
    CHECK(n <= 1);
    return id;
}

/* Compared as a client gets them: inside the server open62541 may note a
 * Double as the Duration it is sent for. */
static bool same_encoding(const UA_Variant *a, const UA_Variant *b) {
    UA_ByteString x = UA_BYTESTRING_NULL, y = UA_BYTESTRING_NULL;
    bool same =
        UA_encodeBinary(a, &UA_TYPES[UA_TYPES_VARIANT], &x, NULL) == UA_STATUSCODE_GOOD &&
        UA_encodeBinary(b, &UA_TYPES[UA_TYPES_VARIANT], &y, NULL) == UA_STATUSCODE_GOOD &&
        UA_ByteString_equal(&x, &y);
    UA_ByteString_clear(&x);
    UA_ByteString_clear(&y);
    return same;
}

static bool value_is(gds_server *s, UA_NodeId object, UA_UInt16 nameNs, const char *name,
                     const UA_Variant *want) {
    UA_Variant v;
    UA_Variant_init(&v);
    bool same = UA_Server_readValue(gds_server_ua(s), property_id(s, object, nameNs, name), &v) ==
                    UA_STATUSCODE_GOOD &&
                same_encoding(&v, want);
    UA_Variant_clear(&v);
    return same;
}

/* ---- cases without a client ---- */

/* The Mandatory Properties open62541 created with the object. */
static void test_set_value(gds_server *s) {
    const UA_NodeId sample = node(SAMPLE);
    UA_Double life = 3600000.0;
    UA_Float f = 1.0F;
    UA_UInt32 u = 5;
    UA_Int32 i32 = 5;
    UA_UInt16 u16 = 5;
    UA_String str = UA_STRING("Plant");
    UA_ByteString bytes = UA_BYTESTRING("Plant");
    UA_LocalizedText text = UA_LOCALIZEDTEXT("en", "Plant");
    UA_Variant empty;
    UA_Variant_init(&empty);
    const struct {
        const char *name;
        UA_Variant v;
        gds_status want;
    } c[] = {
        {"KeyLifetime", scalar(&life, UA_TYPES_DOUBLE), GDS_OK}, /* a Duration is a Double */
        {"SecurityGroupId", scalar(&str, UA_TYPES_STRING), GDS_OK},
        {"MaxFutureKeyCount", scalar(&u, UA_TYPES_UINT32), GDS_OK},
        {"KeyLifetime", scalar(&f, UA_TYPES_FLOAT), GDS_EINVAL},
        {"KeyLifetime", scalar(&u, UA_TYPES_UINT32), GDS_EINVAL},
        {"KeyLifetime", array(&life, 1, UA_TYPES_DOUBLE), GDS_EINVAL},
        {"KeyLifetime", empty, GDS_EINVAL},
        {"SecurityGroupId", scalar(&bytes, UA_TYPES_BYTESTRING), GDS_EINVAL},
        {"SecurityGroupId", scalar(&text, UA_TYPES_LOCALIZEDTEXT), GDS_EINVAL},
        {"MaxFutureKeyCount", scalar(&i32, UA_TYPES_INT32), GDS_EINVAL},
        {"MaxFutureKeyCount", scalar(&u16, UA_TYPES_UINT16), GDS_EINVAL},
        {"MaxFutureKeyCount", empty_array(UA_TYPES_UINT32), GDS_EINVAL},
        {"NoSuchProperty", scalar(&u, UA_TYPES_UINT32), GDS_ENOTFOUND},
        {"", scalar(&u, UA_TYPES_UINT32), GDS_EINVAL},
        {NULL, scalar(&u, UA_TYPES_UINT32), GDS_EINVAL},
    };
    for(size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++)
        if(!CHECK(gds_server_set_property_value(s, &sample, 0, c[i].name, &c[i].v) == c[i].want))
            fprintf(stderr, "  ... value %zu\n", i);
    /* what was refused changed nothing */
    for(size_t i = 0; i < 3; i++)
        CHECK(value_is(s, sample, 0, c[i].name, &c[i].v));

    CHECK(gds_server_set_property_value(s, &sample, 99, "KeyLifetime", &c[0].v) == GDS_EINVAL);
    CHECK(gds_server_set_property_value(s, &sample, ns, "KeyLifetime", &c[0].v) == GDS_ENOTFOUND);
    CHECK(gds_server_set_property_value(s, &sample, 0, "KeyLifetime", NULL) == GDS_EINVAL);
    const UA_NodeId fresh = node(FRESH), var = property_id(s, sample, 0, "KeyLifetime");
    CHECK(gds_server_set_property_value(s, &fresh, 0, "KeyLifetime", &c[0].v) == GDS_ENOTFOUND);
    CHECK(gds_server_set_property_value(s, &var, 0, "KeyLifetime", &c[0].v) == GDS_EINVAL);
}

/* Which value fits which DataType and ValueRank, and which definition is
 * refused; every Property that is accepted holds its value. */
static void test_add_values(gds_server *s) {
    UA_UInt32 u[6] = {1, 2, 3, 4, 5, 6}, dims[2] = {2, 3}, wrong[2] = {2, 2};
    UA_Int32 state = 1;
    UA_DateTime now = UA_DateTime_now();
    UA_Argument a = arg("x", UA_NS0ID(STRING));
    UA_ExtensionObject any;
    UA_ExtensionObject_setValueNoDelete(&any, &a, &UA_TYPES[UA_TYPES_ARGUMENT]);
    UA_Variant square = array(u, 6, UA_TYPES_UINT32), crooked = square;
    square.arrayDimensions = dims;
    crooked.arrayDimensions = wrong;
    square.arrayDimensionsSize = crooked.arrayDimensionsSize = 2;
    const UA_Variant one = scalar(u, UA_TYPES_UINT32), six = array(u, 6, UA_TYPES_UINT32);
    const struct {
        UA_UInt32 type;
        UA_Int32 rank;
        UA_Variant v;
        gds_status want;
    } c[] = {
        {UA_NS0ID_UINT32, UA_VALUERANK_SCALAR, one, GDS_OK},
        {UA_NS0ID_UINT32, UA_VALUERANK_ONE_DIMENSION, six, GDS_OK},
        {UA_NS0ID_UINT32, UA_VALUERANK_ONE_DIMENSION, empty_array(UA_TYPES_UINT32), GDS_OK},
        {UA_NS0ID_UINT32, UA_VALUERANK_TWO_DIMENSIONS, square, GDS_OK},
        {UA_NS0ID_UINT32, UA_VALUERANK_ANY, one, GDS_OK},
        {UA_NS0ID_UINT32, UA_VALUERANK_ONE_OR_MORE_DIMENSIONS, square, GDS_OK},
        {UA_NS0ID_UINT32, UA_VALUERANK_SCALAR_OR_ONE_DIMENSION, six, GDS_OK},
        {UA_NS0ID_NUMBER, UA_VALUERANK_SCALAR, one, GDS_OK}, /* a subtype */
        {UA_NS0ID_UTCTIME, UA_VALUERANK_SCALAR, scalar(&now, UA_TYPES_DATETIME), GDS_OK},
        {UA_NS0ID_SERVERSTATE, UA_VALUERANK_SCALAR, scalar(&state, UA_TYPES_INT32), GDS_OK},
        {UA_NS0ID_ARGUMENT, UA_VALUERANK_SCALAR, scalar(&a, UA_TYPES_ARGUMENT), GDS_OK},
        {UA_NS0ID_STRUCTURE, UA_VALUERANK_SCALAR, scalar(&a, UA_TYPES_ARGUMENT), GDS_OK},

        {UA_NS0ID_UINT32, UA_VALUERANK_SCALAR, six, GDS_EINVAL},
        {UA_NS0ID_UINT32, UA_VALUERANK_ONE_DIMENSION, one, GDS_EINVAL},
        {UA_NS0ID_UINT32, UA_VALUERANK_ONE_DIMENSION, square, GDS_EINVAL},
        {UA_NS0ID_UINT32, UA_VALUERANK_TWO_DIMENSIONS, six, GDS_EINVAL},
        {UA_NS0ID_UINT32, UA_VALUERANK_TWO_DIMENSIONS, crooked, GDS_EINVAL},
        {UA_NS0ID_UINT32, UA_VALUERANK_ONE_OR_MORE_DIMENSIONS, one, GDS_EINVAL},
        {UA_NS0ID_UINT32, UA_VALUERANK_SCALAR_OR_ONE_DIMENSION, square, GDS_EINVAL},
        {UA_NS0ID_UINT32, GDS_MAX_PROPERTY_DIMENSIONS + 1, six, GDS_EINVAL},
        {UA_NS0ID_UINT32, -4, one, GDS_EINVAL}, /* no such ValueRank */
        {UA_NS0ID_INT32, UA_VALUERANK_SCALAR, one, GDS_EINVAL},
        {UA_NS0ID_SERVERSTATE, UA_VALUERANK_SCALAR, one, GDS_EINVAL},
        /* a structure of a type the reader could not know from the DataType */
        {UA_NS0ID_ARGUMENT, UA_VALUERANK_SCALAR, scalar(&any, UA_TYPES_EXTENSIONOBJECT),
         GDS_EINVAL},
        {UA_NS0ID_SERVER, UA_VALUERANK_SCALAR, one, GDS_EINVAL}, /* not a DataType */
        {999999, UA_VALUERANK_SCALAR, one, GDS_EINVAL},          /* unknown */
    };
    const UA_NodeId sample = node(SAMPLE);
    for(size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        char name[32];
        (void)snprintf(name, sizeof(name), "Value%zu", i);
        gds_property_def d =
            property(sample, ns, name, UA_NODEID_NUMERIC(0, c[i].type), c[i].v);
        d.valueRank = c[i].rank;
        bool ok = CHECK(gds_server_add_property(s, &d) == c[i].want);
        UA_NodeId id = property_id(s, sample, ns, name);
        if(c[i].want == GDS_OK)
            ok = CHECK(value_is(s, sample, ns, name, &c[i].v)) && ok;
        else
            ok = CHECK(UA_NodeId_isNull(&id)) && ok;
        if(!ok)
            fprintf(stderr, "  ... value %zu\n", i);
    }

    /* what open62541 itself would let through, when set as when added: a
     * ByteString it turns into a Byte array, and a structure in an
     * ExtensionObject (Value10 holds an Argument) */
    UA_ByteString text = UA_BYTESTRING("bytes");
    const UA_Variant byteString = scalar(&text, UA_TYPES_BYTESTRING);
    gds_property_def d = property(sample, ns, "Bytes", UA_NS0ID(BYTE), empty_array(UA_TYPES_BYTE));
    CHECK(gds_server_add_property(s, &d) == GDS_OK);
    CHECK(gds_server_set_property_value(s, &sample, ns, "Bytes", &byteString) == GDS_EINVAL);
    CHECK(value_is(s, sample, ns, "Bytes", &d.value));
    const UA_Variant wrapped = scalar(&any, UA_TYPES_EXTENSIONOBJECT);
    CHECK(gds_server_set_property_value(s, &sample, ns, "Value10", &wrapped) == GDS_EINVAL);
}

static void test_add_property(gds_server *s) {
    const UA_NodeId sample = node(SAMPLE);
    char text[] = "first";
    UA_String str = UA_STRING(text), kept = UA_STRING("first");
    UA_Variant want = scalar(&kept, UA_TYPES_STRING);
    gds_property_def d =
        property(sample, ns, "Site", UA_NS0ID(STRING), scalar(&str, UA_TYPES_STRING));
    d.propertyId = node(30);
    CHECK(gds_server_add_property(s, &d) == GDS_OK);
    memset(text, 'x', sizeof(text) - 1); /* the value was copied */
    CHECK(value_is(s, sample, ns, "Site", &want));
    UA_NodeId id = property_id(s, sample, ns, "Site");
    CHECK(UA_NodeId_equal(&id, &d.propertyId));
    UA_Byte access = 0;
    CHECK_EQ_INT(UA_Server_readAccessLevel(gds_server_ua(s), id, &access), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(access, UA_ACCESSLEVELMASK_READ);
    UA_NodeId type;
    CHECK_EQ_INT(targets(s, id, UA_NS0ID(HASTYPEDEFINITION), 0, "PropertyType", &type), 1);

    CHECK(gds_server_add_property(s, &d) == GDS_EEXISTS);
    d.propertyId = UA_NODEID_NULL;
    CHECK(gds_server_add_property(s, &d) == GDS_EEXISTS); /* the BrowseName */
    d.nsIndex = 0;
    d.propertyId = node(30);
    CHECK(gds_server_add_property(s, &d) == GDS_EEXISTS); /* the NodeId */
    d.propertyId = UA_NODEID_NULL;
    CHECK(gds_server_add_property(s, &d) == GDS_OK); /* 0:Site is another name */
    id = property_id(s, sample, 0, "Site");
    CHECK(id.namespaceIndex == ns && id.identifier.numeric != 0);

    d.name = "More";
    d.nsIndex = 99;
    CHECK(gds_server_add_property(s, &d) == GDS_EINVAL);
    d.nsIndex = ns;
    d.objectId = node(FRESH);
    CHECK(gds_server_add_property(s, &d) == GDS_ENOTFOUND);
    d.objectId = id;
    CHECK(gds_server_add_property(s, &d) == GDS_EINVAL); /* a Property of a Property */
    d.objectId = sample;
    d.propertyId = UA_NODEID_NUMERIC(s->ns, FRESH);
    CHECK(gds_server_add_property(s, &d) == GDS_EDENIED);
    d.propertyId = UA_NODEID_NULL;
    d.name = "";
    CHECK(gds_server_add_property(s, &d) == GDS_EINVAL);
    d.name = "More";
    d.abi_major++;
    CHECK(gds_server_add_property(s, &d) == GDS_EINVAL);
    d.abi_major--;
    d.struct_size = offsetof(gds_property_def, valueRank);
    CHECK(gds_server_add_property(s, &d) == GDS_EINVAL);
    CHECK(gds_server_add_property(s, NULL) == GDS_EINVAL);
    id = property_id(s, sample, ns, "More");
    CHECK(UA_NodeId_isNull(&id));
}

/* A Boolean whose value depends on the reader has none to set. */
static void test_role_boolean(gds_server *s) {
    const UA_NodeId sample = node(SAMPLE);
    UA_Boolean no = false;
    gds_property_def d =
        property(sample, ns, "UserWritable", UA_NS0ID(BOOLEAN), scalar(&no, UA_TYPES_BOOLEAN));
    CHECK(gds_server_add_property(s, &d) == GDS_OK);
    CHECK(gds_server_set_property_value(s, &sample, ns, "UserWritable", &d.value) == GDS_OK);
    UA_NodeId id = property_id(s, sample, ns, "UserWritable");
    CHECK(gds_server_set_role_boolean(s, &id, &operator, 1) == GDS_OK);
    CHECK(gds_server_set_property_value(s, &sample, ns, "UserWritable", &d.value) == GDS_EINVAL);
}

/* Namespace 0: only on an object the embedder added there, and with the
 * NodeId that the standard gives the Property. */
static void test_ns0(gds_server *s) {
    const UA_NodeId server = UA_NS0ID(SERVER), pubsub = UA_NS0ID(PUBLISHSUBSCRIBE);
    UA_String profile =
        UA_STRING("http://opcfoundation.org/UA-Profile/Authentication/mqtt-username");
    gds_property_def d = property(pubsub, 0, "SupportedTransportProfiles", UA_NS0ID(STRING),
                                  array(&profile, 1, UA_TYPES_STRING));
    CHECK(gds_server_add_property(s, &d) == GDS_EINVAL); /* no NodeId given */
    d.propertyId = UA_NS0ID(PUBLISHSUBSCRIBE_SUPPORTEDTRANSPORTPROFILES);
    CHECK(gds_server_add_property(s, &d) == GDS_ENOTFOUND);
    CHECK(gds_server_add_object(s, &pubsub, &server, "PublishSubscribe", NULL) == GDS_OK);
    CHECK(gds_server_add_property(s, &d) == GDS_OK);
    CHECK(gds_server_set_property_value(s, &pubsub, 0, d.name, &d.value) == GDS_OK);
    CHECK(value_is(s, pubsub, 0, d.name, &d.value));

    d.objectId = server;
    d.propertyId = node(FRESH);
    CHECK(gds_server_add_property(s, &d) == GDS_EDENIED);
    CHECK(gds_server_set_property_value(s, &server, 0, "ServerArray", &d.value) == GDS_EDENIED);

    /* the list of the embedder's objects there has an end */
    gds_status st = GDS_OK;
    UA_UInt32 id = 900000;
    for(; id < 900000 + GDS_MAX_NS0_OBJECTS && st == GDS_OK; id++) {
        UA_NodeId next = UA_NODEID_NUMERIC(0, id);
        st = gds_server_add_object(s, &next, &pubsub, "Many", NULL);
    }
    CHECK(st == GDS_ETOOBIG);
    CHECK_EQ_INT(id, 900000 + GDS_MAX_NS0_OBJECTS); /* PublishSubscribe is one of them */
    UA_NodeClass nc;
    CHECK(UA_Server_readNodeClass(gds_server_ua(s), UA_NODEID_NUMERIC(0, id - 1), &nc) ==
          UA_STATUSCODE_BADNODEIDUNKNOWN);
}

/* NodeIds 40 and 41 stay for test_standby. */
static void test_flags(gds_server *s) {
    static const uint32_t bad[] = {0x4u, 0x80u, 0x10000u /* an index without its bit */,
                                   GDS_METHOD_BROWSENAME_NS(99)};
    gds_method_def m = method(node(40), node(SAMPLE), "Check", 0, invalidate, NULL);
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        m.flags = bad[i];
        CHECK(gds_server_add_method(s, &m) == GDS_EINVAL);
    }
    CHECK(!gds_embed_bound(s, &m.methodId));
    UA_NodeId id;
    /* the namespace of the NodeId: as without the flag */
    m.flags = GDS_METHOD_BROWSENAME_NS(ns);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK_EQ_INT(targets(s, node(SAMPLE), UA_NS0ID(HASCOMPONENT), ns, "Check", &id), 1);
    /* another one, together with the other flag */
    m = method(node(41), node(SAMPLE), "Check", GDS_METHOD_READ_ONLY | GDS_METHOD_BROWSENAME_NS(0),
               invalidate, NULL);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK(only_method(s, node(SAMPLE), "Check", node(41)));
}

/* AddSecurityGroup and RemoveSecurityGroup are Mandatory, so open62541
 * references the type's own method nodes from every folder object. */
static void test_replaced(gds_server *s) {
    static const char *const add = "AddSecurityGroup", *const rem = "RemoveSecurityGroup";
    const UA_NodeId type = UA_NS0ID(SECURITYGROUPFOLDERTYPE), plain = node(PLAIN_FOLDER);
    const UA_NodeId typeAdd = UA_NS0ID(SECURITYGROUPFOLDERTYPE_ADDSECURITYGROUP);
    const UA_NodeId typeRem = UA_NS0ID(SECURITYGROUPFOLDERTYPE_REMOVESECURITYGROUP);
    /* the folder with its own two; the type and the other folder keep theirs */
    CHECK(only_method(s, node(FOLDER), add, node(ADD)));
    CHECK(only_method(s, node(FOLDER), rem, node(REMOVE)));
    CHECK(only_method(s, plain, add, typeAdd) && only_method(s, plain, rem, typeRem));
    CHECK(only_method(s, type, add, typeAdd) && only_method(s, type, rem, typeRem));

    /* ns:AddSecurityGroup is another BrowseName */
    gds_method_def m = method(node(50), plain, add, 0, invalidate, NULL);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK(only_method(s, plain, add, typeAdd));
    /* a call that fails replaces nothing and binds nothing */
    m = method(node(SAMPLE), plain, add, GDS_METHOD_BROWSENAME_NS(0), invalidate, NULL);
    CHECK(gds_server_add_method(s, &m) == GDS_EEXISTS);
    CHECK(only_method(s, plain, add, typeAdd));
    CHECK(!gds_embed_bound(s, &m.methodId));

    m = method(node(51), plain, add, GDS_METHOD_BROWSENAME_NS(0), invalidate, NULL);
    CHECK(gds_server_add_method(s, &m) == GDS_OK);
    CHECK(only_method(s, plain, add, node(51)));
    CHECK(only_method(s, plain, rem, typeRem) && only_method(s, type, add, typeAdd));
    /* and the type's does not come back */
    CHECK(gds_server_remove_node(s, &m.methodId) == GDS_OK);
    UA_NodeId id;
    CHECK_EQ_INT(targets(s, plain, UA_NS0ID(HASCOMPONENT), 0, add, &id), 0);
    CHECK(only_method(s, type, add, typeAdd));
}

/* ---- cases with real clients ---- */

static UA_StatusCode call(UA_Client *c, UA_NodeId object, UA_NodeId id, size_t n,
                          const UA_Variant *in, UA_NodeId *newNode) {
    size_t nOut = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = UA_Client_call(c, object, id, n, in, &nOut, &out);
    if(newNode && r == UA_STATUSCODE_GOOD &&
       CHECK(nOut == 2 && UA_Variant_hasScalarType(&out[1], &UA_TYPES[UA_TYPES_NODEID])))
        *newNode = *(UA_NodeId *)out[1].data; /* numeric */
    UA_Array_delete(out, nOut, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

/* The NodeId a client finds for the Property. */
static UA_NodeId find(UA_Client *c, UA_NodeId object, UA_UInt16 nameNs, const char *name) {
    UA_RelativePathElement el;
    UA_RelativePathElement_init(&el);
    el.referenceTypeId = UA_NS0ID(HASPROPERTY);
    el.targetName = UA_QUALIFIEDNAME(nameNs, (char *)(uintptr_t)name);
    UA_BrowsePath bp;
    UA_BrowsePath_init(&bp);
    bp.startingNode = object;
    bp.relativePath.elements = &el;
    bp.relativePath.elementsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePaths = &bp;
    req.browsePathsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsResponse res =
        UA_Client_Service_translateBrowsePathsToNodeIds(c, req);
    UA_NodeId id = UA_NODEID_NULL;
    if(res.resultsSize == 1 && res.results[0].targetsSize == 1)
        id = res.results[0].targets[0].targetId.nodeId; /* numeric */
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&res);
    return id;
}

static UA_DataValue read_node(UA_Client *c, UA_NodeId id) {
    UA_ReadValueId rvi;
    UA_ReadValueId_init(&rvi);
    rvi.nodeId = id;
    rvi.attributeId = UA_ATTRIBUTEID_VALUE;
    return UA_Client_read(c, &rvi);
}

static bool reads(UA_Client *c, UA_NodeId object, UA_UInt16 nameNs, const char *name,
                  const UA_Variant *want) {
    UA_DataValue dv = read_node(c, find(c, object, nameNs, name));
    bool same = (!dv.hasStatus || dv.status == UA_STATUSCODE_GOOD) && dv.hasValue &&
                same_encoding(&dv.value, want);
    UA_DataValue_clear(&dv);
    return same;
}

/* AddSecurityGroup's arguments, the values of the new object's Properties */
typedef struct {
    UA_String id, policy;
    UA_Double life;
    UA_UInt32 future, past;
    UA_Variant in[N_PROPERTIES];
} group_args;

static void args_init(group_args *a, const char *id, UA_Double life, UA_UInt32 future) {
    a->id = UA_STRING((char *)(uintptr_t)id);
    a->policy = UA_STRING(POLICY);
    a->life = life;
    a->future = future;
    a->past = 2;
    a->in[0] = scalar(&a->id, UA_TYPES_STRING);
    a->in[1] = scalar(&a->life, UA_TYPES_DOUBLE);
    a->in[2] = scalar(&a->policy, UA_TYPES_STRING);
    a->in[3] = scalar(&a->future, UA_TYPES_UINT32);
    a->in[4] = scalar(&a->past, UA_TYPES_UINT32);
}

/* The calls of one group: with the Role by either MethodId, without it by
 * neither; only its own Rotations Property moves. */
static void test_methods(UA_Client *op, UA_Client *plain, UA_NodeId group, UA_NodeId other) {
    const UA_UInt32 n = group.identifier.numeric - GROUP_BASE;
    const UA_NodeId own[] = {node(ROTATE_BASE + n), node(INVALIDATE_BASE + n)};
    const UA_NodeId typed[] = {UA_NS0ID(SECURITYGROUPTYPE_FORCEKEYROTATION),
                               UA_NS0ID(SECURITYGROUPTYPE_INVALIDATEKEYS)};
    for(size_t i = 0; i < 2; i++) {
        CHECK_EQ_INT(call(plain, group, own[i], 0, NULL, NULL),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
        CHECK_EQ_INT(call(plain, group, typed[i], 0, NULL, NULL),
                     UA_STATUSCODE_BADUSERACCESSDENIED);
    }
    CHECK_EQ_INT(__atomic_load_n(&rotations, __ATOMIC_RELAXED), 0);
    CHECK_EQ_INT(__atomic_load_n(&invalidations, __ATOMIC_RELAXED), 0);
    for(size_t i = 0; i < 2; i++) {
        CHECK_EQ_INT(call(op, group, own[i], 0, NULL, NULL), UA_STATUSCODE_GOOD);
        CHECK_EQ_INT(call(op, group, typed[i], 0, NULL, NULL), UA_STATUSCODE_GOOD);
    }
    CHECK_EQ_INT(__atomic_load_n(&rotations, __ATOMIC_RELAXED), 2);
    CHECK_EQ_INT(__atomic_load_n(&invalidations, __ATOMIC_RELAXED), 2);
    UA_UInt32 two = 2, zero = 0;
    UA_Variant v2 = scalar(&two, UA_TYPES_UINT32), v0 = scalar(&zero, UA_TYPES_UINT32);
    CHECK(reads(plain, group, ns, "Rotations", &v2));
    CHECK(reads(plain, other, ns, "Rotations", &v0));
    /* a method of one group on another */
    CHECK_EQ_INT(call(op, other, own[0], 0, NULL, NULL), UA_STATUSCODE_BADMETHODINVALID);
}

/* GDS_METHOD_READ_ONLY keeps its meaning beside a BrowseName namespace. */
static void test_standby(gds_server *s, UA_Client *op) {
    const UA_NodeId sample = node(SAMPLE), writes = node(40), readOnly = node(41);
    CHECK(gds_server_set_role(s, GDS_NODE_STANDBY, 100, 0) == GDS_OK);
    CHECK_EQ_INT(call(op, sample, writes, 0, NULL, NULL), UA_STATUSCODE_BADINVALIDSTATE);
    CHECK_EQ_INT(call(op, sample, readOnly, 0, NULL, NULL), UA_STATUSCODE_GOOD);
    CHECK(gds_server_set_role(s, GDS_NODE_PRIMARY, 255, 0) == GDS_OK);
    CHECK_EQ_INT(call(op, sample, writes, 0, NULL, NULL), UA_STATUSCODE_GOOD);
}

/* The SourceTimestamp is the time of the change, not of the read. */
static void test_timestamp(gds_server *s, UA_Client *c, UA_NodeId group) {
    const UA_NodeId id = find(c, group, 0, "MaxPastKeyCount");
    UA_DataValue a = read_node(c, id);
    CHECK(usleep(20000) == 0);
    UA_DataValue b = read_node(c, id);
    CHECK(a.hasSourceTimestamp && b.hasSourceTimestamp && a.sourceTimestamp == b.sourceTimestamp);
    UA_UInt32 past = 7;
    UA_Variant v = scalar(&past, UA_TYPES_UINT32);
    UA_DateTime before = UA_DateTime_now();
    CHECK(gds_server_set_property_value(s, &group, 0, "MaxPastKeyCount", &v) == GDS_OK);
    UA_DateTime after = UA_DateTime_now();
    UA_DataValue d = read_node(c, id);
    CHECK(d.hasValue && same_encoding(&d.value, &v));
    CHECK(d.sourceTimestamp >= before && d.sourceTimestamp <= after);
    CHECK(before > b.sourceTimestamp);
    UA_DataValue_clear(&a);
    UA_DataValue_clear(&b);
    UA_DataValue_clear(&d);
    /* the address space is read-only for a client */
    past = 99;
    CHECK_EQ_INT(UA_Client_writeValueAttribute(c, id, &v), UA_STATUSCODE_BADNOTWRITABLE);
    past = 7;
    CHECK(reads(c, group, 0, "MaxPastKeyCount", &v));
}

/* Deleted: neither the object nor its methods or Properties answer. */
static void test_removed(gds_server *s, UA_Client *op, UA_NodeId group) {
    const UA_UInt32 n = group.identifier.numeric - GROUP_BASE;
    const UA_NodeId prop = find(op, group, 0, "KeyLifetime");
    const UA_NodeId rot = node(ROTATE_BASE + n);
    const UA_NodeId typeRot = UA_NS0ID(SECURITYGROUPTYPE_FORCEKEYROTATION);
    UA_Double life = 1.0;
    UA_Variant v = scalar(&life, UA_TYPES_DOUBLE), in = scalar(&group, UA_TYPES_NODEID);
    CHECK(!UA_NodeId_isNull(&prop));
    CHECK_EQ_INT(call(op, node(FOLDER), node(REMOVE), 1, &in, NULL), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(call(op, group, typeRot, 0, NULL, NULL), UA_STATUSCODE_BADNODEIDUNKNOWN);
    /* its own method went with it: the MethodId is checked first */
    CHECK_EQ_INT(call(op, group, rot, 0, NULL, NULL), UA_STATUSCODE_BADMETHODINVALID);
    CHECK(!gds_embed_bound(s, &rot));
    UA_DataValue dv = read_node(op, prop);
    CHECK(dv.hasStatus && dv.status == UA_STATUSCODE_BADNODEIDUNKNOWN);
    UA_DataValue_clear(&dv);
    CHECK(gds_server_set_property_value(s, &group, 0, "KeyLifetime", &v) == GDS_ENOTFOUND);
    CHECK_EQ_INT(call(op, node(FOLDER), node(REMOVE), 1, &in, NULL), UA_STATUSCODE_BADNOTFOUND);
}

/* ---- a value that is written while a client reads it ---- */

typedef struct {
    gds_server *s;
    UA_NodeId group;
    UA_UInt32 written;
    gds_status last;
} writer;

/* Every element holds the number of the write; ends when the object is
 * gone. */
static void *write_values(void *arg_) {
    writer *w = arg_;
    UA_UInt32 v[FILL];
    const UA_Variant var = array(v, FILL, UA_TYPES_UINT32);
    for(UA_UInt32 n = 1; w->last == GDS_OK; n++) {
        for(size_t i = 0; i < FILL; i++)
            v[i] = n;
        w->last = gds_server_set_property_value(w->s, &w->group, ns, "Fill", &var);
        if(w->last == GDS_OK)
            __atomic_store_n(&w->written, n, __ATOMIC_RELEASE);
        (void)usleep(200); /* let the server thread have its lock */
    }
    return NULL;
}

/* One read: all elements alike, and not older than the value before. */
static bool whole(const UA_DataValue *dv, UA_UInt32 *last, UA_DateTime *when) {
    if(!dv->hasValue || !dv->hasSourceTimestamp ||
       !UA_Variant_hasArrayType(&dv->value, &UA_TYPES[UA_TYPES_UINT32]) ||
       dv->value.arrayLength != FILL)
        return false;
    const UA_UInt32 *v = dv->value.data;
    for(size_t i = 1; i < FILL; i++)
        if(v[i] != v[0])
            return false;
    /* a new value has a new timestamp, the same value keeps it */
    bool ok = v[0] > *last ? dv->sourceTimestamp > *when
                           : v[0] == *last && (*last == 0 || dv->sourceTimestamp == *when);
    *last = v[0];
    *when = dv->sourceTimestamp;
    return ok;
}

static void test_write_while_read(gds_server *s, UA_Client *op, UA_NodeId group) {
    static const UA_UInt32 zeros[FILL];
    gds_property_def d = property(group, ns, "Fill", UA_NS0ID(UINT32),
                                  array(zeros, FILL, UA_TYPES_UINT32));
    CHECK(gds_server_add_property(s, &d) == GDS_OK);
    const UA_NodeId id = find(op, group, ns, "Fill");
    writer w = {s, group, 0, GDS_OK};
    pthread_t t;
    if(!CHECK(pthread_create(&t, NULL, write_values, &w) == 0))
        return;
    UA_UInt32 last = 0, changes = 0;
    UA_DateTime when = 0;
    const UA_DateTime end = UA_DateTime_nowMonotonic() + CHANGES_WAIT * UA_DATETIME_SEC;
    bool ok = true;
    for(int i = 0; ok && (i < READS || changes < CHANGES) && UA_DateTime_nowMonotonic() < end; i++) {
        UA_DataValue dv = read_node(op, id);
        UA_UInt32 was = last;
        ok = CHECK(whole(&dv, &last, &when));
        changes += last != was;
        UA_DataValue_clear(&dv);
    }
    CHECK(changes >= CHANGES); /* the value did change under the reader */
    CHECK(__atomic_load_n(&w.written, __ATOMIC_ACQUIRE) >= last);
    /* the object goes while its Property is written */
    UA_Variant in = scalar(&group, UA_TYPES_NODEID);
    CHECK_EQ_INT(call(op, node(FOLDER), node(REMOVE), 1, &in, NULL), UA_STATUSCODE_GOOD);
    (void)pthread_join(t, NULL);
    CHECK(w.last == GDS_ENOTFOUND);
}

static void test_clients(gds_server *s, UA_Client *op, UA_Client *plain) {
    const UA_NodeId folder = node(FOLDER);
    const UA_NodeId typeAdd = UA_NS0ID(SECURITYGROUPFOLDERTYPE_ADDSECURITYGROUP);
    group_args a, b;
    args_init(&a, "Plant", 3600000.0, 5);
    args_init(&b, "Office", 60000.0, 9);
    UA_NodeId one = UA_NODEID_NULL, two = UA_NODEID_NULL;
    size_t bound = s->nBindings;

    CHECK_EQ_INT(call(plain, folder, node(ADD), N_PROPERTIES, a.in, &one),
                 UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(__atomic_load_n(&groups, __ATOMIC_RELAXED), 0);
    CHECK_EQ_INT(call(op, folder, node(ADD), N_PROPERTIES, a.in, &one), UA_STATUSCODE_GOOD);
    /* the type's MethodId reaches the method that took its place */
    CHECK_EQ_INT(call(op, folder, typeAdd, N_PROPERTIES, b.in, &two), UA_STATUSCODE_GOOD);
    CHECK_EQ_INT(__atomic_load_n(&groups, __ATOMIC_RELAXED), 2);
    for(size_t i = 0; i < N_PROPERTIES; i++) {
        CHECK(reads(op, one, 0, PROPERTIES[i], &a.in[i]));
        CHECK(reads(plain, one, 0, PROPERTIES[i], &a.in[i]));
        CHECK(reads(plain, two, 0, PROPERTIES[i], &b.in[i]));
    }
    test_methods(op, plain, one, two);
    test_standby(s, op);
    test_timestamp(s, op, one);
    test_removed(s, op, one);
    for(size_t i = 0; i < N_PROPERTIES; i++) /* the other one is untouched */
        CHECK(reads(plain, two, 0, PROPERTIES[i], &b.in[i]));
    test_write_while_read(s, op, two);
    CHECK_EQ_INT(s->nBindings, bound);
    CHECK_EQ_INT(s->nPerms, 0);
}

/* ---- clients and the server thread (as test_dialogs.c) ---- */

static UA_Client *connect_as(const char *user, const char *url, UA_ByteString *serverCert) {
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=typed client"), UA_STRING_STATIC("O=OpenGDS")};
    UA_String san[] = {UA_STRING_STATIC("URI:" CLIENT_URI), UA_STRING_STATIC("DNS:localhost")};
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(UA_LOGLEVEL_WARNING);
    UA_Client *c = NULL;
    if(UA_CreateCertificate(UA_Log_Stdout, subject, 2, san, 2, UA_CERTIFICATEFORMAT_DER, NULL,
                            &key, &cert) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefault(&cfg) == UA_STATUSCODE_GOOD &&
       UA_ClientConfig_setDefaultEncryption(&cfg, cert, key, serverCert, 1, NULL, 0) ==
           UA_STATUSCODE_GOOD) {
        cfg.timeout = CLIENT_TIMEOUT_MS;
        cfg.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri =
            UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
        c = UA_Client_newWithConfig(&cfg);
    }
    if(!c)
        UA_ClientConfig_clear(&cfg);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    UA_StatusCode r = UA_STATUSCODE_BADINTERNALERROR;
    for(int i = 0; c && i < 50 && r != UA_STATUSCODE_GOOD; i++) {
        r = UA_Client_connectUsername(c, url, user, PASSWORD);
        if(r != UA_STATUSCODE_GOOD)
            (void)usleep(100000);
    }
    if(c && !CHECK_EQ_INT(r, UA_STATUSCODE_GOOD)) {
        UA_Client_delete(c);
        c = NULL;
    }
    return c;
}

static void disconnect(UA_Client *c) {
    if(c) {
        (void)UA_Client_disconnect(c);
        UA_Client_delete(c);
    }
}

static UA_Boolean running = true;
static gds_status runResult = GDS_EIO;

static void *loop_main(void *s) {
    runResult = gds_server_run(s, &running);
    return NULL;
}

static void stop_cb(UA_Server *ua, void *data) {
    (void)ua;
    *(UA_Boolean *)data = false;
}

static bool write_users(const char *dir, gds_users *u) {
    char path[1024], cred[256], text[1024];
    static const uint8_t pw[] = PASSWORD;
    if(!CHECK(gds_path(path, sizeof(path), "%s/users", dir) == GDS_OK) ||
       !CHECK(gds_password_hash(pw, sizeof(pw) - 1, 10000, cred, sizeof(cred)) == GDS_OK))
        return false;
    int n = snprintf(text, sizeof(text), "op Operator %s\nplain - %s\n", cred, cred);
    return CHECK(n > 0 && (size_t)n < sizeof(text)) &&
           CHECK(gds_file_write_atomic(path, text, (size_t)n, 0600) == GDS_OK) &&
           CHECK(gds_users_load(path, u) == GDS_OK);
}

static void served(gds_server *s, UA_ByteString *serverCert, UA_UInt16 port) {
    pthread_t t;
    if(!CHECK(pthread_create(&t, NULL, loop_main, s) == 0))
        return;
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://127.0.0.1:%u", (unsigned)port);
    UA_Client *op = connect_as("op", url, serverCert);
    UA_Client *plain = connect_as("plain", url, serverCert);
    if(CHECK(op && plain))
        test_clients(s, op, plain);
    disconnect(op);
    disconnect(plain);
    (void)UA_Server_addTimedCallback(gds_server_ua(s), stop_cb, &running,
                                     UA_DateTime_nowMonotonic(), NULL);
    (void)pthread_join(t, NULL);
    CHECK_EQ_INT(runResult, GDS_OK);
}

int main(int argc, char **argv) {
    if(argc != 2) {
        fprintf(stderr, "usage: %s <dir>\n", argv[0]);
        return 2;
    }
    /* clients and server share this process (see test_audit.c) */
    CHECK(setenv("TZ", "UTC", 1) == 0);
    tzset();
    char db[1024], caDir[1024];
    CHECK(gds_mkdirs(argv[1], 0700) == GDS_OK);
    CHECK(gds_path(db, sizeof(db), "%s/store.db", argv[1]) == GDS_OK);
    CHECK(gds_path(caDir, sizeof(caDir), "%s/ca", argv[1]) == GDS_OK);
    (void)unlink(db);

    static uint8_t pw[] = "typed-objects-test-passphrase";
    static gds_buf pass = {pw, sizeof(pw) - 1};
    gds_ca_config cc;
    gds_ca_config_init(&cc);
    cc.dir = caDir;
    cc.caKeyBits = 2048;
    cc.keyPassphrase = &pass;
    gds_ca *ca = NULL;
    gds_store *st = NULL;
    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    UA_String subject[] = {UA_STRING_STATIC("CN=OpenGDS typed objects test")};
    UA_String san[] = {UA_STRING_STATIC("URI:" TEST_URI), UA_STRING_STATIC("DNS:localhost")};
    static gds_users users;
    if(!CHECK(gds_ca_openssl_open(&cc, &ca) == GDS_OK) || !CHECK(gds_store_open(db, &st) == GDS_OK) ||
       !CHECK(UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 2, UA_CERTIFICATEFORMAT_DER,
                                   NULL, &key, &cert) == UA_STATUSCODE_GOOD) ||
       !write_users(argv[1], &users))
        return CHECK_DONE();

    UA_UInt16 port = (UA_UInt16)(9000 + getpid() % 1000);
    gds_server_config cfg = {0};
    cfg.port = port;
    cfg.loopbackOnly = true;
    cfg.applicationUri = TEST_URI;
    cfg.productUri = "urn:opengds:test";
    cfg.applicationName = "OpenGDS typed objects test";
    cfg.ownCert = (gds_buf){cert.data, cert.length};
    cfg.ownKey = (gds_buf){key.data, key.length};
    cfg.store = st;
    cfg.ca = ca;
    cfg.users = &users;
    cfg.approval = GDS_APPROVE_ALL;

    gds_server *s = NULL;
    if(CHECK(gds_server_new(&cfg, &s) == GDS_OK) && s) {
        setup(s);
        test_set_value(s);
        test_add_values(s);
        test_add_property(s);
        test_role_boolean(s);
        test_ns0(s);
        test_flags(s);
        test_replaced(s);
        served(s, &cert, port);
    }
    gds_server_delete(s);

    gds_store_close(st);
    UA_ByteString_clear(&cert);
    UA_ByteString_clear(&key);
    gds_ca_close(ca);
    return CHECK_DONE();
}
