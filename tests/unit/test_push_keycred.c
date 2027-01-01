/* OpenGDS unit test: a KeyCredential pushed with a secret the service encrypts
 * (push_keycred_run_cert, gdsc_keycred.c; OPC 10000-12 v1.05.07 §8.4, §8.5,
 * §8.6). One small server has both ends: KeyCredentialService Objects that
 * differ in their SecurityPolicyUris (one has none), which can answer "not
 * yet" (§8.5.4 Bad_NothingToDo) or ignore the certificate, and a
 * KeyCredentialConfiguration folder with an Object that has all Methods, one
 * without GetEncryptingKey and one whose UpdateCredential the user may not
 * call.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "check.h"
#include "client/gdsc_keycred.h"
#include "client_timeout.h"
#include "common/buf.h"
#include "common/enc_secret.h"
#include "common/limits.h"
#include "push/push_keycred.h"
#include "common/banned.h"

#define SECRET "a secret for the device"
#define ECC "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256"
#define RES_FULL "urn:opengds:test:broker:full"
#define RES_NOKEY "urn:opengds:test:broker:nokey"
#define RES_DENIED "urn:opengds:test:broker:denied"
#define PROFILE "http://opcfoundation.org/UA-Profile/Authentication/mqtt-username"

/* The device's certificate, its key, and the channel's view: the certificate
 * with another one after it */
static UA_ByteString devCert, devKey, caCert, caKey;
static EVP_PKEY *devPkey;
static gds_buf leaf, chain;

/* The service: what it is told to do, and what it was asked */
static struct {
    unsigned nothingToDo; /* FinishRequest answers Bad_NothingToDo this often */
    bool ignoreKey;       /* a plain secret, whatever certificate was sent */
    bool otherKey;        /* encrypts for caCert instead */
    bool longId;          /* a CredentialId longer than the client takes */
    /* writes the CertificateThumbprint anew */
    void (*retell)(char *thumb, size_t len);
    unsigned starts, finishes;
    UA_ByteString key;
    UA_String policy;
} svc;

/* The device */
static struct {
    UA_StatusCode answer; /* of UpdateCredential */
    unsigned updates, getKeys;
    UA_ByteString secret;
    char thumb[64], policy[128], id[64];
} dev;

static UA_NodeId deniedMethod;

static void put_str(const UA_String *s, char *out, size_t len) {
    out[0] = '\0';
    if(s->length && s->length < len) {
        memcpy(out, s->data, s->length);
        out[s->length] = '\0';
    }
}

#define METHOD(name)                                                                       \
    static UA_StatusCode name(UA_Server *server, const UA_NodeId *sessionId,               \
                              void *sessionContext, const UA_NodeId *methodId,             \
                              void *methodContext, const UA_NodeId *objectId,              \
                              void *objectContext, size_t inputSize,                       \
                              const UA_Variant *input, size_t outputSize,                  \
                              UA_Variant *output)
#define METHOD_UNUSED                                                                      \
    (void)server, (void)sessionId, (void)sessionContext, (void)methodId,                   \
        (void)methodContext, (void)objectId, (void)objectContext, (void)inputSize,         \
        (void)input, (void)outputSize, (void)output

METHOD(start_cb) {
    METHOD_UNUSED;
    svc.starts++;
    UA_ByteString_clear(&svc.key);
    UA_String_clear(&svc.policy);
    UA_StatusCode r = UA_ByteString_copy(input[1].data, &svc.key);
    r |= UA_String_copy(input[2].data, &svc.policy);
    UA_NodeId id = UA_NODEID_NUMERIC(1, 700);
    r |= UA_Variant_setScalarCopy(&output[0], &id, &UA_TYPES[UA_TYPES_NODEID]);
    return r;
}

METHOD(finish_cb) {
    METHOD_UNUSED;
    svc.finishes++;
    if(svc.nothingToDo) {
        svc.nothingToDo--;
        return UA_STATUSCODE_BADNOTHINGTODO;
    }
    static uint8_t plain[] = SECRET;
    gds_buf secret = {plain, sizeof(plain) - 1}, enc = {0};
    gds_buf key = {svc.key.data, svc.key.length};
    if(svc.otherKey) {
        key.data = caCert.data;
        key.len = caCert.length;
    }
    char thumb[GDS_SHA1_HEX] = "", policy[128] = "";
    if(svc.key.length && !svc.ignoreKey) {
        put_str(&svc.policy, policy, sizeof(policy));
        if(gds_enc_secret_rsa(policy, strlen(policy), &key, &secret, &enc) != GDS_OK ||
           gds_sha1_hex(&key, thumb) != GDS_OK) {
            gds_buf_free(&enc);
            return UA_STATUSCODE_BADINTERNALERROR;
        }
    }
    char told[128] = "";
    memcpy(told, thumb, sizeof(thumb));
    if(svc.retell && thumb[0])
        svc.retell(told, sizeof(told));
    static char tooLong[GDSC_KC_ID_MAX + 2];
    memset(tooLong, 'x', sizeof(tooLong) - 1);
    UA_String id = UA_STRING(svc.longId ? tooLong : "cred-1");
    UA_ByteString out = {enc.len ? enc.len : secret.len, enc.len ? enc.data : secret.data};
    UA_String tp = told[0] ? UA_STRING(told) : UA_STRING_NULL;
    UA_String pol = policy[0] ? UA_STRING(policy) : UA_STRING_NULL;
    UA_StatusCode r = UA_Variant_setScalarCopy(&output[0], &id, &UA_TYPES[UA_TYPES_STRING]);
    r |= UA_Variant_setScalarCopy(&output[1], &out, &UA_TYPES[UA_TYPES_BYTESTRING]);
    r |= UA_Variant_setScalarCopy(&output[2], &tp, &UA_TYPES[UA_TYPES_STRING]);
    r |= UA_Variant_setScalarCopy(&output[3], &pol, &UA_TYPES[UA_TYPES_STRING]);
    r |= UA_Variant_setArrayCopy(&output[4], NULL, 0, &UA_TYPES[UA_TYPES_NODEID]);
    gds_buf_free(&enc);
    return r;
}

METHOD(update_cb) {
    METHOD_UNUSED;
    dev.updates++;
    put_str(input[0].data, dev.id, sizeof(dev.id));
    UA_ByteString_clear(&dev.secret);
    UA_StatusCode r = UA_ByteString_copy(input[1].data, &dev.secret);
    put_str(input[2].data, dev.thumb, sizeof(dev.thumb));
    put_str(input[3].data, dev.policy, sizeof(dev.policy));
    return r == UA_STATUSCODE_GOOD ? dev.answer : r;
}

METHOD(getkey_cb) {
    METHOD_UNUSED;
    dev.getKeys++;
    UA_StatusCode r =
        UA_Variant_setScalarCopy(&output[0], &devCert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    r |= UA_Variant_setScalarCopy(&output[1], input[1].data, &UA_TYPES[UA_TYPES_STRING]);
    return r;
}

static UA_Boolean user_executable(UA_Server *server, UA_AccessControl *ac,
                                  const UA_NodeId *sessionId, void *sessionContext,
                                  const UA_NodeId *methodId, void *methodContext) {
    (void)server, (void)ac, (void)sessionId, (void)sessionContext, (void)methodContext;
    return !UA_NodeId_equal(methodId, &deniedMethod);
}

/* ---- the address space ---- */

static bool add_object(UA_Server *s, UA_NodeId id, UA_NodeId parent, const char *name) {
    UA_ObjectAttributes a = UA_ObjectAttributes_default;
    return UA_Server_addObjectNode(s, id, parent, UA_NS0ID(HASCOMPONENT),
                                   UA_QUALIFIEDNAME(1, (char *)(uintptr_t)name),
                                   UA_NS0ID(BASEOBJECTTYPE), a, NULL, NULL) ==
           UA_STATUSCODE_GOOD;
}

static bool add_property(UA_Server *s, UA_NodeId parent, UA_UInt16 ns, const char *name,
                         const void *v, size_t n, bool array) {
    UA_VariableAttributes a = UA_VariableAttributes_default;
    UA_UInt32 dims = 0;
    if(array) {
        UA_Variant_setArray(&a.value, (void *)(uintptr_t)v, n, &UA_TYPES[UA_TYPES_STRING]);
        a.valueRank = UA_VALUERANK_ONE_DIMENSION;
        a.arrayDimensions = &dims;
        a.arrayDimensionsSize = 1;
    } else {
        UA_Variant_setScalar(&a.value, (void *)(uintptr_t)v, &UA_TYPES[UA_TYPES_STRING]);
        a.valueRank = UA_VALUERANK_SCALAR;
    }
    a.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    return UA_Server_addVariableNode(s, UA_NODEID_NUMERIC(1, 0), parent, UA_NS0ID(HASPROPERTY),
                                     UA_QUALIFIEDNAME(ns, (char *)(uintptr_t)name),
                                     UA_NS0ID(PROPERTYTYPE), a, NULL, NULL) ==
           UA_STATUSCODE_GOOD;
}

/* A Method whose arguments are of any type */
static bool add_method(UA_Server *s, UA_NodeId id, UA_NodeId parent, UA_UInt16 ns,
                       const char *name, UA_MethodCallback cb, size_t inN, size_t outN) {
    UA_Argument args[8];
    for(size_t i = 0; i < 8; i++) {
        UA_Argument_init(&args[i]);
        args[i].name = UA_STRING("a");
        args[i].dataType = UA_NS0ID(BASEDATATYPE);
        args[i].valueRank = UA_VALUERANK_ANY;
    }
    UA_MethodAttributes a = UA_MethodAttributes_default;
    a.executable = true;
    a.userExecutable = true;
    return UA_Server_addMethodNode(s, id, parent, UA_NS0ID(HASCOMPONENT),
                                   UA_QUALIFIEDNAME(ns, (char *)(uintptr_t)name), a, cb, inN,
                                   args, outN, args, NULL, NULL) == UA_STATUSCODE_GOOD;
}

/* A KeyCredentialService ns=1;i=id; policies NULL: no SecurityPolicyUris */
static bool add_service(UA_Server *s, UA_UInt32 id, const char *name, const UA_String *policies,
                        size_t n) {
    UA_NodeId obj = UA_NODEID_NUMERIC(1, id);
    return add_object(s, obj, UA_NS0ID(OBJECTSFOLDER), name) &&
           (!policies || add_property(s, obj, 1, "SecurityPolicyUris", policies, n, true)) &&
           add_method(s, UA_NODEID_NUMERIC(1, id + 1), obj, 1, "StartRequest", start_cb, 4, 1) &&
           add_method(s, UA_NODEID_NUMERIC(1, id + 2), obj, 1, "FinishRequest", finish_cb, 2, 5);
}

static bool add_config(UA_Server *s, UA_UInt32 id, const char *name, const char *resource,
                       bool getKey) {
    UA_NodeId obj = UA_NODEID_NUMERIC(1, id);
    UA_String uri = UA_STRING((char *)(uintptr_t)resource);
    return add_object(s, obj, UA_NS0ID(KEYCREDENTIALCONFIGURATION), name) &&
           add_property(s, obj, 0, "ResourceUri", &uri, 1, false) &&
           add_method(s, UA_NODEID_NUMERIC(1, id + 1), obj, 0, "UpdateCredential", update_cb, 4,
                      0) &&
           (!getKey || add_method(s, UA_NODEID_NUMERIC(1, id + 2), obj, 0, "GetEncryptingKey",
                                  getkey_cb, 2, 2));
}

static bool fill(UA_Server *s) {
    UA_String listed[3] = {UA_STRING(GDS_POLICY_BASIC256SHA256), UA_STRING(ECC),
                           UA_STRING(GDS_POLICY_AES256_RSAPSS)};
    UA_String ecc = UA_STRING(ECC);
    deniedMethod = UA_NODEID_NUMERIC(1, 2201);
    return add_service(s, 1000, "listed", listed, 3) && add_service(s, 1100, "silent", NULL, 0) &&
           add_service(s, 1200, "ecc", &ecc, 1) && add_config(s, 2000, "full", RES_FULL, true) &&
           add_config(s, 2100, "nokey", RES_NOKEY, false) &&
           add_config(s, 2200, "denied", RES_DENIED, true);
}

/* ---- the cases ---- */

static gdsc_kc_service service(UA_UInt32 id) {
    gdsc_kc_service s;
    memset(&s, 0, sizeof(s));
    s.node = UA_NODEID_NUMERIC(1, id);
    s.ns = 1;
    return s;
}

typedef struct {
    UA_Client *c;
    gdsc_kc_service svc;
    unsigned pollSeconds;
} requester;

/* As gdsadm's */
static UA_StatusCode request(void *ctx, const gds_buf *publicKey, const char *policy,
                             gdsc_kc_credential *out) {
    requester *q = ctx;
    UA_NodeId id;
    UA_StatusCode r =
        gdsc_kc_start(q->c, &q->svc, "urn:opengds:test:device", publicKey, policy, &id);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_kc_finish(q->c, &q->svc, &id, q->pollSeconds, out, NULL);
    UA_NodeId_clear(&id);
    return r;
}

static void reset(void) {
    UA_ByteString_clear(&svc.key);
    UA_String_clear(&svc.policy);
    memset(&svc, 0, sizeof(svc));
    UA_ByteString_clear(&dev.secret);
    memset(&dev, 0, sizeof(dev));
}

/* What the device got decrypts with its key to SECRET, under its thumbprint */
static void check_secret(const char *policy) {
    char own[GDS_SHA1_HEX] = "";
    CHECK_EQ_INT(gds_sha1_hex(&leaf, own), GDS_OK);
    CHECK(strcmp(dev.thumb, own) == 0);
    CHECK(strcmp(dev.policy, policy) == 0);
    CHECK(strcmp(dev.id, "cred-1") == 0);
    gds_buf blob = {dev.secret.data, dev.secret.length}, out = {0};
    CHECK_EQ_INT(gds_enc_secret_rsa_decrypt(policy, strlen(policy), &leaf, devPkey, &blob, &out),
                 GDS_OK);
    CHECK(out.len == sizeof(SECRET) - 1 && memcmp(out.data, SECRET, out.len) == 0);
    gds_buf_free_secret(&out);
}

static gds_status push_from(UA_Client *c, UA_UInt32 from, const char *resource,
                            const char *policy, unsigned pollSeconds, push_kc_report *rep) {
    requester q = {c, service(from), pollSeconds};
    push_kc_job job;
    memset(&job, 0, sizeof(job));
    job.name = "mqtt";
    job.resourceUri = resource;
    job.profileUri = PROFILE;
    job.issueCtx = &q;
    job.serverCert = &chain;
    return push_keycred_run_cert(c, &job, policy, request, rep);
}

static gds_status push(UA_Client *c, const char *resource, const char *policy,
                       unsigned pollSeconds, push_kc_report *rep) {
    return push_from(c, 1000, resource, policy, pollSeconds, rep);
}

/* channel: the policy of the connection to the device; gds: of the Session
 * with the GDS */
static UA_StatusCode pick(UA_Client *c, UA_UInt32 id, const char *channel, const char *gds,
                          char *out) {
    gdsc_kc_service s = service(id);
    UA_String ch = channel ? UA_STRING((char *)(uintptr_t)channel) : UA_STRING_NULL;
    UA_String g = gds ? UA_STRING((char *)(uintptr_t)gds) : UA_STRING_NULL;
    return gdsc_kc_service_policy(c, &s, channel ? &ch : NULL, gds ? &g : NULL, out);
}

static void case_policy(UA_Client *c) {
    printf("the SecurityPolicy\n");
    char p[GDSC_KC_URI_MAX + 1];
    const char *gds = GDS_POLICY_AES128_RSAOAEP;
    CHECK_EQ_INT(pick(c, 1000, GDS_POLICY_AES256_RSAPSS, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, GDS_POLICY_AES256_RSAPSS) == 0); /* the channel's, listed last */
    CHECK_EQ_INT(pick(c, 1000, GDS_POLICY_AES128_RSAOAEP, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, GDS_POLICY_BASIC256SHA256) == 0); /* not listed: the first */
    CHECK_EQ_INT(pick(c, 1000, ECC, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, GDS_POLICY_BASIC256SHA256) == 0); /* listed, but not supported */
    CHECK_EQ_INT(pick(c, 1000, NULL, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, GDS_POLICY_BASIC256SHA256) == 0);
    CHECK_EQ_INT(pick(c, 1200, GDS_POLICY_AES256_RSAPSS, gds, p),
                 UA_STATUSCODE_BADSECURITYPOLICYREJECTED);

    printf("a service without SecurityPolicyUris\n"); /* §8.5.4 */
    CHECK_EQ_INT(pick(c, 1100, gds, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, gds) == 0);
    CHECK_EQ_INT(pick(c, 1100, GDS_POLICY_AES256_RSAPSS, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, gds) == 0);
    CHECK_EQ_INT(pick(c, 1100, NULL, gds, p), UA_STATUSCODE_GOOD);
    CHECK(strcmp(p, gds) == 0);
    CHECK_EQ_INT(pick(c, 1100, GDS_POLICY_AES256_RSAPSS, ECC, p),
                 UA_STATUSCODE_BADSECURITYPOLICYREJECTED);
    CHECK_EQ_INT(pick(c, 1100, GDS_POLICY_AES256_RSAPSS, NULL, p),
                 UA_STATUSCODE_BADSECURITYPOLICYREJECTED);
}

/* The GDS is asked for the policy of its Session, not for the device's */
static void case_no_policy_uris(UA_Client *c) {
    printf("StartRequest without SecurityPolicyUris\n");
    reset();
    char p[GDSC_KC_URI_MAX + 1];
    CHECK_EQ_INT(pick(c, 1100, GDS_POLICY_AES256_RSAPSS, GDS_POLICY_BASIC256SHA256, p),
                 UA_STATUSCODE_GOOD);
    push_kc_report rep;
    CHECK_EQ_INT(push_from(c, 1100, RES_FULL, p, 0, &rep), GDS_OK);
    UA_String b = UA_STRING(GDS_POLICY_BASIC256SHA256);
    CHECK(UA_String_equal(&svc.policy, &b));
    check_secret(GDS_POLICY_BASIC256SHA256);
}

static void case_encrypted_by_service(UA_Client *c) {
    printf("the service encrypts for the device\n");
    reset();
    push_kc_report rep;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_OK);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_NONE);
    CHECK(rep.updated);
    CHECK(strcmp(rep.policy, GDS_POLICY_AES256_RSAPSS) == 0);
    /* the certificate alone, without what followed it on the channel */
    CHECK(svc.key.length == leaf.len && memcmp(svc.key.data, leaf.data, leaf.len) == 0);
    CHECK_EQ_INT(dev.getKeys, 0);
    check_secret(GDS_POLICY_AES256_RSAPSS);

    printf("encrypted for another certificate\n");
    reset();
    svc.otherKey = true;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_CERTIFICATE);
    CHECK_EQ_INT(dev.updates, 0); /* of no use to the device */
    CHECK(!rep.updated && strcmp(rep.credentialId, "cred-1") == 0);

    printf("UpdateCredential refuses\n");
    reset();
    dev.answer = UA_STATUSCODE_BADCERTIFICATEINVALID;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_UPDATE);
    CHECK_EQ_INT(rep.failedCode, UA_STATUSCODE_BADCERTIFICATEINVALID);
    CHECK(!rep.updated && strcmp(rep.credentialId, "cred-1") == 0);
}

/* ---- CertificateThumbprint in other layouts (§8.5.6 fixes none) ---- */

/* in pairs with sep between them, letters in the other case */
static void in_pairs(char *thumb, size_t len, char sep) {
    char out[128];
    size_t n = 0;
    for(size_t i = 0; thumb[i] && n + 3 < sizeof(out); i++) {
        char c = thumb[i];
        if(c >= 'a' && c <= 'f')
            c = (char)(c - 'a' + 'A');
        else if(c >= 'A' && c <= 'F')
            c = (char)(c - 'A' + 'a');
        if(i && i % 2 == 0)
            out[n++] = sep;
        out[n++] = c;
    }
    out[n] = '\0';
    if(n < len)
        memcpy(thumb, out, n + 1);
}

static void with_colons(char *t, size_t len) { in_pairs(t, len, ':'); }
static void with_dashes(char *t, size_t len) { in_pairs(t, len, '-'); }
static void with_spaces(char *t, size_t len) { in_pairs(t, len, ' '); }
static void one_digit_less(char *t, size_t len) {
    (void)len;
    t[39] = '\0';
}
static void one_digit_more(char *t, size_t len) {
    (void)len;
    t[40] = '0';
    t[41] = '\0';
}
static void not_hex(char *t, size_t len) {
    (void)len;
    t[7] = 'g';
}
/* the right digits with something else after them */
static void trailing_text(char *t, size_t len) {
    (void)len;
    memcpy(t + 40, " (SHA1)", sizeof(" (SHA1)"));
}
static void only_separators(char *t, size_t len) {
    (void)len;
    memcpy(t, ": :", sizeof(": :"));
}
/* longer than the client takes */
static void very_long(char *t, size_t len) {
    memset(t, 'a', len - 1);
    t[len - 1] = '\0';
}

static void case_thumbprint(UA_Client *c) {
    printf("the thumbprint in other layouts\n");
    void (*const same[])(char *, size_t) = {with_colons, with_dashes, with_spaces};
    push_kc_report rep;
    for(size_t i = 0; i < 3; i++) {
        reset();
        svc.retell = same[i];
        CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_OK);
        CHECK_EQ_INT(dev.updates, 1);
    }

    printf("another certificate, with separators\n");
    reset();
    svc.otherKey = true;
    svc.retell = with_colons;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_CERTIFICATE);
    CHECK_EQ_INT(dev.updates, 0);

    printf("no thumbprint of 40 hex digits\n");
    void (*const bad[])(char *, size_t) = {one_digit_less, one_digit_more, not_hex,
                                           trailing_text, only_separators};
    for(size_t i = 0; i < 5; i++) {
        reset();
        svc.retell = bad[i];
        CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
        CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_THUMBPRINT);
        CHECK_EQ_INT(dev.updates, 0);
    }

    printf("a very long thumbprint\n");
    reset();
    svc.retell = very_long;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_ISSUE); /* the answer is not taken */
    CHECK_EQ_INT(rep.failedCode, UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED);
    CHECK_EQ_INT(dev.updates, 0);
}

/* What gdsadm says for each way a run ends */
static void case_advice(void) {
    printf("how to go on\n");
    static const struct {
        UA_StatusCode r;
        bool answered, waited;
        push_kc_end end;
        push_kc_next fresh, resumed;
        bool maybeCompleted;
    } t[] = {
        {UA_STATUSCODE_GOOD, true, false, PUSH_KC_END_ANSWERED, PUSH_KC_NEXT_AGAIN,
         PUSH_KC_NEXT_WITHOUT_ID, false},
        {UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED, true, true, PUSH_KC_END_ANSWERED,
         PUSH_KC_NEXT_AGAIN, PUSH_KC_NEXT_WITHOUT_ID, false},
        {UA_STATUSCODE_BADREQUESTNOTCOMPLETE, false, false, PUSH_KC_END_WAITING,
         PUSH_KC_NEXT_COMMAND, PUSH_KC_NEXT_COMMAND, false},
        {UA_STATUSCODE_BADNOTHINGTODO, false, true, PUSH_KC_END_WAITING, PUSH_KC_NEXT_COMMAND,
         PUSH_KC_NEXT_COMMAND, false},
        {UA_STATUSCODE_BADCONNECTIONCLOSED, false, true, PUSH_KC_END_LOST,
         PUSH_KC_NEXT_COMMAND, PUSH_KC_NEXT_COMMAND, true},
        {UA_STATUSCODE_BADSESSIONCLOSED, false, true, PUSH_KC_END_LOST, PUSH_KC_NEXT_COMMAND,
         PUSH_KC_NEXT_COMMAND, true},
        /* no answer to the first FinishRequest */
        {UA_STATUSCODE_BADCONNECTIONCLOSED, false, false, PUSH_KC_END_UNKNOWN,
         PUSH_KC_NEXT_COMMAND, PUSH_KC_NEXT_AS_IT_IS, true},
        {UA_STATUSCODE_BADTIMEOUT, false, false, PUSH_KC_END_UNKNOWN, PUSH_KC_NEXT_COMMAND,
         PUSH_KC_NEXT_AS_IT_IS, true},
        {UA_STATUSCODE_BADINVALIDSTATE, false, true, PUSH_KC_END_UNKNOWN, PUSH_KC_NEXT_COMMAND,
         PUSH_KC_NEXT_AS_IT_IS, true},
        {UA_STATUSCODE_BADINTERNALERROR, false, false, PUSH_KC_END_UNKNOWN,
         PUSH_KC_NEXT_COMMAND, PUSH_KC_NEXT_AS_IT_IS, true},
        {UA_STATUSCODE_BADUSERACCESSDENIED, false, false, PUSH_KC_END_REFUSED,
         PUSH_KC_NEXT_COMMAND, PUSH_KC_NEXT_NONE, false},
        {UA_STATUSCODE_BADNOTFOUND, false, true, PUSH_KC_END_REFUSED, PUSH_KC_NEXT_COMMAND,
         PUSH_KC_NEXT_NONE, false},
        {UA_STATUSCODE_BADREQUESTNOTALLOWED, false, true, PUSH_KC_END_REJECTED,
         PUSH_KC_NEXT_NONE, PUSH_KC_NEXT_NONE, false},
        {UA_STATUSCODE_BADINVALIDARGUMENT, false, false, PUSH_KC_END_GONE, PUSH_KC_NEXT_AGAIN,
         PUSH_KC_NEXT_WITHOUT_ID, false},
    };
    for(size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        gdsc_kc_finish_state state = {t[i].answered, t[i].waited};
        for(int resumed = 0; resumed < 2; resumed++) {
            push_kc_advice a = push_keycred_advice(t[i].r, &state, resumed);
            CHECK_EQ_INT(a.end, t[i].end);
            CHECK_EQ_INT(a.next, resumed ? t[i].resumed : t[i].fresh);
            CHECK_EQ_INT(a.maybeCompleted, t[i].maybeCompleted);
        }
    }
}

/* What gdsadm is told about how FinishRequest came to its status */
static void case_finish_state(UA_Client *c) {
    printf("gdsc_kc_finish: an answer it does not take, and a refusal\n");
    gdsc_kc_service s = service(1000);
    UA_NodeId id = UA_NODEID_NUMERIC(1, 700);
    gdsc_kc_credential cred;
    gdsc_kc_finish_state state;
    reset();
    svc.longId = true;
    CHECK_EQ_INT(gdsc_kc_finish(c, &s, &id, 0, &cred, &state),
                 UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED);
    CHECK(state.answered && !state.waited);
    reset();
    svc.nothingToDo = 100;
    CHECK_EQ_INT(gdsc_kc_finish(c, &s, &id, 0, &cred, &state), UA_STATUSCODE_BADNOTHINGTODO);
    CHECK(!state.answered && !state.waited);
    reset();
    svc.nothingToDo = 1;
    CHECK_EQ_INT(gdsc_kc_finish(c, &s, &id, 5, &cred, &state), UA_STATUSCODE_GOOD);
    CHECK(state.answered && state.waited);
    gdsc_kc_credential_clear(&cred);
}

static gds_status issue(void *ctx, char credentialId[GDSC_KC_ID_MAX + 1], gds_buf *secret) {
    (void)ctx;
    memcpy(credentialId, "cred-1", sizeof("cred-1"));
    return gds_buf_dup(SECRET, sizeof(SECRET) - 1, secret);
}

/* push_keycred_run, whose issue callback gives the plain secret */
static void case_plain_issue(UA_Client *c) {
    printf("push_keycred_run, no GetEncryptingKey, a chain on the channel\n");
    reset();
    push_kc_job job;
    memset(&job, 0, sizeof(job));
    job.name = "mqtt";
    job.resourceUri = RES_NOKEY;
    job.profileUri = PROFILE;
    job.issue = issue;
    job.serverCert = &chain;
    push_kc_report rep;
    CHECK_EQ_INT(push_keycred_run(c, &job, &rep), GDS_OK);
    check_secret(GDS_POLICY_AES256_RSAPSS);
}

static void case_no_encrypting_key(UA_Client *c) {
    printf("a plain secret, and no GetEncryptingKey\n");
    reset();
    svc.ignoreKey = true;
    push_kc_report rep;
    CHECK_EQ_INT(push(c, RES_NOKEY, GDS_POLICY_BASIC256SHA256, 0, &rep), GDS_OK);
    CHECK_EQ_INT(dev.updates, 1);
    check_secret(GDS_POLICY_BASIC256SHA256);

    printf("a plain secret, GetEncryptingKey there\n");
    reset();
    svc.ignoreKey = true;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_BASIC256SHA256, 0, &rep), GDS_OK);
    CHECK_EQ_INT(dev.getKeys, 1);
    check_secret(GDS_POLICY_AES256_RSAPSS);
}

static void case_not_allowed(UA_Client *c) {
    printf("the user may not call UpdateCredential\n");
    reset();
    push_kc_report rep;
    CHECK_EQ_INT(push(c, RES_DENIED, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_ACCESS);
    CHECK_EQ_INT(rep.failedCode, UA_STATUSCODE_BADUSERACCESSDENIED);
    CHECK_EQ_INT(svc.starts, 0);
    CHECK_EQ_INT(dev.updates, 0);

    printf("the same for a request made earlier\n"); /* gdsadm --request-id */
    reset();
    CHECK_EQ_INT(push(c, RES_DENIED, NULL, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_ACCESS);
    CHECK_EQ_INT(svc.finishes, 0); /* not collected */

    printf("no usable SecurityPolicy\n");
    reset();
    CHECK_EQ_INT(push(c, "urn:opengds:test:broker:none", "", 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_POLICY);
    CHECK(!rep.created);
    CHECK_EQ_INT(svc.starts, 0);
}

static void case_not_yet(UA_Client *c) {
    printf("Bad_NothingToDo first\n");
    reset();
    svc.nothingToDo = 2;
    push_kc_report rep;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 5, &rep), GDS_OK);
    CHECK_EQ_INT(svc.finishes, 3);
    check_secret(GDS_POLICY_AES256_RSAPSS);

    printf("still waiting when the time is over\n");
    reset();
    svc.nothingToDo = 100;
    CHECK_EQ_INT(push(c, RES_FULL, GDS_POLICY_AES256_RSAPSS, 0, &rep), GDS_EREMOTE);
    CHECK_EQ_INT(rep.failedStep, PUSH_KC_STEP_ISSUE);
    CHECK(gdsc_kc_not_yet(rep.failedCode));
    CHECK_EQ_INT(dev.updates, 0);

    printf("gdsc_kc_request\n");
    reset();
    svc.nothingToDo = 1;
    gdsc_kc_service s = service(1000);
    char id[GDSC_KC_ID_MAX + 1];
    gds_buf secret = {0};
    CHECK_EQ_INT(gdsc_kc_request(c, &s, "urn:opengds:test:device", 5, id, &secret),
                 UA_STATUSCODE_GOOD);
    CHECK(strcmp(id, "cred-1") == 0 && secret.len == sizeof(SECRET) - 1);
    CHECK_EQ_INT(svc.key.length, 0);
    gds_buf_free_secret(&secret);
}

/* ---- set-up ---- */

static bool make_cert(const char *cn, UA_ByteString *cert, UA_ByteString *key) {
    char name[64];
    (void)snprintf(name, sizeof(name), "CN=%s", cn);
    UA_String subject[1] = {UA_STRING(name)};
    UA_String san[1] = {UA_STRING_STATIC("URI:urn:opengds:test:device")};
    return UA_CreateCertificate(UA_Log_Stdout, subject, 1, san, 1, UA_CERTIFICATEFORMAT_DER,
                                NULL, key, cert) == UA_STATUSCODE_GOOD;
}

static bool make_certs(void) {
    if(!make_cert("device", &devCert, &devKey) || !make_cert("its CA", &caCert, &caKey))
        return false;
    const unsigned char *p = devKey.data;
    devPkey = d2i_AutoPrivateKey(NULL, &p, (long)devKey.length);
    leaf.data = devCert.data;
    leaf.len = devCert.length;
    return devPkey &&
           gds_buf_append(&chain, devCert.data, devCert.length, 2 * GDS_MAX_CERT_SIZE) == GDS_OK &&
           gds_buf_append(&chain, caCert.data, caCert.length, 2 * GDS_MAX_CERT_SIZE) == GDS_OK;
}

static volatile bool serving = true;

static void *serve(void *s) {
    while(serving)
        (void)UA_Server_run_iterate(s, true);
    return NULL;
}

int main(void) {
    UA_UInt16 port = (UA_UInt16)(4000 + getpid() % 500);
    UA_Server *s = UA_Server_new();
    pthread_t thread;
    bool running = false;
    if(CHECK(make_certs() && s &&
             UA_ServerConfig_setMinimal(UA_Server_getConfig(s), port, NULL) ==
                 UA_STATUSCODE_GOOD)) {
        UA_Server_getConfig(s)->accessControl.getUserExecutable = user_executable;
        running = CHECK(fill(s)) && CHECK(UA_Server_run_startup(s) == UA_STATUSCODE_GOOD) &&
                  CHECK(pthread_create(&thread, NULL, serve, s) == 0);
    }
    UA_Client *c = running ? UA_Client_new() : NULL;
    char url[64];
    (void)snprintf(url, sizeof(url), "opc.tcp://localhost:%u", port);
    if(c)
        UA_Client_getConfig(c)->timeout = CLIENT_TIMEOUT_MS;
    if(c && CHECK_EQ_INT(UA_Client_connect(c, url), UA_STATUSCODE_GOOD)) {
        case_policy(c);
        case_no_policy_uris(c);
        case_finish_state(c);
        case_thumbprint(c);
        case_advice();
        case_encrypted_by_service(c);
        case_no_encrypting_key(c);
        case_plain_issue(c);
        case_not_allowed(c);
        case_not_yet(c);
        UA_Client_disconnect(c);
    }
    UA_Client_delete(c);
    if(running) {
        serving = false;
        (void)pthread_join(thread, NULL);
        (void)UA_Server_run_shutdown(s);
    }
    UA_Server_delete(s);
    reset();
    EVP_PKEY_free(devPkey);
    gds_buf_free(&chain);
    UA_ByteString_clear(&devCert);
    UA_ByteString_clear(&devKey);
    UA_ByteString_clear(&caCert);
    UA_ByteString_clear(&caKey);
    return CHECK_DONE();
}
