/* OpenGDS Auditor - mock GDS, --break: a KeyCredentialService (OPC 10000-12
 * §8.5), an AuthorizationService (§9.6) and audit events (mock_gds.h lists
 * the variants). The credentials open nothing, and the tokens are signed
 * with the key of the mock's own test certificate.
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include "mock_gds.h"
#include "common/banned.h"

#define SERVICE_URI "urn:opengds:test:mockgds:authorization"
#define BROKER_URI  "urn:opengds:test:mockgds:broker"
#define POLICY_ID   "mock-session" /* Anonymous: the Session's own identity */
#define POLICY_PREFIX "http://opcfoundation.org/UA/SecurityPolicy#"
/* OPC 10000-12 v1.05.07 (Opc.Ua.Gds.NodeIds.csv); not in the pinned NodeSet */
#define ID_ACCESSTOKENREQUESTEDAUDITEVENTTYPE 111
#define MAX_OPEN 32 /* requests of one run */
#define TOKEN_LIFE 600 /* seconds */

static UA_StatusCode encrypted(const void *sessionContext) {
    const mock_session *s = sessionContext;
    return s && s->mode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT
               ? UA_STATUSCODE_GOOD
               : UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT;
}

static const mock_app *app_named(const UA_String *uri) {
    for(size_t i = 0; i < mock.appsN; i++)
        if(!mock.apps[i].gone && UA_String_equal(&mock.apps[i].rec.applicationUri, uri))
            return &mock.apps[i];
    return NULL;
}

static UA_StatusCode set_string(UA_Variant *out, const char *text) {
    UA_String s = UA_STRING((char *)(uintptr_t)text);
    return UA_Variant_setScalarCopy(out, &s, &UA_TYPES[UA_TYPES_STRING]);
}

/* ---- KeyCredentials ---- */

typedef enum { KC_OPEN, KC_DELIVERED, KC_ENDED } kc_state;

/* Request i, and its credential "mock-credential-<i>" */
typedef struct {
    UA_NodeId id;
    char thumb[X509_THUMBPRINT_LEN];
    kc_state state;
} kc_request;
static kc_request kc[MAX_OPEN];
static size_t kcN;

static bool credential_name(size_t i, char *out, size_t len) {
    return gds_path(out, len, "mock-credential-%zu", i) == GDS_OK;
}

static bool takes_certificate(const UA_ByteString *cert) {
    if(mock_is(MV_KC_NO_CERT))
        return false;
    return !mock_is(MV_KC_OWN_CERT) ||
           (cert->length == mock.clientCert.len &&
            memcmp(cert->data, mock.clientCert.data, cert->length) == 0);
}

/* The result codes of §8.5.5, in the order the mock looks */
static UA_StatusCode start_refused(const UA_String *uri, const UA_ByteString *cert,
                                   const UA_String *policy) {
    if(mock_is(MV_KC_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    if(mock_is(MV_KC_BROKEN))
        return UA_STATUSCODE_BADINTERNALERROR;
    if(!app_named(uri))
        return UA_STATUSCODE_BADNOTFOUND;
    if(policy->length > 0 && cert->length == 0)
        return mock_is(MV_KC_POLICY_ALONE) ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINVALIDARGUMENT;
    return cert->length == 0 || takes_certificate(cert) ? UA_STATUSCODE_GOOD
                                                        : UA_STATUSCODE_BADCERTIFICATEINVALID;
}

/* StartRequest(ApplicationUri, PublicKey, SecurityPolicyUri, RequestedRoles) */
METHOD(kcStart) {
    UNUSED_ARGS;
    NEED_INPUTS(4);
    ARG(0, UA_String, uri);
    ARG(1, UA_ByteString, cert);
    ARG(2, UA_String, policy);
    UA_StatusCode r = encrypted(sessionContext);
    if(r == UA_STATUSCODE_GOOD)
        r = start_refused(uri, cert, policy);
    if(r == UA_STATUSCODE_GOOD && kcN == MAX_OPEN)
        r = UA_STATUSCODE_BADOUTOFMEMORY;
    if(r != UA_STATUSCODE_GOOD)
        return r;
    kc_request *q = &kc[kcN];
    memset(q, 0, sizeof(*q));
    const gds_buf der = {cert->data, cert->length};
    if(cert->length > 0 && x509_thumbprint(&der, q->thumb) != GDS_OK)
        return UA_STATUSCODE_BADCERTIFICATEINVALID;
    q->id = UA_NODEID_GUID(mock.ns, UA_Guid_random());
    kcN++;
    return UA_Variant_setScalarCopy(&output[0], &q->id, &UA_TYPES[UA_TYPES_NODEID]);
}

/* CredentialId, CredentialSecret (random: nothing to decrypt),
 * CertificateThumbprint, SecurityPolicyUri, GrantedRoles */
static UA_StatusCode deliver(size_t i, UA_Variant *output) {
    char name[64];
    UA_Byte rnd[32];
    if(!credential_name(i, name, sizeof(name)) || RAND_bytes(rnd, sizeof(rnd)) != 1)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_ByteString secret = {sizeof(rnd), rnd};
    UA_StatusCode r = set_string(&output[0], name);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &secret, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = set_string(&output[2], kc[i].thumb);
    if(r == UA_STATUSCODE_GOOD)
        r = set_string(&output[3], POLICY_PREFIX "Basic256Sha256");
    if(r == UA_STATUSCODE_GOOD)
        UA_Variant_setArray(&output[4], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_NODEID]);
    return r;
}

/* FinishRequest(RequestId, CancelRequest) */
METHOD(kcFinish) {
    UNUSED_ARGS;
    NEED_INPUTS(2);
    ARG(0, UA_NodeId, id);
    ARG(1, UA_Boolean, cancel);
    if(mock_is(MV_KC_DENIED) || mock_is(MV_KC_FINISH_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    for(size_t i = 0; i < kcN; i++) {
        if(kc[i].state != KC_OPEN || !UA_NodeId_equal(&kc[i].id, id))
            continue;
        kc[i].state = *cancel ? KC_ENDED : KC_DELIVERED;
        return *cancel ? UA_STATUSCODE_GOOD : deliver(i, output);
    }
    return UA_STATUSCODE_BADINVALIDARGUMENT;
}

/* Revoke(CredentialId) */
METHOD(kcRevoke) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_String, id);
    if(mock_is(MV_KC_REVOKE_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    for(size_t i = 0; i < kcN; i++) {
        char name[64];
        if(kc[i].state != KC_DELIVERED || !credential_name(i, name, sizeof(name)))
            continue;
        UA_String have = UA_STRING(name);
        if(!UA_String_equal(id, &have))
            continue;
        kc[i].state = KC_ENDED;
        return UA_STATUSCODE_GOOD;
    }
    return UA_STATUSCODE_BADINVALIDARGUMENT;
}

/* ---- AccessTokens ---- */

typedef struct {
    UA_Guid id;
    char resource[GDS_MAX_APPLICATION_URI + 1];
} az_request;
static az_request az[MAX_OPEN];
static size_t azN;
static unsigned refreshN; /* the RefreshToken last issued is "mock-refresh-<refreshN>" */

/* The ServiceCertificate: "may be a complete chain" (§9.6.4) */
static UA_StatusCode service_certificate(bool leaf, bool root, gds_buf *out) {
    gds_buf ca = {0};
    *out = (gds_buf){0};
    gds_status s = testca_cert_der(&mock.ca, &ca);
    if(s == GDS_OK && leaf)
        s = gds_buf_dup(mock.cert.data, mock.cert.len, out);
    if(s == GDS_OK && root)
        s = gds_buf_append(out, ca.data, ca.len, GDS_MAX_CERT_SIZE);
    gds_buf_free(&ca);
    if(s != GDS_OK)
        gds_buf_free(out);
    return gds_status_to_ua(s);
}

/* GetServiceDescription -> ServiceUri, ServiceCertificate, UserTokenPolicies */
METHOD(azDescribe) {
    UNUSED_ARGS;
    if(mock_is(MV_AZ_NO_DESCRIPTION))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    gds_buf cert = {0};
    UA_StatusCode r = service_certificate(!mock_is(MV_AZ_OTHER_CERT), true, &cert);
    UA_ByteString c = {cert.len, cert.data};
    if(r == UA_STATUSCODE_GOOD)
        r = set_string(&output[0], SERVICE_URI);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &c, &UA_TYPES[UA_TYPES_BYTESTRING]);
    gds_buf_free(&cert);
    UA_UserTokenPolicy p;
    UA_UserTokenPolicy_init(&p);
    p.policyId = UA_STRING(POLICY_ID);
    p.tokenType = UA_USERTOKENTYPE_ANONYMOUS;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setArrayCopy(&output[2], &p, 1, &UA_TYPES[UA_TYPES_USERTOKENPOLICY]);
    return r;
}

/* ResourceId (§9.6.6): here the ApplicationUri of a registered Server */
static bool resource_known(const UA_String *uri) {
    const mock_app *a = mock_is(MV_AZ_UNKNOWN) ? NULL : app_named(uri);
    return mock_is(MV_AZ_OPEN) || (a && a->rec.applicationType != UA_APPLICATIONTYPE_CLIENT);
}

/* StartRequestToken(ResourceId, PolicyId, RequestorData) -> ServiceData,
 * RequestId */
METHOD(azStart) {
    UNUSED_ARGS;
    NEED_INPUTS(3);
    ARG(0, UA_String, resource);
    ARG(1, UA_String, policy);
    const UA_String known = UA_STRING(POLICY_ID);
    UA_StatusCode r = encrypted(sessionContext);
    if(r == UA_STATUSCODE_GOOD && mock_is(MV_AZ_DENIED))
        r = UA_STATUSCODE_BADUSERACCESSDENIED;
    if(r == UA_STATUSCODE_GOOD && !UA_String_equal(policy, &known))
        r = UA_STATUSCODE_BADIDENTITYTOKENINVALID;
    if(r == UA_STATUSCODE_GOOD && !resource_known(resource))
        r = UA_STATUSCODE_BADNOTFOUND;
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(azN == MAX_OPEN ||
       gds_path(az[azN].resource, sizeof(az[azN].resource), "%.*s", (int)resource->length,
                (const char *)resource->data) != GDS_OK)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    az_request *q = &az[azN++];
    q->id = UA_Guid_random();
    UA_ByteString none = UA_BYTESTRING_NULL;
    r = UA_Variant_setScalarCopy(&output[0], &none, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &q->id, &UA_TYPES[UA_TYPES_GUID]);
    return r;
}

/* base64url without padding (RFC 7515 §2) */
static bool b64url(const void *data, size_t n, char *out, size_t cap) {
    if((n + 2) / 3 * 4 + 1 > cap)
        return false;
    int len = EVP_EncodeBlock((unsigned char *)out, data, (int)n);
    for(int i = 0; i < len; i++) {
        if(out[i] == '+')
            out[i] = '-';
        else if(out[i] == '/')
            out[i] = '_';
        else if(out[i] == '=')
            out[i] = '\0';
    }
    return len >= 0;
}

/* RSASSA with SHA-256: PKCS1-v1_5 (RS256) or PSS (PS256) */
static bool sign_text(const char *text, bool pss, unsigned char *sig, size_t *sigLen) {
    EVP_PKEY *k = x509_parse_key(&mock.key);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    bool ok = k && mc && EVP_DigestSignInit(mc, &pc, EVP_sha256(), NULL, k) == 1;
    if(ok && pss)
        ok = EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) == 1 &&
             EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_DIGEST) == 1;
    ok = ok && EVP_DigestSign(mc, sig, sigLen, (const unsigned char *)text, strlen(text)) == 1;
    EVP_MD_CTX_free(mc);
    EVP_PKEY_free(k);
    x509_drain_errors("mock token");
    return ok;
}

/* The JWT header and claims (OPC 10000-6 §6.5.2.3 Table 56) as JSON */
static bool token_json(const char *resource, char *head, char *claims, size_t cap) {
    long long now = (long long)time(NULL);
    long long exp = mock_is(MV_JWT_EXPIRED) ? now - 60 : now + TOKEN_LIFE;
    const char *alg = mock_is(MV_JWT_PS256) ? "PS256" : "RS256";
    if(mock_is(MV_JWT_UNSIGNED))
        alg = "none";
    if(mock_is(MV_JWT_OTHER_AUD))
        resource = "urn:opengds:test:mockgds:another-resource";
    if(mock_is(MV_JWT_SPACED))
        return gds_path(head, cap, "{\n  \"typ\" : \"JWT\",\n  \"alg\" : \"%s\"\n}", alg) == GDS_OK &&
               gds_path(claims, cap, "{ \"exp\" : %lld,\n  \"aud\" : [ \"urn:other\", \"%s\" ],\n"
                                     "  \"sub\" : \"mock-client\",\n  \"iss\" : \"%s\" }",
                        exp, resource, SERVICE_URI) == GDS_OK;
    const char *iss = mock_is(MV_JWT_NO_ISS) ? "" : "\"iss\":\"" SERVICE_URI "\",";
    return gds_path(head, cap, "{\"alg\":\"%s\",\"typ\":\"JWT\"}", alg) == GDS_OK &&
           gds_path(claims, cap, "{%s\"sub\":\"mock-client\",\"aud\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
                    iss, resource, now, exp) == GDS_OK;
}

#define JSON_MAX 1536
#define B64_MAX  2560

static bool make_token(const char *resource, char *out, size_t cap) {
    char head[JSON_MAX], claims[JSON_MAX], h64[B64_MAX], c64[B64_MAX], s64[B64_MAX] = "";
    unsigned char sig[1024]; /* an RSA key of up to 8192 bits */
    size_t sigLen = sizeof(sig);
    if(!token_json(resource, head, claims, JSON_MAX) ||
       !b64url(head, strlen(head), h64, sizeof(h64)) ||
       !b64url(claims, strlen(claims), c64, sizeof(c64)) ||
       gds_path(out, cap, "%s.%s", h64, c64) != GDS_OK)
        return false;
    if(!mock_is(MV_JWT_UNSIGNED)) {
        if(!sign_text(out, mock_is(MV_JWT_PS256), sig, &sigLen))
            return false;
        if(mock_is(MV_JWT_FORGED))
            sig[sigLen / 2] ^= 0x01;
        if(!b64url(sig, sigLen, s64, sizeof(s64)))
            return false;
    }
    return gds_path(out, cap, "%s.%s.%s", h64, c64, s64) == GDS_OK;
}

/* AccessToken, AccessTokenExpiryTime, RefreshToken, RefreshTokenExpiryTime */
static UA_StatusCode issue(UA_Server *server, const char *resource, UA_Variant *output) {
    char token[3 * B64_MAX], refresh[64];
    if(!make_token(resource, token, sizeof(token)) ||
       gds_path(refresh, sizeof(refresh), "mock-refresh-%u", ++refreshN) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_DateTime until = UA_DateTime_now() + TOKEN_LIFE * UA_DATETIME_SEC;
    UA_StatusCode r = set_string(&output[0], token);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &until, &UA_TYPES[UA_TYPES_DATETIME]);
    if(r == UA_STATUSCODE_GOOD)
        r = set_string(&output[2], refresh);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[3], &until, &UA_TYPES[UA_TYPES_DATETIME]);
    if(r == UA_STATUSCODE_GOOD)
        mock_audit(server, UA_GDSID_ACCESSTOKENISSUEDAUDITEVENTTYPE);
    return r;
}

/* FinishRequestToken(RequestId, RequestedRoles, UserIdentityToken,
 * UserTokenSignature) */
METHOD(azFinish) {
    UNUSED_ARGS;
    NEED_INPUTS(4);
    ARG(0, UA_Guid, id);
    if(mock_is(MV_AZ_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    const char *resource = mock_is(MV_AZ_OPEN) ? BROKER_URI : NULL;
    for(size_t i = 0; i < azN; i++)
        if(UA_Guid_equal(&az[i].id, id))
            resource = az[i].resource;
    if(!resource)
        return UA_STATUSCODE_BADNOTFOUND;
    mock_audit(server, ID_ACCESSTOKENREQUESTEDAUDITEVENTTYPE);
    return issue(server, resource, output);
}

/* RefreshToken(ResourceId, CurrentRefreshToken) */
METHOD(azRefresh) {
    UNUSED_ARGS;
    NEED_INPUTS(2);
    ARG(0, UA_String, resource);
    ARG(1, UA_String, token);
    if(mock_is(MV_AZ_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    if(!resource_known(resource))
        return UA_STATUSCODE_BADNOTFOUND;
    char have[64], uri[GDS_MAX_APPLICATION_URI + 1];
    if(gds_path(have, sizeof(have), "mock-refresh-%u", refreshN) != GDS_OK ||
       gds_path(uri, sizeof(uri), "%.*s", (int)resource->length,
                (const char *)resource->data) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_String last = UA_STRING(have);
    if(!mock_is(MV_AZ_OPEN) && (refreshN == 0 || !UA_String_equal(token, &last)))
        return UA_STATUSCODE_BADIDENTITYTOKENREJECTED;
    return issue(server, uri, output);
}

/* ---- audit events ---- */

void mock_audit(UA_Server *server, UA_UInt32 type) {
    if(!mock_is(MV_FULL) || mock_is(MV_AUDIT_HIDDEN) || mock_is(MV_AUDIT_REFUSED) ||
       (mock_is(MV_AUDIT_PARTIAL) && type != UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE))
        return;
    UA_Boolean status = true;
    UA_KeyValuePair field;
    field.key = UA_QUALIFIEDNAME(0, "/Status");
    UA_Variant_setScalar(&field.value, &status, &UA_TYPES[UA_TYPES_BOOLEAN]);
    const UA_KeyValueMap fields = {1, &field};
    UA_StatusCode r = UA_Server_createEvent(server, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER),
                                            mock_node(type), 500, UA_LOCALIZEDTEXT("", "mock GDS"),
                                            &fields, NULL, NULL);
    if(r != UA_STATUSCODE_GOOD)
        fprintf(stderr, "[mock-gds] audit event i=%u: %s\n", type, UA_StatusCode_name(r));
}

/* Server.Auditing: open62541's own source answers FALSE. */
static UA_StatusCode read_auditing(UA_Server *server, const UA_NodeId *sessionId,
                                   void *sessionContext, const UA_NodeId *nodeId,
                                   void *nodeContext, UA_Boolean includeSourceTimeStamp,
                                   const UA_NumericRange *range, UA_DataValue *value) {
    (void)server, (void)sessionId, (void)sessionContext, (void)nodeId, (void)nodeContext;
    (void)includeSourceTimeStamp, (void)range;
    UA_Boolean yes = true;
    UA_StatusCode r = UA_Variant_setScalarCopy(&value->value, &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    value->hasValue = r == UA_STATUSCODE_GOOD;
    return r;
}

static UA_StatusCode install_audit(UA_Server *server) {
    if(mock_is(MV_AUDIT_REFUSED))
        return UA_Server_writeEventNotifier(server, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER), 0);
    UA_ObjectTypeAttributes attr = UA_ObjectTypeAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("", "AccessTokenRequestedAuditEventType");
    UA_StatusCode r = UA_Server_addObjectTypeNode(
        server, mock_node(ID_ACCESSTOKENREQUESTEDAUDITEVENTTYPE),
        UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE),
        UA_NODEID_NUMERIC(0, UA_NS0ID_HASSUBTYPE),
        UA_QUALIFIEDNAME(mock.ns, "AccessTokenRequestedAuditEventType"), attr, NULL, NULL);
    const UA_CallbackValueSource src = {read_auditing, NULL};
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setVariableNode_callbackValueSource(
            server, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_AUDITING), src);
    return r;
}

/* ---- the address space ---- */

/* <GDS ns>:<name> below obj, a child its type gave it */
static UA_StatusCode child(UA_Server *server, const UA_NodeId *obj, const char *name,
                           UA_NodeId *out) {
    UA_NodeId_init(out);
    UA_QualifiedName qn = UA_QUALIFIEDNAME(mock.ns, (char *)(uintptr_t)name);
    UA_BrowsePathResult b = UA_Server_browseSimplifiedBrowsePath(server, *obj, 1, &qn);
    UA_StatusCode r = b.statusCode;
    if(r == UA_STATUSCODE_GOOD)
        r = b.targetsSize > 0 ? UA_NodeId_copy(&b.targets[0].targetId.nodeId, out)
                              : UA_STATUSCODE_BADNOTFOUND;
    UA_BrowsePathResult_clear(&b);
    return r;
}

static UA_StatusCode bind_child(UA_Server *server, const UA_NodeId *obj, const char *name,
                                UA_MethodCallback cb) {
    UA_NodeId m;
    UA_StatusCode r = child(server, obj, name, &m);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setMethodNodeCallback(server, m, cb);
    UA_NodeId_clear(&m);
    return r;
}

static UA_StatusCode write_child(UA_Server *server, const UA_NodeId *obj, const char *name,
                                 const void *value, const UA_DataType *type) {
    UA_NodeId p;
    UA_Variant v;
    UA_Variant_setScalar(&v, (void *)(uintptr_t)value, type);
    UA_StatusCode r = child(server, obj, name, &p);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_writeValue(server, p, v);
    UA_NodeId_clear(&p);
    return r;
}

static UA_StatusCode add_service(UA_Server *server, UA_UInt32 folder, UA_UInt32 type,
                                 UA_NodeId *obj) {
    UA_ObjectAttributes attr = UA_ObjectAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("", "Mock");
    return UA_Server_addObjectNode(server, UA_NODEID_NULL, mock_node(folder),
                                   UA_NODEID_NUMERIC(0, UA_NS0ID_HASCOMPONENT),
                                   UA_QUALIFIEDNAME(mock.ns, "Mock"), mock_node(type), attr, NULL,
                                   obj);
}

/* SecurityPolicyUris (§8.5.4), Optional */
static UA_StatusCode add_policies(UA_Server *server, const UA_NodeId *obj) {
    UA_String rsa[] = {UA_STRING(POLICY_PREFIX "Aes256_Sha256_RsaPss"),
                       UA_STRING(POLICY_PREFIX "Basic256Sha256")};
    UA_String ecc[] = {UA_STRING(POLICY_PREFIX "ECC_nistP256"),
                       UA_STRING(POLICY_PREFIX "ECC_brainpoolP256r1")};
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("", "SecurityPolicyUris");
    attr.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    attr.valueRank = UA_VALUERANK_ONE_DIMENSION;
    UA_UInt32 dim = 0;
    attr.arrayDimensions = &dim;
    attr.arrayDimensionsSize = 1;
    UA_Variant_setArray(&attr.value, mock_is(MV_KC_NO_RSA) ? ecc : rsa, 2,
                        &UA_TYPES[UA_TYPES_STRING]);
    return UA_Server_addVariableNode(server, UA_NODEID_NULL, *obj,
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_HASPROPERTY),
                                     UA_QUALIFIEDNAME(mock.ns, "SecurityPolicyUris"),
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_PROPERTYTYPE), attr, NULL, NULL);
}

static UA_StatusCode install_keycredentials(UA_Server *server) {
    static const mock_method optional[] = {{0, "Revoke", "s", "", kcRevoke}};
    UA_NodeId obj = UA_NODEID_NULL;
    UA_String broker = UA_STRING(BROKER_URI);
    UA_StatusCode r = add_service(server, UA_GDSID_KEYCREDENTIALMANAGEMENT,
                                  UA_GDSID_KEYCREDENTIALSERVICETYPE, &obj);
    if(r == UA_STATUSCODE_GOOD)
        r = bind_child(server, &obj, "StartRequest", kcStart);
    if(r == UA_STATUSCODE_GOOD)
        r = bind_child(server, &obj, "FinishRequest", kcFinish);
    if(r == UA_STATUSCODE_GOOD)
        r = write_child(server, &obj, "ResourceUri", &broker, &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = add_policies(server, &obj);
    if(r == UA_STATUSCODE_GOOD)
        r = mock_add_methods(server, obj, optional, GDS_ARRAY_SIZE(optional));
    UA_NodeId_clear(&obj);
    return r;
}

static UA_StatusCode install_authorization(UA_Server *server) {
    /* the pinned NodeSet predates these v1.05 Methods */
    static const mock_method tokens[] = {
        {0, "StartRequestToken", "ssb", "bg", azStart},
        {0, "FinishRequestToken", "gSxd", "stst", azFinish},
        {0, "RefreshToken", "ss", "stst", azRefresh}};
    UA_NodeId obj = UA_NODEID_NULL;
    UA_String uri = UA_STRING(SERVICE_URI);
    gds_buf cert = {0};
    UA_StatusCode r = add_service(server, UA_GDSID_AUTHORIZATIONSERVICES,
                                  UA_GDSID_AUTHORIZATIONSERVICETYPE, &obj);
    if(r == UA_STATUSCODE_GOOD)
        r = service_certificate(true, !mock_is(MV_AZ_LEAF), &cert);
    UA_ByteString c = {cert.len, cert.data};
    if(r == UA_STATUSCODE_GOOD)
        r = write_child(server, &obj, "ServiceUri", &uri, &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = write_child(server, &obj, "ServiceCertificate", &c, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = bind_child(server, &obj, "GetServiceDescription", azDescribe);
    if(r == UA_STATUSCODE_GOOD)
        r = mock_add_methods(server, obj, tokens, GDS_ARRAY_SIZE(tokens));
    gds_buf_free(&cert);
    UA_NodeId_clear(&obj);
    return r;
}

UA_StatusCode mock_install_services(UA_Server *server) {
    UA_StatusCode r = install_audit(server);
    if(r == UA_STATUSCODE_GOOD)
        r = install_keycredentials(server);
    if(r == UA_STATUSCODE_GOOD)
        r = install_authorization(server);
    return r;
}

void mock_clear_services(void) {
    for(size_t i = 0; i < kcN; i++)
        UA_NodeId_clear(&kc[i].id);
}
