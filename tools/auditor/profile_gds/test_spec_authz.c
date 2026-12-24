/* OpenGDS spec tests: AuthorizationServices (OPC 10000-12 §9.6:
 * AuthorizationServiceType §9.6.4, StartRequestToken §9.6.6,
 * FinishRequestToken §9.6.7, RefreshToken §9.6.8, GetServiceDescription
 * §9.6.9). RequestAccessToken (§9.6.5) is deprecated and not tested.
 * The services are Optional: with no AuthorizationService Object every test
 * is Not supported.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include "common/limits.h"
#include "gds_audit.h"
#include "gds_jwt.h"
#include "spec_tests.h"
#include "common/banned.h"

#define NO_RESOURCE "urn:opengds:auditor:no-such-resource"
#define URI_LEN (GDS_MAX_APPLICATION_URI + 1)
/* OPC 10000-12 v1.05.07 (Opc.Ua.Gds.NodeIds.csv); the pinned NodeSet of
 * open62541 1.5 predates it */
#define ID_ACCESSTOKENREQUESTEDAUDITEVENTTYPE 111

static bool find_svc(ga_ctx *ctx, gds_target *t, UA_NodeId *svc) {
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: admin session -> %s", UA_StatusCode_name(r));
        return false;
    }
    r = gt_service(t, gt_node(t, UA_GDSID_AUTHORIZATIONSERVICES), "GetServiceDescription", svc);
    if(r == UA_STATUSCODE_BADNOTFOUND || r == UA_STATUSCODE_BADNODEIDUNKNOWN) {
        ga_not_supported(ctx, "no AuthorizationService Object under AuthorizationServices");
        return false;
    }
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "browsing AuthorizationServices -> %s", UA_StatusCode_name(r));
        return false;
    }
    return true;
}

static UA_StatusCode az_call(gds_target *t, UA_Client *via, UA_NodeId svc, const char *name,
                             size_t inN, const UA_Variant *in, size_t minOut, size_t *outN,
                             UA_Variant **out) {
    *outN = 0;
    *out = NULL;
    UA_Client *c = via ? via : t->client;
    UA_NodeId m;
    UA_StatusCode r = gt_find(c, svc, t->ns, name, &m);
    if(r != UA_STATUSCODE_GOOD)
        return r == UA_STATUSCODE_BADNOTFOUND ? UA_STATUSCODE_BADMETHODINVALID : r;
    if(via) {
        r = UA_Client_call(via, svc, m, inN, in, outN, out);
        if(r == UA_STATUSCODE_GOOD && *outN < minOut)
            r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    } else {
        r = gt_call_obj(t, svc, m, inN, in, minOut, outN, out);
    }
    UA_NodeId_clear(&m);
    return r;
}

static UA_StatusCode read_prop(gds_target *t, UA_NodeId svc, const char *name, UA_Variant *v) {
    UA_Variant_init(v);
    UA_NodeId n;
    UA_StatusCode r = gt_find(t->client, svc, t->ns, name, &n);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_readValueAttribute(t->client, n, v);
    UA_NodeId_clear(&n);
    return r;
}

static void t_service(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_NodeId svc;
    if(!find_svc(ctx, t, &svc))
        return;
    const char *need[] = {"ServiceUri", "ServiceCertificate"};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(need); i++) {
        UA_NodeId n;
        if(gt_find(t->client, svc, t->ns, need[i], &n) != UA_STATUSCODE_GOOD) {
            ga_fail(ctx, "AuthorizationService lacks the Mandatory %s", need[i]);
            UA_NodeId_clear(&svc);
            return;
        }
        UA_NodeId_clear(&n);
    }
    ga_pass(ctx, "AuthorizationService with ServiceUri, ServiceCertificate, GetServiceDescription");
    UA_NodeId_clear(&svc);
}

/* The certificates of a ServiceCertificate, which "may be a complete chain"
 * (§9.6.4): DER, back to back, the service's own first. Returns how many
 * there are and the length of the first; 0 when one does not parse. */
static size_t chain_certs(const UA_ByteString *b, size_t *firstLen) {
    size_t n = 0;
    *firstLen = 0;
    bool ok = b->length > 0 && b->length <= LONG_MAX;
    const unsigned char *p = b->data, *end = ok ? p + b->length : p;
    while(ok && p < end) {
        X509 *x = d2i_X509(NULL, &p, (long)(end - p));
        ok = x != NULL;
        if(ok && ++n == 1)
            *firstLen = (size_t)(p - b->data);
        X509_free(x);
    }
    ERR_clear_error();
    return ok ? n : 0;
}

/* The certificates, not the bytes: the Property "contains the Certificate"
 * and may hold a chain, the Method returns "the complete chain". */
static void compare_certs(ga_ctx *ctx, const UA_ByteString *method, const UA_ByteString *prop) {
    size_t m1, p1, m = chain_certs(method, &m1), p = chain_certs(prop, &p1);
    if(method->length == 0)
        ga_fail(ctx, "ServiceCertificate is empty; §9.6.4 says it contains the Certificate that "
                     "checks the AccessToken signatures");
    else if(m == 0)
        ga_fail(ctx, "the ServiceCertificate of GetServiceDescription (%zu bytes) is not DER "
                     "X.509 certificates", method->length);
    else if(p == 0)
        ga_fail(ctx, "the ServiceCertificate Property (%zu bytes) is not DER X.509 certificates",
                prop->length);
    else if(m1 != p1 || memcmp(method->data, prop->data, m1) != 0)
        ga_fail(ctx, "the service's own certificate (the first one) is another in "
                     "GetServiceDescription than in the ServiceCertificate Property");
    else
        ga_pass(ctx, "ServiceUri and the service's certificate match the Properties; %zu "
                     "certificate(s) from the Method, %zu in the Property", m, p);
}

static void t_description(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_NodeId svc;
    if(!find_svc(ctx, t, &svc))
        return;
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = az_call(t, NULL, svc, "GetServiceDescription", 0, NULL, 3, &outN, &out);
    UA_Variant pUri, pCert;
    UA_StatusCode ru = read_prop(t, svc, "ServiceUri", &pUri);
    UA_StatusCode rc = read_prop(t, svc, "ServiceCertificate", &pCert);
    const UA_String *uri = uac_out_scalar(out, outN, 0, &UA_TYPES[UA_TYPES_STRING]);
    const UA_ByteString *cert = uac_out_scalar(out, outN, 1, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_BADUSERACCESSDENIED)
        ga_not_tested(ctx, "GetServiceDescription -> %s: the --user lacks the rights (12 §9.6.9)",
                      UA_StatusCode_name(r));
    else if(r != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "GetServiceDescription -> %s", UA_StatusCode_name(r));
    else if(!uri || !cert || uri->length == 0)
        ga_fail(ctx, "GetServiceDescription returned no ServiceUri or ServiceCertificate");
    else if(ru != UA_STATUSCODE_GOOD || !UA_Variant_hasScalarType(&pUri, &UA_TYPES[UA_TYPES_STRING]) ||
            !UA_String_equal(uri, (const UA_String *)pUri.data))
        ga_fail(ctx, "ServiceUri differs from the ServiceUri Property (%s)", UA_StatusCode_name(ru));
    else if(rc != UA_STATUSCODE_GOOD ||
            !UA_Variant_hasScalarType(&pCert, &UA_TYPES[UA_TYPES_BYTESTRING]))
        ga_fail(ctx, "the ServiceCertificate Property is no ByteString (%s)", UA_StatusCode_name(rc));
    else
        compare_certs(ctx, cert, (const UA_ByteString *)pCert.data);
    UA_Variant_clear(&pUri);
    UA_Variant_clear(&pCert);
    gt_free_out(out, outN);
    UA_NodeId_clear(&svc);
}

/* The UserTokenPolicy a refusal test names: one the service offers, the
 * simplest type first, so that the request has only the fault its test
 * gives it. A made-up name when none can be read. */
typedef struct {
    char id[256];
    bool offered;
    UA_UserTokenType type;
} az_policy;

static void pick_policy(gds_target *t, UA_NodeId svc, az_policy *p) {
    static const UA_UserTokenType order[] = {
        UA_USERTOKENTYPE_ANONYMOUS, UA_USERTOKENTYPE_USERNAME, UA_USERTOKENTYPE_ISSUEDTOKEN,
        UA_USERTOKENTYPE_CERTIFICATE};
    *p = (az_policy){"opengds-auditor-policy", false, UA_USERTOKENTYPE_ANONYMOUS};
    size_t outN = 0, n = 0;
    UA_Variant *out = NULL;
    const UA_UserTokenPolicy *pol = NULL;
    if(az_call(t, NULL, svc, "GetServiceDescription", 0, NULL, 3, &outN, &out) ==
           UA_STATUSCODE_GOOD &&
       out[2].type == &UA_TYPES[UA_TYPES_USERTOKENPOLICY]) {
        pol = out[2].data;
        n = UA_Variant_isScalar(&out[2]) ? 1 : out[2].arrayLength;
    }
    for(size_t k = 0; k < GDS_ARRAY_SIZE(order) * n && !p->offered; k++) {
        const UA_UserTokenPolicy *q = &pol[k % n];
        if(q->tokenType != order[k / n] || q->policyId.length == 0 ||
           q->policyId.length >= sizeof(p->id))
            continue;
        memcpy(p->id, q->policyId.data, q->policyId.length);
        p->id[q->policyId.length] = '\0';
        p->type = q->tokenType;
        p->offered = true;
    }
    gt_free_out(out, outN);
}

/* StartRequestToken(resourceId, policyId, requestorData); Table 149 asks for
 * a random RequestorData with a Certificate policy and for none else. */
static UA_StatusCode start_token(gds_target *t, UA_Client *via, UA_NodeId svc, const char *res,
                                 const az_policy *pol) {
    UA_String r1 = UA_STRING((char *)(uintptr_t)res), p1 = UA_STRING((char *)(uintptr_t)pol->id);
    UA_Byte rnd[32];
    UA_ByteString data = UA_BYTESTRING_NULL;
    if(pol->type == UA_USERTOKENTYPE_CERTIFICATE) {
        if(RAND_bytes(rnd, sizeof(rnd)) != 1)
            return UA_STATUSCODE_BADINTERNALERROR;
        data = (UA_ByteString){sizeof(rnd), rnd};
    }
    UA_Variant in[3];
    UA_Variant_setScalar(&in[0], &r1, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &p1, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &data, &UA_TYPES[UA_TYPES_BYTESTRING]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = az_call(t, via, svc, "StartRequestToken", 3, in, 2, &outN, &out);
    gt_free_out(out, outN);
    return r;
}

static void t_start_unknown_resource(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_NodeId svc;
    if(!find_svc(ctx, t, &svc))
        return;
    az_policy pol;
    pick_policy(t, svc, &pol);
    UA_StatusCode r = start_token(t, NULL, svc, NO_RESOURCE, &pol);
    if(gt_absent(ctx, r, true, "StartRequestToken"))
        (void)0;
    else if(r == UA_STATUSCODE_BADNOTFOUND || r == UA_STATUSCODE_BADUSERACCESSDENIED ||
            (r == UA_STATUSCODE_BADIDENTITYTOKENINVALID && !pol.offered))
        ga_pass(ctx, "%s", UA_StatusCode_name(r)); /* a fault this request has */
    else if(r == UA_STATUSCODE_GOOD)
        ga_fail(ctx, "StartRequestToken accepted a ResourceId the service does not know");
    else
        ga_warn(ctx, "refused with %s; the spec names BadNotFound", UA_StatusCode_name(r));
    UA_NodeId_clear(&svc);
}

static void t_finish_unknown(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_NodeId svc;
    if(!find_svc(ctx, t, &svc))
        return;
    az_policy pol;
    pick_policy(t, svc, &pol);
    bool fits = pol.offered && pol.type == UA_USERTOKENTYPE_ANONYMOUS;
    UA_Guid req = UA_Guid_random();
    UA_AnonymousIdentityToken anon;
    UA_AnonymousIdentityToken_init(&anon);
    if(fits)
        anon.policyId = UA_STRING(pol.id);
    UA_ExtensionObject tok;
    UA_ExtensionObject_setValue(&tok, &anon, &UA_TYPES[UA_TYPES_ANONYMOUSIDENTITYTOKEN]);
    UA_SignatureData sig;
    UA_SignatureData_init(&sig);
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &req, &UA_TYPES[UA_TYPES_GUID]);
    UA_Variant_setArray(&in[1], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &tok, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    UA_Variant_setScalar(&in[3], &sig, &UA_TYPES[UA_TYPES_SIGNATUREDATA]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = az_call(t, NULL, svc, "FinishRequestToken", 4, in, 0, &outN, &out);
    gt_free_out(out, outN);
    if(gt_absent(ctx, r, true, "FinishRequestToken"))
        (void)0;
    else if(r == UA_STATUSCODE_BADNOTFOUND || r == UA_STATUSCODE_BADUSERACCESSDENIED ||
            (!fits && (r == UA_STATUSCODE_BADIDENTITYTOKENINVALID ||
                       r == UA_STATUSCODE_BADIDENTITYTOKENREJECTED)))
        ga_pass(ctx, "%s", UA_StatusCode_name(r)); /* a fault this request has */
    else if(r == UA_STATUSCODE_GOOD)
        ga_fail(ctx, "FinishRequestToken issued a token for an unknown RequestId");
    else
        ga_warn(ctx, "refused with %s; the spec names BadNotFound", UA_StatusCode_name(r));
    UA_NodeId_clear(&svc);
}

static void t_refresh_rejected(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_NodeId svc;
    if(!find_svc(ctx, t, &svc))
        return;
    UA_String res = UA_STRING(NO_RESOURCE), tok = UA_STRING("opengds-auditor-not-a-token");
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &res, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &tok, &UA_TYPES[UA_TYPES_STRING]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = az_call(t, NULL, svc, "RefreshToken", 2, in, 0, &outN, &out);
    gt_free_out(out, outN);
    if(gt_absent(ctx, r, true, "RefreshToken"))
        (void)0;
    else if(r == UA_STATUSCODE_BADNOTFOUND || r == UA_STATUSCODE_BADIDENTITYTOKENREJECTED ||
            r == UA_STATUSCODE_BADUSERACCESSDENIED)
        ga_pass(ctx, "%s", UA_StatusCode_name(r)); /* a fault this request has */
    else if(r == UA_STATUSCODE_GOOD)
        ga_fail(ctx, "RefreshToken issued a token for a refresh token it never issued");
    else
        ga_warn(ctx, "refused with %s; the spec names BadNotFound or BadIdentityTokenRejected",
                UA_StatusCode_name(r));
    UA_NodeId_clear(&svc);
}

static void t_sign_only(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_NodeId svc;
    if(!find_svc(ctx, t, &svc))
        return;
    UA_StatusCode rc;
    UA_Client *c = gt_sign_only_session(t, &rc);
    if(!c) {
        ga_pass(ctx, "no Sign-only session possible (%s): requests are always encrypted",
                UA_StatusCode_name(rc));
    } else {
        az_policy pol;
        pick_policy(t, svc, &pol);
        UA_StatusCode r = start_token(t, c, svc, NO_RESOURCE, &pol);
        if(gt_absent(ctx, r, true, "StartRequestToken"))
            (void)0;
        else if(r == UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT)
            ga_pass(ctx, "BadSecurityModeInsufficient");
        else if(r == UA_STATUSCODE_GOOD)
            ga_fail(ctx, "StartRequestToken accepted over a Sign-only SecureChannel");
        else
            ga_warn(ctx, "refused with %s; the encrypted-channel check should come first "
                         "(BadSecurityModeInsufficient)", UA_StatusCode_name(r));
        gt_drop(c);
    }
    UA_NodeId_clear(&svc);
}

/* ---- the token flow ---- */

typedef struct {
    UA_NodeId svc;
    UA_String serviceUri;
    UA_ByteString serviceCert;
    UA_String policyId;
    char resource[URI_LEN];
    char clientUri[URI_LEN];
    UA_NodeId resourceApp, clientApp;
    gds_buf cert, issuer, key;
    UA_Client *c; /* the Session of the Auditor's Client application */
    UA_String access, refresh;
    UA_DateTime accessExpiry;
} az_flow;

static void flow_clear(gds_target *t, az_flow *f) {
    if(f->c)
        gt_drop(f->c);
    UA_Variant in;
    const UA_NodeId *apps[2] = {&f->resourceApp, &f->clientApp};
    for(size_t i = 0; i < 2; i++) {
        if(UA_NodeId_isNull(apps[i]) || !t->client)
            continue;
        UA_Variant_setScalar(&in, (void *)(uintptr_t)apps[i], &UA_TYPES[UA_TYPES_NODEID]);
        size_t outN = 0;
        UA_Variant *out = NULL;
        /* Clean-up: a record already gone is fine. */
        if(gt_call(t, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, 0, &outN, &out) !=
           UA_STATUSCODE_GOOD)
            fprintf(stderr, "# clean-up: UnregisterApplication failed\n");
        gt_free_out(out, outN);
    }
    UA_NodeId_clear(&f->svc);
    UA_NodeId_clear(&f->resourceApp);
    UA_NodeId_clear(&f->clientApp);
    UA_String_clear(&f->serviceUri);
    UA_ByteString_clear(&f->serviceCert);
    UA_String_clear(&f->policyId);
    UA_String_clear(&f->access);
    UA_String_clear(&f->refresh);
    gds_buf_free(&f->cert);
    gds_buf_free(&f->issuer);
    gds_buf_free_secret(&f->key);
    memset(f, 0, sizeof(*f));
}

/* The description and the first Anonymous UserTokenPolicy. */
static bool flow_describe(ga_ctx *ctx, gds_target *t, az_flow *f) {
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = az_call(t, NULL, f->svc, "GetServiceDescription", 0, NULL, 3, &outN, &out);
    const UA_String *uri = r == UA_STATUSCODE_GOOD
                               ? uac_out_scalar(out, outN, 0, &UA_TYPES[UA_TYPES_STRING])
                               : NULL;
    const UA_ByteString *cert =
        r == UA_STATUSCODE_GOOD ? uac_out_scalar(out, outN, 1, &UA_TYPES[UA_TYPES_BYTESTRING])
                                : NULL;
    const UA_UserTokenPolicy *pol = NULL;
    size_t nPol = 0;
    if(r == UA_STATUSCODE_GOOD && out[2].type == &UA_TYPES[UA_TYPES_USERTOKENPOLICY]) {
        pol = out[2].data;
        nPol = UA_Variant_isScalar(&out[2]) ? 1 : out[2].arrayLength;
    }
    bool ok = false;
    if(!uri || !cert || cert->length == 0) {
        ga_not_tested(ctx, "setup: GetServiceDescription -> %s, no ServiceUri or certificate",
                      UA_StatusCode_name(r));
    } else {
        for(size_t i = 0; i < nPol && !ok; i++) {
            if(pol[i].tokenType != UA_USERTOKENTYPE_ANONYMOUS)
                continue;
            ok = UA_String_copy(&pol[i].policyId, &f->policyId) == UA_STATUSCODE_GOOD &&
                 UA_String_copy(uri, &f->serviceUri) == UA_STATUSCODE_GOOD &&
                 UA_ByteString_copy(cert, &f->serviceCert) == UA_STATUSCODE_GOOD;
        }
        if(!ok)
            ga_not_tested(ctx, "the service offers no Anonymous UserTokenPolicy (the Session's "
                               "own identity); %zu policies", nPol);
    }
    gt_free_out(out, outN);
    return ok;
}

/* StartRequestToken for a ResourceId nobody registered: Bad_NotSupported
 * or Bad_NotImplemented means no token requests at all. */
static bool flow_supported(ga_ctx *ctx, gds_target *t, const UA_NodeId svc) {
    az_policy pol;
    pick_policy(t, svc, &pol);
    UA_StatusCode r = start_token(t, NULL, svc, NO_RESOURCE, &pol);
    if(gt_absent(ctx, r, true, "StartRequestToken"))
        return false;
    if(r == UA_STATUSCODE_BADNOTSUPPORTED || r == UA_STATUSCODE_BADNOTIMPLEMENTED) {
        ga_not_supported(ctx, "StartRequestToken -> %s: the service issues no tokens",
                         UA_StatusCode_name(r));
        return false;
    }
    return true;
}

/* Up to a live Session of a Client application the GDS issued. */
static bool flow_setup(ga_ctx *ctx, gds_target *t, az_flow *f) {
    memset(f, 0, sizeof(*f));
    if(!find_svc(ctx, t, &f->svc) || !flow_supported(ctx, t, f->svc) ||
       !flow_describe(ctx, t, f))
        return false;
    UA_StatusCode r = gt_register(t, UA_APPLICATIONTYPE_SERVER, f->resource,
                                  sizeof(f->resource), &f->resourceApp);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: registering the resource Server -> %s", UA_StatusCode_name(r));
        return false;
    }
    r = gt_issue_key(t, ctx, f->clientUri, sizeof(f->clientUri), &f->clientApp, &f->cert,
                     &f->issuer, &f->key);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: a certificate for a Client application -> %s",
                      UA_StatusCode_name(r));
        return false;
    }
    f->c = gt_new_client_as(t, &f->cert, &f->key, f->clientUri);
    r = f->c ? UA_Client_connect(f->c, t->url) : UA_STATUSCODE_BADOUTOFMEMORY;
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: Session with the GDS-issued certificate -> %s",
                      UA_StatusCode_name(r));
        return false;
    }
    return true;
}

/* StartRequestToken and FinishRequestToken on the Client's Session. */
static UA_StatusCode flow_token(gds_target *t, az_flow *f, const char **step) {
    UA_String res = UA_STRING(f->resource);
    UA_ByteString none = UA_BYTESTRING_NULL;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &res, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &f->policyId, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_BYTESTRING]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    *step = "StartRequestToken";
    UA_StatusCode r = az_call(t, f->c, f->svc, "StartRequestToken", 3, in, 2, &outN, &out);
    const UA_Guid *id = r == UA_STATUSCODE_GOOD
                            ? uac_out_scalar(out, outN, 1, &UA_TYPES[UA_TYPES_GUID])
                            : NULL;
    UA_Guid req;
    if(r == UA_STATUSCODE_GOOD && !id)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(id)
        req = *id;
    gt_free_out(out, outN);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_AnonymousIdentityToken anon;
    UA_AnonymousIdentityToken_init(&anon);
    anon.policyId = f->policyId;
    UA_ExtensionObject tok;
    UA_ExtensionObject_setValue(&tok, &anon, &UA_TYPES[UA_TYPES_ANONYMOUSIDENTITYTOKEN]);
    UA_SignatureData sig;
    UA_SignatureData_init(&sig);
    UA_Variant_setScalar(&in[0], &req, &UA_TYPES[UA_TYPES_GUID]);
    UA_Variant_setArray(&in[1], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &tok, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    UA_Variant_setScalar(&in[3], &sig, &UA_TYPES[UA_TYPES_SIGNATUREDATA]);
    *step = "FinishRequestToken";
    r = az_call(t, f->c, f->svc, "FinishRequestToken", 4, in, 4, &outN, &out);
    const UA_String *at =
        r == UA_STATUSCODE_GOOD ? uac_out_scalar(out, outN, 0, &UA_TYPES[UA_TYPES_STRING]) : NULL;
    const UA_DateTime *ae =
        r == UA_STATUSCODE_GOOD ? uac_out_scalar(out, outN, 1, &UA_TYPES[UA_TYPES_DATETIME]) : NULL;
    const UA_String *rt =
        r == UA_STATUSCODE_GOOD ? uac_out_scalar(out, outN, 2, &UA_TYPES[UA_TYPES_STRING]) : NULL;
    if(r == UA_STATUSCODE_GOOD && (!at || !ae || at->length == 0))
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD) {
        f->accessExpiry = *ae;
        r = UA_String_copy(at, &f->access);
        if(r == UA_STATUSCODE_GOOD && rt)
            r = UA_String_copy(rt, &f->refresh);
    }
    gt_free_out(out, outN);
    return r;
}

/* flow_token ended with r at step. The service "determines if the Client is
 * permitted" (§9.3) and which resources it knows: the ResourceId is only
 * "usually" an ApplicationUri (§9.6.6). Such an answer shows no fault. */
static bool flow_refused(ga_ctx *ctx, const char *step, UA_StatusCode r) {
    bool start = strcmp(step, "StartRequestToken") == 0;
    if(start && r == UA_STATUSCODE_BADNOTFOUND)
        ga_not_tested(ctx, "StartRequestToken -> %s: the ApplicationUri of a registered Server is "
                           "no resource of this service; configure it to accept registered "
                           "Servers as resources", UA_StatusCode_name(r));
    else if(r == UA_STATUSCODE_BADUSERACCESSDENIED ||
            (!start && r == UA_STATUSCODE_BADIDENTITYTOKENREJECTED))
        ga_not_tested(ctx, "%s -> %s: the service gives this Client no token; allow Clients the "
                           "GDS issued a certificate to request tokens (the AccessTokenRequestor "
                           "Privilege, 12 §9.2)", step, UA_StatusCode_name(r));
    else
        return false;
    return true;
}

/* The verdict on the token: a Fail or Warn is recorded and true returned. */
static bool token_fault(ga_ctx *ctx, const az_flow *f, const UA_String *token, const char *which) {
    const gjwt_want want = {&f->serviceCert, &f->serviceUri, f->resource};
    char why[384];
    ga_verdict v = gjwt_check(token, &want, why, sizeof(why));
    if(v == GA_FAIL)
        ga_fail(ctx, "%s: %s", which, why);
    else if(v == GA_WARN)
        ga_warn(ctx, "%s: %s", which, why);
    return v != GA_PASS;
}

static void t_token_flow(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    az_flow f;
    if(flow_setup(ctx, t, &f)) {
        const char *step = "";
        UA_StatusCode r = flow_token(t, &f, &step);
        if(r != UA_STATUSCODE_GOOD) {
            if(!flow_refused(ctx, step, r))
                ga_fail(ctx, "%s for a registered Server, from a Client the GDS issued -> %s",
                        step, UA_StatusCode_name(r));
        } else if(!token_fault(ctx, &f, &f.access, "the AccessToken")) {
            ga_pass(ctx, "a JWT AccessToken for the resource, signed with the ServiceCertificate "
                         "key (%zu bytes)", f.access.length);
        }
    }
    flow_clear(t, &f);
}

static void refresh(ga_ctx *ctx, gds_target *t, const az_flow *f) {
    UA_String res = UA_STRING((char *)(uintptr_t)f->resource);
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &res, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)&f->refresh, &UA_TYPES[UA_TYPES_STRING]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = az_call(t, f->c, f->svc, "RefreshToken", 2, in, 4, &outN, &out);
    const UA_String *at = r == UA_STATUSCODE_GOOD
                              ? uac_out_scalar(out, outN, 0, &UA_TYPES[UA_TYPES_STRING])
                              : NULL;
    if(r == UA_STATUSCODE_BADUSERACCESSDENIED)
        ga_not_tested(ctx, "RefreshToken -> %s: the service lets this Client refresh no token",
                      UA_StatusCode_name(r));
    else if(r != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "RefreshToken with the RefreshToken just issued -> %s", UA_StatusCode_name(r));
    else if(!at || at->length == 0)
        ga_fail(ctx, "RefreshToken returned no AccessToken");
    else if(!token_fault(ctx, f, at, "the refreshed AccessToken"))
        ga_pass(ctx, "a new AccessToken for the RefreshToken");
    gt_free_out(out, outN);
}

static void t_token_refresh(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    az_flow f;
    if(flow_setup(ctx, t, &f)) {
        const char *step = "";
        UA_StatusCode r = flow_token(t, &f, &step);
        if(r != UA_STATUSCODE_GOOD) {
            if(!flow_refused(ctx, step, r))
                ga_not_tested(ctx, "setup: %s -> %s", step, UA_StatusCode_name(r));
        } else if(f.refresh.length == 0) {
            ga_not_supported(ctx, "FinishRequestToken returned no RefreshToken");
        } else {
            refresh(ctx, t, &f);
        }
    }
    flow_clear(t, &f);
}

/* ---- audit events (§9.6.10, §9.6.11) ---- */

/* Watch for events of one type while a token is requested. False when the
 * test is decided; else *hits came, *good of them with Status TRUE. */
static bool audit_flow(ga_ctx *ctx, gds_target *t, az_flow *f, UA_UInt32 typeId, size_t *hits,
                       size_t *good) {
    bool on;
    if(!flow_setup(ctx, t, f) || !gev_auditing(ctx, t, &on))
        return false;
    gev_watch w;
    UA_StatusCode r = gev_start(t, gt_node(t, typeId), NULL, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
        return false;
    }
    const char *step = "";
    r = flow_token(t, f, &step);
    if(r == UA_STATUSCODE_GOOD)
        gev_wait(t, &w, 1);
    gev_end(t, &w);
    *hits = w.sink.hits;
    *good = w.sink.good;
    if(r != UA_STATUSCODE_GOOD) {
        if(!flow_refused(ctx, step, r))
            ga_not_tested(ctx, "setup: %s -> %s", step, UA_StatusCode_name(r));
        return false;
    }
    return !gev_silent(ctx, t, on, w.sink.hits);
}

static void audit_test(ga_ctx *ctx, gds_target *t, UA_UInt32 typeId, const char *what,
                       bool required) {
    az_flow f = {0};
    size_t hits = 0, good = 0;
    if(!audit_flow(ctx, t, &f, typeId, &hits, &good))
        (void)0; /* decided */
    else if(hits == 0 && required)
        ga_fail(ctx, "no %s event for an issued AccessToken" GEV_RIGHTS, what);
    else if(hits == 0)
        ga_warn(ctx, "no %s event for an AccessToken that FinishRequestToken returned: 12 §9.6.11 "
                     "says \"when a AccessToken is issued\", but also that it is the result of "
                     "RequestAccessToken", what);
    else if(good == 0)
        ga_fail(ctx, "%zu %s event(s), none with Status TRUE", hits, what);
    else
        ga_pass(ctx, "%zu %s event(s) with Status TRUE", hits, what);
    flow_clear(t, &f);
}

static void t_audit_requested(ga_ctx *ctx, void *p) {
    audit_test(ctx, p, ID_ACCESSTOKENREQUESTEDAUDITEVENTTYPE, "AccessTokenRequestedAuditEventType",
               true);
}

static void t_audit_issued(ga_ctx *ctx, void *p) {
    audit_test(ctx, p, UA_GDSID_ACCESSTOKENISSUEDAUDITEVENTTYPE, "AccessTokenIssuedAuditEventType",
               false);
}

const ga_test spec_authz_tests[] = {
    {"gds.az.service", "12 §9.6.3, §9.6.4", "AuthorizationServices holds an AuthorizationService with its Mandatory members",
     false, false, t_service},
    {"gds.az.description", "12 §9.6.4, §9.6.9", "GetServiceDescription matches the ServiceUri and ServiceCertificate Properties",
     false, false, t_description},
    {"gds.az.start_unknown_resource", "12 §9.6.6", "StartRequestToken refuses an unknown ResourceId",
     false, false, t_start_unknown_resource},
    {"gds.az.finish_unknown", "12 §9.6.7", "FinishRequestToken refuses an unknown RequestId",
     false, false, t_finish_unknown},
    {"gds.az.refresh_rejected", "12 §9.6.8", "RefreshToken refuses a refresh token it never issued",
     false, false, t_refresh_rejected},
    {"gds.az.sign_only", "12 §9.6.6", "StartRequestToken is refused over a SecureChannel that is not encrypted",
     false, false, t_sign_only},
    {"gds.az.token_flow", "12 §9.6.6, §9.6.7; 6 §6.5.2.3", "A Client the GDS issued gets a JWT AccessToken for a registered Server, signed with the ServiceCertificate key",
     true, false, t_token_flow},
    {"gds.az.token_refresh", "12 §9.6.8", "RefreshToken returns a new AccessToken for the RefreshToken just issued",
     true, false, t_token_refresh},
    {"gds.az.audit_requested", "12 §9.6.10", "FinishRequestToken raises an AccessTokenRequestedAuditEventType",
     true, false, t_audit_requested},
    {"gds.az.audit_issued", "12 §9.6.11", "An issued AccessToken raises an AccessTokenIssuedAuditEventType",
     true, false, t_audit_issued},
};
const size_t spec_authz_count = GDS_ARRAY_SIZE(spec_authz_tests);
