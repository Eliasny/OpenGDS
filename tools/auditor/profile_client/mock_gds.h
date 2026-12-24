/* OpenGDS Auditor - mock GDS: what its files share, and its variants.
 *   mock_gds.c       the pull path, the logins, main
 *   mock_variants.c  --break: the Directory and the CertificateManager
 *   mock_services.c  --break: KeyCredentials, AccessTokens, audit events
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_MOCK_GDS_H
#define GDSAUDIT_MOCK_GDS_H

#include <open62541/nodeids_gds.h>
#include <open62541/server.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>

#include "common/buf.h"
#include "common/limits.h"
#include "common/ua_args.h"
#include "test_ca.h"

#define MOCK_MAX_APPS 512 /* the GDS spec tests register a few hundred records per run */

/* --break NAME[,NAME...]: first the mock gets what it lacks for the tests
 * that run on it (queries, KeyCredentials, AccessTokens, audit events, checks
 * of the channel); that alone is "full". Every other name changes one thing.
 * Some are faults a test must catch, others are behaviour the specification
 * allows, which no test may fail: profile_gds/expected/mock_variants.csv has
 * the verdicts. */
typedef enum {
    MV_FULL = 0,
    /* a Session without security: refused by all but FindApplications (12 §6.5.3) */
    MV_NONE_SESSION,
    MV_NONE_REGISTER,  /* and RegisterApplication answers */
    MV_NONE_SIGN,      /* and StartSigningRequest answers */
    MV_NONE_TRUSTLIST, /* and GetTrustList answers */
    /* the user of --visitor */
    MV_VISITOR_MAY,    /* may call everything */
    MV_VISITOR_HIDDEN, /* may register; the record is held back (§6.4 Table 3) */
    MV_VISITOR_QUEUED, /* may ask for a certificate; no administrator approves it */
    /* the --user lacks a Role: BadUserAccessDenied */
    MV_REGISTER_DENIED, /* RegisterApplication */
    MV_DIR_DENIED,      /* GetApplication, UpdateApplication, UnregisterApplication */
    MV_GET_DENIED,      /* GetApplication only */
    MV_CA_DENIED,       /* the certificate Methods and the TrustList */
    MV_CA_LATE_DENIED,  /* what comes after signing: status, certificates, revocation,
                         * writing the TrustList */
    MV_TL_DENIED,       /* the TrustList Object */
    MV_ROLES_DENIED,    /* what Part 18 is for: the Methods of namespace 0 and reading
                         * SecurityAdmin.Identities */
    /* the Directory */
    MV_PLAIN_DIRECTORY,   /* a DirectoryType: no CertificateManager (§3.1.8) */
    MV_NO_STATUS_METHOD,  /* a CertificateDirectoryType without GetCertificateStatus */
    MV_SERVER_NEEDS_URLS, /* RegisterApplication refuses a Server without DiscoveryUrls */
    MV_QUERY_SCAN,        /* MaxRecordsToReturn counts the records looked at */
    MV_QUERY_ENDLESS,     /* NextRecordId never becomes 0 */
    MV_QUERY_LOST,        /* a record is lost at every page end */
    MV_QUERY_PAGED,       /* at most 1 record is looked at per call, whatever was asked */
    MV_QUERY_DENIED,      /* QueryApplications -> BadUserAccessDenied */
    /* the CertificateManager */
    MV_ECC_ONLY,            /* the group has an ECC CertificateType only (§7.8.3.3) */
    MV_NO_GROUPS,           /* a new application is in no group */
    MV_KEYPAIR_NOT_ALLOWED, /* StartNewKeyPairRequest -> BadRequestNotAllowed */
    MV_KEYPAIR_DENIED,      /* StartNewKeyPairRequest -> BadUserAccessDenied */
    MV_SIGN_NOT_ALLOWED,    /* StartSigningRequest -> BadRequestNotAllowed */
    MV_SIGN_DENIED,         /* StartSigningRequest -> BadUserAccessDenied */
    MV_SIGN_BROKEN,         /* StartSigningRequest -> BadInternalError */
    MV_FINISH_REJECTED,     /* FinishRequest -> BadRequestNotAllowed */
    MV_ISSUER_ORDER,        /* an intermediate CA signs; the root comes first */
    MV_ISSUER_WRONG,        /* IssuerCertificates holds a foreign CA */
    MV_ISSUER_NO_ROOT,      /* IssuerCertificates holds the intermediate only */
    MV_TRUSTLIST_EMPTY,
    MV_TRUSTLIST_GARBAGE,
    MV_CHECK_RESULT, /* CheckRevocationStatus reports a bad Signature as Method result */
    MV_CHECK_ANY,    /* CheckRevocationStatus reports every certificate as Good */
    /* the KeyCredentialService */
    MV_KC_NO_RSA,       /* SecurityPolicyUris lists ECC policies only */
    MV_KC_DENIED,       /* every call -> BadUserAccessDenied */
    MV_KC_OWN_CERT,     /* takes only the Certificate of the SecureChannel */
    MV_KC_NO_CERT,      /* every PublicKey -> BadCertificateInvalid */
    MV_KC_POLICY_ALONE, /* a SecurityPolicyUri without a PublicKey is accepted */
    MV_KC_BROKEN,       /* StartRequest -> BadInternalError */
    MV_KC_FINISH_DENIED, /* FinishRequest -> BadUserAccessDenied */
    MV_KC_REVOKE_DENIED, /* Revoke -> BadUserAccessDenied */
    /* the AuthorizationService */
    MV_AZ_LEAF,           /* the Property holds the certificate, the Method the chain */
    MV_AZ_OTHER_CERT,     /* the Method returns another certificate than the Property */
    MV_AZ_NO_DESCRIPTION, /* GetServiceDescription -> BadUserAccessDenied */
    MV_AZ_UNKNOWN,        /* no ApplicationUri is a resource */
    MV_AZ_DENIED,         /* no Client gets a token: BadUserAccessDenied */
    MV_AZ_OPEN,           /* any ResourceId, RequestId and RefreshToken is accepted */
    MV_JWT_SPACED,        /* white space, another order, aud as an array */
    MV_JWT_PS256,         /* signed with an algorithm the Auditor does not know */
    MV_JWT_NO_ISS,
    MV_JWT_UNSIGNED, /* alg none */
    MV_JWT_FORGED,   /* the signature does not verify */
    MV_JWT_EXPIRED,
    MV_JWT_OTHER_AUD,
    /* audit events */
    MV_AUDIT_HIDDEN,  /* Auditing TRUE, but the user is shown no event */
    MV_AUDIT_PARTIAL, /* events for registrations only */
    MV_AUDIT_REFUSED, /* Auditing FALSE, and no event subscription */
    MV_COUNT
} mock_variant;

/* Take the NAMEs of --break; false for one that does not exist. */
GDS_MUST_CHECK bool mock_set_variants(const char *names);
bool mock_is(mock_variant v); /* MV_FULL: with any --break */

typedef struct {
    UA_ApplicationRecordDataType rec;
    UA_Boolean hasCert;
    bool gone;   /* unregistered */
    bool hidden; /* registered but not listed (MV_VISITOR_HIDDEN) */
} mock_app;

/* Single-threaded server: touched only from callbacks on the server thread. */
typedef struct {
    testca_t ca;
    UA_UInt16 ns;
    mock_app apps[MOCK_MAX_APPS]; /* the record id of apps[i] is i + 1 */
    size_t appsN;
    gds_buf cert, key;  /* the GDS's own identity */
    gds_buf clientCert; /* the Client certificate of the last secured Session */
} mock_gds;
extern mock_gds mock;

mock_app *mock_find_app(const UA_NodeId *id);
UA_NodeId mock_node(UA_UInt32 id); /* in the GDS namespace */

/* What the mock knows of a Session: the context of its Method callbacks */
typedef struct {
    bool visitor; /* the user of --visitor, who has no Role */
    UA_MessageSecurityMode mode;
} mock_session;

/* BadSecurityModeInsufficient on a channel below least, unless the variant
 * leaves the Method open. The mock without --break does not check. */
GDS_MUST_CHECK UA_StatusCode mock_channel(const void *sessionContext, UA_MessageSecurityMode least,
                                          mock_variant open);

/* ---- mock_variants.c ---- */

/* Before the server starts: the endpoint for MV_NONE_SESSION */
GDS_MUST_CHECK UA_StatusCode mock_config_variants(UA_ServerConfig *config);
GDS_MUST_CHECK UA_StatusCode mock_install_variants(UA_Server *server);
void mock_clear_variants(void);

/* The CA that signs, and the IssuerCertificates it returns: up to 2 */
const testca_t *mock_signer(void);
size_t mock_issuers(const testca_t *out[2]);

/* One letter per argument: s String, S String[], b ByteString, n NodeId,
 * N NodeId[], g Guid, B Boolean, u UInt32, t DateTime, c StatusCode,
 * x Structure, d SignatureData, P UserTokenPolicy[] */
typedef struct {
    UA_UInt32 id; /* in the GDS namespace; 0: any */
    const char *name, *in, *out;
    UA_MethodCallback cb;
} mock_method;
GDS_MUST_CHECK UA_StatusCode mock_add_methods(UA_Server *server, UA_NodeId parent,
                                              const mock_method *m, size_t n);

/* ---- mock_services.c ---- */

GDS_MUST_CHECK UA_StatusCode mock_install_services(UA_Server *server);
void mock_clear_services(void);
/* Raise an audit event of a type in the GDS namespace, as the variant says. */
void mock_audit(UA_Server *server, UA_UInt32 type);

/* ---- Method callbacks ---- */

#define METHOD(name)                                                                     \
    static UA_StatusCode name(UA_Server *server, const UA_NodeId *sessionId,             \
                              void *sessionContext, const UA_NodeId *methodId,           \
                              void *methodContext, const UA_NodeId *objectId,            \
                              void *objectContext, size_t inputSize,                     \
                              const UA_Variant *input, size_t outputSize, UA_Variant *output)
#define UNUSED_ARGS                                                                      \
    (void)server; (void)sessionId; (void)sessionContext; (void)methodId;                 \
    (void)methodContext; (void)objectId; (void)objectContext; (void)outputSize; \
    (void)input; (void)output; (void)inputSize
/* Every input checked before use (docs/architecture.md, input validation) */
#define NEED_INPUTS(n)                                                                   \
    if(inputSize < (n))                                                                  \
        return UA_STATUSCODE_BADARGUMENTSMISSING;
#define ARG(i, type, var)                                                                \
    const type *var = NULL; /* NOLINT(bugprone-macro-parentheses): type name */          \
    do {                                                                                 \
        const void *p_ = NULL;                                                           \
        UA_StatusCode r_ = gds_arg_scalar(&input[i], &UA_TYPES[UA_TYPES_##type##_IDX], &p_); \
        if(r_ != UA_STATUSCODE_GOOD)                                                     \
            return r_;                                                                   \
        (var) = p_;                                                                      \
    } while(0)

/* map from type name to UA_TYPES index for ARG() */
#define UA_TYPES_UA_NodeId_IDX UA_TYPES_NODEID
#define UA_TYPES_UA_Byte_IDX UA_TYPES_BYTE
#define UA_TYPES_UA_UInt32_IDX UA_TYPES_UINT32
#define UA_TYPES_UA_Int32_IDX UA_TYPES_INT32
#define UA_TYPES_UA_String_IDX UA_TYPES_STRING
#define UA_TYPES_UA_ByteString_IDX UA_TYPES_BYTESTRING
#define UA_TYPES_UA_Boolean_IDX UA_TYPES_BOOLEAN
#define UA_TYPES_UA_Guid_IDX UA_TYPES_GUID

#endif
