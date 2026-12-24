/* OpenGDS Auditor GDS profile - the GDS under test, seen only through
 * standard OPC UA (black box). Used by the T0 spec test programs.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_GDS_TARGET_H
#define GDSAUDIT_GDS_TARGET_H

#include <open62541/client.h>
#include <open62541/types_gds_generated.h>

#include "common/limits.h"
#include "harness.h"
#include "uaclient.h"

#define GT_MAX_TRUST 8

/* The type of the Directory Object (12 §6.5.2) */
typedef enum {
    GT_DIR_UNREAD = 0,
    GT_DIR_PLAIN,   /* DirectoryType (§6.5.3): no CertificateManager */
    GT_DIR_MANAGER, /* CertificateDirectoryType (§7.9.2) or a subtype of it */
    GT_DIR_OTHER    /* neither of them, or its supertypes cannot be browsed */
} gt_dir_kind;

typedef struct {
    /* configuration */
    const char *url;
    const char *user;          /* admin user able to register and request (NULL: none) */
    char password[256];
    const char *outsiderUser;  /* a user without any Role or Privilege (NULL: Anonymous) */
    char outsiderPassword[256];
    bool allowChanges;         /* the run may change the target */
    gds_buf trust[GT_MAX_TRUST];
    size_t trustN;
    gds_buf crls[GT_MAX_TRUST];
    size_t crlN;
    gds_buf cert, key;         /* the Auditor's own application identity */
    const char *appUri;        /* ApplicationUri in cert */
    unsigned pollSeconds;      /* FinishRequest wait bound */
    char runTag[17];           /* random per run, keeps records of different runs apart */
    unsigned seq;
    /* session state */
    UA_Client *client;
    UA_UInt16 ns;              /* GDS namespace index on the target */
    UA_UInt32 lastMethod;      /* the Directory Method gt_call called last */
    char errorText[256];       /* what the target said to its last Bad result ("": nothing) */
    /* what the target offers, read once (gds_ready.c) */
    gt_dir_kind dirKind;
    bool rsaKnown, rsaListed;  /* RsaSha256 in the DefaultApplicationGroup */
    bool auditSeen, auditAsked; /* the administrator's Session received an audit event;
                                 * it was asked for one (gds_audit.c) */
} gds_target;

/* Connect (or reuse the connection) as the configured admin user. */
GDS_MUST_CHECK UA_StatusCode gt_session(gds_target *t);
void gt_close(gds_target *t);
/* Encode the GDS DataTypes with namespace index ns (done by gt_session). */
void gt_bind_ns(UA_UInt16 ns);
void gt_clear(gds_target *t);

/* A fresh secure client with the Auditor identity, not connected. */
UA_Client *gt_new_client(gds_target *t);

/* Call Directory.<methodId> (GDS namespace numeric id). On Good, *out has
 * at least minOut entries; the caller frees it with gt_free_out. Else
 * errorText is the text the target sent with the error. */
GDS_MUST_CHECK UA_StatusCode gt_call(gds_target *t, UA_UInt32 methodId, size_t inN,
                                     const UA_Variant *in, size_t minOut, size_t *outN,
                                     UA_Variant **out);
void gt_free_out(UA_Variant *out, size_t outN);
/* The text of the first operation's error: the LocalizedText of its
 * DiagnosticInfo, else its AdditionalInfo, "" if there is none. */
void gt_error_text(const UA_CallResponse *resp, char *out, size_t outLen);

/* NodeId in the GDS namespace */
UA_NodeId gt_node(const gds_target *t, UA_UInt32 id);
const UA_DataType *gt_record_type(void);

/* "urn:opengds:auditor:<runTag>:<seq>" */
void gt_unique_uri(gds_target *t, char *out, size_t outLen);

/* Fill a valid record (borrowing uri/name strings) of the given type. */
void gt_record(UA_ApplicationRecordDataType *rec, const char *uri, UA_ApplicationType type,
               UA_LocalizedText *nameStorage, UA_String *discoveryUrlStorage);

/* RegisterApplication with a valid fresh record; *appId owned by caller. */
GDS_MUST_CHECK UA_StatusCode gt_register(gds_target *t, UA_ApplicationType type, char *uriOut,
                                         size_t uriLen, UA_NodeId *appId);

/* RegisterApplication with a caller-built record; *appId owned by caller. */
GDS_MUST_CHECK UA_StatusCode gt_register_record(gds_target *t, const UA_ApplicationRecordDataType *rec,
                                                UA_NodeId *appId);

/* Call obj.method with explicit NodeIds (objects other than the Directory).
 * Same result contract as gt_call. */
GDS_MUST_CHECK UA_StatusCode gt_call_obj(gds_target *t, UA_NodeId obj, UA_NodeId method,
                                         size_t inN, const UA_Variant *in, size_t minOut,
                                         size_t *outN, UA_Variant **out);

/* Resolve parent/<ns>:<name> with TranslateBrowsePathsToNodeIds. */
GDS_MUST_CHECK UA_StatusCode gt_find(UA_Client *c, UA_NodeId parent, UA_UInt16 ns,
                                     const char *name, UA_NodeId *out);

/* A connected session with the Auditor's application certificate and no
 * user (anonymous identity), or NULL with *r set. The caller deletes it
 * with gt_drop. */
UA_Client *gt_anon_session(gds_target *t, UA_StatusCode *r);
void gt_drop(UA_Client *c);

/* Ends the Fail text of a call that must need a Role: Table 2 of 12 §6.2 also
 * lets the Certificate carry a Privilege. */
#define GT_CERT_RIGHTS " (unless the GDS gave the Auditor's certificate a Role or Privilege)"
/* The outsider of the Role tests: a Session with the Auditor's certificate
 * and --outsider-user, or Anonymous without one. NULL when there is none to
 * be had; the test is then decided Not tested. */
UA_Client *gt_outsider(gds_target *t, ga_ctx *ctx);

/* UnregisterApplication of a record a test left behind; a note if it stays. */
void gt_unregister(gds_target *t, ga_ctx *ctx, const UA_NodeId *appId);

/* A session as the configured admin user over a Sign-only SecureChannel
 * (Basic256Sha256, then Aes128_Sha256_RsaOaep), or NULL with *r set when the
 * GDS offers no such endpoint. */
UA_Client *gt_sign_only_session(gds_target *t, UA_StatusCode *r);

/* Setup helper: register a fresh Client application and get it an RSA
 * certificate through the signing flow. On Good the caller owns *appId,
 * *cert and *issuer. */
GDS_MUST_CHECK UA_StatusCode gt_issue(gds_target *t, ga_ctx *ctx, char *uri, size_t uriLen,
                                      UA_NodeId *appId, gds_buf *cert, gds_buf *issuer);

/* gt_issue that also keeps the private key (*key, gds_buf_free_secret), so
 * the Auditor can open Sessions as that application. */
GDS_MUST_CHECK UA_StatusCode gt_issue_key(gds_target *t, ga_ctx *ctx, char *uri, size_t uriLen,
                                          UA_NodeId *appId, gds_buf *cert, gds_buf *issuer,
                                          gds_buf *key);
/* A fresh secure client with another application identity, not connected. */
UA_Client *gt_new_client_as(gds_target *t, const gds_buf *cert, const gds_buf *key,
                            const char *appUri);

/* The IssuerCertificates of a FinishRequest, in the order they came */
typedef struct {
    gds_buf cert[GDS_MAX_CHAIN_LEN];
    size_t n;
} gt_chain;
void gt_chain_free(gt_chain *c);
/* The entry that signed cert, a self-signed one first (a cross-signed CA
 * certificate does not decide by its place); NULL if none did. 12 §7.9.5
 * names no order. */
const gds_buf *gt_signer(const gt_chain *c, const gds_buf *cert);

/* StartSigningRequest + FinishRequest polling. On Good, certOut/issuers are
 * owned by the caller; privKeyLen reports whether a private key came back. */
GDS_MUST_CHECK UA_StatusCode gt_sign(gds_target *t, const UA_NodeId *appId, const gds_buf *csr,
                                     ga_ctx *ctx, gds_buf *certOut, gt_chain *issuers,
                                     size_t *privKeyLen);

/* The Roles the Methods ask of the --user */
#define GT_DISCOVERY_ADMIN "DiscoveryAdmin Role (12 §6.2)"
#define GT_CA_ADMIN "CertificateAuthorityAdmin Role (12 §7.2)"
#define GT_KC_ADMIN "KeyCredentialAdmin Role (12 §8.2)"
#define GT_SECURITY_ADMIN "SecurityAdmin Role (12 §6.2)"
/* r is BadUserAccessDenied on the administrator's Session: the --user lacks
 * the Role. Then it records Not tested and returns true. */
bool gt_denied(ga_ctx *ctx, UA_StatusCode r, const char *method, const char *role);
/* Not tested for a setup step that failed with r; a refusal of the last
 * gt_call for want of a Role names the Role. */
void gt_setup_failed(ga_ctx *ctx, const gds_target *t, UA_StatusCode r, const char *what);

/* The last gt_call was a certificate request or its FinishRequest and r is
 * an answer that shows no fault: the configuration does not allow the
 * request, the request was rejected, or the --user lacks the Role (12
 * §7.9.3 to §7.9.5). Then it records Not supported or Not tested and
 * returns true. */
bool gt_request_refused(ga_ctx *ctx, const gds_target *t, UA_StatusCode r);

/* The first Object organized or contained by folder that has a child
 * <GDS ns>:<method> (e.g. a KeyCredentialService under
 * KeyCredentialManagement). Bad_NotFound when there is none. */
GDS_MUST_CHECK UA_StatusCode gt_service(gds_target *t, UA_NodeId folder, const char *method,
                                        UA_NodeId *obj);

/* r says the method is not there (BadMethodInvalid, BadNotImplemented,
 * BadNodeIdUnknown). Then it records the verdict: Not supported for an
 * Optional method, Fail for a Mandatory one, and returns true. */
bool gt_absent(ga_ctx *ctx, UA_StatusCode r, bool optional, const char *method);

/* The DefaultApplicationGroup NodeId and RsaSha256ApplicationCertificateType */
UA_NodeId gt_default_group(const gds_target *t);
UA_NodeId gt_rsa_type(void);

/* What the target offers (gds_ready.c), read over the administrator's
 * Session and kept for the run. GT_DIR_UNREAD when that failed. */
gt_dir_kind gt_directory_kind(gds_target *t);
/* The CertificateTypes of the DefaultApplicationGroup (12 §7.8.3.1): how
 * many, and is RsaSha256ApplicationCertificateType one of them? */
GDS_MUST_CHECK UA_StatusCode gt_group_types(gds_target *t, size_t *n, bool *rsa);
/* ga_run_options.ready of the profile: a test that needs a CertificateManager
 * is Not supported on a plain DirectoryType; one that needs a certificate is
 * Not tested when the group has no type the Auditor can request. */
bool gt_ready(ga_ctx *ctx, const ga_test *test, void *profile);

#endif
