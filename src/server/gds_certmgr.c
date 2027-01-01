/* OpenGDS - CertificateManager methods (OPC 10000-12 §7.9): StartSigningRequest,
 * FinishRequest, GetCertificateGroups, GetTrustList, GetCertificateStatus,
 * GetCertificates, CheckRevocationStatus, StartNewKeyPairRequest, and the
 * signing worker.
 *
 * Decision G7: StartSigningRequest checks and stores the request and
 * returns at once; a background worker signs it through the CA slot
 * (opengds-signer); FinishRequest only reads the store. The approval
 * policy (gds_policy.c) approves a request on arrival or leaves it Pending
 * with a dialog for an administrator (gds_approvals.c); FinishRequest
 * answers Bad_NothingToDo until it is signed and Bad_RequestNotAllowed
 * once the administrator or the signer refused it (§7.9.5).
 * Access: CertificateAuthorityAdmin, or the application itself (its client
 * certificate carries the record's ApplicationUri, §7.2).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "ca_x509.h"
#include "common/ids.h"
#include "common/limits.h"
#include "common/monotonic.h"
#include "common/renew.h"
#include "gds_internal.h"
#include "common/banned.h"

#define WORKER_IDLE_SECONDS 2

/* ---- shared checks ---- */

/* A14: refused by our own checks; the embedder's may_manage hook decides,
 * and the method runs again if it allows. */
#define DEFER_IF_DENIED(fn, r, app)                                                          \
    do {                                                                                     \
        if((r) == UA_STATUSCODE_BADUSERACCESSDENIED)                                         \
            return gds_embed_defer_rights(s, fn, sessionId, sessionContext, methodId, objectId, \
                                          &(app), inputSize, input, outputSize, output);     \
    } while(0)

/* The application must exist, and the caller must be a CA admin or it. */
static UA_StatusCode check_app(gds_server *s, void *sessionContext, const UA_Guid *appId) {
    UA_ApplicationRecordDataType rec;
    UA_StatusCode r = gds_load_app(s, appId, &rec);
    const gds_session *ss = sessionContext;
    if(r == UA_STATUSCODE_GOOD &&
       !gds_session_has(sessionContext, GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN) &&
       !gds_session_is_app(sessionContext, &rec.applicationUri) &&
       !(ss && ss->managedGranted && UA_Guid_equal(&ss->managedApp, appId)))
        r = UA_STATUSCODE_BADUSERACCESSDENIED; /* the embedder's hook may still allow it (A14) */
    UA_ApplicationRecordDataType_clear(&rec);
    return r;
}

/* Null or the DefaultApplicationGroup (the only group in T1). */
static UA_StatusCode group_arg(gds_server *s, size_t inputSize, const UA_Variant *input, size_t i,
                               UA_UInt32 *group) {
    const UA_NodeId *g = NULL;
    UA_StatusCode r = gds_in_nodeid(inputSize, input, i, &g);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId def =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    if(!UA_NodeId_isNull(g) && !UA_NodeId_equal(g, &def))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    *group = UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP;
    return UA_STATUSCODE_GOOD;
}

/* DefaultApplicationGroup.CertificateTypes (12 §7.8.3.1): the types the CA
 * issues for the group, those whose issuer the CA slot has. RsaMin is
 * deprecated with its SecurityPolicies and is not issued. The first entry is
 * the default. */
static const UA_UInt32 groupCertTypes[] = {UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE,
                                           UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE,
                                           UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE,
                                           UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE,
                                           UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE,
                                           UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE,
                                           UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE};

const gds_buf *gds_issuer_cert(const gds_server *s, UA_UInt32 certType) {
    gds_ca_issuer i;
    if(!gds_ca_issuer_of(certType, &i) || s->issuerCert[i].len == 0)
        return NULL;
    return &s->issuerCert[i];
}

void gds_issuers_parse(const gds_server *s, X509 *out[GDS_CA_ISSUERS], size_t *n) {
    *n = 0;
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++) {
        const unsigned char *p = s->issuerCert[i].data;
        X509 *x = s->issuerCert[i].len ? d2i_X509(NULL, &p, (long)s->issuerCert[i].len) : NULL;
        if(x)
            out[(*n)++] = x;
    }
}

static bool offered(const gds_server *s, UA_UInt32 type) {
    return gds_issuer_cert(s, type) != NULL;
}

void gds_cas_parse(const gds_server *s, X509 *ca[GDS_CA_ISSUERS]) {
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++) {
        const unsigned char *p = s->issuerCert[i].data;
        ca[i] = s->issuerCert[i].len ? d2i_X509(NULL, &p, (long)s->issuerCert[i].len) : NULL;
    }
}

void gds_cas_free(X509 *ca[GDS_CA_ISSUERS]) {
    for(size_t i = 0; i < GDS_CA_ISSUERS; i++) {
        X509_free(ca[i]);
        ca[i] = NULL;
    }
}

bool gds_signed_by(X509 *const ca[GDS_CA_ISSUERS], X509 *x, gds_ca_issuer *i) {
    unsigned first = (unsigned)*i;
    bool found = false;
    (void)ERR_set_mark(); /* every other CA's key fails, and says so */
    for(unsigned n = 0; x && !found && n <= GDS_CA_ISSUERS; n++) {
        unsigned c = n == 0 ? first : n - 1;
        EVP_PKEY *k = c < GDS_CA_ISSUERS && (n == 0 || c != first) && ca[c]
                          ? X509_get0_pubkey(ca[c])
                          : NULL;
        found = k && X509_verify(x, k) == 1;
        if(found)
            *i = (gds_ca_issuer)c; // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange): c < GDS_CA_ISSUERS
    }
    (void)ERR_pop_to_mark();
    return found;
}

const gds_buf *gds_issuer_for(const gds_server *s, UA_UInt32 certType, const gds_buf *cert) {
    gds_ca_issuer i = GDS_CA_ISSUER_RSA, type = GDS_CA_ISSUER_RSA;
    if(gds_ca_issuer_of(certType, &type))
        i = type; /* tried first */
    const unsigned char *p = cert->data;
    X509 *x = cert->len ? d2i_X509(NULL, &p, (long)cert->len) : NULL;
    X509 *ca[GDS_CA_ISSUERS];
    gds_cas_parse(s, ca);
    bool found = gds_signed_by(ca, x, &i);
    gds_cas_free(ca);
    X509_free(x);
    if(!found) {
        gds_ca_missing(type);
        return NULL;
    }
    return &s->issuerCert[i];
}

void gds_ca_missing(gds_ca_issuer issuer) {
    const char *dir = gds_ca_issuer_dir(issuer);
    if(dir)
        fprintf(stderr, "opengds: no CA for ca_dir/%s, which issued certificates in the store: "
                        "the directory is missing or holds another key (or the signer is older "
                        "than it); restore it from the backup, do not make an empty one\n", dir);
    else
        fprintf(stderr, "opengds: no CA of this server issued a certificate in the store\n");
}

bool gds_group_type(const gds_server *s, const UA_NodeId *t, UA_UInt32 *type) {
    if(!t || UA_NodeId_isNull(t)) {
        *type = groupCertTypes[0];
        return true;
    }
    if(t->namespaceIndex != 0 || t->identifierType != UA_NODEIDTYPE_NUMERIC)
        return false;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(groupCertTypes); i++)
        if(t->identifier.numeric == groupCertTypes[i] && offered(s, groupCertTypes[i])) {
            *type = groupCertTypes[i];
            return true;
        }
    return false; /* §7.9.3, §7.9.4: not a type of the group, Bad_InvalidArgument */
}

/* Null means the group's default type. */
static UA_StatusCode type_arg(const gds_server *s, size_t inputSize, const UA_Variant *input,
                              size_t i, UA_UInt32 *type) {
    const UA_NodeId *t = NULL;
    UA_StatusCode r = gds_in_nodeid(inputSize, input, i, &t);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    return gds_group_type(s, t, type) ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINVALIDARGUMENT;
}

static UA_StatusCode set_group_types(gds_server *s) {
    UA_NodeId ids[GDS_ARRAY_SIZE(groupCertTypes)];
    size_t n = 0;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(groupCertTypes); i++)
        if(offered(s, groupCertTypes[i]))
            ids[n++] = UA_NODEID_NUMERIC(0, groupCertTypes[i]);
    UA_Variant v;
    UA_Variant_setArray(&v, ids, n, &UA_TYPES[UA_TYPES_NODEID]);
    return UA_Server_writeValue(
        s->ua,
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_CERTIFICATETYPES),
        v);
}

/* ---- StartSigningRequest ---- */

/* §7.9.3: "The ApplicationUri shall be specified in the CSR" and be the
 * record's: the subjectAltName of its extension request holds exactly one
 * URI, the same bytes. Only this is taken from it: the certificate's names
 * come from the record (decision G5). */
static bool csr_names_app(X509_REQ *req, const UA_String *uri) {
    STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(req);
    /* NULL also when there are two subjectAltNames */
    GENERAL_NAMES *names = exts ? X509V3_get_d2i(exts, NID_subject_alt_name, NULL, NULL) : NULL;
    size_t uris = 0;
    bool same = false;
    for(int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
        if(g->type != GEN_URI)
            continue;
        const ASN1_IA5STRING *u = g->d.uniformResourceIdentifier;
        uris++;
        same = u->length > 0 && (size_t)u->length == uri->length &&
               memcmp(u->data, uri->data, uri->length) == 0;
    }
    GENERAL_NAMES_free(names);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    return uris == 1 && same;
}

/* The CertificateRequest, judged when it arrives: what the signer refuses
 * (cax_check_csr, the same function) is refused here, before anyone has to
 * approve it. Bad_InvalidArgument: no valid PKCS #10 request;
 * Bad_NotSupported: its key does not fit the CertificateType;
 * Bad_CertificateUriInvalid: its ApplicationUri is not the record's. */
static UA_StatusCode csr_arg(gds_server *s, const UA_Variant *v, const UA_Guid *appId,
                             UA_UInt32 type, const UA_ByteString **csr) {
    gds_ca_issuer issuer;
    if(gds_arg_bytes(v, GDS_MAX_CSR_SIZE, csr) != UA_STATUSCODE_GOOD ||
       !gds_ca_issuer_of(type, &issuer))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    gds_buf der = {(*csr)->data, (*csr)->length};
    X509_REQ *req = NULL;
    EVP_PKEY *key = NULL;
    gds_status st = cax_check_csr(&der, issuer, &req, &key);
    EVP_PKEY_free(key);
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    UA_ApplicationRecordDataType rec;
    UA_StatusCode r = gds_load_app(s, appId, &rec);
    if(r == UA_STATUSCODE_GOOD && !csr_names_app(req, &rec.applicationUri))
        r = UA_STATUSCODE_BADCERTIFICATEURIINVALID;
    UA_ApplicationRecordDataType_clear(&rec);
    X509_REQ_free(req);
    return r;
}

/* StartSigningRequest's arguments and checks (§7.9.3). */
static UA_StatusCode signing_args(gds_server *s, void *sessionContext, size_t inputSize,
                                  const UA_Variant *input, UA_Guid *appId, UA_UInt32 *group,
                                  UA_UInt32 *type, const UA_ByteString **csr) {
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, appId);
    if(r == UA_STATUSCODE_GOOD)
        r = group_arg(s, inputSize, input, 1, group);
    if(r == UA_STATUSCODE_GOOD)
        r = type_arg(s, inputSize, input, 2, type);
    if(r == UA_STATUSCODE_GOOD && inputSize < 4)
        r = UA_STATUSCODE_BADARGUMENTSMISSING;
    if(r == UA_STATUSCODE_GOOD)
        r = csr_arg(s, &input[3], appId, *type, csr);
    if(r == UA_STATUSCODE_GOOD && gds_issuance_held(s, appId))
        r = UA_STATUSCODE_BADREQUESTNOTALLOWED; /* held by the embedder (A13) */
    return r;
}

/* The method call a request came in on, so that the approval hook (A22)
 * can run it again on a worker. */
typedef struct {
    UA_MethodCallback fn;
    const UA_NodeId *sessionId;
    void *sessionContext;
    const UA_NodeId *methodId;
    const UA_NodeId *objectId;
    size_t inputSize;
    const UA_Variant *input;
    size_t outputSize;
    UA_Variant *output;
} method_call;

#define METHOD_CALL(f)                                                                     \
    {(f), sessionId, sessionContext, methodId, objectId, inputSize, input, outputSize, output}

/* A22: a request the policy leaves Pending goes to the embedder's approval
 * hook once (on a worker; Good_CompletesAsynchronously, then the method
 * runs again); its yes makes the request Received. */
static UA_StatusCode approval_hook(gds_server *s, const method_call *mc, gds_request *q) {
    const gds_session *ss = mc->sessionContext;
    if(q->state != GDS_REQ_PENDING || !s->approve || !ss)
        return UA_STATUSCODE_GOOD;
    if(ss->approvalAsked) {
        if(ss->approvalGranted && UA_Guid_equal(&ss->approvalApp, &q->appId))
            q->state = GDS_REQ_RECEIVED;
        return UA_STATUSCODE_GOOD;
    }
    UA_StatusCode r = gds_embed_defer_approval(s, mc->fn, mc->sessionId, mc->sessionContext,
                                               mc->methodId, mc->objectId, &q->appId,
                                               mc->inputSize, mc->input, mc->outputSize,
                                               mc->output);
    if(r == UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY || r == UA_STATUSCODE_BADSERVERTOOBUSY)
        return r;
    return UA_STATUSCODE_GOOD; /* no worker: it waits for an administrator */
}

/* Store a request (approved or Pending) and raise its dialog or kick the
 * worker. Shared by StartSigningRequest and StartNewKeyPairRequest. */
static UA_StatusCode submit_request(gds_server *s, const method_call *mc, gds_request *q);

/* May the caller request certificates for the ApplicationId it named? */
static bool has_right(gds_server *s, void *sessionContext, size_t inputSize,
                      const UA_Variant *input) {
    UA_Guid id;
    return gds_session_has(sessionContext, GDS_ROLE_CERTIFICATE_AUTHORITY_ADMIN) ||
           (gds_in_guid(s, inputSize, input, 0, &id) == UA_STATUSCODE_GOOD &&
            check_app(s, sessionContext, &id) == UA_STATUSCODE_GOOD);
}

/* CertificateRequestedAuditEventType (§7.9.12) for a StartSigningRequest
 * or StartNewKeyPairRequest: accepted (Status TRUE) or refused; one event
 * for the call, which also says if the embedder's hook approved it. The
 * InputArguments are the first nArgs inputs: never the key password. A
 * refusal, and any failure of a caller without the right, is recorded within
 * limits (gds_refused.c). */
static void audit_requested(gds_server *s, const UA_NodeId *sessionId, void *sessionContext,
                            UA_UInt32 method, size_t inputSize, const UA_Variant *input,
                            size_t nArgs, UA_StatusCode r) {
    bool refused = r == UA_STATUSCODE_BADUSERACCESSDENIED ||
                   r == UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT;
    if(!refused && !gds_audit_result(r))
        return;
    UA_UInt32 type = 0; /* the type asked for as given; 0 (null) if none can be named */
    if(inputSize > 2 && UA_Variant_hasScalarType(&input[2], &UA_TYPES[UA_TYPES_NODEID])) {
        const UA_NodeId *t = input[2].data;
        if(UA_NodeId_isNull(t))
            (void)gds_group_type(s, t, &type); /* null: the group's default */
        else if(t->namespaceIndex == 0 && t->identifierType == UA_NODEIDTYPE_NUMERIC)
            type = t->identifier.numeric;
    }
    size_t n = inputSize < nArgs ? inputSize : nArgs;
    if(refused ||
       (r != UA_STATUSCODE_GOOD && !has_right(s, sessionContext, inputSize, input))) {
        gds_cert_fields c;
        gds_cert_event_fields(s, type, &c);
        gds_refused_audit(s, sessionId, sessionContext,
                          UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE, method,
                          UA_GDSID_WELLKNOWNROLE_CERTIFICATEAUTHORITYADMIN, c.f, 2, input, n, r);
        return;
    }
    const gds_session *ss = sessionContext;
    bool byHook = ss && ss->approvalAsked && ss->approvalGranted;
    const char *msg = r != UA_STATUSCODE_GOOD ? UA_StatusCode_name(r)
                      : byHook ? "request accepted, approved by the embedder's approval hook"
                               : "request accepted";
    gds_status a = gds_cert_audit(s, gds_session_actor(sessionContext),
                                  UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE, method, type, input,
                                  n, r == UA_STATUSCODE_GOOD, msg);
    if(a != GDS_OK && a != GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: audit of a certificate request: %s\n", gds_status_name(a));
}

#define SIGNING_AUDITED_ARGS 4

static GDS_METHOD(start_signing_request);

static GDS_METHOD(start_signing_impl) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    UA_Guid appId;
    UA_UInt32 group = 0, type = 0;
    const UA_ByteString *csr = NULL;
    UA_StatusCode r = signing_args(s, sessionContext, inputSize, input, &appId, &group, &type, &csr);
    DEFER_IF_DENIED(start_signing_request, r, appId);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    gds_request q;
    memset(&q, 0, sizeof(q));
    if(gds_guid_random(&q.id) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    q.appId = appId;
    q.groupId = group;
    q.certType = type;
    q.csr.data = csr->data; /* borrowed for the insert */
    q.csr.len = csr->length;
    q.hasCaller = gds_session_cert_hash(sessionContext, q.caller);
    const method_call mc = METHOD_CALL(start_signing_request);
    r = submit_request(s, &mc, &q);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId rid = UA_NODEID_GUID(s->ns, q.id);
    return UA_Variant_setScalarCopy(&output[0], &rid, &UA_TYPES[UA_TYPES_NODEID]);
}

static GDS_METHOD(start_signing_request) {
    UA_StatusCode r = start_signing_impl(server, sessionId, sessionContext, methodId,
                                         methodContext, objectId, objectContext, inputSize,
                                         input, outputSize, output);
    audit_requested(gds_ctx(methodContext), sessionId, sessionContext,
                    UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, inputSize, input, SIGNING_AUDITED_ARGS,
                    r);
    return r;
}

static UA_StatusCode submit_request(gds_server *s, const method_call *mc, gds_request *q) {
    gds_status st = gds_policy_initial_state(s, mc->sessionContext, q, &q->state);
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    UA_StatusCode r = approval_hook(s, mc, q);
    if(r != UA_STATUSCODE_GOOD)
        return r; /* asynchronous: asked on a worker, the method runs again */
    if(q->state == GDS_REQ_PENDING && s->pendingApprovals >= GDS_MAX_PENDING_APPROVALS)
        return UA_STATUSCODE_BADSERVERTOOBUSY; /* decision D1 */
    gds_lock(s);
    st = gds_store_req_insert(s->store, q);
    gds_unlock(s);
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    if(q->state != GDS_REQ_PENDING) {
        gds_worker_kick(s);
        return UA_STATUSCODE_GOOD;
    }
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    r = gds_load_app(s, &q->appId, &rec);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_approvals_raise(s, q, &rec.applicationUri);
    UA_ApplicationRecordDataType_clear(&rec);
    if(r != UA_STATUSCODE_GOOD) { /* no dialog: nobody could approve it */
        gds_lock(s);
        st = gds_store_req_set_state(s->store, &q->id, GDS_REQ_FAILED, NULL, r);
        gds_unlock(s);
        if(st != GDS_OK) /* stays Pending: its dialog is raised at the next start */
            fprintf(stderr, "opengds: failing a request without a dialog: %s\n",
                    gds_status_name(st));
    }
    return r;
}

/* ---- StartNewKeyPairRequest ---- */

/* §7.9.4: PFX and PEM shall be supported; nothing else is offered
 * (SupportedPrivateKeyFormats). */
static UA_StatusCode key_format_arg(const UA_Variant *v, gds_ca_key_format *f) {
    const UA_String *fmt = NULL;
    if(gds_arg_string(v, GDS_MAX_STRING, &fmt) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_String pfx = UA_STRING_STATIC("PFX"), pem = UA_STRING_STATIC("PEM");
    if(UA_String_equal(fmt, &pfx))
        *f = GDS_CA_KEY_PFX;
    else if(UA_String_equal(fmt, &pem))
        *f = GDS_CA_KEY_PEM;
    else
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    return UA_STATUSCODE_GOOD;
}

/* SubjectName and DomainNames: checked for shape, then ignored; the record
 * decides both (§7.9.4 allows the GDS to ignore them; decision G5). A
 * longer entry than a DNS name can have is no domain name. */
static UA_StatusCode name_args(const UA_Variant *input) {
    const UA_String *subject = NULL;
    const void *names = NULL;
    size_t n = 0;
    if(gds_arg_string(&input[3], GDS_MAX_STRING, &subject) != UA_STATUSCODE_GOOD ||
       gds_arg_array(&input[4], &UA_TYPES[UA_TYPES_STRING], GDS_MAX_ARRAY_FIELD, &names, &n) !=
           UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const UA_String *domain = names;
    for(size_t i = 0; i < n; i++)
        if(domain[i].length > GDS_MAX_DOMAIN_NAME)
            return UA_STATUSCODE_BADINVALIDARGUMENT;
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode keypair_args(gds_server *s, void *sessionContext, size_t inputSize,
                                  const UA_Variant *input, gds_request *q, gds_ca_key_format *f,
                                  const UA_String **password) {
    const gds_session *ss = sessionContext;
    if(!ss || ss->securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT)
        return UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT; /* the password and key cross */
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &q->appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, &q->appId);
    if(r == UA_STATUSCODE_GOOD)
        r = group_arg(s, inputSize, input, 1, &q->groupId);
    if(r == UA_STATUSCODE_GOOD)
        r = type_arg(s, inputSize, input, 2, &q->certType);
    if(r == UA_STATUSCODE_GOOD && inputSize < 7)
        r = UA_STATUSCODE_BADARGUMENTSMISSING;
    if(r == UA_STATUSCODE_GOOD)
        r = name_args(input);
    if(r == UA_STATUSCODE_GOOD)
        r = key_format_arg(&input[5], f);
    if(r == UA_STATUSCODE_GOOD &&
       gds_arg_string(&input[6], GDS_MAX_KEY_PASSWORD, password) != UA_STATUSCODE_GOOD)
        r = UA_STATUSCODE_BADINVALIDARGUMENT;
    if(r == UA_STATUSCODE_GOOD && gds_issuance_held(s, &q->appId))
        r = UA_STATUSCODE_BADREQUESTNOTALLOWED; /* held by the embedder (A13) */
    return r;
}

static GDS_METHOD(start_new_key_pair_request);

static GDS_METHOD(start_new_key_pair_impl) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    gds_request q;
    memset(&q, 0, sizeof(q)); /* no CSR: a key pair request */
    gds_ca_key_format f = GDS_CA_KEY_PFX;
    const UA_String *password = NULL;
    UA_StatusCode r = keypair_args(s, sessionContext, inputSize, input, &q, &f, &password);
    DEFER_IF_DENIED(start_new_key_pair_request, r, q.appId);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(gds_guid_random(&q.id) != GDS_OK)
        return UA_STATUSCODE_BADINTERNALERROR;
    q.hasCaller = gds_session_cert_hash(sessionContext, q.caller);
    gds_status st = gds_kp_add(s, &q.id, f, password);
    if(st == GDS_ETOOBIG)
        return UA_STATUSCODE_BADSERVERTOOBUSY;
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    const method_call mc = METHOD_CALL(start_new_key_pair_request);
    r = submit_request(s, &mc, &q);
    if(r != UA_STATUSCODE_GOOD) { /* also when the hook runs it again */
        gds_kp_drop(s, &q.id);
        return r;
    }
    UA_NodeId rid = UA_NODEID_GUID(s->ns, q.id);
    return UA_Variant_setScalarCopy(&output[0], &rid, &UA_TYPES[UA_TYPES_NODEID]);
}

#define KEYPAIR_AUDITED_ARGS 6 /* all but PrivateKeyPassword */

static GDS_METHOD(start_new_key_pair_request) {
    UA_StatusCode r = start_new_key_pair_impl(server, sessionId, sessionContext, methodId,
                                              methodContext, objectId, objectContext, inputSize,
                                              input, outputSize, output);
    audit_requested(gds_ctx(methodContext), sessionId, sessionContext,
                    UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, inputSize, input,
                    KEYPAIR_AUDITED_ARGS, r);
    return r;
}

void gds_certmgr_hook_refused(gds_server *s, UA_MethodCallback fn, const UA_NodeId *sessionId,
                              void *sessionContext, size_t inputSize, const UA_Variant *input) {
    if(fn == start_signing_request)
        audit_requested(s, sessionId, sessionContext, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST,
                        inputSize, input, SIGNING_AUDITED_ARGS,
                        UA_STATUSCODE_BADUSERACCESSDENIED);
    else if(fn == start_new_key_pair_request)
        audit_requested(s, sessionId, sessionContext, UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST,
                        inputSize, input, KEYPAIR_AUDITED_ARGS,
                        UA_STATUSCODE_BADUSERACCESSDENIED);
}

/* CertificateRequestedAuditEventType with Status FALSE: "a new certificate
 * request has been accepted or rejected" (§7.9.12). The Method call that
 * accepted this one has its event; this one says that it was rejected
 * since. A key pair request has no CSR, and its password is never audited. */
void gds_audit_rejected(gds_server *s, const char *actor, const gds_request *q,
                        const char *reason) {
    bool keyPair = q->csr.len == 0;
    char msg[128];
    int n = snprintf(msg, sizeof(msg), "rejected: %s", reason);
    if(n < 0 || (size_t)n >= sizeof(msg))
        msg[0] = '\0';
    UA_NodeId app = UA_NODEID_GUID(s->ns, q->appId);
    UA_NodeId group = UA_NODEID_NUMERIC(s->ns, q->groupId), type = UA_NODEID_NUMERIC(0, q->certType);
    UA_ByteString csr = {q->csr.len, q->csr.data};
    UA_Variant args[4];
    UA_Variant_setScalar(&args[0], &app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&args[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&args[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&args[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    gds_status a = gds_cert_audit(
        s, actor, UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE,
        keyPair ? UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST : UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST,
        q->certType, args, keyPair ? 3 : 4, false, msg);
    if(a != GDS_OK && a != GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: audit of a rejected request: %s\n", gds_status_name(a));
}

/* ---- FinishRequest ---- */

/* Issued -> Delivered. A key pair request hands its key over exactly once;
 * without it (a restart, a switchover) the request fails and the client
 * starts again (§7.9.5). Under storeLock. */
static gds_status deliver(gds_server *s, gds_request *q, gds_buf *key) {
    if(q->csr.len == 0 && gds_kp_take_key(s, &q->id, key) != GDS_OK) {
        q->state = GDS_REQ_FAILED;
        q->error = UA_STATUSCODE_BADREQUESTNOTALLOWED;
        return gds_store_req_set_state(s->store, &q->id, GDS_REQ_FAILED, NULL, q->error);
    }
    return gds_store_req_set_state(s->store, &q->id, GDS_REQ_DELIVERED, &q->cert,
                                   UA_STATUSCODE_GOOD);
}

/* key: the generated private key of a key pair request, else empty. */
static UA_StatusCode finish_outputs(const gds_request *q, const gds_buf *ib, const gds_buf *key,
                                    UA_Variant *output) {
    if(!ib)
        return UA_STATUSCODE_BADUNEXPECTEDERROR; /* take_result is Good only with one */
    UA_ByteString cert = {q->cert.len, q->cert.data}, pk = {key->len, key->data};
    UA_ByteString issuer = {ib->len, ib->data};
    UA_StatusCode r = UA_Variant_setScalarCopy(&output[0], &cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &pk, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setArrayCopy(&output[2], &issuer, 1, &UA_TYPES[UA_TYPES_BYTESTRING]);
    return r;
}

/* §7.9.5: "the Client Certificate shall be the same as the one used to call
 * StartSigningRequest or StartNewKeyPairRequest". Not checked for a request
 * without a caller: stored before migration 007, made in process by an
 * embedder, or kept in a store backend that has no room for it. */
static bool same_caller(const void *sessionContext, const gds_request *q) {
    uint8_t cert[GDS_REQ_CALLER];
    return !q->hasCaller || (gds_session_cert_hash(sessionContext, cert) &&
                             memcmp(cert, q->caller, sizeof(cert)) == 0);
}

/* The request and its result: Good with the certificate in q and a
 * generated key in key, and the request is Delivered from now on. A
 * certificate may be fetched again (a client that lost the answer); a key
 * pair is handed over once, then its request is not valid any more and the
 * client starts a new one (§7.9.5). *issuer: the CA that signed it. */
static UA_StatusCode take_result(gds_server *s, const void *sessionContext, const UA_Guid *appId,
                                 const UA_Guid *reqId, gds_request *q, gds_buf *key,
                                 const gds_buf **issuer) {
    bool lost = false; /* the key of a signed key pair request is gone */
    gds_lock(s);
    gds_status st = gds_store_req_get(s->store, reqId, q);
    if(st == GDS_OK && !UA_Guid_equal(&q->appId, appId))
        st = GDS_ENOTFOUND; /* another application's request */
    if(st == GDS_OK && !same_caller(sessionContext, q))
        st = GDS_EDENIED;
    if(st == GDS_OK && q->state == GDS_REQ_DELIVERED && q->csr.len == 0)
        st = GDS_ENOTFOUND;
    /* a certificate whose CA is gone is not handed out with another one's:
     * it stays Issued until the CA is back */
    if(st == GDS_OK && (q->state == GDS_REQ_ISSUED || q->state == GDS_REQ_DELIVERED) &&
       !(*issuer = gds_issuer_for(s, q->certType, &q->cert)))
        st = GDS_EREMOTE;
    if(st == GDS_OK && q->state == GDS_REQ_ISSUED) {
        st = deliver(s, q, key);
        lost = st == GDS_OK && q->state == GDS_REQ_FAILED;
    }
    gds_unlock(s);
    if(lost)
        gds_audit_rejected(s, NULL, q, "the private key was lost after signing");
    if(st == GDS_ENOTFOUND)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(st != GDS_OK)
        return gds_status_to_ua(st);
    if(q->state == GDS_REQ_RECEIVED || q->state == GDS_REQ_PENDING)
        return UA_STATUSCODE_BADNOTHINGTODO; /* not approved or not signed yet: poll again */
    if(q->state == GDS_REQ_FAILED)
        return UA_STATUSCODE_BADREQUESTNOTALLOWED; /* refused, or its generated key is lost */
    return UA_STATUSCODE_GOOD;
}

/* CertificateDeliveredAuditEventType (§7.9.13): the certificate went out. */
static void audit_delivered(gds_server *s, void *sessionContext, UA_UInt32 certType,
                            size_t inputSize, const UA_Variant *input) {
    gds_status a = gds_cert_audit(s, gds_session_actor(sessionContext),
                                  UA_GDSID_CERTIFICATEDELIVEREDAUDITEVENTTYPE,
                                  UA_GDSID_DIRECTORY_FINISHREQUEST, certType, input,
                                  inputSize < 2 ? inputSize : 2, true, "certificate delivered");
    if(a != GDS_OK && a != GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: audit of a delivery: %s\n", gds_status_name(a));
}

static GDS_METHOD(finish_request) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    UA_Guid appId, reqId;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, &appId);
    DEFER_IF_DENIED(finish_request, r, appId);
    if(r != UA_STATUSCODE_GOOD)
        return r; /* Bad_NotFound: no such application */
    r = gds_in_guid(s, inputSize, input, 1, &reqId);
    if(r == UA_STATUSCODE_BADNOTFOUND)
        r = UA_STATUSCODE_BADINVALIDARGUMENT; /* §7.9.5: no RequestId of this GDS */
    if(r != UA_STATUSCODE_GOOD)
        return r;
    gds_request q;
    memset(&q, 0, sizeof(q));
    gds_buf key = {0};
    const gds_buf *issuer = NULL; /* set for every Good answer */
    r = take_result(s, sessionContext, &appId, &reqId, &q, &key, &issuer);
    if(r == UA_STATUSCODE_GOOD)
        r = finish_outputs(&q, issuer, &key, output);
    if(r == UA_STATUSCODE_GOOD)
        audit_delivered(s, sessionContext, q.certType, inputSize, input);
    gds_buf_free_secret(&key);
    gds_request_clear(&q);
    return r;
}

/* ---- GetCertificateGroups / GetTrustList / GetCertificateStatus ---- */

static GDS_METHOD(get_certificate_groups) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    UA_Guid appId;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, &appId);
    DEFER_IF_DENIED(get_certificate_groups, r, appId);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId g =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    return UA_Variant_setArrayCopy(&output[0], &g, 1, &UA_TYPES[UA_TYPES_NODEID]);
}

static GDS_METHOD(get_trust_list) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    UA_Guid appId;
    UA_UInt32 group = 0;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, &appId);
    DEFER_IF_DENIED(get_trust_list, r, appId);
    if(r == UA_STATUSCODE_GOOD)
        r = group_arg(s, inputSize, input, 1, &group);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId tl =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
    return UA_Variant_setScalarCopy(&output[0], &tl, &UA_TYPES[UA_TYPES_NODEID]);
}

/* UpdateRequired (§7.9.10) for the newest certificate: is it due for renewal
 * (common/renew.h)? One that cannot be read is replaced. */
static bool renewal_due(const gds_server *s, const gds_buf *der, int64_t notAfter) {
    const unsigned char *p = der->data;
    X509 *x = der->len <= LONG_MAX ? d2i_X509(NULL, &p, (long)der->len) : NULL;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    bool due = true;
    if(x && ASN1_TIME_to_tm(X509_get0_notBefore(x), &tm) == 1)
        due = (int64_t)time(NULL) >=
              gds_renew_at((int64_t)timegm(&tm), notAfter, s->renewBeforeDays);
    else
        fprintf(stderr, "opengds: a stored certificate cannot be read: update required\n");
    X509_free(x);
    return due;
}

/* Another CertificateGroup of this GDS: an Object of the CertificateGroups
 * folder (§7.9.2) or an embedder's own group (gds_server_add_trust_list).
 * No application belongs to it; the DefaultApplicationGroup is the only
 * one GetCertificateGroups names. */
static bool other_group(gds_server *s, const UA_NodeId *g) {
    UA_NodeId def =
        UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    if(UA_NodeId_isNull(g) || UA_NodeId_equal(g, &def))
        return false;
    if(gds_ptl_is_group(s, g))
        return true;
    UA_NodeId groupType = UA_NODEID_NUMERIC(0, UA_NS0ID_CERTIFICATEGROUPTYPE);
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = UA_NODEID_NUMERIC(s->ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS);
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    bd.includeSubtypes = true;
    bd.nodeClassMask = UA_NODECLASS_OBJECT;
    bd.resultMask = UA_BROWSERESULTMASK_TYPEDEFINITION;
    UA_BrowseResult br = UA_Server_browse(s->ua, 0, &bd);
    bool found = false;
    for(size_t i = 0; br.statusCode == UA_STATUSCODE_GOOD && i < br.referencesSize && !found; i++)
        found = UA_NodeId_equal(&br.references[i].nodeId.nodeId, g) &&
                UA_NodeId_equal(&br.references[i].typeDefinition.nodeId, &groupType);
    UA_BrowseResult_clear(&br);
    return found;
}

/* UpdateRequired: the application is not in the group (§7.9.10), it has no
 * certificate of the group and type yet, or the newest one was revoked or
 * is due for renewal. */
static GDS_METHOD(get_certificate_status) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    UA_Guid appId;
    UA_UInt32 group = 0, type = 0;
    const UA_NodeId *g = NULL;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, &appId);
    DEFER_IF_DENIED(get_certificate_status, r, appId);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_in_nodeid(inputSize, input, 1, &g);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_Boolean update = true;
    if(other_group(s, g))
        return UA_Variant_setScalarCopy(&output[0], &update, &UA_TYPES[UA_TYPES_BOOLEAN]);
    r = group_arg(s, inputSize, input, 1, &group);
    if(r == UA_STATUSCODE_GOOD)
        r = type_arg(s, inputSize, input, 2, &type);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    gds_buf der = {0};
    int64_t notAfter = 0;
    bool revoked = false;
    gds_lock(s);
    gds_status st = gds_store_cert_newest(s->store, &appId, group, type, &notAfter, &revoked);
    if(st == GDS_OK && !revoked) /* then it is the one cert_latest gives */
        st = gds_store_cert_latest(s->store, &appId, group, type, &der, &notAfter);
    gds_unlock(s);
    if(st != GDS_OK && st != GDS_ENOTFOUND) {
        gds_buf_free(&der);
        return gds_status_to_ua(st);
    }
    update = st == GDS_ENOTFOUND || revoked || renewal_due(s, &der, notAfter);
    gds_buf_free(&der);
    return UA_Variant_setScalarCopy(&output[0], &update, &UA_TYPES[UA_TYPES_BOOLEAN]);
}

/* ---- GetCertificates (§7.9.8) ---- */

/* The application CertificateTypes of 12 §7.8.4 a certificate may have */
static const UA_UInt32 appCertTypes[] = {
    UA_NS0ID_RSAMINAPPLICATIONCERTIFICATETYPE,
    UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE,
    UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE,
    UA_NS0ID_ECCNISTP384APPLICATIONCERTIFICATETYPE,
    UA_NS0ID_ECCBRAINPOOLP256R1APPLICATIONCERTIFICATETYPE,
    UA_NS0ID_ECCBRAINPOOLP384R1APPLICATIONCERTIFICATETYPE,
    UA_NS0ID_ECCCURVE25519APPLICATIONCERTIFICATETYPE,
    UA_NS0ID_ECCCURVE448APPLICATIONCERTIFICATETYPE,
};

/* The certificate assigned to each CertificateType: the newest unrevoked
 * one, if it has not expired ("only Certificates that are currently
 * valid"). A null CertificateGroupId means every group of the application;
 * DefaultApplicationGroup is the only one so far. */
static GDS_METHOD(get_certificates) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    UA_Guid appId;
    UA_UInt32 group = 0;
    UA_StatusCode r = gds_in_guid(s, inputSize, input, 0, &appId);
    if(r == UA_STATUSCODE_GOOD)
        r = check_app(s, sessionContext, &appId);
    DEFER_IF_DENIED(get_certificates, r, appId);
    if(r == UA_STATUSCODE_GOOD)
        r = group_arg(s, inputSize, input, 1, &group);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId types[GDS_ARRAY_SIZE(appCertTypes)];
    UA_ByteString certs[GDS_ARRAY_SIZE(appCertTypes)];
    size_t n = 0;
    int64_t now = (int64_t)time(NULL);
    gds_status st = GDS_OK;
    gds_lock(s);
    for(size_t i = 0; st == GDS_OK && i < GDS_ARRAY_SIZE(appCertTypes); i++) {
        gds_buf der = {0};
        int64_t notAfter = 0;
        st = gds_store_cert_latest(s->store, &appId, group, appCertTypes[i], &der, &notAfter);
        if(st == GDS_ENOTFOUND) {
            st = GDS_OK;
            continue;
        }
        if(st == GDS_OK && notAfter > now) {
            types[n] = UA_NODEID_NUMERIC(0, appCertTypes[i]);
            certs[n].data = der.data; /* owned until the copy below */
            certs[n++].length = der.len;
        } else {
            gds_buf_free(&der);
        }
    }
    gds_unlock(s);
    if(st != GDS_OK)
        r = gds_status_to_ua(st);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setArrayCopy(&output[0], n ? (void *)types : UA_EMPTY_ARRAY_SENTINEL, n,
                                    &UA_TYPES[UA_TYPES_NODEID]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setArrayCopy(&output[1], n ? (void *)certs : UA_EMPTY_ARRAY_SENTINEL, n,
                                    &UA_TYPES[UA_TYPES_BYTESTRING]);
    for(size_t i = 0; i < n; i++) {
        gds_buf b = {certs[i].data, certs[i].length};
        gds_buf_free(&b);
    }
    return r;
}

/* ---- CheckRevocationStatus (§7.9.11) ---- */

static X509 *parse_der(const gds_buf *b) {
    const unsigned char *p = b->data;
    X509 *x = b->len ? d2i_X509(NULL, &p, (long)b->len) : NULL;
    if(x && p != b->data + b->len) {
        X509_free(x);
        x = NULL;
    }
    return x;
}

/* Revoked in the store or on the CA's current CRL; *validity is the CRL's
 * nextUpdate (when to ask again), 0 if unknown. */
static UA_StatusCode revocation(gds_server *s, gds_ca_issuer issuer, X509 *cert,
                                UA_DateTime *validity) {
    uint8_t sn[GDS_MAX_SERIAL_SIZE];
    gds_buf serial = {sn, gds_cert_serial(cert, sn)}, crlDer = {0};
    bool revoked = false;
    gds_status st = serial.len ? GDS_OK : GDS_ECRYPTO;
    if(st == GDS_OK) {
        gds_lock(s);
        st = gds_store_cert_is_revoked(s->store, &serial, &revoked);
        gds_unlock(s);
    }
    if(st == GDS_OK)
        st = gds_ca_get_issuer_crl(s->ca, issuer, &crlDer); /* outside storeLock */
    if(st != GDS_OK) {
        gds_buf_free(&crlDer);
        return UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN;
    }
    const unsigned char *p = crlDer.data;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)crlDer.len);
    X509_REVOKED *entry = NULL;
    if(crl && X509_CRL_get0_by_cert(crl, &entry, cert) == 1)
        revoked = true;
    const ASN1_TIME *next = crl ? X509_CRL_get0_nextUpdate(crl) : NULL;
    struct tm tm;
    if(next && ASN1_TIME_to_tm(next, &tm) == 1)
        *validity = UA_DateTime_fromUnixTime((UA_Int64)timegm(&tm));
    X509_CRL_free(crl);
    gds_buf_free(&crlDer);
    if(!crl)
        return UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN;
    return revoked ? UA_STATUSCODE_BADCERTIFICATEREVOKED : UA_STATUSCODE_GOOD;
}

/* Whether one of the CAs has the name of cert's issuer */
static bool issuer_named(X509 *const ca[GDS_CA_ISSUERS], const X509 *cert) {
    bool found = false;
    for(unsigned i = 0; !found && i < GDS_CA_ISSUERS; i++)
        found = ca[i] && X509_NAME_cmp(X509_get_issuer_name(cert),
                                       X509_get_subject_name(ca[i])) == 0;
    return found;
}

/* The first error found: Bad_CertificateInvalid for a certificate that does
 * not parse or whose signature does not verify ("The CertificateManager
 * shall check the signature"), Bad_CertificateRevocationUnknown for one
 * this CA did not issue, Bad_CertificateRevoked, else Good. The issuing CA
 * is the one whose key signed the certificate (gds_signed_by); a name alone
 * tells only the two errors apart. Any session on an authenticated channel
 * may call it; opengdsd has no other kind. */
static GDS_METHOD(check_revocation_status) {
    GDS_METHOD_UNUSED;
    (void)sessionContext;
    gds_server *s = gds_ctx(methodContext);
    if(inputSize < 1)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    const UA_ByteString *in = NULL;
    if(gds_arg_bytes(&input[0], GDS_MAX_CERT_SIZE, &in) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    gds_buf der = {in->data, in->length};
    X509 *cert = parse_der(&der), *ca[GDS_CA_ISSUERS];
    gds_cas_parse(s, ca);
    gds_ca_issuer issuer = GDS_CA_ISSUER_RSA;
    UA_StatusCode status;
    UA_DateTime validity = 0; /* DateTime.MinValue: unknown */
    if(cert && gds_signed_by(ca, cert, &issuer))
        status = revocation(s, issuer, cert, &validity);
    else if(cert && !issuer_named(ca, cert))
        status = UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN; /* not issued by this CA */
    else
        status = UA_STATUSCODE_BADCERTIFICATEINVALID;
    X509_free(cert);
    gds_cas_free(ca);
    UA_StatusCode r = UA_Variant_setScalarCopy(&output[0], &status, &UA_TYPES[UA_TYPES_STATUSCODE]);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setScalarCopy(&output[1], &validity, &UA_TYPES[UA_TYPES_DATETIME]);
    return r;
}

/* GetCertificates and CheckRevocationStatus are Optional (§7.9.8,
 * §7.9.11): the nodeset does not create them on the Directory object. */
static UA_StatusCode add_optional_nodes(gds_server *s) {
    static const gds_method_arg gcIn[] = {{"ApplicationId", UA_NS0ID_NODEID, false},
                                          {"CertificateGroupId", UA_NS0ID_NODEID, false}};
    static const gds_method_arg gcOut[] = {{"CertificateTypeIds", UA_NS0ID_NODEID, true},
                                           {"Certificates", UA_NS0ID_BYTESTRING, true}};
    static const gds_method_arg crIn[] = {{"Certificate", UA_NS0ID_BYTESTRING, false}};
    static const gds_method_arg crOut[] = {{"CertificateStatus", UA_NS0ID_STATUSCODE, false},
                                           {"ValidityTime", UA_NS0ID_UTCTIME, false}};
    UA_StatusCode r = gds_add_directory_method(s, UA_GDSID_DIRECTORY_GETCERTIFICATES,
                                               "GetCertificates", gcIn, 2, gcOut, 2);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_add_directory_method(s, UA_GDSID_DIRECTORY_CHECKREVOCATIONSTATUS,
                                     "CheckRevocationStatus", crIn, 1, crOut, 2);
    return r;
}

/* The callers (gds_bind_method): every session may try, because the
 * application itself and whoever the embedder's may_manage hook allows may
 * call these for one ApplicationId (check_app, A14). */
UA_StatusCode gds_certmgr_install(gds_server *s) {
    static const gds_method_entry m[] = {
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, start_signing_request, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, start_new_key_pair_request, GDS_CALLERS_ANY,
         0},
        {UA_GDSID_DIRECTORY_FINISHREQUEST, finish_request, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, get_certificate_groups, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_GETTRUSTLIST, get_trust_list, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, get_certificate_status, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_GETCERTIFICATES, get_certificates, GDS_CALLERS_ANY, 0},
        {UA_GDSID_DIRECTORY_CHECKREVOCATIONSTATUS, check_revocation_status, GDS_CALLERS_ANY, 0},
    };
    UA_StatusCode r = add_optional_nodes(s);
    if(r == UA_STATUSCODE_GOOD)
        r = set_group_types(s);
    return r == UA_STATUSCODE_GOOD ? gds_install_methods(s, m, GDS_ARRAY_SIZE(m)) : r;
}

/* ---- signing worker ---- */

static bool transient(gds_status r) {
    return r == GDS_EREMOTE || r == GDS_EIO || r == GDS_ENOMEM || r == GDS_ENOTLEADER;
}

/* The CA call: sign the CSR, or (no CSR) generate a key pair with the
 * format and password that StartNewKeyPairRequest left in memory. */
static gds_status issue(gds_server *s, const gds_request *q, const gds_ca_subject *subj,
                        gds_ca_issued *issued, gds_buf *key) {
    if(q->csr.len > 0)
        return gds_ca_sign_csr(s->ca, subj, &q->csr, issued);
    gds_ca_keyreq kr = {GDS_CA_KEY_PFX, NULL};
    gds_buf pw = {0};
    gds_status r = gds_kp_password(s, &q->id, &kr.format, &pw);
    kr.password = &pw;
    if(r == GDS_OK)
        r = gds_ca_new_key_pair(s->ca, subj, &kr, issued, key);
    gds_buf_free_secret(&pw);
    return r;
}

/* Store an issued certificate; a generated key goes to memory first, so
 * FinishRequest never sees Issued without it. Under storeLock. */
static gds_status store_issued(gds_server *s, const gds_request *q, const gds_ca_issued *issued,
                               gds_buf *key) {
    bool keyPair = q->csr.len == 0;
    gds_status w = keyPair ? gds_kp_set_key(s, &q->id, key) : GDS_OK;
    /* One transaction (A24): a request that is Issued has its certificate,
     * and one that is still Received has none, so the next primary of a
     * replicated store never signs a request twice. */
    if(w == GDS_OK)
        w = gds_store_cert_issue(s->store, &q->id, &q->appId, q->groupId, q->certType,
                                 &issued->serial, &issued->der, issued->notBefore,
                                 issued->notAfter);
    if(w != GDS_OK) {
        fprintf(stderr, "opengds: storing an issued certificate failed: %s\n",
                gds_status_name(w));
        if(keyPair)
            gds_kp_drop(s, &q->id);
    }
    return w;
}

/* Record a refusal; FinishRequest then answers Bad_RequestNotAllowed, also
 * for a key pair request whose secrets are gone (a restart, a switchover),
 * and the client starts again (§7.9.5). A request that is no longer Received
 * was set to Failed while the signer had it (give_up, gds_registrar.c) and
 * has its event: it is left as it is. Under storeLock. */
static gds_status store_failed(gds_server *s, const gds_request *q, UA_StatusCode code,
                               bool *stored) {
    *stored = false;
    gds_request now;
    memset(&now, 0, sizeof(now));
    gds_status st = gds_store_req_get(s->store, &q->id, &now);
    bool left = st == GDS_OK && now.state != GDS_REQ_RECEIVED;
    gds_request_clear(&now);
    if(left || (st != GDS_OK && st != GDS_ENOTFOUND))
        return st;
    if(q->csr.len == 0)
        gds_kp_drop(s, &q->id); /* also of a request that is gone */
    st = gds_store_req_set_state(s->store, &q->id, GDS_REQ_FAILED, NULL, code);
    *stored = st == GDS_OK;
    return st;
}

/* Does a gds_server_sign_request wait for this request? Under storeLock. */
static bool awaited(const gds_server *s, const UA_Guid *id) {
    for(const gds_sign_waiter *w = s->signWaiters; w; w = w->next)
        if(UA_Guid_equal(&w->id, id))
            return true;
    return false;
}

/* Sign the oldest Received request. Returns true if there may be more. */
static bool process_one(gds_server *s) {
    gds_request q;
    memset(&q, 0, sizeof(q));
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    gds_lock(s);
    gds_status r = gds_store_req_next_received(s->store, &q);
    if(r == GDS_OK)
        r = gds_store_app_get(s->store, &q.appId, &rec);
    gds_unlock(s);
    if(r != GDS_OK) {
        gds_request_clear(&q);
        return false;
    }
    gds_ca_subject subj = {&q.id, &rec, q.groupId, q.certType};
    gds_ca_issued issued;
    memset(&issued, 0, sizeof(issued));
    gds_buf key = {0};
    bool held = gds_issuance_held(s, &q.appId); /* A13: held after it was stored */
    r = held ? GDS_EDENIED : issue(s, &q, &subj, &issued, &key);
    UA_StatusCode code = gds_status_to_ua(r);
    if(held || (r == GDS_ENOTFOUND && q.csr.len == 0))
        code = UA_STATUSCODE_BADREQUESTNOTALLOWED;
    bool more = true, rejected = false, stored = false;
    gds_lock(s);
    if(r == GDS_OK) {
        more = store_issued(s, &q, &issued, &key) == GDS_OK;
    } else if(!held && transient(r)) {
        fprintf(stderr, "opengds: CA unavailable (%s), retrying later\n", gds_status_name(r));
        more = false; /* keep the request Received */
    } else {
        more = store_failed(s, &q, code, &stored) == GDS_OK;
        rejected = stored && !awaited(s, &q.id);
    }
    gds_unlock(s);
    if(rejected)
        gds_audit_rejected(s, NULL, &q,
                           held ? "certificates for this application are held back"
                           : q.csr.len == 0 && r == GDS_ENOTFOUND
                               ? "the key format and password were lost in a restart"
                               : gds_status_name(r));
    gds_buf_free_secret(&key);
    gds_ca_issued_clear(&issued);
    UA_ApplicationRecordDataType_clear(&rec);
    gds_request_clear(&q);
    return more;
}

static void *worker_main(void *p) {
    gds_server *s = p;
    for(;;) {
        pthread_mutex_lock(&s->workLock);
        if(!s->workPending && !s->workStop) {
            struct timespec until; /* also picks up requests from before a restart */
            gds_deadline_in_ms((uint64_t)WORKER_IDLE_SECONDS * 1000u, &until);
            (void)pthread_cond_timedwait(&s->workCond, &s->workLock, &until);
        }
        bool stop = s->workStop;
        s->workPending = false;
        pthread_mutex_unlock(&s->workLock);
        if(stop)
            break;
        while(process_one(s)) {
            pthread_mutex_lock(&s->workLock);
            stop = s->workStop;
            pthread_mutex_unlock(&s->workLock);
            if(stop)
                return NULL;
        }
    }
    return NULL;
}

gds_status gds_worker_start(gds_server *s) {
    if(pthread_create(&s->worker, NULL, worker_main, s) != 0)
        return GDS_ENOMEM;
    s->workerStarted = true;
    return GDS_OK;
}

void gds_worker_kick(gds_server *s) {
    pthread_mutex_lock(&s->workLock);
    s->workPending = true;
    pthread_cond_signal(&s->workCond);
    pthread_mutex_unlock(&s->workLock);
}

void gds_worker_stop(gds_server *s) {
    if(!s->workerStarted)
        return;
    pthread_mutex_lock(&s->workLock);
    s->workStop = true;
    pthread_cond_signal(&s->workCond);
    pthread_mutex_unlock(&s->workLock);
    pthread_join(s->worker, NULL);
    s->workerStarted = false;
}
