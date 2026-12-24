/* OpenGDS Auditor - minimal mock GDS (seed of the client profile's fake_gds.c)
 * SPDX-License-Identifier: MPL-2.0
 *
 * Lets the pull test client run without a full GDS. It implements the Part 12
 * methods the pull workflow needs on the standard GDS nodes (namespace
 * http://opcfoundation.org/UA/GDS/): FindApplications, RegisterApplication,
 * GetCertificateGroups, GetCertificateStatus, StartSigningRequest,
 * FinishRequest, GetTrustList, and DefaultApplicationGroup TrustList
 * Open/Read/Close. FinishRequest answers Bad_NothingToDo for the first
 * --approve-after polls to simulate an administrator approving the request.
 *
 * NOT A GDS: in-memory records, no roles, a test CA. It accepts any client
 * certificate on the channel (Annex G.1 step 1) and therefore listens on the
 * loopback interface unless --listen-any is given.
 *
 * Usage: mock_gds [--port 4850] [--ca-dir ./demo-ca] [--user registrar:secret]
 *                 [--visitor user:password] [--approve-after 2] [--listen-any]
 *                 [--anonymous] [--break NAME[,NAME...]]
 * --anonymous also accepts Anonymous sessions, as a GDS does for an
 * application that renews with its issued certificate (ApplicationSelfAdmin,
 * 12 §7.6 "Connect"); the mock has no roles, so it checks nothing more.
 * --visitor adds a second user, who has no rights: FindApplications only.
 * --break runs a variant of the mock (mock_gds.h), a faulty GDS or one that
 * uses what the specification leaves open, for the tests of the GDS profile
 * (profile_gds/run_mock_variants.sh).
 */
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server_config_default.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/rand.h>

#include "common/safeint.h"
#include "mock_gds.h"
#include "common/banned.h"

#define GDS_NS_URI "http://opcfoundation.org/UA/GDS/"
#define GDS_APP_URI "urn:opengds:test:mockgds"
#define MAX_REQS 32

/* Single-threaded server: the state below is touched only from method
 * callbacks on the server thread. */
mock_gds mock;
static gds_buf crlDer; /* one for the whole run: a CRL holds the second it was made */
static long approveAfter = 2;

typedef struct {
    UA_NodeId requestId, appId;
    gds_buf csr;
    long polls;
    UA_Boolean done;
} Req;
static Req reqs[MAX_REQS];
static size_t reqsN = 0;

/* One open handle on the TrustList file is enough for the fixture */
static UA_ByteString tlFile;
static size_t tlPos;
static UA_UInt32 tlHandle = 0;

static const UA_DataType *recType(void) {
    return &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE];
}

mock_app *mock_find_app(const UA_NodeId *id) {
    for(size_t i = 0; i < mock.appsN; i++)
        if(!mock.apps[i].gone && UA_NodeId_equal(&mock.apps[i].rec.applicationId, id))
            return &mock.apps[i];
    return NULL;
}

UA_NodeId mock_node(UA_UInt32 id) {
    return UA_NODEID_NUMERIC(mock.ns, id);
}

UA_StatusCode mock_channel(const void *sessionContext, UA_MessageSecurityMode least,
                           mock_variant open) {
    const mock_session *s = sessionContext;
    if(!mock_is(MV_FULL) || mock_is(open) || (s && s->mode >= least))
        return UA_STATUSCODE_GOOD;
    return UA_STATUSCODE_BADSECURITYMODEINSUFFICIENT;
}

static bool named(const mock_app *a, const UA_String *uri) {
    return !a->gone && UA_String_equal(&a->rec.applicationUri, uri);
}

METHOD(findApplications) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    const UA_String *uri = NULL;
    UA_StatusCode r = gds_arg_string(&input[0], GDS_MAX_APPLICATION_URI, &uri);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    size_t n = 0;
    for(size_t i = 0; i < mock.appsN; i++)
        if(named(&mock.apps[i], uri))
            n++;
    UA_ApplicationRecordDataType *res = NULL;
    if(n) {
        res = UA_Array_new(n, recType());
        if(!res)
            return UA_STATUSCODE_BADOUTOFMEMORY;
        size_t k = 0;
        for(size_t i = 0; i < mock.appsN && r == UA_STATUSCODE_GOOD; i++)
            if(named(&mock.apps[i], uri))
                r = UA_copy(&mock.apps[i].rec, &res[k++], recType());
        if(r != UA_STATUSCODE_GOOD) {
            UA_Array_delete(res, n, recType());
            return r;
        }
        UA_Variant_setArray(&output[0], res, n, recType());
    } else {
        UA_Variant_setArray(&output[0], UA_EMPTY_ARRAY_SENTINEL, 0, recType());
    }
    printf("[mock-gds] FindApplications(%.*s) -> %zu record(s)\n", (int)uri->length,
           (const char *)uri->data, n);
    return UA_STATUSCODE_GOOD;
}

METHOD(registerApplication) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    const void *p = NULL;
    UA_StatusCode r = mock_channel(sessionContext, UA_MESSAGESECURITYMODE_SIGN, MV_NONE_REGISTER);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_scalar(&input[0], recType(), &p);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const UA_ApplicationRecordDataType *in = p;
    if(in->applicationUri.length == 0 || in->applicationUri.length > GDS_MAX_APPLICATION_URI)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(mock_is(MV_SERVER_NEEDS_URLS) && in->applicationType != UA_APPLICATIONTYPE_CLIENT &&
       in->discoveryUrlsSize == 0)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    for(size_t i = 0; i < mock.appsN; i++)
        if(named(&mock.apps[i], &in->applicationUri))
            return UA_STATUSCODE_BADENTRYEXISTS; /* 12 §6.5.6 */
    if(mock.appsN == MOCK_MAX_APPS)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    mock_app *a = &mock.apps[mock.appsN];
    memset(a, 0, sizeof(*a));
    if((r = UA_copy(in, &a->rec, recType())) != UA_STATUSCODE_GOOD)
        return r;
    UA_NodeId_clear(&a->rec.applicationId);
    a->rec.applicationId = UA_NODEID_GUID(mock.ns, UA_Guid_random());
    if((r = UA_Variant_setScalarCopy(&output[0], &a->rec.applicationId,
                                     &UA_TYPES[UA_TYPES_NODEID])) != UA_STATUSCODE_GOOD) {
        UA_clear(&a->rec, recType());
        return r;
    }
    const mock_session *who = sessionContext;
    a->hidden = mock_is(MV_VISITOR_HIDDEN) && who && who->visitor;
    mock.appsN++;
    mock_audit(server, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE);
    printf("[mock-gds] RegisterApplication(%.*s) -> new record\n",
           (int)a->rec.applicationUri.length, (const char *)a->rec.applicationUri.data);
    return UA_STATUSCODE_GOOD;
}

/* For the --visitor, who may not call it. The mock does not have the Method:
 * the administrator gets the answer of a Method without a callback. */
METHOD(notOffered) {
    UNUSED_ARGS;
    return UA_STATUSCODE_BADINTERNALERROR;
}

METHOD(getCertificateGroups) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_NodeId, appId);
    if(!mock_find_app(appId))
        return UA_STATUSCODE_BADNOTFOUND;
    if(mock_is(MV_NO_GROUPS)) {
        UA_Variant_setArray(&output[0], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_NODEID]);
        return UA_STATUSCODE_GOOD;
    }
    UA_NodeId g = mock_node(UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    return UA_Variant_setArrayCopy(&output[0], &g, 1, &UA_TYPES[UA_TYPES_NODEID]);
}

METHOD(getCertificateStatus) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_NodeId, appId);
    mock_app *a = mock_find_app(appId);
    if(!a)
        return UA_STATUSCODE_BADNOTFOUND;
    UA_Boolean update = !a->hasCert;
    return UA_Variant_setScalarCopy(&output[0], &update, &UA_TYPES[UA_TYPES_BOOLEAN]);
}

/* What StartSigningRequest answers in a variant that refuses the request */
static UA_StatusCode sign_refused(void) {
    if(mock_is(MV_SIGN_NOT_ALLOWED))
        return UA_STATUSCODE_BADREQUESTNOTALLOWED;
    if(mock_is(MV_SIGN_DENIED))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    return mock_is(MV_SIGN_BROKEN) ? UA_STATUSCODE_BADINTERNALERROR : UA_STATUSCODE_GOOD;
}

METHOD(startSigningRequest) {
    UNUSED_ARGS;
    NEED_INPUTS(4);
    ARG(0, UA_NodeId, appId);
    UA_StatusCode r =
        mock_channel(sessionContext, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, MV_NONE_SIGN);
    if(r == UA_STATUSCODE_GOOD)
        r = sign_refused();
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(!mock_find_app(appId))
        return UA_STATUSCODE_BADNOTFOUND;
    const UA_ByteString *csr = NULL;
    r = gds_arg_bytes(&input[3], GDS_MAX_CSR_SIZE, &csr);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(csr->length == 0)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(reqsN == MAX_REQS)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    Req *q = &reqs[reqsN];
    memset(q, 0, sizeof(*q));
    if(gds_buf_dup(csr->data, csr->length, &q->csr) != GDS_OK)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    if(UA_NodeId_copy(appId, &q->appId) != UA_STATUSCODE_GOOD) {
        gds_buf_free(&q->csr);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    q->requestId = UA_NODEID_GUID(mock.ns, UA_Guid_random());
    r = UA_Variant_setScalarCopy(&output[0], &q->requestId, &UA_TYPES[UA_TYPES_NODEID]);
    if(r != UA_STATUSCODE_GOOD) {
        gds_buf_free(&q->csr);
        UA_NodeId_clear(&q->appId);
        return r;
    }
    reqsN++;
    printf("[mock-gds] StartSigningRequest: CSR %zu bytes queued, awaiting approval\n",
           csr->length);
    return UA_STATUSCODE_GOOD;
}

/* The IssuerCertificates output (§7.9.5) */
static UA_StatusCode set_issuers(UA_Variant *out) {
    const testca_t *cas[2] = {NULL, NULL};
    gds_buf der[2] = {{0}, {0}};
    UA_ByteString list[2];
    size_t n = mock_issuers(cas);
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < n && r == UA_STATUSCODE_GOOD; i++) {
        r = gds_status_to_ua(testca_cert_der(cas[i], &der[i]));
        list[i] = (UA_ByteString){der[i].len, der[i].data};
    }
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Variant_setArrayCopy(out, list, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    gds_buf_free(&der[0]);
    gds_buf_free(&der[1]);
    return r;
}

METHOD(finishRequest) {
    UNUSED_ARGS;
    NEED_INPUTS(2);
    ARG(0, UA_NodeId, appId);
    ARG(1, UA_NodeId, requestId);
    mock_app *a = mock_find_app(appId);
    if(!a)
        return UA_STATUSCODE_BADNOTFOUND;
    Req *q = NULL;
    for(size_t i = 0; i < reqsN && !q; i++)
        if(UA_NodeId_equal(&reqs[i].requestId, requestId) && UA_NodeId_equal(&reqs[i].appId, appId))
            q = &reqs[i];
    if(!q)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(q->done)
        return UA_STATUSCODE_BADINVALIDSTATE;
    const mock_session *who = sessionContext;
    if(mock_is(MV_VISITOR_QUEUED) && who && who->visitor)
        return UA_STATUSCODE_BADNOTHINGTODO; /* no administrator approves it */
    if(q->polls < approveAfter) {
        q->polls++;
        return UA_STATUSCODE_BADNOTHINGTODO;
    }
    if(mock_is(MV_FINISH_REJECTED))
        return UA_STATUSCODE_BADREQUESTNOTALLOWED;
    printf("[mock-gds] request approved by (simulated) administrator\n");

    /* The SAN URI comes from the registered record, not from the CSR */
    char uri[GDS_MAX_APPLICATION_URI + 1];
    if(gds_path(uri, sizeof(uri), "%.*s", (int)a->rec.applicationUri.length,
                (const char *)a->rec.applicationUri.data) != GDS_OK)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    gds_buf cert = {0};
    if(testca_sign_csr(mock_signer(), &q->csr, uri, TESTCA_MAX_DAYS, &cert) != GDS_OK)
        return UA_STATUSCODE_BADREQUESTNOTALLOWED; /* CSR invalid / no proof of possession */
    UA_ByteString c = {cert.len, cert.data}, empty = UA_BYTESTRING_NULL;
    UA_StatusCode r = UA_Variant_setScalarCopy(&output[0], &c, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD) /* CSR flow: no private key */
        r = UA_Variant_setScalarCopy(&output[1], &empty, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = set_issuers(&output[2]);
    gds_buf_free(&cert);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    q->done = true;
    a->hasCert = true;
    printf("[mock-gds] FinishRequest: certificate issued for %s\n", uri);
    return UA_STATUSCODE_GOOD;
}

METHOD(getTrustList) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_NodeId, appId);
    UA_StatusCode r = mock_channel(sessionContext, UA_MESSAGESECURITYMODE_SIGN, MV_NONE_TRUSTLIST);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    if(!mock_find_app(appId))
        return UA_STATUSCODE_BADNOTFOUND;
    UA_NodeId tl = mock_node(UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
    return UA_Variant_setScalarCopy(&output[0], &tl, &UA_TYPES[UA_TYPES_NODEID]);
}

/* TrustList (FileType) read access: the file content is the binary encoded
 * TrustListDataType (OPC 10000-12 §7.8.2). */
static UA_StatusCode tl_content(void) {
    UA_ByteString_clear(&tlFile);
    if(mock_is(MV_TRUSTLIST_GARBAGE)) {
        tlFile = UA_BYTESTRING_ALLOC("this is no TrustListDataType");
        return tlFile.length > 0 ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADOUTOFMEMORY;
    }
    gds_buf caDer = {0};
    if(testca_cert_der(&mock.ca, &caDer) != GDS_OK) {
        gds_buf_free(&caDer);
        return UA_STATUSCODE_BADINTERNALERROR;
    }
    UA_ByteString c = {caDer.len, caDer.data}, l = {crlDer.len, crlDer.data};
    UA_TrustListDataType tl;
    UA_TrustListDataType_init(&tl);
    tl.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    if(!mock_is(MV_TRUSTLIST_EMPTY)) {
        tl.trustedCertificates = &c;
        tl.trustedCertificatesSize = 1;
        tl.trustedCrls = &l;
        tl.trustedCrlsSize = 1;
    }
    UA_StatusCode res = UA_encodeBinary(&tl, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], &tlFile, NULL);
    gds_buf_free(&caDer);
    return res;
}

METHOD(tlOpen) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_Byte, mode);
    if(*mode != 0x01) /* read only here */
        return mock_is(MV_CA_LATE_DENIED) ? UA_STATUSCODE_BADUSERACCESSDENIED
                                          : UA_STATUSCODE_BADNOTWRITABLE;
    if(tlHandle)
        return UA_STATUSCODE_BADINVALIDSTATE;
    UA_StatusCode res = tl_content();
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_UInt32 h = 0;
    while(h == 0) /* random, non-zero handle */
        if(RAND_bytes((unsigned char *)&h, sizeof(h)) != 1)
            return UA_STATUSCODE_BADINTERNALERROR;
    tlPos = 0;
    tlHandle = h;
    return UA_Variant_setScalarCopy(&output[0], &tlHandle, &UA_TYPES[UA_TYPES_UINT32]);
}

METHOD(tlRead) {
    UNUSED_ARGS;
    NEED_INPUTS(2);
    ARG(0, UA_UInt32, handle);
    ARG(1, UA_Int32, len);
    if(!tlHandle || *handle != tlHandle || *len < 0)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    GDS_ASSERT(tlPos <= tlFile.length);
    size_t n = tlFile.length - tlPos;
    if((size_t)*len < n)
        n = (size_t)*len;
    UA_ByteString chunk = {n, n ? tlFile.data + tlPos : NULL};
    UA_StatusCode r = UA_Variant_setScalarCopy(&output[0], &chunk, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(r == UA_STATUSCODE_GOOD)
        tlPos += n;
    return r;
}

METHOD(tlClose) {
    UNUSED_ARGS;
    NEED_INPUTS(1);
    ARG(0, UA_UInt32, handle);
    if(!tlHandle || *handle != tlHandle)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    tlHandle = 0;
    return UA_STATUSCODE_GOOD;
}

/* ---- the logins ---- */

static UA_AccessControl library; /* the library's own access control */
static UA_String visitorName;    /* null without --visitor */
/* The context of a Session, by its user and MessageSecurityMode */
static const mock_session sessions[2][4] = {
    {{false, UA_MESSAGESECURITYMODE_INVALID}, {false, UA_MESSAGESECURITYMODE_NONE},
     {false, UA_MESSAGESECURITYMODE_SIGN}, {false, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT}},
    {{true, UA_MESSAGESECURITYMODE_INVALID}, {true, UA_MESSAGESECURITYMODE_NONE},
     {true, UA_MESSAGESECURITYMODE_SIGN}, {true, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT}}};

static UA_StatusCode activate(UA_Server *server, UA_AccessControl *ac,
                              const UA_EndpointDescription *endpoint, const UA_ByteString *cert,
                              const UA_NodeId *sessionId, const UA_ExtensionObject *token,
                              void **sessionContext) {
    UA_StatusCode r = library.activateSession(server, ac, endpoint, cert, sessionId, token,
                                              sessionContext);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    bool visitor = false;
    if(token->encoding >= UA_EXTENSIONOBJECT_DECODED &&
       token->content.decoded.type == &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN]) {
        const UA_UserNameIdentityToken *u = token->content.decoded.data;
        visitor = visitorName.length > 0 && UA_String_equal(&u->userName, &visitorName);
    }
    size_t mode = (size_t)endpoint->securityMode;
    *sessionContext = (void *)(uintptr_t)&sessions[visitor][mode < 4 ? mode : 0];
    if(!cert || cert->length == 0)
        return r; /* no security: no certificate */
    gds_buf_free(&mock.clientCert);
    return gds_status_to_ua(gds_buf_dup(cert->data, cert->length, &mock.clientCert));
}

/* Is id one of the n Methods of the GDS namespace? */
static bool one_of(const UA_NodeId *id, const UA_UInt32 *ids, size_t n) {
    for(size_t i = 0; i < n; i++) {
        const UA_NodeId m = mock_node(ids[i]);
        if(UA_NodeId_equal(id, &m))
            return true;
    }
    return false;
}

/* The Methods a variant refuses the --user for want of a Role */
static bool role_missing(const UA_NodeId *methodId, const UA_NodeId *objectId) {
    static const UA_UInt32 reg[] = {UA_GDSID_DIRECTORY_REGISTERAPPLICATION},
        get[] = {UA_GDSID_DIRECTORY_GETAPPLICATION},
        dir[] = {UA_GDSID_DIRECTORY_GETAPPLICATION, UA_GDSID_DIRECTORY_UPDATEAPPLICATION,
                 UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION},
        sign[] = {UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST,
                  UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, UA_GDSID_DIRECTORY_FINISHREQUEST,
                  UA_GDSID_DIRECTORY_GETTRUSTLIST},
        late[] = {UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, UA_GDSID_DIRECTORY_GETCERTIFICATES,
                  UA_GDSID_DIRECTORY_REVOKECERTIFICATE,
                  UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_ADDCERTIFICATE,
                  UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_REMOVECERTIFICATE};
    const UA_NodeId tl =
        mock_node(UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST);
    bool onList = UA_NodeId_equal(objectId, &tl);
    if(mock_is(MV_REGISTER_DENIED) && one_of(methodId, reg, GDS_ARRAY_SIZE(reg)))
        return true;
    if(mock_is(MV_DIR_DENIED) && one_of(methodId, dir, GDS_ARRAY_SIZE(dir)))
        return true;
    if(mock_is(MV_GET_DENIED) && one_of(methodId, get, GDS_ARRAY_SIZE(get)))
        return true;
    if(mock_is(MV_TL_DENIED) && onList)
        return true;
    if(mock_is(MV_CA_DENIED) && (onList || one_of(methodId, sign, GDS_ARRAY_SIZE(sign))))
        return true;
    if((mock_is(MV_CA_DENIED) || mock_is(MV_CA_LATE_DENIED)) &&
       one_of(methodId, late, GDS_ARRAY_SIZE(late)))
        return true;
    /* Part 18: the Methods of RoleTypes and of UserManagement, in namespace 0 */
    return mock_is(MV_ROLES_DENIED) && methodId->namespaceIndex == 0;
}

/* The visitor has no Role: only FindApplications, "called by any Client"
 * (§6.5.3), and what a variant opens. */
static UA_Boolean may_call(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                           void *sessionContext, const UA_NodeId *methodId, void *methodContext,
                           const UA_NodeId *objectId, void *objectContext) {
    (void)server, (void)ac, (void)sessionId, (void)methodContext;
    (void)objectContext;
    const mock_session *s = sessionContext;
    if(s && !s->visitor && role_missing(methodId, objectId))
        return false;
    if(!s || !s->visitor || mock_is(MV_VISITOR_MAY))
        return true;
    const UA_NodeId find = mock_node(UA_GDSID_DIRECTORY_FINDAPPLICATIONS),
                    reg = mock_node(UA_GDSID_DIRECTORY_REGISTERAPPLICATION),
                    sign = mock_node(UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST),
                    finish = mock_node(UA_GDSID_DIRECTORY_FINISHREQUEST);
    if(mock_is(MV_VISITOR_QUEUED) &&
       (UA_NodeId_equal(methodId, &sign) || UA_NodeId_equal(methodId, &finish)))
        return true;
    return UA_NodeId_equal(methodId, &find) ||
           (mock_is(MV_VISITOR_HIDDEN) && UA_NodeId_equal(methodId, &reg));
}

/* MV_ROLES_DENIED: SecurityAdmin.Identities is for administrators (18 §4.4.1) */
static UA_Byte access_level(UA_Server *server, UA_AccessControl *ac, const UA_NodeId *sessionId,
                            void *sessionContext, const UA_NodeId *nodeId, void *nodeContext) {
    const UA_NodeId identities =
        UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN_IDENTITIES);
    if(mock_is(MV_ROLES_DENIED) && UA_NodeId_equal(nodeId, &identities))
        return 0;
    return library.getUserAccessLevel(server, ac, sessionId, sessionContext, nodeId, nodeContext);
}

/* ---- start ---- */

typedef struct {
    long port;
    const char *caDir;
    char user[160], visitor[160]; /* user:password */
    bool listenAny, anonymous;
} options;

static int usage(const char *argv0) {
    fprintf(stderr, "usage: %s [--port N] [--ca-dir DIR] [--user u:p] [--visitor u:p] "
                    "[--approve-after N] [--listen-any] [--anonymous] [--break NAME[,NAME...]]\n",
            argv0);
    return 2;
}

/* An option with the value v */
static bool take_option(options *o, const char *a, const char *v) {
    if(!strcmp(a, "--port"))
        return gds_parse_long(v, 1, 65535, &o->port);
    if(!strcmp(a, "--ca-dir")) {
        o->caDir = v;
        return true;
    }
    if(!strcmp(a, "--user"))
        return gds_path(o->user, sizeof(o->user), "%s", v) == GDS_OK;
    if(!strcmp(a, "--visitor"))
        return gds_path(o->visitor, sizeof(o->visitor), "%s", v) == GDS_OK;
    if(!strcmp(a, "--approve-after"))
        return gds_parse_long(v, 0, 1000, &approveAfter);
    return !strcmp(a, "--break") && mock_set_variants(v);
}

static bool parse_options(int argc, char **argv, options *o) {
    for(int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if(!strcmp(a, "--listen-any"))
            o->listenAny = true;
        else if(!strcmp(a, "--anonymous"))
            o->anonymous = true;
        else if(i + 1 >= argc || !take_option(o, a, argv[i + 1]))
            return false;
        else
            i++;
    }
    return true;
}

/* "user:password" as a login; the text is cut at the colon */
static bool split_login(char *spec, UA_UsernamePasswordLogin *out) {
    char *colon = strchr(spec, ':');
    if(!colon || colon == spec)
        return false;
    *colon = '\0';
    *out = (UA_UsernamePasswordLogin){UA_STRING(spec), UA_STRING(colon + 1)};
    return true;
}

static UA_StatusCode configure_users(UA_ServerConfig *config, bool anonymous,
                                     const UA_UsernamePasswordLogin *logins, size_t n) {
    config->accessControl.clear(&config->accessControl);
    UA_String policyUri = UA_STRING("http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss");
    UA_StatusCode r = UA_AccessControl_default(config, anonymous, &policyUri, n, logins);
    if(n > 1)
        visitorName = logins[1].username;
    library = config->accessControl;
    config->accessControl.activateSession = activate;
    config->accessControl.getUserExecutableOnObject = may_call;
    config->accessControl.getUserAccessLevel = access_level;
    return r;
}

/* The CertificateTypes of the DefaultApplicationGroup: "one or more subtypes
 * of ApplicationCertificateType" (§7.8.3.3) */
static UA_StatusCode set_certificate_types(UA_Server *server) {
    UA_NodeId type = UA_NODEID_NUMERIC(0, mock_is(MV_ECC_ONLY)
                                              ? UA_NS0ID_ECCNISTP256APPLICATIONCERTIFICATETYPE
                                              : UA_NS0ID_RSASHA256APPLICATIONCERTIFICATETYPE);
    UA_Variant v;
    UA_Variant_setArray(&v, &type, 1, &UA_TYPES[UA_TYPES_NODEID]);
    return UA_Server_writeValue(
        server,
        mock_node(UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_CERTIFICATETYPES), v);
}

static UA_StatusCode install_methods(UA_Server *server) {
    static const struct {
        UA_UInt32 id;
        UA_MethodCallback cb;
    } m[] = {
        {UA_GDSID_DIRECTORY_FINDAPPLICATIONS, findApplications},
        {UA_GDSID_DIRECTORY_REGISTERAPPLICATION, registerApplication},
        {UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, getCertificateGroups},
        {UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, getCertificateStatus},
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, startSigningRequest},
        {UA_GDSID_DIRECTORY_FINISHREQUEST, finishRequest},
        {UA_GDSID_DIRECTORY_GETTRUSTLIST, getTrustList},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_OPEN, tlOpen},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_READ, tlRead},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_CLOSE, tlClose},
        {UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, notOffered},
        {UA_GDSID_DIRECTORY_UPDATEAPPLICATION, notOffered},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_ADDCERTIFICATE,
         notOffered},
        {UA_GDSID_DIRECTORY_GETAPPLICATION, notOffered},
        {UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_TRUSTLIST_OPENWITHMASKS,
         notOffered},
    };
    for(size_t i = 0; i < GDS_ARRAY_SIZE(m); i++) {
        UA_StatusCode r = UA_Server_setMethodNodeCallback(server, mock_node(m[i].id), m[i].cb);
        if(r != UA_STATUSCODE_GOOD) {
            fprintf(stderr, "method ns=%u;i=%u: %s\n", mock.ns, m[i].id, UA_StatusCode_name(r));
            return r;
        }
    }
    return UA_STATUSCODE_GOOD;
}

static void clear_state(void) {
    UA_ByteString_clear(&tlFile);
    for(size_t i = 0; i < mock.appsN; i++)
        UA_clear(&mock.apps[i].rec, recType());
    for(size_t i = 0; i < reqsN; i++) {
        gds_buf_free(&reqs[i].csr);
        UA_NodeId_clear(&reqs[i].requestId);
        UA_NodeId_clear(&reqs[i].appId);
    }
    mock_clear_services();
    mock_clear_variants();
    gds_buf_free(&mock.clientCert);
    gds_buf_free(&mock.cert);
    gds_buf_free_secret(&mock.key);
    gds_buf_free(&crlDer);
    testca_free(&mock.ca);
}

/* Self-test main: one linear script of steps, kept in one place on purpose. */
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
int main(int argc, char **argv) {
    options o = {.port = 4850, .caDir = "./demo-ca", .user = "registrar:secret"};
    if(!parse_options(argc, argv, &o))
        return usage(argv[0]);
    UA_UsernamePasswordLogin logins[2];
    memset(logins, 0, sizeof(logins));
    if(!split_login(o.user, &logins[0]) || (o.visitor[0] && !split_login(o.visitor, &logins[1]))) {
        fprintf(stderr, "--user and --visitor expect user:password\n");
        return 2;
    }
    printf("[mock-gds] OpenGDS Auditor fixture, not a GDS\n");

    if(testca_load_or_create(&mock.ca, o.caDir, "OpenGDS Auditor TEST CA") != GDS_OK) {
        fprintf(stderr, "test CA failed\n");
        return 1;
    }
    /* Export the CRL next to the CA so clients can pin both */
    {
        char path[GDS_MAX_PATH];
        if(testca_crl_der(&mock.ca, &crlDer) != GDS_OK ||
           gds_path(path, sizeof(path), "%s/ca.crl", o.caDir) != GDS_OK ||
           gds_file_write_atomic(path, crlDer.data, crlDer.len, 0644) != GDS_OK) {
            fprintf(stderr, "cannot write CRL\n");
            return 1;
        }
    }

    /* Own application certificate, issued by the test CA */
    if(testca_identity(&mock.ca, o.caDir, "mockgds", "OpenGDS Mock GDS", GDS_APP_URI, &mock.cert,
                       &mock.key) != GDS_OK) {
        fprintf(stderr, "cannot issue GDS certificate\n");
        return 1;
    }

    UA_Server *server = UA_Server_new();
    if(!server)
        return 1;
    UA_ServerConfig *config = UA_Server_getConfig(server);
    UA_ByteString c = {mock.cert.len, mock.cert.data}, k = {mock.key.len, mock.key.data};
    UA_StatusCode res = UA_ServerConfig_setDefaultWithSecureSecurityPolicies(
        config, (UA_UInt16)o.port, &c, &k, NULL, 0, NULL, 0, NULL, 0);
    if(res != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "config: %s\n", UA_StatusCode_name(res));
        return 1;
    }
    if(!o.listenAny) {
        char url[64];
        if(gds_path(url, sizeof(url), "opc.tcp://127.0.0.1:%ld", o.port) != GDS_OK)
            return 1;
        UA_Array_delete(config->serverUrls, config->serverUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
        config->serverUrls = UA_String_new();
        if(!config->serverUrls)
            return 1;
        *config->serverUrls = UA_STRING_ALLOC(url);
        config->serverUrlsSize = 1;
    }
    /* setDefaultWithSecureSecurityPolicies adds #None for GetEndpoints and
     * FindServers only, never for a session (carried patch, see
     * docs/upstream/02-secure-policies-none-discovery.md) */
    config->allowNonePolicyPassword = false;
    UA_String_clear(&config->applicationDescription.applicationUri);
    config->applicationDescription.applicationUri = UA_STRING_ALLOC(GDS_APP_URI);
    UA_LocalizedText_clear(&config->applicationDescription.applicationName);
    config->applicationDescription.applicationName = UA_LOCALIZEDTEXT_ALLOC("en", "OpenGDS Mock GDS");
    config->applicationDescription.applicationType = UA_APPLICATIONTYPE_SERVER;

    /* Applications that come to a GDS for their first certificate are not
     * yet trusted: accept any client certificate on the channel and
     * authenticate the user instead (Part 12 §7.4, Annex G.1 step 1). */
    config->secureChannelPKI.clear(&config->secureChannelPKI);
    UA_CertificateGroup_AcceptAll(&config->secureChannelPKI);
    config->sessionPKI.clear(&config->sessionPKI);
    UA_CertificateGroup_AcceptAll(&config->sessionPKI);

    if(mock_config_variants(config) != UA_STATUSCODE_GOOD ||
       configure_users(config, o.anonymous, logins, o.visitor[0] ? 2 : 1) != UA_STATUSCODE_GOOD)
        return 1;

    mock.ns = UA_Server_addNamespace(server, GDS_NS_URI); /* returns the existing index */
    res = install_methods(server);
    if(res == UA_STATUSCODE_GOOD)
        res = set_certificate_types(server);
    if(res == UA_STATUSCODE_GOOD && mock_is(MV_FULL))
        res = mock_install_services(server);
    if(res == UA_STATUSCODE_GOOD && mock_is(MV_FULL))
        res = mock_install_variants(server);
    if(res != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "installing the GDS methods: %s\n", UA_StatusCode_name(res));
        return 1;
    }
    printf("[mock-gds] listening on opc.tcp://%s:%ld  (GDS ns=%u, approve after %ld polls)\n",
           o.listenAny ? "0.0.0.0" : "127.0.0.1", o.port, mock.ns, approveAfter);
    fflush(stdout);

    res = UA_Server_runUntilInterrupt(server);
    UA_Server_delete(server);
    clear_state();
    return res == UA_STATUSCODE_GOOD ? 0 : 1;
}
