/* OpenGDS libgdsclient - GDS Directory and CertificateManager wrappers
 * (OPC 10000-12 v1.05.07 §6.5, §7.9).
 * SPDX-License-Identifier: MPL-2.0 */
#include "gdsc_gds.h"

#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <stdint.h>
#include <string.h>
#include <time.h>

#include "gdsc_push.h"
#include "common/ua_args.h"
#include "common/banned.h"

static UA_DataTypeArray gdsTypes = {NULL, UA_TYPES_GDS_COUNT, UA_TYPES_GDS, false};

static const UA_DataType *record_type(void) {
    return &UA_TYPES_GDS[UA_TYPES_GDS_APPLICATIONRECORDDATATYPE];
}

UA_StatusCode gdsc_gds_bind(UA_Client *c, UA_UInt16 *ns) {
    UA_StatusCode r = UA_Client_getNamespaceIndex(c, UA_STRING(GDSC_GDS_NS_URI), ns);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* The GDS DataTypes are encoded with the GDS's namespace index */
    for(size_t i = 0; i < UA_TYPES_GDS_COUNT; i++) {
        UA_TYPES_GDS[i].typeId.namespaceIndex = *ns;
        UA_TYPES_GDS[i].binaryEncodingId.namespaceIndex = *ns;
    }
    UA_Client_getConfig(c)->customDataTypes = &gdsTypes;
    return UA_STATUSCODE_GOOD;
}

UA_NodeId gdsc_gds_default_group(UA_UInt16 ns) {
    return UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
}

/* Call a Method of the Directory. On Good there are at least minOut outputs.
 * *answered: the status is the GDS's answer, the Method's own result. When it
 * is false the call got none: a timeout, a closed connection, a ServiceFault,
 * an error in the client. UA_Client_call returns both through one code, and
 * the two sets of codes overlap (Bad_Timeout, Bad_InvalidArgument). */
static UA_StatusCode dir_call_answer(UA_Client *c, UA_UInt16 ns, UA_UInt32 method, size_t inN,
                                     const UA_Variant *in, size_t minOut, UA_Variant **out,
                                     size_t *outN, bool *answered) {
    *out = NULL;
    *outN = 0;
    *answered = false;
    UA_CallMethodRequest item;
    UA_CallMethodRequest_init(&item);
    item.objectId = UA_NODEID_NUMERIC(ns, UA_GDSID_DIRECTORY);
    item.methodId = UA_NODEID_NUMERIC(ns, method);
    item.inputArguments = (UA_Variant *)(uintptr_t)in; /* borrowed */
    item.inputArgumentsSize = inN;
    UA_CallRequest req;
    UA_CallRequest_init(&req);
    req.methodsToCall = &item;
    req.methodsToCallSize = 1;
    UA_CallResponse resp = UA_Client_Service_call(c, req);
    UA_StatusCode r = resp.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD && resp.resultsSize != 1)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD) {
        *answered = true;
        r = resp.results[0].statusCode;
        /* records are used also where the status carries other bits */
        if(method == UA_GDSID_DIRECTORY_FINDAPPLICATIONS && !UA_StatusCode_isBad(r))
            r = UA_STATUSCODE_GOOD;
        if(r == UA_STATUSCODE_GOOD && resp.results[0].outputArgumentsSize < minOut)
            r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    }
    if(r == UA_STATUSCODE_GOOD) {
        *out = resp.results[0].outputArguments;
        *outN = resp.results[0].outputArgumentsSize;
        resp.results[0].outputArguments = NULL;
        resp.results[0].outputArgumentsSize = 0;
    }
    UA_CallResponse_clear(&resp);
    return r;
}

static UA_StatusCode dir_call(UA_Client *c, UA_UInt16 ns, UA_UInt32 method, size_t inN,
                              const UA_Variant *in, size_t minOut, UA_Variant **out,
                              size_t *outN) {
    bool answered = false;
    return dir_call_answer(c, ns, method, inN, in, minOut, out, outN, &answered);
}

static void out_free(UA_Variant *out, size_t outN) {
    if(out)
        UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
}

/* Output i as a non-null NodeId, copied */
static UA_StatusCode out_nodeid(const UA_Variant *out, size_t i, UA_NodeId *id) {
    const void *p = NULL;
    if(gds_arg_scalar(&out[i], &UA_TYPES[UA_TYPES_NODEID], &p) != UA_STATUSCODE_GOOD ||
       UA_NodeId_isNull(p))
        return UA_STATUSCODE_BADUNEXPECTEDERROR;
    return UA_NodeId_copy(p, id);
}

/* FindApplications. *answered is as in dir_call_answer, and also false for a
 * Good answer that cannot be used: a Bad code with it true is the Method's. */
static UA_StatusCode find_uri(UA_Client *c, UA_UInt16 ns, const UA_String *uri,
                              UA_ApplicationRecordDataType **recs, size_t *n, bool *answered) {
    *recs = NULL;
    *n = 0;
    *answered = false;
    if(uri->length > GDS_MAX_APPLICATION_URI)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)uri, &UA_TYPES[UA_TYPES_STRING]);
    UA_StatusCode r = dir_call_answer(c, ns, UA_GDSID_DIRECTORY_FINDAPPLICATIONS, 1, &in, 0,
                                      &out, &outN, answered);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const void *arr = NULL;
    size_t len = 0;
    r = outN > 0 ? gds_arg_array(&out[0], record_type(), GDS_MAX_QUERY_RECORDS, &arr, &len)
                 : UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD && len > 0)
        r = UA_Array_copy(arr, len, (void **)recs, record_type());
    if(r == UA_STATUSCODE_GOOD)
        *n = len;
    else
        *answered = false;
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_find_applications(UA_Client *c, UA_UInt16 ns, const char *applicationUri,
                                     UA_ApplicationRecordDataType **recs, size_t *n) {
    *recs = NULL;
    *n = 0;
    if(!applicationUri)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const UA_String uri = UA_STRING((char *)(uintptr_t)applicationUri);
    bool answered = false;
    return find_uri(c, ns, &uri, recs, n, &answered);
}

UA_StatusCode gdsc_register_application(UA_Client *c, UA_UInt16 ns,
                                        const UA_ApplicationRecordDataType *rec,
                                        UA_NodeId *applicationId) {
    UA_NodeId_init(applicationId);
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)rec, record_type());
    UA_StatusCode r =
        dir_call(c, ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, 1, &out, &outN);
    if(r == UA_STATUSCODE_GOOD)
        r = out_nodeid(out, 0, applicationId);
    out_free(out, outN);
    return r;
}

/* The records of a FindApplications, which are freed here. The only one goes
 * to *found (may be NULL) and gives `status` if its ApplicationUri is exactly
 * uri; a GDS may match loosely, and the record of another application gives
 * `other`. Bad_TooManyMatches for more than one, `status` for none. */
static UA_StatusCode take_found(UA_ApplicationRecordDataType *recs, size_t n,
                                const UA_String *uri, UA_StatusCode status,
                                UA_StatusCode other, UA_ApplicationRecordDataType *found) {
    UA_StatusCode r = n > 1 ? UA_STATUSCODE_BADTOOMANYMATCHES : status;
    if(n == 1 && !UA_String_equal(&recs[0].applicationUri, uri)) {
        r = other;
    } else if(n == 1 && found) {
        *found = recs[0]; /* moved out */
        UA_ApplicationRecordDataType_init(&recs[0]);
    }
    UA_Array_delete(recs, n, record_type());
    return r;
}

UA_StatusCode gdsc_find_record(UA_Client *c, UA_UInt16 ns, const UA_String *applicationUri,
                               UA_ApplicationRecordDataType *found) {
    UA_ApplicationRecordDataType_init(found);
    UA_ApplicationRecordDataType *recs = NULL;
    size_t n = 0;
    bool answered = false;
    UA_StatusCode r = find_uri(c, ns, applicationUri, &recs, &n, &answered);
    return r != UA_STATUSCODE_GOOD ? r
                                   : take_found(recs, n, applicationUri, UA_STATUSCODE_GOOD,
                                                UA_STATUSCODE_BADUNEXPECTEDERROR, found);
}

/* Every string of a is in b, and every one of b in a */
static bool same_strings(const UA_String *a, size_t na, const UA_String *b, size_t nb) {
    bool same = true;
    for(size_t i = 0; same && i < na + nb; i++) {
        const UA_String *s = i < na ? &a[i] : &b[i - na];
        const UA_String *other = i < na ? b : a;
        const size_t n = i < na ? nb : na;
        same = false;
        for(size_t k = 0; !same && k < n; k++)
            same = UA_String_equal(s, &other[k]);
    }
    return same;
}

unsigned gdsc_record_differs(const UA_ApplicationRecordDataType *gds,
                             const UA_ApplicationRecordDataType *own) {
    bool named = true;
    for(size_t i = 0; named && i < own->applicationNamesSize; i++) {
        named = false;
        for(size_t k = 0; !named && k < gds->applicationNamesSize; k++)
            named = UA_String_equal(&own->applicationNames[i].text, &gds->applicationNames[k].text);
    }
    unsigned bits = 0;
    if(gds->applicationType != own->applicationType)
        bits |= GDSC_RECORD_APPLICATION_TYPE;
    if(!named)
        bits |= GDSC_RECORD_APPLICATION_NAMES;
    if(own->productUri.length && !UA_String_equal(&gds->productUri, &own->productUri))
        bits |= GDSC_RECORD_PRODUCT_URI;
    if(own->discoveryUrlsSize && !same_strings(gds->discoveryUrls, gds->discoveryUrlsSize,
                                               own->discoveryUrls, own->discoveryUrlsSize))
        bits |= GDSC_RECORD_DISCOVERY_URLS;
    if(own->serverCapabilitiesSize &&
       !same_strings(gds->serverCapabilities, gds->serverCapabilitiesSize,
                     own->serverCapabilities, own->serverCapabilitiesSize))
        bits |= GDSC_RECORD_SERVER_CAPABILITIES;
    return bits;
}

/* A Method result that says this GDS will not answer the question for this
 * caller, or does not have the Method. After any other Bad one there may be a
 * record that RegisterApplication would double. */
static bool find_not_offered(UA_StatusCode r) {
    return r == UA_STATUSCODE_BADUSERACCESSDENIED || r == UA_STATUSCODE_BADNOTSUPPORTED ||
           r == UA_STATUSCODE_BADNOTIMPLEMENTED || r == UA_STATUSCODE_BADMETHODINVALID ||
           r == UA_STATUSCODE_BADNOTEXECUTABLE;
}

UA_StatusCode gdsc_register_new(UA_Client *c, UA_UInt16 ns,
                                const UA_ApplicationRecordDataType *rec,
                                UA_NodeId *applicationId, UA_ApplicationRecordDataType *found,
                                bool *findFailed) {
    UA_NodeId_init(applicationId);
    if(findFailed)
        *findFailed = false;
    if(found)
        UA_ApplicationRecordDataType_init(found);
    UA_ApplicationRecordDataType *recs = NULL;
    size_t n = 0;
    bool answered = false;
    UA_StatusCode r = find_uri(c, ns, &rec->applicationUri, &recs, &n, &answered);
    if(r != UA_STATUSCODE_GOOD && !(answered && find_not_offered(r))) {
        if(findFailed)
            *findFailed = true;
        return r; /* an older GDS could make a second record now */
    }
    if(n > 0) {
        /* the record of another application is no answer to the question */
        r = take_found(recs, n, &rec->applicationUri, UA_STATUSCODE_BADENTRYEXISTS,
                       UA_STATUSCODE_BADUNEXPECTEDERROR, found);
        if(findFailed)
            *findFailed = r == UA_STATUSCODE_BADUNEXPECTEDERROR;
        return r;
    }
    r = gdsc_register_application(c, ns, rec, applicationId);
    if(r != UA_STATUSCODE_BADENTRYEXISTS && r != UA_STATUSCODE_BADALREADYEXISTS)
        return r;
    /* another client was faster, or the GDS did not show the record */
    const UA_StatusCode again = find_uri(c, ns, &rec->applicationUri, &recs, &n, &answered);
    if(again != UA_STATUSCODE_GOOD)
        return r;
    return take_found(recs, n, &rec->applicationUri, r, r, found);
}

UA_StatusCode gdsc_unregister_application(UA_Client *c, UA_UInt16 ns,
                                          const UA_NodeId *applicationId) {
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)applicationId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r =
        dir_call(c, ns, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, 0, &out, &outN);
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_revoke_certificate(UA_Client *c, UA_UInt16 ns, const UA_NodeId *applicationId,
                                      const gds_buf *cert) {
    if(!cert || !cert->data || cert->len == 0 || cert->len > GDS_MAX_CERT_SIZE)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_ByteString bs = {cert->len, cert->data};
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)applicationId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &bs, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_StatusCode r =
        dir_call(c, ns, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, 2, in, 0, &out, &outN);
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_start_signing_request_answer(UA_Client *c, UA_UInt16 ns,
                                                const UA_NodeId *appId, const UA_NodeId *group,
                                                const UA_NodeId *certType, const gds_buf *csr,
                                                UA_NodeId *reqId, bool *answered) {
    UA_NodeId_init(reqId);
    *answered = false;
    if(!csr || !csr->data || csr->len == 0 || csr->len > GDS_MAX_CSR_SIZE)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_ByteString csrBs = {csr->len, csr->data};
    UA_Variant in[4], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], (void *)(uintptr_t)certType, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[3], &csrBs, &UA_TYPES[UA_TYPES_BYTESTRING]);
    UA_StatusCode r = dir_call_answer(c, ns, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, 1,
                                      &out, &outN, answered);
    if(r == UA_STATUSCODE_GOOD) {
        r = out_nodeid(out, 0, reqId);
        *answered = r != UA_STATUSCODE_BADOUTOFMEMORY; /* lost here, not at the GDS */
    }
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_start_signing_request(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                         const UA_NodeId *group, const UA_NodeId *certType,
                                         const gds_buf *csr, UA_NodeId *reqId) {
    bool answered = false;
    return gdsc_start_signing_request_answer(c, ns, appId, group, certType, csr, reqId,
                                             &answered);
}

/* FinishRequest outputs (§7.9.5): certificate, privateKey, issuerCertificates */
static UA_StatusCode take_issued(const UA_Variant *out, gds_buf *certOut, gds_buf *issuersOut,
                                 size_t *issuersN) {
    const UA_ByteString *cert = NULL, *key = NULL;
    const void *iss = NULL;
    size_t nIss = 0;
    if(gds_arg_bytes(&out[0], GDS_MAX_CERT_SIZE, &cert) != UA_STATUSCODE_GOOD ||
       cert->length == 0 ||
       (!UA_Variant_isEmpty(&out[1]) &&
        gds_arg_bytes(&out[1], GDS_MAX_KEY_SIZE, &key) != UA_STATUSCODE_GOOD) ||
       gds_arg_array(&out[2], &UA_TYPES[UA_TYPES_BYTESTRING], GDS_MAX_CHAIN_LEN, &iss, &nIss) !=
           UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADUNEXPECTEDERROR;
    /* "null if no private key was requested" (§7.9.5): empty, or a Null Variant */
    if(key && key->length > 0)
        return UA_STATUSCODE_BADUNEXPECTEDERROR; /* the device made its own key */
    const UA_ByteString *ib = iss;
    for(size_t i = 0; i < nIss; i++)
        if(ib[i].length == 0 || ib[i].length > GDS_MAX_CERT_SIZE)
            return UA_STATUSCODE_BADUNEXPECTEDERROR;
    gds_status s = gds_buf_dup(cert->data, cert->length, certOut);
    for(size_t i = 0; s == GDS_OK && i < nIss; i++) {
        s = gds_buf_dup(ib[i].data, ib[i].length, &issuersOut[i]);
        if(s == GDS_OK)
            *issuersN = i + 1;
    }
    return gds_status_to_ua(s);
}

static void issued_free(gds_buf *certOut, gds_buf *issuersOut, size_t *issuersN) {
    gds_buf_free(certOut);
    for(size_t i = 0; i < *issuersN; i++)
        gds_buf_free(&issuersOut[i]);
    *issuersN = 0;
}

UA_StatusCode gdsc_finish_request_answer(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                         const UA_NodeId *reqId, gds_buf *certOut,
                                         gds_buf *issuersOut, size_t *issuersN, bool *answered) {
    memset(certOut, 0, sizeof(*certOut));
    *issuersN = 0;
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)reqId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = dir_call_answer(c, ns, UA_GDSID_DIRECTORY_FINISHREQUEST, 2, in, 3, &out,
                                      &outN, answered);
    if(r == UA_STATUSCODE_GOOD) {
        r = take_issued(out, certOut, issuersOut, issuersN);
        *answered = r != UA_STATUSCODE_BADOUTOFMEMORY; /* lost here, not at the GDS */
    }
    if(r != UA_STATUSCODE_GOOD)
        issued_free(certOut, issuersOut, issuersN);
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_finish_request(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                  const UA_NodeId *reqId, gds_buf *certOut, gds_buf *issuersOut,
                                  size_t *issuersN) {
    bool answered = false;
    return gdsc_finish_request_answer(c, ns, appId, reqId, certOut, issuersOut, issuersN,
                                      &answered);
}

UA_StatusCode gdsc_sign_csr(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                            const UA_NodeId *group, const UA_NodeId *certType,
                            const gds_buf *csr, unsigned pollSeconds, gds_buf *certOut,
                            gds_buf *issuersOut, size_t *issuersN) {
    memset(certOut, 0, sizeof(*certOut));
    *issuersN = 0;
    UA_NodeId reqId;
    UA_StatusCode r = gdsc_start_signing_request(c, ns, appId, group, certType, csr, &reqId);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const struct timespec step = {1, 0};
    for(unsigned waited = 0;; waited++) {
        r = gdsc_finish_request(c, ns, appId, &reqId, certOut, issuersOut, issuersN);
        if(r != UA_STATUSCODE_BADNOTHINGTODO || waited >= pollSeconds)
            break;
        nanosleep(&step, NULL); /* §7.9.5: Bad_NothingToDo while not yet signed */
    }
    UA_NodeId_clear(&reqId);
    return r;
}

UA_StatusCode gdsc_get_certificate_groups(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                          UA_NodeId **groups, size_t *n) {
    *groups = NULL;
    *n = 0;
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r =
        dir_call(c, ns, UA_GDSID_DIRECTORY_GETCERTIFICATEGROUPS, 1, &in, 1, &out, &outN);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const void *arr = NULL;
    size_t len = 0;
    r = gds_arg_array(&out[0], &UA_TYPES[UA_TYPES_NODEID], GDSC_MAX_GROUPS, &arr, &len);
    if(r == UA_STATUSCODE_GOOD && len > 0)
        r = UA_Array_copy(arr, len, (void **)groups, &UA_TYPES[UA_TYPES_NODEID]);
    if(r == UA_STATUSCODE_GOOD)
        *n = len;
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_get_certificate_status(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                          const UA_NodeId *group, const UA_NodeId *certType,
                                          bool *updateRequired) {
    UA_Variant in[3], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[2], (void *)(uintptr_t)certType, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r =
        dir_call(c, ns, UA_GDSID_DIRECTORY_GETCERTIFICATESTATUS, 3, in, 1, &out, &outN);
    const void *p = NULL;
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_scalar(&out[0], &UA_TYPES[UA_TYPES_BOOLEAN], &p);
    if(r == UA_STATUSCODE_GOOD)
        *updateRequired = *(const UA_Boolean *)p;
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_get_trust_list_id(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                     const UA_NodeId *group, UA_NodeId *tl) {
    UA_NodeId_init(tl);
    UA_Variant in[2], *res = NULL;
    size_t resN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)group, &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = dir_call(c, ns, UA_GDSID_DIRECTORY_GETTRUSTLIST, 2, in, 1, &res, &resN);
    if(r == UA_STATUSCODE_GOOD)
        r = out_nodeid(res, 0, tl);
    out_free(res, resN);
    return r;
}

UA_StatusCode gdsc_get_trust_list(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                  const UA_NodeId *group, UA_TrustListDataType *out) {
    UA_TrustListDataType_init(out);
    UA_NodeId tl;
    UA_StatusCode r = gdsc_get_trust_list_id(c, ns, appId, group, &tl);
    if(r == UA_STATUSCODE_GOOD)
        r = gdsc_trustlist_read(c, &tl, out);
    UA_NodeId_clear(&tl);
    return r;
}

UA_StatusCode gdsc_query_applications(UA_Client *c, UA_UInt16 ns, UA_UInt32 startingRecordId,
                                      UA_UInt32 maxRecords, UA_ApplicationDescription **apps,
                                      size_t *n, UA_UInt32 *next) {
    *apps = NULL;
    *n = 0;
    *next = 0;
    UA_String none = UA_STRING_NULL;
    UA_UInt32 anyType = 0;
    UA_Variant in[7], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], &startingRecordId, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], &maxRecords, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[3], &none, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[4], &anyType, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[5], &none, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[6], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    UA_StatusCode r =
        dir_call(c, ns, UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, 7, in, 3, &out, &outN);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const void *p = NULL;
    r = gds_arg_scalar(&out[1], &UA_TYPES[UA_TYPES_UINT32], &p);
    if(r == UA_STATUSCODE_GOOD)
        *next = *(const UA_UInt32 *)p;
    size_t len = 0;
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_array(&out[2], &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION],
                          GDS_MAX_QUERY_RECORDS, &p, &len);
    if(r == UA_STATUSCODE_GOOD && len > 0)
        r = UA_Array_copy(p, len, (void **)apps, &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION]);
    if(r == UA_STATUSCODE_GOOD)
        *n = len;
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_update_application(UA_Client *c, UA_UInt16 ns,
                                      const UA_ApplicationRecordDataType *rec) {
    UA_Variant in, *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)rec, record_type());
    UA_StatusCode r = dir_call(c, ns, UA_GDSID_DIRECTORY_UPDATEAPPLICATION, 1, &in, 0, &out, &outN);
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_get_certificates_answer(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                           const UA_NodeId *group, UA_NodeId **types,
                                           UA_ByteString **certs, size_t *n, bool *answered) {
    *types = NULL;
    *certs = NULL;
    *n = 0;
    UA_NodeId anyGroup = UA_NODEID_NULL;
    UA_Variant in[2], *out = NULL;
    size_t outN = 0;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)appId, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], (void *)(uintptr_t)(group ? group : &anyGroup),
                         &UA_TYPES[UA_TYPES_NODEID]);
    UA_StatusCode r = dir_call_answer(c, ns, UA_GDSID_DIRECTORY_GETCERTIFICATES, 2, in, 2, &out,
                                      &outN, answered);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const void *tp = NULL, *cp = NULL;
    size_t tn = 0, cn = 0;
    r = gds_arg_array(&out[0], &UA_TYPES[UA_TYPES_NODEID], GDS_MAX_ARRAY_FIELD, &tp, &tn);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_arg_array(&out[1], &UA_TYPES[UA_TYPES_BYTESTRING], GDS_MAX_ARRAY_FIELD, &cp, &cn);
    if(r == UA_STATUSCODE_GOOD && tn != cn)
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    if(r == UA_STATUSCODE_GOOD && tn > 0) {
        r = UA_Array_copy(tp, tn, (void **)types, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            r = UA_Array_copy(cp, cn, (void **)certs, &UA_TYPES[UA_TYPES_BYTESTRING]);
        if(r != UA_STATUSCODE_GOOD) {
            UA_Array_delete(*types, tn, &UA_TYPES[UA_TYPES_NODEID]);
            *types = NULL;
            *answered = false; /* out of memory here, not the GDS's answer */
        }
    }
    if(r == UA_STATUSCODE_GOOD)
        *n = tn;
    out_free(out, outN);
    return r;
}

UA_StatusCode gdsc_get_certificates(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                    const UA_NodeId *group, UA_NodeId **types,
                                    UA_ByteString **certs, size_t *n) {
    bool answered = false;
    return gdsc_get_certificates_answer(c, ns, appId, group, types, certs, n, &answered);
}
