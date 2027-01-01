/* OpenGDS Auditor - OPC UA client helpers (open62541).
 * SPDX-License-Identifier: MPL-2.0 */
#include "uaclient.h"

#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/plugin/log_stdout.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/limits.h"
#include "common/ua_limits.h"
#include "common/banned.h"

/* Single-threaded tools: one step counter per process is enough. */
static unsigned stepNo = 0;
static bool quiet = false;

void uac_set_quiet(bool q) {
    quiet = q;
}

UA_LogLevel uac_log_level(void) {
    return quiet ? UA_LOGLEVEL_FATAL : UA_LOGLEVEL_WARNING;
}

void uac_step(const char *fmt, ...) {
    if(quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    printf("\n[%u] ", ++stepNo);
    vprintf(fmt, ap); /* NOLINT(clang-analyzer-valist.Uninitialized): va_start above */
    printf("\n");
    va_end(ap);
    fflush(stdout);
}

void uac_info(const char *fmt, ...) {
    if(quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    printf("    ");
    vprintf(fmt, ap); /* NOLINT(clang-analyzer-valist.Uninitialized): va_start above */
    printf("\n");
    va_end(ap);
    fflush(stdout);
}

static UA_ByteString *borrow_list(const gds_buf *items, size_t n) {
    UA_ByteString *l = calloc(n ? n : 1, sizeof(UA_ByteString));
    if(!l)
        return NULL;
    for(size_t i = 0; i < n; i++) {
        l[i].data = items[i].data;
        l[i].length = items[i].len;
    }
    return l;
}

UA_Client *uac_new_secure(const gds_buf *cert, const gds_buf *key, const gds_buf *trust,
                          size_t trustN, const gds_buf *crls, size_t crlN,
                          const char *applicationUri) {
    return uac_new_secure_mode(cert, key, trust, trustN, crls, crlN, applicationUri,
                               POLICY_RSAPSS, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
}

/* The Auditor's own sessions do not compare the URL's host name with the
 * server certificate, on purpose: they have to reach and audit a server that
 * presents the wrong one (OPC 10000-4 §6.1.3) */
UA_Client *uac_new_secure_mode(const gds_buf *cert, const gds_buf *key, const gds_buf *trust,
                               size_t trustN, const gds_buf *crls, size_t crlN,
                               const char *applicationUri, const char *policyUri,
                               UA_MessageSecurityMode mode) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(uac_log_level());
    if(!cfg.logging || UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    UA_ByteString *tl = borrow_list(trust, trustN);
    UA_ByteString *rl = borrow_list(crls, crlN);
    UA_StatusCode r = UA_STATUSCODE_BADOUTOFMEMORY;
    if(tl && rl) {
        UA_ByteString uc = {cert->len, cert->data}, uk = {key->len, key->data};
        r = UA_ClientConfig_setDefaultEncryption(&cfg, uc, uk, tl, trustN, rl, crlN);
    }
    free(tl);
    free(rl);
    if(r == UA_STATUSCODE_GOOD) {
        cfg.timeout = UAC_CONNECT_TIMEOUT_MS;
        cfg.securityMode = mode;
        UA_String_clear(&cfg.securityPolicyUri);
        cfg.securityPolicyUri = UA_STRING_ALLOC(policyUri);
        UA_String_clear(&cfg.clientDescription.applicationUri);
        cfg.clientDescription.applicationUri = UA_STRING_ALLOC(applicationUri);
        if(!cfg.securityPolicyUri.data || !cfg.clientDescription.applicationUri.data)
            r = UA_STATUSCODE_BADOUTOFMEMORY;
    }
    if(r != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "client encryption config failed: %s\n", UA_StatusCode_name(r));
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    gds_ua_limits_client(&cfg);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c)
        UA_ClientConfig_clear(&cfg);
    return c;
}

UA_StatusCode uac_discovery_config(UA_ClientConfig *cc) {
    cc->endpoint.securityMode = UA_MESSAGESECURITYMODE_NONE;
    UA_String_clear(&cc->endpoint.securityPolicyUri);
    cc->endpoint.securityPolicyUri =
        UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#None");
    return cc->endpoint.securityPolicyUri.data ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADOUTOFMEMORY;
}

/* Set for the clients of uac_accept_expired only; they all verify with the
 * same library function */
static UA_StatusCode (*libVerify)(UA_CertificateGroup *, const UA_ByteString *);
static const gds_buf *expiredLeaf;

static UA_StatusCode verify_but_expired(UA_CertificateGroup *g, const UA_ByteString *cert) {
    UA_StatusCode r = libVerify(g, cert);
    /* open62541 checks the leaf's validity period last: with this code its
     * chain, trust and revocation checks have passed */
    if(r == UA_STATUSCODE_BADCERTIFICATETIMEINVALID && expiredLeaf &&
       uac_first_cert_len(cert) == expiredLeaf->len &&
       memcmp(cert->data, expiredLeaf->data, expiredLeaf->len) == 0)
        return UA_STATUSCODE_GOOD;
    return r;
}

void uac_accept_expired(UA_Client *c, const gds_buf *cert) {
    UA_CertificateGroup *g = &UA_Client_getConfig(c)->certificateVerification;
    if(!cert->len || g->verifyCertificate == verify_but_expired)
        return;
    libVerify = g->verifyCertificate;
    expiredLeaf = cert;
    g->verifyCertificate = verify_but_expired;
}

/* GetEndpoints on a client of its own; the caller frees *eps */
static UA_StatusCode get_endpoints(const char *url, size_t *n, UA_EndpointDescription **eps) {
    *n = 0;
    *eps = NULL;
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(uac_log_level());
    if(!cfg.logging || UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD ||
       uac_discovery_config(&cfg) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    cfg.timeout = UAC_CONNECT_TIMEOUT_MS;
    gds_ua_limits_client(&cfg);
    UA_Client *c = UA_Client_newWithConfig(&cfg);
    if(!c) {
        UA_ClientConfig_clear(&cfg);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    UA_StatusCode r = UA_Client_getEndpoints(c, url, n, eps);
    UA_Client_delete(c);
    return r;
}

bool uac_answers(const char *url, UA_StatusCode *status) {
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    *status = get_endpoints(url, &n, &eps);
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    switch(*status) {
    /* what open62541's client gives by itself when nothing came back */
    case UA_STATUSCODE_BADCONNECTIONREJECTED:
    case UA_STATUSCODE_BADCONNECTIONCLOSED:
    case UA_STATUSCODE_BADSECURECHANNELCLOSED:
    case UA_STATUSCODE_BADDISCONNECT:
    case UA_STATUSCODE_BADCOMMUNICATIONERROR:
    case UA_STATUSCODE_BADNOTCONNECTED:
    case UA_STATUSCODE_BADTIMEOUT:
    case UA_STATUSCODE_BADTCPENDPOINTURLINVALID:
    case UA_STATUSCODE_BADOUTOFMEMORY:
    case UA_STATUSCODE_BADINTERNALERROR:
        return false;
    default:
        return true;
    }
}

size_t uac_first_cert_len(const UA_ByteString *b) {
    if(b->length < 4 || b->data[0] != 0x30)
        return b->length;
    size_t head = 2, len = b->data[1];
    if(len & 0x80u) {
        size_t n = len & 0x7fu;
        if(n == 0 || n > 3 || b->length < 2 + n)
            return b->length;
        len = 0;
        for(size_t i = 0; i < n; i++)
            len = (len << 8) | b->data[2 + i];
        head += n;
    }
    return len <= b->length - head ? head + len : b->length;
}

UA_StatusCode uac_fetch_server_cert(const char *url, UA_ByteString *out) {
    UA_ByteString_init(out);
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    UA_StatusCode r = get_endpoints(url, &n, &eps);
    if(r == UA_STATUSCODE_GOOD) {
        r = UA_STATUSCODE_BADNOTFOUND;
        for(size_t i = 0; i < n; i++) {
            if(eps[i].securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT &&
               eps[i].serverCertificate.length > 0 &&
               eps[i].serverCertificate.length <= GDS_MAX_CERT_SIZE) {
                UA_ByteString leaf = eps[i].serverCertificate;
                leaf.length = uac_first_cert_len(&leaf);
                r = UA_ByteString_copy(&leaf, out);
                break;
            }
        }
        UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    }
    return r;
}

UA_StatusCode uac_find_child(UA_Client *c, const UA_NodeId parent, const char *name,
                             UA_NodeId *out) {
    UA_NodeId_init(out);
    UA_RelativePathElement el;
    UA_RelativePathElement_init(&el);
    el.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    el.includeSubtypes = true;
    el.targetName = UA_QUALIFIEDNAME(0, (char *)(uintptr_t)name);
    UA_BrowsePath bp;
    UA_BrowsePath_init(&bp);
    bp.startingNode = parent;
    bp.relativePath.elements = &el;
    bp.relativePath.elementsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePaths = &bp;
    req.browsePathsSize = 1;
    UA_TranslateBrowsePathsToNodeIdsResponse resp =
        UA_Client_Service_translateBrowsePathsToNodeIds(c, req);
    UA_StatusCode r = resp.responseHeader.serviceResult;
    if(r == UA_STATUSCODE_GOOD) {
        if(resp.resultsSize != 1 || resp.results[0].statusCode != UA_STATUSCODE_GOOD ||
           resp.results[0].targetsSize < 1)
            r = UA_STATUSCODE_BADNOTFOUND;
        else
            r = UA_NodeId_copy(&resp.results[0].targets[0].targetId.nodeId, out);
    }
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&resp);
    return r;
}

UA_StatusCode uac_call(UA_Client *c, const char *label, UA_NodeId obj, UA_NodeId method,
                       size_t inSize, const UA_Variant *in, size_t minOutputs,
                       size_t *outSize, UA_Variant **out) {
    *outSize = 0;
    *out = NULL;
    UA_StatusCode r = UA_Client_call(c, obj, method, inSize, in, outSize, out);
    if(r == UA_STATUSCODE_GOOD && *outSize < minOutputs) {
        UA_Array_delete(*out, *outSize, &UA_TYPES[UA_TYPES_VARIANT]);
        *out = NULL;
        *outSize = 0;
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
    } else if(r != UA_STATUSCODE_GOOD && *out) {
        UA_Array_delete(*out, *outSize, &UA_TYPES[UA_TYPES_VARIANT]);
        *out = NULL;
        *outSize = 0;
    }
    uac_info("%-26s -> %s", label, UA_StatusCode_name(r));
    return r;
}

const void *uac_out_scalar(const UA_Variant *out, size_t outSize, size_t i,
                           const UA_DataType *type) {
    if(!out || i >= outSize)
        return NULL;
    const void *p = NULL;
    if(gds_arg_scalar(&out[i], type, &p) != UA_STATUSCODE_GOOD)
        return NULL;
    return p;
}

/* 4 MiB in chunks of at least 1 KiB */
#define UAC_MAX_TL_READS ((size_t)4096)

UA_StatusCode uac_read_trustlist(UA_Client *c, const UA_NodeId tl, UA_TrustListDataType *out) {
    UA_TrustListDataType_init(out);
    UA_NodeId mOpen, mRead, mClose;
    UA_NodeId_init(&mOpen);
    UA_NodeId_init(&mRead);
    UA_NodeId_init(&mClose);
    UA_ByteString all = UA_BYTESTRING_NULL;
    gds_buf acc = {0};
    size_t outN = 0;
    UA_Variant *outV = NULL;
    UA_StatusCode r = uac_find_child(c, tl, "Open", &mOpen);
    if(r == UA_STATUSCODE_GOOD)
        r = uac_find_child(c, tl, "Read", &mRead);
    if(r == UA_STATUSCODE_GOOD)
        r = uac_find_child(c, tl, "Close", &mClose);
    if(r != UA_STATUSCODE_GOOD)
        goto cleanup;

    UA_Byte mode = 0x01; /* Read */
    UA_Variant in;
    UA_Variant_setScalar(&in, &mode, &UA_TYPES[UA_TYPES_BYTE]);
    r = uac_call(c, "TrustList.Open(Read)", tl, mOpen, 1, &in, 1, &outN, &outV);
    if(r != UA_STATUSCODE_GOOD)
        goto cleanup;
    const UA_UInt32 *hp = uac_out_scalar(outV, outN, 0, &UA_TYPES[UA_TYPES_UINT32]);
    if(!hp) {
        r = UA_STATUSCODE_BADUNEXPECTEDERROR;
        goto cleanup;
    }
    UA_UInt32 handle = *hp;
    UA_Array_delete(outV, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    outV = NULL;

    /* OPC 10000-20 §4.2.4: a Server may return less than Length; only an
     * empty ByteString means end of file. Bounded by size and Read count. */
    for(size_t reads = 0;; reads++) {
        if(reads == UAC_MAX_TL_READS) {
            r = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
            break;
        }
        UA_Int32 len = 16384;
        UA_Variant rin[2];
        UA_Variant_setScalar(&rin[0], &handle, &UA_TYPES[UA_TYPES_UINT32]);
        UA_Variant_setScalar(&rin[1], &len, &UA_TYPES[UA_TYPES_INT32]);
        r = UA_Client_call(c, tl, mRead, 2, rin, &outN, &outV);
        if(r != UA_STATUSCODE_GOOD)
            break;
        const UA_ByteString *chunk =
            uac_out_scalar(outV, outN, 0, &UA_TYPES[UA_TYPES_BYTESTRING]);
        if(!chunk || chunk->length > (size_t)len) {
            r = UA_STATUSCODE_BADUNEXPECTEDERROR;
            break;
        }
        size_t got = chunk->length;
        gds_status s = gds_buf_append(&acc, chunk->data, got, GDS_MAX_TRUSTLIST_SIZE);
        UA_Array_delete(outV, outN, &UA_TYPES[UA_TYPES_VARIANT]);
        outV = NULL;
        if(s != GDS_OK) {
            r = gds_status_to_ua(s);
            break;
        }
        if(got == 0)
            break;
    }
    uac_info("TrustList.Read             -> %zu bytes", acc.len);
    UA_Variant cin;
    UA_Variant_setScalar(&cin, &handle, &UA_TYPES[UA_TYPES_UINT32]);
    size_t cN = 0;
    UA_Variant *cV = NULL;
    UA_StatusCode rc = uac_call(c, "TrustList.Close", tl, mClose, 1, &cin, 0, &cN, &cV);
    UA_Array_delete(cV, cN, &UA_TYPES[UA_TYPES_VARIANT]);
    if(r == UA_STATUSCODE_GOOD)
        r = rc;
    if(r == UA_STATUSCODE_GOOD) {
        all.data = acc.data;
        all.length = acc.len;
        r = UA_decodeBinary(&all, out, &UA_TYPES[UA_TYPES_TRUSTLISTDATATYPE], NULL);
        if(r == UA_STATUSCODE_GOOD &&
           (out->trustedCertificatesSize > GDS_MAX_TRUSTLIST_ENTRIES ||
            out->trustedCrlsSize > GDS_MAX_TRUSTLIST_ENTRIES ||
            out->issuerCertificatesSize > GDS_MAX_TRUSTLIST_ENTRIES ||
            out->issuerCrlsSize > GDS_MAX_TRUSTLIST_ENTRIES)) {
            UA_TrustListDataType_clear(out);
            r = UA_STATUSCODE_BADENCODINGLIMITSEXCEEDED;
        }
    }
cleanup:
    if(outV)
        UA_Array_delete(outV, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    gds_buf_free(&acc);
    UA_NodeId_clear(&mOpen);
    UA_NodeId_clear(&mRead);
    UA_NodeId_clear(&mClose);
    return r;
}
