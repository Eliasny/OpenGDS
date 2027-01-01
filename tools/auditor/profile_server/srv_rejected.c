/* OpenGDS Auditor server profile: rejected list (srv_rejected.c).
 * ConformanceUnit: Push Model for Global Certificate and TrustList Management.
 * Catalogue: docs/auditor/server-profile.md, "Rejected list".
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>

#include <open62541/client_highlevel.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "srv_target.h"
#include "srv_tests.h"
#include "x509util.h"
#include "common/limits.h"
#include "common/banned.h"

#define PEER_UNKNOWN_URI "urn:opengds:auditor:peer-unknown"
#define PEER_BADSIG_URI "urn:opengds:auditor:peer-badsig"
#define PEER_EXPIRED_URI "urn:opengds:auditor:peer-expired"
#define DAG UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP

/* GetRejectedList on obj (ServerConfiguration or a CertificateGroup) on c,
 * the open admin session: the Certificates output, deep-copied. The status
 * is that of this call alone; the tests open the session before
 * (st_admin_or_not_tested). */
static UA_StatusCode rejected_list(UA_Client *c, UA_UInt32 obj, UA_UInt32 method,
                                   UA_ByteString **out, size_t *n) {
    *out = NULL;
    *n = 0;
    size_t outN = 0;
    UA_Variant *outV = NULL;
    UA_StatusCode r = UA_Client_call(c, UA_NODEID_NUMERIC(0, obj), UA_NODEID_NUMERIC(0, method), 0,
                                     NULL, &outN, &outV);
    if(r == UA_STATUSCODE_GOOD) {
        if(outN < 1 || UA_Variant_isScalar(&outV[0]) ||
           (outV[0].type != &UA_TYPES[UA_TYPES_BYTESTRING] && outV[0].arrayLength > 0))
            r = UA_STATUSCODE_BADTYPEMISMATCH;
        else if(outV[0].arrayLength > 0)
            r = UA_Array_copy(outV[0].data, outV[0].arrayLength, (void **)out,
                              &UA_TYPES[UA_TYPES_BYTESTRING]);
        if(r == UA_STATUSCODE_GOOD)
            *n = outV[0].arrayLength;
    }
    UA_Array_delete(outV, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static bool absent(UA_StatusCode r) {
    return r == UA_STATUSCODE_BADMETHODINVALID || r == UA_STATUSCODE_BADNODEIDUNKNOWN ||
           r == UA_STATUSCODE_BADNOTIMPLEMENTED || r == UA_STATUSCODE_BADNOTSUPPORTED;
}

/* The list does not fit into the message the Auditor takes. Leaving out older
 * entries then is a "should": a Warn */
static void too_large(ga_ctx *ctx, const char *what, UA_StatusCode r) {
    ga_warn(ctx, "%s -> %s: the list does not fit into the %u bytes of a message that the "
                 "Auditor announces; the server should omit older entries then (12 §7.10.12)",
            what, UA_StatusCode_name(r), (unsigned)GDS_MSG_MAX_SIZE);
}

/* Does an entry hold cert (its first certificate, so a chain also counts)? */
static bool listed(const UA_ByteString *l, size_t n, const gds_buf *cert) {
    X509 *want = x509_parse_cert(cert);
    bool found = false;
    for(size_t i = 0; want && i < n && !found; i++) {
        gds_buf b = {l[i].data, l[i].length};
        X509 *x = x509_parse_cert(&b);
        found = x && X509_cmp(x, want) == 0;
        X509_free(x);
    }
    X509_free(want);
    ERR_clear_error();
    return found;
}

typedef enum { PEER_GOOD, PEER_BADSIG, PEER_EXPIRED } peer_kind;

/* A self-signed client identity (cert, key DER). PEER_BADSIG: one bit of the
 * signature flipped. PEER_EXPIRED: valid until yesterday. */
static gds_status make_peer(const char *cn, const char *uri, peer_kind kind, gds_buf *cert,
                            gds_buf *key) {
    EVP_PKEY *k = EVP_RSA_gen(2048);
    long from = kind == PEER_EXPIRED ? -10 * 86400L : -3600;
    long to = kind == PEER_EXPIRED ? -86400L : 7 * 86400L;
    gds_status gs = k ? st_make_leaf(NULL, k, cn, uri, from, to, false, 0, cert) : GDS_ECRYPTO;
    if(gs == GDS_OK)
        gs = x509_key_to_der(k, key);
    EVP_PKEY_free(k);
    ERR_clear_error();
    if(gs == GDS_OK && kind == PEER_BADSIG)
        cert->data[cert->len - 1] ^= 0x01; /* the signature's last byte */
    if(gs != GDS_OK) {
        gds_buf_free(cert);
        gds_buf_free_secret(key);
    }
    return gs;
}

/* Connect as a fresh self-signed peer, which the target must refuse; then
 * read the rejected list on the open admin session. *refused: the
 * connection was refused. */
static UA_StatusCode refused_then_list(srv_target *t, const char *cn, const char *uri,
                                       peer_kind kind, bool *refused, gds_buf *cert,
                                       UA_ByteString **l, size_t *n, ga_ctx *ctx) {
    gds_buf key = {0};
    *refused = false;
    gds_status gs = make_peer(cn, uri, kind, cert, &key);
    if(gs != GDS_OK)
        return gds_status_to_ua(gs);
    UA_Client *c = NULL;
    UA_StatusCode r = st_peer_connect(t, cert, &key, &c);
    st_client_free(c);
    gds_buf_free_secret(&key);
    ga_note(ctx, "session as %s -> %s", cn, UA_StatusCode_name(r));
    /* an expired certificate may also be refused for its time */
    *refused = r != UA_STATUSCODE_GOOD &&
               (st_cert_refusal(r) ||
                (kind == PEER_EXPIRED && r == UA_STATUSCODE_BADCERTIFICATETIMEINVALID));
    if(!*refused)
        return UA_STATUSCODE_GOOD;
    r = rejected_list(t->client, UA_NS0ID_SERVERCONFIGURATION,
                      UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST, l, n);
    ga_note(ctx, "GetRejectedList -> %s, %zu entries", UA_StatusCode_name(r), *n);
    return r;
}

/* SRV-REJ-01 (12 §7.10.12): a valid but untrusted client certificate is
 * recommended to be added. */
static void t_rej_untrusted(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!st_admin_or_not_tested(ctx, t))
        return;
    gds_buf cert = {0};
    UA_ByteString *l = NULL;
    size_t n = 0;
    bool refused = false;
    UA_StatusCode r = refused_then_list(t, "peer-unknown", PEER_UNKNOWN_URI, PEER_GOOD, &refused,
                                        &cert, &l, &n, ctx);
    if(r != UA_STATUSCODE_GOOD && absent(r)) /* Mandatory (§7.10.3): this test says so */
        ga_fail(ctx, "GetRejectedList, a Mandatory Method, -> %s", UA_StatusCode_name(r));
    else if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: peer-unknown and GetRejectedList -> %s", UA_StatusCode_name(r));
    else if(!refused)
        ga_not_tested(ctx, "peer-unknown was not refused (SRV-WIRE-06 checks it)");
    else if(listed(l, n, &cert))
        ga_pass(ctx, "peer-unknown is in the rejected list (%zu entries)", n);
    else
        ga_warn(ctx, "peer-unknown was refused but is not in the rejected list (%zu entries)", n);
    UA_Array_delete(l, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    gds_buf_free(&cert);
}

typedef enum { EXPIRED_LISTED, EXPIRED_ABSENT, EXPIRED_UNCHECKED } expired_case;

/* Is an expired, self-signed client certificate that was refused in the
 * list? Unchecked: it was not refused, or the list was not read. */
static expired_case expired_listed(ga_ctx *ctx, srv_target *t) {
    gds_buf cert = {0};
    UA_ByteString *l = NULL;
    size_t n = 0;
    bool refused = false;
    UA_StatusCode r = refused_then_list(t, "peer-expired", PEER_EXPIRED_URI, PEER_EXPIRED,
                                        &refused, &cert, &l, &n, ctx);
    expired_case found = EXPIRED_UNCHECKED;
    if(r == UA_STATUSCODE_GOOD && refused)
        found = listed(l, n, &cert) ? EXPIRED_LISTED : EXPIRED_ABSENT;
    UA_Array_delete(l, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    gds_buf_free(&cert);
    return found;
}

/* SRV-REJ-02 (12 §7.8.3.2): "Servers only add Certificates to this list that
 * have no unsuppressed validation errors but are not trusted". A broken
 * signature cannot be suppressed (4 §6.1.3): Fail. Validity Period can, and
 * the sentence has no "shall": a refused expired certificate in the list is
 * a Warn. */
static void t_rej_invalid(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!st_admin_or_not_tested(ctx, t))
        return;
    gds_buf cert = {0};
    UA_ByteString *l = NULL;
    size_t n = 0;
    bool refused = false;
    UA_StatusCode r = refused_then_list(t, "peer-badsig", PEER_BADSIG_URI, PEER_BADSIG, &refused,
                                        &cert, &l, &n, ctx);
    if(r != UA_STATUSCODE_GOOD && absent(r))
        ga_not_tested(ctx, "GetRejectedList -> %s (SRV-REJ-01 reports it)",
                      UA_StatusCode_name(r));
    else if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: peer-badsig and GetRejectedList -> %s", UA_StatusCode_name(r));
    else if(!refused)
        ga_not_tested(ctx, "peer-badsig (signature broken) was not refused");
    else if(listed(l, n, &cert))
        ga_fail(ctx, "peer-badsig, whose signature is broken, is in the rejected list");
    else {
        size_t entries = n;
        expired_case e = expired_listed(ctx, t);
        if(e == EXPIRED_LISTED)
            ga_warn(ctx, "peer-expired, refused and valid only until yesterday, is in the "
                         "rejected list");
        else if(e == EXPIRED_ABSENT)
            ga_pass(ctx, "peer-badsig and peer-expired not in the rejected list (%zu entries)",
                    entries);
        else
            ga_pass(ctx, "peer-badsig not in the rejected list (%zu entries); the expired case "
                         "was not checked: peer-expired was not refused for its certificate, or "
                         "the list could not be read",
                    entries);
    }
    UA_Array_delete(l, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
    gds_buf_free(&cert);
}

/* The index of the first entry that is not a DER certificate, or n. */
static size_t first_undecodable(const UA_ByteString *l, size_t n) {
    for(size_t i = 0; i < n; i++) {
        gds_buf b = {l[i].data, l[i].length};
        X509 *x = x509_parse_cert(&b);
        X509_free(x);
        ERR_clear_error();
        if(!x)
            return i;
    }
    return n;
}

/* SRV-REJ-03 (12 §7.10.12): Certificates is the DER form of each. */
static void t_rej_decode(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!st_admin_or_not_tested(ctx, t))
        return;
    UA_ByteString *l = NULL;
    size_t n = 0;
    UA_StatusCode r = rejected_list(t->client, UA_NS0ID_SERVERCONFIGURATION,
                                    UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST, &l, &n);
    if(!st_answered_or_not_tested(ctx, t->client, r, "GetRejectedList"))
        return;
    size_t bad = r == UA_STATUSCODE_GOOD ? first_undecodable(l, n) : n;
    if(r != UA_STATUSCODE_GOOD && absent(r))
        ga_not_tested(ctx, "GetRejectedList -> %s (SRV-REJ-01 reports it)",
                      UA_StatusCode_name(r));
    else if(r == UA_STATUSCODE_BADRESPONSETOOLARGE)
        too_large(ctx, "GetRejectedList", r);
    else if(r != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "GetRejectedList as SecurityAdmin -> %s", UA_StatusCode_name(r));
    else if(bad < n)
        ga_fail(ctx, "entry %zu of %zu (%zu bytes) is not a DER certificate", bad + 1, n,
                l[bad].length);
    else
        ga_pass(ctx, "all %zu entries are DER certificates", n);
    UA_Array_delete(l, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
}

/* SRV-REJ-04 (12 §7.8.3.1, §7.8.3.2): GetRejectedList of the
 * DefaultApplicationGroup, if it has one. */
static void t_rej_group(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!st_admin_or_not_tested(ctx, t))
        return;
    UA_ByteString *l = NULL;
    size_t n = 0;
    UA_StatusCode r = rejected_list(
        t->client, DAG,
        UA_NS0ID_SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP_GETREJECTEDLIST, &l, &n);
    if(!st_answered_or_not_tested(ctx, t->client, r, "DefaultApplicationGroup GetRejectedList"))
        return;
    size_t bad = r == UA_STATUSCODE_GOOD ? first_undecodable(l, n) : n;
    if(r != UA_STATUSCODE_GOOD && absent(r))
        ga_not_supported(ctx, "DefaultApplicationGroup GetRejectedList -> %s",
                         UA_StatusCode_name(r));
    else if(r == UA_STATUSCODE_BADRESPONSETOOLARGE)
        too_large(ctx, "DefaultApplicationGroup GetRejectedList", r);
    else if(r != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "DefaultApplicationGroup GetRejectedList as SecurityAdmin -> %s",
                UA_StatusCode_name(r));
    else if(bad < n)
        ga_fail(ctx, "entry %zu of %zu (%zu bytes) is not a DER certificate", bad + 1, n,
                l[bad].length);
    else
        ga_pass(ctx, "DefaultApplicationGroup GetRejectedList: %zu DER certificates", n);
    UA_Array_delete(l, n, &UA_TYPES[UA_TYPES_BYTESTRING]);
}

const ga_test srv_rejected_tests[] = {
    {"SRV-REJ-01", "12 §7.10.12", "A refused untrusted client certificate is in the rejected list",
     false, false, t_rej_untrusted},
    {"SRV-REJ-02", "12 §7.8.3.2, §7.10.12",
     "A client certificate with a validation error is not in the rejected list", false, false,
     t_rej_invalid},
    {"SRV-REJ-03", "12 §7.10.12", "Every rejected list entry is a DER certificate", false, false,
     t_rej_decode},
    {"SRV-REJ-04", "12 §7.8.3.1, §7.8.3.2", "The group-level GetRejectedList works", false, false,
     t_rej_group},
};
const size_t srv_rejected_count = GDS_ARRAY_SIZE(srv_rejected_tests);
