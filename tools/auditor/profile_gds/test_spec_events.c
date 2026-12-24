/* OpenGDS spec tests: audit events and alarms of the GDS
 * (OPC 10000-12 §6.5.12 ApplicationRegistrationChangedAuditEventType,
 * §7.9.12-§7.9.14 Certificate Requested/Delivered/Revoked, §7.8.2.1 and
 * §7.8.2.12 TrustListUpdatedAuditEventType, §8.5.9-§8.5.11 KeyCredential
 * events, §7.8.3.1 CertificateGroup alarms). Audit events are raised "if
 * auditing is supported" and shown to authorized users only: what a missing
 * event means is decided in gds_audit.c.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <string.h>

#include "common/limits.h"
#include "gds_audit.h"
#include "gds_tl.h"
#include "spec_tests.h"
#include "common/banned.h"

#define URI_LEN  (GDS_MAX_APPLICATION_URI + 1)

/* Status and, with groupField, <GDS ns>:CertificateGroup */
static UA_StatusCode watch(gds_target *t, UA_NodeId type, bool groupField, gev_watch *w) {
    UA_QualifiedName qGroup = UA_QUALIFIEDNAME(t->ns, "CertificateGroup");
    return gev_start(t, type, groupField ? &qGroup : NULL, w);
}

static void t_registration_changed(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    gev_watch w;
    UA_StatusCode r = watch(t, gt_node(t, UA_GDSID_APPLICATIONREGISTRATIONCHANGEDAUDITEVENTTYPE),
                            false, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
        return;
    }
    char uri[URI_LEN];
    UA_NodeId id;
    r = gt_register(t, UA_APPLICATIONTYPE_CLIENT, uri, sizeof(uri), &id);
    if(r == UA_STATUSCODE_GOOD) {
        UA_Variant in;
        UA_Variant_setScalar(&in, &id, &UA_TYPES[UA_TYPES_NODEID]);
        size_t outN = 0;
        UA_Variant *out = NULL;
        r = gt_call(t, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION, 1, &in, 0, &outN, &out);
        gt_free_out(out, outN);
        UA_NodeId_clear(&id);
    }
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: RegisterApplication/UnregisterApplication -> %s",
                      UA_StatusCode_name(r));
        gev_end(t, &w);
        return;
    }
    gev_wait(t, &w, 2);
    gev_end(t, &w);
    if(gev_silent(ctx, t, on, w.sink.hits))
        return;
    if(w.sink.hits < 2)
        ga_fail(ctx, "%zu ApplicationRegistrationChanged event(s) for a Register and an "
                     "Unregister, expected 2", w.sink.hits);
    else if(w.sink.good < 2)
        ga_fail(ctx, "events arrived but Status is not TRUE on both");
    else
        ga_pass(ctx, "one event per RegisterApplication and UnregisterApplication, Status TRUE");
}

/* Requested on success and on failure; Delivered on a successful FinishRequest */
static void t_certificate_requested_delivered(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    gev_watch req, del;
    UA_StatusCode r1 = watch(t, gt_node(t, UA_GDSID_CERTIFICATEREQUESTEDAUDITEVENTTYPE), true, &req);
    UA_StatusCode r2 = watch(t, gt_node(t, UA_GDSID_CERTIFICATEDELIVEREDAUDITEVENTTYPE), true, &del);
    if(r1 != UA_STATUSCODE_GOOD || r2 != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r1 != UA_STATUSCODE_GOOD ? r1 : r2);
        gev_end(t, &req);
        gev_end(t, &del);
        return;
    }
    req.sink.wantGroup = del.sink.wantGroup = gt_default_group(t);
    char uri[URI_LEN];
    UA_NodeId id;
    gds_buf cert = {0}, issuer = {0};
    UA_StatusCode r = gt_issue(t, ctx, uri, sizeof(uri), &id, &cert, &issuer);
    if(r == UA_STATUSCODE_GOOD) { /* and one refused request: not a CSR */
        static const uint8_t junk[] = {0x30, 0x03, 0x02, 0x01, 0x00};
        UA_NodeId group = gt_default_group(t), type = gt_rsa_type();
        UA_ByteString csr = {sizeof(junk), (UA_Byte *)(uintptr_t)junk};
        UA_Variant in[4];
        UA_Variant_setScalar(&in[0], &id, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
        size_t outN = 0;
        UA_Variant *out = NULL;
        UA_StatusCode rb = gt_call(t, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, 0, &outN, &out);
        gt_free_out(out, outN);
        ga_note(ctx, "StartSigningRequest(not a CSR) -> %s", UA_StatusCode_name(rb));
        UA_NodeId_clear(&id);
    }
    gds_buf_free(&cert);
    gds_buf_free(&issuer);
    if(r != UA_STATUSCODE_GOOD) {
        gt_setup_failed(ctx, t, r, "signing flow");
    } else {
        gev_wait(t, &req, 2);
        gev_wait(t, &del, 1);
        if(gev_silent(ctx, t, on, req.sink.hits + del.sink.hits))
            (void)0; /* decided */
        else if(req.sink.hits < 2)
            ga_fail(ctx, "%zu CertificateRequested event(s) for one accepted and one refused "
                         "request, expected 2", req.sink.hits);
        else if(req.sink.good < 1 || req.sink.bad < 1)
            ga_fail(ctx, "CertificateRequested Status should be TRUE once and FALSE once "
                         "(%zu/%zu)", req.sink.good, req.sink.bad);
        else if(del.sink.hits < 1)
            ga_fail(ctx, "no CertificateDelivered event after a successful FinishRequest");
        else if(!req.sink.groupOk || !del.sink.groupOk)
            ga_fail(ctx, "CertificateGroup field is not DefaultApplicationGroup");
        else
            ga_pass(ctx, "Requested (accepted and refused) and Delivered events with the group");
    }
    gev_end(t, &req);
    gev_end(t, &del);
}

static void t_certificate_revoked(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    gev_watch w;
    UA_StatusCode r = watch(t, gt_node(t, UA_GDSID_CERTIFICATEREVOKEDAUDITEVENTTYPE), false, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
        return;
    }
    char uri[URI_LEN];
    UA_NodeId id;
    gds_buf cert = {0}, issuer = {0};
    r = gt_issue(t, ctx, uri, sizeof(uri), &id, &cert, &issuer);
    if(r != UA_STATUSCODE_GOOD) {
        gt_setup_failed(ctx, t, r, "signing flow");
        gev_end(t, &w);
        return;
    }
    UA_ByteString c = {cert.len, cert.data};
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &id, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &c, &UA_TYPES[UA_TYPES_BYTESTRING]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    r = gt_call(t, UA_GDSID_DIRECTORY_REVOKECERTIFICATE, 2, in, 0, &outN, &out);
    gt_free_out(out, outN);
    if(!gt_absent(ctx, r, true, "RevokeCertificate")) {
        if(r != UA_STATUSCODE_GOOD) {
            if(!gt_denied(ctx, r, "setup: RevokeCertificate", GT_CA_ADMIN))
                ga_not_tested(ctx, "setup: RevokeCertificate -> %s", UA_StatusCode_name(r));
        } else {
            gev_wait(t, &w, 1);
            if(gev_silent(ctx, t, on, w.sink.hits))
                (void)0; /* decided */
            else if(w.sink.hits < 1)
                ga_fail(ctx, "no CertificateRevoked event after a successful RevokeCertificate");
            else
                ga_pass(ctx, "CertificateRevoked event raised");
        }
    }
    gev_end(t, &w);
    UA_NodeId_clear(&id);
    gds_buf_free(&cert);
    gds_buf_free(&issuer);
}

/* Raised once after AddCertificate and once after RemoveCertificate */
static void t_trustlist_updated(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    gev_watch w;
    UA_StatusCode r = watch(t, UA_NODEID_NUMERIC(0, UA_NS0ID_TRUSTLISTUPDATEDAUDITEVENTTYPE), false, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
        return;
    }
    EVP_PKEY *k = EVP_RSA_gen(2048);
    gds_buf cert = {0};
    char uri[URI_LEN], tp[X509_THUMBPRINT_LEN];
    gt_unique_uri(t, uri, sizeof(uri));
    if(!k || gtl_make_cert(NULL, NULL, k, "OpenGDS Auditor TL event", uri, false, 7, &cert) != GDS_OK ||
       x509_thumbprint(&cert, tp) != GDS_OK) {
        ga_not_tested(ctx, "setup: test certificate");
    } else {
        UA_NodeId tl = gtl_default(t);
        r = gtl_add(t->client, tl, &cert, true);
        if(r == UA_STATUSCODE_GOOD)
            r = gtl_remove_thumb(t->client, tl, tp, true);
        if(r != UA_STATUSCODE_GOOD) {
            ga_not_tested(ctx, "setup: AddCertificate/RemoveCertificate -> %s",
                          UA_StatusCode_name(r));
        } else {
            gev_wait(t, &w, 2);
            if(gev_silent(ctx, t, on, w.sink.hits))
                (void)0; /* decided */
            else if(w.sink.hits != 2)
                ga_fail(ctx, "%zu TrustListUpdated event(s) for one Add and one Remove, "
                             "expected 2", w.sink.hits);
            else
                ga_pass(ctx, "one TrustListUpdated event per change");
        }
    }
    gev_end(t, &w);
    EVP_PKEY_free(k);
    gds_buf_free(&cert);
}

/* "Auditing is a Boolean specifying if the Server is currently generating
 * audit events" (OPC 10000-5 §6.3.1): a GDS raising them shows TRUE. */
static void t_auditing_flag(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    gev_watch w;
    UA_StatusCode r = watch(t, UA_NODEID_NUMERIC(0, UA_NS0ID_AUDITEVENTTYPE), false, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
        return;
    }
    char uri[URI_LEN];
    UA_NodeId id;
    r = gt_register(t, UA_APPLICATIONTYPE_CLIENT, uri, sizeof(uri), &id);
    if(r == UA_STATUSCODE_GOOD) {
        gt_unregister(t, ctx, &id);
        UA_NodeId_clear(&id);
        gev_wait(t, &w, 1);
    }
    gev_end(t, &w);
    if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: RegisterApplication -> %s", UA_StatusCode_name(r));
    else if(!on && w.sink.hits > 0)
        ga_fail(ctx, "%zu audit event(s) raised while Server.Auditing is FALSE", w.sink.hits);
    else if(gev_silent(ctx, t, on, w.sink.hits))
        (void)0; /* decided */
    else if(w.sink.hits == 0)
        ga_warn(ctx, "Server.Auditing TRUE but RegisterApplication raised no audit event");
    else
        ga_pass(ctx, "Server.Auditing TRUE and audit events raised");
}

/* CertificateGroupType's Optional CertificateExpired and TrustListOutOfDate
 * alarms: when present, of the standard types. */
static void t_group_alarms(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: session -> %s", UA_StatusCode_name(r));
        return;
    }
    const struct {
        const char *name;
        UA_UInt32 type;
    } al[] = {{"CertificateExpired", UA_NS0ID_CERTIFICATEEXPIRATIONALARMTYPE},
              {"TrustListOutOfDate", UA_NS0ID_TRUSTLISTOUTOFDATEALARMTYPE}};
    size_t present = 0;
    for(size_t i = 0; i < GDS_ARRAY_SIZE(al); i++) {
        UA_NodeId n;
        if(uac_find_child(t->client, gt_default_group(t), al[i].name, &n) != UA_STATUSCODE_GOOD)
            continue;
        present++;
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = n;
        bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
        bd.referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HASTYPEDEFINITION);
        bd.resultMask = UA_BROWSERESULTMASK_NONE;
        UA_BrowseRequest req;
        UA_BrowseRequest_init(&req);
        req.nodesToBrowse = &bd;
        req.nodesToBrowseSize = 1;
        UA_BrowseResponse resp = UA_Client_Service_browse(t->client, req);
        UA_NodeId want = UA_NODEID_NUMERIC(0, al[i].type);
        bool ok = resp.resultsSize == 1 && resp.results[0].referencesSize == 1 &&
                  UA_NodeId_equal(&resp.results[0].references[0].nodeId.nodeId, &want);
        UA_BrowseResponse_clear(&resp);
        UA_NodeId_clear(&n);
        if(!ok) {
            ga_warn(ctx, "%s is not typed %s (a subtype is allowed; not checked)", al[i].name,
                    i == 0 ? "CertificateExpirationAlarmType" : "TrustListOutOfDateAlarmType");
            return;
        }
    }
    if(present == 0)
        ga_not_supported(ctx, "DefaultApplicationGroup has neither Optional alarm");
    else
        ga_pass(ctx, "%zu alarm(s) present with the standard type", present);
}

/* KeyCredential audit events (§8.5.9 - §8.5.11) with the ResourceUri of
 * KeyCredentialAuditEventType (§8.5.8). */
typedef struct {
    gev_watch req, del, rev;
    UA_String got[3]; /* the ResourceUri each watch saw */
} kc_watch;

static void kc_verdict_requested(ga_ctx *ctx, const kc_watch *w, const spec_kc_run *run) {
    if(w->req.sink.hits < 2)
        ga_fail(ctx, "%zu KeyCredentialRequested event(s) for one accepted and one refused "
                     "request, expected 2" GEV_RIGHTS, w->req.sink.hits);
    else if(w->req.sink.good < 1 || w->req.sink.bad < 1)
        ga_fail(ctx, "KeyCredentialRequested Status should be TRUE once and FALSE once (%zu/%zu)",
                w->req.sink.good, w->req.sink.bad);
    else if(w->del.sink.hits < 1)
        ga_fail(ctx, "no KeyCredentialDelivered event after a successful FinishRequest");
    else if(!w->req.sink.strOk || !w->del.sink.strOk)
        ga_fail(ctx, "ResourceUri is not the service's ('%s')", run->resourceUri);
    else
        ga_pass(ctx, "Requested (accepted and refused) and Delivered with the ResourceUri");
}

static void kc_verdict_revoked(ga_ctx *ctx, const kc_watch *w, const spec_kc_run *run) {
    if(gt_absent(ctx, run->revoke, true, "Revoke"))
        return;
    if(run->revoke != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: Revoke -> %s", UA_StatusCode_name(run->revoke));
    else if(w->rev.sink.hits < 1)
        ga_fail(ctx, "no KeyCredentialRevoked event after a successful Revoke" GEV_RIGHTS);
    else if(!w->rev.sink.strOk)
        ga_fail(ctx, "ResourceUri is not the service's ('%s')", run->resourceUri);
    else
        ga_pass(ctx, "KeyCredentialRevoked raised with the ResourceUri");
}

static UA_StatusCode kc_watch_all(gds_target *t, kc_watch *w) {
    UA_QualifiedName qRes = UA_QUALIFIEDNAME(0, "ResourceUri");
    memset(w, 0, sizeof(*w));
    UA_StatusCode r = gev_start(t, gt_node(t, UA_GDSID_KEYCREDENTIALREQUESTEDAUDITEVENTTYPE),
                                &qRes, &w->req);
    if(r == UA_STATUSCODE_GOOD)
        r = gev_start(t, gt_node(t, UA_GDSID_KEYCREDENTIALDELIVEREDAUDITEVENTTYPE), &qRes,
                      &w->del);
    if(r == UA_STATUSCODE_GOOD)
        r = gev_start(t, gt_node(t, UA_GDSID_KEYCREDENTIALREVOKEDAUDITEVENTTYPE), &qRes,
                      &w->rev);
    w->req.sink.wantStr = &w->got[0];
    w->del.sink.wantStr = &w->got[1];
    w->rev.sink.wantStr = &w->got[2];
    return r;
}

static void kc_unwatch_all(gds_target *t, kc_watch *w) {
    gev_end(t, &w->req);
    gev_end(t, &w->del);
    gev_end(t, &w->rev);
    for(size_t i = 0; i < 3; i++)
        UA_String_clear(&w->got[i]);
}

static void t_keycred(ga_ctx *ctx, gds_target *t, bool revoked) {
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    kc_watch w;
    spec_kc_run run;
    UA_StatusCode r = kc_watch_all(t, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
    } else if(spec_kc_exercise(ctx, t, revoked, &run)) {
        gev_wait(t, &w.req, 2);
        gev_wait(t, &w.del, 1);
        if(revoked)
            gev_wait(t, &w.rev, 1);
        UA_String res = UA_STRING(run.resourceUri);
        gev_watch *each[3] = {&w.req, &w.del, &w.rev};
        for(size_t i = 0; i < 3; i++)
            if(w.got[i].length && !UA_String_equal(&w.got[i], &res))
                each[i]->sink.strOk = false;
        ga_note(ctx, "refused StartRequest -> %s; Revoke -> %s", UA_StatusCode_name(run.refused),
                UA_StatusCode_name(run.revoke));
        if(gev_silent(ctx, t, on, w.req.sink.hits + w.del.sink.hits + w.rev.sink.hits))
            (void)0; /* decided */
        else if(revoked)
            kc_verdict_revoked(ctx, &w, &run);
        else
            kc_verdict_requested(ctx, &w, &run);
    }
    kc_unwatch_all(t, &w);
}

static void t_keycred_requested_delivered(ga_ctx *ctx, void *p) {
    t_keycred(ctx, p, false);
}

static void t_keycred_revoked(ga_ctx *ctx, void *p) {
    t_keycred(ctx, p, true);
}

const ga_test spec_events_tests[] = {
    {"gds.ev.registration_changed", "12 §6.5.12", "Register and Unregister raise ApplicationRegistrationChanged audit events",
     true, false, t_registration_changed},
    {"gds.ev.certificate_requested_delivered", "12 §7.9.12, §7.9.13", "Signing requests raise CertificateRequested (accepted and refused) and CertificateDelivered",
     true, false, t_certificate_requested_delivered},
    {"gds.ev.certificate_revoked", "12 §7.9.6, §7.9.14", "RevokeCertificate raises CertificateRevoked",
     true, false, t_certificate_revoked},
    {"gds.ev.trustlist_updated", "12 §7.8.2.1", "AddCertificate and RemoveCertificate each raise one TrustListUpdated event",
     true, false, t_trustlist_updated},
    {"gds.ev.keycred_requested_delivered", "12 §8.5.8 - §8.5.10", "KeyCredential requests raise KeyCredentialRequested (accepted and refused) and KeyCredentialDelivered with the ResourceUri",
     true, false, t_keycred_requested_delivered},
    {"gds.ev.keycred_revoked", "12 §8.5.7, §8.5.11", "Revoke raises KeyCredentialRevoked with the ResourceUri",
     true, false, t_keycred_revoked},
    {"gds.ev.auditing_flag", "5 §6.3.1; 12 §6.5.12", "Server.Auditing is TRUE when the GDS raises audit events",
     true, false, t_auditing_flag},
    {"gds.ev.group_alarms", "12 §7.8.3.1", "CertificateGroup alarms, when present, have the standard types",
     false, false, t_group_alarms},
};
const size_t spec_events_count = GDS_ARRAY_SIZE(spec_events_tests);
