/* OpenGDS - approvals: one Part 9 DialogCondition per certificate request
 * that waits for an administrator (OPC 10000-12 leaves approval to the
 * implementation; the plan fills the gap with standard types only).
 *
 * The store is the truth and the condition a view of it
 * (docs/spikes/01-dialog-condition-approvals.md):
 * - a request in state Pending has a dialog with DialogState Active and
 *   Retain true; at start every Pending request gets its dialog again,
 *   before the endpoint opens;
 * - Respond2 (Part 9 v1.05 §5.6.4) and Respond (§5.6.3, behaving as
 *   Respond2 with a NULL Comment, decision D3) share one handler; the
 *   decision is committed to the store first, then its audit record is
 *   written and raised, then the dialog goes Inactive, Retain false, its
 *   last event is sent with the decision as its Message and it is deleted;
 * - the dialogs' events, live and in ConditionRefresh, reach only sessions
 *   with SecurityAdmin or RegistrationAuthorityAdmin;
 * - every call a RegistrationAuthorityAdmin makes on the PRIMARY is audited
 *   as AuditConditionRespondEventType (§5.10.5), failed ones too, through
 *   the audit log like the GDS methods (docs/opengdsd.md, "Audit events").
 * The dialog's NodeId is ns=1;g=<RequestId>, so it names its request.
 * When the node role changes (gds_server_set_role, a cluster failover) the
 * dialogs are synchronised with the store: a STANDBY shows none, a PRIMARY
 * shows one for every Pending request, including those another node
 * received, and none for requests another node decided.
 * Who receives: one restriction on the Approvals object, the SourceNode of
 * every dialog's events (gds_cond_restrict).
 * Who may answer is decided in access control (RegistrationAuthorityAdmin,
 * gds_access.c); the handler checks again.
 * GetCertificateRequest (ns=1;s=Approvals.GetCertificateRequest) reads a
 * waiting request back for the administrator who decides it: its
 * ApplicationId, CertificateGroupId, CertificateTypeId and the request as
 * the device sent it (PKCS #10, DER), so a client can show what the
 * device asked for next to its registration. OPC 10000-12 has no read of
 * a request; this is a plain read of the store, RegistrationAuthorityAdmin
 * only, like Respond2.
 * KeyCredential requests (OPC 10000-12 §8.5, gds_keycred.c) wait the same
 * way: their dialogs are named KeyCredentialRequest, the same Respond
 * approves (Approved) or rejects (Rejected) them in the store.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/limits.h"
#include "gds_internal.h"
#include "common/banned.h"

#define APP_NS 1 /* the server's own namespace */
#define RESP_APPROVE 0
#define RESP_REJECT 1
#define DIALOG_SEVERITY 500
#define AUDIT_SEVERITY 500 /* as the other audited changes */
/* "... request <id> from <uri> for <service> awaits approval" */
#define REQUEST_TEXT (GDS_MAX_APPLICATION_URI + GDS_MAX_KC_SERVICE + 160)

/* ---- condition fields (gds_cond_* in gds_alarms.c) ---- */

static UA_NodeId source_id(void) {
    return UA_NODEID_STRING(APP_NS, "Approvals");
}

/* ---- raise ---- */

/* What a request's dialog and its audit record say: "Certificate request
 * <id> from <uri> <what>", or for a KeyCredential request (service not
 * NULL) "KeyCredential request <id> from <uri> for <service> <what>". */
static gds_status request_text(char *out, size_t len, const UA_Guid *reqId,
                               const UA_String *appUri, const char *service, const char *what) {
    char rid[40];
    UA_String ridStr = UA_STRING_NULL;
    if(UA_Guid_print(reqId, &ridStr) != UA_STATUSCODE_GOOD)
        return GDS_ENOMEM;
    gds_status st = gds_path(rid, sizeof(rid), "%.*s", (int)ridStr.length,
                             (const char *)ridStr.data);
    UA_String_clear(&ridStr);
    if(st == GDS_OK && service)
        st = gds_path(out, len, "KeyCredential request %s from %.*s for %s %s", rid,
                      (int)appUri->length, (const char *)appUri->data, service, what);
    else if(st == GDS_OK)
        st = gds_path(out, len, "Certificate request %s from %.*s %s", rid, (int)appUri->length,
                      (const char *)appUri->data, what);
    return st;
}

/* A certificate request (service NULL) or a KeyCredential request for a
 * KeyCredentialService. */
static UA_StatusCode dialog_fields(UA_Server *ua, UA_NodeId c, const UA_Guid *reqId,
                                   const UA_String *appUri, const char *service) {
    char msg[REQUEST_TEXT];
    gds_status st = request_text(msg, sizeof(msg), reqId, appUri, service, "awaits approval");
    if(st != GDS_OK)
        return st == GDS_ENOMEM ? UA_STATUSCODE_BADOUTOFMEMORY : UA_STATUSCODE_BADINTERNALERROR;
    UA_LocalizedText message = UA_LOCALIZEDTEXT("en", msg);
    UA_LocalizedText prompt =
        UA_LOCALIZEDTEXT("en", service ? (char *)(uintptr_t)"Issue a KeyCredential for this application?"
                                       : (char *)(uintptr_t)"Issue a certificate for this application?");
    UA_LocalizedText options[2] = {UA_LOCALIZEDTEXT("en", "Approve"),
                                   UA_LOCALIZEDTEXT("en", "Reject")};
    UA_Int32 def = -1, ok = RESP_APPROVE, cancel = RESP_REJECT, last = -1;
    UA_UInt16 severity = DIALOG_SEVERITY;
    UA_Boolean retain = true;
    /* open62541's hooks on EnabledState/Id and Severity fire their own
     * events and overwrite Message ("The alarm was enabled", "The alarm
     * severity has increased"), so every client saw that text instead of
     * the request. As for plugin dialogs (gds_dialogs.c): the hooks go, the
     * one event is gds_approvals_raise's, Severity is set before Message. */
    UA_StatusCode r = gds_cond_detach_hook(ua, c, "EnabledState", "Id");
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_detach_hook(ua, c, "Severity", NULL);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "Severity", &severity, &UA_TYPES[UA_TYPES_UINT16]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "Message", &message, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "Prompt", &prompt, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_array(ua, c, "ResponseOptionSet", options, 2,
                            &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "DefaultResponse", &def, &UA_TYPES[UA_TYPES_INT32]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "OkResponse", &ok, &UA_TYPES[UA_TYPES_INT32]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "CancelResponse", &cancel, &UA_TYPES[UA_TYPES_INT32]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "LastResponse", &last, &UA_TYPES[UA_TYPES_INT32]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_two_state(ua, c, "DialogState", true, "Active");
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_two_state(ua, c, "EnabledState", true, "Enabled");
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "Retain", &retain, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return r;
}

/* A dialog has about 40 nodes. */
#define MAX_DIALOG_NODES 128

/* The dialog and every node below it get the context by which gds_access.c
 * knows them; it is their mark for gds_node_owned too (gds_nodes.c). Its
 * Methods are the type's own nodes (ns=0): not those. */
static UA_StatusCode restrict_nodes(UA_Server *ua, const UA_NodeId *dialog) {
    UA_NodeId nodes[MAX_DIALOG_NODES];
    size_t n = 1;
    UA_StatusCode r = UA_NodeId_copy(dialog, &nodes[0]);
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        r = UA_Server_setNodeContext(ua, nodes[i], &gds_approval_node);
        UA_BrowseDescription bd;
        UA_BrowseDescription_init(&bd);
        bd.nodeId = nodes[i];
        bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
        bd.referenceTypeId = UA_NS0ID(AGGREGATES);
        bd.includeSubtypes = true;
        bd.nodeClassMask = UA_NODECLASS_OBJECT | UA_NODECLASS_VARIABLE;
        UA_BrowseResult br = UA_Server_browse(ua, 0, &bd);
        if(r == UA_STATUSCODE_GOOD)
            r = br.statusCode;
        for(size_t k = 0; r == UA_STATUSCODE_GOOD && k < br.referencesSize; k++) {
            const UA_NodeId *child = &br.references[k].nodeId.nodeId;
            if(child->namespaceIndex != APP_NS)
                continue;
            if(n == MAX_DIALOG_NODES)
                r = UA_STATUSCODE_BADINTERNALERROR;
            else if((r = UA_NodeId_copy(child, &nodes[n])) == UA_STATUSCODE_GOOD)
                n++;
        }
        UA_BrowseResult_clear(&br);
    }
    for(size_t i = 0; i < n; i++)
        UA_NodeId_clear(&nodes[i]);
    return r;
}

static UA_StatusCode raise_dialog(gds_server *s, const UA_Guid *reqId, const UA_String *appUri,
                                  const char *service) {
    UA_Server *ua = s->ua;
    UA_NodeId src = source_id(), c = UA_NODEID_NULL;
    UA_NodeId want = UA_NODEID_GUID(APP_NS, *reqId);
    UA_StatusCode r = UA_Server_createCondition(
        ua, want, UA_NS0ID(DIALOGCONDITIONTYPE),
        UA_QUALIFIEDNAME(APP_NS, service ? (char *)(uintptr_t)"KeyCredentialRequest"
                                         : (char *)(uintptr_t)"CertificateRequest"),
        src, UA_NS0ID(HASCOMPONENT), &c);
    (void)gds_alarms_bind_ack(s); /* createCondition rebound open62541's */
    if(r != UA_STATUSCODE_GOOD)
        return r;
    /* Respond2 is Optional on DialogConditionType and not instantiated
     * (spike workaround 1): reference the type's method from the dialog. */
    r = UA_Server_addReference(
        ua, c, UA_NS0ID(HASCOMPONENT),
        UA_EXPANDEDNODEID_NUMERIC(0, UA_NS0ID_DIALOGCONDITIONTYPE_RESPOND2), true);
    if(r == UA_STATUSCODE_GOOD)
        r = dialog_fields(ua, c, reqId, appUri, service);
    if(r == UA_STATUSCODE_GOOD)
        r = restrict_nodes(ua, &c);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_trigger(ua, c, src);
    if(r == UA_STATUSCODE_GOOD)
        s->pendingApprovals++;
    else
        (void)UA_Server_deleteCondition(ua, c, src);
    UA_NodeId_clear(&c);
    return r;
}

UA_StatusCode gds_approvals_raise(gds_server *s, const gds_request *q, const UA_String *appUri) {
    return raise_dialog(s, &q->id, appUri, NULL);
}

UA_StatusCode gds_approvals_raise_kc(gds_server *s, const gds_kc_request *q,
                                     const UA_String *appUri) {
    return raise_dialog(s, &q->id, appUri, q->service);
}

void gds_approvals_drop(gds_server *s, const UA_Guid *reqId) {
    if(UA_Server_deleteCondition(s->ua, UA_NODEID_GUID(APP_NS, *reqId), source_id()) ==
           UA_STATUSCODE_GOOD &&
       s->pendingApprovals > 0)
        s->pendingApprovals--;
}

/* ---- respond ---- */

bool gds_comment_ok(const UA_LocalizedText *comment) {
    return !comment || (comment->text.length <= GDS_MAX_COMMENT &&
                        comment->locale.length <= GDS_MAX_COMMENT_LOCALE);
}

void gds_respond_audit(gds_server *s, const gds_respond_record *rec) {
    bool ok = rec->result == UA_STATUSCODE_GOOD;
    UA_NodeId method = rec->respond2 ? UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND2)
                                     : UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND);
    UA_String name = UA_STRING(rec->respond2 ? "Method/Respond2" : "Method/Respond");
    UA_Int32 resp = rec->response;
    UA_UInt32 selected = resp >= 0 ? (UA_UInt32)resp : 0;
    gds_cut_comment buf;
    UA_LocalizedText comment = {UA_STRING_NULL, UA_STRING_NULL};
    if(rec->comment)
        comment = *gds_audit_comment(rec->comment, &buf);
    UA_Variant args[2];
    UA_Variant_setScalar(&args[0], &resp, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&args[1], &comment, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    gds_event_field f[4];
    memset(f, 0, sizeof(f));
    size_t n = 0;
    /* given here, so that open62541 does not read it from the dialog */
    f[n].name = "SourceName";
    UA_Variant_setScalar(&f[n].value, &name, &UA_TYPES[UA_TYPES_STRING]);
    n++;
    f[n].name = "MethodId";
    UA_Variant_setScalar(&f[n].value, &method, &UA_TYPES[UA_TYPES_NODEID]);
    n++;
    f[n].name = "InputArguments";
    UA_Variant_setArray(&f[n].value, args, rec->respond2 ? 2 : 1, &UA_TYPES[UA_TYPES_VARIANT]);
    n++;
    /* UInt32 in the event (§5.10.5), Int32 in the call: an index below 0
     * is left out, InputArguments has it as sent */
    if(resp >= 0) {
        f[n].name = "SelectedResponse";
        UA_Variant_setScalar(&f[n].value, &selected, &UA_TYPES[UA_TYPES_UINT32]);
        n++;
    }
    gds_audit_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.abi_major = GDS_PLUGIN_ABI_MAJOR;
    ev.abi_minor = GDS_PLUGIN_ABI_MINOR;
    ev.struct_size = sizeof(ev);
    ev.eventType = UA_NS0ID(AUDITCONDITIONRESPONDEVENTTYPE);
    ev.sourceNode = *rec->dialog;
    ev.severity = AUDIT_SEVERITY;
    ev.message = ok ? rec->message : UA_StatusCode_name(rec->result);
    ev.status = ok;
    ev.fields = f;
    ev.fieldsSize = n;
    ev.visibleTo = rec->visibleTo;
    ev.visibleToSize = rec->visibleToSize;
    gds_status a = gds_audit_raise(s, rec->user, &ev, NULL);
    if(a != GDS_OK && a != GDS_EUNSUPPORTED)
        fprintf(stderr, "opengds: audit of a dialog response: %s\n", gds_status_name(a));
}

/* What decide() read of the request, for its audit record. */
typedef struct {
    bool kc;
    UA_Guid appId;
    gds_kc_request kcReq;                 /* of a KeyCredential request; the caller clears it */
    gds_request cert;                     /* of a certificate request; the caller clears it */
} decided;

/* The decision, in the store first. Bad_DialogNotActive when the request
 * is no longer Pending (decided already, or not a dialog of ours). */
/* A KeyCredential request (gds_keycred.c): Approved or Rejected. */
static gds_status decide_kc(gds_server *s, const UA_Guid *reqId, UA_Int32 resp, decided *d) {
    gds_kc_request *q = &d->kcReq;
    gds_status st = gds_store_kc_req_get(s->store, reqId, q);
    if(st == GDS_EUNSUPPORTED)
        st = GDS_ENOTFOUND;
    d->kc = st == GDS_OK;
    if(st == GDS_OK) {
        d->appId = q->appId;
        q->service[sizeof(q->service) - 1] = '\0';
    }
    if(st == GDS_OK && q->state != GDS_KC_PENDING)
        st = GDS_ESTATE;
    if(st == GDS_OK)
        st = gds_store_kc_req_set_state(s->store, reqId,
                                         resp == RESP_APPROVE ? GDS_KC_APPROVED : GDS_KC_REJECTED);
    return st;
}

static UA_StatusCode decide(gds_server *s, const UA_Guid *reqId, UA_Int32 resp, decided *d) {
    memset(d, 0, sizeof(*d));
    gds_lock(s);
    gds_status st = gds_store_req_get(s->store, reqId, &d->cert);
    if(st == GDS_OK)
        d->appId = d->cert.appId;
    if(st == GDS_OK && d->cert.state != GDS_REQ_PENDING)
        st = GDS_ESTATE;
    if(st == GDS_OK)
        st = resp == RESP_APPROVE
                 ? gds_store_req_set_state(s->store, reqId, GDS_REQ_RECEIVED, NULL,
                                           UA_STATUSCODE_GOOD)
                 : gds_store_req_set_state(s->store, reqId, GDS_REQ_FAILED, NULL,
                                           UA_STATUSCODE_BADREQUESTNOTALLOWED);
    if(st == GDS_ENOTFOUND)
        st = decide_kc(s, reqId, resp, d);
    gds_unlock(s);
    if(st == GDS_ENOTFOUND || st == GDS_ESTATE)
        return UA_STATUSCODE_BADDIALOGNOTACTIVE;
    return st == GDS_OK ? UA_STATUSCODE_GOOD : gds_status_to_ua(st);
}

/* "Certificate request <id> from <uri> approved" (or rejected, or the
 * KeyCredential wording): the Message of the audit record and of the
 * dialog's last event. */
static const char *decision_text(gds_server *s, const UA_Guid *reqId, const decided *d,
                                 UA_Int32 resp, char *out, size_t len) {
    const char *what = resp == RESP_APPROVE ? "approved" : "rejected";
    UA_ApplicationRecordDataType rec;
    UA_ApplicationRecordDataType_init(&rec);
    UA_String none = UA_STRING("an unknown application");
    bool known = gds_load_app(s, &d->appId, &rec) == UA_STATUSCODE_GOOD;
    gds_status st = request_text(out, len, reqId, known ? &rec.applicationUri : &none,
                                 d->kc ? d->kcReq.service : NULL, what);
    UA_ApplicationRecordDataType_clear(&rec);
    if(st != GDS_OK) /* no memory for the id: the SourceNode still names the request */
        st = gds_path(out, len, "Request %s", what);
    return st == GDS_OK ? out : what;
}

/* The dialog's last event: Inactive, Retain false, text as its Message. A
 * client takes the dialog off its list by it. */
static UA_StatusCode last_event(UA_Server *ua, UA_NodeId c, const char *text) {
    UA_Boolean retain = false;
    UA_LocalizedText message = UA_LOCALIZEDTEXT("en", (char *)(uintptr_t)text);
    UA_StatusCode r = gds_cond_set_two_state(ua, c, "DialogState", false, "Inactive");
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "Message", &message, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "Retain", &retain, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_trigger(ua, c, source_id());
    return r;
}

/* The dialog after the decision: its last event, with the decision as its
 * Message, then gone (decided dialogs are not kept). */
static UA_StatusCode close_dialog(UA_Server *ua, UA_NodeId c, UA_Int32 resp,
                                  const UA_LocalizedText *comment, const char *user,
                                  const char *text) {
    UA_String u = UA_STRING((char *)(uintptr_t)user);
    UA_StatusCode r = gds_cond_set_field(ua, c, "LastResponse", &resp, &UA_TYPES[UA_TYPES_INT32]);
    /* §5.6.4: a NULL Comment is ignored; an empty text with a locale resets it */
    if(r == UA_STATUSCODE_GOOD && comment &&
       (comment->locale.length > 0 || comment->text.length > 0))
        r = gds_cond_set_field(ua, c, "Comment", comment, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(r == UA_STATUSCODE_GOOD)
        r = gds_cond_set_field(ua, c, "ClientUserId", &u, &UA_TYPES[UA_TYPES_STRING]);
    if(r == UA_STATUSCODE_GOOD)
        r = last_event(ua, c, text);
    (void)UA_Server_deleteCondition(ua, c, source_id());
    return r;
}

/* The Roles that receive the dialogs' events and the audit events about
 * them: SecurityAdmin and the Role that may answer. */
static void approval_roles(const gds_server *s, UA_NodeId roles[2]) {
    roles[0] = UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    roles[1] = UA_NODEID_NUMERIC(s->ns, UA_GDSID_WELLKNOWNROLE_REGISTRATIONAUTHORITYADMIN);
}

/* The checks, the session's rights first: a call the session may not make
 * leaves no audit record, and a STANDBY writes none. */
static UA_StatusCode respond_checks(gds_server *s, const UA_NodeId *objectId,
                                    const void *sessionContext, UA_Int32 resp,
                                    const UA_LocalizedText *comment) {
    if(!gds_session_has(sessionContext, GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    if(gds_refuse_on_standby(s) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADINVALIDSTATE;
    if(objectId->namespaceIndex != APP_NS || objectId->identifierType != UA_NODEIDTYPE_GUID)
        return UA_STATUSCODE_BADMETHODINVALID; /* not one of our dialogs */
    if(resp != RESP_APPROVE && resp != RESP_REJECT)
        return UA_STATUSCODE_BADDIALOGRESPONSEINVALID;
    if(!gds_comment_ok(comment))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode respond(gds_server *s, const UA_NodeId *objectId, const void *sessionContext,
                             UA_Int32 resp, const UA_LocalizedText *comment, bool respond2) {
    const gds_session *sess = gds_session_get(sessionContext);
    const char *user = sess && sess->user[0] ? sess->user : "";
    decided d;
    memset(&d, 0, sizeof(d));
    char text[REQUEST_TEXT];
    const char *msg = NULL;
    UA_StatusCode r = respond_checks(s, objectId, sessionContext, resp, comment);
    if(r == UA_STATUSCODE_GOOD)
        r = decide(s, &objectId->identifier.guid, resp, &d);
    if(r == UA_STATUSCODE_GOOD) {
        if(s->pendingApprovals > 0)
            s->pendingApprovals--;
        msg = decision_text(s, &objectId->identifier.guid, &d, resp, text, sizeof(text));
    }
    /* the record, right after the decision and while the dialog exists */
    UA_NodeId visible[2];
    approval_roles(s, visible);
    gds_respond_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.dialog = objectId;
    rec.respond2 = respond2;
    rec.response = resp;
    rec.comment = comment;
    rec.user = gds_session_actor(sessionContext);
    rec.result = r;
    rec.message = msg;
    rec.visibleTo = visible;
    rec.visibleToSize = 2;
    if(gds_audit_result(r))
        gds_respond_audit(s, &rec);
    /* §7.9.12, §8.5.9: the request is rejected now */
    if(r == UA_STATUSCODE_GOOD && resp == RESP_REJECT) {
        static const char reason[] = "an administrator rejected the request";
        if(d.kc)
            gds_keycred_audit_rejected(s, rec.user, &d.kcReq, NULL, reason);
        else
            gds_audit_rejected(s, rec.user, &d.cert, reason);
    }
    gds_kc_request_clear(&d.kcReq);
    gds_request_clear(&d.cert);
    if(r == UA_STATUSCODE_GOOD) {
        /* committed: a failure from here on leaves a stale view, not a
         * wrong decision; the request's state is what FinishRequest reads */
        UA_StatusCode v = close_dialog(s->ua, *objectId, resp, comment, user, msg);
        if(v != UA_STATUSCODE_GOOD)
            fprintf(stderr, "opengds: closing an approval dialog: %s\n", UA_StatusCode_name(v));
        if(resp == RESP_APPROVE && !d.kc)
            gds_worker_kick(s);
    }
    return r;
}

static GDS_METHOD(respond2_cb) {
    (void)server, (void)methodId, (void)objectContext, (void)outputSize;
    if(inputSize < 2)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    if(inputSize > 2)
        return UA_STATUSCODE_BADTOOMANYARGUMENTS;
    if(!UA_Variant_hasScalarType(&input[0], &UA_TYPES[UA_TYPES_INT32]) ||
       !UA_Variant_hasScalarType(&input[1], &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(gds_dialog_is(gds_ctx(methodContext), objectId)) /* a plugin's (A19) */
        return gds_dialog_respond(gds_ctx(methodContext), sessionId, sessionContext, objectId,
                                  *(const UA_Int32 *)input[0].data, input[1].data, true, output);
    return respond(gds_ctx(methodContext), objectId, sessionContext,
                   *(const UA_Int32 *)input[0].data, input[1].data, true);
}

static GDS_METHOD(respond_cb) {
    (void)server, (void)methodId, (void)objectContext, (void)outputSize;
    if(inputSize < 1)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    if(inputSize > 1)
        return UA_STATUSCODE_BADTOOMANYARGUMENTS;
    if(!UA_Variant_hasScalarType(&input[0], &UA_TYPES[UA_TYPES_INT32]))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(gds_dialog_is(gds_ctx(methodContext), objectId)) /* a plugin's (A19) */
        return gds_dialog_respond(gds_ctx(methodContext), sessionId, sessionContext, objectId,
                                  *(const UA_Int32 *)input[0].data, NULL, false, output);
    return respond(gds_ctx(methodContext), objectId, sessionContext,
                   *(const UA_Int32 *)input[0].data, NULL, false);
}

/* ---- GetCertificateRequest ---- */

#define GET_REQUEST_NAME "Approvals.GetCertificateRequest"

bool gds_approvals_is_read_method(const UA_NodeId *methodId) {
    UA_NodeId m = UA_NODEID_STRING(APP_NS, GET_REQUEST_NAME);
    return UA_NodeId_equal(methodId, &m);
}

/* RequestId: the dialog's ConditionId (ns=1;g=<RequestId>). Outputs:
 * ApplicationId, CertificateGroupId, CertificateTypeId, CertificateRequest.
 * Only a request that waits (Pending): a decided one is Bad_NotFound. */
static GDS_METHOD(get_request_cb) {
    GDS_METHOD_UNUSED;
    gds_server *s = gds_ctx(methodContext);
    if(inputSize < 1)
        return UA_STATUSCODE_BADARGUMENTSMISSING;
    if(inputSize > 1)
        return UA_STATUSCODE_BADTOOMANYARGUMENTS;
    if(!UA_Variant_hasScalarType(&input[0], &UA_TYPES[UA_TYPES_NODEID]))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(!gds_session_has(sessionContext, GDS_ROLE_REGISTRATION_AUTHORITY_ADMIN))
        return UA_STATUSCODE_BADUSERACCESSDENIED;
    const UA_NodeId *rid = input[0].data;
    if(rid->namespaceIndex != APP_NS || rid->identifierType != UA_NODEIDTYPE_GUID)
        return UA_STATUSCODE_BADNOTFOUND;
    gds_request q;
    memset(&q, 0, sizeof(q));
    gds_lock(s);
    gds_status st = gds_store_req_get(s->store, &rid->identifier.guid, &q);
    gds_unlock(s);
    if(st == GDS_OK && q.state != GDS_REQ_PENDING)
        st = GDS_ENOTFOUND;
    UA_StatusCode r = st == GDS_ENOTFOUND ? UA_STATUSCODE_BADNOTFOUND
                      : st != GDS_OK      ? gds_status_to_ua(st)
                                          : UA_STATUSCODE_GOOD;
    if(r == UA_STATUSCODE_GOOD) {
        UA_NodeId app = UA_NODEID_GUID(s->ns, q.appId);
        UA_NodeId group = UA_NODEID_NUMERIC(s->ns, q.groupId);
        UA_NodeId type = UA_NODEID_NUMERIC(0, q.certType);
        UA_ByteString csr = {q.csr.len, q.csr.data};
        r = UA_Variant_setScalarCopy(&output[0], &app, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            r = UA_Variant_setScalarCopy(&output[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            r = UA_Variant_setScalarCopy(&output[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            r = UA_Variant_setScalarCopy(&output[3], &csr, &UA_TYPES[UA_TYPES_BYTESTRING]);
    }
    gds_request_clear(&q);
    return r;
}

static UA_StatusCode add_get_request(gds_server *s) {
    static const struct {
        const char *name;
        UA_UInt32 type;
    } outs[] = {{"ApplicationId", UA_NS0ID_NODEID},
                {"CertificateGroupId", UA_NS0ID_NODEID},
                {"CertificateTypeId", UA_NS0ID_NODEID},
                {"CertificateRequest", UA_NS0ID_BYTESTRING}};
    UA_Argument in, out[4];
    UA_Argument_init(&in);
    in.name = UA_STRING("RequestId");
    in.dataType = UA_NODEID_NUMERIC(0, UA_NS0ID_NODEID);
    in.valueRank = UA_VALUERANK_SCALAR;
    for(size_t i = 0; i < 4; i++) {
        UA_Argument_init(&out[i]);
        out[i].name = UA_STRING((char *)(uintptr_t)outs[i].name);
        out[i].dataType = UA_NODEID_NUMERIC(0, outs[i].type);
        out[i].valueRank = UA_VALUERANK_SCALAR;
    }
    UA_MethodAttributes ma = UA_MethodAttributes_default;
    ma.displayName = UA_LOCALIZEDTEXT("en", "GetCertificateRequest");
    ma.description = UA_LOCALIZEDTEXT("en", "The waiting certificate request as the application sent it");
    ma.executable = true;
    ma.userExecutable = true;
    return UA_Server_addMethodNode(s->ua, UA_NODEID_STRING(APP_NS, GET_REQUEST_NAME), source_id(),
                                   UA_NS0ID(HASCOMPONENT),
                                   UA_QUALIFIEDNAME(APP_NS, "GetCertificateRequest"), ma,
                                   get_request_cb, 1, &in, 4, out, s, NULL);
}

/* ---- synchronise with the store ---- */

static bool dialog_exists(UA_Server *ua, const UA_Guid *reqId) {
    UA_NodeClass nc;
    return UA_Server_readNodeClass(ua, UA_NODEID_GUID(APP_NS, *reqId), &nc) == UA_STATUSCODE_GOOD;
}

void gds_approvals_withdraw(gds_server *s, const UA_Guid *reqId) {
    if(!dialog_exists(s->ua, reqId))
        return;
    UA_StatusCode r = last_event(s->ua, UA_NODEID_GUID(APP_NS, *reqId),
                                 "Request withdrawn: the application was unregistered");
    if(r != UA_STATUSCODE_GOOD)
        fprintf(stderr, "opengds: closing an approval dialog: %s\n", UA_StatusCode_name(r));
    gds_approvals_drop(s, reqId);
}

/* Remove the dialogs whose request is not Pending any more (or all of
 * them on a STANDBY); return how many remain. */
static size_t prune(gds_server *s, bool all) {
    UA_BrowseDescription bd;
    UA_BrowseDescription_init(&bd);
    bd.nodeId = source_id();
    bd.browseDirection = UA_BROWSEDIRECTION_FORWARD;
    bd.referenceTypeId = UA_NS0ID(HASCOMPONENT);
    bd.includeSubtypes = false;
    bd.nodeClassMask = UA_NODECLASS_OBJECT;
    UA_BrowseResult br = UA_Server_browse(s->ua, 0, &bd);
    size_t left = 0;
    for(size_t i = 0; br.statusCode == UA_STATUSCODE_GOOD && i < br.referencesSize; i++) {
        const UA_NodeId *id = &br.references[i].nodeId.nodeId;
        if(id->namespaceIndex != APP_NS || id->identifierType != UA_NODEIDTYPE_GUID ||
           !gds_node_owned(s, id)) /* an embedder's own dialog stays */
            continue;
        bool keep = !all;
        if(keep) {
            gds_request q;
            memset(&q, 0, sizeof(q));
            gds_lock(s);
            gds_status st = gds_store_req_get(s->store, &id->identifier.guid, &q);
            gds_unlock(s);
            keep = st == GDS_OK && q.state == GDS_REQ_PENDING;
            gds_request_clear(&q);
            if(st == GDS_ENOTFOUND) { /* a KeyCredential request's */
                gds_kc_request k;
                gds_lock(s);
                st = gds_store_kc_req_get(s->store, &id->identifier.guid, &k);
                gds_unlock(s);
                keep = st == GDS_OK && k.state == GDS_KC_PENDING;
                gds_kc_request_clear(&k);
            }
        }
        if(keep)
            left++;
        else
            (void)UA_Server_deleteCondition(s->ua, *id, source_id());
    }
    UA_BrowseResult_clear(&br);
    return left;
}

/* Pending request ids, collected under storeLock; the dialogs are raised
 * after it is released (the server lock is never taken inside it). */
typedef struct {
    gds_request *q;
    size_t n, cap;
    bool oom;
} pending_list;

static bool collect(void *ctx, const gds_request *q) {
    pending_list *l = ctx;
    if(l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        gds_request *nq = realloc(l->q, cap * sizeof(*nq));
        if(!nq) {
            l->oom = true;
            return false;
        }
        l->q = nq;
        l->cap = cap;
    }
    gds_request *d = &l->q[l->n++];
    memset(d, 0, sizeof(*d)); /* ids, group and type only: no CSR copy */
    d->id = q->id;
    d->appId = q->appId;
    d->groupId = q->groupId;
    d->certType = q->certType;
    d->state = q->state;
    return true;
}

/* Pending KeyCredential requests (gds_keycred.c): ids and services only. */
typedef struct {
    gds_kc_request *q;
    size_t n, cap;
    bool oom;
} kc_pending_list;

static bool collect_kc(void *ctx, const gds_kc_request *q) {
    kc_pending_list *l = ctx;
    if(l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 16;
        gds_kc_request *nq = realloc(l->q, cap * sizeof(*nq));
        if(!nq) {
            l->oom = true;
            return false;
        }
        l->q = nq;
        l->cap = cap;
    }
    gds_kc_request *d = &l->q[l->n++];
    memset(d, 0, sizeof(*d)); /* no public key copy */
    d->id = q->id;
    d->appId = q->appId;
    memcpy(d->service, q->service, sizeof(d->service));
    d->state = q->state;
    return true;
}

static UA_StatusCode sync_kc_dialogs(gds_server *s) {
    kc_pending_list l = {NULL, 0, 0, false};
    gds_lock(s);
    gds_status st = gds_store_kc_req_scan(s->store, GDS_KC_PENDING, collect_kc, &l);
    gds_unlock(s);
    if(st == GDS_EUNSUPPORTED)
        st = GDS_OK; /* no KeyCredentials in this store */
    UA_StatusCode r = st != GDS_OK ? gds_status_to_ua(st)
                      : l.oom      ? UA_STATUSCODE_BADOUTOFMEMORY
                                   : UA_STATUSCODE_GOOD;
    size_t raised = 0;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < l.n; i++) {
        if(dialog_exists(s->ua, &l.q[i].id))
            continue;
        UA_ApplicationRecordDataType rec;
        UA_ApplicationRecordDataType_init(&rec);
        UA_String none = UA_STRING("an unknown application");
        bool known = gds_load_app(s, &l.q[i].appId, &rec) == UA_STATUSCODE_GOOD;
        r = gds_approvals_raise_kc(s, &l.q[i], known ? &rec.applicationUri : &none);
        UA_ApplicationRecordDataType_clear(&rec);
        raised++;
    }
    free(l.q);
    if(raised)
        fprintf(stderr, "opengds: %zu KeyCredential request(s) wait for approval\n", raised);
    return r;
}

static UA_StatusCode sync_dialogs(gds_server *s) {
    bool standby = gds_server_role(s) == GDS_NODE_STANDBY;
    s->pendingApprovals = prune(s, standby);
    if(standby)
        return UA_STATUSCODE_GOOD;
    pending_list l = {NULL, 0, 0, false};
    gds_lock(s);
    gds_status st = gds_store_req_scan(s->store, GDS_REQ_PENDING, collect, &l);
    gds_unlock(s);
    if(st == GDS_EUNSUPPORTED && s->approval == GDS_APPROVE_ALL)
        st = GDS_OK; /* a backend without req_scan: nothing ever waits */
    UA_StatusCode r = st != GDS_OK ? gds_status_to_ua(st)
                      : l.oom      ? UA_STATUSCODE_BADOUTOFMEMORY
                                   : UA_STATUSCODE_GOOD;
    size_t raised = 0;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < l.n; i++) {
        if(dialog_exists(s->ua, &l.q[i].id))
            continue;
        UA_ApplicationRecordDataType rec;
        UA_ApplicationRecordDataType_init(&rec);
        UA_String none = UA_STRING("an unknown application");
        bool known = gds_load_app(s, &l.q[i].appId, &rec) == UA_STATUSCODE_GOOD;
        r = gds_approvals_raise(s, &l.q[i], known ? &rec.applicationUri : &none);
        UA_ApplicationRecordDataType_clear(&rec);
        raised++;
    }
    free(l.q);
    if(raised)
        fprintf(stderr, "opengds: %zu certificate request(s) wait for approval\n", raised);
    if(r == UA_STATUSCODE_GOOD)
        r = sync_kc_dialogs(s);
    return r;
}

static void sync_cb(UA_Server *server, void *data) {
    (void)server;
    UA_StatusCode r = sync_dialogs(data);
    if(r != UA_STATUSCODE_GOOD)
        fprintf(stderr, "opengds: synchronising the approval dialogs: %s\n", UA_StatusCode_name(r));
}

void gds_approvals_role_changed(gds_server *s) {
    if(s->ua)
        (void)UA_Server_addTimedCallback(s->ua, sync_cb, s, UA_DateTime_nowMonotonic(), NULL);
}

/* ---- install ---- */

UA_StatusCode gds_approvals_install(gds_server *s) {
    UA_Server *ua = s->ua;
    UA_ObjectAttributes oa = UA_ObjectAttributes_default;
    oa.displayName = UA_LOCALIZEDTEXT("en", "Approvals");
    oa.description = UA_LOCALIZEDTEXT("en", "Certificate requests waiting for an administrator");
    oa.eventNotifier = UA_EVENTNOTIFIER_SUBSCRIBE_TO_EVENT;
    /* the context, as on the method, is the mark of gds_node_owned (the
     * dialogs carry gds_approval_node) */
    UA_StatusCode r = UA_Server_addObjectNode(ua, source_id(), UA_NS0ID(OBJECTSFOLDER),
                                              UA_NS0ID(ORGANIZES),
                                              UA_QUALIFIEDNAME(APP_NS, "Approvals"),
                                              UA_NS0ID(BASEOBJECTTYPE), oa, s, NULL);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_addReference(ua, UA_NS0ID(SERVER), UA_NS0ID(HASNOTIFIER),
                                   UA_EXPANDEDNODEID_STRING(APP_NS, "Approvals"), true);
    if(r == UA_STATUSCODE_GOOD) { /* before the first dialog */
        UA_NodeId roles[2], src = source_id();
        approval_roles(s, roles);
        gds_status st = gds_cond_restrict(s, &src, roles, 2);
        r = st == GDS_OK ? UA_STATUSCODE_GOOD : gds_status_to_ua(st);
    }
    if(r == UA_STATUSCODE_GOOD)
        r = add_get_request(s);
    /* one method node serves every dialog: the context is the server */
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setMethodNodeCallback(ua, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND2), respond2_cb);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setNodeContext(ua, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND2), s);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setMethodNodeCallback(ua, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND), respond_cb);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Server_setNodeContext(ua, UA_NS0ID(DIALOGCONDITIONTYPE_RESPOND), s);
    /* D1: one ConditionRefresh carries every pending dialog */
    UA_ServerConfig *cfg = UA_Server_getConfig(ua);
    if(cfg->queueSizeLimits.max < GDS_MAX_PENDING_APPROVALS + 2u) /* + RefreshStart/End */
        cfg->queueSizeLimits.max = GDS_MAX_PENDING_APPROVALS + 2u; /* raised for alarms too */
    if(r != UA_STATUSCODE_GOOD)
        return r;
    return sync_dialogs(s);
}
