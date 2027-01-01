/* OpenGDS T0 spec tests: access to the GDS (OPC 10000-12 §6.2, §7.2, and the
 * security rules of OPC 10000-2 / 10000-4 §5.4 / 10000-7 profiles).
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>
#include <open62541/plugin/log_stdout.h>

#include <string.h>

#include "common/limits.h"
#include "gds_target.h"
#include "spec_tests.h"
#include "common/ua_limits.h"
#include "common/banned.h"

#define POLICY_PREFIX "http://opcfoundation.org/UA/SecurityPolicy#"

static bool policy_is(const UA_String *uri, const char *name) {
    size_t pl = strlen(POLICY_PREFIX), nl = strlen(name);
    return uri->length == pl + nl && memcmp(uri->data, POLICY_PREFIX, pl) == 0 &&
           memcmp(uri->data + pl, name, nl) == 0;
}

/* A client limited to SecurityPolicy None (no certificate) */
static UA_Client *none_client(void) {
    UA_ClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging = UA_Log_Stdout_new(uac_log_level());
    if(!cfg.logging || UA_ClientConfig_setDefault(&cfg) != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cfg);
        return NULL;
    }
    cfg.securityMode = UA_MESSAGESECURITYMODE_NONE;
    gds_ua_limits_client(&cfg);
    return UA_Client_newWithConfig(&cfg);
}

/* GetEndpoints: what the GDS offers */
static void t_endpoints(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    /* open62541 finishes GetEndpoints only if some endpoint matches the
     * client configuration, so ask with the Auditor's secure client */
    UA_Client *c = gt_new_client(t);
    if(!c) {
        ga_not_tested(ctx, "could not create a client");
        return;
    }
    size_t n = 0;
    UA_EndpointDescription *eps = NULL;
    UA_StatusCode r = UA_Client_getEndpoints(c, t->url, &n, &eps);
    if(r != UA_STATUSCODE_GOOD || n == 0) {
        ga_not_tested(ctx, "GetEndpoints -> %s, %zu endpoint(s)", UA_StatusCode_name(r), n);
        UA_Client_delete(c);
        return;
    }
    size_t enc = 0, signOnly = 0, deprecated = 0, none = 0;
    for(size_t i = 0; i < n; i++) {
        const UA_EndpointDescription *e = &eps[i];
        if(e->securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT)
            enc++;
        else if(e->securityMode == UA_MESSAGESECURITYMODE_SIGN)
            signOnly++;
        else
            none++;
        if(policy_is(&e->securityPolicyUri, "Basic128Rsa15") ||
           policy_is(&e->securityPolicyUri, "Basic256"))
            deprecated++;
    }
    ga_note(ctx, "%zu endpoint(s): %zu SignAndEncrypt, %zu Sign, %zu None", n, enc, signOnly, none);
    if(enc == 0)
        ga_fail(ctx, "no SignAndEncrypt endpoint: GDS methods need an encrypted channel");
    else if(deprecated > 0)
        ga_warn(ctx, "%zu endpoint(s) with deprecated policies Basic128Rsa15/Basic256", deprecated);
    else if(signOnly > 0)
        ga_warn(ctx, "%zu Sign-only endpoint(s): message bodies, such as issued private keys, are not encrypted",
                signOnly);
    else
        ga_pass(ctx, "SignAndEncrypt offered, no Sign-only or deprecated endpoint");
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(c);
}

/* Methods whose clause asks for an authenticated or an encrypted SecureChannel,
 * called on a Session without security. */
typedef struct {
    ga_ctx *ctx;
    gds_target *t;
    UA_Client *c;
    const char *open;   /* the first Method that answered Good */
    char refused[256];  /* "Method (Status), ..." */
} none_run;

static UA_StatusCode none_call(none_run *n, UA_UInt32 method, size_t inN, const UA_Variant *in,
                               size_t *outN, UA_Variant **out) {
    *outN = 0;
    *out = NULL;
    return UA_Client_call(n->c, gt_node(n->t, UA_GDSID_DIRECTORY), gt_node(n->t, method), inN, in,
                          outN, out);
}

static void none_result(none_run *n, const char *method, UA_StatusCode r) {
    ga_note(n->ctx, "%s over SecurityPolicy None -> %s", method, UA_StatusCode_name(r));
    if(r == UA_STATUSCODE_GOOD) {
        if(!n->open)
            n->open = method;
        return;
    }
    size_t used = strlen(n->refused);
    if(gds_path(n->refused + used, sizeof(n->refused) - used, "%s%s (%s)", used ? ", " : "",
                method, UA_StatusCode_name(r)) != GDS_OK)
        n->refused[used] = '\0';
}

/* §6.5.3: FindApplications "can be called by any Client". Only noted. */
static void none_find(none_run *n) {
    UA_String u = UA_STRING("urn:opengds:auditor:none-probe");
    UA_Variant in, *out;
    UA_Variant_setScalar(&in, &u, &UA_TYPES[UA_TYPES_STRING]);
    size_t outN;
    UA_StatusCode r = none_call(n, UA_GDSID_DIRECTORY_FINDAPPLICATIONS, 1, &in, &outN, &out);
    gt_free_out(out, outN);
    ga_note(n->ctx, "FindApplications over SecurityPolicy None -> %s; it is open to any Client "
                    "(12 §6.5.3)", UA_StatusCode_name(r));
}

/* §6.5.6: "shall be called from an authenticated SecureChannel" */
static void none_register(none_run *n) {
    char uri[GDS_MAX_APPLICATION_URI + 1];
    gt_unique_uri(n->t, uri, sizeof(uri));
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String url;
    gt_record(&rec, uri, UA_APPLICATIONTYPE_CLIENT, &name, &url);
    UA_Variant in, *out;
    UA_Variant_setScalar(&in, &rec, gt_record_type());
    size_t outN;
    UA_StatusCode r = none_call(n, UA_GDSID_DIRECTORY_REGISTERAPPLICATION, 1, &in, &outN, &out);
    none_result(n, "RegisterApplication", r);
    const UA_NodeId *id = uac_out_scalar(out, outN, 0, &UA_TYPES[UA_TYPES_NODEID]);
    if(r == UA_STATUSCODE_GOOD && id)
        gt_unregister(n->t, n->ctx, id);
    gt_free_out(out, outN);
}

/* §7.9.3: "shall be called from an encrypted SecureChannel" */
static void none_sign(none_run *n, const UA_NodeId *app, const char *uri) {
    gds_buf key = {0}, csr = {0};
    if(x509_new_rsa_key(2048, &key) == GDS_OK &&
       x509_make_csr(&key, "OpenGDS Auditor test", uri, NULL, &csr) == GDS_OK) {
        UA_NodeId group = gt_default_group(n->t), type = UA_NODEID_NULL;
        UA_ByteString cb = {csr.len, csr.data};
        UA_Variant in[4], *out;
        UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[2], &type, &UA_TYPES[UA_TYPES_NODEID]);
        UA_Variant_setScalar(&in[3], &cb, &UA_TYPES[UA_TYPES_BYTESTRING]);
        size_t outN;
        none_result(n, "StartSigningRequest",
                    none_call(n, UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, 4, in, &outN, &out));
        gt_free_out(out, outN);
    }
    gds_buf_free_secret(&key);
    gds_buf_free(&csr);
}

/* §7.9.9: "shall be called from an authenticated SecureChannel" */
static UA_StatusCode none_trustlist(none_run *n, const UA_NodeId *app) {
    UA_NodeId group = UA_NODEID_NULL;
    UA_Variant in[2], *out;
    UA_Variant_setScalar(&in[0], (void *)(uintptr_t)app, &UA_TYPES[UA_TYPES_NODEID]);
    UA_Variant_setScalar(&in[1], &group, &UA_TYPES[UA_TYPES_NODEID]);
    size_t outN;
    UA_StatusCode r = none_call(n, UA_GDSID_DIRECTORY_GETTRUSTLIST, 2, in, &outN, &out);
    gt_free_out(out, outN);
    none_result(n, "GetTrustList", r);
    return r;
}

/* The calls, for an application of the administrator's. In a run that must
 * not change the target only GetTrustList is called, with an ApplicationId
 * that does not exist: BadNotFound then says nothing about the channel. */
static void none_methods(none_run *n) {
    none_find(n);
    bool manager = gt_directory_kind(n->t) != GT_DIR_PLAIN;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    UA_NodeId app = UA_NODEID_GUID(n->t->ns, UA_Guid_random());
    UA_StatusCode setup = UA_STATUSCODE_BADNOTFOUND, tl = UA_STATUSCODE_BADNOTFOUND;
    if(n->t->allowChanges) {
        none_register(n);
        UA_NodeId id;
        setup = gt_register(n->t, UA_APPLICATIONTYPE_CLIENT, uri, sizeof(uri), &id);
        if(setup == UA_STATUSCODE_GOOD)
            app = id;
    }
    if(manager && setup == UA_STATUSCODE_GOOD)
        none_sign(n, &app, uri);
    else if(manager && n->t->allowChanges)
        ga_note(n->ctx, "StartSigningRequest not called: the administrator's RegisterApplication "
                        "-> %s", UA_StatusCode_name(setup));
    if(manager)
        tl = none_trustlist(n, &app);
    if(setup == UA_STATUSCODE_GOOD)
        gt_unregister(n->t, n->ctx, &app);
    UA_NodeId_clear(&app);

    if(n->open)
        ga_fail(n->ctx, "%s answered on a Session without security; its clause asks for an "
                        "authenticated or encrypted SecureChannel", n->open);
    else if(!n->t->allowChanges && tl == UA_STATUSCODE_BADNOTFOUND)
        ga_not_tested(n->ctx, "None Sessions are accepted; the Methods that need a secure channel "
                              "change the GDS: run with --allow-changes");
    else if(manager && setup != UA_STATUSCODE_GOOD && tl == UA_STATUSCODE_BADNOTFOUND)
        ga_not_tested(n->ctx, "None Sessions are accepted; the administrator's "
                              "RegisterApplication -> %s, so GetTrustList was asked for an "
                              "application that does not exist", UA_StatusCode_name(setup));
    else
        ga_pass(n->ctx, "refused on a Session without security: %s", n->refused);
}

static void t_none_session(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: session -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_Client *c = none_client();
    if(!c) {
        ga_not_tested(ctx, "could not create a client");
        return;
    }
    r = UA_Client_connect(c, t->url);
    if(r == UA_STATUSCODE_GOOD) {
        none_run n = {.ctx = ctx, .t = t, .c = c};
        none_methods(&n);
    } else if(r == UA_STATUSCODE_BADIDENTITYTOKENREJECTED) {
        ga_pass(ctx, "no endpoint offers a session over SecurityPolicy None");
    } else {
        ga_pass(ctx, "session over SecurityPolicy None refused (%s)", UA_StatusCode_name(r));
    }
    gt_drop(c);
}

/* One page of QueryApplications for uri, from *start on; *start becomes the
 * NextRecordId. */
static UA_StatusCode query_page(gds_target *t, const char *uri, UA_UInt32 *start, bool *seen) {
    UA_UInt32 zero = 0;
    UA_String none = UA_STRING_NULL, u = UA_STRING((char *)(uintptr_t)uri);
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], start, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[1], &zero, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[2], &none, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[3], &u, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[4], &zero, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[5], &none, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setArray(&in[6], UA_EMPTY_ARRAY_SENTINEL, 0, &UA_TYPES[UA_TYPES_STRING]);
    size_t outN = 0, n = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = gt_call(t, UA_GDSID_DIRECTORY_QUERYAPPLICATIONS, 7, in, 3, &outN, &out);
    if(r != UA_STATUSCODE_GOOD)
        return r;
    const void *apps = NULL;
    const UA_UInt32 *next = uac_out_scalar(out, outN, 1, &UA_TYPES[UA_TYPES_UINT32]);
    r = gds_arg_array(&out[2], &UA_TYPES[UA_TYPES_APPLICATIONDESCRIPTION], GDS_MAX_QUERY_RECORDS,
                      &apps, &n);
    if(r == UA_STATUSCODE_GOOD && !next)
        r = UA_STATUSCODE_BADTYPEMISMATCH;
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++)
        *seen |= UA_String_equal(&((const UA_ApplicationDescription *)apps)[i].applicationUri, &u);
    if(r == UA_STATUSCODE_GOOD)
        *start = *next;
    gt_free_out(out, outN);
    return r;
}

/* Does the administrator see the application through QueryApplications? Its
 * pages are followed to NextRecordId 0; *ended is false when that never
 * came. */
static UA_StatusCode query_sees(gds_target *t, const char *uri, bool *seen, bool *ended) {
    *seen = *ended = false;
    size_t limit = spec_query_page_limit(t);
    UA_UInt32 start = 0;
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    for(size_t calls = 0; !*seen && !*ended && r == UA_STATUSCODE_GOOD && calls < limit; calls++) {
        UA_UInt32 from = start;
        r = query_page(t, uri, &start, seen);
        *ended = r == UA_STATUSCODE_GOOD && start == 0;
        if(r == UA_STATUSCODE_GOOD && !*ended && start <= from)
            break; /* it would not end */
    }
    return r;
}

/* RegisterApplication needs the DiscoveryAdmin Role or the ApplicationAdmin
 * Privilege (§6.5.6). §6.4 Table 3 lets a GDS take a registration from a
 * user without them and hold it back, so only a record that others can see
 * is a Fail. */
static void t_anonymous_register(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: session -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_Client *c = gt_outsider(t, ctx);
    if(!c)
        return;
    char uri[GDS_MAX_APPLICATION_URI + 1];
    gt_unique_uri(t, uri, sizeof(uri));
    UA_ApplicationRecordDataType rec;
    UA_LocalizedText name;
    UA_String url;
    gt_record(&rec, uri, UA_APPLICATIONTYPE_CLIENT, &name, &url);
    UA_Variant in;
    UA_Variant_setScalar(&in, &rec, gt_record_type());
    size_t outN = 0;
    UA_Variant *out = NULL;
    r = UA_Client_call(c, gt_node(t, UA_GDSID_DIRECTORY),
                       gt_node(t, UA_GDSID_DIRECTORY_REGISTERAPPLICATION), 1, &in, &outN, &out);
    if(r == UA_STATUSCODE_GOOD) {
        bool seen = false, ended = false;
        UA_StatusCode q = query_sees(t, uri, &seen, &ended);
        if(seen)
            ga_fail(ctx, "a Session without the Role or Privilege registered an application, and "
                         "QueryApplications returns it" GT_CERT_RIGHTS);
        else if(q != UA_STATUSCODE_GOOD || !ended)
            ga_warn(ctx, "a Session without the Role or Privilege registered an application, and "
                         "whether others see it is not known: QueryApplications -> %s%s; 12 §6.5.6 "
                         "asks for the Role", UA_StatusCode_name(q),
                    q == UA_STATUSCODE_GOOD ? " without a NextRecordId of 0" : "");
        else
            ga_warn(ctx, "a Session without the Role or Privilege registered an application that "
                         "QueryApplications does not return: 12 §6.4 lets a GDS hold it back "
                         "until it is accepted, §6.5.6 asks for the Role");
        const UA_NodeId *id = uac_out_scalar(out, outN, 0, &UA_TYPES[UA_TYPES_NODEID]);
        if(id)
            gt_unregister(t, ctx, id);
    } else if(r == UA_STATUSCODE_BADUSERACCESSDENIED) {
        ga_pass(ctx, "BadUserAccessDenied");
    } else {
        ga_warn(ctx, "refused with %s; expected BadUserAccessDenied", UA_StatusCode_name(r));
    }
    gt_free_out(out, outN);
    gt_drop(c);
}

const ga_test spec_access_tests[] = {
    {"gds.sec.endpoints", "4 §5.4.4, 7 (security profiles)", "Endpoints offer SignAndEncrypt and no weak modes",
     false, false, t_endpoints},
    {"gds.sec.none_session", "12 §6.5.6, §7.9.3, §7.9.9", "RegisterApplication, StartSigningRequest and GetTrustList are refused without security",
     false, false, t_none_session},
    {"gds.sec.anonymous_register", "12 §6.2, §6.4, §6.5.6", "A user without a Role or Privilege registers no application that others see",
     true, false, t_anonymous_register},
};
const size_t spec_access_count = GDS_ARRAY_SIZE(spec_access_tests);
