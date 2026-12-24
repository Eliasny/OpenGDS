/* OpenGDS spec tests: Role and user management of the GDS (OPC 10000-18
 * §4.3 - §4.5 RoleSet, RoleType methods and RoleMappingRuleChangedAudit-
 * EventType; §5.2 - §5.3 UserManagement), which OPC 10000-12 §6.2 and
 * Annex G.2 use to configure the GDS Roles.
 *
 * The admin user of the target must hold SecurityAdmin. Each test leaves
 * the target as it found it: rules and users it adds carry the run tag
 * and are removed again. The "outsider" is a session with the Auditor's
 * application certificate and no user.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_highlevel.h>
#include <open62541/nodeids_gds.h>

#include <stdio.h>
#include <string.h>

#include "common/limits.h"
#include "gds_audit.h"
#include "spec_tests.h"
#include "common/banned.h"

#define GDS_NS_URI "http://opcfoundation.org/UA/GDS/"
#define URI_LEN (GDS_MAX_APPLICATION_URI + 1)

/* ---- helpers ---- */

static bool absent(UA_StatusCode r) {
    return r == UA_STATUSCODE_BADMETHODINVALID || r == UA_STATUSCODE_BADNOTIMPLEMENTED ||
           r == UA_STATUSCODE_BADNODEIDUNKNOWN || r == UA_STATUSCODE_BADNOTFOUND ||
           r == UA_STATUSCODE_BADNOMATCH;
}

/* Call parent.<name> (a namespace 0 BrowseName) on client c. */
static UA_StatusCode call_named(UA_Client *c, UA_NodeId parent, const char *name, size_t inN,
                                const UA_Variant *in) {
    UA_NodeId m;
    UA_StatusCode r = gt_find(c, parent, 0, name, &m);
    if(r != UA_STATUSCODE_GOOD)
        return r == UA_STATUSCODE_BADNOMATCH ? UA_STATUSCODE_BADMETHODINVALID : r;
    size_t outN = 0;
    UA_Variant *out = NULL;
    r = UA_Client_call(c, parent, m, inN, in, &outN, &out);
    gt_free_out(out, outN);
    UA_NodeId_clear(&m);
    return r;
}

/* Read parent.<name> into *v */
static UA_StatusCode read_named(UA_Client *c, UA_NodeId parent, const char *name, UA_Variant *v) {
    UA_NodeId p;
    UA_Variant_init(v);
    UA_StatusCode r = gt_find(c, parent, 0, name, &p);
    if(r == UA_STATUSCODE_GOOD)
        r = UA_Client_readValueAttribute(c, p, v);
    UA_NodeId_clear(&p);
    return r;
}

static UA_NodeId role(UA_UInt32 id) {
    return UA_NODEID_NUMERIC(0, id);
}

static UA_NodeId user_mgmt(void) {
    return UA_NODEID_NUMERIC(0, UA_NS0ID_USERMANAGEMENT);
}

static UA_StatusCode rule_call(UA_Client *c, UA_NodeId r, const char *method,
                               UA_IdentityCriteriaType type, const char *criteria) {
    UA_IdentityMappingRuleType rule;
    UA_IdentityMappingRuleType_init(&rule);
    rule.criteriaType = type;
    rule.criteria = UA_STRING((char *)(uintptr_t)criteria);
    UA_Variant in;
    UA_Variant_setScalar(&in, &rule, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
    return call_named(c, r, method, 1, &in);
}

static UA_StatusCode str_call(UA_Client *c, UA_NodeId obj, const char *method, const char *v) {
    UA_String s = UA_STRING((char *)(uintptr_t)v);
    UA_Variant in;
    UA_Variant_setScalar(&in, &s, &UA_TYPES[UA_TYPES_STRING]);
    return call_named(c, obj, method, 1, &in);
}

static UA_StatusCode add_user(UA_Client *c, const char *name, const char *pw) {
    UA_String n = UA_STRING((char *)(uintptr_t)name), p = UA_STRING((char *)(uintptr_t)pw),
              d = UA_STRING("OpenGDS Auditor test user");
    UA_UInt32 cfg = 0;
    UA_Variant in[4];
    UA_Variant_setScalar(&in[0], &n, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &p, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[2], &cfg, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[3], &d, &UA_TYPES[UA_TYPES_STRING]);
    return call_named(c, user_mgmt(), "AddUser", 4, in);
}

static UA_StatusCode disable_user(UA_Client *c, const char *name) {
    UA_String n = UA_STRING((char *)(uintptr_t)name), empty = UA_STRING_NULL;
    UA_Boolean no = false, yes = true;
    UA_UInt32 cfg = 0x2; /* Disabled, §5.2.3 */
    UA_Variant in[7];
    UA_Variant_setScalar(&in[0], &n, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &no, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_Variant_setScalar(&in[2], &empty, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[3], &yes, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_Variant_setScalar(&in[4], &cfg, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Variant_setScalar(&in[5], &no, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_Variant_setScalar(&in[6], &empty, &UA_TYPES[UA_TYPES_STRING]);
    return call_named(c, user_mgmt(), "ModifyUser", 7, in);
}

static UA_StatusCode change_password(UA_Client *c, const char *oldPw, const char *newPw) {
    UA_String o = UA_STRING((char *)(uintptr_t)oldPw), n = UA_STRING((char *)(uintptr_t)newPw);
    UA_Variant in[2];
    UA_Variant_setScalar(&in[0], &o, &UA_TYPES[UA_TYPES_STRING]);
    UA_Variant_setScalar(&in[1], &n, &UA_TYPES[UA_TYPES_STRING]);
    return call_named(c, user_mgmt(), "ChangePassword", 2, in);
}

/* A run-unique user name and a password of 24 characters */
static void make_user(gds_target *t, const char *what, char *name, size_t nl, char *pw,
                      size_t pl) {
    (void)snprintf(name, nl, "auditor-%s-%s-%u", what, t->runTag, ++t->seq);
    (void)snprintf(pw, pl, "Pw-%s-Aa1!", t->runTag);
}

static UA_Client *user_session(gds_target *t, const char *name, const char *pw,
                               UA_StatusCode *r) {
    UA_Client *c = gt_new_client(t);
    if(!c) {
        *r = UA_STATUSCODE_BADOUTOFMEMORY;
        return NULL;
    }
    *r = UA_Client_connectUsername(c, t->url, name, pw);
    if(*r != UA_STATUSCODE_GOOD) {
        UA_Client_delete(c);
        return NULL;
    }
    return c;
}

/* A GDS may limit sign-ins after wrong passwords (OPC 10000-4 §7.40.2.1),
 * and these tests send some. So a refusal is judged by controls, sign-ins as
 * --user, which is known to work: one just before and two just after. When all
 * three work, what the GDS answered in between is not the limit. Two after,
 * because a limit that lets one sign-in through per interval can refuse the
 * step unseen and let the next control through when the interval ends in
 * between; it then refuses the control after that one. A sign-in that works
 * needs no control. */
#define SIGNIN_LIMIT "the GDS may be limiting sign-ins from the Auditor's certificate after " \
                     "wrong passwords; trust or register it there, and leave five minutes " \
                     "between runs"
/* a lock-out may end by itself between the step and the controls when they
 * take longer */
#define SIGNIN_SECONDS 30.0

/* Which controls were refused, NULL for none; r gets the first answer. next
 * is not made, and left Good, when after was refused. */
static const char *refused_control(spec_control before, spec_control after, spec_control next,
                                   UA_StatusCode *r) {
    bool first = before.status != UA_STATUSCODE_GOOD, second = after.status != UA_STATUSCODE_GOOD,
         third = next.status != UA_STATUSCODE_GOOD;
    if(!first && !second && !third)
        return NULL;
    *r = first ? before.status : second ? after.status : next.status;
    if(second)
        return first ? "before and after it" : "after it";
    if(third)
        return first ? "before it and the second one after it" : "second after it";
    return "before it";
}

ga_verdict spec_p18_signin(spec_control before, UA_StatusCode step, spec_control after,
                           spec_control next, double seconds, bool expectRefused, char *why,
                           size_t whyLen) {
    const char *got = UA_StatusCode_name(step);
    why[0] = '\0';
    if(step == UA_STATUSCODE_GOOD) { /* no limit lets a sign-in through */
        if(!expectRefused)
            return GA_PASS;
        (void)snprintf(why, whyLen, "succeeded; it had to be refused");
        return GA_FAIL;
    }
    if(!before.have || !after.have) {
        (void)snprintf(why, whyLen, "-> %s; without --user there is no control sign-in, so a "
                                    "sign-in limit cannot be ruled out", got);
        return GA_NOT_TESTED;
    }
    UA_StatusCode r = UA_STATUSCODE_GOOD;
    const char *which = refused_control(before, after, next, &r);
    if(which) {
        (void)snprintf(why, whyLen, "-> %s, and the control (a sign-in as --user) %s was "
                                    "refused (%s): " SIGNIN_LIMIT,
                       got, which, UA_StatusCode_name(r));
        return GA_NOT_TESTED;
    }
    if(seconds > SIGNIN_SECONDS) {
        (void)snprintf(why, whyLen, "-> %s, but it and its control sign-ins took %.1f s, "
                                    "too long to rule out a sign-in limit", got, seconds);
        return GA_NOT_TESTED;
    }
    if(expectRefused)
        return GA_PASS;
    (void)snprintf(why, whyLen, "-> %s, and a sign-in as --user worked just before it and "
                                "twice just after it", got);
    return GA_FAIL;
}

static spec_control control(gds_target *t) {
    spec_control k = {t->user != NULL, UA_STATUSCODE_GOOD};
    if(k.have)
        gt_drop(user_session(t, t->user, t->password, &k.status));
    return k;
}

typedef struct {
    UA_DateTime start;
    spec_control before;
} bracket;

static bracket bracket_begin(gds_target *t) {
    bracket b;
    b.start = UA_DateTime_nowMonotonic();
    b.before = control(t);
    return b;
}

/* The controls after a refused step, then the verdict on the step: true to go
 * on, else the test has its verdict */
static bool bracket_end(ga_ctx *ctx, gds_target *t, const bracket *b, UA_StatusCode step,
                        bool expectRefused, const char *what) {
    spec_control after = {false, UA_STATUSCODE_GOOD}, next = after;
    if(step != UA_STATUSCODE_GOOD) {
        after = control(t);
        if(after.status == UA_STATUSCODE_GOOD)
            next = control(t);
    }
    double s = (double)(UA_DateTime_nowMonotonic() - b->start) / (double)UA_DATETIME_SEC;
    char why[400];
    ga_verdict v =
        spec_p18_signin(b->before, step, after, next, s, expectRefused, why, sizeof(why));
    if(v == GA_FAIL)
        ga_fail(ctx, "%s %s", what, why);
    else if(v != GA_PASS)
        ga_not_tested(ctx, "%s %s", what, why);
    return v == GA_PASS;
}

/* A judged sign-in as name. session (may be NULL) gets the Session when the
 * test goes on with one, status (may be NULL) the answer. */
static bool judged_signin(ga_ctx *ctx, gds_target *t, const char *name, const char *pw,
                          bool expectRefused, const char *what, UA_Client **session,
                          UA_StatusCode *status) {
    bracket b = bracket_begin(t);
    UA_StatusCode r;
    UA_Client *c = user_session(t, name, pw, &r);
    bool ok = bracket_end(ctx, t, &b, r, expectRefused, what);
    if(status)
        *status = r;
    if(session && ok)
        *session = c;
    else
        gt_drop(c);
    return ok;
}

static bool admin(ga_ctx *ctx, gds_target *t) {
    UA_StatusCode r = gt_session(t);
    if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: admin session -> %s", UA_StatusCode_name(r));
    return r == UA_STATUSCODE_GOOD;
}

/* Does the array of IdentityMappingRuleType in v hold (type, criteria)? */
static bool has_rule(const UA_Variant *v, UA_IdentityCriteriaType type, const char *criteria) {
    if(v->type != &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE])
        return false;
    const UA_IdentityMappingRuleType *r = v->data;
    UA_String c = UA_STRING((char *)(uintptr_t)criteria);
    for(size_t i = 0; i < v->arrayLength; i++)
        if(r[i].criteriaType == type && UA_String_equal(&r[i].criteria, &c))
            return true;
    return false;
}

static bool has_user(const UA_Variant *v, const char *name) {
    if(v->type != &UA_TYPES[UA_TYPES_USERMANAGEMENTDATATYPE])
        return false;
    const UA_UserManagementDataType *u = v->data;
    UA_String n = UA_STRING((char *)(uintptr_t)name);
    for(size_t i = 0; i < v->arrayLength; i++)
        if(UA_String_equal(&u[i].userName, &n))
            return true;
    return false;
}

/* Verdict for a call that must be refused with `want` */
static void refused(ga_ctx *ctx, UA_StatusCode r, UA_StatusCode want, const char *what) {
    if(r == want)
        ga_pass(ctx, "%s -> %s", what, UA_StatusCode_name(r));
    else if(r == UA_STATUSCODE_GOOD)
        ga_fail(ctx, "%s succeeded; expected %s", what, UA_StatusCode_name(want));
    else
        ga_warn(ctx, "%s refused with %s; the spec names %s", what, UA_StatusCode_name(r),
                UA_StatusCode_name(want));
}

/* ---- RoleType (§4.4) ---- */

/* §4.4.1: Identities is Mandatory and readable by administrators only */
static void t_identities_read(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    UA_Variant v;
    UA_StatusCode r = read_named(t->client, role(UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN),
                                 "Identities", &v);
    bool typed = r == UA_STATUSCODE_GOOD &&
                 (v.type == &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE] ||
                  (v.type == NULL && v.arrayLength == 0)) &&
                 !UA_Variant_isScalar(&v);
    UA_Variant_clear(&v);
    if(r != UA_STATUSCODE_GOOD) {
        if(!gt_denied(ctx, r, "reading SecurityAdmin.Identities", GT_SECURITY_ADMIN))
            ga_fail(ctx, "SecurityAdmin.Identities cannot be read by the admin: %s",
                    UA_StatusCode_name(r));
        return;
    }
    UA_Client *out = gt_anon_session(t, &r);
    UA_StatusCode ro = UA_STATUSCODE_BADUSERACCESSDENIED;
    if(out) {
        ro = read_named(out, role(UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN), "Identities", &v);
        UA_Variant_clear(&v);
        gt_drop(out);
    }
    if(!typed)
        ga_fail(ctx, "SecurityAdmin.Identities is not an IdentityMappingRuleType array");
    else if(ro == UA_STATUSCODE_GOOD)
        ga_fail(ctx, "a session without a Role can read SecurityAdmin.Identities");
    else
        ga_pass(ctx, "Identities is an IdentityMappingRuleType array; the outsider gets %s",
                UA_StatusCode_name(ro));
}

/* §4.4.5, §4.4.6: add, see, re-add, remove, re-remove a UserName rule */
static void t_add_remove_identity(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64];
    make_user(t, "rule", name, sizeof(name), pw, sizeof(pw));
    UA_NodeId obs = role(UA_NS0ID_WELLKNOWNROLE_OBSERVER);
    UA_StatusCode r = rule_call(t->client, obs, "AddIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    if(absent(r)) {
        ga_not_supported(ctx, "Observer has no AddIdentity (%s)", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        if(!gt_denied(ctx, r, "AddIdentity", GT_SECURITY_ADMIN))
            ga_fail(ctx, "AddIdentity UserName -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_Variant v;
    UA_StatusCode rr = read_named(t->client, obs, "Identities", &v);
    bool listed = rr == UA_STATUSCODE_GOOD && has_rule(&v, UA_IDENTITYCRITERIATYPE_USERNAME, name);
    UA_Variant_clear(&v);
    UA_StatusCode again = rule_call(t->client, obs, "AddIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    UA_StatusCode rm = rule_call(t->client, obs, "RemoveIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    UA_StatusCode rm2 = rule_call(t->client, obs, "RemoveIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    if(!listed)
        ga_fail(ctx, "the added rule is not in Identities");
    else if(rm != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "RemoveIdentity -> %s", UA_StatusCode_name(rm));
    else if(again != UA_STATUSCODE_BADALREADYEXISTS)
        ga_warn(ctx, "adding the same rule again -> %s; the spec names Bad_AlreadyExists",
                UA_StatusCode_name(again));
    else if(rm2 != UA_STATUSCODE_BADNOTFOUND)
        ga_warn(ctx, "removing it again -> %s; the spec names Bad_NotFound",
                UA_StatusCode_name(rm2));
    else
        ga_pass(ctx, "rule added, listed, Bad_AlreadyExists, removed, Bad_NotFound");
}

/* §4.4.5: only administrators over an encrypted channel */
static void t_identity_needs_admin(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_StatusCode r;
    UA_Client *out = gt_anon_session(t, &r);
    if(!out) {
        ga_pass(ctx, "a session without a user is refused (%s)", UA_StatusCode_name(r));
        return;
    }
    char name[96], pw[64];
    make_user(t, "outsider", name, sizeof(name), pw, sizeof(pw));
    r = rule_call(out, role(UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN), "AddIdentity",
                  UA_IDENTITYCRITERIATYPE_USERNAME, name);
    gt_drop(out);
    if(absent(r))
        ga_not_supported(ctx, "SecurityAdmin has no AddIdentity (%s)", UA_StatusCode_name(r));
    else
        refused(ctx, r, UA_STATUSCODE_BADUSERACCESSDENIED, "AddIdentity on SecurityAdmin by the outsider");
    if(r == UA_STATUSCODE_GOOD && gt_session(t) == UA_STATUSCODE_GOOD)
        (void)rule_call(t->client, role(UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN), "RemoveIdentity",
                        UA_IDENTITYCRITERIATYPE_USERNAME, name);
}

/* §4.4.1: a Server should refuse an Anonymous rule on an administrator Role */
static void t_anonymous_admin(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    UA_NodeId sa = role(UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    UA_StatusCode r = rule_call(t->client, sa, "AddIdentity", UA_IDENTITYCRITERIATYPE_ANONYMOUS, "");
    if(absent(r)) {
        ga_not_supported(ctx, "SecurityAdmin has no AddIdentity (%s)", UA_StatusCode_name(r));
        return;
    }
    if(r == UA_STATUSCODE_GOOD) {
        (void)rule_call(t->client, sa, "RemoveIdentity", UA_IDENTITYCRITERIATYPE_ANONYMOUS, "");
        ga_warn(ctx, "an Anonymous rule was added to SecurityAdmin (removed again); "
                     "the spec says a Server should refuse it");
        return;
    }
    refused(ctx, r, UA_STATUSCODE_BADREQUESTNOTALLOWED, "Anonymous rule on SecurityAdmin");
}

/* §4.3: the Anonymous and AuthenticatedUser Roles do not change */
static void t_fixed_roles(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64];
    make_user(t, "fixed", name, sizeof(name), pw, sizeof(pw));
    UA_NodeId anon = role(UA_NS0ID_WELLKNOWNROLE_ANONYMOUS);
    UA_StatusCode r = rule_call(t->client, anon, "AddIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    if(absent(r)) {
        ga_pass(ctx, "the Anonymous Role offers no AddIdentity");
        return;
    }
    if(r == UA_STATUSCODE_GOOD)
        (void)rule_call(t->client, anon, "RemoveIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    refused(ctx, r, UA_STATUSCODE_BADREQUESTNOTALLOWED, "AddIdentity on the Anonymous Role");
}

/* §4.4.7 - §4.4.10: one call pair on Observer */
static void pair(ga_ctx *ctx, gds_target *t, const char *add, const char *remove,
                 const UA_Variant *in) {
    if(!admin(ctx, t))
        return;
    UA_NodeId obs = role(UA_NS0ID_WELLKNOWNROLE_OBSERVER);
    UA_StatusCode r = call_named(t->client, obs, add, 1, in);
    if(absent(r)) {
        ga_not_supported(ctx, "Observer has no %s (%s)", add, UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        if(!gt_denied(ctx, r, add, GT_SECURITY_ADMIN))
            ga_fail(ctx, "%s -> %s", add, UA_StatusCode_name(r));
        return;
    }
    UA_StatusCode again = call_named(t->client, obs, add, 1, in);
    UA_StatusCode rm = call_named(t->client, obs, remove, 1, in);
    UA_StatusCode rm2 = call_named(t->client, obs, remove, 1, in);
    if(rm != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "%s -> %s", remove, UA_StatusCode_name(rm));
    else if(again != UA_STATUSCODE_BADALREADYEXISTS || rm2 != UA_STATUSCODE_BADNOTFOUND)
        ga_warn(ctx, "repeated %s -> %s, repeated %s -> %s; the spec names Bad_AlreadyExists "
                     "and Bad_NotFound", add, UA_StatusCode_name(again), remove,
                UA_StatusCode_name(rm2));
    else
        ga_pass(ctx, "%s and %s, with Bad_AlreadyExists and Bad_NotFound on repeats", add, remove);
}

static void t_add_remove_application(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    char uri[URI_LEN];
    gt_unique_uri(t, uri, sizeof(uri));
    UA_String s = UA_STRING(uri);
    UA_Variant in;
    UA_Variant_setScalar(&in, &s, &UA_TYPES[UA_TYPES_STRING]);
    pair(ctx, t, "AddApplication", "RemoveApplication", &in);
}

static void t_add_remove_endpoint(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    char url[160];
    (void)snprintf(url, sizeof(url), "opc.tcp://auditor-%s.invalid:4840", t->runTag);
    UA_EndpointType e;
    UA_EndpointType_init(&e);
    e.endpointUrl = UA_STRING(url);
    e.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_Variant in;
    UA_Variant_setScalar(&in, &e, &UA_TYPES[UA_TYPES_ENDPOINTTYPE]);
    pair(ctx, t, "AddEndpoint", "RemoveEndpoint", &in);
}

/* §4.5: one RoleMappingRuleChangedAuditEventType per rule change */
static void t_audit_rule_changed(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    bool on;
    if(!gev_auditing(ctx, t, &on))
        return;
    gev_watch w;
    UA_StatusCode r = gev_start(
        t, UA_NODEID_NUMERIC(0, UA_NS0ID_ROLEMAPPINGRULECHANGEDAUDITEVENTTYPE), NULL, &w);
    if(r != UA_STATUSCODE_GOOD) {
        gev_refused(ctx, on, r);
        return;
    }
    char name[96], pw[64];
    make_user(t, "audit", name, sizeof(name), pw, sizeof(pw));
    UA_NodeId obs = role(UA_NS0ID_WELLKNOWNROLE_OBSERVER);
    r = rule_call(t->client, obs, "AddIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    UA_StatusCode rm = r == UA_STATUSCODE_GOOD
                           ? rule_call(t->client, obs, "RemoveIdentity",
                                       UA_IDENTITYCRITERIATYPE_USERNAME, name)
                           : r;
    if(rm == UA_STATUSCODE_GOOD)
        gev_wait(t, &w, 2);
    gev_end(t, &w);
    if(absent(r))
        ga_not_supported(ctx, "Observer has no AddIdentity (%s)", UA_StatusCode_name(r));
    else if(rm != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: AddIdentity -> %s, RemoveIdentity -> %s",
                      UA_StatusCode_name(r), UA_StatusCode_name(rm));
    else if(gev_silent(ctx, t, on, w.sink.hits))
        (void)0; /* decided */
    else if(w.sink.hits < 2)
        ga_fail(ctx, "%zu RoleMappingRuleChanged event(s) for an add and a remove, expected 2",
                w.sink.hits);
    else
        ga_pass(ctx, "one RoleMappingRuleChangedAuditEvent per rule change");
}

/* ---- UserManagement (§5.2) ---- */

/* §5.2.5, §5.2.7 with the Users Property */
static void t_add_remove_user(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64];
    make_user(t, "user", name, sizeof(name), pw, sizeof(pw));
    UA_StatusCode r = add_user(t->client, name, pw);
    if(absent(r)) {
        ga_not_supported(ctx, "no UserManagement AddUser (%s)", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        if(!gt_denied(ctx, r, "AddUser", GT_SECURITY_ADMIN))
            ga_fail(ctx, "AddUser -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_Variant v;
    UA_StatusCode rr = read_named(t->client, user_mgmt(), "Users", &v);
    bool listed = rr == UA_STATUSCODE_GOOD && has_user(&v, name);
    UA_Variant_clear(&v);
    UA_StatusCode again = add_user(t->client, name, pw);
    UA_StatusCode rm = str_call(t->client, user_mgmt(), "RemoveUser", name);
    UA_StatusCode rm2 = str_call(t->client, user_mgmt(), "RemoveUser", name);
    if(!listed)
        ga_fail(ctx, "the new user is not in Users (%s)", UA_StatusCode_name(rr));
    else if(rm != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "RemoveUser -> %s", UA_StatusCode_name(rm));
    else if(again != UA_STATUSCODE_BADALREADYEXISTS || rm2 != UA_STATUSCODE_BADNOTFOUND)
        ga_warn(ctx, "repeated AddUser -> %s, repeated RemoveUser -> %s; the spec names "
                     "Bad_AlreadyExists and Bad_NotFound", UA_StatusCode_name(again),
                UA_StatusCode_name(rm2));
    else
        ga_pass(ctx, "user added, listed in Users, removed; repeats refused as specified");
}

/* §5.2.5 Bad_OutOfRange, against PasswordLength */
static void t_short_password(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    UA_Variant v;
    UA_StatusCode r = read_named(t->client, user_mgmt(), "PasswordLength", &v);
    double low = 0;
    if(r == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_RANGE]))
        low = ((UA_Range *)v.data)->low;
    UA_Variant_clear(&v);
    if(absent(r)) {
        ga_not_supported(ctx, "no UserManagement (%s)", UA_StatusCode_name(r));
        return;
    }
    if(low < 2) {
        ga_not_tested(ctx, "PasswordLength low is %.0f: no password is too short", low);
        return;
    }
    char name[96], pw[64];
    make_user(t, "short", name, sizeof(name), pw, sizeof(pw));
    r = add_user(t->client, name, "x");
    if(r == UA_STATUSCODE_GOOD)
        (void)str_call(t->client, user_mgmt(), "RemoveUser", name);
    refused(ctx, r, UA_STATUSCODE_BADOUTOFRANGE, "AddUser with a 1-character password");
}

/* §5.2.1: Users and AddUser for administrators only */
static void t_user_mgmt_needs_admin(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    UA_StatusCode r;
    UA_Client *out = gt_anon_session(t, &r);
    if(!out) {
        ga_pass(ctx, "a session without a user is refused (%s)", UA_StatusCode_name(r));
        return;
    }
    char name[96], pw[64];
    make_user(t, "intruder", name, sizeof(name), pw, sizeof(pw));
    UA_Variant v;
    UA_StatusCode rr = read_named(out, user_mgmt(), "Users", &v);
    bool leaked = rr == UA_STATUSCODE_GOOD && v.arrayLength > 0;
    UA_Variant_clear(&v);
    r = add_user(out, name, pw);
    gt_drop(out);
    if(absent(r) && absent(rr)) {
        ga_not_supported(ctx, "no UserManagement (%s)", UA_StatusCode_name(r));
        return;
    }
    if(r == UA_STATUSCODE_GOOD && gt_session(t) == UA_STATUSCODE_GOOD)
        (void)str_call(t->client, user_mgmt(), "RemoveUser", name);
    if(leaked)
        ga_fail(ctx, "the outsider can read Users");
    else
        refused(ctx, r, UA_STATUSCODE_BADUSERACCESSDENIED, "AddUser by the outsider");
}

/* §4.4.3 UserName rule + §5.2: a managed user gets the Role its rule names */
static void t_user_rule_grants_role(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64];
    make_user(t, "da", name, sizeof(name), pw, sizeof(pw));
    UA_StatusCode r = add_user(t->client, name, pw);
    if(absent(r)) {
        ga_not_supported(ctx, "no UserManagement AddUser (%s)", UA_StatusCode_name(r));
        return;
    }
    UA_NodeId da = UA_NODEID_NUMERIC(t->ns, UA_GDSID_WELLKNOWNROLE_DISCOVERYADMIN);
    UA_StatusCode ra = r == UA_STATUSCODE_GOOD
                           ? rule_call(t->client, da, "AddIdentity",
                                       UA_IDENTITYCRITERIATYPE_USERNAME, name)
                           : r;
    UA_StatusCode reg = UA_STATUSCODE_BADINTERNALERROR;
    bool signedIn = false;
    if(r == UA_STATUSCODE_GOOD && ra == UA_STATUSCODE_GOOD) {
        UA_Client *c = NULL;
        signedIn = judged_signin(ctx, t, name, pw, false, "the user's session", &c, NULL);
        if(c) {
            char uri[URI_LEN];
            gt_unique_uri(t, uri, sizeof(uri));
            UA_ApplicationRecordDataType rec;
            UA_LocalizedText ln;
            UA_String url;
            gt_record(&rec, uri, UA_APPLICATIONTYPE_CLIENT, &ln, &url);
            UA_Variant in;
            UA_Variant_setScalar(&in, &rec, gt_record_type());
            size_t outN = 0;
            UA_Variant *out = NULL;
            reg = UA_Client_call(c, UA_NODEID_NUMERIC(t->ns, UA_GDSID_DIRECTORY),
                                 UA_NODEID_NUMERIC(t->ns, UA_GDSID_DIRECTORY_REGISTERAPPLICATION),
                                 1, &in, &outN, &out);
            if(reg == UA_STATUSCODE_GOOD && outN == 1) {
                UA_Variant_setScalar(&in, out[0].data, &UA_TYPES[UA_TYPES_NODEID]);
                size_t n2 = 0;
                UA_Variant *o2 = NULL;
                (void)UA_Client_call(c, UA_NODEID_NUMERIC(t->ns, UA_GDSID_DIRECTORY),
                                     UA_NODEID_NUMERIC(t->ns, UA_GDSID_DIRECTORY_UNREGISTERAPPLICATION),
                                     1, &in, &n2, &o2);
                gt_free_out(o2, n2);
            }
            gt_free_out(out, outN);
            gt_drop(c);
        }
    }
    if(ra == UA_STATUSCODE_GOOD)
        (void)rule_call(t->client, da, "RemoveIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
    if(r == UA_STATUSCODE_GOOD)
        (void)str_call(t->client, user_mgmt(), "RemoveUser", name);
    if(r != UA_STATUSCODE_GOOD || ra != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: AddUser -> %s, AddIdentity on DiscoveryAdmin -> %s",
                      UA_StatusCode_name(r), UA_StatusCode_name(ra));
    else if(signedIn && reg == UA_STATUSCODE_GOOD)
        ga_pass(ctx, "the user mapped to DiscoveryAdmin registered an application");
    else if(signedIn)
        ga_fail(ctx, "the user mapped to DiscoveryAdmin could not register: %s",
                UA_StatusCode_name(reg));
}

/* §5.2.8: ChangePassword for the session's own user */
static void t_change_password(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64], pw2[80];
    make_user(t, "cp", name, sizeof(name), pw, sizeof(pw));
    (void)snprintf(pw2, sizeof(pw2), "%s-new", pw);
    UA_StatusCode r = add_user(t->client, name, pw);
    if(absent(r)) {
        ga_not_supported(ctx, "no UserManagement AddUser (%s)", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: AddUser -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_StatusCode wrong = UA_STATUSCODE_GOOD;
    UA_Client *c = NULL;
    bool ok = judged_signin(ctx, t, name, pw, false, "the new user's session", &c, NULL);
    if(c) {
        wrong = change_password(c, pw2, pw2);
        bracket b = bracket_begin(t);
        UA_StatusCode ch = change_password(c, pw, pw2);
        ok = bracket_end(ctx, t, &b, ch, false, "ChangePassword with the right old password");
        gt_drop(c);
    }
    /* the right one first: the refusal of the old one is a wrong password */
    ok = ok && judged_signin(ctx, t, name, pw2, false, "after ChangePassword the new password",
                             NULL, NULL);
    ok = ok && judged_signin(ctx, t, name, pw, true, "after ChangePassword the old password",
                             NULL, NULL);
    if(gt_session(t) == UA_STATUSCODE_GOOD)
        (void)str_call(t->client, user_mgmt(), "RemoveUser", name);
    if(!ok)
        return;
    if(wrong != UA_STATUSCODE_BADIDENTITYTOKENINVALID)
        ga_warn(ctx, "a wrong old password -> %s; the spec names Bad_IdentityTokenInvalid",
                UA_StatusCode_name(wrong));
    else
        ga_pass(ctx, "password changed; the old one is refused, the new one accepted");
}

/* §5.2.3, §5.2.6: a disabled user cannot sign in */
static void t_disable_user(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64];
    make_user(t, "off", name, sizeof(name), pw, sizeof(pw));
    UA_StatusCode r = add_user(t->client, name, pw);
    if(absent(r)) {
        ga_not_supported(ctx, "no UserManagement AddUser (%s)", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: AddUser -> %s", UA_StatusCode_name(r));
        return;
    }
    UA_StatusCode d = disable_user(t->client, name), login = UA_STATUSCODE_GOOD;
    bool refusedAsDisabled = false;
    if(d == UA_STATUSCODE_GOOD)
        refusedAsDisabled = judged_signin(ctx, t, name, pw, true, "the disabled user's session",
                                          NULL, &login);
    (void)str_call(t->client, user_mgmt(), "RemoveUser", name);
    if(d == UA_STATUSCODE_BADNOTSUPPORTED)
        ga_not_supported(ctx, "ModifyUser Disabled -> Bad_NotSupported");
    else if(d != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "ModifyUser Disabled -> %s", UA_StatusCode_name(d));
    else if(refusedAsDisabled)
        ga_pass(ctx, "the disabled user is refused (%s), between sign-ins as --user that "
                     "worked", UA_StatusCode_name(login));
}

/* §5.2.7: RemoveUser of the caller's own user */
static void t_remove_self(ga_ctx *ctx, void *p) {
    gds_target *t = p;
    if(!admin(ctx, t))
        return;
    char name[96], pw[64];
    make_user(t, "self", name, sizeof(name), pw, sizeof(pw));
    UA_StatusCode r = add_user(t->client, name, pw);
    if(absent(r)) {
        ga_not_supported(ctx, "no UserManagement AddUser (%s)", UA_StatusCode_name(r));
        return;
    }
    UA_NodeId sa = role(UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN);
    UA_StatusCode ra = r == UA_STATUSCODE_GOOD
                           ? rule_call(t->client, sa, "AddIdentity",
                                       UA_IDENTITYCRITERIATYPE_USERNAME, name)
                           : r;
    UA_StatusCode self = UA_STATUSCODE_GOOD;
    bool signedIn = false;
    if(ra == UA_STATUSCODE_GOOD) {
        UA_Client *c = NULL;
        signedIn = judged_signin(ctx, t, name, pw, false, "the user's session", &c, NULL);
        if(c)
            self = str_call(c, user_mgmt(), "RemoveUser", name);
        gt_drop(c);
    }
    if(gt_session(t) == UA_STATUSCODE_GOOD) {
        if(ra == UA_STATUSCODE_GOOD)
            (void)rule_call(t->client, sa, "RemoveIdentity", UA_IDENTITYCRITERIATYPE_USERNAME, name);
        (void)str_call(t->client, user_mgmt(), "RemoveUser", name);
    }
    if(r != UA_STATUSCODE_GOOD || ra != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: AddUser -> %s, AddIdentity -> %s", UA_StatusCode_name(r),
                      UA_StatusCode_name(ra));
    else if(signedIn)
        refused(ctx, self, UA_STATUSCODE_BADINVALIDSELFREFERENCE, "RemoveUser of the caller");
}

const ga_test spec_part18_tests[] = {
    {"gds.p18.identities_read", "18 §4.4.1", "Identities is readable by administrators only",
     true, false, t_identities_read},
    {"gds.p18.add_remove_identity", "18 §4.4.5, §4.4.6", "AddIdentity and RemoveIdentity of a UserName rule",
     true, false, t_add_remove_identity},
    {"gds.p18.identity_needs_admin", "18 §4.4.5", "AddIdentity needs an administrator",
     true, false, t_identity_needs_admin},
    {"gds.p18.anonymous_admin", "18 §4.4.1", "No Anonymous rule on an administrator Role",
     true, false, t_anonymous_admin},
    {"gds.p18.fixed_roles", "18 §4.3", "The Anonymous Role cannot be changed",
     true, false, t_fixed_roles},
    {"gds.p18.add_remove_application", "18 §4.4.7, §4.4.8", "AddApplication and RemoveApplication",
     true, false, t_add_remove_application},
    {"gds.p18.add_remove_endpoint", "18 §4.4.9, §4.4.10", "AddEndpoint and RemoveEndpoint",
     true, false, t_add_remove_endpoint},
    {"gds.p18.audit_rule_changed", "18 §4.5", "A RoleMappingRuleChangedAuditEvent per rule change",
     true, false, t_audit_rule_changed},
    {"gds.p18.add_remove_user", "18 §5.2.5, §5.2.7", "AddUser and RemoveUser with the Users Property",
     true, false, t_add_remove_user},
    {"gds.p18.short_password", "18 §5.2.1, §5.2.5", "AddUser refuses a password below PasswordLength",
     true, false, t_short_password},
    {"gds.p18.user_mgmt_needs_admin", "18 §5.2.1, §5.2.5", "Users and AddUser need an administrator",
     true, false, t_user_mgmt_needs_admin},
    {"gds.p18.user_rule_grants_role", "18 §4.4.1, §4.4.3; 12 §6.2", "A UserName rule grants its Role to a managed user",
     true, false, t_user_rule_grants_role},
    {"gds.p18.change_password", "18 §5.2.8", "ChangePassword by the user itself",
     true, false, t_change_password},
    {"gds.p18.disable_user", "18 §5.2.3, §5.2.6", "A disabled user cannot open a session",
     true, false, t_disable_user},
    {"gds.p18.remove_self", "18 §5.2.7", "RemoveUser of the caller is Bad_InvalidSelfReference",
     true, false, t_remove_self},
};
const size_t spec_part18_count = GDS_ARRAY_SIZE(spec_part18_tests);
