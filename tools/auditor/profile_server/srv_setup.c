/* OpenGDS Auditor server profile: push setup (srv_setup.c).
 * ConformanceUnit: Push Model for Global Certificate and TrustList Management.
 * Catalogue: docs/auditor/server-profile.md, "Push setup".
 *
 * The target must be in its application setup state (12 Annex G.2), so
 * these tests run only when selected with --only SRV-SET; --setup-cmd (or
 * the operator at a terminal) resets the target first (st_setup_hook).
 * SPDX-License-Identifier: MPL-2.0 */
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <open62541/client_highlevel.h>

#include <openssl/err.h>
#include <openssl/evp.h>

#include "srv_target.h"
#include "srv_tests.h"
#include "x509util.h"
#include "common/banned.h"

#define IAS UA_NS0ID_SERVERCONFIGURATION_INAPPLICATIONSETUP
#define SETUP_PREFIX "SRV-SET"
/* how long the drop of the session is waited for after the notice */
#define SHUTDOWN_WAIT_SEC 10
#define SECADMIN UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN
#define PEER_UNKNOWN_URI "urn:opengds:auditor:peer-unknown"

static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static bool absent(UA_StatusCode r) {
    return r == UA_STATUSCODE_BADNODEIDUNKNOWN || r == UA_STATUSCODE_BADMETHODINVALID ||
           r == UA_STATUSCODE_BADATTRIBUTEIDINVALID || r == UA_STATUSCODE_BADNOTIMPLEMENTED ||
           r == UA_STATUSCODE_BADNOTSUPPORTED;
}

/* Selected with --only SRV-SET..., and the target reset by the hook. A
 * test that opens sessions (session) also needs a secure endpoint that
 * presents a certificate: without one the client stack would build a
 * SecureChannel on an empty certificate (SRV-SET-02 reports it). */
static bool selected(ga_ctx *ctx, srv_target *t, bool session) {
    if(!t->only || strncmp(t->only, SETUP_PREFIX, strlen(SETUP_PREFIX)) != 0) {
        ga_not_tested(ctx, "runs only with --only " SETUP_PREFIX
                           ": the target must be in application setup first");
        return false;
    }
    UA_StatusCode r = st_setup_hook(t, ctx);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "--setup-cmd failed or the target did not come back within %ld s (%s)",
                      t->settleSec, UA_StatusCode_name(r));
        return false;
    }
    if(!session)
        return true;
    gds_buf presented = {0};
    r = st_presented(t, &presented);
    gds_buf_free(&presented);
    if(r == UA_STATUSCODE_BADNOTFOUND) {
        ga_not_tested(ctx, "no secure endpoint presents a certificate, so no secure session "
                           "(SRV-SET-02 checks it)");
        return false;
    }
    return true;
}

/* ServerStatus.State: an Enumeration, Int32 on the wire */
static UA_StatusCode read_state(UA_Client *c, UA_ServerState *out);

static UA_StatusCode read_scalar(UA_Client *c, UA_UInt32 id, const UA_DataType *type, void *out) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r = st_seen(c, UA_Client_readValueAttribute(c, UA_NODEID_NUMERIC(0, id), &v), "Read a ServerConfiguration Property");
    if(r == UA_STATUSCODE_GOOD && !UA_Variant_hasScalarType(&v, type))
        r = UA_STATUSCODE_BADTYPEMISMATCH;
    if(r == UA_STATUSCODE_GOOD)
        r = UA_copy(v.data, out, type);
    UA_Variant_clear(&v);
    return r;
}

static UA_StatusCode read_state(UA_Client *c, UA_ServerState *out) {
    UA_Variant v;
    UA_Variant_init(&v);
    UA_StatusCode r =
        st_seen(c, UA_Client_readValueAttribute(c, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE), &v), "Read ServerState");
    if(r == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_INT32]))
        *out = (UA_ServerState) * (const UA_Int32 *)v.data;
    else if(r == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_SERVERSTATE]))
        *out = *(const UA_ServerState *)v.data;
    else if(r == UA_STATUSCODE_GOOD)
        r = UA_STATUSCODE_BADTYPEMISMATCH;
    UA_Variant_clear(&v);
    return r;
}

/* InApplicationSetup and ServerStatus.State as admin. */
static UA_StatusCode setup_state(srv_target *t, bool *inSetup, UA_ServerState *state) {
    UA_StatusCode r = st_admin(t);
    if(r == UA_STATUSCODE_GOOD)
        r = read_scalar(t->client, IAS, &UA_TYPES[UA_TYPES_BOOLEAN], inSetup);
    if(r == UA_STATUSCODE_GOOD)
        r = read_state(t->client, state);
    return r;
}

static const char *state_name(UA_ServerState s) {
    static const char *const names[] = {"Running", "Failed", "NoConfiguration", "Suspended",
                                        "Shutdown", "Test", "CommunicationFault", "Unknown"};
    return (unsigned)s < GDS_ARRAY_SIZE(names) ? names[s] : "?";
}

/* The state field of the ServerStatus Variable */
static UA_StatusCode read_status_state(UA_Client *c, UA_ServerState *out) {
    UA_ServerStatusDataType status;
    UA_ServerStatusDataType_init(&status);
    UA_StatusCode r = read_scalar(c, UA_NS0ID_SERVER_SERVERSTATUS,
                                  &UA_TYPES[UA_TYPES_SERVERSTATUSDATATYPE], &status);
    if(r == UA_STATUSCODE_GOOD)
        *out = status.state;
    UA_ServerStatusDataType_clear(&status);
    return r;
}

/* SRV-SET-01 (12 Annex G.2): in application setup ServerStatus.State is
 * NoConfiguration, in the Variable ServerStatus and in its State alike. */
static void t_set_state(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!selected(ctx, t, true))
        return;
    bool inSetup = false;
    UA_ServerState s = UA_SERVERSTATE_UNKNOWN;
    UA_ServerState whole = UA_SERVERSTATE_UNKNOWN;
    UA_StatusCode r = setup_state(t, &inSetup, &s);
    if(r == UA_STATUSCODE_GOOD)
        r = read_status_state(t->client, &whole);
    if(absent(r))
        ga_not_supported(ctx, "InApplicationSetup -> %s", UA_StatusCode_name(r));
    else if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "setup: read InApplicationSetup and State as admin -> %s",
                      UA_StatusCode_name(r));
    else if(!inSetup)
        ga_not_tested(ctx, "InApplicationSetup is FALSE: reset the target to its application "
                           "setup state first (--setup-cmd)");
    else if(s != UA_SERVERSTATE_NOCONFIGURATION)
        ga_fail(ctx, "InApplicationSetup TRUE but State is %s, not NoConfiguration", state_name(s));
    else if(whole != UA_SERVERSTATE_NOCONFIGURATION)
        ga_fail(ctx, "State is NoConfiguration but the ServerStatus Variable says %s",
                state_name(whole));
    else
        ga_pass(ctx, "InApplicationSetup TRUE and State NoConfiguration");
}

/* SRV-SET-02 (12 Annex G.2): in setup every secure endpoint presents a
 * certificate (the default one), so a client can open a secure channel. */
static void t_set_cert(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!selected(ctx, t, false))
        return;
    UA_EndpointDescription *eps = NULL;
    size_t n = 0, secure = 0, bare = 0;
    UA_StatusCode r = st_endpoints(t, &eps, &n);
    for(size_t i = 0; r == UA_STATUSCODE_GOOD && i < n; i++) {
        if(eps[i].securityMode == UA_MESSAGESECURITYMODE_NONE)
            continue;
        secure++;
        if(eps[i].serverCertificate.length == 0)
            bare++;
    }
    UA_Array_delete(eps, n, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    if(r != UA_STATUSCODE_GOOD)
        ga_not_tested(ctx, "GetEndpoints -> %s", UA_StatusCode_name(r));
    else if(secure == 0)
        ga_fail(ctx, "no secure endpoint in setup (%zu endpoints)", n);
    else if(bare)
        ga_fail(ctx, "%zu of %zu secure endpoints present no certificate", bare, secure);
    else
        ga_pass(ctx, "all %zu secure endpoints present a certificate", secure);
}

/* Push the snapshot plus the test CA and t-good (from a CSR), then apply. */
static UA_StatusCode push_and_apply(srv_target *t, ga_ctx *ctx, long *sec) {
    UA_StatusCode r = st_learn(t, ctx);
    if(r == UA_STATUSCODE_GOOD)
        r = st_snapshot(t, ctx);
    if(r == UA_STATUSCODE_GOOD)
        r = st_admin(t);
    UA_TrustListDataType l;
    UA_TrustListDataType_init(&l);
    bool acr = false;
    if(r == UA_STATUSCODE_GOOD)
        r = st_list_copy_add(&t->snap, &t->caDer, &t->caCrl, &l);
    if(r == UA_STATUSCODE_GOOD) {
        l.specifiedLists = ST_MASK_ALL;
        r = st_write_trustlist(t->client, &l, 16384, &acr, ctx);
    }
    UA_TrustListDataType_clear(&l);
    gds_buf csr = {0};
    if(r == UA_STATUSCODE_GOOD)
        r = st_csr(t, t->client, false, NULL, &csr);
    if(r == UA_STATUSCODE_GOOD) {
        gds_buf_free(&t->tGood);
        r = gds_status_to_ua(testca_sign_csr(&t->ca, &csr, t->targetUri, TESTCA_MAX_DAYS, &t->tGood));
    }
    gds_buf_free(&csr);
    if(r == UA_STATUSCODE_GOOD)
        r = st_update_cert(t, t->client, &t->tGood, &t->caDer, 1, &acr);
    if(r == UA_STATUSCODE_GOOD)
        r = st_finish(t, ctx, t->client);
    ga_note(ctx, "trust list with the test CA and t-good -> %s", UA_StatusCode_name(r));
    st_close(t); /* a new certificate closes the channels (12 §7.10.9) */
    if(r != UA_STATUSCODE_GOOD)
        return r;
    return st_wait_presented(t, &t->tGood, sec) ? UA_STATUSCODE_GOOD
                                                 : UA_STATUSCODE_BADINVALIDSTATE;
}

/* Does the SecurityAdmin Role hold an identity other than Anonymous (OPC
 * 10000-18 §4.4)? *anonymous: it has a rule for Anonymous. False when the
 * Identities cannot be read. */
static bool role_identities(UA_Client *c, bool *anonymous) {
    *anonymous = false;
    UA_NodeId p;
    UA_Variant v;
    UA_Variant_init(&v);
    bool held = false;
    if(st_seen(c, uac_find_child(c, UA_NODEID_NUMERIC(0, SECADMIN), "Identities", &p), "Browse for Identities") ==
           UA_STATUSCODE_GOOD &&
       st_seen(c, UA_Client_readValueAttribute(c, p, &v), "Read Identities") == UA_STATUSCODE_GOOD &&
       v.type == &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE] && !UA_Variant_isScalar(&v)) {
        const UA_IdentityMappingRuleType *rule = v.data;
        for(size_t i = 0; i < v.arrayLength; i++) {
            if(rule[i].criteriaType == UA_IDENTITYCRITERIATYPE_ANONYMOUS)
                *anonymous = true;
            else
                held = true;
        }
    }
    UA_Variant_clear(&v);
    UA_NodeId_clear(&p);
    return held;
}

/* SRV-SET-03 (12 Annex G.2): a pushed trust list and certificate do not
 * end setup while the SecurityAdmin Role has no identity. */
static void t_set_no_role(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!selected(ctx, t, true))
        return;
    bool inSetup = false;
    UA_ServerState s = UA_SERVERSTATE_UNKNOWN;
    UA_StatusCode r = setup_state(t, &inSetup, &s);
    if(absent(r)) {
        ga_not_supported(ctx, "InApplicationSetup -> %s", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD || !inSetup) {
        ga_not_tested(ctx, "the target is not in application setup (%s)", UA_StatusCode_name(r));
        return;
    }
    bool anonymous = false;
    if(st_admin(t) == UA_STATUSCODE_GOOD && role_identities(t->client, &anonymous)) {
        ga_not_tested(ctx, "SecurityAdmin already holds an identity: setup may end with the "
                           "push");
        return;
    }
    long sec = 0;
    r = push_and_apply(t, ctx, &sec);
    if(r != UA_STATUSCODE_GOOD) {
        ga_not_tested(ctx, "setup: push and apply the test CA and t-good -> %s (the trust list "
                           "and update tests check it)",
                      UA_StatusCode_name(r));
        return;
    }
    t->setupPushed = true;
    r = setup_state(t, &inSetup, &s);
    if(r != UA_STATUSCODE_GOOD)
        ga_fail(ctx, "after ApplyChanges InApplicationSetup cannot be read as admin: %s",
                UA_StatusCode_name(r));
    else if(!inSetup)
        ga_fail(ctx, "the target left application setup without a SecurityAdmin identity");
    else if(sec > ST_SLOW_SEC)
        ga_warn(ctx, "InApplicationSetup still TRUE, but t-good was in use only %ld s after the "
                     "response",
                sec);
    else
        ga_pass(ctx, "t-good in use and InApplicationSetup still TRUE (State %s)", state_name(s));
}

/* AddIdentity(rule) on WellKnownRole_SecurityAdmin. */
static UA_StatusCode add_identity(UA_Client *c, const UA_IdentityMappingRuleType *rule) {
    UA_Variant in;
    UA_Variant_setScalar(&in, (void *)(uintptr_t)rule, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = st_seen(c, UA_Client_call(c, UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN),
                                     UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN_ADDIDENTITY),
                                     1, &in, &outN, &out), "AddIdentity");
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    return r;
}

static void remove_anonymous(ga_ctx *ctx, UA_Client *c) {
    bool anonymous = false;
    (void)role_identities(c, &anonymous);
    if(!anonymous)
        return;
    UA_IdentityMappingRuleType rule;
    UA_IdentityMappingRuleType_init(&rule);
    rule.criteriaType = UA_IDENTITYCRITERIATYPE_ANONYMOUS;
    UA_Variant in;
    UA_Variant_setScalar(&in, &rule, &UA_TYPES[UA_TYPES_IDENTITYMAPPINGRULETYPE]);
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = st_seen(c, UA_Client_call(
        c, UA_NODEID_NUMERIC(0, SECADMIN),
        UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_SECURITYADMIN_REMOVEIDENTITY), 1, &in, &outN,
        &out), "RemoveIdentity");
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    ga_note(ctx, "RemoveIdentity(Anonymous) -> %s", UA_StatusCode_name(r));
}

/* SRV-SET-04 (12 Annex G.2; OPC 10000-18): the Auditor's admin identity
 * added to SecurityAdmin ends setup: InApplicationSetup FALSE, State
 * Running. The rule is the admin user name, or the ApplicationUri of the
 * admin application certificate. */
static void t_set_role(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!selected(ctx, t, true))
        return;
    if(!t->setupPushed) {
        ga_not_tested(ctx, "builds on SRV-SET-03 (trust list and t-good applied in setup)");
        return;
    }
    char uri[GDS_MAX_APPLICATION_URI + 1] = "";
    UA_IdentityMappingRuleType rule;
    UA_IdentityMappingRuleType_init(&rule);
    if(t->adminUser) {
        rule.criteriaType = UA_IDENTITYCRITERIATYPE_USERNAME;
        rule.criteria = UA_STRING((char *)(uintptr_t)t->adminUser);
    } else {
        if(x509_san_uri(&t->adminCert, uri, sizeof(uri)) != GDS_OK || !uri[0]) {
            ERR_clear_error();
            ga_not_tested(ctx, "setup: the admin certificate has no ApplicationUri");
            return;
        }
        rule.criteriaType = UA_IDENTITYCRITERIATYPE_APPLICATION;
        rule.criteria = UA_STRING(uri);
    }
    UA_StatusCode r = st_admin(t);
    if(r == UA_STATUSCODE_GOOD)
        r = add_identity(t->client, &rule);
    ga_note(ctx, "AddIdentity(%s %s) -> %s", t->adminUser ? "UserName" : "Application",
            t->adminUser ? t->adminUser : uri, UA_StatusCode_name(r));
    if(r == UA_STATUSCODE_BADALREADYEXISTS) /* 18 §4.4.5: configured before this run */
        r = UA_STATUSCODE_GOOD;
    if(absent(r)) {
        ga_not_supported(ctx, "SecurityAdmin AddIdentity -> %s", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        ga_fail(ctx, "AddIdentity to SecurityAdmin as admin -> %s", UA_StatusCode_name(r));
        return;
    }
    remove_anonymous(ctx, t->client); /* a Server with a user does not give it SecurityAdmin */
    bool inSetup = true;
    UA_ServerState s = UA_SERVERSTATE_UNKNOWN;
    time_t start = time(NULL);
    long sec = 0;
    UA_StatusCode kept = st_poll_begin(); /* the server may take time */
    for(;;) {
        st_close(t); /* read on a new session */
        r = setup_state(t, &inSetup, &s);
        sec = (long)(time(NULL) - start);
        if((r == UA_STATUSCODE_GOOD && !inSetup) || sec > t->settleSec)
            break;
        nap_ms(500);
    }
    st_poll_end(kept);
    if(r != UA_STATUSCODE_GOOD) {
        ga_fail(ctx, "after AddIdentity InApplicationSetup cannot be read as admin: %s",
                UA_StatusCode_name(r));
    } else if(inSetup) {
        ga_fail(ctx, "%ld s after AddIdentity to SecurityAdmin InApplicationSetup is still TRUE",
                sec);
    } else {
        t->setupEnded = true;
        if(s != UA_SERVERSTATE_RUNNING)
            ga_warn(ctx, "InApplicationSetup FALSE, but State is %s", state_name(s));
        else if(sec > ST_SLOW_SEC)
            ga_warn(ctx, "setup ended only %ld s after AddIdentity", sec);
        else
            ga_pass(ctx, "InApplicationSetup FALSE and State Running");
    }
}

/* SRV-SET-05 (12 §7.5): once set up, the server restricts access to the
 * clients its trust list allows. */
static void t_set_closed(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!selected(ctx, t, true))
        return;
    if(!t->setupEnded) {
        ga_not_tested(ctx, "builds on SRV-SET-04 (setup ended)");
        return;
    }
    gds_buf cert = {0}, key = {0};
    EVP_PKEY *k = EVP_RSA_gen(2048);
    gds_status gs = k ? st_make_leaf(NULL, k, "peer-unknown", PEER_UNKNOWN_URI, -3600, 7 * 86400L,
                                     false, 0, &cert)
                      : GDS_ECRYPTO;
    if(gs == GDS_OK)
        gs = x509_key_to_der(k, &key);
    EVP_PKEY_free(k);
    ERR_clear_error();
    if(gs != GDS_OK) {
        gds_buf_free(&cert);
        gds_buf_free_secret(&key);
        ga_not_tested(ctx, "setup: peer-unknown: %s", gds_status_name(gs));
        return;
    }
    UA_Client *c = NULL;
    UA_StatusCode r = st_peer_connect(t, &cert, &key, &c);
    st_client_free(c);
    gds_buf_free(&cert);
    gds_buf_free_secret(&key);
    ga_note(ctx, "session as peer-unknown -> %s", UA_StatusCode_name(r));
    if(r == UA_STATUSCODE_GOOD)
        ga_warn(ctx, "after setup the untrusted peer-unknown is accepted (12 §7.5: access should "
                     "be restricted once the server has its trust list)");
    else if(st_cert_refusal(r))
        ga_pass(ctx, "peer-unknown refused after setup (%s)", UA_StatusCode_name(r));
    else
        ga_not_tested(ctx, "peer-unknown -> %s, not a certificate refusal", UA_StatusCode_name(r));
}

/* Poll State and ShutdownReason until the session is lost or the wait
 * ends: the settle timeout from the response, as 12 §7.10.13 names no time,
 * or, once the notice was seen, SHUTDOWN_WAIT_SEC from then. *notice: State Shutdown
 * seen with a ShutdownReason text. *lost: the session went, so the server did
 * shut down. A read the server refuses is neither. */
static void watch_shutdown(srv_target *t, bool *notice, bool *lost, ga_ctx *ctx) {
    *notice = *lost = false;
    time_t noticed = 0;
    for(;;) {
        time_t now = time(NULL);
        long sec = (long)(now - st_changed_at());
        if(*notice ? now - noticed > SHUTDOWN_WAIT_SEC || sec > t->settleSec + SHUTDOWN_WAIT_SEC
                   : sec > t->settleSec)
            return;
        UA_ServerState s = UA_SERVERSTATE_UNKNOWN;
        UA_LocalizedText why;
        UA_LocalizedText_init(&why);
        UA_StatusCode r = t->client ? read_state(t->client, &s) : UA_STATUSCODE_BADSESSIONCLOSED;
        if(r == UA_STATUSCODE_GOOD)
            r = read_scalar(t->client, UA_NS0ID_SERVER_SERVERSTATUS_SHUTDOWNREASON,
                            &UA_TYPES[UA_TYPES_LOCALIZEDTEXT], &why);
        if(r == UA_STATUSCODE_GOOD && s == UA_SERVERSTATE_SHUTDOWN && why.text.length &&
           !*notice) {
            *notice = true;
            noticed = time(NULL);
            ga_note(ctx, "State Shutdown, ShutdownReason \"%.*s\"", (int)why.text.length,
                    (const char *)why.text.data);
        }
        UA_LocalizedText_clear(&why);
        UA_SessionState ss = UA_SESSIONSTATE_CLOSED;
        if(t->client)
            UA_Client_getState(t->client, NULL, &ss, NULL);
        if(ss != UA_SESSIONSTATE_ACTIVATED || st_no_answer(t->client, r)) {
            ga_note(ctx, "session lost after %ld s (%s)", sec, UA_StatusCode_name(r));
            *lost = true;
            return;
        }
        nap_ms(100);
    }
}

/* After the reset: InApplicationSetup once the target is back. A Property
 * the target does not have is an answer too. */
static UA_StatusCode setup_after_reset(srv_target *t, bool *inSetup, ga_ctx *ctx) {
    st_close(t);
    time_t start = time(NULL);
    UA_StatusCode r;
    for(;;) {
        r = st_admin(t);
        if(r == UA_STATUSCODE_GOOD)
            r = read_scalar(t->client, IAS, &UA_TYPES[UA_TYPES_BOOLEAN], inSetup);
        if(r == UA_STATUSCODE_GOOD || absent(r) || (long)(time(NULL) - start) > t->settleSec)
            break;
        st_close(t);
        nap_ms(500);
    }
    if(r != UA_STATUSCODE_GOOD && !absent(r) && (t->restartCmd || isatty(0))) {
        ga_note(ctx, "the target did not come back by itself within %ld s", t->settleSec);
        r = st_restart(t, ctx);
        if(r == UA_STATUSCODE_GOOD && (r = st_admin(t)) == UA_STATUSCODE_GOOD)
            r = read_scalar(t->client, IAS, &UA_TYPES[UA_TYPES_BOOLEAN], inSetup);
    }
    return r;
}

/* SRV-SET-06 (12 §7.10.13): ResetToServerDefaults; the server "should set
 * secondsTillShutdown" and shutdownReason before it shuts down, and comes
 * back in application setup, or goes to onboarding (OPC 10000-21). */
static void t_set_reset(ga_ctx *ctx, void *p) {
    srv_target *t = p;
    if(!selected(ctx, t, true))
        return;
    if(!t->allowReset) {
        ga_not_tested(ctx, "needs --allow-reset: ResetToServerDefaults wipes the target's "
                           "configuration");
        return;
    }
    size_t outN = 0;
    UA_Variant *out = NULL;
    UA_StatusCode r = st_admin(t);
    if(r == UA_STATUSCODE_GOOD)
        r = st_seen(t->client, UA_Client_call(t->client, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION),
                           UA_NODEID_NUMERIC(0, UA_NS0ID_SERVERCONFIGURATION_RESETTOSERVERDEFAULTS),
                           0, NULL, &outN, &out), "ResetToServerDefaults");
    UA_Array_delete(out, outN, &UA_TYPES[UA_TYPES_VARIANT]);
    ga_note(ctx, "ResetToServerDefaults -> %s", UA_StatusCode_name(r));
    if(absent(r)) {
        ga_not_supported(ctx, "ResetToServerDefaults -> %s", UA_StatusCode_name(r));
        return;
    }
    if(r != UA_STATUSCODE_GOOD) {
        ga_fail(ctx, "ResetToServerDefaults as SecurityAdmin -> %s", UA_StatusCode_name(r));
        return;
    }
    st_mark_changed();
    /* the defaults: what this run pushed is gone, the snapshot stays */
    t->setupPushed = t->setupEnded = false;
    bool notice = false, lost = false, inSetup = false;
    UA_StatusCode kept = st_poll_begin(); /* the session is meant to go */
    watch_shutdown(t, &notice, &lost, ctx);
    r = setup_after_reset(t, &inSetup, ctx);
    st_poll_end(kept);
    if(r != UA_STATUSCODE_GOOD && !absent(r))
        ga_fail(ctx, "after ResetToServerDefaults the target did not come back within %ld s (%s)",
                t->settleSec, UA_StatusCode_name(r));
    else if(!notice && !lost)
        ga_fail(ctx, "ResetToServerDefaults -> Good, but the server did not shut down: no State "
                     "Shutdown with a ShutdownReason, and the session stayed (§7.10.13: \"shall "
                     "set the ServerState to SHUTDOWN\")");
    else if(absent(r))
        ga_not_supported(ctx, "no InApplicationSetup after the reset (Optional, §7.10.3)");
    else if(!inSetup)
        ga_warn(ctx, "after the reset InApplicationSetup is not TRUE: a Device that implements "
                     "OPC 10000-21 goes to onboarding (§7.10.13)");
    else if(!notice)
        ga_warn(ctx, "back in application setup%s, but no State Shutdown with a ShutdownReason "
                     "was seen",
                lost ? " after a shutdown" : "");
    else
        ga_pass(ctx, "State Shutdown with a ShutdownReason; back in application setup");
}

const ga_test srv_setup_tests[] = {
    {"SRV-SET-01", "12 Annex G.2", "In application setup State is NoConfiguration", false, true,
     t_set_state},
    {"SRV-SET-02", "12 Annex G.2", "In application setup the endpoints present a certificate",
     false, true, t_set_cert},
    {"SRV-SET-03", "12 Annex G.2", "A push without a SecurityAdmin identity does not end setup",
     true, true, t_set_no_role},
    {"SRV-SET-04", "12 Annex G.2; OPC 10000-18", "A SecurityAdmin identity ends setup", true,
     true, t_set_role},
    {"SRV-SET-05", "12 §7.5", "After setup an untrusted client is refused", true, true,
     t_set_closed},
    {"SRV-SET-06", "12 §7.10.13", "ResetToServerDefaults shuts down and returns to setup", true,
     true, t_set_reset},
};
const size_t srv_setup_count = GDS_ARRAY_SIZE(srv_setup_tests);
