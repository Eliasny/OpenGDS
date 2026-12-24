/* OpenGDS Auditor GDS profile - checks that need no GDS: the text a server
 * sends with a refusal, the order of IssuerCertificates, JWT AccessTokens.
 * SPDX-License-Identifier: MPL-2.0 */
#include <open62541/nodeids_gds.h>

#include <stdio.h>
#include <string.h>

#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/rsa.h>

#include "common/limits.h"
#include "gds_jwt.h"
#include "gds_target.h"
#include "gds_tl.h"
#include "x509util.h"
#include "common/banned.h"

static int failures;

static void check(bool ok, const char *what, const char *arg) {
    if(!ok) {
        fprintf(stderr, "FAILED: %s: %s\n", what, arg);
        failures++;
    }
}

/* ---- the text of a refused call ---- */

/* The LocalizedText is an index into the string table of the response
 * (OPC 10000-4 §7.12). */
static void error_text(void) {
    char out[32];
    UA_CallResponse r;
    UA_CallResponse_init(&r);
    gt_error_text(&r, out, sizeof(out));
    check(out[0] == '\0', "error text", "no diagnostics");

    UA_String table[2] = {UA_STRING("ns"), UA_STRING("no key pairs here")};
    UA_DiagnosticInfo d;
    UA_DiagnosticInfo_init(&d);
    r.responseHeader.stringTable = table;
    r.responseHeader.stringTableSize = 2;
    r.diagnosticInfos = &d;
    r.diagnosticInfosSize = 1;
    d.hasLocalizedText = true;
    d.localizedText = 1;
    gt_error_text(&r, out, sizeof(out));
    check(strcmp(out, "no key pairs here") == 0, "error text of the operation", out);

    d.hasAdditionalInfo = true;
    d.additionalInfo = UA_STRING("more");
    static const UA_Int32 outside[] = {2, -1};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(outside); i++) {
        d.localizedText = outside[i];
        gt_error_text(&r, out, sizeof(out));
        check(strcmp(out, "more") == 0, "index outside the string table", out);
    }

    r.diagnosticInfosSize = 0;
    r.responseHeader.serviceDiagnostics.hasAdditionalInfo = true;
    r.responseHeader.serviceDiagnostics.additionalInfo = UA_STRING("service");
    gt_error_text(&r, out, sizeof(out));
    check(strcmp(out, "service") == 0, "error text of the service", out);

    /* cut at the size, never inside a character */
    r.responseHeader.serviceDiagnostics.additionalInfo = UA_STRING("abc\xc3\xa4z");
    char small[5];
    gt_error_text(&r, small, sizeof(small));
    check(strcmp(small, "abc") == 0, "a text that is too long", small);
}

/* The verdict on a refused certificate request, and its evidence */
typedef struct {
    gds_target t;
    UA_StatusCode result;
    ga_verdict verdict;
    char evidence[512];
} refusal;

static void t_refusal(ga_ctx *ctx, void *p) {
    refusal *f = p;
    if(!gt_request_refused(ctx, &f->t, f->result))
        ga_fail(ctx, "a fault");
}

static void on_event(const ga_event *ev, void *user) {
    refusal *f = user;
    if(ev->kind != GA_EV_VERDICT)
        return;
    f->verdict = ev->verdict;
    if(gds_path(f->evidence, sizeof(f->evidence), "%s", ev->text) != GDS_OK)
        f->evidence[0] = '\0';
}

static void refused_requests(void) {
    static const struct {
        UA_UInt32 method;
        UA_StatusCode result;
        const char *text;
        ga_verdict want;
        const char *evidence;
    } c[] = {
        {UA_GDSID_DIRECTORY_STARTNEWKEYPAIRREQUEST, UA_STATUSCODE_BADREQUESTNOTALLOWED,
         "no key pairs here", GA_NOT_SUPPORTED, ": no key pairs here"},
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, UA_STATUSCODE_BADREQUESTNOTALLOWED, "",
         GA_NOT_SUPPORTED, "StartSigningRequest -> BadRequestNotAllowed"},
        {UA_GDSID_DIRECTORY_FINISHREQUEST, UA_STATUSCODE_BADREQUESTNOTALLOWED, "by Ada",
         GA_NOT_TESTED, "rejected the request (12 §7.9.5): by Ada"},
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, UA_STATUSCODE_BADUSERACCESSDENIED, "",
         GA_NOT_TESTED, "CertificateAuthorityAdmin"},
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, UA_STATUSCODE_BADINTERNALERROR, "",
         GA_FAIL, "a fault"}};
    static const ga_test test = {"unit.refusal", "12 §7.9.4", "a refused request", false, false,
                                 t_refusal};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(c); i++) {
        static refusal f;
        memset(&f, 0, sizeof(f));
        f.t.lastMethod = c[i].method;
        f.result = c[i].result;
        if(gds_path(f.t.errorText, sizeof(f.t.errorText), "%s", c[i].text) != GDS_OK ||
           !ga_add_event_sink(on_event, &f))
            check(false, "refusal", "setup");
        const ga_run_options opt = {0};
        int rc = ga_run(&test, 1, &f, &opt);
        ga_clear_event_sinks();
        check(f.verdict == c[i].want && rc != 2 && strstr(f.evidence, c[i].evidence), "refusal",
              f.evidence);
    }
}

/* A setup step refused for want of a Role names it */
static void t_setup(ga_ctx *ctx, void *p) {
    refusal *f = p;
    gt_setup_failed(ctx, &f->t, f->result, "signing flow");
}

static void setup_refused(void) {
    static const struct {
        UA_UInt32 method;
        UA_StatusCode result;
        const char *evidence;
    } c[] = {
        {UA_GDSID_DIRECTORY_REGISTERAPPLICATION, UA_STATUSCODE_BADUSERACCESSDENIED,
         "setup: RegisterApplication -> BadUserAccessDenied: the --user needs the DiscoveryAdmin"},
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, UA_STATUSCODE_BADUSERACCESSDENIED,
         "setup: StartSigningRequest -> BadUserAccessDenied: the --user needs the "
         "CertificateAuthorityAdmin"},
        {UA_GDSID_DIRECTORY_FINISHREQUEST, UA_STATUSCODE_BADUSERACCESSDENIED,
         "setup: FinishRequest -> BadUserAccessDenied: the --user needs the "
         "CertificateAuthorityAdmin"},
        {UA_GDSID_DIRECTORY_STARTSIGNINGREQUEST, UA_STATUSCODE_BADINTERNALERROR,
         "setup: signing flow -> BadInternalError"}};
    static const ga_test test = {"unit.setup", "12 §7.2", "a refused setup step", false, false,
                                 t_setup};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(c); i++) {
        static refusal f;
        memset(&f, 0, sizeof(f));
        f.t.lastMethod = c[i].method;
        f.result = c[i].result;
        if(!ga_add_event_sink(on_event, &f))
            check(false, "setup step", "setup");
        const ga_run_options opt = {0};
        int rc = ga_run(&test, 1, &f, &opt);
        ga_clear_event_sinks();
        check(f.verdict == GA_NOT_TESTED && rc != 2 && strstr(f.evidence, c[i].evidence),
              "setup step", f.evidence);
    }
}

/* ---- IssuerCertificates (12 §7.9.5 names no order) ---- */

typedef struct {
    EVP_PKEY *key;
    gds_buf der;
} identity;

static void identity_clear(identity *id) {
    EVP_PKEY_free(id->key);
    gds_buf_free(&id->der);
}

/* A certificate of a new RSA or P-256 key, signed by issuer (NULL: itself) */
static identity make_identity(const char *cn, bool ec, bool ca, const identity *issuer) {
    identity id = {ec ? EVP_EC_gen("P-256") : EVP_RSA_gen(2048), {0}};
    X509 *by = issuer ? x509_parse_cert(&issuer->der) : NULL;
    check(id.key && (!issuer || by) &&
              gtl_make_cert(by, issuer ? issuer->key : NULL, id.key, cn, "urn:unit", ca, 7,
                            &id.der) == GDS_OK,
          "setup: certificate", cn);
    X509_free(by);
    return id;
}

static void issuer_order(void) {
    identity root = make_identity("root", false, true, NULL),
             sub = make_identity("sub", false, true, &root),
             leaf = make_identity("leaf", false, false, &sub);
    const gt_chain down = {{root.der, sub.der}, 2}, up = {{sub.der, root.der}, 2},
                   wrong = {{root.der}, 1}, none = {{{0}}, 0};
    const gds_buf *a = gt_signer(&down, &leaf.der), *b = gt_signer(&up, &leaf.der);
    check(a == &down.cert[1], "signer", "the root first");
    check(b == &up.cert[0], "signer", "the root last");
    check(!gt_signer(&wrong, &leaf.der) && !gt_signer(&none, &leaf.der), "signer", "not there");
    identity_clear(&root);
    identity_clear(&sub);
    identity_clear(&leaf);
}

/* A CA certificate that an old root, not in the list, signed too: the
 * self-signed one of the same key counts, wherever it stands */
static void cross_signed(void) {
    identity old = make_identity("old root", false, true, NULL),
             ca = make_identity("ca", false, true, NULL),
             leaf = make_identity("leaf", false, false, &ca);
    gds_buf cross = {0};
    X509 *by = x509_parse_cert(&old.der);
    check(by && gtl_make_cert(by, old.key, ca.key, "ca", "urn:unit", true, 7, &cross) == GDS_OK,
          "setup: cross-signed certificate", "");
    const gt_chain first = {{cross, ca.der}, 2}, last = {{ca.der, cross}, 2};
    const gds_buf *a = gt_signer(&first, &leaf.der), *b = gt_signer(&last, &leaf.der);
    check(a == &first.cert[1] && b == &last.cert[0], "signer", "a cross-signed CA certificate");
    X509_free(by);
    gds_buf_free(&cross);
    identity_clear(&old);
    identity_clear(&ca);
    identity_clear(&leaf);
}

/* ---- JWT AccessTokens (OPC 10000-6 §6.5.2.3) ---- */

#define ISS "urn:gds:authorization"
#define RES "urn:plc:1"

static bool b64url(const void *data, size_t n, char *out, size_t cap) {
    if((n + 2) / 3 * 4 + 1 > cap)
        return false;
    int len = EVP_EncodeBlock((unsigned char *)out, data, (int)n);
    for(int i = 0; i < len; i++) {
        if(out[i] == '+' || out[i] == '/')
            out[i] = out[i] == '+' ? '-' : '_';
        else if(out[i] == '=')
            out[i] = '\0';
    }
    return true;
}

/* An ECDSA signature as JWS wants it: R || S (RFC 7518 §3.4) */
static bool ecdsa_raw(unsigned char *sig, size_t *len) {
    const unsigned char *p = sig;
    ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)*len);
    bool ok = es && BN_bn2binpad(ECDSA_SIG_get0_r(es), sig, 32) == 32 &&
              BN_bn2binpad(ECDSA_SIG_get0_s(es), sig + 32, 32) == 32;
    ECDSA_SIG_free(es);
    *len = 64;
    return ok;
}

/* head and claims as a compact JWS signed with key (PKCS #1 v1.5 or ECDSA,
 * SHA-256), whatever head says */
static bool make_token(const char *head, const char *claims, EVP_PKEY *key, char *out, size_t cap) {
    char h[512], c[1024], s[512];
    unsigned char sig[256];
    size_t n = sizeof(sig);
    if(!b64url(head, strlen(head), h, sizeof(h)) ||
       !b64url(claims, strlen(claims), c, sizeof(c)) || gds_path(out, cap, "%s.%s", h, c) != GDS_OK)
        return false;
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    bool ok = mc && EVP_DigestSignInit(mc, NULL, EVP_sha256(), NULL, key) == 1 &&
              EVP_DigestSign(mc, sig, &n, (const unsigned char *)out, strlen(out)) == 1;
    EVP_MD_CTX_free(mc);
    if(ok && EVP_PKEY_is_a(key, "EC"))
        ok = ecdsa_raw(sig, &n);
    return ok && b64url(sig, n, s, sizeof(s)) && gds_path(out, cap, "%s.%s.%s", h, c, s) == GDS_OK;
}

static ga_verdict judge(const char *token, const gds_buf *cert, char *why, size_t whyLen) {
    const UA_String iss = UA_STRING(ISS), tok = UA_STRING((char *)(uintptr_t)token);
    const UA_ByteString chain = {cert->len, cert->data};
    const gjwt_want want = {&chain, &iss, RES};
    return gjwt_check(&tok, &want, why, whyLen);
}

#define GOOD_HEAD "{\"alg\":\"RS256\",\"typ\":\"JWT\"}"
#define FUTURE "4102444800" /* 1 Jan 2100 */

static void tokens(const identity *rsa, const identity *ec) {
    static const struct {
        const char *what, *head, *claims;
        bool ecKey, ecCert;
        ga_verdict want;
    } t[] = {
        {"compact", GOOD_HEAD, "{\"iss\":\"" ISS "\",\"sub\":\"x\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}",
         false, false, GA_PASS},
        {"white space, another order, aud as an array", " {\n \"typ\" : \"JWT\" ,\t\"alg\" : \"RS256\"}\n",
         "{ \"exp\" : " FUTURE ".5 ,\r\n\"aud\" : [ \"urn:other\" , \"" RES "\" ], \"iss\" : \"" ISS "\" }",
         false, false, GA_PASS},
        {"escaped characters", GOOD_HEAD,
         "{\"iss\":\"urn\\u003agds:authorization\",\"aud\":\"urn:plc\\u003a1\",\"exp\":" FUTURE "}",
         false, false, GA_PASS},
        {"ES256", "{\"alg\":\"ES256\"}", "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}",
         true, true, GA_PASS},
        {"no iss", GOOD_HEAD, "{\"aud\":\"" RES "\",\"exp\":" FUTURE "}", false, false, GA_WARN},
        {"an algorithm the Auditor does not know", "{\"alg\":\"PS256\"}",
         "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}", false, false, GA_WARN},
        {"the same with another aud", "{\"alg\":\"PS256\"}",
         "{\"iss\":\"" ISS "\",\"aud\":\"urn:other\",\"exp\":" FUTURE "}", false, false, GA_FAIL},
        {"alg none", "{\"alg\":\"none\"}", "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}",
         false, false, GA_FAIL},
        {"no alg", "{\"typ\":\"RS256\"}", "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}",
         false, false, GA_FAIL},
        {"the key of another certificate", GOOD_HEAD,
         "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}", false, true, GA_FAIL},
        {"another iss", GOOD_HEAD, "{\"iss\":\"urn:x\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}",
         false, false, GA_FAIL},
        {"another aud", GOOD_HEAD, "{\"iss\":\"" ISS "\",\"aud\":\"" RES "0\",\"exp\":" FUTURE "}",
         false, false, GA_FAIL},
        {"the aud of an inner object", GOOD_HEAD,
         "{\"iss\":\"" ISS "\",\"aud\":\"urn:x\",\"act\":{\"aud\":\"" RES "\"},\"exp\":" FUTURE "}",
         false, false, GA_FAIL},
        {"the aud in the text of another claim", GOOD_HEAD,
         "{\"iss\":\"" ISS "\",\"note\":\"\\\"aud\\\":\\\"" RES "\\\"\",\"exp\":" FUTURE "}",
         false, false, GA_FAIL},
        {"no exp", GOOD_HEAD, "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\"}", false, false, GA_FAIL},
        {"expired", GOOD_HEAD, "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":1700000000}",
         false, false, GA_FAIL},
        {"claims that are not JSON", GOOD_HEAD, "iss=" ISS, false, false, GA_FAIL}};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(t); i++) {
        char tok[4096], why[256];
        bool made = make_token(t[i].head, t[i].claims, t[i].ecKey ? ec->key : rsa->key, tok,
                               sizeof(tok));
        check(made, "setup: token", t[i].what);
        if(!made)
            continue;
        ga_verdict v = judge(tok, t[i].ecCert ? &ec->der : &rsa->der, why, sizeof(why));
        check(v == t[i].want, t[i].what, why);
    }
}

/* Tokens that are no compact JWS, a changed one, a chain as certificate */
static void token_forms(const identity *rsa, const identity *other) {
    char tok[4096], why[256];
    if(!make_token(GOOD_HEAD, "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}",
                   rsa->key, tok, sizeof(tok))) {
        check(false, "setup: token", "form");
        return;
    }
    gds_buf chain = {0};
    check(gds_buf_dup(rsa->der.data, rsa->der.len, &chain) == GDS_OK &&
              gds_buf_append(&chain, other->der.data, other->der.len, GDS_MAX_CERT_SIZE) == GDS_OK,
          "setup: chain", "");
    check(judge(tok, &chain, why, sizeof(why)) == GA_PASS, "the first certificate of a chain", why);
    gds_buf_free(&chain);

    char changed[4096];
    size_t size = strlen(tok) + 1;
    memcpy(changed, tok, size);
    char *sig = strrchr(changed, '.') + 10;
    *sig = *sig == 'A' ? 'B' : 'A';
    check(judge(changed, &rsa->der, why, sizeof(why)) == GA_FAIL, "a changed signature", why);
    memcpy(changed, tok, size);
    *strrchr(changed, '.') = '\0';
    check(judge(changed, &rsa->der, why, sizeof(why)) == GA_FAIL, "two parts", why);
    /* a signature algorithm the Auditor cannot check, and no signature */
    if(make_token("{\"alg\":\"HS256\"}",
                  "{\"iss\":\"" ISS "\",\"aud\":\"" RES "\",\"exp\":" FUTURE "}", rsa->key,
                  changed, sizeof(changed))) {
        strrchr(changed, '.')[1] = '\0';
        check(judge(changed, &rsa->der, why, sizeof(why)) == GA_FAIL, "an empty signature", why);
    } else {
        check(false, "setup: token", "HS256");
    }
    static const char *const bad[] = {"", ".", "..", "...", "a.b.c", "opaque-token", "{}.{}.{}"};
    for(size_t i = 0; i < GDS_ARRAY_SIZE(bad); i++)
        check(judge(bad[i], &rsa->der, why, sizeof(why)) == GA_FAIL, "no JWS", bad[i]);
}

int main(void) {
    error_text();
    refused_requests();
    issuer_order();
    cross_signed();
    setup_refused();
    identity rsa = make_identity("service", false, false, NULL),
             ec = make_identity("service", true, false, NULL);
    if(failures == 0) {
        tokens(&rsa, &ec);
        token_forms(&rsa, &ec);
    }
    identity_clear(&rsa);
    identity_clear(&ec);
    if(failures == 0)
        printf("all checks passed\n");
    return failures ? 1 : 0;
}
