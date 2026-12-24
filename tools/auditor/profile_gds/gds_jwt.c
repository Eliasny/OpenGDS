/* OpenGDS Auditor GDS profile - JWT AccessTokens (gds_jwt.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "gds_jwt.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "common/buf.h"
#include "common/limits.h"
#include "results.h" /* the JSON reader */
#include "common/banned.h"

#define MAX_PART 65536
#define URI_LEN (GDS_MAX_APPLICATION_URI + 1)

static bool b64url_decode(const uint8_t *in, size_t n, gds_buf *out) {
    *out = (gds_buf){0};
    if(n % 4 == 1 || n > MAX_PART)
        return false;
    size_t padded = (n + 3) / 4 * 4;
    unsigned char *tmp = malloc(padded + 1);
    unsigned char *bin = malloc(padded / 4 * 3 + 1);
    bool ok = tmp && bin;
    for(size_t i = 0; ok && i < padded; i++) {
        uint8_t ch = i < n ? in[i] : '=';
        ok = ch != '+' && ch != '/' && ch != '=' ? true : i >= n;
        tmp[i] = ch == '-' ? '+' : ch == '_' ? '/' : ch;
    }
    int len = ok ? EVP_DecodeBlock(bin, tmp, (int)padded) : -1;
    free(tmp);
    if(len < 0) {
        free(bin);
        return false;
    }
    out->data = bin;
    out->len = (size_t)len - (padded - n); /* EVP_DecodeBlock counts the padding */
    return true;
}

/* The digest of a signature algorithm the Auditor can check, else NULL */
static const EVP_MD *alg_digest(const char *alg) {
    if(strcmp(alg, "RS256") == 0 || strcmp(alg, "ES256") == 0)
        return EVP_sha256();
    return strcmp(alg, "ES384") == 0 ? EVP_sha384() : NULL;
}

/* An ECDSA signature R || S as the DER OpenSSL reads (RFC 7518 §3.4) */
static bool ecdsa_der(const gds_buf *sig, unsigned char **der, size_t *derLen) {
    size_t half = sig->len / 2;
    ECDSA_SIG *es = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(sig->data, (int)half, NULL);
    BIGNUM *s = BN_bin2bn(sig->data + half, (int)half, NULL);
    bool ok = es && r && s && sig->len % 2 == 0 && ECDSA_SIG_set0(es, r, s) == 1;
    if(ok)
        r = s = NULL;
    int n = ok ? i2d_ECDSA_SIG(es, der) : -1;
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(es);
    *derLen = n > 0 ? (size_t)n : 0;
    return n > 0;
}

/* The signature over header.payload with the key of the first certificate */
static bool jws_verifies(const char *alg, const UA_ByteString *chain, const uint8_t *in,
                         size_t inLen, const gds_buf *sig) {
    const unsigned char *p = chain->data;
    X509 *x = chain->length <= LONG_MAX ? d2i_X509(NULL, &p, (long)chain->length) : NULL;
    EVP_PKEY *k = x ? X509_get0_pubkey(x) : NULL;
    bool ec = alg[0] == 'E';
    unsigned char *der = NULL;
    size_t derLen = 0;
    bool ok = k && EVP_PKEY_is_a(k, ec ? "EC" : "RSA") && (!ec || ecdsa_der(sig, &der, &derLen));
    EVP_MD_CTX *mc = ok ? EVP_MD_CTX_new() : NULL;
    ok = mc && EVP_DigestVerifyInit(mc, NULL, alg_digest(alg), NULL, k) == 1 &&
         EVP_DigestVerify(mc, ec ? der : sig->data, ec ? derLen : sig->len, in, inLen) == 1;
    EVP_MD_CTX_free(mc);
    OPENSSL_free(der);
    X509_free(x);
    ERR_clear_error();
    return ok;
}

/* The three parts of a JWS Compact Serialization, decoded */
typedef struct {
    gds_buf head, claims, sig;
    size_t signedLen; /* header.payload */
} jws;

static const char *jws_split(const UA_String *tok, jws *j) {
    const uint8_t *d = tok->data;
    size_t n = tok->length, dot[2] = {0, 0}, dots = 0;
    for(size_t i = 0; i < n; i++) {
        if(d[i] != '.')
            continue;
        if(dots == 2)
            return "the AccessToken has more than three parts";
        dot[dots++] = i;
    }
    if(dots != 2)
        return "the AccessToken is not a JWS Compact Serialization (header.payload.signature)";
    j->signedLen = dot[1];
    if(!b64url_decode(d, dot[0], &j->head) ||
       !b64url_decode(d + dot[0] + 1, dot[1] - dot[0] - 1, &j->claims) ||
       !b64url_decode(d + dot[1] + 1, n - dot[1] - 1, &j->sig))
        return "a part of the AccessToken is not base64url";
    return NULL;
}

/* What is wrong with the claims, NULL if nothing is */
static const char *claims_problem(const char *c, size_t n, const gjwt_want *want, bool *issMissing) {
    char iss[URI_LEN];
    double exp = 0;
    if(!ga_json_valid(c, n))
        return "the claims of the AccessToken are not JSON";
    *issMissing = !ga_json_string(c, n, "iss", iss, sizeof(iss));
    if(!*issMissing && (want->issuer->length != strlen(iss) ||
                        memcmp(iss, want->issuer->data, want->issuer->length) != 0))
        return "iss is not the ServiceUri (OPC 10000-6 §6.5.2.3)";
    if(!ga_json_has_string(c, n, "aud", want->resource))
        return "aud is not the ResourceId (OPC 10000-6 §6.5.2.3)";
    if(!ga_json_number(c, n, "exp", &exp) || exp <= (double)time(NULL))
        return "exp is missing or already past";
    return NULL;
}

ga_verdict gjwt_check(const UA_String *token, const gjwt_want *want, char *why, size_t whyLen) {
    jws j = {0};
    char alg[URI_LEN] = ""; /* some issuers write the algorithm as a URI */
    bool issMissing = false;
    const char *bad = jws_split(token, &j);
    if(!bad && !ga_json_string((const char *)j.head.data, j.head.len, "alg", alg, sizeof(alg)))
        bad = "the JWT header has no alg";
    else if(!bad && strcmp(alg, "none") == 0)
        bad = "the AccessToken is not signed (alg none); OPC 10000-6 §6.5.2.3: \"All Access "
              "Tokens shall have a signature\"";
    else if(!bad && j.sig.len == 0)
        bad = "the AccessToken has an empty signature; OPC 10000-6 §6.5.2.3: \"All Access "
              "Tokens shall have a signature\"";
    bool known = alg_digest(alg) != NULL;
    bool verified = !bad && known && jws_verifies(alg, want->cert, token->data, j.signedLen, &j.sig);
    if(!bad && (verified || !known))
        bad = claims_problem((const char *)j.claims.data, j.claims.len, want, &issMissing);
    gds_buf_free(&j.head);
    gds_buf_free(&j.claims);
    gds_buf_free(&j.sig);
    if(bad) {
        (void)snprintf(why, whyLen, "%s", bad);
        return GA_FAIL;
    }
    if(known && !verified) {
        (void)snprintf(why, whyLen, "the %s signature does not verify with the ServiceCertificate",
                       alg);
        return GA_FAIL;
    }
    if(!known) {
        (void)snprintf(why, whyLen, "the token is signed with %s, which the Auditor cannot check; "
                                    "OPC 10000-6 §6.5.2.3 names no algorithm", alg);
        return GA_WARN;
    }
    if(issMissing) {
        (void)snprintf(why, whyLen, "the token names no issuer: OPC 10000-6 §6.5.2.3 marks iss as "
                                    "not required, RFC 7523 §3 demands it");
        return GA_WARN;
    }
    (void)snprintf(why, whyLen, "signed with %s", alg);
    return GA_PASS;
}
