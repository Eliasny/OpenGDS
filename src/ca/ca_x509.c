/* OpenGDS - X.509 building blocks for the CA.
 * SPDX-License-Identifier: MPL-2.0 */
#include "ca_x509.h"

#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "common/limits.h"
#include "common/url_host.h"
#include "common/banned.h"

#define SERIAL_BYTES 20

gds_status cax_set_random_serial(X509 *x, gds_buf *serialOut) {
    unsigned char b[SERIAL_BYTES];
    if(RAND_bytes(b, sizeof(b)) != 1)
        return GDS_ECRYPTO;
    b[0] &= 0x7fu; /* positive */
    if(b[0] == 0)
        b[0] = 1; /* non-zero, and always the full 20 octets */
    BIGNUM *bn = BN_bin2bn(b, sizeof(b), NULL);
    ASN1_INTEGER *ai = bn ? BN_to_ASN1_INTEGER(bn, NULL) : NULL;
    BN_free(bn);
    gds_status r = GDS_ECRYPTO;
    if(ai && X509_set_serialNumber(x, ai) == 1)
        r = serialOut ? gds_buf_dup(b, sizeof(b), serialOut) : GDS_OK;
    ASN1_INTEGER_free(ai);
    return r;
}

gds_status cax_set_validity(X509 *x, int64_t notBefore, int64_t notAfter) {
    if(notAfter <= notBefore)
        return GDS_EINVAL;
    if(!ASN1_TIME_set(X509_getm_notBefore(x), (time_t)notBefore) ||
       !ASN1_TIME_set(X509_getm_notAfter(x), (time_t)notAfter))
        return GDS_ECRYPTO;
    return GDS_OK;
}

gds_status cax_make_name(const UA_String *cn, const char *org, X509_NAME **out) {
    *out = NULL;
    if(!cn || cn->length == 0 || memchr(cn->data, 0, cn->length))
        return GDS_EINVAL;
    size_t len = cn->length;
    if(len > CAX_MAX_CN) {
        len = CAX_MAX_CN;
        /* never cut inside a UTF-8 sequence */
        while(len > 0 && (cn->data[len] & 0xC0u) == 0x80u)
            len--;
        if(len == 0)
            return GDS_EINVAL;
    }
    X509_NAME *n = X509_NAME_new();
    if(!n)
        return GDS_ENOMEM;
    if(X509_NAME_add_entry_by_NID(n, NID_commonName, MBSTRING_UTF8, cn->data, (int)len, -1,
                                  0) != 1 ||
       (org && org[0] &&
        X509_NAME_add_entry_by_NID(n, NID_organizationName, MBSTRING_UTF8,
                                   (const unsigned char *)org, -1, -1, 0) != 1)) {
        X509_NAME_free(n);
        return GDS_EINVAL;
    }
    *out = n;
    return GDS_OK;
}

gds_status cax_add_basic_constraints(X509 *x, bool isCa) {
    BASIC_CONSTRAINTS *bc = BASIC_CONSTRAINTS_new();
    if(!bc)
        return GDS_ENOMEM;
    bc->ca = isCa ? 0xFF : 0;
    int ok = X509_add1_ext_i2d(x, NID_basic_constraints, bc, 1, X509V3_ADD_REPLACE);
    BASIC_CONSTRAINTS_free(bc);
    return ok == 1 ? GDS_OK : GDS_ECRYPTO;
}

gds_status cax_add_key_usage(X509 *x, unsigned bits) {
    ASN1_BIT_STRING *ku = ASN1_BIT_STRING_new();
    if(!ku)
        return GDS_ENOMEM;
    int ok = 1;
    for(int i = 0; i < 9 && ok; i++)
        if(bits & (1u << i))
            ok = ASN1_BIT_STRING_set_bit(ku, i, 1);
    if(ok)
        ok = X509_add1_ext_i2d(x, NID_key_usage, ku, 1, X509V3_ADD_REPLACE);
    ASN1_BIT_STRING_free(ku);
    return ok == 1 ? GDS_OK : GDS_ECRYPTO;
}

gds_status cax_add_ext_key_usage(X509 *x, bool serverAuth, bool clientAuth) {
    EXTENDED_KEY_USAGE *eku = sk_ASN1_OBJECT_new_null();
    if(!eku)
        return GDS_ENOMEM;
    /* OBJ_nid2obj returns static objects: the stack is freed without them */
    int ok = 1;
    if(serverAuth)
        ok = sk_ASN1_OBJECT_push(eku, OBJ_nid2obj(NID_server_auth)) > 0;
    if(ok && clientAuth)
        ok = sk_ASN1_OBJECT_push(eku, OBJ_nid2obj(NID_client_auth)) > 0;
    if(ok)
        ok = X509_add1_ext_i2d(x, NID_ext_key_usage, eku, 0, X509V3_ADD_REPLACE) == 1;
    sk_ASN1_OBJECT_free(eku);
    return ok ? GDS_OK : GDS_ECRYPTO;
}

gds_status cax_add_key_ids(X509 *x, X509 *issuer) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    /* RFC 5280 §4.2.1.2 method (1): SHA-1 of the subjectPublicKey bits; an
     * identifier, not a security function */
    if(X509_pubkey_digest(x, EVP_sha1(), md, &mdLen) != 1)
        return GDS_ECRYPTO;
    ASN1_OCTET_STRING *skid = ASN1_OCTET_STRING_new();
    AUTHORITY_KEYID *akid = AUTHORITY_KEYID_new();
    gds_status r = GDS_ECRYPTO;
    if(!skid || !akid || ASN1_OCTET_STRING_set(skid, md, (int)mdLen) != 1)
        goto done;
    const ASN1_OCTET_STRING *issuerKid = issuer ? X509_get0_subject_key_id(issuer) : skid;
    if(!issuerKid) {
        r = GDS_EINVAL;
        goto done;
    }
    akid->keyid = ASN1_OCTET_STRING_dup(issuerKid);
    if(akid->keyid && X509_add1_ext_i2d(x, NID_subject_key_identifier, skid, 0,
                                        X509V3_ADD_REPLACE) == 1 &&
       X509_add1_ext_i2d(x, NID_authority_key_identifier, akid, 0, X509V3_ADD_REPLACE) == 1)
        r = GDS_OK;
done:
    ASN1_OCTET_STRING_free(skid);
    AUTHORITY_KEYID_free(akid);
    return r;
}

gds_status cax_url_host(const UA_String *url, char *host, size_t hostLen, bool *isIp) {
    return gds_url_host(url, host, hostLen, isIp);
}

static gds_status push_ia5(GENERAL_NAMES *gens, int type, const unsigned char *s, size_t len) {
    for(size_t i = 0; i < len; i++)
        if(s[i] < 0x21 || s[i] > 0x7e) /* IA5, printable, no spaces */
            return GDS_EINVAL;
    GENERAL_NAME *g = GENERAL_NAME_new();
    ASN1_IA5STRING *v = ASN1_IA5STRING_new();
    if(!g || !v || ASN1_STRING_set(v, s, (int)len) != 1) {
        GENERAL_NAME_free(g);
        ASN1_IA5STRING_free(v);
        return GDS_ENOMEM;
    }
    GENERAL_NAME_set0_value(g, type, v);
    if(sk_GENERAL_NAME_push(gens, g) <= 0) {
        GENERAL_NAME_free(g);
        return GDS_ENOMEM;
    }
    return GDS_OK;
}

static gds_status push_ip(GENERAL_NAMES *gens, const char *host) {
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(host);
    GENERAL_NAME *g = ip ? GENERAL_NAME_new() : NULL;
    if(!g) {
        ASN1_OCTET_STRING_free(ip);
        return GDS_EINVAL;
    }
    GENERAL_NAME_set0_value(g, GEN_IPADD, ip);
    if(sk_GENERAL_NAME_push(gens, g) <= 0) {
        GENERAL_NAME_free(g);
        return GDS_ENOMEM;
    }
    return GDS_OK;
}

static gds_status push_hosts(GENERAL_NAMES *gens, const UA_ApplicationRecordDataType *rec) {
    char seen[GDS_MAX_ARRAY_FIELD][GDS_MAX_HOST + 1];
    size_t nSeen = 0;
    if(rec->discoveryUrlsSize > GDS_MAX_ARRAY_FIELD)
        return GDS_ETOOBIG;
    for(size_t i = 0; i < rec->discoveryUrlsSize; i++) {
        char host[GDS_MAX_HOST + 1];
        bool isIp = false;
        gds_status r = cax_url_host(&rec->discoveryUrls[i], host, sizeof(host), &isIp);
        if(r != GDS_OK)
            return r;
        bool dup = false;
        for(size_t j = 0; j < nSeen && !dup; j++)
            dup = strcasecmp(seen[j], host) == 0;
        if(dup)
            continue;
        memcpy(seen[nSeen++], host, strlen(host) + 1);
        r = isIp ? push_ip(gens, host)
                 : push_ia5(gens, GEN_DNS, (const unsigned char *)host, strlen(host));
        if(r != GDS_OK)
            return r;
    }
    return GDS_OK;
}

UA_String cax_forward_url(const UA_String *url) {
    UA_String u = *url;
    if(u.length > 4 && strncasecmp((const char *)u.data, "rcp+", 4) == 0) {
        u.data += 4;
        u.length -= 4;
    }
    return u;
}

/* The hosts of the record's DiscoveryUrls, behind "rcp+" where it is one for
 * reverse connections. None for a Client: "For Clients the DomainNames are
 * omitted from the Certificate if they are not explicitly provided" (OPC
 * 10000-12 §7.9.4), and OpenGDS ignores the DomainNames argument. */
static gds_status push_record_hosts(GENERAL_NAMES *gens,
                                    const UA_ApplicationRecordDataType *rec) {
    UA_String urls[GDS_MAX_ARRAY_FIELD];
    size_t n = rec->applicationType == UA_APPLICATIONTYPE_CLIENT ? 0 : rec->discoveryUrlsSize;
    if(n > GDS_MAX_ARRAY_FIELD)
        return GDS_ETOOBIG;
    for(size_t i = 0; i < n; i++)
        urls[i] = cax_forward_url(&rec->discoveryUrls[i]);
    UA_ApplicationRecordDataType hosts = *rec; /* borrows everything */
    hosts.discoveryUrls = urls;
    hosts.discoveryUrlsSize = n;
    return push_hosts(gens, &hosts);
}

gds_status cax_add_san(X509 *x, const UA_ApplicationRecordDataType *rec) {
    if(rec->applicationUri.length == 0 || rec->applicationUri.length > GDS_MAX_APPLICATION_URI)
        return GDS_EINVAL;
    GENERAL_NAMES *gens = sk_GENERAL_NAME_new_null();
    if(!gens)
        return GDS_ENOMEM;
    gds_status r = push_ia5(gens, GEN_URI, rec->applicationUri.data, rec->applicationUri.length);
    if(r == GDS_OK)
        r = push_record_hosts(gens, rec);
    if(r == GDS_OK && X509_add1_ext_i2d(x, NID_subject_alt_name, gens, 0, X509V3_ADD_REPLACE) != 1)
        r = GDS_ECRYPTO;
    GENERAL_NAMES_free(gens);
    return r;
}

/* A certificate that holds only the names the record gives one */
static gds_status record_names(const UA_ApplicationRecordDataType *rec, X509 **out) {
    *out = NULL;
    if(rec->applicationNamesSize == 0)
        return GDS_EINVAL;
    X509 *x = X509_new();
    X509_NAME *name = NULL;
    gds_status r = x ? cax_make_name(&rec->applicationNames[0].text, NULL, &name) : GDS_ENOMEM;
    if(r == GDS_OK && X509_set_subject_name(x, name) != 1)
        r = GDS_ECRYPTO;
    if(r == GDS_OK)
        r = cax_add_san(x, rec);
    X509_NAME_free(name);
    if(r != GDS_OK) {
        X509_free(x);
        return r;
    }
    *out = x;
    return GDS_OK;
}

/* The subject's one commonName; NULL if it has none or several */
static const ASN1_STRING *common_name(const X509 *x) {
    const X509_NAME *n = X509_get_subject_name(x);
    int i = X509_NAME_get_index_by_NID(n, NID_commonName, -1);
    if(i < 0 || X509_NAME_get_index_by_NID(n, NID_commonName, i) >= 0)
        return NULL;
    return X509_NAME_ENTRY_get_data(X509_NAME_get_entry(n, i));
}

/* The same characters, however the two are encoded */
static bool same_text(const ASN1_STRING *a, const ASN1_STRING *b) {
    unsigned char *u = NULL, *v = NULL;
    int n = a ? ASN1_STRING_to_UTF8(&u, a) : -1, m = b ? ASN1_STRING_to_UTF8(&v, b) : -1;
    bool same = n >= 0 && n == m && memcmp(u, v, (size_t)n) == 0;
    OPENSSL_free(u);
    OPENSSL_free(v);
    return same;
}

static bool has_name(const GENERAL_NAMES *names, const GENERAL_NAME *want) {
    for(int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
        if(g->type != want->type)
            continue;
        if(g->type == GEN_URI && ASN1_STRING_cmp(g->d.ia5, want->d.ia5) == 0)
            return true;
        /* DNS names are case-insensitive (RFC 4343) */
        if(g->type == GEN_DNS && g->d.ia5->length == want->d.ia5->length &&
           strncasecmp((const char *)g->d.ia5->data, (const char *)want->d.ia5->data,
                       (size_t)g->d.ia5->length) == 0)
            return true;
        if(g->type == GEN_IPADD && ASN1_OCTET_STRING_cmp(g->d.ip, want->d.ip) == 0)
            return true;
    }
    return false;
}

static bool names_within(const X509 *want, const X509 *have) {
    GENERAL_NAMES *w = X509_get_ext_d2i(want, NID_subject_alt_name, NULL, NULL);
    GENERAL_NAMES *h = X509_get_ext_d2i(have, NID_subject_alt_name, NULL, NULL);
    bool in = w && h && same_text(common_name(want), common_name(have));
    for(int i = 0; in && i < sk_GENERAL_NAME_num(w); i++)
        in = has_name(h, sk_GENERAL_NAME_value(w, i));
    GENERAL_NAMES_free(w);
    GENERAL_NAMES_free(h);
    return in;
}

gds_status cax_names_in_cert(const UA_ApplicationRecordDataType *rec, const gds_buf *der,
                             bool *covered) {
    *covered = false;
    if(der->len == 0 || der->len > GDS_MAX_CERT_SIZE)
        return GDS_EINVAL;
    const unsigned char *p = der->data;
    X509 *have = d2i_X509(NULL, &p, (long)der->len);
    X509 *want = NULL;
    gds_status r = have ? record_names(rec, &want) : GDS_ECRYPTO;
    /* without the extension the key may be used for anything */
    if(r == GDS_OK)
        *covered = names_within(want, have) &&
                   (rec->applicationType == UA_APPLICATIONTYPE_CLIENT ||
                    (X509_get_extended_key_usage(have) & XKU_SSL_SERVER) != 0);
    X509_free(want);
    X509_free(have);
    return r;
}

gds_status cax_names_in_record(const UA_ApplicationRecordDataType *rec,
                               const UA_ApplicationRecordDataType *had, bool *covered) {
    *covered = false;
    X509 *want = NULL, *have = NULL;
    gds_status r = record_names(had, &have);
    if(r == GDS_OK)
        r = record_names(rec, &want);
    if(r == GDS_OK)
        *covered = names_within(want, have);
    X509_free(want);
    X509_free(have);
    return r;
}

/* ---- the CSR ---- */

/* The OpenSSL key type of the issuer's keys and, for "EC", the group as
 * EVP_PKEY_get_group_name names it; NULL for a value outside the enum. */
static const char *key_type(gds_ca_issuer issuer, const char **group) {
    *group = NULL;
    switch(issuer) {
    case GDS_CA_ISSUER_RSA:
        return "RSA";
    case GDS_CA_ISSUER_P256:
        *group = "prime256v1";
        return "EC";
    case GDS_CA_ISSUER_P384:
        *group = "secp384r1";
        return "EC";
    case GDS_CA_ISSUER_BP256:
        *group = "brainpoolP256r1";
        return "EC";
    case GDS_CA_ISSUER_BP384:
        *group = "brainpoolP384r1";
        return "EC";
    case GDS_CA_ISSUER_ED25519:
        return "ED25519";
    case GDS_CA_ISSUER_ED448:
        return "ED448";
    }
    return NULL;
}

gds_status cax_new_key(gds_ca_issuer issuer, unsigned rsaBits, EVP_PKEY **out) {
    *out = NULL;
    const char *group = NULL;
    const char *type = key_type(issuer, &group);
    if(!type)
        return GDS_EINVAL;
    if(issuer == GDS_CA_ISSUER_RSA)
        *out = EVP_PKEY_Q_keygen(NULL, NULL, type, (size_t)rsaBits);
    else if(group)
        *out = EVP_PKEY_Q_keygen(NULL, NULL, type, group);
    else
        *out = EVP_PKEY_Q_keygen(NULL, NULL, type);
    return *out ? GDS_OK : GDS_ECRYPTO;
}

const EVP_MD *cax_issuer_md(gds_ca_issuer issuer) {
    switch(issuer) {
    case GDS_CA_ISSUER_P384:
    case GDS_CA_ISSUER_BP384:
        return EVP_sha384();
    case GDS_CA_ISSUER_ED25519:
    case GDS_CA_ISSUER_ED448:
        return NULL;
    case GDS_CA_ISSUER_RSA:
    case GDS_CA_ISSUER_P256:
    case GDS_CA_ISSUER_BP256:
        break;
    }
    return EVP_sha256();
}

const EVP_MD *cax_req_md(EVP_PKEY *key) {
    return EVP_PKEY_is_a(key, "ED25519") || EVP_PKEY_is_a(key, "ED448") ? NULL : EVP_sha256();
}

bool cax_key_fits(EVP_PKEY *k, gds_ca_issuer issuer) {
    const char *group = NULL;
    const char *type = key_type(issuer, &group);
    if(!type || !EVP_PKEY_is_a(k, type))
        return false;
    if(!group)
        return true;
    char got[32] = {0};
    size_t len = 0;
    return EVP_PKEY_get_group_name(k, got, sizeof(got), &len) == 1 && strcmp(got, group) == 0;
}

/* RSA with 2048, 3072 or 4096 bits for the RSA types (OPC 10000-12
 * §7.8.4.9), the curve for the ECC types (§7.8.4.11 to §7.8.4.16); for
 * Curve25519 and Curve448 that is the signing key, Ed25519 or Ed448 */
static bool csr_key_fits(EVP_PKEY *pk, gds_ca_issuer issuer) {
    int bits = EVP_PKEY_get_bits(pk);
    return cax_key_fits(pk, issuer) &&
           (issuer != GDS_CA_ISSUER_RSA || bits == 2048 || bits == 3072 || bits == 4096);
}

/* For a key that does not decode: is it a damaged key of an algorithm the CA
 * takes, or one of another? */
static bool key_algorithm_known(X509_REQ *req) {
    X509_ALGOR *a = NULL;
    const ASN1_OBJECT *alg = NULL;
    const void *param = NULL;
    int ptype = V_ASN1_UNDEF;
    if(X509_PUBKEY_get0_param(NULL, NULL, NULL, &a, X509_REQ_get_X509_PUBKEY(req)) != 1 || !a)
        return false;
    X509_ALGOR_get0(&alg, &ptype, &param, a);
    int nid = OBJ_obj2nid(alg);
    if(nid != NID_X9_62_id_ecPublicKey || ptype != V_ASN1_OBJECT)
        return nid == NID_rsaEncryption || nid == NID_ED25519 || nid == NID_ED448;
    int curve = OBJ_obj2nid(param);
    return curve == NID_X9_62_prime256v1 || curve == NID_secp384r1 ||
           curve == NID_brainpoolP256r1 || curve == NID_brainpoolP384r1;
}

static bool signature_algorithm_known(const X509_REQ *req) {
    int md = NID_undef, key = NID_undef;
    return OBJ_find_sigid_algs(X509_REQ_get_signature_nid(req), &md, &key) == 1;
}

gds_status cax_check_csr(const gds_buf *der, gds_ca_issuer issuer, X509_REQ **reqOut,
                         EVP_PKEY **pkOut) {
    *reqOut = NULL;
    *pkOut = NULL;
    if(der->len == 0 || der->len > GDS_MAX_CSR_SIZE)
        return der->len ? GDS_ETOOBIG : GDS_EINVAL;
    const unsigned char *p = der->data;
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)der->len);
    if(!req)
        return GDS_EINVAL;
    gds_status r = GDS_EINVAL;
    EVP_PKEY *pk = NULL;
    if(p != der->data + der->len)
        goto done; /* trailing bytes */
    pk = X509_REQ_get_pubkey(req);
    if(!pk)
        r = key_algorithm_known(req) ? GDS_EINVAL : GDS_EUNSUPPORTED;
    else if(!csr_key_fits(pk, issuer) || !signature_algorithm_known(req))
        r = GDS_EUNSUPPORTED;
    else if(X509_REQ_verify(req, pk) == 1)
        r = GDS_OK;
done:
    if(r != GDS_OK) {
        EVP_PKEY_free(pk);
        X509_REQ_free(req);
    } else {
        *pkOut = pk;
        *reqOut = req;
    }
    return r;
}

/* The SubjectPublicKeyInfo parameters X509_set_pubkey writes: NULL for
 * rsaEncryption, the curve OID for id-ecPublicKey. */
/* RSAPublicKey in DER: the generic decoder's own DER encoding of it is
 * byte for byte the same (no long-form or indefinite lengths). */
static bool rsa_bits_der(const unsigned char *bits, int len) {
    const unsigned char *p = bits;
    ASN1_SEQUENCE_ANY *seq = d2i_ASN1_SEQUENCE_ANY(NULL, &p, len);
    unsigned char *again = NULL;
    int n = seq && p == bits + len && sk_ASN1_TYPE_num(seq) == 2
                ? i2d_ASN1_SEQUENCE_ANY(seq, &again)
                : -1;
    bool ok = n == len && again && memcmp(again, bits, (size_t)len) == 0;
    OPENSSL_free(again);
    sk_ASN1_TYPE_pop_free(seq, ASN1_TYPE_free);
    return ok;
}

/* What X509_set_pubkey would write for the key: rsaEncryption with NULL
 * parameters and a DER RSAPublicKey, or id-ecPublicKey with a named curve
 * (P-256 or P-384) and an uncompressed point. */
static bool spki_canonical(const ASN1_OBJECT *alg, int ptype, const void *pval,
                           const unsigned char *bits, int len) {
    int nid = OBJ_obj2nid(alg);
    if(nid == NID_rsaEncryption)
        return ptype == V_ASN1_NULL && rsa_bits_der(bits, len);
    if(nid != NID_X9_62_id_ecPublicKey || ptype != V_ASN1_OBJECT)
        return false;
    int curve = OBJ_obj2nid(pval);
    int point = curve == NID_X9_62_prime256v1 ? 65 : curve == NID_secp384r1 ? 97 : 0;
    return len == point && bits[0] == 0x04; /* POINT_CONVERSION_UNCOMPRESSED */
}

gds_status cax_set_pubkey_from_req(X509 *x, X509_REQ *req, EVP_PKEY *pk) {
    const unsigned char *bits = NULL;
    int bitsLen = 0;
    X509_ALGOR *alg = NULL;
    const ASN1_OBJECT *algObj = NULL;
    const void *pval = NULL;
    int ptype = V_ASN1_UNDEF;
    if(X509_PUBKEY_get0_param(NULL, &bits, &bitsLen, &alg, X509_REQ_get_X509_PUBKEY(req)) != 1 ||
       !alg || !bits || bitsLen <= 0)
        return GDS_EINVAL;
    X509_ALGOR_get0(&algObj, &ptype, &pval, alg);
    if(!algObj || !spki_canonical(algObj, ptype, pval, bits, bitsLen))
        return X509_set_pubkey(x, pk) == 1 ? GDS_OK : GDS_ECRYPTO;
    ASN1_OBJECT *o = OBJ_dup(algObj);
    ASN1_OBJECT *curve = ptype == V_ASN1_OBJECT ? OBJ_dup(pval) : NULL;
    unsigned char *copy = OPENSSL_memdup(bits, (size_t)bitsLen);
    /* set0_param takes o, curve and copy only when it succeeds */
    if(!o || (ptype == V_ASN1_OBJECT && !curve) || !copy ||
       X509_PUBKEY_set0_param(X509_get_X509_PUBKEY(x), o, ptype, curve, copy, bitsLen) != 1) {
        ASN1_OBJECT_free(o);
        ASN1_OBJECT_free(curve);
        OPENSSL_free(copy);
        return GDS_ENOMEM;
    }
    return GDS_OK;
}

gds_status cax_cert_der(X509 *x, gds_buf *out) {
    memset(out, 0, sizeof(*out));
    int n = i2d_X509(x, NULL);
    if(n <= 0)
        return GDS_ECRYPTO;
    if((size_t)n > GDS_MAX_CERT_SIZE)
        return GDS_ETOOBIG;
    out->data = malloc((size_t)n);
    if(!out->data)
        return GDS_ENOMEM;
    unsigned char *p = out->data;
    if(i2d_X509(x, &p) != n) {
        gds_buf_free(out);
        return GDS_ECRYPTO;
    }
    out->len = (size_t)n;
    return GDS_OK;
}

gds_status cax_crl_der(X509_CRL *c, gds_buf *out) {
    memset(out, 0, sizeof(*out));
    int n = i2d_X509_CRL(c, NULL);
    if(n <= 0)
        return GDS_ECRYPTO;
    if((size_t)n > GDS_MAX_CRL_SIZE)
        return GDS_ETOOBIG;
    out->data = malloc((size_t)n);
    if(!out->data)
        return GDS_ENOMEM;
    unsigned char *p = out->data;
    if(i2d_X509_CRL(c, &p) != n) {
        gds_buf_free(out);
        return GDS_ECRYPTO;
    }
    out->len = (size_t)n;
    return GDS_OK;
}
