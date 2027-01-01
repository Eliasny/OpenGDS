/* OpenGDS - the CA slot (OpenGDS plan "CA"; docs/architecture.md "Split by
 * privilege"). opengdsd fills it with ca_ipc (forwarding to opengds-signer);
 * the signer fills it with ca_openssl or a plugin (UASM ceremony CA, HSM).
 *
 * Rules every backend keeps (decision G5, OPC 10000-12 §7.9.3):
 * - every certificate field comes from the registered record; the CSR gives
 *   only its public key, after its signature (proof of possession) checks;
 * - the CA private key never leaves the backend, except sealed to backup
 *   recipients that only the signer chooses (export_keys, ABI 6).
 *
 * Ownership: inputs are borrowed for the duration of the call. Output
 * buffers are owned by the caller (gds_buf_free).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_CA_H
#define OPENGDS_CA_H

#include <open62541/types.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>
#include <stdint.h>

#include "common/buf.h"
#include "common/compiler.h"

#define GDS_CA_ABI_VERSION 7u /* 2: revoke; 3: new_key_pair; 4: issuers; 5: token key;
                                 6: key export; 7: the issuers after
                                 GDS_CA_ISSUER_P384 */
/* Backends of an older version are accepted; the fields they lack are NULL. */
#define GDS_CA_ABI_MIN_VERSION 2u

typedef enum {
    GDS_CA_OP_SIGN_CSR = 1,
    GDS_CA_OP_NEW_KEY_PAIR = 2,
    GDS_CA_OP_REVOKE = 3,
    GDS_CA_OP_ISSUE_CRL = 4
} gds_ca_op;

/* What a certificate is issued for. requestId is the store's issuance
 * record id (the CertificateManager RequestId), so a backend can tie its own
 * records to the issuance (issue #13). */
typedef struct {
    const UA_Guid *requestId;
    const UA_ApplicationRecordDataType *record;
    UA_UInt32 certificateGroup; /* numeric NodeId in the GDS namespace */
    UA_UInt32 certificateType;  /* numeric NodeId in ns 0, e.g. RsaSha256ApplicationCertificateType */
} gds_ca_subject;

/* Issued certificate: DER, serial (big-endian, positive) and validity. */
typedef struct {
    gds_buf der;
    gds_buf serial;
    int64_t notBefore; /* Unix seconds */
    int64_t notAfter;
} gds_ca_issued;

void gds_ca_issued_clear(gds_ca_issued *c);

typedef struct gds_ca gds_ca;

/* The issuing CAs. The ECC SecurityPolicy profiles fix the issuer's curve
 * as well as the leaf's ("A CA that issues end entity Certificates shall
 * use P-256", ECC-nistP256, OPC 10000-7), so each ECC CertificateType has
 * an issuer of its own with a key on the type's curve (docs/ca.md).
 * RSA, P-256 and P-384 are always there in the built-in CA; each of the
 * others exists only where an administrator made its directory. */
typedef enum {
    GDS_CA_ISSUER_RSA = 0,  /* ApplicationCertificateType, RsaSha256ApplicationCertificateType */
    GDS_CA_ISSUER_P256 = 1, /* EccNistP256ApplicationCertificateType */
    GDS_CA_ISSUER_P384 = 2, /* EccNistP384ApplicationCertificateType */
    GDS_CA_ISSUER_BP256 = 3,   /* EccBrainpoolP256r1ApplicationCertificateType */
    GDS_CA_ISSUER_BP384 = 4,   /* EccBrainpoolP384r1ApplicationCertificateType */
    GDS_CA_ISSUER_ED25519 = 5, /* EccCurve25519ApplicationCertificateType */
    GDS_CA_ISSUER_ED448 = 6    /* EccCurve448ApplicationCertificateType */
} gds_ca_issuer;
#define GDS_CA_ISSUERS 7u
#define GDS_CA_ISSUERS_BASE 3u /* RSA, P-256, P-384: the built-in CA always has them */

/* "RSA", "P-256", "P-384", then the directory names; "?" for another value */
const char *gds_ca_issuer_name(gds_ca_issuer issuer);
/* The built-in CA's directory of the issuer in ca_dir ("nistP256", ...);
 * NULL for RSA, which is ca_dir itself, and for another value. */
const char *gds_ca_issuer_dir(gds_ca_issuer issuer);

/* The issuer of a CertificateType (numeric, ns 0); false: not issued. */
bool gds_ca_issuer_of(UA_UInt32 certType, gds_ca_issuer *out);

/* StartNewKeyPairRequest (OPC 10000-12 §7.9.4): the private key encoding */
typedef enum {
    GDS_CA_KEY_PFX = 1, /* PKCS #12 with the certificate and the CA certificate */
    GDS_CA_KEY_PEM = 2  /* PKCS #8, Base64 DER (RFC 5958) */
} gds_ca_key_format;

typedef struct {
    gds_ca_key_format format;
    /* PrivateKeyPassword; empty: the key is not encrypted. Borrowed; the
     * caller wipes it. */
    const gds_buf *password;
} gds_ca_keyreq;

/* A CA backend. Every function pointer except pre_sign, revoke and
 * new_key_pair is required. */
typedef struct {
    uint32_t abiVersion; /* GDS_CA_ABI_VERSION */
    /* Optional (NULL = allow). Called immediately before every signature.
     * A refusal (any status but GDS_OK) leaves no certificate and no store
     * change; GDS_ESTATE maps to Bad_InvalidState (issue #13). */
    gds_status (*pre_sign)(void *ctx, gds_ca_op op, const gds_ca_subject *subj);
    gds_status (*sign_csr)(void *ctx, const gds_ca_subject *subj, const gds_buf *csrDer,
                           gds_ca_issued *out);
    /* The CA certificate (DER), for trust lists and chains. */
    gds_status (*get_ca_cert)(void *ctx, gds_buf *out);
    /* The current CRL (DER). */
    gds_status (*get_crl)(void *ctx, gds_buf *out);
    void (*destroy)(void *ctx);
    /* Optional (NULL = GDS_EUNSUPPORTED). Put serial (big-endian, positive)
     * on the CRL and issue a new CRL; revoking a serial again changes
     * nothing and succeeds. */
    gds_status (*revoke)(void *ctx, const gds_buf *serial);
    /* ABI 3, optional. Generate a key pair and issue its certificate; *key
     * is the private key in kr->format (gds_buf_free_secret). NULL: the
     * core generates the key next to the backend and issues it through
     * sign_csr (gds_ca_new_key_pair). ca_ipc sets it to forward the call
     * to the signer, so keys are never generated in opengdsd. */
    gds_status (*new_key_pair)(void *ctx, const gds_ca_subject *subj, const gds_ca_keyreq *kr,
                               gds_ca_issued *out, gds_buf *key);
    /* ABI 4, optional, all three or none. The certificate and CRL of one
     * issuer, and revocation on its CRL; GDS_ENOTFOUND for an issuer the
     * backend does not have. NULL: the backend has only the RSA issuer,
     * served by get_ca_cert, get_crl and revoke. sign_csr picks the issuer
     * from subj->certificateType. */
    gds_status (*get_issuer_cert)(void *ctx, gds_ca_issuer issuer, gds_buf *out);
    gds_status (*get_issuer_crl)(void *ctx, gds_ca_issuer issuer, gds_buf *out);
    gds_status (*revoke_issuer)(void *ctx, gds_ca_issuer issuer, const gds_buf *serial);
    /* ABI 5, optional, both or none (NULL: GDS_EUNSUPPORTED). The
     * AuthorizationService token key (OPC 10000-12 §9.6; Elias 2026-11-09:
     * kept next to the CA keys). token_chain makes sure the key and its
     * certificate exist, the certificate issued by the RSA issuer for
     * serviceUri and not close to expiry, and returns the chain: that
     * certificate, then the issuer's (DER, back to back). token_sign signs
     * a JWS signing input (RFC 7515 §5.1; gds_ca_jws_input_ok has checked
     * it) with that key, RS256, and returns the signature. */
    gds_status (*token_chain)(void *ctx, const char *serviceUri, gds_buf *out);
    gds_status (*token_sign)(void *ctx, const gds_buf *input, gds_buf *sig);
    /* ABI 6, optional (NULL: GDS_EUNSUPPORTED). Every issuer's certificate,
     * private key and CRL, sealed to the X25519 recipients (ca_seal.h, the
     * "OGKX" format) for a backup (UASM, Elias 2026-11-09). In the signer
     * the recipients are the ones of its own --export-recipients file;
     * ca_ipc, in opengdsd, is called with none and forwards the request,
     * so opengdsd never picks them. */
    gds_status (*export_keys)(void *ctx, const uint8_t (*recipients)[32], size_t nRecipients,
                              gds_buf *out);
} gds_ca_backend;

/* Settings for the built-in OpenSSL backend (ca_openssl.c). Defaults are set
 * by gds_ca_config_init; see docs/ca.md for where each comes from. */
typedef struct {
    const char *dir;          /* CA state: key, certificate, CRL, serials (0700) */
    const char *caSubjectCN;  /* CA certificate common name; each ECC CA adds " " and its
                                 name, as gds_ca_issuer_name has it */
    const char *organization; /* O= of the CA and of issued certificates; may be NULL */
    unsigned caKeyBits;       /* RSA bits of a new CA key */
    unsigned caLifetimeDays;
    unsigned leafLifetimeDays;
    unsigned crlLifetimeDays;
    /* Required: passphrase of the CA key file, which is always encrypted
     * PKCS#8 (decision G6). From systemd credentials, never argv or env. */
    const gds_buf *keyPassphrase;
    /* Optional pre-connected socket for a CA plugin (issue #12), -1 = none.
     * The signer passes it through and never reads from it. */
    int pluginFd;
} gds_ca_config;

void gds_ca_config_init(gds_ca_config *cfg);

/* Open the CAs in cfg->dir, creating each key, self-signed certificate and
 * empty CRL on first use: RSA in cfg->dir, P-256 in cfg->dir/nistP256 and
 * P-384 in cfg->dir/nistP384, all under the same passphrase. Brainpool
 * P-256 and P-384, Curve25519 and Curve448 are opened, and on first use
 * made, only where cfg->dir/brainpoolP256r1, brainpoolP384r1, curve25519 or
 * curve448 exists. GDS_ESTATE, naming it on stderr, when one of these four
 * names is anything but a directory; GDS_EINVAL when caSubjectCN with the
 * CA's name is longer than a commonName can be. */
GDS_MUST_CHECK gds_status gds_ca_openssl_open(const gds_ca_config *cfg, gds_ca **out);
/* Wrap any backend (plugins, ca_ipc). Takes ownership of ctx. */
GDS_MUST_CHECK gds_status gds_ca_wrap(const gds_ca_backend *backend, void *ctx, gds_ca **out);
void gds_ca_close(gds_ca *ca);
/* The ctx of a CA that was wrapped with this destroy function, else NULL:
 * for a backend's own questions about its CA. */
void *gds_ca_ctx(const gds_ca *ca, void (*destroy)(void *ctx));

/* Calls pre_sign, then sign_csr. */
GDS_MUST_CHECK gds_status gds_ca_sign_csr(gds_ca *ca, const gds_ca_subject *subj,
                                          const gds_buf *csrDer, gds_ca_issued *out);
/* StartNewKeyPairRequest: a new key for the CertificateType (RSA 2048 for
 * the RSA types), its certificate issued from the record like any other
 * (pre_sign sees GDS_CA_OP_NEW_KEY_PAIR), and the private key encoded in
 * kr->format, encrypted with AES-256 under a non-empty password. *key is
 * owned by the caller (gds_buf_free_secret). */
GDS_MUST_CHECK gds_status gds_ca_new_key_pair(gds_ca *ca, const gds_ca_subject *subj,
                                              const gds_ca_keyreq *kr, gds_ca_issued *out,
                                              gds_buf *key);
/* The RSA issuer's certificate and CRL. */
GDS_MUST_CHECK gds_status gds_ca_get_ca_cert(gds_ca *ca, gds_buf *out);
GDS_MUST_CHECK gds_status gds_ca_get_crl(gds_ca *ca, gds_buf *out);
/* Any issuer's; GDS_ENOTFOUND when the backend lacks it. */
GDS_MUST_CHECK gds_status gds_ca_get_issuer_cert(gds_ca *ca, gds_ca_issuer issuer, gds_buf *out);
GDS_MUST_CHECK gds_status gds_ca_get_issuer_crl(gds_ca *ca, gds_ca_issuer issuer, gds_buf *out);
GDS_MUST_CHECK gds_status gds_ca_revoke_issuer(gds_ca *ca, gds_ca_issuer issuer,
                                               const gds_buf *serial);
/* The AccessToken signing key (backend token_chain / token_sign). */
#define GDS_CA_MAX_JWS_INPUT ((size_t)16 * 1024)
GDS_MUST_CHECK gds_status gds_ca_token_chain(gds_ca *ca, const char *serviceUri, gds_buf *out);
/* GDS_EINVAL unless input is a JWS signing input for RS256: base64url
 * header '.' base64url payload, the header a JSON object that starts
 * {"alg":"RS256". So the key signs nothing but AccessTokens. */
GDS_MUST_CHECK gds_status gds_ca_token_sign(gds_ca *ca, const gds_buf *input, gds_buf *sig);
bool gds_ca_jws_input_ok(const uint8_t *in, size_t len);
/* The backend's export_keys (GDS_EUNSUPPORTED without one). */
GDS_MUST_CHECK gds_status gds_ca_export_keys(gds_ca *ca, const uint8_t (*recipients)[32],
                                             size_t nRecipients, gds_buf *out);
/* Revoke the certificate with this serial (OPC 10000-12 §7.9.6). The caller
 * has checked that this CA issued it. */
GDS_MUST_CHECK gds_status gds_ca_revoke(gds_ca *ca, const gds_buf *serial);

#endif
