/* OpenGDS - X.509 building blocks for the CA (internal to src/ca and the
 * signer). Every extension is built from ASN.1 objects, never from OpenSSL
 * configuration strings, so no record value is ever parsed as config.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_CA_X509_H
#define OPENGDS_CA_X509_H

#include <open62541/types.h>
#include <open62541/types_gds_generated.h>
#include <openssl/x509.h>

#include <stdbool.h>
#include <stdint.h>

#include "ca.h"
#include "common/buf.h"
#include "common/compiler.h"

/* keyUsage bits (RFC 5280 §4.2.1.3) */
#define CAX_KU_DIGITAL_SIGNATURE 0x01u
#define CAX_KU_NON_REPUDIATION   0x02u
#define CAX_KU_KEY_ENCIPHERMENT  0x04u
#define CAX_KU_DATA_ENCIPHERMENT 0x08u
#define CAX_KU_KEY_CERT_SIGN     0x20u
#define CAX_KU_CRL_SIGN          0x40u

/* RFC 5280 upper bound for a commonName */
#define CAX_MAX_CN 64

/* 20 random bytes, positive and non-zero (RFC 5280 §4.1.2.2). */
GDS_MUST_CHECK gds_status cax_set_random_serial(X509 *x, gds_buf *serialOut);
GDS_MUST_CHECK gds_status cax_set_validity(X509 *x, int64_t notBefore, int64_t notAfter);
/* CN (cut to CAX_MAX_CN bytes at a UTF-8 boundary) and optional O. */
GDS_MUST_CHECK gds_status cax_make_name(const UA_String *cn, const char *org, X509_NAME **out);
GDS_MUST_CHECK gds_status cax_add_basic_constraints(X509 *x, bool isCa);
GDS_MUST_CHECK gds_status cax_add_key_usage(X509 *x, unsigned bits);
GDS_MUST_CHECK gds_status cax_add_ext_key_usage(X509 *x, bool serverAuth, bool clientAuth);
/* subjectKeyIdentifier from x's key; authorityKeyIdentifier from issuer's
 * subjectKeyIdentifier (issuer NULL: self-signed, same as the subject's). */
GDS_MUST_CHECK gds_status cax_add_key_ids(X509 *x, X509 *issuer);
/* subjectAltName: URI = applicationUri, then one DNS or IP entry per
 * distinct DiscoveryUrl host. */
GDS_MUST_CHECK gds_status cax_add_san(X509 *x, const UA_ApplicationRecordDataType *rec);
/* Is every name that a certificate built from rec would get (the commonName,
 * the URI, each DNS and IP entry) already in the certificate der, or in one
 * built from had? The organization of the subject is the CA's configuration,
 * not the record's, and is not compared. cax_names_in_cert is false, too,
 * when rec is not a Client's and der may not be used as a server (it has an
 * extendedKeyUsage without id-kp-serverAuth). */
GDS_MUST_CHECK gds_status cax_names_in_cert(const UA_ApplicationRecordDataType *rec,
                                            const gds_buf *der, bool *covered);
GDS_MUST_CHECK gds_status cax_names_in_record(const UA_ApplicationRecordDataType *rec,
                                              const UA_ApplicationRecordDataType *had,
                                              bool *covered);
/* url without the "rcp+" of a reverse connect DiscoveryUrl (OPC 10000-12
 * §6.5.5); borrows url's memory. */
UA_String cax_forward_url(const UA_String *url);
/* Host of an opc.tcp / opc.https / https URL: gds_url_host
 * (common/url_host.h), which libgdsclient uses as well. */
GDS_MUST_CHECK gds_status cax_url_host(const UA_String *url, char *host, size_t hostLen,
                                       bool *isIp);
/* A new key of the issuer's kind: RSA of rsaBits, or the curve. GDS_ECRYPTO
 * when OpenSSL cannot, GDS_EINVAL for a value outside the enum. */
GDS_MUST_CHECK gds_status cax_new_key(gds_ca_issuer issuer, unsigned rsaBits, EVP_PKEY **out);
/* What the issuer signs certificates and CRLs with: SHA-256 (RSA, P-256,
 * Brainpool P-256), SHA-384 (P-384, Brainpool P-384), NULL (Ed25519, Ed448:
 * EdDSA takes no digest). A value outside the enum: SHA-256; no caller has
 * one. */
const EVP_MD *cax_issuer_md(gds_ca_issuer issuer);
/* What a request for this key is signed with: NULL for an Ed25519 or Ed448
 * key, else SHA-256. */
const EVP_MD *cax_req_md(EVP_PKEY *key);
/* Does the key have the issuer's algorithm: RSA, or the issuer's curve? */
bool cax_key_fits(EVP_PKEY *k, gds_ca_issuer issuer);
/* The one judgement of a CSR for a certificate of this issuer: the CA makes
 * it before it signs, opengdsd when the request arrives. The CSR is exact
 * DER, its key fits the CertificateType and its self-signature verifies
 * (proof of possession). GDS_EUNSUPPORTED: the key's algorithm, curve or
 * size or the signature's algorithm is not one the CA takes (OPC 10000-12
 * §7.9.3 Bad_NotSupported); GDS_ETOOBIG: longer than GDS_MAX_CSR_SIZE;
 * GDS_EINVAL: anything else is wrong with it. On GDS_OK the caller owns
 * *req and *pk. */
GDS_MUST_CHECK gds_status cax_check_csr(const gds_buf *der, gds_ca_issuer issuer, X509_REQ **req,
                                        EVP_PKEY **pk);
/* x's subjectPublicKeyInfo: the request's, copied as it is when it is in
 * the one encoding X509_set_pubkey(pk) would write (rsaEncryption with
 * NULL parameters and a DER RSAPublicKey, RFC 3279 §2.3.1; id-ecPublicKey
 * with the P-256 or P-384 curve OID and an uncompressed point, RFC 5480
 * §2.1.1, §2.2), else encoded from pk. pk is the key decoded from req.
 * The copy saves encoding the key through the provider again (perf
 * finding 2, docs/perf.md). */
GDS_MUST_CHECK gds_status cax_set_pubkey_from_req(X509 *x, X509_REQ *req, EVP_PKEY *pk);
GDS_MUST_CHECK gds_status cax_cert_der(X509 *x, gds_buf *out);
GDS_MUST_CHECK gds_status cax_crl_der(X509_CRL *c, gds_buf *out);

#endif
