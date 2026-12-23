/* OpenGDS push engine - whom a trust list vouches for (push_trust.c).
 *
 * OPC 10000-12 v1.05.07 §7.8.2.8 (TrustListDataType): TrustedCertificates
 * holds the "ApplicationInstance and CA Certificates which are trusted",
 * IssuerCertificates the "CA Certificates which are necessary to validate
 * Certificates". A CA in the issuer list only completes a chain (OPC 10000-4
 * §6.1.3); what it issued is trusted when the chain reaches a trusted
 * certificate.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_PUSH_TRUST_H
#define OPENGDS_PUSH_TRUST_H

#include <open62541/types_generated.h>
#include <openssl/x509.h>

#include <stdbool.h>

#include "common/buf.h"
#include "common/compiler.h"

/* One DER certificate and nothing after it, NULL otherwise. X509_free it. */
X509 *push_cert_parse(const UA_ByteString *der);

/* Issued (and signed) by one of the CA certificates in cas */
bool push_cert_issued_by(X509 *x, const UA_ByteString *cas, size_t n);

/* The certificate der (parsed: x) is in TrustedCertificates, or a CA there
 * issued it, directly or through CAs of the issuer list (at most
 * GDS_MAX_CHAIN_LEN certificates are followed). Signatures only: an expired
 * or revoked certificate of a trusted CA counts as vouched for. */
bool push_trust_vouches(const UA_TrustListDataType *tl, const UA_ByteString *der, X509 *x);

/* The trust list as the input of a session (gdsc_session_cfg): views into
 * the list, which must outlive them */
typedef struct {
    gds_buf *trust;       /* TrustedCertificates, CA or not */
    size_t trustN;
    gds_buf *issuers;     /* IssuerCertificates */
    size_t issuerN;
    gds_buf *crls;        /* of both lists */
    size_t crlN;
    size_t issuersLeftOut; /* the session cannot take them (push_trust.c) */
} push_anchors;

/* Fails closed. Bad_CertificateUntrusted: no certificate is trusted, so no
 * Server can be (open62541 would accept any). Bad_CertificateRevocationUnknown:
 * a CRL is damaged (open62541 would skip it and those after it). A damaged
 * certificate is left out: it vouches for nobody. push_anchors_clear also
 * after a failure. */
GDS_MUST_CHECK UA_StatusCode push_anchors_init(push_anchors *a, const UA_TrustListDataType *tl);
void push_anchors_clear(push_anchors *a);

/* What a Server that got the list tl would say about our certificate (DER):
 * Good, or why it is refused (OPC 10000-4 §6.1.3: chain, trust, validity,
 * revocation). §7.7.2 Table 22: the update "shall include all Certificates
 * needed to trust the CertificateManager". Of a chain only the leaf counts:
 * a session sends no more, so tl has to complete it. Good when tl does not
 * set TrustedCertificates: the Server keeps those it has. */
GDS_MUST_CHECK UA_StatusCode push_trust_accepts(const UA_TrustListDataType *tl,
                                                const gds_buf *cert);

#endif
