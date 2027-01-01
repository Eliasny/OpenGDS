/* OpenGDS frontends, shared base - what a person needs to see of an X.509
 * certificate or CRL (docs/ui-base.md, "Certificate viewer"). C on OpenSSL
 * and GLib, no GTK: the viewer (ogui_certview.h) and the trust list
 * comparison (ogui_trustdiff.h) are built on it, and the unit tests run
 * without a display.
 *
 * Every text is NUL-terminated and cut to fit; a field the certificate does
 * not have is an empty string. Names are printed RFC 2253 style, most
 * specific first ("CN=PLC 1, O=Plant 1"), with control characters escaped,
 * because a certificate comes from a device and is untrusted data.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_CERT_H
#define OPENGDS_UI_OGUI_CERT_H

#include <glib.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define OGUI_NAME_MAX 512
#define OGUI_SHORT_MAX 64
#define OGUI_THUMB_MAX 96 /* "4F 1A 9C ..." for SHA-256: 32 * 3 */
#define OGUI_MAX_SAN 8

typedef enum {
    OGUI_KEY_UNKNOWN = 0,
    OGUI_KEY_RSA,
    OGUI_KEY_EC,
    OGUI_KEY_EDDSA /* Ed25519, Ed448 */
} ogui_key_kind;

typedef struct {
    char subject[OGUI_NAME_MAX];
    char issuer[OGUI_NAME_MAX];
    char commonName[OGUI_SHORT_MAX * 2]; /* CN of the subject, for lists */
    char serial[OGUI_THUMB_MAX];         /* hex, bytes separated by spaces */
    time_t notBefore, notAfter;          /* UTC */
    ogui_key_kind keyKind;
    int keyBits;                     /* RSA modulus bits, or EC field bits */
    char key[OGUI_SHORT_MAX];        /* "RSA 2048", "P-256", "Brainpool 384", "Ed25519" */
    char signature[OGUI_SHORT_MAX];  /* "SHA-256", "SHA-384", ... */
    char applicationUri[OGUI_NAME_MAX]; /* first URI SubjectAltName */
    char dns[OGUI_MAX_SAN][OGUI_SHORT_MAX * 2];
    size_t dnsN;
    char ip[OGUI_MAX_SAN][OGUI_SHORT_MAX];
    size_t ipN;
    bool isCa;          /* basicConstraints cA */
    bool selfSigned;    /* subject == issuer and the signature verifies */
    bool keyCertSign, crlSign, digitalSignature, keyEncipherment, nonRepudiation, dataEncipherment;
    char sha1[OGUI_THUMB_MAX];   /* thumbprint, what OPC UA uses (12 §7.8.2.6) */
    char sha256[OGUI_THUMB_MAX];
} ogui_cert_info;

typedef struct {
    char issuer[OGUI_NAME_MAX];
    char issuerCommonName[OGUI_SHORT_MAX * 2]; /* CN of the issuer, for lists */
    time_t thisUpdate, nextUpdate; /* nextUpdate 0: none given */
    uint64_t crlNumber;            /* 0 when the CRL has no CRLNumber */
    bool hasCrlNumber;
    size_t entries;                /* revoked serials */
    /* a deltaCRLIndicator (RFC 5280 5.2.4) or an issuingDistributionPoint
     * (5.2.5): the list may not cover every certificate of the authority */
    bool partial;
} ogui_crl_info;

/* Parse DER (or PEM, one certificate) into *out. Returns false and leaves
 * *out zeroed if it is not a certificate. */
bool ogui_cert_parse(const unsigned char *data, size_t len, ogui_cert_info *out);
bool ogui_crl_parse(const unsigned char *data, size_t len, ogui_crl_info *out);

/* The key of a certificate request (PKCS #10, DER), named as a certificate's
 * is. false: not a request. A key that cannot be read: true with "",
 * OGUI_KEY_UNKNOWN and 0. */
bool ogui_csr_key(const unsigned char *der, size_t len, char key[OGUI_SHORT_MAX],
                  ogui_key_kind *kind, int *bits);

/* The library takes the certificate for a CA's (open62541 openSSLCheckCA):
 * basicConstraints cA, and a keyUsage with keyCertSign and cRLSign. */
gboolean ogui_cert_is_ca(GBytes *der);

/* Does this CRL list the certificate's serial number? (The caller checks
 * that the CRL belongs to the certificate's issuer.) */
bool ogui_crl_lists(const unsigned char *crl, size_t crlLen, const unsigned char *cert,
                    size_t certLen);

/* a is newer: by CRLNumber when both carry one, else by thisUpdate */
bool ogui_crl_newer(const ogui_crl_info *a, const ogui_crl_info *b);

/* The CRL names this certificate's subject as its issuer and the
 * certificate's key verifies the CRL's signature (the names are compared
 * first). FALSE when either does not parse. */
bool ogui_crl_signed_by(const unsigned char *crl, size_t crlLen, const unsigned char *ca,
                        size_t caLen);

typedef enum {
    OGUI_VALIDITY_OK = 0,
    OGUI_VALIDITY_NOT_YET,  /* notBefore in the future */
    OGUI_VALIDITY_EXPIRING, /* less than warnDays left */
    OGUI_VALIDITY_EXPIRED
} ogui_validity;

ogui_validity ogui_cert_validity(const ogui_cert_info *c, time_t now, int warnDays);

/* "22.12.2026" (or with time: "22.12.2026 10:42") in local time, the format
 * of the drawings. Empty for 0. */
void ogui_format_date(time_t t, bool withTime, char *out, size_t outLen);

/* "Expires in 6 days", "Expired 3 days ago", "Valid", "Not valid yet":
 * the Status column of the application list. */
void ogui_validity_text(const ogui_cert_info *c, time_t now, int warnDays, char *out,
                        size_t outLen);

#endif
