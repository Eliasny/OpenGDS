/* OpenGDS frontends, shared base - compare two trust lists (docs/ui-base.md,
 * "Trust list comparison"). Used to show what a device holds against what
 * the GDS hands out, or a trust list before and after a change, before the
 * operator confirms it.
 *
 * A trust list is the four lists of an OPC UA TrustListDataType (OPC
 * 10000-12 §7.8.2.7): trusted certificates, trusted CRLs, issuer
 * certificates and issuer CRLs, each as DER blobs. Certificates are matched
 * by SHA-256 of their DER, CRLs by issuer name: two CRLs of the same issuer
 * are the same entry in two versions, and the one with the higher
 * CRLNumber (else the later thisUpdate) is newer.
 *
 * Pure C on OpenSSL, no GTK.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_TRUSTDIFF_H
#define OPENGDS_UI_OGUI_TRUSTDIFF_H

#include <stdbool.h>
#include <stddef.h>

#include "ogui_cert.h"

typedef struct {
    const unsigned char *data;
    size_t len;
} ogui_blob;

typedef struct {
    const ogui_blob *trustedCerts;
    size_t trustedCertsN;
    const ogui_blob *trustedCrls;
    size_t trustedCrlsN;
    const ogui_blob *issuerCerts;
    size_t issuerCertsN;
    const ogui_blob *issuerCrls;
    size_t issuerCrlsN;
} ogui_trust_list;

typedef enum {
    OGUI_TL_TRUSTED = 0, /* trusted certificates and their CRLs */
    OGUI_TL_ISSUER = 1   /* issuers only, not trusted by themselves */
} ogui_tl_part;

typedef enum {
    OGUI_DIFF_SAME = 0,   /* in both lists, the same */
    OGUI_DIFF_ONLY_A,     /* only in list A */
    OGUI_DIFF_ONLY_B,     /* only in list B */
    OGUI_DIFF_A_NEWER,    /* CRL in both, A's is newer */
    OGUI_DIFF_B_NEWER,    /* CRL in both, B's is newer */
    OGUI_DIFF_MOVED       /* certificate in both, trusted in one, issuer in the other */
} ogui_diff_state;

typedef struct {
    bool isCrl;
    ogui_tl_part part;       /* where A has it (B's for ONLY_B) */
    ogui_diff_state state;
    ogui_blob a, b;          /* the entry in each list; empty if absent */
    /* parsed facts of the entry (A's, or B's for ONLY_B); `parsed` false
     * if the bytes are neither a certificate nor a CRL */
    bool parsed;
    ogui_cert_info cert;     /* !isCrl */
    ogui_crl_info crl;       /* isCrl: of A's version, or B's for ONLY_B */
    ogui_crl_info crlB;      /* isCrl, in both: B's version */
} ogui_diff_row;

typedef struct {
    ogui_diff_row *rows;
    size_t n;
    size_t same, onlyA, onlyB, changed; /* changed: A_NEWER, B_NEWER, MOVED */
} ogui_trust_diff;

/* Compare A and B. Rows come trusted before issuers, certificates before
 * CRLs, each in A's order then B's. Returns false only when out of memory.
 * Free with ogui_trust_diff_clear. The blobs are borrowed, not copied:
 * keep both lists alive while the rows are used. */
bool ogui_trust_diff_compute(const ogui_trust_list *a, const ogui_trust_list *b,
                             ogui_trust_diff *out);
void ogui_trust_diff_clear(ogui_trust_diff *d);

/* "Only on the device", "Newer at the GDS", ... with the names of A and B. */
const char *ogui_diff_state_text(ogui_diff_state s, const char *nameA, const char *nameB,
                                 char *buf, size_t bufLen);

#endif
