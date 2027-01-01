/* OpenGDS - gdsctl verify-audit: one store against several signer journals
 * (UASM ask A8, issue #19).
 *
 * In a replicated deployment every node runs its own opengds-signer with
 * its own issuance journal, and all nodes share one store. The check:
 *   - the store's audit log chain verifies (gds_store_audit_verify);
 *   - every journal's chain verifies (gds_journal_read);
 *   - every certificate in the store is ISSUED in exactly one journal
 *     entry, with the same DER digest;
 *   - every ISSUED journal entry whose certificate is not in the store is
 *     reported as "signed, not committed" (the signer answered, but the
 *     store write never happened, for example across a failover).
 *
 * UnregisterApplication revokes an application's certificates and removes
 * them with its record (OPC 10000-12 §6.5.8). With CRLs
 * (gds_verify_audit_crl), an entry whose certificate is not in the store but
 * whose serial is on a CRL is "revoked, record removed": counted, not a
 * finding. A CRL counts only when the signature of a CA certificate with the
 * CRL's issuer name verifies; its age does not matter. The CA certificates
 * (a ca.der beside a journal, or the files the caller names) are believed as
 * they are: nothing ties them to the store. Whoever can write beside a
 * journal can therefore hide a finding, as by rewriting the journal itself.
 *
 * The journal names no issuer, so a serial on any of these CRLs does. The
 * built-in CA draws every serial at random (20 bytes), so two of its
 * certificates do not share one, whichever of its issuers signed them.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_GDSCTL_VERIFY_AUDIT_H
#define OPENGDS_GDSCTL_VERIFY_AUDIT_H

#include <stddef.h>
#include <stdint.h>

#include "common/limits.h"
#include "journal.h"
#include "store.h"

typedef enum {
    GDS_VA_STORE_AUDIT_BROKEN = 1, /* seq: first bad audit row */
    GDS_VA_JOURNAL_BROKEN,         /* journal, seq: first bad entry */
    GDS_VA_NOT_JOURNALLED,         /* serial, appId: in the store, in no journal */
    GDS_VA_SEVERAL_ENTRIES,        /* serial, journal, seq: one of several entries */
    GDS_VA_DIGEST_MISMATCH,        /* serial, journal, seq: store DER differs */
    GDS_VA_SIGNED_NOT_COMMITTED    /* serial, journal, seq, requestId */
} gds_va_kind;

typedef struct {
    gds_va_kind kind;
    size_t journal; /* index into the journals array, when it names one */
    int64_t seq;
    const uint8_t *serial;
    size_t serialLen;
    UA_Guid appId;
    UA_Guid requestId;
} gds_va_finding;

typedef void (*gds_va_report)(void *ctx, const gds_va_finding *f);

typedef struct {
    int64_t certificates;  /* in the store */
    int64_t auditRows;     /* in the store's audit log; -1 when the backend has none */
    int64_t issued;        /* ISSUED entries over all journals */
    int64_t findings;
} gds_va_summary;

/* GDS_OK when the check ran (findings are reported, not errors); an error
 * when the store or a journal could not be read at all. */
GDS_MUST_CHECK gds_status gds_verify_audit(gds_store *store, const char *const *journals,
                                           size_t nJournals, gds_va_report report, void *ctx,
                                           gds_va_summary *sum);

/* CRLs, and CA certificates, of one check: those beside 64 journals (seven CAs
 * each) and 64 named */
#define GDS_VA_MAX_CRL_FILES 512

/* Where the CRLs and the CA certificates that verify them are: DER files. */
typedef struct {
    const char *const *crls;
    size_t nCrls;
    const char *const *caCerts;
    size_t nCaCerts;
    /* Also ca.crl and ca.der in each journal's directory and in the
     * directories of its other issuers (a CA directory, docs/ca.md), where
     * they exist. */
    bool besideJournals;
} gds_va_crl_files;

typedef struct {
    size_t crls;     /* verified; 0: no revoked certificate can be told apart */
    int64_t revoked; /* entries "revoked, record removed" */
    /* when a CRL or CA certificate file made the check fail, else "" */
    char badFile[GDS_MAX_PATH];
    const char *why; /* what is wrong with badFile */
} gds_va_crl_result;

/* gds_verify_audit with CRLs; files NULL: none. A CRL or CA certificate that
 * cannot be read or does not verify is an error (res->badFile), before
 * anything is checked or reported: GDS_ENOTFOUND (a file that was named),
 * GDS_EIO, GDS_EINVAL (not DER of its kind), GDS_ECRYPTO (the signature),
 * GDS_ETOOBIG. */
GDS_MUST_CHECK gds_status gds_verify_audit_crl(gds_store *store, const char *const *journals,
                                               size_t nJournals, const gds_va_crl_files *files,
                                               gds_va_report report, void *ctx,
                                               gds_va_summary *sum, gds_va_crl_result *res);

#endif
