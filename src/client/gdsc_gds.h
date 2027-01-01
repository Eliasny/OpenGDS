/* OpenGDS libgdsclient - GDS Directory and CertificateManager wrappers, the
 * calls an Administration Component makes (OPC 10000-12 v1.05.07 §6.5,
 * §7.9; gdsadm push now, OpenGDS plan "Manual push now").
 * SPDX-License-Identifier: MPL-2.0
 *
 * Call gdsc_gds_bind once per session before any other call: it finds the
 * GDS namespace index and lets the client encode and decode the GDS
 * DataTypes. The GDS DataType table is process-wide (open62541 generated
 * types), so one process talks to one GDS at a time.
 * Every result is checked before use; outputs are owned by the caller. */
#ifndef OPENGDS_CLIENT_GDSC_GDS_H
#define OPENGDS_CLIENT_GDSC_GDS_H

#include <open62541/client.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>

#include "common/buf.h"
#include "common/compiler.h"
#include "common/limits.h"

#define GDSC_GDS_NS_URI "http://opcfoundation.org/UA/GDS/"

GDS_MUST_CHECK UA_StatusCode gdsc_gds_bind(UA_Client *c, UA_UInt16 *ns);

/* DefaultApplicationGroup of the GDS (12 §7.9.2, in the GDS namespace) */
UA_NodeId gdsc_gds_default_group(UA_UInt16 ns);

/* FindApplications (12 §6.5.4). *recs: UA_Array_delete with the GDS
 * ApplicationRecordDataType; at most GDS_MAX_QUERY_RECORDS. */
GDS_MUST_CHECK UA_StatusCode gdsc_find_applications(UA_Client *c, UA_UInt16 ns,
                                                    const char *applicationUri,
                                                    UA_ApplicationRecordDataType **recs,
                                                    size_t *n);

/* RegisterApplication (12 §6.5.6) */
GDS_MUST_CHECK UA_StatusCode gdsc_register_application(UA_Client *c, UA_UInt16 ns,
                                                       const UA_ApplicationRecordDataType *rec,
                                                       UA_NodeId *applicationId);

/* 12 §6.4 Table 3: FindApplications first; RegisterApplication only when the
 * GDS has no record with this ApplicationUri.
 *   Good                  registered; *applicationId is set
 *   Bad_EntryExists,      there is a record. *found is a copy of it, or stays
 *   Bad_AlreadyExists     empty when the GDS does not show it
 *   Bad_TooManyMatches    more than one record, "a fatal error" in Table 3;
 *                         this call has made none
 *   other                 the answer of RegisterApplication; or that of a
 *                         FindApplications after which it was not called, and
 *                         then *findFailed is true. A FindApplications that
 *                         answers with the record of another ApplicationUri
 *                         (compared byte for byte) is such a case:
 *                         Bad_UnexpectedError
 * RegisterApplication follows a failed FindApplications only when the Method
 * answers Bad_UserAccessDenied, Bad_NotSupported, Bad_NotImplemented,
 * Bad_MethodInvalid or Bad_NotExecutable: the GDS will not tell this caller.
 * found and findFailed may be NULL. Clear found afterwards. */
GDS_MUST_CHECK UA_StatusCode gdsc_register_new(UA_Client *c, UA_UInt16 ns,
                                               const UA_ApplicationRecordDataType *rec,
                                               UA_NodeId *applicationId,
                                               UA_ApplicationRecordDataType *found,
                                               bool *findFailed);

/* The one record with this ApplicationUri, compared byte for byte. Good with
 * *found empty: there is none. Bad_TooManyMatches: more than one.
 * Bad_UnexpectedError: the GDS answered with another application's record.
 * Other: FindApplications failed. Clear found afterwards. */
GDS_MUST_CHECK UA_StatusCode gdsc_find_record(UA_Client *c, UA_UInt16 ns,
                                              const UA_String *applicationUri,
                                              UA_ApplicationRecordDataType *found);

/* What of a GDS's record is not as in `own`, the record the application would
 * register (12 §6.4 Table 3): a bit for each field. A name of `own` has to be
 * among the record's names; DiscoveryUrls and ServerCapabilities are compared
 * without regard to their order. A ProductUri, DiscoveryUrls or
 * ServerCapabilities that `own` leaves empty is not compared. */
#define GDSC_RECORD_APPLICATION_TYPE 0x01u
#define GDSC_RECORD_APPLICATION_NAMES 0x02u
#define GDSC_RECORD_PRODUCT_URI 0x04u
#define GDSC_RECORD_DISCOVERY_URLS 0x08u
#define GDSC_RECORD_SERVER_CAPABILITIES 0x10u
unsigned gdsc_record_differs(const UA_ApplicationRecordDataType *gds,
                             const UA_ApplicationRecordDataType *own);

/* UnregisterApplication (12 §6.5.8); the GDS revokes the application's
 * certificates. */
GDS_MUST_CHECK UA_StatusCode gdsc_unregister_application(UA_Client *c, UA_UInt16 ns,
                                                         const UA_NodeId *applicationId);

/* RevokeCertificate (12 §7.9.6): cert (DER) must have been issued by this GDS
 * to applicationId. */
GDS_MUST_CHECK UA_StatusCode gdsc_revoke_certificate(UA_Client *c, UA_UInt16 ns,
                                                     const UA_NodeId *applicationId,
                                                     const gds_buf *cert);

/* StartSigningRequest (12 §7.9.3) then FinishRequest (§7.9.5) until the
 * request completes or pollSeconds pass (Bad_NothingToDo while pending).
 * certOut: the issued certificate; issuersOut[GDS_MAX_CHAIN_LEN]: its issuer
 * chain. A private key in the answer is refused: a CSR was sent. */
GDS_MUST_CHECK UA_StatusCode gdsc_sign_csr(UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId,
                                           const UA_NodeId *group, const UA_NodeId *certType,
                                           const gds_buf *csr, unsigned pollSeconds,
                                           gds_buf *certOut, gds_buf *issuersOut,
                                           size_t *issuersN);

/* GetCertificateGroups (12 v1.05.07 §7.9.7): the groups of an application.
 * *groups: UA_Array_delete with UA_TYPES_NODEID; at most GDS_MAX_GROUPS. */
#define GDSC_MAX_GROUPS 16
GDS_MUST_CHECK UA_StatusCode gdsc_get_certificate_groups(UA_Client *c, UA_UInt16 ns,
                                                         const UA_NodeId *appId,
                                                         UA_NodeId **groups, size_t *n);

/* GetCertificateStatus (12 v1.05.07 §7.9.10): does the certificate of this group and
 * type need an update? */
GDS_MUST_CHECK UA_StatusCode gdsc_get_certificate_status(UA_Client *c, UA_UInt16 ns,
                                                         const UA_NodeId *appId,
                                                         const UA_NodeId *group,
                                                         const UA_NodeId *certType,
                                                         bool *updateRequired);

/* StartSigningRequest (12 v1.05.07 §7.9.3): *requestId is copied out. */
GDS_MUST_CHECK UA_StatusCode gdsc_start_signing_request(UA_Client *c, UA_UInt16 ns,
                                                        const UA_NodeId *appId,
                                                        const UA_NodeId *group,
                                                        const UA_NodeId *certType,
                                                        const gds_buf *csr, UA_NodeId *requestId);
/* The same, with *answered as in gdsc_finish_request_answer. With false the
 * GDS may have the request, but there is no RequestId to ask with. */
GDS_MUST_CHECK UA_StatusCode gdsc_start_signing_request_answer(
    UA_Client *c, UA_UInt16 ns, const UA_NodeId *appId, const UA_NodeId *group,
    const UA_NodeId *certType, const gds_buf *csr, UA_NodeId *requestId, bool *answered);

/* One FinishRequest call (12 v1.05.07 §7.9.5): Bad_NothingToDo while the request is
 * pending. On Good the certificate and its issuer chain are copied out as in
 * gdsc_sign_csr; a private key in the answer is refused (a CSR was sent). */
GDS_MUST_CHECK UA_StatusCode gdsc_finish_request(UA_Client *c, UA_UInt16 ns,
                                                 const UA_NodeId *appId,
                                                 const UA_NodeId *requestId, gds_buf *certOut,
                                                 gds_buf *issuersOut, size_t *issuersN);
/* The same, and *answered tells the GDS's answer from a call that got none. With
 * true the status is FinishRequest's own result (or Bad_UnexpectedError for a
 * Good answer that cannot be used). With false there was none (a timeout, a
 * closed connection, a ServiceFault as for a lost session, an error in the
 * client): the request may have been completed all the same, so keep the
 * RequestId and the key and ask again. The status codes alone do not tell the
 * two apart. */
GDS_MUST_CHECK UA_StatusCode gdsc_finish_request_answer(UA_Client *c, UA_UInt16 ns,
                                                        const UA_NodeId *appId,
                                                        const UA_NodeId *requestId,
                                                        gds_buf *certOut, gds_buf *issuersOut,
                                                        size_t *issuersN, bool *answered);

/* GetTrustList (12 v1.05.07 §7.9.9): the NodeId of the application's TrustList. */
GDS_MUST_CHECK UA_StatusCode gdsc_get_trust_list_id(UA_Client *c, UA_UInt16 ns,
                                                    const UA_NodeId *appId,
                                                    const UA_NodeId *group, UA_NodeId *tl);

/* GetTrustList (12 §7.9.9) and read that TrustList (§7.8.2). */
GDS_MUST_CHECK UA_StatusCode gdsc_get_trust_list(UA_Client *c, UA_UInt16 ns,
                                                 const UA_NodeId *appId, const UA_NodeId *group,
                                                 UA_TrustListDataType *out);

/* QueryApplications (12 §6.5.10): one page of records with an identifier
 * greater than startingRecordId (0: from the start), no filters. *next is
 * the NextRecordId to continue with, 0 when there are no more.
 * *apps: UA_Array_delete with UA_TYPES_APPLICATIONDESCRIPTION. */
GDS_MUST_CHECK UA_StatusCode gdsc_query_applications(UA_Client *c, UA_UInt16 ns,
                                                     UA_UInt32 startingRecordId,
                                                     UA_UInt32 maxRecords,
                                                     UA_ApplicationDescription **apps, size_t *n,
                                                     UA_UInt32 *next);

/* UpdateApplication (12 §6.5.7): rec->applicationId names the record. */
GDS_MUST_CHECK UA_StatusCode gdsc_update_application(UA_Client *c, UA_UInt16 ns,
                                                     const UA_ApplicationRecordDataType *rec);

/* GetCertificates (12 v1.05.07 §7.9.8): the application's current
 * certificates, one per CertificateType, of `group` (NULL: every group).
 * *types and *certs have *n entries: UA_Array_delete them. */
GDS_MUST_CHECK UA_StatusCode gdsc_get_certificates(UA_Client *c, UA_UInt16 ns,
                                                   const UA_NodeId *appId, const UA_NodeId *group,
                                                   UA_NodeId **types, UA_ByteString **certs,
                                                   size_t *n);
/* The same, with *answered as in gdsc_finish_request_answer. The Method is
 * Optional (§7.9.2 Table 74): a GDS without it answers with a Bad status. */
GDS_MUST_CHECK UA_StatusCode gdsc_get_certificates_answer(UA_Client *c, UA_UInt16 ns,
                                                          const UA_NodeId *appId,
                                                          const UA_NodeId *group,
                                                          UA_NodeId **types, UA_ByteString **certs,
                                                          size_t *n, bool *answered);

#endif
