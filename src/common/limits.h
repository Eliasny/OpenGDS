/* OpenGDS - upper bounds for every input (docs/architecture.md, limits table).
 * Configuration may lower these, never raise them.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_COMMON_LIMITS_H
#define OPENGDS_COMMON_LIMITS_H

#include <stddef.h>
#include <stdint.h>

#define GDS_MAX_CSR_SIZE          ((size_t)16 * 1024)
#define GDS_MAX_CERT_SIZE         ((size_t)16 * 1024)
/* Certificate serial (RFC 5280 §4.1.2.2: at most 20 octets; room for others) */
#define GDS_MAX_SERIAL_SIZE       ((size_t)64)
#define GDS_MAX_CHAIN_LEN         ((size_t)8)
/* A certificate and its CA certificates as sent in the SenderCertificate of
 * OpenSecureChannel: it has to fit into one chunk of at least 8192 bytes (OPC
 * 10000-6 §6.7.2.3), less the headers and the encrypted answer */
#define GDS_MAX_SENT_CHAIN_BYTES  ((size_t)6144)
#define GDS_MAX_KEY_SIZE          ((size_t)16 * 1024)
/* StartNewKeyPairRequest PrivateKeyPassword (UTF-8 bytes) */
#define GDS_MAX_KEY_PASSWORD      ((size_t)256)
/* Key pair requests whose password or key waits in opengdsd memory */
#define GDS_MAX_KEYPAIR_REQUESTS  ((size_t)64)
#define GDS_MAX_CRL_SIZE          ((size_t)1024 * 1024)
#define GDS_MAX_TRUSTLIST_SIZE    ((size_t)4 * 1024 * 1024)
#define GDS_MAX_TRUSTLIST_ENTRIES ((size_t)1000)
#define GDS_MAX_STRING            ((size_t)4096)
#define GDS_MAX_APPLICATION_URI   ((size_t)1024)
#define GDS_MAX_ARRAY_FIELD       ((size_t)32)
/* One domain name (RFC 1035 §3.1: 255 octets encoded, 253 characters) */
#define GDS_MAX_DOMAIN_NAME       ((size_t)253)
#define GDS_MAX_QUERY_RECORDS     ((size_t)1000)
#define GDS_MAX_TL_HANDLES        ((size_t)4)
#define GDS_MAX_PENDING_PER_APP   ((size_t)4)
/* Requests waiting for an administrator (spike 1, decision D1) */
#define GDS_MAX_PENDING_APPROVALS 10000u
#define GDS_MAX_PATH              ((size_t)1024)
/* Servers the push engine manages (store push_targets) */
#define GDS_MAX_PUSH_TARGETS      ((size_t)100000)
/* Encoded ApplicationRecordDataType: URI + names + 32 URLs + capabilities */
#define GDS_MAX_RECORD_SIZE       ((size_t)256 * 1024)

/* One message on a connection, the same for the server and every client of
 * OpenGDS (common/ua_limits.h): what one sends the other takes. The library
 * holds what it sends against these too, so an answer that can grow is cut to
 * GDS_MAX_PAGE_BYTES; the rest of a message stands in the quarter above. */
#define GDS_MSG_CHUNK_SIZE        ((uint32_t)64 * 1024)
#define GDS_MAX_PAGE_BYTES        ((size_t)1024 * 1024)
#define GDS_MSG_MAX_SIZE          ((uint32_t)1280 * 1024)
/* a full message in chunks of 4096 bytes, half the smallest buffer the
 * library takes (8192) */
#define GDS_MSG_MAX_CHUNKS        ((uint32_t)320)
/* a Publish answer: 16 events of the largest audit record are within a page */
#define GDS_MAX_NOTIFICATIONS     ((uint32_t)16)

#endif
