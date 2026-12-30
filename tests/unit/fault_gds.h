/* OpenGDS tests: a GDS inside the test program that a test can make misbehave,
 * and a relay in front of it that can lose an answer. For the clients: the pull
 * agent (test_pull_agent.c) and the frontends' session (tests/ui).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_TEST_FAULT_GDS_H
#define OPENGDS_TEST_FAULT_GDS_H

#include <open62541/types.h>

#include <stdbool.h>

#include "common/buf.h"

#define FAULT_GDS_URI "urn:opengds:test:fault-gds"
/* DiscoveryAdmin and CertificateAuthorityAdmin */
#define FAULT_GDS_USER "registrar"
#define FAULT_GDS_PASSWORD "fault-gds-test-pw"

/* Zeroed: a GDS that behaves */
typedef struct {
    bool cutFinish;      /* FinishRequest delivers, and the connection breaks before the answer */
    bool forgetFinished; /* FinishRequest: a RequestId that was delivered is unknown (§7.9.5) */
    bool noIssuers;      /* FinishRequest: Good, without IssuerCertificates */
    bool otherCert;      /* FinishRequest: Good, with a certificate for another key */
    UA_StatusCode finish;          /* FinishRequest: this result, and nothing happens */
    UA_StatusCode getCertificates; /* GetCertificates: this result */
    UA_Int32 readMax; /* TrustList Read: at most so many bytes at a time */
    bool readTooMuch; /* TrustList Read: one byte more than asked for */
    bool readEndless; /* TrustList Read: a byte at a time, and no end */
    bool emptyList;   /* TrustList Read: a list without any certificate */
    bool nullEnd;     /* TrustList Read: the end is a Null Variant */
    bool cutGetCerts; /* GetCertificates: the connection breaks before the answer */
    bool cutRead;     /* TrustList Read: the connection breaks before the answer */
    unsigned slowFinishMs; /* FinishRequest: delivers, but takes so long */
    UA_StatusCode start;   /* StartSigningRequest: this result, and nothing happens */
    bool nullKey;          /* FinishRequest: PrivateKey is a Null Variant (§7.9.5) */
    bool cutStart; /* StartSigningRequest: the connection breaks before the answer */
    unsigned slowStartMs; /* StartSigningRequest: takes so long */
    bool updateRequired;  /* GetCertificateStatus: UpdateRequired is TRUE */
    int hideFinds;        /* FindApplications: so many of the next answers are empty */
    bool twoRecords;      /* FindApplications: the record twice */
    UA_StatusCode find;   /* FindApplications: this result */
    bool cutFind;         /* FindApplications: the connection breaks before the answer */
    bool badFind;         /* FindApplications: Good, with a String for the records */
    bool otherUri;        /* FindApplications: the ApplicationUri in another letter case */
    UA_StatusCode findBits; /* FindApplications: the records, with this status, not Bad */
    /* FinishRequest: Good; this may change its outputs (§7.9.5): certificate,
     * privateKey, issuerCertificates */
    UA_StatusCode (*answer)(UA_Variant *output);
    /* TrustList Read: this encoded TrustListDataType */
    const UA_ByteString *list;
} gds_faults;

/* The calls since the last fault_gds_set */
typedef struct {
    int start, finish, getCertificates, status, open, read;
    int find, reg; /* FindApplications, RegisterApplication */
} gds_calls;

/* One GDS per process: port and port + 1 (the relay) on 127.0.0.1, files in
 * dir, every request approved. false: it does not run (see stderr). */
bool fault_gds_start(const char *dir, UA_UInt16 port);
void fault_gds_stop(void);

/* The relay's URL, the GDS's own certificate (what a client has to trust) and
 * its CA's */
const char *fault_gds_url(void);
const gds_buf *fault_gds_cert(void);
const gds_buf *fault_gds_ca(void);
/* The CA's private key file (PEM) and its passphrase, to issue what the GDS
 * itself would not */
const char *fault_gds_ca_key(const char **passphrase);
/* The DefaultApplicationGroup's TrustList */
UA_NodeId fault_gds_trust_list(void);

/* What goes wrong from now on; the calls count from 0 again */
void fault_gds_set(gds_faults f);
gds_calls fault_gds_calls(void);
/* The CertificateRequest of the last StartSigningRequest */
bool fault_gds_last_csr(gds_buf *out);
/* The TrustList's LastUpdateTime; 0 = DateTime.MinValue */
bool fault_gds_list_time(UA_DateTime t);

#endif
