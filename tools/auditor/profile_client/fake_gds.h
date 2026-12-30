/* OpenGDS Auditor client profile - the fake GDS (Auditor plan profile_client/fake_gds.c).
 *
 * A minimal GDS of its own, not OpenGDS: it has to break the rules on cue,
 * which a correct GDS never does. It runs inside gdsaudit on the Auditor's
 * thread (no server thread), records every method call the client makes and
 * answers according to the current fg_behaviour (faults.c).
 *
 * TEST FIXTURE: in-memory records, a test CA marked "OpenGDS Auditor TEST",
 * loopback only unless listenAny. One instance per process.
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef GDSAUDIT_FAKE_GDS_H
#define GDSAUDIT_FAKE_GDS_H

#include <open62541/server.h>
#include <open62541/types.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>
#include <stddef.h>

#include "common/buf.h"
#include "test_ca.h"
#include "x509util.h"

typedef enum {
    FG_M_FIND = 0,
    FG_M_REGISTER,
    FG_M_GROUPS,
    FG_M_STATUS,
    FG_M_SIGN,        /* StartSigningRequest */
    FG_M_NEWKEYPAIR,  /* StartNewKeyPairRequest */
    FG_M_FINISH,
    FG_M_TRUSTLIST,   /* GetTrustList */
    FG_M_TL_OPEN,
    FG_M_TL_READ,
    FG_M_TL_CLOSE,
    FG_M_COUNT
} fg_method;

const char *fg_method_name(fg_method m);

#define FG_MAX_URI 256
#define FG_NO_SESSION ((size_t)-1)

typedef enum { FG_TOKEN_ANONYMOUS = 0, FG_TOKEN_USERNAME, FG_TOKEN_X509, FG_TOKEN_OTHER } fg_token;

/* One session the client activated (12 §6.3, Annex G.1). */
typedef struct {
    UA_NodeId id;
    UA_MessageSecurityMode mode;  /* of the SecureChannel it runs on */
    char policy[128];             /* SecurityPolicy URI of that channel */
    fg_token token;
    char certUri[FG_MAX_URI];     /* SAN URI of the channel's client certificate */
    char certTp[X509_THUMBPRINT_LEN]; /* its thumbprint, "" if there is none */
    double tOpen, tClose;         /* monotonic ms */
    bool closed;                  /* CloseSession or timeout */
    bool killed;                  /* closed by the fake GDS (CLI-FLT-09) */
    char user[64];                /* UserName token: the user name */
} fg_session;

/* One SecureChannel a client opened, discovery included (12 §6.3). */
typedef struct {
    UA_UInt32 id;
    double tOpen, tClose; /* monotonic ms */
    bool closed;          /* by the client, with its connection, or by a timeout */
} fg_channel;

/* What FinishRequest issues (CLI-FLT-03..06) */
typedef enum {
    FG_ISSUE_GOOD = 0,
    FG_ISSUE_UNTRUSTED, /* signed by FG_CA_OTHER, which no list holds */
    FG_ISSUE_WRONG_KEY, /* a certificate for another key pair */
    FG_ISSUE_WRONG_URI, /* SAN URI of another application */
    FG_ISSUE_EXPIRED,   /* notAfter in the past */
    FG_ISSUE_ROGUE,     /* signed by FG_CA_ROGUE (the rogue GDS hands it out) */
    FG_ISSUE_BAD_CHAIN, /* recorded only: a good certificate in an over-long answer */
    FG_ISSUE_INTERMEDIATE, /* signed by ca-int, an intermediate under the GDS CA */
    FG_ISSUE_SHORT      /* valid, but expires issueLifetimeS after issue (CLI-REN-03) */
} fg_issue;

/* Content of the trust list the TrustList file serves (CLI-TL-03..06) */
typedef enum {
    FG_TL_MAIN = 0,  /* the GDS CA and its CRL */
    FG_TL_WITH_X,    /* plus CA X in TrustedCertificates */
    FG_TL_ISSUER_Y,  /* plus CA Y in IssuerCertificates only */
    FG_TL_ROGUE      /* only the rogue CA (what a rogue GDS would serve) */
} fg_tl;

/* The CAs of the fixture (TEST CAs, one directory each below workDir) */
typedef enum { FG_CA_MAIN = 0, FG_CA_X, FG_CA_Y, FG_CA_OTHER, FG_CA_ROGUE, FG_CA_COUNT } fg_ca_id;

/* The certificate the fake GDS presents (CLI-TRU-*) */
typedef enum {
    FG_ID_MAIN = 0, /* from the GDS CA the client was told to trust */
    FG_ID_ROGUE,    /* from FG_CA_ROGUE, which the client does not trust */
    FG_ID_REVOKED,  /* from the GDS CA, revoked in the CRL handed to the client */
    FG_ID_EXPIRED,  /* from the GDS CA, expired */
    FG_ID_WRONGURI, /* from the GDS CA, SAN URI not the GDS ApplicationUri */
    FG_ID_WRONGHOST, /* from the GDS CA, naming another host than the URL's */
    FG_ID_COUNT
} fg_identity;

/* One method call as the client made it. Owned by the fake GDS. */
typedef struct {
    fg_method method;
    UA_StatusCode result;   /* what the fake GDS answered */
    double tMs;             /* monotonic time of the call */
    char appUri[FG_MAX_URI]; /* ApplicationUri of the record the call names ("" if none) */
    /* that record as registered, ServerCapabilities and every DiscoveryUrl
     * included; NULL if none. The fake GDS never changes or drops one. */
    const UA_ApplicationRecordDataType *record;
    gds_buf csr;            /* StartSigningRequest: CertificateRequest exactly as sent */
    UA_NodeId group;        /* CertificateGroupId argument (Sign, NewKeyPair) */
    UA_NodeId certType;     /* CertificateTypeId argument (Sign, NewKeyPair) */
    gds_buf args;           /* every ByteString/String input, concatenated (leak scans) */
    size_t session;         /* index for fg_session_at, FG_NO_SESSION if unknown */
    UA_NodeId requestId;    /* StartSigningRequest result, FinishRequest argument */
    size_t bytes;           /* TrustList.Read: bytes returned */
    gds_buf issued;         /* FinishRequest Good: the certificate returned */
    double hungMs;          /* FinishRequest held back this long (hangFinishMs) */
    bool clientGone;        /* the client process ended while the call was held back */
    fg_issue issueMode;     /* how it was made (FG_ISSUE_GOOD: a valid one) */
} fg_event;

/* How the fake GDS answers. Set per cycle by faults.c. */
typedef struct {
    long approveAfter;          /* FinishRequest answers Bad_NothingToDo this many times */
    bool forceUpdateRequired;   /* GetCertificateStatus always returns TRUE */
    UA_StatusCode signResult;   /* not Good: StartSigningRequest answers with this code */
    UA_StatusCode finishResult; /* not Good: FinishRequest rejects the request for good */
    size_t tlReadMax;           /* not 0: TrustList.Read returns at most this many bytes */
    bool tlChanged;             /* the trust list changes (new LastUpdateTime) for this cycle */
    fg_issue issue;
    fg_tl tl;
    fg_identity identity;       /* not MAIN: the server restarts with that certificate */
    bool tlRevokes;             /* the GDS CA's CRL in the list revokes fg_set_revoked_cert's */
    bool tlGarbage;             /* the trust list file is truncated, an array length too big */
    bool tlOverRead;            /* Read returns more than Length: another (rogue) list */
    size_t hugeIssuers;         /* not 0: FinishRequest IssuerCertificates has this many entries */
    bool closeSessions;         /* each session is closed by the GDS after its first call */
    bool dropAfterSign;         /* after StartSigningRequest: close the session, forget the request */
    bool tlDropAfterRead;       /* close the session after the first TrustList.Read */
    unsigned hangFinishMs;      /* FinishRequest does not answer for this long (or until the client is gone) */
    double updateFrequencyMs;   /* TrustList UpdateFrequency (12 §7.8.2.1); 0: none */
    long issueLifetimeS;        /* FG_ISSUE_SHORT: the certificate expires this long after issue */
    bool refuseAnonymous;       /* ActivateSession refuses Anonymous (credentials needed) */
} fg_behaviour;

typedef struct {
    const char *workDir;   /* CA, identity and client files go below it */
    long port;
    bool listenAny;
    const char *user;      /* registrar credentials the client is given */
    const char *password;
} fg_config;

/* Start the server (listening, not yet iterating). */
GDS_MUST_CHECK gds_status fg_start(const fg_config *cfg);
/* Serve pending network events; with wait, up to 500 ms for the next one. */
void fg_iterate(bool wait);
/* UA_Server_newWithConfig with stdout muted (shared with the probe server) */
UA_Server *fg_new_server_quietly(UA_ServerConfig *sc);
void fg_stop(void);

void fg_set_behaviour(const fg_behaviour *b);
/* The certificate the GDS CA's CRL revokes when behaviour.tlRevokes */
GDS_MUST_CHECK gds_status fg_set_revoked_cert(const gds_buf *cert);
/* Events recorded so far. Indices stay valid until fg_stop. */
size_t fg_event_count(void);
const fg_event *fg_event_at(size_t i);
size_t fg_session_count(void);
const fg_session *fg_session_at(size_t i);
size_t fg_channel_count(void);
const fg_channel *fg_channel_at(size_t i);
/* Size of the encoded TrustListDataType the TrustList file serves */
size_t fg_trustlist_size(void);

/* A CA of the fixture (for the probe server's identities) */
/* ca-int, the intermediate under the GDS CA */
const testca_t *fg_ca_int(void);
const testca_t *fg_ca(fg_ca_id which);

/* Files the trigger hands to the client */
const char *fg_url(void);
const char *fg_ca_path(void);
const char *fg_crl_path(void);
const char *fg_password_path(void);
/* A second user, "operator", whose password the trigger hook types at the
 * client's prompt (CLI-REG-05); the password itself for the file scan */
#define FG_OPERATOR_USER "operator"
const char *fg_operator_password_path(void);
const char *fg_operator_password(void);

/* The NodeIds the fake GDS offers (GDS namespace bound at start) */
UA_NodeId fg_default_group(void);
UA_NodeId fg_listed_cert_type(void); /* RsaSha256ApplicationCertificateType */

#endif
