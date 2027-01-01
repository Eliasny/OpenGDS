/* OpenGDS libgdsclient - an application's pull agent: application setup and
 * renewal with PullManagement (OPC 10000-12 v1.05.07 Annex G.1, §7.6
 * Table 21; OpenGDS plan W3, gdsc_pull_agent.c). A vendor embeds it in an
 * OPC UA application so that the application gets its certificate and trust
 * list from a GDS and keeps them fresh.
 * SPDX-License-Identifier: MPL-2.0
 *
 * The GDS's certificate has to name the host of gdsUrl (gdsc_session.h,
 * hostCheck): the embedder chooses, and there is no default.
 *
 * One run of gdsc_pull_agent_run:
 *   Connect      SignAndEncrypt, our ApplicationInstance Certificate, an
 *                Anonymous token (§7.6 "Connect"). The GDS is trusted only
 *                through the configured trust list: Annex G.1 allows a
 *                connection to an untrusted CertificateManager, but this
 *                agent never does one, so it never sends a secret to one.
 *                Before the first issued certificate, user credentials with
 *                ApplicationAdmin rights may be given (Annex G.1); they are
 *                used for that run only and never persisted (the agent does
 *                not store them; the embedder must not either).
 *   FindApplications, RegisterApplication when the ApplicationUri is not
 *                registered yet (§6.5.4, §6.5.6; Annex G.1). A record that is
 *                there is used; where it does not match cfg.record,
 *                gdsc_pull_result.recordDiffers says so, for a DiscoveryAdmin
 *                to verify (§6.4 Table 3). The agent does not change it.
 *   GetCertificateGroups (§7.9.7): the DefaultApplicationGroup must be
 *                among them; it is the group this agent manages.
 *   SigningRequestPending: FinishRequest at once for a request left pending
 *                by an earlier run (§7.6 Table 21, repeat count 0).
 *   GetCertificateStatus (§7.9.10); when an update is required: a NEW key
 *                pair and CSR (Table 21 "strongly recommended"),
 *                StartSigningRequest (§7.9.3), FinishRequest (§7.9.5)
 *                repeated finishRepeat times (default 2) while
 *                Bad_NothingToDo; then the RequestId is persisted and the next
 *                run continues it.
 *   GetCertificates (§7.9.8) when no update is required: the GDS may hold a
 *                certificate that we never got. When it holds one of our type
 *                and it is not ours, a new one is requested. When the GDS does
 *                not offer the Method (it is Optional), one is requested while
 *                ours is self-signed.
 *   GetTrustList (§7.9.9): LastUpdateTime is read first and the TrustList is
 *                downloaded only when it changed (Table 21 "GetTrustList"), or
 *                when the GDS cannot tell (DateTime.MinValue, §7.8.2.1). Not
 *                while an application is still waiting for its first
 *                certificate and list: an update is required, none was issued
 *                and the state holds no TrustList (Table 21: the TrustList is
 *                checked when the certificates are up-to-date). One that has a
 *                copy checks it in every run (§7.8.2.1: "within 2 times the
 *                UpdateFrequency").
 *   Persist      a new certificate, key and trust list are handed to the
 *                persist callback together (Table 21 "Persist TrustList":
 *                "persisted at the same time to ensure a consistent setup").
 *   Disconnect.
 * The next run is due after the TrustList's UpdateFrequency (Table 21,
 * option 2); gdsc_pull_result.nextRunMs carries it.
 *
 * A certificate from FinishRequest (or GetCertificates) replaces the one in
 * the state only when (OPC 10000-4 §6.1.3 Table 100)
 *   it parses and has the request's public key   Bad_CertificateInvalid
 *   its subjectAltName has our ApplicationUri    Bad_CertificateUriInvalid
 *                                                (10000-6 §6.2.2)
 *   it is valid now; notBefore may be up to
 *   5 minutes ahead of our clock                 Bad_CertificateTimeInvalid
 *   a path of CA certificates, each valid now as
 *   above, leads from it to one of the TrustList.
 *   Where there is none:
 *     the only issuer of a certificate on the way
 *     is no CA certificate           Bad_CertificateIssuerUseNotAllowed
 *     or is not valid now            Bad_CertificateIssuerTimeInvalid
 *     else a chain that ends at a self-signed certificate which the TrustList
 *     does not hold: Bad_CertificateUntrusted; a chain with an issuer missing,
 *     also when no IssuerCertificates came: Bad_CertificateChainIncomplete.
 * The IssuerCertificates may come in any order, and what the path does not
 * need is ignored (§7.9.5 asks for no order); there may be at most 8 of at
 * most 16 KiB each, and an answer above that is refused as a whole. The state
 * keeps the path. The TrustList is that of the run, or the stored one when it
 * cannot be read.
 *
 * A certificate that fails is not installed: the certificate and key stay, the
 * request is dropped and the step is GDSC_PULL_STEP_SIGN. A later run asks
 * again when the GDS says that an update is required, or holds a certificate
 * that we do not have (GetCertificates). When the TrustList cannot be read and
 * the stored one does not vouch for the certificate, the request stays pending
 * instead (step GDSC_PULL_STEP_TRUSTLIST).
 *
 * A run that came with a pending request sends no new one (Table 21: "a new
 * request must be sent in the next cycle"). A request that failed is the run's
 * status, and a later step does not replace it; the run still reads the
 * TrustList as above, unless a signing call got no answer.
 *
 * When StartSigningRequest or FinishRequest gets no answer (a timeout, a lost
 * connection), the run ends there, with no further call to the GDS. After
 * StartSigningRequest there is no RequestId and nothing is pending.
 *
 * When FinishRequest fails:
 *   no answer    the RequestId and the key stay in the state, and the next
 *                run calls FinishRequest again. If the GDS answers
 *                Bad_InvalidArgument then, it may have issued the certificate
 *                in the answer that got lost: the run takes it from
 *                GetCertificates (§7.9.5), with the issuer chain from the
 *                TrustList, checked as above, and goes on. The run ends too
 *                when GetCertificates cannot be had, or the TrustList cannot
 *                be read and the stored one does not vouch for it.
 *   a refusal    any other Bad answer, or no such certificate: the request is
 *                dropped and the next run sends a new one (Table 21).
 *
 * The GDS knows an application by its ApplicationUri. Two installations with
 * the same one but each with a state of its own get in each other's way: each
 * finds the other's certificate at the GDS and asks for a new one. */
#ifndef OPENGDS_CLIENT_GDSC_PULL_AGENT_H
#define OPENGDS_CLIENT_GDSC_PULL_AGENT_H

#include <open62541/client.h>
#include <open62541/types_gds_generated.h>

#include <stdbool.h>

#include "common/buf.h"
#include "common/compiler.h"
#include "common/limits.h"
#include "gdsc_gds.h"
#include "gdsc_session.h"

/* What the application keeps between runs (the embedder stores it, e.g. in
 * its PKI directory). Start with the application's own self-signed
 * certificate and key and everything else empty. gdsc_pull_state_clear frees
 * it. */
typedef struct {
    gds_buf cert;                        /* ApplicationInstance Certificate, DER */
    gds_buf key;                         /* its private key, DER */
    gds_buf issuers[GDS_MAX_CHAIN_LEN];  /* issuer chain of an issued certificate */
    size_t issuersN;                     /* 0 = cert was not issued by the GDS */
    UA_NodeId applicationId;             /* null until registered */
    UA_NodeId pendingRequest;            /* null when no request is pending */
    gds_buf pendingKey;                  /* the key pair of the pending request */
    UA_TrustListDataType trustList;      /* the last downloaded TrustList */
    UA_DateTime trustListTime;           /* its LastUpdateTime; 0 = unknown */
} gdsc_pull_state;

void gdsc_pull_state_clear(gdsc_pull_state *st);

/* Persist the whole state as one step: after a stop at any point the next
 * start finds the former state or this one, never a certificate with another
 * key (12 §7.6 Table 21: "They must be persisted at the same time to ensure a
 * consistent setup"). GDS_OK only when the new state survives a stop.
 * examples/pull_agent.c shows one way: new files beside the old ones, one
 * commit file, then the moves. */
typedef gds_status (*gdsc_pull_persist_fn)(void *ctx, const gdsc_pull_state *st);

typedef struct {
    const char *gdsUrl;   /* opc.tcp://host:port of the GDS */
    const char *gdsUri;   /* expected ApplicationUri of the GDS; NULL = no check */
    const gds_buf *trust; /* certificates that may vouch for the GDS (its CA); required */
    size_t trustN;
    const gds_buf *crls;
    size_t crlN;
    /* The application as it registers itself: ApplicationUri, names, type,
     * ProductUri, DiscoveryUrls (a Server needs at least one) */
    const UA_ApplicationRecordDataType *record;
    /* Optional, before the first issued certificate only (Annex G.1) */
    const char *userName;
    const gds_buf *password;
    UA_NodeId certificateType; /* null = RsaSha256ApplicationCertificateType */
    unsigned finishRepeat;     /* FinishRequest repeats after the first; 0 = 2 */
    UA_UInt32 finishDelayMs;   /* between them; 0 = 1000 */
    UA_UInt32 timeoutMs;       /* per request; 0 = 10 s */
    gdsc_pull_persist_fn persist;
    void *persistCtx;
    gdsc_host_check hostCheck; /* required; not GDSC_HOST_NONE */
    gds_buf *hostMismatch;     /* as in gdsc_session_cfg */
} gdsc_pull_cfg;

typedef enum {
    GDSC_PULL_STEP_NONE = 0,
    GDSC_PULL_STEP_CONNECT,
    GDSC_PULL_STEP_REGISTER,
    GDSC_PULL_STEP_GROUPS,
    GDSC_PULL_STEP_STATUS,
    GDSC_PULL_STEP_CSR,
    GDSC_PULL_STEP_SIGN,      /* StartSigningRequest / FinishRequest */
    GDSC_PULL_STEP_TRUSTLIST,
    GDSC_PULL_STEP_PERSIST
} gdsc_pull_step;

typedef struct {
    gdsc_pull_step failedStep; /* the first step that failed, and its status */
    UA_StatusCode failedCode;
    bool registered;          /* RegisterApplication ran in this run */
    bool updateRequired;      /* GetCertificateStatus said so */
    bool certificateIssued;   /* a new certificate is in the state */
    /* A signing request is still pending, or its answer got lost. The run may
     * have a new trust list all the same. */
    bool pending;
    bool trustListDownloaded; /* the TrustList was read and its content is new */
    UA_Double nextRunMs;      /* the TrustList's UpdateFrequency; 0 = unknown */
    /* The GDS's record of this application differs from cfg.record:
     * GDSC_RECORD_* bits (gdsc_gds.h). 0 as well when this run did not get to
     * see a record that was there before. */
    unsigned recordDiffers;
} gdsc_pull_result;

const char *gdsc_pull_step_name(gdsc_pull_step s);

/* The certificate (DER) carries the public key of this private key (DER);
 * false as well when one of them is empty or cannot be read. */
GDS_MUST_CHECK bool gdsc_pull_pair_fits(const gds_buf *cert, const gds_buf *key);

/* A new key pair for the certificate type (RSA 2048 for the RSA types, the
 * curve of an ECC type: NIST P-256 and P-384, Brainpool P-256 and P-384,
 * Ed25519, Ed448) and a CSR signed with it, naming applicationUri in the
 * SubjectAltName and commonName in the subject. */
GDS_MUST_CHECK gds_status gdsc_make_csr(const UA_NodeId *certType, const char *applicationUri,
                                        const char *commonName, gds_buf *keyOut,
                                        gds_buf *csrOut);
/* The same for a Server: the SubjectAltName also names the host of each
 * DiscoveryUrl, as dNSName or iPAddress and each one once (§7.9.3 "For Servers,
 * the list of domain names shall be specified in the CSR"). A URL that does
 * not parse is left out; more than GDS_MAX_ARRAY_FIELD hosts are
 * GDS_ETOOBIG. The agent uses it for every application that is not a Client. */
GDS_MUST_CHECK gds_status gdsc_make_csr_hosts(const UA_NodeId *certType,
                                              const char *applicationUri, const char *commonName,
                                              const UA_String *discoveryUrls,
                                              size_t discoveryUrlsN, gds_buf *keyOut,
                                              gds_buf *csrOut);

/* One run. The state is updated in place and persisted through the callback
 * whenever it changed, also when the run failed. Good when every step
 * succeeded, including a request that is still pending (result.pending).
 * A Brainpool, Ed25519 or Ed448 certificateType is Bad_NotSupported at the
 * connect step: no connection to the GDS can use such a certificate yet. */
GDS_MUST_CHECK UA_StatusCode gdsc_pull_agent_run(const gdsc_pull_cfg *cfg, gdsc_pull_state *st,
                                                 gdsc_pull_result *res);

#endif
