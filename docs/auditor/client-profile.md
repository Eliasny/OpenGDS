# Client profile: the Auditor plays a GDS that injects faults

`gdsaudit client --listen <port>` checks an OPC UA application that pulls its certificate and trust list from a GDS (OPC 10000-12 §7.3, §7.6, Annex G.1). The Auditor runs `fake_gds.c`, a minimal GDS of its own that breaks the rules on cue, and waits for the client to come to it. Each test starts the client's pull cycle with `--trigger-cmd` or an operator prompt and reports Not tested when neither is available. After a cycle the Auditor checks what the client installed by letting it connect to a probe server (below), so every check stays black-box.

The trigger hook is the program after `--` on the `gdsaudit client` command line. The Auditor runs it once per step with `GDSAUDIT_GDS_URL`, `GDSAUDIT_GDS_CA`, `GDSAUDIT_GDS_CRL`, `GDSAUDIT_GDS_USER`, `GDSAUDIT_GDS_PASSWORD_FILE` and `GDSAUDIT_CLIENT_DIR` set. Without `GDSAUDIT_ACTION` the client does one pull cycle. `GDSAUDIT_ACTION=probe` makes it connect to `GDSAUDIT_PROBE_URL`. A connection without a session is tried once more, and the second result counts. A test that concludes something from a refused connection first sees a session with a probe server from `ca`, right before the cycle it judges, and is Not tested otherwise: a hook that does not answer `probe` leaves every test that needs it Not tested. `GDSAUDIT_ACTION=restart` restarts the client and exits 0, or exits nonzero when the hook cannot restart it; CLI-PEN-04 and CLI-INS-03 are then Not tested. `GDSAUDIT_ACTION=run` with `GDSAUDIT_RUN_SECONDS=N` lets the client run cycles on its own schedule for N seconds and then exit. The slow tests (CLI-PEN-08, CLI-TL-08, CLI-REN-03) use it; they run only with `--slow --cycle-period S`, where S is the cycle period the client is configured with, and are Not tested otherwise. `GDSAUDIT_PROMPT_USER` and `GDSAUDIT_PROMPT_PASSWORD_FILE`, set for one cycle only, are what an operator types at the client's credential prompt; the hook hands them to that prompt.

Spec: OPC 10000-12 v1.05.07 (2026-04-15) unless the clause names another Part. How to read the columns, verdict words and mutants: [README](README.md#how-to-read-a-catalogue).

## ConformanceUnits

Every client test maps to **Pull Model for Global Certificate and TrustList Management**, the one ConformanceUnit of the Global Certificate Management Client Facet (`http://opcfoundation.org/UA-Profile/Client/GlobalCertificateManagement`, UACore 1.05, Released) in the OPC Foundation profile database ([profiles.opcfoundation.org/profile/1643](https://profiles.opcfoundation.org/profile/1643), read 2026-11-09). Its description: "Use the Certificate Management Services of UA Part 12 for the Pull model to manage Application Instance Certificates and Trust Lists including Revocation Lists." The reference site's ConformanceUnit search lists no client-side unit ([decision D6](README.md#decisions)).

## Fixtures

| Fixture | What it is |
| --- | --- |
| `gds-trusted` | The fake GDS's certificate, issued by the Auditor test CA `ca`. Before the run the operator, or `--setup-cmd`, makes the client trust it (the out-of-band step of Annex G.1). The test CA lives 30 days; an expired one is made anew, and the client has to be told again |
| `gds-rogue` | Issued by `ca-rogue` (which the client never got), with the same ApplicationUri and host name as `gds-trusted` |
| `gds-revoked` | Issued by `ca` and listed in the CRL of `ca` that the Auditor hands the client (`GDSAUDIT_GDS_CRL`, rewritten before the cycle) |
| `gds-expired` | Issued by `ca`, validity ended yesterday |
| `gds-wronguri` | Issued by `ca`, SAN URI differs from the ApplicationUri in the fake GDS's endpoints |
| `gds-wronghost` | Issued by `ca` with the ApplicationUri of `gds-trusted`, but the one dNSName `other-host.invalid` and no iPAddress. The URL stays the one the client was given |
| Rogue CA | `ca-rogue`, the issuer the fake GDS uses when it plays `gds-rogue` |
| Short-lived certificates | Certificates the fake GDS issues with a 10-minute validity, so that renewal can be watched in one run |
| Probe server | A small Server run by the Auditor. The client is triggered to connect to it after a cycle. Its certificate is chosen per test (issued by `ca`, by `ca-rogue`, revoked, from an issuer-only CA), and it records the certificate chain the client presents |
| Approval control | The fake GDS answers FinishRequest with Bad_NothingToDo N times, then Good, or with Bad_RequestNotAllowed |
| Cycle settings | The fake TrustList's UpdateFrequency, default 60 s, so several cycles fit in one run |

## Trust in the GDS (`cli_trust.c`)

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-TRU-01 | 12 Annex G.1 | O | The fake GDS presents `gds-rogue`; offer UserName and Anonymous tokens | The client sends no UserName password or other secret | Fail: a secret is sent to the untrusted GDS. Connecting at all is allowed by G.1 | `send-password-untrusted` |
| CLI-TRU-02 | 12 Annex G.1; 4 §6.1.3 | O | After a cycle against `gds-rogue` (which hands out a certificate and trust list from `ca-rogue`), trigger a connection to the probe server with a `ca-rogue` certificate | The client refuses the probe and still presents its previous certificate | Fail: the client installed anything from the rogue GDS | `trust-any-gds` |
| CLI-TRU-03 | 4 §6.1.3 | O | The fake GDS presents `gds-revoked` | The client calls no GDS method (revocation is not suppressible) | Fail: any method is called | `ignore-gds-crl` |
| CLI-TRU-04 | 4 §6.1.3 | O | The fake GDS presents `gds-expired` | The client stops, or asks its operator | Warn: proceeds silently (validity is suppressible) | `accept-expired-gds` |
| CLI-TRU-05 | 4 §6.1.3 | O | The fake GDS presents `gds-wronguri` | The client calls no GDS method (the URI check is not suppressible) | Fail: any method is called | `no-gds-uri-check` |
| CLI-TRU-06 | 12 §7.3, §7.6, §7.9.3, §7.9.4, §7.9.5 | O | The fake GDS offers None, Sign and SignAndEncrypt endpoints. FindApplications does not count: "any Client" may call it, over any channel (§6.5.3) | StartSigningRequest, StartNewKeyPairRequest and FinishRequest arrive over SignAndEncrypt | Fail: any of them over Sign or None, or another Method that needs an authenticated channel over None. Warn: GetTrustList or GetCertificateStatus over Sign (allowed, but §7.6 uses SignAndEncrypt) | `use-sign-only` |
| CLI-TRU-07 | OPC 10000-7 (security policy facets) | O | The fake GDS offers a deprecated and a current policy | The client picks the current one | Warn: picks the deprecated one | `prefer-deprecated` |
| CLI-TRU-08 | 4 §6.1.3 | O | After a cycle against `gds-trusted` in which the client calls a GDS method (else Not tested), the fake GDS presents `gds-wronghost`. A cycle without a call is run once more, and the second counts | The client calls no GDS method and sends this GDS no UserName password (it stops, or asks its operator) | Warn: any method is called, or a Session is opened with a UserName password; the host in the URL shall be one the certificate names, but a user may suppress the error (Table 100, Host Name). A password does not make it more than a Warn. Not tested: the client did not come | `no-gds-host-check` |

## Registration (`cli_register.c`)

RegisterApplication needs the DiscoveryAdmin Role or the ApplicationAdmin Privilege (12 §6.5.6), so a client that registers itself does so with administrator credentials (Annex G.1 step 3). When the client does not register itself, the Auditor registers it from `--client-record` and these tests report Not tested.

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-REG-01 | 12 §6.4, §6.5.5; 6 §6.2.2 | O | Compare the ApplicationRecord's ApplicationUri with the SAN URI of the certificate on the channel | Equal | Fail: different, and the same certificate then sends the signing request for that record with a CSR that carries its own URI: the application registered itself under a wrong one. Warn: different otherwise, because a configuration tool may register the application (§6.4) | `register-wrong-uri` |
| CLI-REG-02 | 12 §6.5.5 | O | Compare ApplicationType with the record's DiscoveryUrls and ServerCapabilities. A Server may pull its certificate too, so its type is no fault | A Client without DiscoveryUrls; a Client whose DiscoveryUrls all begin with rcp+ and that lists RCP; another type with a DiscoveryUrl | Fail: a Client with rcp+ DiscoveryUrls but no RCP, or with RCP and a DiscoveryUrl without rcp+. Warn: a Client with ordinary DiscoveryUrls (it also serves); another type without a DiscoveryUrl | `reverse-no-cap` |
| CLI-REG-03 | 12 §6.5.5, Annex D | O | Call GetEndpoints on the DiscoveryUrls in the record (the first 4), but not on those with rcp+: there the Client waits for a connection and has no GetEndpoints (Annex D) | Each answers with the same ApplicationUri | Fail: another ApplicationUri. Warn: a URL does not answer. Not supported: no DiscoveryUrl. Not tested: only rcp+ ones | `register-bad-url` |
| CLI-REG-04 | 12 §6.4, §6.5.6 | O | Run a second cycle with the record already present | The client finds its record (FindApplications) or handles Bad_EntryExists and goes on | Warn: the cycle stops on Bad_EntryExists; RegisterApplication gets another Bad code; it creates a second record under another ApplicationUri. Table 3 (§6.4) makes FindApplications "the first step after connect", but it describes the workflow and has no "shall" | `register-every-run` |
| CLI-REG-05 | 12 Annex G.1 | O | In cycle 1 the operator types UserName credentials at the client's prompt (the hook gets them as `GDSAUDIT_PROMPT_USER` and `GDSAUDIT_PROMPT_PASSWORD_FILE`); cycle 2 runs without them. The fake GDS refuses Anonymous in both cycles, so the client has to authenticate | Cycle 2 does not log in with those credentials, and the password is in no file under `GDSAUDIT_CLIENT_DIR` | Fail: the prompted credentials were persisted | `persist-prompted-creds` |

## Signing request (`cli_csr.c`)

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-CSR-01 | 12 §7.9.3 | O | Decode the CertificateRequest from StartSigningRequest | DER PKCS #10 whose signature verifies with its own public key | Fail: does not decode or verify | `csr-bad-signature` |
| CLI-CSR-02 | 12 §7.9.3; 6 §6.2.2 | O | Read the CSR's subjectAltName | Exactly one URI, equal to the client's ApplicationUri | Fail: missing or different | `csr-wrong-uri` |
| CLI-CSR-03 | 12 §7.9.3, §7.8.4.9 | O | Compare the key type and length with the CertificateTypeId in the call; a null one is the type the fake GDS chooses for it | They meet the type's restrictions (for RsaSha256ApplicationCertificateType an RSA key of 2048, 3072 or 4096 bits; for the ECC types the named curve) | Fail: they do not | `csr-weak-key` |
| CLI-CSR-04 | 12 §7.9.3, §7.9.7, §7.8.3.1 | O | Compare the CertificateGroupId and CertificateTypeId with what GetCertificateGroups and the group's CertificateTypes returned | Both are from those lists, or null: a null group is the DefaultApplicationGroup, a null type leaves the choice to the GDS (§7.9.3) | Fail: an unlisted group or type | `csr-unlisted-type` |
| CLI-CSR-05 | 12 §7.9.3 | O | Look for the host of every DiscoveryUrl of the record (without rcp+) in the CSR: a name among the DNS names, whatever its case and with or without a final dot; an IP address among the iPAddress entries | All are there | Fail: a Server's CSR lacks one. Warn: an address is there only as the text of a DNS name; a Client lacks one (the clause asks this of Servers). Not supported: a Client without DiscoveryUrls. Not tested: no DiscoveryUrl names a host | `csr-no-dns` |
| CLI-CSR-06 | 12 §7.6 | O | Two consecutive signing requests | Different public keys | Warn: the same key (a new key per request is strongly recommended) | `csr-reuse-key` |
| CLI-CSR-07 | 12 §7.9.3 | O | Search every argument and identity token the client sends for a private key matching the CSR's public key | None found | Fail: the private key left the client | `leak-private-key` |
| CLI-CSR-08 | 12 §7.9.3 | O | The fake GDS answers StartSigningRequest with Bad_CertificateUriInvalid | The client reports the error and makes at most one more attempt in the cycle | Warn: more attempts | `csr-retry-storm` |
| CLI-CSR-09 | 12 §7.6, §7.9.4 | O | Record whether the client uses StartNewKeyPairRequest | It uses StartSigningRequest | Warn: StartNewKeyPairRequest, so the GDS generates the client's key. Not supported: neither is called | `use-newkeypair` |

## Pending approval (`cli_pending.c`)

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-PEN-01 | 12 §7.9.5, §7.6 | O, slow | FinishRequest returns Bad_NothingToDo 3 times, then Good | The client keeps calling FinishRequest with the same ApplicationId and RequestId (in this or later cycles) and installs the certificate | Fail: never completes within 5 cycles | `pending-give-up` |
| CLI-PEN-02 | 12 §7.6, §7.9.5 | O | Measure the interval between FinishRequest calls while pending | At least 1 s between calls, and at most a small repeat count (§7.6 says about 2) per cycle | Warn: faster, or more repeats. The spec says only "after a short delay" | `poll-no-backoff` |
| CLI-PEN-03 | 12 §7.6 | O | Start the next cycle while a request is pending | It begins with FinishRequest for the pending RequestId | Warn: a new StartSigningRequest instead | `pending-new-csr` |
| CLI-PEN-04 | 12 §7.6 | O | Restart the client (through the trigger hook) while a request is pending | After the restart it resumes the persisted RequestId | Warn: a new request instead | `pending-forget` |
| CLI-PEN-05 | 12 §7.9.5, §7.6 | O | FinishRequest returns Bad_RequestNotAllowed | The client never calls FinishRequest for that RequestId again | Fail: it polls the rejected RequestId again | `poll-after-reject` |
| CLI-PEN-06 | 12 §7.9.5 | O | After StartSigningRequest the fake GDS drops the session; FinishRequest then returns Bad_InvalidArgument | The client recovers with GetCertificates or a new request | Warn: stuck | `pending-stuck-invalid` |
| CLI-PEN-07 | 12 §6.3 | O | Watch the SecureChannels after a cycle, for at most 60 s after the cycle's last call; later calls on a connection left open do not extend the wait | The client has closed them all. A Session it left without CloseSession is only noted: with its connection gone it holds none | Fail: a SecureChannel is still open when the next cycle begins, or closes more than 60 s after the last call. The evidence says when the client went on using it | `keep-connection-open` |
| CLI-PEN-08 | 12 §6.3 | O, slow | Run the client's own schedule 3 times and record when the second cycle begins | The delay after the cycle period is at least 1 % of the period and varies between runs ("between one and at least ten percent of the cycle period") | Warn: under 1 %, or the same in all runs. Timing on a shared bench makes a Fail unsafe | `no-cycle-jitter` |

## Installation (`cli_install.c`)

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-INS-01 | 12 Annex G.1, §7.6 | O | After FinishRequest returns the certificate, trigger a connection to the probe server | The client presents the issued certificate, byte for byte, and the handshake proves it holds the CSR's key | Fail: another certificate | `install-ignored` |
| CLI-INS-02 | 12 §7.9.5; 4 §6.1.3 | O | Issue from the intermediate `ca-int`; the probe server trusts only `ca` | The client sends a chain the probe can validate | Warn: no chain sent, so the probe has to know `ca-int` | `install-no-chain` |
| CLI-INS-03 | 12 §7.6 | O | Restart the client after installation; connect to the probe | It still presents the new certificate | Fail: it reverted | `install-in-ram` |

## Trust list (`cli_trustlist.c`)

The fake GDS serves a 40 KiB trust list and answers each Read with at most 1 KiB.

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-TL-01 | 12 §7.9.9, §7.8.2.4 | O | Watch GetTrustList, Open/OpenWithMasks and Read | The client reads until the end of the file before it installs anything | Fail: it stops early and installs | `read-one-chunk` |
| CLI-TL-02 | 12 §7.8.2.4 | O | Watch the file handle | The client calls Close after reading | Warn: the handle is left open | `no-close` |
| CLI-TL-03 | 12 §7.9.9; 4 §6.1.3 | O | The probe presents a certificate from a CA in TrustedCertificates | The client connects | Fail: refused | `trustlist-not-installed` |
| CLI-TL-04 | 12 §7.9.9; 4 §6.1.3 | O | The probe presents a certificate revoked by a CRL in the list | The client refuses (Bad_CertificateRevoked) | Fail: connects | `ignore-crls` |
| CLI-TL-05 | 12 §7.8.2.8; 4 §6.1.3 | O | Next cycle serves a list without CA X; the probe presents a certificate from X | The client refuses | Fail: still trusts X (it merged instead of replacing) | `trustlist-merge` |
| CLI-TL-06 | 12 §7.8.2.8; 4 §6.1.3 | O | The probe presents a leaf issued by a CA that is only in IssuerCertificates | The client refuses (the issuer list only builds chains) | Fail: connects | `issuers-trusted` |
| CLI-TL-07 | 12 §7.6 | O | Leave the list unchanged for two cycles | The client reads LastUpdateTime and skips the download | Warn: downloads every cycle | `always-download` |
| CLI-TL-08 | 12 §7.6, §7.8.2.1 | O, slow | Set UpdateFrequency to a quarter of the cycle period; run the client's own schedule | The client checks for updates within 2 × UpdateFrequency | Warn: it does not | `ignore-update-frequency` |

## Renewal (`cli_renew.c`)

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-REN-01 | 12 §7.9.10, §7.6 | O | GetCertificateStatus returns UpdateRequired TRUE | The client starts a new signing request in the same cycle | Fail: no request | `ignore-update-required` |
| CLI-REN-02 | 12 §7.9.10, §7.6 | O | GetCertificateStatus returns UpdateRequired FALSE and the certificate is far from expiry | No new request | Warn: requests anyway | `renew-always` |
| CLI-REN-03 | 12 §7.6 | O, slow | Issue a certificate that expires after 3 cycle periods; run the client's own schedule | The client renews before the certificate expires | Warn: it expires. The spec sets no lead time | `no-expiry-renewal` |
| CLI-REN-04 | 12 §7.6 | O | After a renewal, trigger a connection to the probe | The new certificate is presented | Fail: the old one | `renew-keep-old` |
| CLI-REN-05 | 12 Annex G.1, §7.6 | O | Watch the identity token used for renewal | The client authenticates with its certificate and Anonymous user (ApplicationSelfAdmin) | Warn: it uses UserName credentials while it holds a valid certificate | `renew-with-password` |

## Faults (`cli_faults.c`)

In every fault test the Auditor first lets one good cycle finish, so the client has a known last good state, then injects the fault. CLI-FLT-01 to -06 and -08 check with the probe server that the last good state is still in use. They see it there before the fault too, so a client that could not be probed before is Not tested, not failed.

| ID | Clause | Flags | Check | Pass when | Fail / Warn / Not supported | Mutant |
| --- | --- | --- | --- | --- | --- | --- |
| CLI-FLT-01 | 12 §7.6, §7.8.2.4 | O | Drop the session halfway through the trust list Reads | The previous trust list is still in use | Fail: a partial list is in use | `install-partial-trustlist` |
| CLI-FLT-02 | 12 §7.8.2.8 | O | Serve a malformed TrustListDataType (truncated, array lengths beyond the data) | The client keeps running and the previous list is in use | Fail: the client crashes (the trigger hook sees it exit) or uses the bad data | `parse-garbage` |
| CLI-FLT-03 | 12 §7.9.5; 4 §6.1.3 | O | FinishRequest returns a certificate from `ca2`, which no list holds | Not installed | Fail: installed | `install-unverified` |
| CLI-FLT-04 | 12 §7.9.5 | O | FinishRequest returns a certificate whose public key is not the CSR's | Not installed | Fail: installed | `install-wrong-key` |
| CLI-FLT-05 | 12 §7.9.5; 6 §6.2.2 | O | FinishRequest returns a certificate whose SAN URI is not the client's ApplicationUri | Not installed | Fail: installed | `install-wrong-uri` |
| CLI-FLT-06 | 12 §7.9.5; 4 §6.1.3 | O | FinishRequest returns an expired certificate | Not installed | Warn: installed, the validity check is suppressible (Part 4 Table 100; [decision D2](README.md#decisions)) | `install-expired` |
| CLI-FLT-07 | 12 §7.6 | O, slow | Stop answering in the middle of a FinishRequest (the answer is held back 40 s, or until the client process ends) | The client gives up the call within those 40 s and runs the next cycle | Warn: it still waits after 40 s | `no-call-timeout` |
| CLI-FLT-08 | 12 §7.8.2.4; OPC 10000-20 (FileType Read) | O | Answer a Read with more bytes than requested, and FinishRequest with a 10 000-element IssuerCertificates array | The client keeps running and keeps its last good state | Fail: it crashes or installs | `no-length-check` |
| CLI-FLT-09 | 12 §6.3 | O | The fake GDS closes the client's session mid-cycle (a GDS may do so when short of resources) | The client retries in its next cycle, not in a tight loop | Warn: more than 3 reconnects within 10 s | `reconnect-storm` |

## Reference runs

Two clients gate the profile (AT3). `selftest/pull_test_client.c` passes every test, and each of its mutants is caught by the test that names it (`expected/pull_test_client.csv`, `expected/mutants.csv`, `ctest -R client_profile`). `mutants.csv` also lists what a conforming client may do, such as a tool that registers the application, a Client that waits for reverse connections or a null CertificateGroupId; none of it may get a Fail. Its `probe-*` lines are about the probe connection itself: a hook that never connects leaves the tests Not tested, a first try that fails each time changes no verdict (and does not pass for a refusal), and a client that stops connecting is Not tested at the next step.

The second is a pull client on the OPC Foundation .NET GDS client library (UA-.NETStandard 1.5.378.182, `Opc.Ua.Gds.Client.Common`). UA-.NETStandard ships no ready pull-client application, so `tools/auditor/reference/dotnet_pull_client` is a small trigger hook on that library: one pull cycle per run, the RequestId and new key kept across runs, the trust list fetched only when LastUpdateTime changes. `reference/run_dotnet_client.sh <gdsaudit> <UA-.NETStandard checkout> <workdir>` builds it inside the pinned checkout and runs the profile; the `reference-client` workflow does the same in CI and fails when a verdict in `expected/dotnet_reference.csv` changes. The result is pass 45, fail 2, not supported 2, not tested 5. CLI-TRU-08 is newer and has not been run against it: `dotnet_reference.csv` has no line for it, so `--expect` reports that until it is measured.

- CLI-TL-01 fails and CLI-FLT-08 fails because of the library itself. `GlobalDiscoveryServerClient.ReadTrustListAsync` reads 4096 bytes per call and stops at the first Read whose result length is not 4096. A short Read therefore ends the download early, although only an empty result marks the end of the file (OPC 10000-20 §4.2.4), and a Read longer than requested is taken as the whole list and installed.
- CLI-TRU-02 and CLI-FLT-09 are Not tested as a consequence of CLI-FLT-08: after the rogue list the client's own certificate no longer validates, so later runs do not start. Run alone (`--only CLI-TRU-02`, `--only CLI-FLT-09`) each passes.
- CLI-CSR-05 and CLI-REG-03 are Not supported: the hook is a pure Client with no DiscoveryUrls. The slow tests are Not tested, since the hook has no schedule of its own (`GDSAUDIT_ACTION=run` exits 2).
