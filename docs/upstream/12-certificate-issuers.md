# Gap 12: a certificate is sent without its issuers

**Status (2026-12-24):** present on our pinned v1.5.11. It has not been searched upstream yet; do that before posting. Elias posts it (O5).

**Patch:** [patches/v1.5.11/0011-securitypolicy-certificate-issuers.patch](patches/v1.5.11/0011-securitypolicy-certificate-issuers.patch). It is authored by Elias (O4) and is **carried** on our build.

## What is missing

A SecurityPolicy holds one certificate, `localCertificate`, and OpenSecureChannel sends that one alone. A peer that trusts a root CA but does not hold the intermediate CA cannot build the chain.

## What the spec allows

OPC 10000-6 §6.7.2.3, Table 58: the sender may append its CA certificates to the SenderCertificate of the asymmetric security header. "Receivers that do not handle Certificate chains shall ignore the extra bytes." The same clause limits the field to MaxSenderCertificateSize.

## Older clients

Read at the tags: open62541 v1.3.24 and v1.4.23 validate the server from the SenderCertificate and accept a chain there (1.3 takes the first certificate, 1.4 loads all of them with `openSSLLoadCertificateStack`). Both fail with a chain in the endpoint (1.3 compares the CreateSession answer byte for byte, 1.4 the SenderCertificate's first certificate with the whole endpoint field).

Run on 24 Dec 2026 against a server that sends its CA certificate this way, and against the same server without it: clients built from v1.3.24 and v1.4.23 (`tests/compat/old_client.c`: Basic256Sha256, SignAndEncrypt, a user name, the CA certificate and its CRL as trust list) connect to both.

## The patch

- `UA_SecurityPolicy.localCertificateIssuers`: optional, the DER certificates of the CAs above `localCertificate`, one after the other, its issuer first. Every policy constructor zeroes the struct, so the default is empty.
- It is sent after `localCertificate` in the SenderCertificate of OpenSecureChannel, by server and client, and nowhere else. EndpointDescription.serverCertificate and CreateSessionResponse.serverCertificate stay the single certificate, because clients of open62541 1.3 and 1.4 fail with a chain in the endpoint. Signatures and thumbprints use `localCertificate` alone.
- The application sets it with memory from `UA_malloc`, before the start or in the thread that runs the EventLoop, and replaces it itself when it exchanges the certificate (`updateCertificate` does not touch it). The application keeps certificate and issuers together within MaxSenderCertificateSize.
- `UA_ServerConfig_clear`, `UA_ClientConfig_clear` and the rebuild of a configuration's policies free it.

## Tests

`tests/unit/test_library_patches.c`: with the member set for one policy, GetEndpoints and the CreateSession response are byte for byte as before; a client that trusts only the CA with its CRL connects and calls a Method; a relay in the test reads that the issuer follows the certificate in the OpenSecureChannel response of that policy and not of another; with the member empty the response is as long as before. The member does not exist without the patch, so this part does not compile there.

## Draft issue

> **SecurityPolicy: send the issuer certificates with the server certificate**
>
> OPC 10000-6 §6.7.2.3 lets the sender append its CA certificates to the SenderCertificate of OpenSecureChannel. open62541 sends `localCertificate` alone, so a peer that does not hold an intermediate CA cannot validate the certificate. Would you take an optional `UA_SecurityPolicy.localCertificateIssuers` that is appended there and nowhere else?

## Draft pull request

> **feat(securitypolicy): send the issuer certificates in OpenSecureChannel**
>
> Adds the optional member `UA_SecurityPolicy.localCertificateIssuers` (OPC 10000-6 §6.7.2.3). It is appended to the SenderCertificate of OpenSecureChannel. Endpoints, CreateSession, signatures and thumbprints keep the single certificate. Empty by default.
