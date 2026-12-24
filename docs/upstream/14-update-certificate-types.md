# Gap 14: updateCertificate takes RsaSha256 only

**Status (2026-12-24):** present on our pinned v1.5.11. It has not been searched upstream yet; do that before posting. Elias posts it (O5).

**Patch:** [patches/v1.5.11/0010-update-certificate-configured-types.patch](patches/v1.5.11/0010-update-certificate-configured-types.patch). It is authored by Elias (O4) and is **carried** on our build.

## What is missing

`UA_Server_updateCertificate` answers Bad_InvalidArgument for every certificate type but RsaSha256ApplicationCertificateType. A server with ECC SecurityPolicies cannot exchange their certificates while it runs.

## What the spec says

OPC 10000-12 §7.10.5: CertificateTypeId is the type of the Certificate being updated, and the permitted types are those of the CertificateTypes Property of the CertificateGroup. The specification does not limit them to RSA.

## The patch

The function takes every certificate type that a configured SecurityPolicy has, and answers Bad_InvalidArgument for any other and for the null NodeId (the #None policy has a null type and must not match). `UA_Server_createSigningRequest` and the Methods of the ServerConfiguration are unchanged.

## Tests

`tests/unit/test_library_patches.c`: a server with Basic256Sha256 and ECC_nistP256: the exchange of the ECC certificate changes the ECC endpoints only; EccNistP384 (no policy) and the null NodeId are refused and change nothing. Without the patch the ECC exchange answers Bad_InvalidArgument.

## Draft issue

> **UA_Server_updateCertificate rejects ECC certificate types**
>
> With ECC SecurityPolicies configured, `UA_Server_updateCertificate` answers Bad_InvalidArgument for their certificate type, because it compares with RsaSha256ApplicationCertificateType only.

## Draft pull request

> **feat(server): updateCertificate for every configured certificate type**
>
> Accepts the certificate type of any configured SecurityPolicy. The null NodeId and types without a policy stay Bad_InvalidArgument.
