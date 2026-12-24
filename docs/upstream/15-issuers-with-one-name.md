# Gap 15: issuer certificates with one subject name

**Status (2026-12-24):** present on our pinned v1.5.11. It has not been searched upstream yet; do that before posting. Elias posts it (O5).

**Patch:** [patches/v1.5.11/0013-issuers-with-one-name.patch](patches/v1.5.11/0013-issuers-with-one-name.patch). It is authored by Elias (O4) and is **carried** on our build.

## What the spec requires

OPC 10000-4 v1.05 §6.1.3, Table 100:

- Trust List Check: "the result of the Certificate validation shall be Bad_CertificateUntrusted" when neither the ApplicationInstanceCertificate nor a CA Certificate of the chain is trusted.
- Revocation Check: "The Certificate shall not be revoked."

## What goes wrong

Several CAs can have the same subject name. Every OpenGDS CA is called "CN=OpenGDS CA" unless the configuration says otherwise, so a plant with two GDSs, or one GDS that got a new CA key, has two. The issuer of a certificate is looked up by that name, and every candidate is tried (`openSSL_verifyChain`, plugins/crypto/openssl/certificategroup.c):

- A candidate that did not make the signature replaces the result of the one that did. A chain that ends at an untrusted CA becomes Bad_CertificateInvalid when another CA of that name is tried after the right one, and the certificate is then not looked for in the trusted list: a certificate that is in TrustedCertificates, with its CA in IssuerCertificates, is refused. A revoked certificate gets Bad_CertificateInvalid instead of Bad_CertificateRevoked.
- A candidate whose key has another type (an EC key where the signature is RSA) ends the search with Bad_CertificateInvalid, although the right CA may be the next candidate.

The mbedTLS plugin has the same loop (`mbedtlsVerifyChain`) and is not changed by this patch, because OpenGDS builds with OpenSSL.

## The patch

It changes `openSSL_verifyChain` and `verifyCertificate`:

- a candidate that did not make the signature is skipped, and counts only when no other one is found;
- the result of each issuer is kept during the verification of one certificate and used when the same issuer comes up again; this replaces the detection of loops. Results are kept for up to 32 issuers; with more the answer is Bad_CertificateChainIncomplete;
- a peer can send at most `UA_OPENSSL_MAX_CHAIN_LENGTH` (10) certificates, its own included: more are refused with Bad_CertificateChainIncomplete.

## Tests

`tests/unit/test_library_patches.c`, on a memory certificate group with three CAs of one subject name (two RSA keys and one EC key): a certificate that is itself trusted is accepted, an untrusted chain is Bad_CertificateUntrusted, a revoked certificate is Bad_CertificateRevoked, and the right CA is found after one with an EC key. A renewed CA of the same key, two CAs that issued each other, and ten and eleven certificates from the peer are covered too. Without the patch the first five cases and "other key type first" answer Bad_CertificateInvalid, and eleven certificates are accepted.

## Draft issue

> **Certificate verification: a second CA with the same subject name changes the result**
>
> `openSSL_verifyChain` tries every issuer candidate with a matching name. A candidate that did not make the signature replaces the result of the one that did: a certificate that is itself in the TrustList is rejected with Bad_CertificateInvalid, and a revoked certificate gets the same code. A candidate with a key of another type ends the search.

## Draft pull request

> **fix(plugin): issuer certificates with the same subject name**
>
> A candidate that did not make the signature is skipped and only counts if no other one is found. The result of each issuer is kept during the verification of a certificate, which replaces the detection of loops. A peer can send at most as many certificates as a chain can be long.
