# OpenGDS CA: what goes into a certificate

The built-in CA backend (`src/ca/ca_openssl.c`) issues application instance certificates for StartSigningRequest. It runs inside `opengds-signer` (decision G1). Every field comes from the registered application record or from the CA configuration. From the CSR, only the public key is used, and only after the CSR's signature verifies with that key (decision G5; OPC 10000-12 §7.9.4).

## Issued application certificate

| Field | Value | Source |
|---|---|---|
| Version | v3 | RFC 5280 |
| Serial number | 20 random bytes, positive, non-zero | RFC 5280 §4.1.2.2 |
| Signature | sha256WithRSAEncryption | RsaSha256ApplicationCertificateType |
| Subject | `CN` = first ApplicationName of the record, cut to 64 bytes at a UTF-8 boundary; `O` = configured organization | record, config |
| Validity | from now minus 5 minutes (clock skew) to now plus `leafLifetimeDays` (default 365, G6), never past the CA's notAfter | config |
| basicConstraints | cA FALSE, critical | OPC 10000-6 §6.2.2 |
| keyUsage | digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment, critical | OPC 10000-6 §6.2.2 (RSA) |
| extendedKeyUsage | servers: serverAuth and clientAuth; clients: clientAuth | OPC 10000-6 §6.2.2 |
| subjectAltName | URI = ApplicationUri; one DNS or IP entry per distinct DiscoveryUrl host, without the `rcp+` of a reverse connect URL. A Client gets no DNS or IP entry (OPC 10000-12 §7.9.4) | record |
| subjectKeyIdentifier, authorityKeyIdentifier | key ids (RFC 5280 method 1) | RFC 5280 §4.2.1.1–2 |

The CA ignores the CSR's subject, its SAN and its requested extensions. (`opengdsd` compares the ApplicationUri in the SAN with the record before it takes a StartSigningRequest, `docs/opengdsd.md`.) Every extension is built from ASN.1 objects. OpenSSL configuration strings are never used, so no record value is parsed as configuration.

## Accepted CSRs

`opengdsd` and the signer use the same function (`cax_check_csr`): `opengdsd` when the request arrives, the signer before it signs.

- DER only, at most `GDS_MAX_CSR_SIZE`, with no trailing bytes.
- The CSR's signature must verify with its own key (proof of possession).
- CertificateType ApplicationCertificateType or RsaSha256ApplicationCertificateType needs an RSA key of 2048, 3072 or 4096 bits (§7.8.4.9).
- Each ECC CertificateType needs a key of its own curve: EccNistP256 a P-256 key, EccNistP384 P-384, EccBrainpoolP256r1 brainpoolP256r1, EccBrainpoolP384r1 brainpoolP384r1, EccCurve25519 an Ed25519 key and EccCurve448 an Ed448 key (§7.8.4.11 to §7.8.4.16); each is signed by the issuing CA of that curve (below).
- Any other key, or a signature algorithm OpenSSL does not know, is Bad_NotSupported (§7.9.3); a CSR that does not decode or verify is Bad_InvalidArgument.
- RsaMinApplicationCertificateType returns Bad_NotSupported: it belongs to the deprecated Basic128Rsa15 and Basic256 profiles. A type whose CA is not there is Bad_InvalidArgument.

## The CA itself

- **Key:** created on first start, RSA `caKeyBits` (default 3072, decision G6; within the RsaSha256 range of 2048 to 4096).
  - Always stored as encrypted PKCS#8 (G6) in `ca.key.pem` with mode 0600: PBES2, PBKDF2-HMAC-SHA256 with 600,000 iterations, and AES-256-CBC.
  - The passphrase is required. It comes from systemd credentials, never from argv or the environment.
  - Written atomically through a secure-heap buffer.
- **Certificate:** `ca.der`, self-signed.
  - Validity is `caLifetimeDays`, default 10 years.
  - basicConstraints cA TRUE (critical); keyUsage keyCertSign, cRLSign and digitalSignature (critical).
- **CRL:** `ca.crl`, v2, with a CRL number and the authority key id.
  - Valid for `crlLifetimeDays` (default 30).
  - Reissued with the next number when less than a day is left before nextUpdate (or less than half of the CRL's own lifetime, if that is shorter), and when `ca.der` is new.
  - A CRL on disk is used only if this CA signed it.
- **Recovery:**
  - A key without a certificate (a crash between the two writes) gets a new certificate. The CRL is then issued again with the same entries: its issuer is the subject of the new certificate, and its new number tells the clients of the trust list that the list has changed (docs/opengdsd.md, "The application trust list").
  - A certificate without its key is refused (`GDS_ESTATE`), never replaced by a new CA.

The defaults are Elias's decision G6: CA RSA 3072 with SHA-256 for 10 years, application certificates for 1 year, all configurable. They are not values the specification requires.

## One issuing CA per key algorithm

The ECC SecurityPolicy profiles fix the curve of the issuing CA, not only the leaf's. For example, CertificateKeyAlgorithm_ECC-nistP256 in SecurityPolicy [ECC-B] ECC-nistP256 (OPC 10000-7, profile `http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256`) says: "An end entity Certificate shall use P-256. A CA that issues end entity Certificates shall use P-256." The ECC-brainpoolP256r1 profile has the same rule for its curve. So the RSA CA above cannot sign an ECC application certificate: each ECC CertificateType needs an issuing CA of its own.

These sentences were read on reference.opcfoundation.org, OPC 10000-6 v1.05.07 (6.1: "Each Issuer in a chain shall have an algorithm that is the same or higher priority than any Certificate it issues." and "the key length of issued Certificates shall be less than or equal to the key length of the issuer Certificate."; 6.8: "Each SecurityPolicy specifies a list of named curves which are permitted for use in the Certificate."). The per-policy units for brainpoolP384r1, curve25519 and curve448 were not read (the profile database needs a browser). OpenGDS therefore takes the strictest reading: each of these CAs signs only keys of its own curve. The rule is OpenGDS's choice, not a sentence of the standard.

| CertificateType (OPC 10000-12) | Directory in `ca_dir` | Key and curve | Signature | Appended to the CA's CN | Made |
|---|---|---|---|---|---|
| RsaSha256 (§7.8.4.9) | `.` | RSA | SHA-256 with RSA | | on first start |
| EccNistP256 (§7.8.4.11) | `nistP256/` | EC, P-256 | ecdsa-with-SHA256 | " P-256" | on first start |
| EccNistP384 (§7.8.4.12) | `nistP384/` | EC, P-384 | ecdsa-with-SHA384 | " P-384" | on first start |
| EccBrainpoolP256r1 (§7.8.4.13) | `brainpoolP256r1/` | EC, brainpoolP256r1 | ecdsa-with-SHA256 | " brainpoolP256r1" | where the directory exists |
| EccBrainpoolP384r1 (§7.8.4.14) | `brainpoolP384r1/` | EC, brainpoolP384r1 | ecdsa-with-SHA384 | " brainpoolP384r1" | where the directory exists |
| EccCurve25519 (§7.8.4.15) | `curve25519/` | Ed25519 | Ed25519 | " curve25519" | where the directory exists |
| EccCurve448 (§7.8.4.16) | `curve448/` | Ed448 | Ed448 | " curve448" | where the directory exists |

- **Files:** each directory has the layout of `ca_dir`:
  - `ca.key.pem`: encrypted PKCS#8 under the same passphrase (G6).
  - `ca.der`: self-signed; keyUsage keyCertSign, cRLSign and digitalSignature.
  - `ca.crl`: its own CRL with its own CRL numbers.
  - A key file of the wrong kind or curve is refused (`GDS_ESTATE`).
- **Turning one of the last four on:** make its directory before the CA is opened. The CA is then made in it, and offered, from the next start (docs/opengdsd.md, "Brainpool, Curve25519 and Curve448 certificates"):
  - Packaged services (`signer_socket`, the signer runs as `opengds-ca`): `sudo install -d -o opengds-ca -g opengds-ca -m 0700 /var/lib/opengds-signer/ca/brainpoolP256r1`, then `sudo systemctl restart opengds`, which ends the signer it is connected to; the new connection starts a new one.
  - `opengds-signer --listen`: make the directory as the signer's user, restart the signer, then `opengdsd`.
  - `signer =`, or the CA in `opengdsd` (development): `mkdir -m 0700` in `ca_dir` as the user `opengdsd` runs as, then restart `opengdsd`.
- **The entry has to be a directory.** A link, a file or anything else of one of the four names keeps the CA from opening; the message names the path.
- **A CA stays.** Every trust list carries it from then on, and there is no way to turn a type off. Every node of a replicated deployment needs the same directories with the same files. `gdsctl backup` puts the directories in its archive with the RSA CA (docs/opengdsd.md, "Backup and restore").
- **Which CA issued a certificate** is decided by its signature: the CA of this server whose key verifies it, not a name or a CertificateType alone. RevokeCertificate, UnregisterApplication, `gds_server_revoke_serial`, FinishRequest, `gds_server_sign_request`, CheckRevocationStatus and the check at start go by it. A store plugin without `cert_scan` cannot say which certificate a serial belongs to: UnregisterApplication then puts every serial of the application on the CRL of every CA this server has, and succeeds when each of them took it. A certificate of a CA that is no longer here, or that was made anew, is not noticed in that case; `opengdsd` says so in one line at its start.
- **A directory that is gone, or made anew.** When the store holds certificates that a CA issued and its directory is not there, or holds a CA with another key, no other CA stands in: FinishRequest does not hand such a certificate out, RevokeCertificate and UnregisterApplication of an application that has one answer Bad_InternalError (UnregisterApplication revokes the application's other certificates first and keeps the record), and `opengdsd` logs the directory at its start and at each such call. Restore the directory from the backup; do not make an empty one, which gets a new CA with another key. This also holds for `nistP256/` and `nistP384/` with a CA backend that does not have them; the OpenSSL CA makes a new CA in the place of a missing one of those two on its next start, as before.
- **Dispatch:** SIGN_CSR and NEW_KEY_PAIR choose the CA by the request's CertificateType, which the signer reads from the store. GET_CHAIN, ISSUE_CRL and REVOKE carry an optional issuer byte (1 to 6, in the order of the table after RSA); without it they mean RSA, as before. A REVOKE still needs a serial that the store marks revoked. A signer older than an `opengdsd` that asks for one of the last four answers GDS_EINVAL to the issuer byte, which `opengdsd` takes as a CA that is not there.
- **CA backends:** ABI 4 offers `get_issuer_cert`, `get_issuer_crl` and `revoke_issuer`; older backends have the RSA issuer only. ABI 7 adds no member: it says that the backend knows the issuers 3 to 6. An older backend is never asked for them, and is never asked to sign with their types.
- **Leaves:** the same fields as the RSA table, with these differences: keyUsage is digitalSignature only (Part 6 §6.2.2, Table 50: "For ECC keys, the keyUsage shall include digitalSignature"; RFC 8410 §5 for Ed25519 and Ed448), and the signature is the CA's (table above). The CSR key must be on the type's curve: §7.8.4.11 says "They shall have an ECC nistP256 Public Key".
- **opengdsd:** DefaultApplicationGroup.CertificateTypes lists the types of the table in its order, those whose issuer the CA has. StartSigningRequest and StartNewKeyPairRequest accept exactly those types, others get Bad_InvalidArgument. The trust list starts with every issuing CA's certificate and CRL in the same order; Write and AddCertificate drop copies of them and RemoveCertificate refuses them. FinishRequest (and `gds_server_sign_request`) returns the CA that signed the certificate. CheckRevocationStatus checks the CRL of the CA whose key signed the certificate; for one that no CA here signed it answers Bad_CertificateInvalid when a CA has the name of its issuer and Bad_CertificateRevocationUnknown otherwise. RevokeCertificate and UnregisterApplication put a serial on the CRL of the CA that signed the certificate.

## AccessToken signing key

The AuthorizationService (docs/opengdsd.md, "AccessTokens") signs its JWTs with a key that the CA backend holds, so it can sit in an HSM like the CA keys (Elias, 2026-11-09). CA backends of ABI 5 offer `token_chain` and `token_sign`; earlier backends have no token key, and opengdsd then refuses to start with `authorization_service = true`.

- **Files:** `ca_dir/token/token.key.pem` (RSA 2048, encrypted PKCS#8 under the CA passphrase) and `ca_dir/token/token.der`, both made on first use. `gdsctl backup` puts both in its archive, so a restored GDS signs with the same key.
- **Certificate:** issued by the RSA CA. CN is the CA's CN followed by " AuthorizationService", O as configured, subjectAltName URI = the ServiceUri, keyUsage digitalSignature only, basicConstraints cA false, the leaf lifetime of the CA. It is not stored in the directory. It is issued again with the same key when the ServiceUri changes, the RSA CA changes, or fewer than 30 days remain.
- **Signer operations:** TOKEN_CHAIN (6) carries the ServiceUri and returns the token certificate followed by the RSA CA certificate. TOKEN_SIGN (7) carries a JWS signing input and returns the RS256 signature. The signer refuses any input that is not base64url header, '.', base64url payload with a header that starts `{"alg":"RS256"`, so the key cannot be used to sign certificates, CRLs or anything else.

## Sealed key export

An embedder's backups contain the CA private keys, encrypted by the signer itself to a backup key that only a quorum of people can open (UASM decision, Elias 2026-11-09). The key still never leaves the signer in a form that opengdsd or the embedder can read.

- **Recipients:** `opengds-signer --export-recipients FILE` names the X25519 public keys that can open an export, one per line as 64 hex digits, optionally after one word and a space (`uasm-backup-recipient <hex>`); blank lines and `#` comments are skipped, at most 16 keys. The file must be a regular file owned by root and not writable by group or others. The signer reads it once at start, before the sandbox, and stops with an error when it is missing or wrong. opengdsd never names recipients, so a compromised opengdsd can ask for an export but cannot choose who opens it.
- **Signer operation:** EXPORT_KEYS (8) has an empty body. Without `--export-recipients` it is refused with `GDS_EDENIED`. Otherwise the reply is the sealed export, and the signer logs each export with the number of recipients.
- **Format "OGKX"** (`src/ca/ca_seal.h`): version 1 holds the issuers RSA, P-256 and P-384; version 2 has the same layout with any issuer, and is written only when the CA has one of the other four. A reader of version 1 only refuses version 2. A random content key encrypts the certificate, the unencrypted PKCS#8 private key and the CRL of every issuer with AES-256-GCM. Each recipient gets a copy of the content key sealed with HPKE (RFC 9180) base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM. Any altered byte, or a key that is not a recipient, is refused (`GDS_EDENIED`).
- **Size:** a certificate, key or CRL is at most 32 KiB (`GDS_EINVAL`), a sealed copy at most 120 KiB (`GDS_ETOOBIG`). `opengds-signer` puts the plaintext together in its secure heap of 64 KiB, which in practice holds about 32 KiB of certificates, keys and CRLs together; beyond that the export fails with `GDS_ENOMEM`. With all seven CAs, an RSA 3072 CA and empty CRLs, a sealed copy for one recipient is about 8.4 KB, and it grew to 33 KB with 700 revoked certificates on one CRL; with 900 the export failed.
- **Not included:** the AccessToken key (an archive of `gdsctl backup` has it). `ca_dir/token/` is made again on first use after a restore, so AccessTokens and RefreshTokens issued before the restore stop verifying and clients request new ones.
- **CA backends:** ABI 6 adds `export_keys`. The OpenSSL backend seals to the recipients it is given; `ca_ipc` passes none and the signer uses its own. Older backends answer `GDS_EUNSUPPORTED`.
- **Plugin API:** `gds_server_export_ca_keys` (`gds_plugin.h`, plugin ABI minor 4) returns the sealed bytes through the signer. With the CA in process (no signer) it answers `GDS_EUNSUPPORTED`.

## Plugin hooks (UASM asks)

- `pre_sign` (issue #13): optional. It is called right before every signature with the operation, the store's request id and a borrowed view of the record. A refusal leaves no certificate and no store change, and `GDS_ESTATE` maps to Bad_InvalidState.
- `pluginFd` (issue #12): an optional pre-connected socket that the signer hands to its CA plugin. The signer never reads from it.
- `gds_store_cert_issue` (A24, store ABI minor 7): the GDS stores an issued certificate and moves its request from Received to Issued in one transaction. A request that is not Received any more is refused (`GDS_ESTATE`) and nothing is stored. On a replicated store a primary can lose its leadership between the two writes, or during a commit whose outcome it never learns. With two transactions, the request then stayed Received and the next primary signed it again, so one request ended up with two certificates. UASM's chaos test found this. With one transaction, a request that is Issued has its certificate, and a request that is Received has none. Backends before minor 7 still get the two separate writes.
- `gds_server_revoke_serial` (A23, `gds_plugin.h`): puts a serial that the store already marks revoked on the issuing CA's CRL: the CA that signed the certificate, given or else stored under that serial; by the certificate type when no certificate can be read; or, with neither certificate nor type, every issuer's CRL. UASM uses it for certificates that old nodes issued after a forced new primary and that the new primary never recorded. The signer still revokes only what the store marks revoked. As after RevokeCertificate, the certificate then leaves the trust lists and their LastUpdateTime moves.
