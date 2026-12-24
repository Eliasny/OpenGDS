-- OpenGDS store schema 7: who started a certificate request.
-- SPDX-License-Identifier: MPL-2.0
-- caller is the SHA-256 of the SecureChannel certificate that called
-- StartSigningRequest or StartNewKeyPairRequest (OPC 10000-12 §7.9.5:
-- FinishRequest comes over the same certificate). NULL: a request from
-- before this schema or one made inside opengdsd; it has no caller to
-- compare with.
ALTER TABLE requests ADD COLUMN caller BLOB;
