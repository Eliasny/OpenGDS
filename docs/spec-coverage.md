# Spec coverage matrix

This file answers one question: does every function that the specifications
introduce have a spec test? It lists each Method, Object and Event that
OPC 10000-12 v1.05.07 defines, its ModellingRule as the OPC NodeSet
(`Opc.Ua.Gds.NodeSet2.xml`, `Opc.Ua.NodeSet2.xml`) gives it, the clause,
and the spec tests that cover it. The verdict in brackets is what opengdsd
gets today (`tests/integration/pull/expected/opengds.csv`). A failing or
not supported verdict is a finding against opengdsd, not a gap in the tests.
`tools/auditor/profile_gds/phases.csv` names the phase that turns each one
green.

A test has to fail on a faulty GDS and must not fail one that only uses what
the clause leaves open. `tools/auditor/profile_gds/expected/mock_variants.csv`
holds such GDSs, played by the Auditor's `mock_gds`, with the verdict each test
must give (CTest `gds_spec_vs_mock_variants`).

Rule column: M is Mandatory, O is Optional. "M if service" is Mandatory on
the service Object, which is itself Optional.

## GDS side (Auditor GDS profile, `tools/auditor/profile_gds/`)

| Spec item | Kind | Rule | Clause | Tests (opengdsd verdict) |
|---|---|---|---|---|
| DirectoryType | Applications folder, member list | M | §6.5.3 | `gds.model.directory` (pass) |
| FindApplications | Method | M | §6.5.4 | `gds.dir.find_unknown` (pass); an argument that is no URI: `unit_directory_records` (pass) |
| RegisterApplication | Method | M | §6.5.6 | `gds.dir.register_bad_type` (pass), `gds.dir.register_no_names` (pass), `gds.dir.register_no_uri` (pass), `gds.dir.register_server_no_urls` (pass), `gds.dir.register_valid` (pass), `gds.sec.anonymous_register` (pass); record rules of §6.5.5, reverse connect, Bad_EntryExists: `unit_directory_records` (pass) |
| UpdateApplication | Method | M | §6.5.7 | `gds.acc.update_other` (pass), `gds.dir.update_application` (pass); by the application itself, Bad_WriteNotSupported for a new ApplicationUri: `unit_directory_records` (pass) |
| UnregisterApplication | Method | M | §6.5.8 | `gds.acc.unregister_other` (pass), `gds.dir.unregister` (pass), `gds.dir.unregister_revokes` (pass); its certificates give no rights any more, not even after a new registration: `unit_revoked_app` (pass); by the application itself: `unit_directory_records` (pass) |
| GetApplication | Method | M | §6.5.9 | `gds.dir.get_application` (pass), `gds.dir.get_unknown` (pass) |
| QueryApplications | Method | M | §6.5.10 | `gds.dir.query_by_uri` (pass), `gds.qry.capabilities` (pass), `gds.qry.na_excluded` (pass), `gds.qry.name` (pass), `gds.qry.paging` (pass), `gds.qry.product_uri` (pass), `gds.qry.type_mask` (pass), `gds.qry.uri_pattern` (pass); LIKE lists (OPC 10000-4 §7.7.3): `unit_directory_query` (pass); names by locale: `unit_directory_records` (pass) |
| QueryServers | Method (deprecated) | M | §6.5.11 | `gds.qry.servers` (pass); pages that do not split a record, Bad_ResponseTooLarge: `unit_directory_query` (pass) |
| ApplicationRegistrationChangedAuditEventType | Event | M | §6.5.12 | `gds.ev.auditing_flag` (pass), `gds.ev.registration_changed` (pass) |
| Directory roles | DiscoveryAdmin, self-admin | M | §6.2 | `gds.acc.unregister_other` (pass), `gds.acc.update_other` (pass), `gds.sec.anonymous_register` (pass); self-admin ends when the certificate is revoked: `unit_revoked_app` (pass); ApplicationAdmin through an embedding program's hook: `unit_registration_rights` (pass); opengdsd gives the Privilege to nobody |
| CertificateDirectoryType | member list | M | §7.9.2 | `gds.model.directory` (pass) |
| StartSigningRequest | Method | M | §7.9.3 | `gds.acc.sign_other` (pass), `gds.acc.sign_sign_only` (pass), `gds.cm.bad_csr` (pass), `gds.cm.csr_wrong_uri` (pass), `gds.cm.sign_bad_group` (pass), `gds.cm.sign_bad_type` (pass), `gds.cm.sign_null_group` (pass), `gds.cm.sign_unknown_app` (pass), `gds.cm.signing_flow` (pass) |
| StartNewKeyPairRequest | Method | M | §7.9.4 | `gds.acc.keypair_sign_only` (pass), `gds.cm.keypair_bad_format` (pass), `gds.cm.keypair_pem` (pass), `gds.cm.keypair_pfx` (pass), `gds.cm.keypair_unknown_app` (pass) |
| FinishRequest | Method | M | §7.9.5 | `gds.cm.finish_unknown` (pass), `gds.cm.keypair_pem` (pass), `gds.cm.keypair_pfx` (pass), `gds.cm.signing_flow` (pass) |
| RevokeCertificate | Method | O | §7.9.6 | `gds.acc.revoke_needs_ca_admin` (pass), `gds.cm.revoke` (pass), `gds.cm.revoke_foreign` (pass), `gds.cm.revoke_unknown_app` (pass), `gds.ev.certificate_revoked` (pass); the certificate leaves the TrustLists, which get the new CRL: `unit_revoked_lists` (pass); clients that pull fetch it: `integration_pull_vs_opengdsd` and `spec_annex_g_vs_opengdsd`, step 8 of each (pass) |
| GetCertificateGroups | Method | M | §7.9.7 | `gds.cm.groups` (pass), `gds.cm.groups_unknown` (pass) |
| GetCertificates | Method | O | §7.9.8 | `gds.acc.get_certificates_other` (pass), `gds.cm.get_certificates` (pass), `gds.cm.get_certificates_bad_group` (pass), `gds.cm.get_certificates_unknown` (pass), `gds.cm.revoke` (pass) |
| GetTrustList | Method | M | §7.9.9 | `gds.tl.get_trustlist` (pass) |
| GetCertificateStatus | Method | M | §7.9.10 | `gds.cm.status_after_issue` (pass), `gds.cm.status_new` (pass) |
| CheckRevocationStatus | Method | O | §7.9.11 | `gds.cm.check_bad_signature` (pass), `gds.cm.check_good` (pass), `gds.cm.check_revoked` (pass) |
| CertificateRequestedAuditEventType | Event | M | §7.9.12 | `gds.ev.certificate_requested_delivered` (pass); a waiting request that is deleted with its application: `unit_cert_requests` (pass) |
| CertificateDeliveredAuditEventType | Event | M | §7.9.13 | `gds.ev.certificate_requested_delivered` (pass) |
| CertificateRevokedAuditEventType | Event | O | §7.9.14 | `gds.ev.certificate_revoked` (pass) |
| CertificateManager roles | CertificateAuthorityAdmin, self-admin | M | §7.2 | `gds.acc.get_certificates_other` (pass), `gds.acc.revoke_needs_ca_admin` (pass), `gds.acc.sign_other` (pass), `gds.acc.tl_add_needs_ca_admin` (pass), `gds.sec.none_session` (pass); self-admin ends when the certificate is revoked: `unit_revoked_app` (pass) |
| EccBrainpoolP256r1-, EccBrainpoolP384r1-ApplicationCertificateType | CertificateType | O | §7.8.4.13, §7.8.4.14 | `integration_types_vs_opengdsd`, `unit_cert_requests`, `unit_ca` (pass) |
| EccCurve25519-, EccCurve448ApplicationCertificateType | CertificateType | O | §7.8.4.15, §7.8.4.16 | `integration_types_vs_opengdsd`, `unit_cert_requests`, `unit_ca` (pass) |
| TrustListType | Object, LastUpdateTime, FileType | M | §7.8.2.1 | `gds.ev.trustlist_updated` (pass), `gds.model.certificate_group` (pass), `gds.tl.add_remove` (pass), `gds.tl.close_discards` (pass), `gds.tl.write_update` (pass); LastUpdateTime "shall also reflect changes made in other ways" (a new CRL, a new CA certificate): `unit_revoked_lists` (pass) |
| Open | Method (FileType) | M | §7.8.2.2 | `gds.tl.open_bad_mode` (pass), `gds.tl.write_anonymous` (pass) |
| OpenWithMasks | Method | M | §7.8.2.3 | `gds.tl.open_with_masks` (pass) |
| Read / file position | FileType | M | §7.8.2.4 | `gds.tl.read_bad_handle` (pass), `gds.tl.read_chunked` (pass) |
| CloseAndUpdate | Method | M | §7.8.2.5 | `gds.tl.write_update` (pass); a revoked certificate is refused: `unit_revoked_lists` (pass) |
| AddCertificate | Method | M | §7.8.2.6 | `gds.acc.tl_add_needs_ca_admin` (pass), `gds.tl.add_no_issuer` (pass), `gds.tl.add_remove` (pass), `gds.tl.add_untrusted_flag` (pass), `gds.tl.add_while_open` (pass); a revoked certificate is refused: `unit_revoked_lists` (pass) |
| RemoveCertificate | Method | M | §7.8.2.7 | `gds.tl.add_remove` (pass), `gds.tl.remove_unknown` (pass) |
| TrustListMasks | DataType | M | §7.8.2.9 | `gds.tl.open_with_masks` (pass) |
| CertificateGroupType | TrustList, CertificateTypes, alarms | M | §7.8.3.1 | `gds.ev.group_alarms` (not_supported), `gds.model.certificate_group` (pass) |
| KeyCredentialManagement / KeyCredentialServiceType | Object | O | §8.5.3 | `gds.kc.service` (pass) |
| StartRequest (KeyCredential) | Method | M if service | §8.5.5 | `gds.kc.policy_without_key` (pass), `gds.kc.request_flow` (pass), `gds.kc.sign_only` (pass), `gds.kc.start_unknown_uri` (pass) |
| FinishRequest (KeyCredential) | Method | M if service | §8.5.6 | `gds.kc.cancel` (pass), `gds.kc.finish_unknown` (pass), `gds.kc.request_flow` (pass) |
| Revoke (KeyCredential) | Method | O | §8.5.7 | `gds.ev.keycred_revoked` (pass), `gds.kc.revoke` (pass), `gds.kc.revoke_unknown` (pass) |
| KeyCredential audit events | Events | M if service | §8.5.8 - §8.5.11 | `gds.ev.keycred_requested_delivered` (pass), `gds.ev.keycred_revoked` (pass); an administrator's rejection: `unit_refused_audit` (pass); a waiting request that is deleted with its application: `unit_keycred` (pass) |
| AuthorizationServices / AuthorizationServiceType | Object | O | §9.6.4 | `gds.az.service` (pass); the ServiceCertificate check before a token, SupportedRoles and the GeneratesEvent references: `unit_authz` |
| RequestAccessToken | Method (deprecated) | O | §9.6.5 | **none** (not offered: deprecated) |
| StartRequestToken | Method | O | §9.6.6 | `gds.az.sign_only` (pass), `gds.az.start_unknown_resource` (pass), `gds.az.token_flow` (pass); the AccessTokenRequestor Privilege (§9.2) ends when the certificate is revoked: `unit_revoked_app` (pass) |
| FinishRequestToken | Method | O | §9.6.7 | `gds.az.finish_unknown` (pass), `gds.az.token_flow` (pass); the Roles of every kind of identity: `unit_authz` |
| RefreshToken | Method | O | §9.6.8 | `gds.az.refresh_rejected` (pass), `gds.az.token_refresh` (pass); who gets a RefreshToken: `unit_authz` |
| GetServiceDescription | Method | M if service | §9.6.9 | `gds.az.description` (pass) |
| AccessTokenRequestedAuditEventType | Event | M if service | §9.6.10 | `gds.az.audit_requested` (pass) |
| AccessTokenIssuedAuditEventType | Event | M if service | §9.6.11 | `gds.az.audit_issued` (pass) |
| mDNS announce, FindServersOnNetwork (LDS-ME) | SRV and TXT records, capability `GDS` | O | §4.3.4, §5, Annex C, Annex D | `unit_disc_mdns`, `integration_mdns_watch` step 3 (pass; not Auditor tests: the GDS profile does not cover discovery) |
| MulticastDnsEnabled (the GDS's own ServerConfiguration) | Property | M | §7.10.3 | `unit_disc_mdns` (reads TRUE with `mdns = true`); writing it is refused, see Known gaps |
| UpdateCertificate, CreateSigningRequest, ApplyChanges, GetRejectedList, CertificateGroups (the GDS's own ServerConfiguration) | Methods, Object | M | §7.10.1, §7.10.3 | `unit_own_config`: left out on purpose, see Known gaps; with a user certificate list ApplyChanges, GetRejectedList and DefaultUserTokenGroup are there and work |
| CancelChanges, ResetToServerDefaults (the GDS's own ServerConfiguration) | Methods | O | §7.10.11, §7.10.13 | **none** (not offered; `unit_own_config` checks that) |
| CreateCredential, the KeyCredentialConfiguration folder (the GDS's own ServerConfiguration) | Method, Object | O | §8.6 | **none** (left out; `unit_own_config` checks that) |

Security of the channel and sessions: `gds.sec.endpoints` (pass; Part 4
§5.4.4, Part 7), `gds.sec.none_session` (pass), `gds.sec.anonymous_register`
(pass), and the sign-only tests `gds.acc.sign_sign_only` (pass),
`gds.acc.keypair_sign_only` (pass), `gds.kc.sign_only` (pass) and
`gds.az.sign_only` (pass). FileType handles are per Session
(Part 20 §4.2.2): `gds.tl.handle_other_session` (pass).

What the profile does not ask for is covered by opengdsd's own tests
(not Auditor tests). `unit_cert_requests` and `integration_pull_vs_opengdsd`
step 2b (pass) both cover: Bad_CertificateUriInvalid and Bad_NotSupported of
StartSigningRequest (§7.9.3); FinishRequest from another client certificate,
for a key pair a second time and for an unknown ApplicationId (§7.9.5);
GetCertificateStatus for a group the application is not in and after a
revocation (§7.9.10). Only `unit_cert_requests` (pass) covers: FinishRequest
for a request the signer refused (§7.9.5); who may call GetCertificateGroups
(§7.9.7); the events of a request rejected later and of a failed
RevokeCertificate (§7.9.12, §7.9.14); UnregisterApplication while a
certificate is being signed (§6.5.8). The event of an administrator's
rejection (§7.9.12) is in `unit_approval_audit` (pass).

## Roles and users (OPC 10000-18, phase W4)

Part 18 v1.05 applies to the GDS through §6.2 and §7.2 of Part 12, which name
the Roles; opengdsd lets a SecurityAdmin configure them over SignAndEncrypt.

| Spec item | Kind | Rule | Clause | Tests (opengdsd verdict) |
|---|---|---|---|---|
| RoleType Identities | Property | M | §4.4.1 | `gds.p18.identities_read` (pass) |
| AddIdentity / RemoveIdentity | Method | O | §4.4.5, §4.4.6 | `gds.p18.add_remove_identity` (pass), `gds.p18.identity_needs_admin` (pass), `gds.p18.anonymous_admin` (pass), `gds.p18.user_rule_grants_role` (pass) |
| AddApplication / RemoveApplication | Method | O | §4.4.7, §4.4.8 | `gds.p18.add_remove_application` (pass) |
| AddEndpoint / RemoveEndpoint | Method | O | §4.4.9, §4.4.10 | `gds.p18.add_remove_endpoint` (pass), `unit_authz`, `integration_role_endpoints` |
| RoleType Endpoints, EndpointType: a Role with entries is granted only to Sessions on a listed Endpoint | Property | O | §4.4.1, §4.4.2 | `unit_authz`, `integration_role_endpoints` |
| Fixed Roles (Anonymous, AuthenticatedUser, TrustedApplication) | Objects | M | §4.3 | `gds.p18.fixed_roles` (pass) |
| RoleMappingRuleChangedAuditEventType | Event | M | §4.5 | `gds.p18.audit_rule_changed` (pass) |
| UserManagement Users, PasswordLength | Properties | M | §5.2.1 | `gds.p18.add_remove_user` (pass), `gds.p18.short_password` (pass), `gds.p18.user_mgmt_needs_admin` (pass) |
| AddUser / RemoveUser | Method | M | §5.2.5, §5.2.7 | `gds.p18.add_remove_user` (pass), `gds.p18.remove_self` (pass) |
| ModifyUser (Disabled) | Method | M | §5.2.3, §5.2.6 | `gds.p18.disable_user` (pass) |
| ChangePassword | Method | M | §5.2.8 | `gds.p18.change_password` (pass) |

## Failed sign-ins (OPC 10000-4)

| Spec item | Rule | Clause | Tests |
|---|---|---|---|
| Lock out a client application after five failures, in ActivateSession, FinishRequestToken and ChangePassword, including a password that does not decrypt, a wrong user token signature and an untrusted user certificate, which open62541 refuses itself. Not counted: a token that fits no UserTokenPolicy of the endpoint | M | §7.40.2.1 | `unit_lockout`, `unit_authz` |
| Protection against repeated attempts with invalid user identity tokens: lock-out per client (the ApplicationUri of a registered application, else the certificate), and one check every ten seconds for all unknown certificates together | M | §5.7.3.1 | `unit_lockout` |

## Push side (Auditor server profile, `docs/auditor/server-profile.md`)

ServerConfigurationType (§7.10), the push TrustList (§7.8.2) and the
KeyCredentialConfiguration (§8.6) of a server under test are covered by the
107 SRV-* tests: SRV-CAP (capabilities), SRV-TL (TrustList methods), SRV-CSR
(CreateSigningRequest), SRV-UPD (UpdateCertificate), SRV-TXN (transactions,
ApplyChanges, CancelChanges), SRV-WIRE, SRV-PER, SRV-REJ (GetRejectedList),
SRV-SET (Annex G.2 setup), SRV-KC (KeyCredentialConfiguration) and SRV-AUD.

KeyCredential push (§8.6), against `push_test_server` with a mutant per test:

| Spec item | Clause | Tests (verdict) |
|---|---|---|
| CreateCredential, KeyCredentialConfigurationType Object | 12 §8.6.3, §8.6.5 | `SRV-KC-01` (pass), `SRV-KC-02` (pass) |
| SecurityAdmin for Create-, Update- and DeleteCredential | 12 §8.6.3, §8.6.7, §8.6.8 | `SRV-KC-03` (pass) |
| GetEncryptingKey | 12 §8.6.6 | `SRV-KC-04` (pass) |
| UpdateCredential: RsaEncryptedSecret, SecurityPolicy, thumbprint, plaintext | 12 §8.6.7 | `SRV-KC-05` .. `SRV-KC-08` (pass) |
| DeleteCredential | 12 §8.6.8 | `SRV-KC-09` (pass) |
| ServiceStatus | 12 §8.6.5 | `SRV-KC-10` (pass, slow) |
| OpenGDS as the administration component (§8.4): `gdsadm push keycred` and `keycred-delete` | 12 §8.4, §8.5.5 - §8.5.7, §8.6.3 - §8.6.8 | `integration_push_vs_opengdsd` steps 7b to 7d, `unit_push_keycred` |

OpenGDS as the CertificateManager and Administration Component that pushes
(`src/push/`, `gdsadm`):

| Spec item | Clause | Tests |
|---|---|---|
| Only TrustedCertificates are trusted; IssuerCertificates complete a chain | 12 §7.8.2.8; 4 §6.1.3 | `unit_push_trust`; `integration_push_engine` cases `issuer-only`, `renew-foreign`, `rejected-issuer-only` |
| A server's certificate names the host of the URL used, and its ApplicationUri; a suppressed host check is reported | 4 §6.1.3 (Table 100), §5.5.1; 12 §5.3.5 | `unit_host_check`; `integration_gdsadm_host`; `integration_push_engine` cases `host-name-report`, `host-name-enforce`; `integration_push_vs_opengdsd` step 5b; `integration_ui_signin` |
| DiscoveryAdmin has no right to request certificates: no "Register and trust" for the ApplicationUri of a push target | 12 §7.2 (Table 18), §7.8.2.8 | `integration_push_engine` cases `rejected-target`, `rejected-target-later` |
| The pushed TrustList must trust the one who pushes it | 12 §7.7.2 (Table 22) | `unit_push_trust`; `integration_push_vs_opengdsd` step 3b; `spec_annex_g_vs_opengdsd` step 6 |
| The session with the GDS ends with the last call to it | 12 §6.3 | `integration_push_vs_opengdsd` step 4 |
| No push to a Server in the application setup state | 12 Annex G.2, §7.10.3 | `integration_push_engine` case `setup-state`; `spec_annex_g_vs_opengdsd` step 6 |
| FindApplications first: RegisterApplication only when the GDS has no record with the ApplicationUri; more than one record is an error; a record that differs is reported, and an answer with the record of another ApplicationUri counts as a failed FindApplications; after a failed FindApplications only a refusal of the question leads to RegisterApplication | 12 §6.4 (Table 3), §6.5.4 | `unit_register_new`; `integration_push_vs_fake_gds` steps 2, 3; `integration_push_vs_opengdsd` steps 11, 12; `spec_annex_g_vs_opengdsd` step 6 |
| RegisterApplication for an ApplicationUri that has a record: Bad_EntryExists; the record is used | 12 §6.4 (Table 3), §6.5.6 | `unit_register_new` |
| ProductUri of a record: the product's or none | 12 §6.5.5 | `integration_push_vs_opengdsd` step 3; `integration_push_vs_fake_gds` step 3 |

## Application setup (Annex G) and Reverse Connect (`tests/spec/`)

OpenGDS's own client side of Annex G is covered by `tests/spec/test_spec_annex_g.c`
(against the Auditor's `push_test_server --setup` and `mock_gds`) and end to
end with opengdsd by `tests/spec/run_annex_g_vs_opengdsd.sh`.

| Spec item | Clause | Tests (verdict) |
|---|---|---|
| Push setup: setup state check (State NoConfiguration, InApplicationSetup) | 12 Annex G.2, §7.10.3 | `annexg.g2.in-setup` (pass), `annexg.g2.state` (pass), `annexg.g2.not-in-setup` (pass) |
| Push setup: only a pre-authorized device | 12 Annex G.2 (last paragraph), §7.5 | `annexg.g2.not-preauthorized` (pass) |
| Push setup: trust list, certificate, ApplyChanges; CancelChanges on failure, device stays in setup | 12 Annex G.2, §7.7.2, §7.10.11 | `annexg.g2.setup` (pass), `annexg.g2.presents-issued` (pass), `annexg.g2.cancel-in-setup` (pass) |
| Push setup: SecurityAdmin Role configured (AddIdentity, Application rule), device leaves setup | 12 Annex G.2, G.3; 18 §4.4.3, §4.4.5 | `annexg.g2.admin-rule` (pass), `annexg.g2.setup` (pass) |
| Reverse Connect: ReverseHello, Server identity checked | 6 §7.1.3 (Table 78) | `annexg.rc.wrong-uri` (pass), `annexg.rc.setup` (pass) |
| Pull setup: register, CSR with a new key, FinishRequest, trust list, persisted together | 12 Annex G.1, §7.6 (Table 21) | `annexg.g1.first` (pass); persisted as one set: `integration_pull_agent_files_1` to `_3` (pass) |
| Pull setup: the issued certificate instead of credentials; no connection to an untrusted GDS | 12 Annex G.1 | `annexg.g1.renew-check` (pass), `annexg.g1.untrusted-gds` (pass) |
| Pull setup: a pending request continues in the next run | 12 §7.6 (Table 21, SigningRequestPending) | `annexg.g1.pending` (pass) |
| Pull: an answer of FinishRequest that got lost: asked again, or the certificate from GetCertificates with the key that was kept | 12 §7.6 (Table 21, FinishRequest), §7.9.5, §7.9.8 | `annexg.g1.lost-answer` (pass), `annexg.g1.recover` (pass) |
| Pull: the GDS holds a certificate that the application never got: one new request | 12 §7.6 (Table 21), §7.9.8, §7.9.10 | `annexg.g1.missed-renewal` (pass) |
| Pull: a certificate that the application cannot use (other key or ApplicationUri, not valid now, no path of valid CA certificates to the TrustList) is not installed; IssuerCertificates are taken in any order | 12 §7.9.5; 4 §6.1.3 (Table 100); 6 §6.2.2 | `unit_pull_agent`, `client_profile_vs_pull_agent` (CLI-FLT-03 to -06) |
| Pull: an existing record that does not match is used and reported, not changed | 12 §6.4 (Table 3, FindApplications) | `unit_pull_agent` |
| Pull: a LastUpdateTime that is not known (DateTime.MinValue) does not stop the download, and the same list is no change | 12 §7.6 (Table 21, GetTrustList), §7.8.2.1 | `annexg.g1.list-unknown-time` (pass) |

## Peers on the SDK alone (`tests/sdk/`)

A Server and a Client that share no code with OpenGDS, against `opengdsd` and `gdsadm`. The OPC Foundation's Compliance Test Tool was not run.

| Test | What it shows | Clauses |
|---|---|---|
| `integration_sdk_pull` | registration, signing request, approval, renewal, a key from the GDS, revocation, trust list | §6.4, §7.6, §7.9.3 to §7.9.10 |
| `integration_sdk_push` | push to the library's ServerConfiguration: first push, removal of a CA, renewal, restart, a Client that may not push | §7.7.2 to §7.7.4 |
| `integration_sdk_pair` | the two trust each other through the GDS; a revoked certificate is refused on both sides; RegisterServer2 leaves no record | §6.4, §7.6, §7.7.2 to §7.7.4, §7.9.6 |
| `integration_sdk_auditor` | `gdsaudit` against a server that lists no endpoint without security: discovery, the server profile's snapshot, CLI-REG-03 | §6.5.5, §7.10 |

## UASM (Part 14 SKS, Part 21 onboarding, Part 100)

UASM keeps its own matrix in `tests/spec/coverage.csv` in the UASM
repository (merged in UASM PR #30). It lists 202 NodeSet members: 53 from
Part 14 (PubSubKeyServiceType, SecurityGroupType and the key push types),
80 from Part 21 (the Registrar and DeviceRegistrar types), 66 from Part 100
and 3 from Part 5. Each row names the catalogue tests that check it, or
says why none applies, or names the open decision it waits on.

## Known gaps

These items have no test yet, and each needs work before it can have one:

- Connecting with a Brainpool, Ed25519 or Ed448 certificate. §7.3: "The
  CertificateManager shall ensure that any application with a Certificate
  issued by the CertificateManager may connect securely to the
  CertificateManager using that Certificate". opengdsd has no endpoint for
  these keys yet.
- AccessTokens for the UserName and X.509 UserTokenPolicies. The Auditor
  has no user credentials of the target, so `gds.az.token_flow` uses the
  Session's own identity (an Anonymous policy, §9.3 Implicit); opengdsd's
  unit test `unit_authz` covers the other two policies and the lockout. It
  also covers what the Auditor cannot bring about on a target: a bad
  ServiceCertificate, a failed signing and the Roles of managed and rule-only
  users.
- RequestAccessToken (§9.6.5), which the spec deprecates; opengdsd does not
  offer it.
- Groups without an RSA type. The Auditor requests
  RsaSha256ApplicationCertificateType only, so on a DefaultApplicationGroup
  that lists none (§7.8.3.3 leaves the types open) every test that needs a
  certificate is Not tested. In the same way it checks AccessToken signatures
  with RS256, ES256 and ES384; another algorithm is a Warn (6 §6.5.2.3 names
  none).
- Writing MulticastDnsEnabled on the GDS's own ServerConfiguration
  (§7.10.3: "It can be changed by writing to the Variable"). opengdsd
  reads it from `mdns` in its configuration and refuses the write (every
  Variable is read-only to sessions): open62541 1.5 has no public call
  to start or stop the announce at run time.
- Push management of the GDS itself: not supported (§7.10.1). `opengdsd`
  renews its own certificate itself, at start and while it runs
  (`docs/opengdsd.md`, "The GDS's own certificate"). So the Methods of
  ServerConfigurationType that are Mandatory there (§7.10.3) are left out on
  purpose, and so are CreateCredential and the KeyCredentialConfiguration
  folder (§8.6).
- GetRejectedList (§7.8.3.1, Optional) on GDS certificate groups. The push
  side covers it as SRV-REJ, and the push engine calls it on devices
  (`tests/integration/test_push_engine.c`, `docs/push.md`).
- Push side: DefaultValidationOptions, HasSecureElement and
  ConfigurationFile, the ServerConfiguration ProductUri, ApplicationNames and
  ApplicationType, the CertificateExpired and TrustListOutOfDate alarms, and
  AuthorizationServiceConfigurationType (§9.7) have no SRV-* test yet.
- KeyCredentialUpdatedAuditEventType and KeyCredentialDeletedAuditEventType
  (§8.6.9, §8.6.10) on a managed Server: no SRV-* test yet, and
  `push_test_server` does not raise them.
