# Handover: OpenGDS and the OpenGDS Auditor

Written on 22 December 2026, when the work moved from Claude project threads to a local VS Code session. It records the state of `main` at that time, the standing rules, how to build and test locally, the decisions that have been made, and what is still open. Read it together with [CLAUDE.md](../CLAUDE.md), which holds the rules in short form.

## Rules that still apply

1. **GitHub Actions may not be run.** Elias, 22 Dec 2026: "Stop using actions". All workflows are disabled in the repository settings, and the workflow files were moved to `.github/workflows-disabled/`, where GitHub does not run them. Never enable, start or re-run a workflow, and never wait on CI. Put `[skip ci]` in commit messages. Only Elias can lift this rule.
2. **Test locally.** Before merging, run the full suite with **clang and gcc** on the rebased head (`ctest` in both build directories), and write the results in the PR description. With these results, the author merges their own PR by hand: squash merge, one PR per piece of work.
3. **Workflow files.** Moving a file back to `.github/workflows/`, or any other workflow change, needs Elias's explicit OK.
4. **Answer OPC UA questions from the specs.** Never ask Elias an OPC UA technical question: read the spec (OPC 10000-x, v1.05.x) and cite the clause. Where a drawing or plan disagrees with the spec, the spec wins. Ask Elias only product, business, legal or preference questions, and never write an assumption into code or docs in place of asking.
5. **Wording.** Say "primary/standby", never "master/slave".
6. **Code direction.** Code flows only from this repository into downstream products, never back: don't copy code from a commercial downstream project into OpenGDS (MPL 2.0). Keep the plugin API (`src/server/gds_plugin.h`, the store and CA ABIs) and `src/ui/gds/ogm.h` stable; they have downstream users.
7. **No made-up values in a UI.** If the server does not hold a value, leave the field out, or add a server read when it is a plain read of data the server already holds.
8. **open62541 upstream.** Never post to the open62541 project. Prepare patches and issue texts in `docs/upstream/`; Elias posts them himself, and upstream commits are authored by him only.
9. **No contact with Fraunhofer IOSB.**

## What is on main (dd35588, 22 Dec 2026)

- **opengdsd**: an OPC 10000-12 GDS on open62541 v1.5.11. It includes:
  - Directory and pull certificate management, with RSA, NIST P-256 and P-384, Brainpool P-256 and P-384, Curve25519 and Curve448 (one issuing CA per key algorithm; the last four where their directory was made, docs/ca.md).
  - Push management with a scheduler (`gdsctl push-targets`).
  - Trust lists and revocation.
  - Approvals as Part 9 DialogConditions; renewals are auto-approved and new applications wait for an admin.
  - KeyCredentials (§8.5, §8.6) and AccessTokens (§9.6, off by default).
  - OPC 10000-18 users and roles.
  - Annex G device setup and Reverse Connect.
  - mDNS announce.
  - The audit log, kept in the store with a hash chain. Since #171, past audit events are served over standard HistoryRead.
- **opengds-signer**: a separate process that holds the CA keys (`docs/ca.md`). It can export sealed CA keys for backups (OGKX, #167).
- **Command-line tools**: `gdsadm` (admin client), `gdsctl` (host tool) and `libgdsclient`. See `docs/opengdsd.md` and `docs/push.md`.
- **Frontends** (`src/ui`, `docs/ui-base.md`, `docs/opengds-manager.md`):
  - The shared GTK4 base (`ogui_core`, `ogui_gtk`, `ogui_net`).
  - The OpenGDS Manager pages library `ogui_gds`, which another program can embed with `ogm_manager_embed` (#175).
  - The `opengds-manager` program.
- **OpenGDS Auditor** (`tools/auditor`, `docs/auditor/`): `gdsaudit` (headless, with plan files and JSON/TAP/HTML/JUnit reports) and `gdsaudit-gui`. The GUI was rebuilt in the approved style in #169; #174 added the call log and #176 fixed a use-after-free on File > Save.
- **Packaging** (`docs/packaging.md`): .deb and .rpm packages, a container image, a static build and Windows. Releases are signed with Sigstore keyless only.

The last merges are #170 (GetCertificateRequest, dialog Time), #171 (HistoryRead of audit events), #172 (OpenGDS Manager), #173 (EL9 build fix), #169, #174 and #176 (Auditor), and #175 (the embedding API).

## Open items

- **#176 has not had a full-suite run.** Only the window and view-model tests ran on it. Run the full suite with clang and gcc on current main first.
- **Static checks**: about 40 style warnings remain, mostly in the shared base (`src/ui`).
- **Open PRs**:
  - #155 wires the Auditor into the release (GUI packages, static build, Windows, Flatpak, image). It touches `release.yml`, so it needs Elias.
  - #65 is a CI job against the .NET reference server (workflow). It is stale while Actions are off.
- **Stale branches**: many `claude/*` branches remain from squash-merged PRs. Their content is on main. Three never merged and are superseded: `claude/t1-signer` (#33), `claude/w2-next` (#137) and `claude/project-thread-08w0cy-rej-per`. Delete them only with Elias's OK.
- **Auditor**:
  - Calendar-bound work: a Windows smoke test and a vendor field run.
  - The Windows MSI needs an Authenticode signing certificate (Elias's decision), an `.ico`, and LGPL notices for the GTK DLLs it ships.
  - EL9 gets no `gdsaudit-gui`, because its GLib is too old.
- **OpenGDS Manager**: these are left out because no OPC UA source exists:
  - expiry alarm markers;
  - Push now;
  - which applications use a trust list;
  - last sign-in;
  - must-change-password;
  - an "audit chain intact" check.

  These screens are not drawn yet: first-run setup, key credentials, authorization service, reports, backup restore and settings.
- **ApplicationAdmin**: handled for the Directory (`gds_server_set_registration_rights_hook`; opengdsd does not use it). Still open: TrustList CloseAndUpdate for ApplicationAdmin (OPC 10000-12 §7.8.2.5); a Method deferred to may_manage or to the approval hook is still carried out after its Session was closed (OPC 10000-4 §5.7.4.1), registrations are not; the plugin queue has no share per Session.
- **A server certificate chain in the endpoint**: a server of another vendor may put its chain into EndpointDescription.serverCertificate (OPC 10000-6 §6.2.6); the Auditor's readers of that field (`cli/discover.c`, `core/uaclient.c`, `profile_server/srv_target.c`, `srv_wire.c`) and `tests/unit/test_own_config.c` still take it as one certificate.
- **open62541 upstream texts** in `docs/upstream/` are waiting for Elias to post them. When a fixed open62541 release is pinned, drop the matching patch from `docs/upstream/patches/v1.5.11/`.

## Decisions already made (don't ask again)

- **Architecture**:
  - G1: the signer runs as its own process.
  - G2: OpenSSL 3.5 at minimum.
  - G3: data lives only in the store, and audit history is served from the store's audit table through HistoryRead (open62541 historizing on, 22 Dec).
  - G4: a duplicate ApplicationUri is refused; the code is Bad_EntryExists, as OPC 10000-12 §6.5.6 says.
  - G5: certificate contents come from the registration; only the public key comes from the CSR.
  - G6: CA RSA 3072 / SHA-256 / 10 years; applications RSA 2048 / 1 year; ECC P-256 and P-384 with one CA per curve; Brainpool P-256 and P-384, Curve25519 (Ed25519) and Curve448 (Ed448) with one CA each where its directory was made (Elias, 1 Jan 2027); no RsaMin.
  - G8: at most 10,000 pending approvals.
  - Default approval policy: "renewals".
- **KeyCredentials (O3)**: approval follows the `approval` setting; the resources are listed in `opengdsd.conf`; the secret is stored as a salted hash.
- **AccessTokens (O5)**:
  - Resources are registered servers.
  - Lifetimes: 1 h for access tokens, 24 h for refresh tokens (refresh tokens are kept in memory).
  - Clients must have certificates from this GDS CA.
  - A token carries exactly the Roles that a Session of the same identity has: those of the users file and of the identity mapping rules, for a user made in the Manager too. Without a user these are the Roles that Application and TrustedApplication rules give the client application. One function in `gds_access.c` decides them for ActivateSession and the token service (Elias, 23 Dec 2026).
  - Only the client application itself and users of the users file get a RefreshToken.
  - The signing key lives in the signer.
  - The service is off by default.
- **Scheduled push targets (O1)**: managed with `gdsctl` on the host; there are no OPC UA methods for them.
- **Packaging**:
  - P1: Sigstore keyless only.
  - P2: RPMs for EL9 and Fedora.
  - P3: `ghcr.io/eliasny/opengds`.
  - P4: Debian 13, Ubuntu 24.04 and EL9, on amd64 and arm64.
  - P5: the Auditor image is `ghcr.io/eliasny/gdsaudit`.
- **Auditor verdicts**:
  - A1: lost pushed state = Warn.
  - A2: an expired certificate that is accepted = Warn.
  - A3: SAN URI mismatch = Fail.
  - A4: missing 1.05.07 SecureChannel enhancements = Warn.
  - A5: Bad_SessionIdInvalid expected; other Bad codes Warn.
  - A7: Warn after 30 s, Fail after 300 s.
  - The "preparation for certification" preset is a strict full run: operator steps are required, and any Not tested makes the run Incomplete.
  - The Windows GUI MSI stays in 1.0.
- **Frontends (22 Dec 2026)**:
  - The style is approved: an engineering-tool layout with ISA-101 greys, colour only for abnormal states, and numbered alarm priorities.
  - The free OpenGDS Manager is the full program for one server.
  - Alarm bands: 801–1000 = priority 1, 601–800 = 2, 401–600 = 3.
  - Sign-in shows an unknown server's certificate and lets the operator trust that one certificate.
  - The Lucide icons are bundled, with the ISC licence text shipped.
  - Observer is a well-known role (OPC 10000-3 §4.9.2).
- **Device onboarding** (OPC 10000-12 §7.5): a device authenticated under OPC 10000-21 is trusted without additional administrator approval. Devices without Part 21 support are onboarded manually (§7.1).

## Building and testing locally

The steps below were used in the project containers (Ubuntu 24.04, clang 18, gcc 13).

```sh
scripts/build_openssl.sh ~/deps/ossl                         # OpenSSL 3.5, static
OPENSSL_ROOT=~/deps/ossl CC=clang scripts/build_open62541.sh ~/deps/o62   # v1.5.11 + every patch, historizing ON
cmake -S . -B ~/b-clang -G Ninja -DOPEN62541_PREFIX=~/deps/o62 -DOPENSSL_ROOT_DIR=~/deps/ossl
ninja -C ~/b-clang && (cd ~/b-clang && ctest -j2)
CC=gcc cmake -S . -B ~/b-gcc -G Ninja -DOPEN62541_PREFIX=~/deps/o62 -DOPENSSL_ROOT_DIR=~/deps/ossl
ninja -C ~/b-gcc && (cd ~/b-gcc && ctest -j2)
```

- `sdk_server` and `sdk_client` are test peers on the SDK alone: [tests/sdk/README.md](../tests/sdk/README.md).
- The UI tests need GTK 4.12 or newer (`libgtk-4-dev`) and `xvfb-run`; `ui_shell_keys` also needs `xdotool` and is left out without it. The packages and the Auditor GUI need GLib 2.76 or newer.
- **Rebuild the open62541 prefix** whenever `docs/upstream/patches/v1.5.11/` or `scripts/build_open62541.sh` changes. `cmake/open62541.cmake` checks the patch hashes, and historizing must be on (#171). After changing the prefix, use a fresh build directory: CMake caches the library path, and new headers with an old library crash.
- **Parallel runs**: under `ctest -j2` or more, no two tests that run at the same time listen on the same TCP port. A test has ports of its own, or it is `RUN_SERIAL` (the tests against `opengdsd`). The ports in use are 4840 (`tests/ui/run_ogui_signin.sh`, for an address without a port) to 5930, 5932, 5934, 6241 to 6243, 6251 to 6253, 6261 to 6267, 6270, 6271, 6281 to 6298, 6300 to 6399 (`unit_server_chain`), 6401, 6404, 6410, 6420, 6421, 6430, 6431 (`integration_sdk_*`), 6440 (`integration_ui_session`), 6441 to 6443 (`integration_sdk_auditor`), 6480 (`integration_types_vs_opengdsd`), 6490, 6491, 6500 to 6599 (`unit_registration_rights`), 6600 to 6699 (`ui_ogm_hook`) (and 5931, 5933 and 5935, on which the three `integration_pull_agent_files_*` want nothing to listen) and, for the unit tests, 2000 to 4799 and 7000 to 32749 (listed in `tests/unit/CMakeLists.txt`). Give a new test ports outside these ranges and below 32768, because Linux gives clients the ports from there up. Don't run two suites (for example release and ASan) at the same time, because their tests share ports. On a busy machine tests can still time out: run such a test again alone before reporting a failure.
- **Leftover servers**: a `push_test_server`, `mock_gds` or `opengdsd` left over from a killed run, or from a test that ctest stopped at its timeout, shares its port silently with the next run's server (SO_REUSEPORT). Run `pkill opengdsd; pkill mock_gds; pkill -f push_test_server; pkill sdk_server` after either. The `-f` is needed because Linux cuts a process name to 15 characters and `push_test_server` has 16. With `-f`, `pkill` compares the whole command line, so it also ends a shell or an editor that has the name in its command.
- **Waiting for a server** in a test script: `until listening "$LOG"; do sleep 0.1; done`, with `listening` from `tests/listening.sh`, and a new or emptied log for every start. The library logs "Creating listen socket" before the port is open, so a client that starts on that line is refused now and then.
- **Sanitizers**: ASan+UBSan with `-DOPENGDS_SANITIZE=address,undefined`. For TSan, build open62541 with `SANITIZE=thread`, configure with `-DOPENGDS_SANITIZE=thread`, and run with `TSAN_OPTIONS=halt_on_error=1:suppressions=$PWD/tsan.supp`.
- **Compiler traps**: gcc 13 does not let `(void)` silence `warn_unused_result`, so test the result instead. clang evaluates call arguments left to right, so never read an out-parameter in the same call that sets it. Build with both compilers.
- **Spec texts**: reference.opcfoundation.org (Part 12 v1.05.07 markdown is downloadable) and the profile database API at profiles.opcfoundation.org.

## UI drawings

The approved drawings of the OpenGDS Manager and the Auditor are in [docs/ui-drawings/](ui-drawings/). Drawings 1, 2, 7, 8 and 9 are the OpenGDS Manager; 5, 6, 16, 17 and 18 are the Auditor. The pages follow them except where the server holds no such data (see "Open items").
