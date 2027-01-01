# OpenGDS Auditor operator guide

This guide is for the person who runs the Auditor (`gdsaudit`) against a
device or application at a test bench, in CI or in the field. It covers
what to prepare, the first read-only run, runs that change the target, the
client and GDS profiles, reading the results, and what to do when a run goes
wrong.

The Auditor is a self-test tool. Its reports say "Self-test, not OPC
Foundation certification", and a clean run is preparation for
certification, not certification.

## 1. What the Auditor tests

| Profile | Command | Target | The Auditor plays |
| --- | --- | --- | --- |
| Server | `gdsaudit server` | A push-managed OPC UA Server (it has the ServerConfiguration Object, OPC 10000-12 §7.10) | The CertificateManager that pushes certificates and trust lists |
| Client | `gdsaudit client` | An application that pulls its certificate and trust list from a GDS (§7.3, §7.6) | A GDS that breaks the rules on cue |
| GDS | `gdsaudit gds` | A Global Discovery Server | Every client role of a GDS |

Every test has an id (`SRV-TL-02`, `CLI-CSR-03`), the clause it checks and a
verdict:

| Verdict | Meaning | Effect on the run |
| --- | --- | --- |
| Pass | Behaviour matches the cited clause | |
| Fail | Behaviour contradicts the cited clause; evidence is attached | Run Failed, exit 1 |
| Warn | Allowed by the spec but risky or ambiguous | Never fails a run |
| Not supported | An Optional feature the target does not advertise | |
| Not tested | A needed step did not happen (no `--allow-changes`, no hook, no operator, no session with the target) | Run Incomplete, exit 3 |

The test catalogues in [README.md](README.md), [server-profile.md](server-profile.md)
and [client-profile.md](client-profile.md) give, for each test, the check,
the pass rule and every other verdict's rule.

## 2. Before the first run

1. **Install** the `gdsaudit` binary (headless) and, for a desktop, `gdsaudit-gui`.
   Each prints its usage with `--help` and one line `<program> <version>` with `--version`.
2. **Pick a work folder** (`--work DIR`, default `./gdsaudit-work`). It holds
   the Auditor's identities and its test PKI. Keep it between runs: the target
   is told to trust the identities once.
3. **Create the identities** without touching any target:

   ```sh
   gdsaudit server --work ./w --init-only
   ```

   This writes two application certificates and a test CA:

   | File | Use on the target |
   | --- | --- |
   | `w/own/cert.der` | The plain identity. Trust it, but do **not** give it the SecurityAdmin Role |
   | `w/admin/own/cert.der` | The admin identity. Trust it and map it to SecurityAdmin (or give `--admin-user` and `--admin-password-file` instead) |
   | `w/ca/` | The Auditor TEST CA. Every certificate it issues says "OpenGDS Auditor TEST" and lives at most 30 days; an expired one is made anew at the next run |

4. **Get the target's certificate** (DER) and pin it with `--server-cert`.
   Most devices export it from their configuration tool or web page, or
   `gdsaudit discover --url opc.tcp://plc:4840 --certs certs/` lists the
   endpoints (policy, mode, user tokens, thumbprint) and writes each server
   certificate as `<SHA-1 thumbprint>.der`; check the thumbprint against the
   device before you pin it. In the desktop UI, Find endpoints on the Target
   tab does the same, and Use this endpoint pins the certificate.
   `--tofu` (trust on first use) exists for test setups only.
5. **CA-issued targets.** When a GDS already pushed the target's certificate,
   give its issuer and CRL too, or every session fails with
   Bad_CertificateChainIncomplete:
   `--target-trust gds-ca.der --target-crl gds-ca.crl` (repeat for an
   intermediate).
6. **Passwords** are always read from files (`--admin-password-file`,
   `--user-password-file`, `--password-file`, `--outsider-password-file`),
   never from the command line or a plan file. Keep those files readable only
   by you.

## 3. First run: read-only

Without `--allow-changes` only tests that read run; every test that would
change the target is Not tested. Start here on any device you care about.

```sh
gdsaudit server --url opc.tcp://plc:4840 --server-cert certs/plc.der \
    --work ./w --report results/plc-ro
```

The run prints TAP as it goes. At the end `results/plc-ro/` holds
`report.html`, `junit.xml`, `report.json` and `report.tap`. Expect exit 3
(Incomplete) on a read-only run.

## 4. Runs that change the target

`--allow-changes` lets the server profile push trust lists and
certificates. Before the first write the Auditor reads and saves every
CertificateGroup's trust list and certificates; at the end, on error and on
Ctrl-C it pushes them back and applies them. The restore is its own line in
the report (`SRV-RESTORE`) with its own verdict.

```sh
gdsaudit server --url opc.tcp://plc:4840 --server-cert certs/plc.der \
    --work ./w --allow-changes --report results/plc-full
```

Rules for live targets:

- Do not run against a device in production. A push changes the certificate
  peers use to reach it, and a target that does not apply changes
  atomically can be left half-changed if it crashes mid-test.
- SRV-UPD-09 (a pushed private key replaces the target's own) changes state
  the snapshot cannot restore, so it runs only when selected by name
  (`--only SRV-UPD-09`).
- If the restore line is not Pass, the run ends with exit 1. Check the
  target's trust list and certificate by hand before it goes back into
  service.
- Stopping a run: Ctrl-C (or SIGTERM, or Abort in the UI) lets the test in
  progress finish, marks the rest Not tested, and restores the target. A
  second Ctrl-C kills the Auditor without a restore.
- Pausing: SIGUSR1 (or Pause in the UI) waits before the next test; SIGUSR2
  resumes.

### Restarts, the setup state and operator steps

Some tests need something done to the target between steps:

| Tests | Need | Give |
| --- | --- | --- |
| SRV-PER-* (changes survive a restart) | The target restarted | `--restart-cmd CMD`: a command that starts the restart and returns |
| SRV-SET-* (application setup state, Annex G.2) | The target reset to its setup state | `--only SRV-SET --setup-cmd CMD`; ResetToServerDefaults (SRV-SET-06) only with `--allow-reset` |
| Any test marked O in the catalogue | A manual step by a person | An operator (below) |

Without the command or an operator, those tests are Not tested. The setup
tests run only when selected by name and are in no preset, because a reset
removes the target's configuration.

An operator answers manual steps. At a terminal, `--prompts /dev/stdin`
lets you answer as the run goes: the Auditor prints the step and waits for
`<n> done`, `<n> skip` or `<n> fail <note>`. Skip leaves the test Not
tested; fail fails it with your note. To repeat a run unattended, keep the
answers in a file and give it with `--prompts FILE` (or `hooks.prompts` in a
plan). Without `--prompts`, every manual step is skipped. In the desktop UI
an Operator step window asks instead.

Optional identities widen the run: `--user U --user-password-file F` (an
authenticated user without SecurityAdmin; tests that need it are Not tested
otherwise), and `--slow` for tests that take more than a minute.
`--settle-timeout S` (default 300) is how long the Auditor waits for the
target to put a change in use (after ApplyChanges a target may close
channels or restart), to re-key channels, to close sessions and to raise a
change's audit event; past 30 s it
warns, past S it fails. The time counts from the response of the change.
For a server that raises no audit events the two audit tests wait S once each,
plus 30 s for each further change of SRV-AUD-01.
`--request-timeout S` (default 30, 1 to 600) is how long the Auditor waits
for the answer to one request. The target learns the limit: it is the
request's timeoutHint (OPC 10000-4 v1.05.07 §7.32), and the target may cancel
the operation after it. OPC 10000-12 sets no time limit for a Method. Raise
the value for a device that needs longer, for example to make an RSA key pair
for CreateSigningRequest, or for ApplyChanges with a shutdown notice.

## 5. Client profile

The client profile waits for the application under test to come to the
Auditor's fake GDS. Each test starts the application's pull cycle through a
**trigger**: the program after `--` on the command line. The Auditor runs it
with the GDS URL, CA, CRL, user and password file in `GDSAUDIT_*`
environment variables ([client-profile.md](client-profile.md) lists them and
the `GDSAUDIT_ACTION` values for probe, restart and run).

```sh
gdsaudit client --listen 4850 --work ./wc --report results/hmi \
    -- ./pull-once.sh --device hmi-7
```

Before the run, make the application trust the fake GDS's certificate once
(the out-of-band step of Annex G.1). The fake GDS listens on localhost unless
`--listen-any` is given; the probe server uses the next port. Without a
trigger, the tests that need one are Not tested.

## 6. GDS profile

```sh
gdsaudit gds --url opc.tcp://gds:58810 --trust gds-ca.der --crl gds-ca.crl \
    --user admin --password-file admin.pw \
    --outsider-user guest --outsider-password-file guest.pw \
    --work ./wg --report results/gds
```

The GDS is trusted explicitly (`--trust`, at least one). Without
`--allow-changes` the tests that register applications or issue
certificates are Not tested. Each run tags what it creates with a random run
tag printed at the start.

Prepare three things in the GDS:

- **The Auditor's certificate.** Add `<work>/own/cert.der` to the GDS's trust
  list once, but give it no Role and no Privilege. A GDS can tie the
  ApplicationAdmin Privilege to a certificate (§6.2, Table 2); the tests of
  what others must not do would then fail, because their Sessions use this
  certificate too. The rights belong to `--user`.
  Some tests sign in with a wrong password on purpose, and a GDS may limit
  sign-ins after that, most of all from a certificate it does not know. Trust
  or register the Auditor's certificate at the GDS under test, and leave five
  minutes between runs.
  `gds.p18.user_rule_grants_role`, `change_password`, `disable_user` and
  `remove_self` therefore sign in as `--user` just before each sign-in they
  judge and, when it is refused, twice just after it. A refusal is judged only
  when all three work within 30 seconds; else the test is Not tested. A sign-in
  that works needs no such control: it passes where it had to work, and a
  disabled user or an old password that is accepted is a Fail.
  Two things cannot be told. Without `--user` these four tests are Not tested
  when a sign-in is refused. A GDS that locks out by user name instead of by
  client is not seen by a control with another user name.
- **`--user`: the administrator.** It needs these Roles for the whole
  profile. BadUserAccessDenied in the evidence of a test means that one of
  them is missing; the certificate and KeyCredential tests that need the call
  are then Not tested. A test that expects a wrong request to be refused
  gets this code instead of the one the spec names, and gives Warn.

  | Role | For |
  | --- | --- |
  | DiscoveryAdmin (§6.2) | Registering, changing and removing applications |
  | CertificateAuthorityAdmin (§7.2) | Certificates, revocation and trust lists |
  | KeyCredentialAdmin (§8.2) | KeyCredentials (`gds.kc.*`) |
  | SecurityAdmin | Roles and users (OPC 10000-18, `gds.p18.*`). In OpenGDS also the right to see audit events (`gds.ev.*`, `gds.az.audit_*`) |

- **`--outsider-user`: a user without any Role or Privilege.**
  `gds.sec.anonymous_register` and the `gds.acc.*_other` and
  `gds.acc.*_needs_ca_admin` tests call Methods as this user and expect a
  refusal. Without the option they use an Anonymous Session. They are Not
  tested when the GDS refuses that Session, and when there is no `--user`
  either: the administrator would then be the same Anonymous user.
  A GDS may hold such a user's signing request until an administrator has
  reviewed it, so `gds.acc.sign_other` calls FinishRequest once when the
  request is accepted: a certificate is a Fail, anything else a Warn.

The AccessToken tests (`gds.az.token_*`, `gds.az.audit_*`) request a token as
an application they have registered, with the certificate the GDS issued to
it, for a Server they have registered. They are Not tested when the service
gives such a Client no token (the AccessTokenRequestor Privilege, §9.2) or
does not take the ApplicationUri of a registered Server as ResourceId.

Not every GDS has everything. When the Directory is a plain DirectoryType,
the GDS is no CertificateManager (§3.1.8), and the certificate and trust list
tests are Not supported. The Auditor requests RSA certificates only: when the
DefaultApplicationGroup does not list RsaSha256ApplicationCertificateType, the
tests that need a certificate are Not tested.

## 7. Plan files and the desktop UI

A plan file holds a whole run so it repeats exactly
([plan-files.md](plan-files.md)):

```sh
gdsaudit run plans/plc.toml
```

The desktop UI (`gdsaudit-gui`) runs the same engine, so it gives the same
verdicts. Read-only is its default, and a change of the kind of target starts
a new read-only plan; allowing changes asks for a confirmation
naming the device, its address and the pinned certificate's thumbprint. Its
tabs follow the work: Target (what is tested and how the Auditor reaches it),
Tests (a preset: quick read-only check, full run, or preparation for
certification, a full run that needs the hooks so any Not tested makes it
Incomplete; and the checklist of tests), Run, Results (each test's evidence,
notes, clause and ConformanceUnit; Copy as bug report) and Compare runs (a run
next to the one of the same target before it). The checklist is saved as
`tests.only`, so the plan runs the same tests headless.
A server plan runs its slow tests only with `tests.slow = true`; where a full
run or a certification preparation leaves them out, the window says so. While
the CRL field is empty it shows the several CRLs that a GDS plan holds from
its file: type a CRL there to replace them, and choosing another kind of
target drops them.

## 8. Reading the results

| File | For |
| --- | --- |
| `report.html` | People: summary, a table per ConformanceUnit, every test with clause, evidence and notes |
| `junit.xml` | CI: Fail is a failure, Not supported and Not tested are skipped |
| `report.tap` | The shell: TAP 13 with a YAML block per test |
| `report.json` | Machines and UASM: schema in [report-json.md](report-json.md) |
| `--events FILE` | The live event stream as JSON Lines; the UI opens it with File > Open results folder |

Exit codes: 0 all passed (Warns allowed), 1 at least one Fail (or a failed
restore), 2 the run could not be done (bad options, target unreachable,
unreadable plan, report not written), 3 no Fail but some Not tested.

Before a run, `server` and `gds` ask the target for its endpoints once.
Without an answer they print the address and the status and run no test.
`server` leaves this out with `--setup-cmd`, because that command may be what
starts the target.

When a test fails, start from its row in the catalogue: the Check column
says what the Auditor did, the evidence line gives the status code or
thumbprint it saw. To repeat one test, use `--only SRV-TL-02` (a prefix
selects a group: `--only SRV-TL`).

## 9. Windows

The headless `gdsaudit.exe` is one static program in a zip with its
licences; it needs no DLLs beyond Windows' own. It runs the same tests and
gives the same verdicts, with these differences:

- **File protection.** Windows has no Unix mode bits. Keep the work folder
  (it holds private keys) and password files in your own profile, such as
  `%LOCALAPPDATA%\gdsaudit`, where NTFS permissions keep other users out.
- **Pausing.** There is no SIGUSR1. Ctrl-C and Ctrl-Break abort and restore
  as on Linux; to pause, use the desktop UI.
- **Client triggers.** The program after `--` can be an `.exe`, or a `.bat`
  or `.cmd` script (run through `cmd /c`). It gets the same `GDSAUDIT_*`
  variables plus the Windows basics (`SystemRoot`, `PATHEXT`, `TEMP`,
  profile folders).
- **Hooks and prompts.** `--restart-cmd` and `--setup-cmd` run through
  `cmd.exe /c`, so give a Windows command (a `.bat`, or `ssh` to the
  device). `--prompts` reads a file of answers prepared before the run.
- Paths in plan files can use `/`, or `\` inside single-quoted TOML strings
  (`dir = 'C:\audits\plc'`); a relative path is taken from the plan file's
  folder as on Linux.

## 10. Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Most tests Not tested with `setup: admin session -> BadSecurityChecksFailed` | The target does not trust `<work>/admin/own/cert.der` |
| Most tests Not tested with `setup: admin session -> BadUserAccessDenied` | The target trusts `<work>/admin/own/cert.der` but does not map it to SecurityAdmin |
| `# N test(s) Not tested because the connection was lost or a call was not answered: ...` at the end of the report | The calls it names got no answer. Look in the target's log, then repeat the run. A target that loses the connection on the same call in every run has a fault that the Auditor reports this way and cannot name |
| Tests Not tested with `(no answer: the Auditor's own session was lost or the call timed out)` | The target closed the connection or the session, or did not answer in time. Look in its log for a crash or a restart, then repeat the run |
| Every session fails with Bad_CertificateChainIncomplete | The target's certificate is CA-issued: add `--target-trust` and `--target-crl` |
| Exit code 2, `the Auditor's certificate ... expired on` | Its own identities live a year and are not renewed by themselves: delete the folder the message names, run `gdsaudit` again and trust the new certificate on the target. From 30 days before, a `#` line in the run gives the date |
| `BadCertificateUntrusted` on the plain identity | Trust `<work>/own/cert.der` on the target |
| Tests needing `user` are Not tested | Give `--user` and `--user-password-file` |
| SRV-PER tests are Not tested | Give `--restart-cmd`, or answer the restart prompt (`--prompts`) |
| GDS tests show BadUserAccessDenied where a call should work | The `--user` lacks a Role (section 6) |
| `gds.acc.*` tests are Not tested: no Anonymous Session | Give `--outsider-user` and `--outsider-password-file` |
| `gds.acc.*` tests fail because a call succeeded | First check that the GDS gave `<work>/own/cert.der` no Role and no Privilege (section 6) |
| Client tests are all Not tested | No trigger after `--`, or the trigger exits nonzero; see `<work>/trigger.log` |
| A test warns after 30 s | The target took longer than 30 s to put a change in use; it fails only past `--settle-timeout` |
| Tests Not tested with `no answer on the Auditor's own connection (...)` | In a test that changes the target, a call got no answer, the connection was lost or no Session was free. The evidence line `without the loss:` keeps what the verdict would have been |
| `Bad_TooManySessions` | The target allows few Sessions. The Auditor's old ones go after 2 minutes; close other clients and repeat |
| `Processing the message returned the error code BadTcpMessageTooLarge`, then Bad_SecureChannelClosed | The target answered with a message of more than 1,310,720 bytes or 320 chunks, which the Auditor does not take |
| The run ends with `restore FAILED` | Check and fix the target's trust list and certificate by hand before reuse |

To check the Auditor itself, run it against its self-test targets:
`push_test_server` (and `push_test_server --list-mutants` for the faults
each test must catch) and `pull_test_client`. CI does this on every change.
