# OpenGDS Auditor (gdsaudit)

Free Part 12 test tool. Results are a self-test, not OPC Foundation certification.
Layout follows the Auditor plan; this commit holds the seed code from the 2 Nov demo,
brought under the rules in `docs/architecture.md`.

| Path | Contents |
| --- | --- |
| `core/` | X.509 helpers, test CA (`TEST` subjects, 30-day validity), OPC UA client helpers with checked results; `plan.c`: plan files (libc only, CTests `auditor_plan_files` and `auditor_run_plan`) |
| `selftest/` | Known-good targets: `push_test_server` (its PushManagement methods and `--break` mutants in `push_mgmt.c`; `--lose-admin` ends the Auditor's admin session during a run, `--max-sessions` limits the Sessions, `--apply-delay` puts a change in use late, `--session-events` raises an audit event for every channel and Session), `pull_test_client`, and `run_demo.sh` (CTest `selftest_demo_flow`) |
| `profile_server/` | `gdsaudit server`: the server profile of [docs/auditor/server-profile.md](../../docs/auditor/server-profile.md), with `run_vs_push.sh` (CTest `srv_profile_vs_push_test_server`: pinned verdicts against the good target, every mutant caught) and `run_own_connection.sh` (CTest `srv_profile_own_connection` and `_writes`: trouble with the Auditor's own connection, such as an admin session that is refused, lost or without SecurityAdmin, is Not tested, never a verdict about the target) `run_variants.sh` (CTest `srv_profile_variants`: behaviour the spec allows is never a Fail) and `run_faults.sh` (CTest `srv_profile_faults`: pinned verdicts for faults, small limits and a slow restart that the mutant runs do not have). `push_driver`: the demo's CertificateManager script |
| `profile_client/` | `gdsaudit client`: the client profile of [docs/auditor/client-profile.md](../../docs/auditor/client-profile.md), with `run_client_profile.sh` (CTests `client_profile_*`: pinned verdicts against the good client, every mutant caught, no Fail for allowed behaviour). `mock_gds`: plays a minimal GDS for pull clients, loopback only by default; with `--break` also faulty GDSs and ones that use what the spec leaves open (`mock_gds.h` lists them) |
| `profile_gds/` | `gdsaudit gds`: OpenGDS's T0 spec test programs ([docs/spec-coverage.md](../../docs/spec-coverage.md)), with `run_vs_mock.sh` (CTests `gds_spec_vs_mock_gds*`: pinned verdicts against `mock_gds`) and `run_mock_variants.sh` (CTest `gds_spec_vs_mock_variants`: its `--break` variants) |
| `include/gdsaudit/plan.h` | Plan files: load, save, edit by `table.key`, and the command line a plan stands for ([docs/auditor/plan-files.md](../../docs/auditor/plan-files.md)) |
| `include/gdsaudit/engine.h` | The engine API the front ends use: the event stream (run started, test started, note, verdict, run finished), event sinks, abort, and the JSON Lines schema |
| `report/` | Result list built from the event stream, the JSON Lines writer and parser, the HTML, JUnit XML, JSON and TAP reports (libc only). CTests `auditor_report_events` and `auditor_report_formats` (`cli/test_reports.sh`: the four reports of a real run agree with the engine) |
| `avm/` | View-model of the desktop UI (GLib/GIO, no GTK): the plan form, presets and checks (`avm_plan.c`), the test list and choice (`avm_tests.c`), and a live run of the headless engine (`avm_run.c`). CTests `avm_plan` and `avm_run_vs_push_test_server` (the UI's way of running gives the verdicts pinned for the headless run) |
| `ui/` | `gdsaudit-gui`, the GTK4 desktop app on the frontends' shared base (`src/ui`): one file per tab (`page_target.c`, `page_tests.c`, `page_results.c` for Run and Results, `page_compare.c`), the window in `win_main.c`. CTest `gui_smoke` (every tab and dialog, and the keyboard shortcuts, on a virtual display) |

Build:

```sh
scripts/build_openssl.sh "$HOME/.cache/openssl"         # pinned OpenSSL 3.5.9, static
OPENSSL_ROOT="$HOME/.cache/openssl" \
  scripts/build_open62541.sh "$HOME/.cache/open62541"   # pinned v1.5.11, hardened
cmake -S . -B build -G Ninja -DOPEN62541_PREFIX="$HOME/.cache/open62541" \
  -DOPENSSL_ROOT_DIR="$HOME/.cache/openssl"
cmake --build build && ctest --test-dir build --output-on-failure
```

Every subcommand also takes `--events FILE` (the event stream as JSON Lines,
schema in `engine.h`) and `--report DIR`: `report.html`, `junit.xml`,
`report.json` (schema in [docs/auditor/report-json.md](../../docs/auditor/report-json.md))
and `report.tap` (TAP version 13 with a YAML block per test).
SIGINT or SIGTERM aborts a run: later tests are Not tested and the server
profile still restores the target. SIGUSR1 pauses before the next test (the
test in progress finishes) and SIGUSR2 resumes.
`--prompts FILE` gives the run an operator: a test that needs a manual step
(such as restarting the device) prints it and waits for one line
`<n> done|skip|fail [note]` in FILE (`/dev/stdin` for a person at the
terminal). Skip leaves the test Not tested, fail fails it with the note.
Without `--prompts`, every manual step is skipped. Prompts and answers are
events (`prompt`, `prompt_answered`) and notes of the test. Every OPC UA
service call the engine makes (Read, Write, Call, Browse, BrowseNext,
TranslateBrowsePathsToNodeIds, HistoryRead) is a `call` event with the first node, the
number of operations, the service result, the first operation result that is
not Good and the time (`cli/calltrace.c`, linked with `ld --wrap`; builds
whose linker has no `--wrap` emit none). Calls are not part of the results
or reports; the desktop UI shows them in its Log while a run goes. The HTML report has a table
per ConformanceUnit, taken from `docs/auditor/catalogue.csv`.

Desktop UI: `gdsaudit-gui [PLAN.toml]` (built when GTK 4.12+ and the
frontends' shared base `src/ui` are built; `-DOPENGDS_BUILD_AUDITOR_GUI=ON|OFF|AUTO`,
needs `libgtk-4-dev`). It is built on the frontends' shell
([docs/ui-base.md](../../docs/ui-base.md)): menus, toolbar, a tree at the left,
five tabs, a properties panel, the run log at the bottom and a status bar. It
runs the `gdsaudit` binary next to it (or `$GDSAUDIT_ENGINE`) with
`--events` and shows the stream live, so it holds no test logic and gives the
headless verdicts.

| Tab | What it does | Tree at the left | Properties |
| --- | --- | --- | --- |
| Target | What is tested (a device managed by a GDS, an application that uses a GDS, or a GDS), its address and sign-in. Find endpoints runs `gdsaudit discover` (below) and lists each endpoint's mode, policy, user tokens, security level and certificate thumbprint; Use this endpoint takes its address with its certificate pinned. Save target keeps it under a name (`~/.config/gdsaudit/targets.ini`, paths only). Another kind of target starts a new plan: the quick read-only check with every test, no name and no plan file | Saved targets | The pinned or offered certificate |
| Tests | The preset (quick read-only check, full run, preparation for certification: a full run that needs the hooks, so any Not tested makes the run Incomplete) and the checklist of tests with clause and what each does (reads, changes, operator). The checklist is `tests.only` (below); with no test chosen, Start is off and nothing can be saved; Test again still runs its one test | The plan's groups (from `docs/auditor/catalogue.csv`), with counts | The plan, or the chosen test |
| Run | A banner while the run may change the device, the group in progress with the progress bar, and every test with its verdict as it arrives | Each group's state | The run |
| Results | The outcome, a filter by verdict and every test; a test's details show the engine's evidence line, its notes and the operator's answers, the clause and ConformanceUnit, with Test again (that test alone, same plan) and Copy as bug report | Each group's outcome | The selected test |
| Compare runs | A run next to the run of the same target before it: both verdicts per test and Fixed, Still fails, New failure or Same | The kept runs by target | Both verdicts of the selected test |

Allowing changes asks for a confirmation naming the device, its address and
the pinned certificate's thumbprint (Cancel has the focus). Stop and restore
finishes the current test and restores the target; closing the window during
a run does the same. Pause waits before the next test. When a test needs a
manual step, an Operator step window shows it and the run waits: Done, Skip
or It failed (which needs a note). Each run is kept in
`~/.local/share/gdsaudit/runs/<time>-<profile>/` (`events.jsonl`,
`output.log`, `report/`); File > Open results folder shows any folder with an
`events.jsonl`, also of a headless `--events` run. Report > Export report
writes `report.html`, `junit.xml`, `report.json`, `report.tap` and
`events.jsonl` to a folder. The plan is kept between sessions in
`~/.config/gdsaudit/last-plan.toml` (no passwords: only the paths of password
files). Open plan (Ctrl+O), Save (Ctrl+S) and Save plan as (Ctrl+Shift+S)
read and write plan files
([docs/auditor/plan-files.md](../../docs/auditor/plan-files.md)): a plan saved
in the UI runs headless with `gdsaudit run PLAN.toml` with the same command
line, and every UI run's command line is built from the plan; keys the window
has no field for are kept and used. For the server profile, the restart
command (`--restart-cmd`) lets the persistence tests restart the target;
preparation for certification needs it.

The test list comes from the engine: `gdsaudit PROFILE --list-tsv` prints
one line per test (id, clause, title, changes 0/1, operator 0/1). `--only`
and `tests.only` take a comma-separated list: each item is an id prefix
(`SRV-TL`), or `=` and a whole id (`=gds.dir.unregister`, not
`gds.dir.unregister_revokes`); the checklist writes such a list.
`gdsaudit-gui --screenshot DIR [--plan P] [--run RUNDIR] [--compare OLDER NEWER] [--select ID]`
writes a picture of each tab and dialog from real run folders. CTest
`gui_clicks` (`ui/clicks.c`) uses the window on a virtual display against
`push_test_server`.

`gdsaudit discover --url URL [--network] [--certs DIR]` runs FindServers,
GetEndpoints on the URL and each opc.tcp DiscoveryUrl, and with `--network`
FindServersOnNetwork (Part 4 §5.5.2 to §5.5.4). It prints one tab-separated
record per server, endpoint or error (format in `cli/discover.h`), and with
`--certs` writes each server certificate as `<SHA-1 thumbprint>.der`.

A plan file holds a whole run, so a run saved once repeats exactly, headless
or from the UI ([docs/auditor/plan-files.md](../../docs/auditor/plan-files.md)):

```sh
gdsaudit run plans/plc.toml               # relative paths are relative to the plan
gdsaudit run plans/plc.toml --only SRV-TL # options after the plan add to it
```

Server profile against a push-managed Server. The target must trust both
certificates of the Auditor, `<work>/own/cert.der` and
`<work>/admin/own/cert.der`, and map the second one to SecurityAdmin:

```sh
gdsaudit server --work ./w --init-only            # create the identity and test PKI
gdsaudit server --url opc.tcp://host:4840 --server-cert srv.der --work ./w --allow-changes
push_test_server --list-mutants                   # the --break faults and the test catching each
```

When the target's certificate is CA-issued (a device a GDS has already pushed),
also give its issuer and that issuer's CRL, or every session fails with
Bad_CertificateChainIncomplete:

```sh
gdsaudit server --url opc.tcp://host:4840 --server-cert srv.der \
    --target-trust gds-ca.der --target-crl gds-ca.crl --work ./w --allow-changes
```

Both options repeat for an intermediate. They are trusted wherever the pinned
certificate is, never in the checks that a new certificate from the test CA is
in use.

The push setup tests (SRV-SET-*, 12 Annex G.2) need the target in its
application setup state. They run only when selected, after `--setup-cmd`
(or the operator at a terminal) has reset it; ResetToServerDefaults is called
only with `--allow-reset`:

```sh
gdsaudit server --url opc.tcp://host:4840 --server-cert srv.der --work ./w \
    --allow-changes --only SRV-SET --setup-cmd ./factory-reset.sh --allow-reset
```

`push_test_server --setup` is the self-test's target for them: InApplicationSetup
until the SecurityAdmin Role has an identity (AddIdentity), and a
ResetToServerDefaults that starts it again from its defaults.
