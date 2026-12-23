# OpenGDS Manager

`opengds-manager` is the desktop program of OpenGDS. It manages one
OpenGDS server over OPC UA, with the standard methods of OPC 10000-12,
-9, -11 and -18 only, so it needs no private interface and nothing on the
server's host. It is the free program for one server (decided by Elias,
2026-12-22). UASM reuses its pages and adds its fleet screens.

It is built on the frontends' shared base (`docs/ui-base.md`); its pages
are the library `ogui_gds` in `src/ui/gds`, the program is
`src/ui/manager/main.c`.

```sh
opengds-manager                                   # sign in with the dialog
opengds-manager --connect opc.tcp://gds:58810 --user admin \
                --password-file admin.pw [--trust ca.der] [--crl ca.crl]
```

## Window

The tree on the left lists the server, **Certificate requests** (with the
number waiting), **Applications** (all, Servers, Clients, Client and
server), **Certificate groups** (DefaultApplicationGroup's trust list),
**Access** (Users, Roles) and **Audit log**. Each opens a tab; the
properties of the selected row are on the right, the server's events at
the bottom. The status bar shows the endpoint, the security, the user with
their administrator Roles, the number of applications and of waiting
requests.

The first button on the toolbar is **Connect** while there is no session;
it opens the sign-in dialog. With a session it is **Disconnect**, and when
the connection is lost it is Connect again. In the File menu the one of the
two that does not apply is greyed out. Ctrl+F finds, F5 refreshes and
Ctrl+Q quits (`docs/ui-base.md`, "Keyboard shortcuts").

## What the user may do

Each button follows the method it calls: the program reads the
UserExecutable attribute of that method (OPC 10000-3 §5.7.1) after signing
in and again on Refresh, and greys out a button whose method the session may
not call. A Role given or taken away while the window is open therefore
shows after a Refresh.

In brackets after the user name stand only the administrator Roles that
these answers prove, such as `dana (DiscoveryAdmin, SecurityAdmin)`:
DiscoveryAdmin from RegisterApplication, RegistrationAuthorityAdmin from
Respond2, CertificateAuthorityAdmin from RevokeCertificate and SecurityAdmin
from AddUser. Each of these methods is for one Role alone
(`docs/opengdsd.md`, "What UserExecutable answers"). No method proves
another Role, so no other is named.

This needs a server that answers the attribute for each session: OpenGDS
from the change of December 2026. A server that answers TRUE to everybody
leaves the buttons enabled and decides at the call, and the status bar then
names Roles the user may not have. An older OpenGDS does so for all but
Approve and Reject.

## Pages

| Page | Reads | Changes |
|------|-------|---------|
| Applications | QueryApplications (paged), GetCertificates per application | RegisterApplication, UpdateApplication, UnregisterApplication (type the name to confirm), RevokeCertificate (cannot be undone) |
| Certificate requests | the waiting requests' DialogConditions (ConditionRefresh), `Approvals.GetCertificateRequest` for the CSR, GetApplication | Respond2 with OK (approve) or Cancel (reject), with a comment that goes to the audit log |
| Trust list | the group's TrustList (Open/Read/Close) | AddCertificate, RemoveCertificate, a CRL by Write + CloseAndUpdate |
| Users | UserManagement.Users, the Identities of every Role | AddUser, ModifyUser (password, disable), RemoveUser, AddIdentity/RemoveIdentity |
| Roles | RoleSet and Identities | through Users |
| Audit log | HistoryRead of the Server Object's events (OPC 10000-11 §6.5.3), then live audit events | nothing |

### Certificate request

For a waiting request the page compares what the device sent (the CSR's
subject, URI, host names and key) with the application's registration.
The certificate is always issued with the names of the registration
(decision G5), so a difference is shown as information, not as a failure.
The key must suit the certificate type of the group, and the CSR's
signature must prove the key. **Approve** is the default button; **Reject**
asks to confirm.

### Trust list

Certificates are grouped as trusted or issuers only. Each certificate
authority shows whether its revocation list is there and current. Adding a
certificate asks whether it is trusted or only an issuer. A revocation list
is written into the list next to its issuer.

### Audit log

The From and To dates read past records with HistoryRead. Only a
SecurityAdmin may read them; others see live records only, and the page
says so. New audit events are added on top while the page is open
(**Pause live view** stops that). **Export** writes the shown records as
CSV; a cell that starts with `=`, `+`, `-` or `@` gets a leading apostrophe so that a
spreadsheet does not run them.

## Embedding the pages

A program with a frame of its own (the UASM Manager) shows the same pages
with `ogm_manager_embed` (`src/ui/gds/ogm.h`) instead of
`ogm_manager_new`. It keeps its tree, properties panel, bottom panel,
status bar and Refresh; it adds the pages' tree items it wants
(`ogm_manager_add_nav`, again after every rebuild of its tree), opens them
with `ogm_manager_open`, and tells the manager when the session connects,
ends or should read again. While one of the pages is the tab shown, the
page fills the properties and sets the tools; the embedder's own tabs are
left alone (`ogm_manager_owns`). Connect, Disconnect and Refresh stay the
embedder's: a page's first tool is always its Disconnect (`app.disconnect`),
and the pages never switch `app.connect`, `app.disconnect` or `win.refresh`
on or off.

## Not shown

The drawings have some things the server cannot serve over OPC UA today;
the program leaves them out rather than show a made-up value:
certificate expiry warnings as alarm markers (the server raises no expiry
alarm), "Push now", the applications that use a trust list, last sign-in
and "must change password" of users, and whether the audit log's hash
chain is intact (`gdsctl verify-audit` on the server's host).

## Tests

`integration_ui_manager` (`tests/ui/run_manager.sh`) runs a real
`opengdsd`, imports a small plant, gives four applications certificates,
restarts with `approval = manual` so that a first certificate and a
renewal wait, and opens every item of the tree with `--smoke`, which then
disconnects and signs in again. With a picture directory as third argument
it also writes `applications.png`, `certificate-request.png`,
`trust-list.png`, `users.png`, `roles.png` and `audit-log.png` with
`--screenshot`. Last it stops the server under a signed-in Manager
(`--lost`). The first toolbar button and the File menu must fit the session
at every step.

It also runs the window as a user with DiscoveryAdmin and
CertificateAuthorityAdmin, one with RegistrationAuthorityAdmin and one with
Observer, and checks which buttons work and what the status bar says.
`test_ogm_rights` (`tests/ui/test_ogm_rights.c`), which the script runs,
checks the same data without the window, and that a Role given to an open
session and taken away again is read again.
