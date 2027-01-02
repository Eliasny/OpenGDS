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

The server's certificate has to name the host of the URL (OPC 10000-4
§6.1.3 Table 100). The dialog says which names it has if it does not, and
does not let it be trusted for that address. Without a CA file the dialog
asks about the server's certificate, and "Trust this server" is enough to
connect when the server sends its CA certificate, as `opengdsd` does
(`docs/ui-base.md`, "Connection and sign-in"). A CA certificate cannot be
trusted as a server's; it goes into the field Trust.

When the server's certificate has been renewed since, the dialog accepts the
new one without a question if the same CA issued it. "The same CA" is the one
the trusted certificate names: the CA certificate the server sends issued
itself, both the trusted and the new certificate name its key in their
authority key identifier, and its key verifies both (`docs/ui-base.md`,
"Connection and sign-in", has the five conditions). The new certificate also
has the same ApplicationUri, was issued later, is valid now, as is the CA
certificate, and names the host of the address, and the CA issued every older
trusted certificate that it replaces. The operator who trusted the server's
certificate has so in effect trusted that CA for its renewals; the first
question says so.

The dialog says that the certificate was renewed, also beside an error that
follows, and once connected the status bar names the new certificate.
Everything else still asks: a certificate of another CA, of a CA that another
CA issued, without a CA certificate or an authority key identifier, an older,
expired or not yet valid one, and one that does not name the address. Whether
the CA has revoked the new certificate is not checked on this way; give the CA
certificate and its revocation list (the fields Trust and Revocation list, or
`--trust` and `--crl`) to check the server by its CA instead.

`--connect` is for tests and
scripts: it uses the trusted certificates stored before, never asks whether
to trust a server, and reports a failure by its status code only. For
screenshots and test set-ups, `--suppress-hostname-invalid` on the command line lets
`--connect` go on, with a warning.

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

A form stays open until the server has accepted it, so a refused entry can
be corrected, and it closes when the connection ends.

An empty view says why where the server does: the users are shown to a
SecurityAdmin only, and a search without a hit says that nothing matches. A
waiting request can be read and decided by a RegistrationAuthorityAdmin only;
a SecurityAdmin sees that it waits, and its row holds no more than the time.
An application whose certificates the server does not give this user reads
"Certificate not shown". An export that cannot write its file says so.

Collapsing **Applications** while Servers, Clients or Client and server is
open shows all applications again.

In brackets after the user name stand only the administrator Roles that
these answers prove, such as `dana (DiscoveryAdmin, SecurityAdmin)`:
DiscoveryAdmin from RegisterApplication, RegistrationAuthorityAdmin from
Respond2, CertificateAuthorityAdmin from RevokeCertificate and SecurityAdmin
from AddUser. Each of these methods is for one Role alone
(`docs/opengdsd.md`, "What UserExecutable answers"). No method proves
another Role, so no other is named.

A server that gives the ApplicationAdmin Privilege through a program's hook
answers TRUE for RegisterApplication, UpdateApplication and
UnregisterApplication to everybody, and says so with its Property
`RegisterNeedsDiscoveryAdmin` (`docs/opengdsd.md`). There the three buttons
follow their methods. No Role is named from RegisterApplication, also for a
user who has DiscoveryAdmin, unless the server answers that it has no such
node: whatever the Property reads, and also when it cannot be read.

This needs a server that answers the attribute for each session: OpenGDS
from the change of December 2026. A server that answers TRUE to everybody
leaves the buttons enabled and decides at the call, and the status bar then
names Roles the user may not have. An older OpenGDS does so for all but
Approve and Reject.

## Pages

| Page | Reads | Changes |
|------|-------|---------|
| Applications | QueryApplications (paged), GetCertificates per application | RegisterApplication (after FindApplications: an application that has a record is not registered again, OPC 10000-12 §6.4 Table 3), UpdateApplication, UnregisterApplication (type the name to confirm), RevokeCertificate (cannot be undone) |
| Certificate requests | the waiting requests' DialogConditions (ConditionRefresh), `Approvals.GetCertificateRequest` for the CSR, GetApplication | Respond2 with OK (approve) or Cancel (reject), with the request's comment, which goes to the audit log |
| Trust list | the group's TrustList (Open/Read/Close) | AddCertificate, RemoveCertificate; a CA certificate or a CRL by Write + CloseAndUpdate |
| Users | UserManagement.Users, the Identities of every Role | AddUser, ModifyUser (password, disable), RemoveUser, AddIdentity/RemoveIdentity |
| Roles | RoleSet and Identities | through Users |
| Audit log | HistoryRead of the Server Object's events (OPC 10000-11 §6.5.3), then live audit events | nothing |

The GDS sends the dialogs of waiting requests only to
RegistrationAuthorityAdmin and SecurityAdmin. For another user the tree and
the status bar show no number of waiting requests, and the page says who is
shown them. A user who gets one of the two Roles while the window is open
sees the waiting requests after a Refresh; a Condition that the Events panel
has listed already is not listed again. When reading what the user may do
failed, the page says so and to choose Refresh.

### Certificate request

For a waiting request the page compares what the device sent (the CSR's
subject, URI, host names and key) with the application's registration.
The certificate is always issued with the names of the registration
(decision G5), so a difference is shown as information, not as a failure.
The key must suit the certificate type of the group, and the CSR's
signature must prove the key. opengdsd refuses a request with another
ApplicationUri or an unsuitable key when it arrives (OPC 10000-12 §7.9.3),
so only one that has waited since before an update can show these.
**Approve** is the default button; **Reject** asks to confirm. The comment
belongs to the selected request: each request keeps its own, and Reject
sends it too and shows it in the question.

### Trust list

Certificates are grouped as trusted or issuers only.

- A certificate that is no CA can be added as trusted, with AddCertificate
  (OPC 10000-12 §7.8.2.6), which needs the right to call it.
- A CA certificate can be added as trusted or as issuer only. AddCertificate
  takes no CA, so the program reads the list, adds the certificate and
  writes that part of it back (Write and CloseAndUpdate, §7.8.2.5). This
  needs the right to call CloseAndUpdate.
- A revocation list is added the same way, after its CA's certificate: it
  goes into the part of the list whose CA signed it. A full list replaces
  that CA's older full lists; an older one is not added. A delta CRL or a
  partition is added beside the others and replaces none.
- The server manages the revocation lists of its own certificate
  authorities: a list under one of their names is not taken, and the program
  says so.

The **Revocation list** column shows, for a CA, the newest full list it
signed ("Current" or "Out of date", with "empty" or the number of entries),
"Partial" if it has only deltas or partitions, and "Missing" if it has none.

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
ends or should read again. `ogm_manager_connected` may come a moment after
the sign-in was answered: the waiting requests that the server has reported
by then are kept. While one of the pages is the tab shown, the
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

`integration_ui_pages` (`tests/ui/run_ogm_pages.sh`) drives the forms, the
trust list, the search field, Pause, the comment of a request, the exports
(one into `/proc`, where no file can be made), the views with nothing to show,
a form that loses its server and the columns of the applications, the
requests and the audit log in a window 1360 px wide, against a real `opengdsd` (display needed; port
4865). Its first sign-in tells the pages about the session only after the
server has reported the waiting requests, as an embedding program may. With `OGM_SHOTS=dir` it writes pictures of the forms, messages and tables.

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
