# Frontends' shared base (src/ui)

The OpenGDS manager, the UASM manager and the Auditor share one GTK4 base
written in C, under MPL 2.0. It holds everything the three windows have in
common, so that they look and act the same: the window layout, the style,
the event and alarm lists, the certificate viewer and trust list
comparison, the confirmations and error texts, and the connection and
sign-in. Each frontend adds only its own screens.

Code flows one way: from this open base into UASM, never back.

The screens it was built for are the approved drawings in the project
files (`ui-drawings/`). Which of them the servers can serve today over
OPC UA, and what is missing, is in `frontends/screen-gaps.md` there.

## Libraries

| Library    | Needs                       | Holds |
|------------|-----------------------------|-------|
| `ogui_core` | OpenSSL, GLib              | certificate and CRL facts (`ogui_cert`), trust list comparison (`ogui_trustdiff`), StatusCode texts and alarm priorities (`ogui_text`) |
| `ogui_gtk`  | `ogui_core`, GTK 4.12+     | style and icons (`ogui_style`), window (`ogui_shell`), tables (`ogui_table`), tree (`ogui_nav`), properties (`ogui_props`), alarm markers and lists (`ogui_alarm`), confirmations and errors (`ogui_dialog`), certificate and trust list views (`ogui_certview`), the program's own certificates (`ogui_pki`) |
| `ogui_net`  | `ogui_gtk`, open62541, `gds_client` | the session on a worker thread (`ogui_session`), the sign-in dialog (`ogui_signin`) |

The base's readers of certificates and CRLs, `ogui_session_new` and
`ogui_fetch_server_cert` keep OpenSSL from asking for a pass phrase at the
terminal from then on (`src/common/no_prompt.h`).

`#include "ogui.h"` gives all of them. `ogui-demo` is a gallery of every
part with sample data: `ogui-demo --screenshot DIR` writes the pictures,
`ogui-demo --smoke` opens and closes every part.

CMake option `OPENGDS_BUILD_UI` = `AUTO` (default: built when GTK 4.12 is
found), `ON` (fail without GTK) or `OFF`. `ogui_net` and the demo need the
open62541 build as well, so the Auditor's GUI-only Windows build
(`OPENGDS_AUDITOR_GUI_ONLY`) has `ogui_core` and `ogui_gtk` but no
`ogui_net`.

## Window layout

`ogui_shell_new(app, "OpenGDS Manager")` makes the window of the drawings:

```
 menu bar        File  Edit  View  <product menus>  [Window]  Help
 toolbar         [icon label] [icon label] |  ...              [find ...]
 +-----------+-------------------------------------+-------------+
 | tree      | tabs                                | properties  |
 | (nav)     |                                     |             |
 |           +-------------------------------------+             |
 |           | events / alarms (bottom)            |             |
 +-----------+-------------------------------------+-------------+
 status bar  endpoint | security | user | alarms | counts | clock
```

- The title is `<context> - <product>` (`ogui_shell_set_context`).
- The Window menu is shown only by a program that has the action `app.new-window` when its window is
  first shown.
- Tree, properties and bottom regions can be closed and reopened from the
  View menu (`win.show-navigation`, `win.show-properties`, `win.show-bottom`).
  Their default sizes are 236, 304 and 152 pixels.
- A tab has a close button unless the frontend opens it as fixed. A frontend opens one tab for each
  thing the user works on, as engineering tools do. Closing a tab in the background leaves the page
  shown.
- A table's column of URIs is of the kind `OGUI_COL_URI`: the mono font, cut in the middle, because
  two ApplicationUris of one plant often differ only at their ends.
- Toolbar buttons are an icon with a short label. A button the user cannot
  use right now is greyed out, not hidden.
- One button can stand for the two sides of a state and change with it
  (`ogui_shell_set_tool`): the OpenGDS Manager's first button is Connect
  without a session and Disconnect with one. The button that disables a user
  there reads Enable while a disabled user is selected.
- `ogui_nav_is_shown` says whether a tree item has a row now, that is, no
  parent of it is collapsed.

## Keyboard shortcuts

The shell gives the standard actions their usual keys, and the menus show
them:

| Key    | Action        | What it does |
|--------|---------------|--------------|
| Ctrl+Q | `app.quit`    | ends the program |
| Ctrl+F | `win.find`    | puts the cursor in the toolbar's search field; what is typed there stays |
| F5     | `win.refresh` | reads everything again |
| Ctrl+C | `win.copy`    | the program's Copy; in a text field or a property's value it copies the selected text instead |

A key does nothing while its action is off or the program has no such
action. `win.find` is the shell's own and is on while the search field is
shown. No program here has a `win.copy` yet, so for now Ctrl+C copies
selected text only. The keys belong to the main window: in a dialog they do
nothing, and its text fields keep their editing keys.

The Auditor adds Ctrl+O (Open plan), Ctrl+S (Save plan) and Ctrl+Shift+S
(Save plan as). Its Quit is `win.quit`, also on Ctrl+Q.

For a program's own actions:

- Set the key with `gtk_application_set_accels_for_action`, and only one
  that desktop programs share for the same step. The steps of a product
  (Approve, Revoke, Start) have none.
- GTK 4 handles these keys before the widget with the focus sees them. An
  editing key (Ctrl+C, Ctrl+X, Ctrl+V, Ctrl+A, Ctrl+Z) must therefore never
  be one: it would stop working in every text field of the window. That is
  why Ctrl+C is a shortcut of the window that comes after the widgets.

## Style

Industrial HMI style, after ISA-101: grey surfaces, dark text, and colour
**only** for something abnormal. Nothing is green for "fine": the normal
state is plain text. The style sheet is `src/ui/ogui.css`, scoped to the
`.ogui` class and loaded at APPLICATION priority. The light theme is used
on every system, so that the frontends look the same on Linux and Windows.

A table row can be dimmed as a whole or cell by cell
(`ogui_row_set_dimmed`): a disabled user, a revocation list that is not
needed. Event times are the event's Time field, DateTime or UtcTime; a
time before 1970 (a server that left Time unset) shows as empty.

Icons are from Lucide (ISC licence, `src/ui/icons/LICENSE.lucide`), each in
a grey and a white version (`ogui-NAME.svg`, `ogui-NAME-light.svg`), built
into the program as a GResource. `src/ui/icons/import.sh` imports a new one
from the `lucide-static` npm package. Add the name to `names.txt`.

## Alarm priorities

As in ISA-18.2, an alarm has a numbered priority with its own colour and
shape, so it reads without colour vision too:

| Severity (OPC 10000-9 §5.5.2) | Priority | Marker |
|-------------------------------|----------|--------|
| 801–1000 | 1 | red square |
| 601–800  | 2 | yellow triangle |
| 401–600  | 3 | orange circle |
| 1–400    | none | no marker |

Audit events never get a marker: they record what someone did
(`ogui_event_is_audit`: a type that begins with "Audit", OPC 10000-5, or
ends in "AuditEventType", OPC 10000-12). OpenGDS
raises its approval dialogs (DialogConditionType) at severity 500, so a
waiting certificate request shows as priority 3.

The alarm list (`ogui_alarm_list_new`) keeps one row per ConditionId and
removes it when the Condition's Retain turns FALSE (OPC 10000-9 §5.5.2).
It sorts by priority, then time. The event list shows the newest event
first, by the events' Time: a replay that arrives oldest first is put in the
same order. It stays where the user scrolled to, unless a new row goes on top.
The session subscribes to events of the Server object and calls
ConditionRefresh (OPC 10000-9 §5.5.7) after it connects. Events between
RefreshStartEvent and RefreshEndEvent are marked as a refresh, so a list
does not show them as new.

## Confirmations

`ogui_confirm` asks before anything that changes a server. The rules:

- The title says what will happen ("Revoke the certificate of PLC 4?"),
  the body says what follows from it, and the button repeats the verb
  ("Revoke"). Never "OK" and "Yes".
- If the step cannot be undone, Cancel has the focus. Otherwise Enter
  confirms.
- A step that cannot be undone says so on its own line ("This cannot be
  undone.") and can ask the user to type the name (`typeToConfirm`).
- `comment` is NONE, OPTIONAL or REQUIRED. A comment that is given goes to
  the server with the action (for example, the Respond2 comment of an
  approval), so it lands in the server's audit events.

Every modal window closes on Escape, which is Cancel: `ogui_confirm`, the
messages, the certificate viewer and the sign-in dialog do, and a window a
program makes itself gets it with `ogui_dialog_escape`. A long name or word
in a dialog wraps, also in a banner and in the sign-in dialog's error line.

## Error texts

`ogui_status_line(status, "Revoking PLC 4", ...)` turns a StatusCode into
one sentence that says what happened and what to do, with the code's name
at the end for the server's log:

> Revoking PLC 4 failed: Your user may not do this. Ask a SecurityAdmin for
> the role that allows it. (BadUserAccessDenied)

`ogui_text.c` has the texts for the codes that the GDS, push, sign-in and
certificate checks return. A code without a text shows its name. The test
checks every name against open62541's. `ogui_show_error` shows the same as a
message window; `ogui_show_error_text` takes the caller's heading and
sentence instead of the table's.

A file the user chose is written with `ogui_save_bytes`: when that fails, a
window says "The file was not written" with the system's text.

## Connection and sign-in

`ogui_signin_dialog` asks for the server address (with recent addresses),
then a user name and password, or a user certificate and key
(X509IdentityToken). It also asks for the CA certificates and CRLs that
vouch for servers. The session always uses SignAndEncrypt, with the
strongest policy the server offers. A password is never stored. The
address, user and file paths are kept in `<config>/opengds/<program>.ini`.

The server's certificate is checked against an explicit trust list (OPC
10000-4 §6.1.3). If nothing vouches for the server yet, the dialog shows
its certificate and SHA-1 thumbprint and asks whether to trust it
("Trust this server"; Cancel is the default). A trusted certificate is
saved in the program's store (below) and trusted from then on. The
dialog trusts that one certificate, and its CA only for one thing, a
renewal of it (below):

- A CA certificate (basicConstraints cA, and a keyUsage with keyCertSign and
  cRLSign) cannot be trusted as a server's certificate: every certificate the
  CA issues would be accepted. To check servers against a CA, its file goes
  into the field **Trust**. Such a file in `pki/trusted` is not used, with a
  line on stderr; it is not deleted.
- A server may send its CA certificates after its own, in the
  SenderCertificate of its OpenSecureChannel answer (OPC 10000-6 §6.7.2.3);
  `opengdsd` does. GetEndpoints gives the certificate alone, so while it
  reads the server's certificate the dialog opens one SecureChannel more,
  with the program's certificate and without a session
  (`ogui_session_fetch_server_cert`): no password and no token is sent. CA
  certificates are taken from that answer only, which is signed with the
  certificate's key; what follows the certificate in the GetEndpoints field
  is dropped. A server that does not open the channel gives the certificate
  alone.
- Of what follows the server's certificate only its real chain is stored
  as issuers: each a CA certificate whose key verifies the one before it.
  Issuers only complete the chain and vouch for no other server. At most 8
  certificates of at most 16 KiB are read.
- A certificate that was trusted before without its CA certificates gets
  them at the next sign-in, without a question: the trust stays that one
  certificate.
- A server that sends no CA certificates and has one from a CA still fails
  with BadCertificateChainIncomplete. The dialog then asks for the CA
  certificate, in the field **Trust**.

With a list in the field **Revocation list** every CA of the chain needs
its list, also the CA of a trusted certificate. If none comes from that CA
the dialog says so; it does not try again by itself. Clearing the field
ends all revocation checks. Without the CA's revocation list the program
cannot see that a trusted certificate was revoked.

A renewal of a trusted certificate by the same CA is accepted without a
question (`ogui_pki_is_renewal`): the dialog stores the new certificate as
"Trust this server" would, removes the older one and connects. Whoever
trusted the server's certificate has in effect trusted its CA to issue the
next one.

"The same CA" is the CA that the trusted certificate names. A signature
that verifies does not identify the key that made it, so the CA certificate
the server sends counts only when all of this holds:

- it is a CA certificate (as above);
- it issued itself (issuer name equals subject name, signed with its own
  key), so a CA certificate that another CA issued does not count;
- the authority key identifier of the trusted certificate is the SHA-1 of
  its key, computed from the key;
- that of the new certificate is the same;
- its key verifies the new and the trusted certificate.

The renewal needs this too:

- the new certificate has the ApplicationUri of a trusted one, was issued
  later and is no CA certificate;
- the new certificate and that CA certificate are valid now;
- every trusted certificate that the renewal would remove is of that CA;
- the new certificate names the host of the address.

As soon as the new certificate is stored the dialog says so, also beside an
error that follows, such as a wrong password. Once connected, the status bar
of the window the dialog is for says which certificate was taken
(fingerprint, valid until) until the next sign-in. A window that is not of
the shell (`ogui_shell_new`) shows nothing there. Whether the CA has revoked
the new certificate is not known here, so a program that has to know that is
given the CA certificate and its revocation list, which check the server by
the CA and never lead to this.

The first question about a server says whether such a renewal will be
accepted (`ogui_pki_can_renew`: the server sent a CA certificate that meets
the conditions above for its own certificate). A program that shows
`ogui_cert_trust_dialog` itself is expected to accept renewals with
`ogui_pki_is_renewal`, as the text says.

In every other case where the program trusts another certificate with the
same ApplicationUri, the question says so. Whether the same CA issued both
is checked with the CA certificate the server sends after the new one, by
the five conditions above:

| The new certificate | What the question says |
|---|---|
| of the same CA, issued later | the server shows a new certificate, as after a renewal |
| of the same CA, issued earlier | the trusted one is the later one |
| that CA certificate issued only one of the two, and its key does not verify the other | it differs and does not come from the same CA |
| anything else, such as no CA certificate, or one that another CA issued | it differs, and it cannot be told whether the same CA issued both |

The first two inform. The last two warn: a certificate of another CA, and one
of which nothing can be told, are also what somebody who pretends to be the
server would show.

"Trust this server" removes every trusted certificate with the same
ApplicationUri that was issued earlier; a later one is kept. The question
says how many it will remove.

The certificate also has to name the server: the host of the address
(Table 100, "Host Name") and the ApplicationUri the server describes
itself with. A certificate that does not name the host cannot be trusted
for that address in the dialog, and a sign-in is refused with
BadCertificateHostNameInvalid; the dialog names the hosts it does have.
`OguiConnectParams.suppressHostNameInvalid` (the program's own command
line, not the dialog) connects all the same, and
`ogui_session_host_names` then says what to report.

`OguiSession` runs the open62541 client on a worker thread. The window
never waits on the network. `ogui_session_run` runs a job on that thread
and calls back on the main thread. The session drops the results of a
connection that has since been closed. Its signals are `event` (an
`OguiEvent`), `connection-lost` and `connection-replaced` (another sign-in
closes the connected session). `ogui_session_connection` gives a number
that changes with every sign-in and sign-out, for a program that keeps
what it learned from events: an `event` always belongs to the current
number.

At its end a program calls `ogui_session_shutdown` after the main loop. It
ends the worker thread, whoever still holds a reference to the session,
and waits for it at most as long as the program says (the OpenGDS Manager:
3 s). If the thread is still in a call to a server that does not answer, or
a server's certificate is being read for the sign-in dialog, the program
leaves with `_exit`: a normal exit would free state, OpenSSL's for one, that
the call still uses.

## Certificates of the program

Each frontend has its own ApplicationInstance certificate per user and
computer, made on first use. It is self-signed, RSA 2048, valid two years,
with the URI `urn:<host>:opengds:<program>`, and it is renewed when fewer
than 30 days remain:

```
<config>/opengds/pki/own/cert.der, key.der   (key mode 0600)
<config>/opengds/pki/trusted/<SHA-1>.der     servers trusted in the dialog
<config>/opengds/pki/issuers/<SHA-1>.der     issuers those servers sent
```

`<config>` is `g_get_user_config_dir()`. The GDS administrator can trust or
map this certificate like any client's.

## Certificate viewer and trust list comparison

`ogui_certview_new` shows a certificate or CRL in groups: General,
Application, Key, Use and Fingerprints. Dates are shown as dd.mm.yyyy and
validity as text ("Expires in 6 days"). A certificate counts as a CA when
its basicConstraints say cA, whatever its keyUsage.

For revocation lists, `ogui_crl_signed_by` says whether a CA signed one
(name and signature), `ogui_crl_newer` orders two by CRL number, then
thisUpdate, and `ogui_crl_info.partial` marks a delta CRL or a partition
(RFC 5280 §5.2.4, §5.2.5).

`ogui_trustview_new("GDS", "PLC 5")` compares two trust lists (OPC 10000-12
§7.8.2.1 TrustListDataType). Certificates match by SHA-256. CRLs match by
issuer and are ordered by CRL number, then thisUpdate. Each entry is
Same, Only at A, Only at B, Newer at A or B, or in another part
(trusted at one side, issuer only at the other). The view selects the
first difference and shows it in the viewer below. `ogui_session_read_trust_list`
reads a TrustList object with Open, Read and Close (OPC 10000-12 §7.8.2.2).

## Tests

| Test | What |
|------|------|
| `ui_pki` | which new certificate of a trusted server is accepted without a question, on certificates made in the test; no display |
| `ui_core` | certificate and CRL facts, CRL signer and age, comparison cases, StatusCode names against open62541, priority bands, audit event types; no pass phrase asked at the terminal |
| `integration_ui_session` | `OguiSession` against a real `opengdsd`: no trust, server certificate fetch, wrong password, sign-in, a waiting request as a DialogCondition with ConditionRefresh, a job, the DefaultApplicationGroup trust list, Respond2 approval (the pull client then finishes), disconnect, the CA certificate the server sends, the pinned certificate with it and without the CA file, and `ogui_session_shutdown` |
| `ui_trust_list` | `ogui_session_read_trust_list` against a GDS whose Reads return less than asked for (the same list), or more (Bad_UnexpectedError), or whose last one is a Null Variant |
| `ui_smoke` | every part on a display (xvfb-run) |
| `ui_screenshots` | the gallery pictures |
| `integration_ui_signin` | the sign-in dialog in a window with the Manager's pages against a real `opengdsd`, which is stopped for a moment to hold an answer back: a sign-in cancelled while it runs, then a second one; a failed sign-in while the program signs in by itself; the text of the page Applications while and after a reading; the dialog's error texts; trust without a CA file, a revocation list of another CA, and a server that sends no CA certificate (display needed) |
| `integration_ui_renewed` | the sign-in against a real `opengdsd` that renews its certificate, by an address the certificate does not name and with a wrong password first, then a server of another CA at the address (display needed) |
| `ui_shell` | the shortcuts and tools of the window, on a display (xvfb-run); the first tool of the OpenGDS Manager's pages in a window of their own and embedded; the trust list's choices, messages and files, the password length range, a file that cannot be written, the order of the event list, the status of an application whose certificates are not given, and that dialogs fit the screen and end at their buttons; what "Trust this server" stores and removes, the question about another certificate of a trusted application, and that a CA certificate is not trusted as a server's |
| `ui_shell_keys` | real key presses (`xdotool`; left out without it): Ctrl+C in a text field, a property and a table, typing around Ctrl+F, F5 and Ctrl+Q from a text field, the keys in a dialog, Escape in each kind of modal window, Tab out of the Register form's Discovery URLs, and the close button of a tab in the background |
| `integration_ui_close` | the same window and server: a form that goes with its window; the pages' window and the sign-in dialog destroyed before their answers; a sign-in cancelled, also under the trust question (display needed; the memory faults show under ASan) |
| `integration_ui_quit` | the OpenGDS Manager is quit with Ctrl+Q while the server answers, while it is stopped, and while a call is not answered: gone soon, with no session thread left for the exit handlers (display, `xdotool`, Linux) |
| `integration_ui_manager` | the OpenGDS Manager against a real `opengdsd` (`docs/opengds-manager.md`) |
| `integration_ui_pages` | the forms, the trust list, search, Pause, the request comment, the exports, empty views, the columns at 1360 px (`docs/opengds-manager.md`) |
