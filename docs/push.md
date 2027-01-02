# Pushing certificates and trust lists to a device

OpenGDS manages devices that cannot pull their own certificates with the push model of OPC 10000-12 v1.05.07 §7.7. An administrator can start a push with `gdsadm push now`, and `opengdsd` can push on its own schedule (see Scheduled pushes below).

`gdsadm` is an Administration Component, as Part 12 calls it. It uses only standard OPC UA methods on the GDS and on the device, so any vendor's admin tool could do the same, and `gdsadm` works with any GDS and any push-capable Server. Before it registers an application (`apps register`, `apps import`, `push setup`), `gdsadm` looks for the record with FindApplications (§6.4 Table 3), and registers only when it is shown none. A second `apps register` run after the first is therefore refused with Bad_EntryExists when the GDS shows the record, and only a new record needs DiscoveryAdmin (§6.5.6). Two clients that register at the same moment, or a GDS that hides the record from this user, can still end with two records at a GDS that does not refuse the second one itself. If FindApplications fails, nothing is registered, unless the Method answers Bad_UserAccessDenied, Bad_NotSupported, Bad_NotImplemented, Bad_MethodInvalid or Bad_NotExecutable: that GDS will not tell this caller, so RegisterApplication decides. A GDS that answers with the record of another ApplicationUri than the one asked for has not answered the question: the command stops with `FindApplications: BadUnexpectedError` and registers nothing. More than one record stops `apps register` and `push setup`; `apps import` reports that line as failed and goes on. When RegisterApplication itself says there is a record, `gdsadm` takes both Bad_EntryExists (§6.5.6) and the Bad_AlreadyExists that earlier versions of `opengdsd` answered.

## What `gdsadm push now` does

1. Connects to the GDS with SignAndEncrypt, its own certificate and a user that has CertificateAuthorityAdmin. The GDS is trusted only through `--trust`.
2. Finds the device's record with FindApplications (§6.5.4), and its trust list with GetTrustList (§7.9.9). That list replaces the device's, so it must vouch for `gdsadm`'s own certificate (`--cert`): that certificate, or a CA of its chain, is one of the TrustedCertificates, and it is neither expired nor revoked. Otherwise `gdsadm` stops here and changes nothing, because the device would refuse it after the push (§7.7.2 Table 22: the update "shall include all Certificates needed to trust the CertificateManager").
3. Connects to the device with the strongest SecurityPolicy both sides support, refusing None, Basic128Rsa15 and Basic256. The device must map `gdsadm`'s certificate to SecurityAdmin (Annex G.3), or `--device-user` names an administrator of the device (§7.4). The device is trusted through the GDS CA. While a device still has its self-signed certificate, `--server-cert` pins that certificate. A new device in the application setup state is left as it is: its SecurityAdmin Role has to be configured too, which `gdsadm push setup` does (Annex G.2, see below).
4. Writes the trust list first (Open, Write, CloseAndUpdate, §7.7.3), so the CA and CRLs arrive before the certificate that depends on them. If `gdsadm` dials the device by URL and enforces the host name check (no `--reverse-port`, no `--suppress-device-hostname-invalid`), it first gets the certificate as in step 5 and compares it with the host of that URL. If the certificate does not name the host, the push stops with Bad_CertificateHostNameInvalid and the device is left as it was: the next command could not have connected to it by that address. As after a refused `push setup` (see below), the issued certificate stays at the GDS.
5. Calls CreateSigningRequest on the device. The device keeps its key. The CSR goes to the GDS with StartSigningRequest and FinishRequest (§7.9.3, §7.9.5). The GDS signs only a CSR that names the registered ApplicationUri (`docs/opengdsd.md`, Certificate requests), and builds the certificate from the registered record (decision G5). `gdsadm` needs nothing more from the GDS then and closes that session (§6.3). Then UpdateCertificate is called with the issuer chain.
6. Calls ApplyChanges if any step asked for it (§7.7.2). If a step fails after the device accepted an earlier one, it calls CancelChanges (§7.10.2).
7. Checks that the device's endpoints now present the issued certificate.

ApplyChanges closes the SecureChannel, and the device may keep the Session (§7.10.9). `gdsadm` therefore connects again once the device presents the certificate, takes the same Session back and closes it; `push setup` does so before its next connection. Where it cannot, it says so on standard error, the device keeps the Session until its timeout, and the exit code is that of the command without this.

## Example

```sh
CONN="--gds opc.tcp://gds.example:4840 --cert adm.der --key adm.key.der \
      --trust /var/lib/opengds-ca/ca.der --crl /var/lib/opengds-ca/ca.crl \
      --user admin --password-file /etc/opengds/admin.pw"

gdsadm apps register --uri urn:example:press7 --name "Press 7" --type Server \
    --product-uri http://vendor.example/press \
    --discovery-url opc.tcp://press7.example:4840 $CONN
gdsadm push now urn:example:press7 --server-cert press7-selfsigned.der $CONN   # still self-signed
gdsadm push now urn:example:press7 $CONN                                       # renewals
```

`--product-uri` is the URI the vendor gave the product (§6.5.5), not the ApplicationUri. Without it the record has no ProductUri. For a new device in the application setup state use `gdsadm push setup` (see below) in place of the first two commands.

## Host names

The certificate of a server `gdsadm` connects to, the GDS or a device, has to name the host of the URL (OPC 10000-4 §6.1.3 Table 100, "Host Name"): a DNS name or an IP address in its subjectAltName. Otherwise the connection is refused with Bad_CertificateHostNameInvalid before the SecureChannel is opened, so no password and no request of the session is sent, and `gdsadm` says which names the certificate has. Use one of them, or get the server a certificate that names the address (`opengdsd`: `hostname` in `opengds.conf`; a device: push one with a DiscoveryUrl of that address in its record).

A privileged user may suppress this check (the same table): `--suppress-hostname-invalid` for the GDS, `--suppress-device-hostname-invalid` for the device. `gdsadm` then connects and prints a warning. The ApplicationUri check cannot be suppressed. `--gds-uri URI` also pins the GDS's ApplicationUri. Over Reverse Connect no URL is dialled, so there is no host name to compare, and `--suppress-device-hostname-invalid` is refused with `--reverse-port`, as it is by a command that connects to no device.

## Scheduled pushes

With `push = true` in `opengds.conf`, `opengdsd` keeps its push targets up to date by itself (`src/push/push_engine.c`). It is off by default.

### Push targets

A push target is a registered Server (or ClientAndServer) with an endpoint. Push targets live in the store, and an administrator manages them on the GDS host with `gdsctl`. There is no OPC UA method for it, so the GDS's OPC UA interface stays as Part 12 defines it.

```sh
gdsctl push-targets add    --store /var/lib/opengds/opengds.db --uri urn:example:press7
gdsctl push-targets add    --store /var/lib/opengds/opengds.db --uri urn:example:press8 \
                           --endpoint opc.tcp://press8.example:4840 --disabled
gdsctl push-targets list   --store /var/lib/opengds/opengds.db
gdsctl push-targets remove --store /var/lib/opengds/opengds.db --uri urn:example:press8
```

Without `--endpoint`, the first `opc.tcp://` DiscoveryUrl of the record is used. A device that the GDS keeps up to date by push cannot add host names, or change its first ApplicationName, itself (UpdateApplication answers Bad_UserAccessDenied, unless `approval` is `auto`); an administrator changes the record, and the next renewal takes the names over. A target goes away with its record (UnregisterApplication). `opengdsd` picks up changes at its next look, so it can keep running. These offline writes raise no OPC UA audit event.

### What the engine does

Every `push_interval` seconds the engine looks for due jobs, and runs at most `push_concurrency` at once. A job does the same steps as `gdsadm push now`, with the GDS's own application certificate as the identity: the device must map that certificate to SecurityAdmin (Annex G.3). A job first looks at the device: the certificate its endpoint presents and, when needed, its trust list. Only what differs is pushed. The engine keeps no state on disk, so a job that runs twice changes nothing the second time.

The engine connects only to a device that the DefaultApplicationGroup trust list vouches for (§7.8.2.8). What vouches is a TrustedCertificate: the device's own certificate, or a CA of its chain. The IssuerCertificates only complete a chain; a device whose CA is in that list alone is refused. The CRLs of both lists count. With no TrustedCertificate at all, or with a CRL it cannot read, the engine does not connect to any device. open62541 takes issuer certificates only while the certificates and CRLs of the whole list have at most 65535 bytes: above that the engine connects without them, says so in the log, and refuses a device whose chain needs one.

A target is due:

- when the engine first sees it (on start, when it is added, or when this node becomes primary);
- for a new certificate when a third of the current certificate's lifetime is left, or when the device presents a certificate that this GDS did not issue;
- for its trust list when the DefaultApplicationGroup trust list changes, for example after a revocation (new CRL) or after a certificate is trusted;
- for GetRejectedList (§7.10.12) every `push_rejected_interval` seconds.

Every job waits a random delay of up to `push_jitter` seconds, so that many targets do not all connect at the same moment. After a failure the target waits `push_backoff_min` seconds, then twice as long after each further failure, up to `push_backoff_max`, plus the jitter.

ApplyChanges closes the SecureChannel, and the device may keep the Session (§7.10.9). Once the wait for the new certificate is over, the engine connects again, takes the same Session back and closes it. If it cannot, for example because the device is not back yet, the log says that the device keeps the Session until its timeout; the job's result is not changed by this.

With redundancy, only the primary pushes. A standby does nothing, and a node that becomes primary looks at every target again.

There is no trust on first use, so the first push to a device that still has its self-signed certificate stays a manual step: `gdsadm push setup` for a device in the application setup state, `gdsadm push now --server-cert` for any other. After that the engine renews the certificate. (A self-signed certificate that an administrator put into the trust list is trusted, so the engine pushes to that device by itself.) The engine pushes only RSA application certificates (the DefaultApplicationGroup RsaSha256 type) for now.

A device in the application setup state gets nothing from the engine, because a push alone does not configure its SecurityAdmin Role (Annex G.2). The job fails with a line in the log and is tried again after the usual wait.

### Rejected clients

GetRejectedList returns the certificates a device refused. For each client certificate that the trust list does not already vouch for (as above: a CA that is only an IssuerCertificate does not count), the engine opens a DialogCondition (OPC 10000-9 §5.6) named `Rejected_<hash>` on the object `Push` (namespace `urn:opengds:push`) with the options "Register and trust" and "Ignore". A user with DiscoveryAdmin answers it with Respond or Respond2. "Register and trust" registers the application as a Client from the certificate's application URI and adds the certificate to the DefaultApplicationGroup trusted list, which the engine then pushes to every target. At most 64 dialogs are open at a time.

A message from a device has a limit (docs/opengdsd.md, Clients): 1,310,720 bytes. A device that answers with more loses the connection and the call fails. A rejected list that is larger than that is left out for the period, the log says so, and the push of the same period is made over a new connection. Trust lists are read and written in blocks of at most 64 KiB.

A certificate with the application URI of a push target, enabled or not, gets no dialog. If the target was added while the dialog was open, "Register and trust" is refused with Bad_RequestNotAllowed, and the log says why. The engine would take whoever holds the key of such a certificate for the device and have the GDS CA sign a certificate for it, but requesting certificates is a right of CertificateAuthorityAdmin, not of DiscoveryAdmin (§7.2 Table 18). A target gets its certificate from `gdsadm push setup` or `gdsadm push now`.

A certificate that was trusted here before its application became a push target does count: the engine takes whoever holds its key for the device. Check that before you add such a target.

### Configuration

| Key | Default | Range | What |
| --- | --- | --- | --- |
| `push` | `false` | | Run the engine |
| `push_interval` | 60 | 1..86400 s | How often to look for due jobs |
| `push_concurrency` | 4 | 1..64 | Jobs at once |
| `push_jitter` | 300 | 0..86400 s | Random delay of every job |
| `push_backoff_min` | 60 | 1..86400 s | First retry after a failure |
| `push_backoff_max` | 21600 | 1..2592000 s | Longest retry delay, at least `push_backoff_min` |
| `push_rejected_interval` | 3600 | 0..2592000 s | GetRejectedList period, 0 = never |
| `push_hostname_check` | `report` | `report`, `enforce` | A device certificate that does not name the host of its endpoint |

With `push = true` the sandbox allows `opengdsd` outgoing TCP connections.

The engine compares the certificate with the ApplicationUri in every case. A host name the certificate lacks (see "Host names" above) does not stop it by default: the engine trusts only certificates its trust list vouches for, it pins the ApplicationUri, it sends no password, and a device that was given another address must still get its renewal. It logs the names the certificate has and raises an AuditCertificateDataMismatchEventType (OPC 10000-5; OPC 10000-4 §6.1.3: a suppressed validation error is always reported by auditing), which SecurityAdmin sees, whether or not the session then comes up. With `push_hostname_check = enforce` the job fails with Bad_CertificateHostNameInvalid and nothing is pushed.

With `enforce` the engine also does not install a certificate it could not reach the device with. A renewal is built from the record, so before it has one signed the engine checks that the certificate would name the host of the target's endpoint, the address it dials. If it would not, the certificate is not renewed: nothing is signed, the device keeps the one it has, and the trust list is pushed as usual, so revocations still reach it. The job succeeds, so nothing is retried faster. When the hold begins for a target the engine logs

```
opengds: push: URI: its certificate is not renewed: the record names A, B and the engine dials H; add the address to the record or change the endpoint
```

and raises one AuditCertificateDataMismatchEventType with H as InvalidHostname and no Certificate, as none was issued. When the hold ends it logs that the certificate is no longer held back. Add the address to the record as a DiscoveryUrl, or set the target's endpoint to an address that the record and the device's present certificate both name. The engine looks at the record of a held device at every tick (`push_interval`), without connecting to it, and renews the certificate at the device's next job once the record names the address. A changed endpoint is noticed at the next tick, as before. Without a correction the device's next job comes `push_backoff_max`, plus the jitter, after the last, unless something else, a new trust list for example, is due sooner. The engine keeps the hold in memory only: after a restart it logs and audits it again. `report` holds nothing back.

The certificate of a held device still expires. An expired certificate fails the validity period check (OPC 10000-4 §6.1.3 Table 100), which the engine suppresses in neither setting of `push_hostname_check`: it opens no session, so it pushes nothing, the trust list neither, and the job fails and is retried with the back-off. Correcting the record does not help from then on, because the engine cannot connect. End the hold while the certificate is valid.

### Replacing the schedule

A plugin can replace the choice of which due jobs run (`gds_server_set_push_scheduler` in `src/server/gds_plugin.h`, plugin ABI 1.2), for example to push in waves or only in maintenance windows. The engine still decides what is due, does the work, and reports each result back through `job_done`.

## Setting up a new device (Annex G.2)

A new device that supports PushManagement starts in the application setup
state: its ServerStatus.State is NoConfiguration and
ServerConfiguration.InApplicationSetup is TRUE (OPC 10000-12 Annex G.2).
`gdsadm push setup` takes it out of that state:

```sh
gdsadm push setup --server-url opc.tcp://press7.example:4840 \
    --server-uri urn:example:press7 --server-cert press7-selfsigned.der \
    --setup-user setup --setup-password-file press7-setup.pw $CONN
```

1. Connects with the device's setup credentials (§7.5). The device is
   trusted only through `--server-cert`, the certificate the installer
   registered for it (Annex G.2: the CertificateManager checks that a device
   is one of the pre-authorized ones). A device that already has a
   certificate from the GDS CA is also accepted, and then refused in step 2.
2. Reads ServerStatus.State and InApplicationSetup, and stops unless the
   device is in the setup state. InApplicationSetup decides (§7.10.3); the
   State does for a device without that optional Property.
3. Registers the device in the GDS from the ApplicationDescription it gives
   (FindApplications, then RegisterApplication), without a ProductUri if it
   gives none. If the ApplicationUri is registered already, that record is
   used, and the certificate comes from it; DiscoveryAdmin is not needed then.
   If the GDS does not show the record, shows one with another
   ApplicationUri, or has more than one, the setup stops (§6.4 Table 3). `gdsadm` then prints a line for each of
   ApplicationType, ApplicationName, ProductUri and DiscoveryUrls that is not
   what the device says, for example `the GDS's record differs: ProductUri
   none (device: http://vendor.example/press)`. Registration comes first
   because StartSigningRequest names the ApplicationId (§7.9.3).
4. Pushes the trust list and a certificate as `push now` does, also only if
   the list vouches for `--cert` (if not, the device's record stays in the GDS
   for the next run), then ApplyChanges. If a step fails, CancelChanges
   discards everything and the device stays in setup.
5. Connects again, now trusting the device through the GDS CA, and adds
   `gdsadm`'s ApplicationUri to the device's SecurityAdmin Role (OPC
   10000-18 AddIdentity with an Application rule). An Anonymous rule in that
   Role is removed (Annex G.2: "Add Client ApplicationUri to SecurityAdmin
   Role, remove Anonymous from SecurityAdmin Role").
6. Connects a third time with `gdsadm`'s certificate alone (Annex G.3) and
   checks that the device left the setup state.

The device's certificate is built from its record in the GDS, and steps 5 and 6 dial the host of `--server-url` again. If the certificate the GDS issued does not name that host, step 4 fails with Bad_CertificateHostNameInvalid before anything is written, and the device stays in setup as it was. The record stays in the GDS. So does the issued certificate: it is for the device's own key and was never sent, and it is the application's latest certificate until a later setup issues another; unregistering the application revokes it. Use a URL whose host the record has, or have the record name the address (`gdsadm apps unregister`, then `apps register` with that `--discovery-url`). With `--suppress-device-hostname-invalid` the setup goes on and warns.

After that, `gdsadm push now` needs no device credentials. Without
`--setup-user`, the device must give SecurityAdmin to `gdsadm`'s
certificate while it is in setup. The library behind it is
`src/push/push_setup.h`; the scheduled pushes above do not set up devices.

## Devices behind a firewall (Reverse Connect)

A device that may not accept incoming connections can open them itself
(OPC 10000-6 §7.1.3, Reverse Connect). Configure the device to connect to
the host and port where `gdsadm` listens, and use `--reverse-port` instead
of `--server-url`:

```sh
gdsadm push setup --reverse-port 4843 --server-uri urn:example:press7 \
    --server-cert press7-selfsigned.der --setup-user setup \
    --setup-password-file press7-setup.pw $CONN
gdsadm push now urn:example:press7 --reverse-port 4843 $CONN
```

The session waits up to 60 s for the device's ReverseHello. It uses two
connections from the device: the first for GetEndpoints, the second for the
SignAndEncrypt session (the device opens a new one after the first closes).
The endpoint is the one with the highest SecurityLevel among the policies
`gdsadm` accepts, and None, Basic128Rsa15 and Basic256 are refused as for a
direct connection. The device's certificate and ApplicationUri are checked
the same way. A listening port takes any caller, so `--server-uri` (or the
record's ApplicationUri for `push now`) is required.

Over Reverse Connect only the device opens connections, so `gdsadm` does not take the Session back after ApplyChanges closed the SecureChannel: `push now` and `push setup` say on standard error that the device keeps it until its timeout.

## Applications that pull (Annex G.1)

An application that manages its own certificate pulls it from the GDS
(§7.6). `src/client/gdsc_pull_agent.h` is a pull agent a vendor can embed:
one call registers the application if needed, checks GetCertificateStatus,
makes a new key pair and CSR when an update is due, finishes the request
(or keeps a pending RequestId for the next run), and checks the trust list:
it downloads it when its LastUpdateTime moved. The new certificate, key and trust list
reach the application's persist callback together. The GDS must be trusted
beforehand; user credentials are used only until the first certificate is
issued and are never stored.

- **A record that is there.** The agent looks for its ApplicationUri
  (FindApplications) before it registers. It uses a record it finds. Where
  that record does not match the one the agent would register (ApplicationType,
  names, ProductUri, DiscoveryUrls, ServerCapabilities), the result says which
  fields differ (`recordDiffers`), and the example prints a warning. Such a
  registration "must be verified with a DiscoveryAdmin" (§6.4 Table 3): the
  agent does not change it. A GDS may fill the certificate from its record.
- **What a certificate has to be.** A new certificate replaces the old one only
  when it has the public key of the request and the application's
  ApplicationUri, is valid now (its notBefore may be up to 5 minutes ahead of
  the application's clock), and a path of CA certificates that are valid now
  leads from it to one of the trust list (OPC 10000-4 §6.1.3 Table 100). The
  IssuerCertificates may come in any order, and what the path does not need is
  ignored; there may be at most 8 of at most 16 KiB each, and an answer above
  that is refused as a whole. Where there is no path and no issuer is unusable
  (no CA certificate, or not valid now), the status says: a chain that ends at
  a self-signed certificate which the TrustList does not hold:
  Bad_CertificateUntrusted; a chain with an issuer missing, also when no
  IssuerCertificates came: Bad_CertificateChainIncomplete. The trust list is
  the one the run downloads, or the stored one when it cannot be read. A
  certificate that fails is not installed: the old one and its key stay, and
  the run ends with the status code of Table 100. A later run asks again when
  the GDS says that an update is required, or holds a certificate that the
  application does not have. Only when the trust list cannot be read and the
  stored one does not vouch for the certificate does the request stay pending.
  Revocation lists are not looked at here.
- **Certificate types.** `certificateType` may be an RSA type, EccNistP256 or
  EccNistP384. For EccBrainpoolP256r1, EccBrainpoolP384r1, EccCurve25519 and
  EccCurve448 a run ends with Bad_NotSupported at the connect step, before it
  connects: no connection to the GDS can use such a certificate yet.
  (`gdsc_make_csr` makes their keys and requests.)
- **Names in the CSR.** The CSR of a Server names the hosts of its
  DiscoveryUrls (§7.9.3), that of a Client only the ApplicationUri.
- **An answer that gets lost.** When FinishRequest fails without an answer
  of the GDS (a timeout, a lost connection), the agent keeps the RequestId
  and the key, and the next run asks again. The run ends there, as it does
  when StartSigningRequest gets no answer: every further call could wait for
  the time limit again. When the GDS does not know the
  request any more, the agent takes the certificate for its key from
  GetCertificates (§7.9.5, §7.9.8). A request that the GDS refuses is
  dropped, and the next run sends a new one (§7.6 Table 21).
- **A certificate that never arrived.** When no update is required and the
  GDS holds a certificate for the application that the application does not
  have, the agent requests a new one. The GDS knows an application by its
  ApplicationUri, so every installation needs one of its own: two with the
  same ApplicationUri would replace each other's certificate in turn.
  GetCertificates is Optional; with a GDS that does not offer it, the agent
  asks while its own certificate is self-signed.
- **A request that waits or fails.** A run that came with a pending request
  sends no new one. An application that has a copy of the trust list checks it
  in every run, whatever becomes of its request, and also while an update is
  required: it is to do so within 2 times the UpdateFrequency (§7.8.2.1), so a
  request which waits for approval or is refused does not keep it from new
  revocation lists. Only one that is still waiting for its first certificate
  and list does not read it (§7.6 Table 21). The result names the first step
  that failed, and says `pending` while a request waits.
- **A trust list without a time.** A GDS that does not know when the list
  changed reports DateTime.MinValue (§7.8.2.1). The agent then reads the list
  in every run and passes it on only when its content is new.

`examples/pull_agent.c` is a small command-line application built on it:

```sh
pull_agent --gds opc.tcp://gds.example:4840 --trust ca.der --crl ca.crl \
    --app-uri urn:example:hmi3 --name "HMI 3" --dir /var/lib/hmi3/pki \
    --user installer --password-file /run/installer.pw   # first run
pull_agent --gds opc.tcp://gds.example:4840 --trust ca.der --crl ca.crl \
    --app-uri urn:example:hmi3 --name "HMI 3" --dir /var/lib/hmi3/pki   # renewals
```

It registers a Client. `--type Server` or `--type ClientAndServer` makes it a
Server, which needs its DiscoveryUrls as well: `--discovery-url
opc.tcp://hmi3.example:4840`, once for each. `--user` is needed until the GDS
has issued the first certificate.

### The files of the example

`--dir` holds `cert.der` and `key.der` (DER, as `gdsadm --cert --key` reads
them), the issuer chain `issuer0.der` to `issuer7.der`, `app-id`, `pending-id`
and `pending-key.der` while a request waits, `trustlist.bin`,
`trustlist-time`, and `lock`.

One run at a time works on a folder: a second one ends with "another run is
using" and exit code 1.

The files are replaced as one set (§7.6 Table 21, Persist TrustList: "They must
be persisted at the same time to ensure a consistent setup"). A save writes
`NAME.new` for every file, then `commit`, then moves the new files into place.
The next run goes on from a stop (process killed, power lost) by itself:

- **Before `commit`** the former state counts. What the stopped save left is
  removed.
- **After it** the new state counts, and the next run completes the moves.

A failed write (disk full, refused) before `commit` leaves the former state;
from then on the new one is on the disk. This holds through a power loss where
`fsync` reaches the disk, as on Linux. On macOS `fsync` leaves the drive's
cache unflushed, so there it holds for a stopped process only. A power loss
right after the run that made the folder may take the whole folder, and the
next run is a first run again.

A key that only the stopped run knew is gone. The GDS may then hold a
certificate that the application does not have, and the next run asks again:

- `opengdsd`'s default policy lets a request over an older certificate wait for
  an administrator;
- before the first issued certificate, that run needs `--user` again;
- a GDS without GetCertificates is asked again only when it says that an update
  is required.

**Reading the pair from another program.** The application that embeds the agent
uses the certificate and key of the state it loaded or the run updated; in
memory they always belong together. A separate program reads `DIR/cert.der`
and `DIR/key.der` and checks that they belong together (`gdsc_pull_pair_fits`,
`X509_check_private_key`, or simply the failed connection). The two are renamed
one right after the other, so a second try a moment later sees the pair. When
`DIR/commit` is still there after that, a run was stopped in its last step: run
the agent once (it finishes the moves), then read. The program takes no lock: a
shared lock would make a scheduled run of the agent give up, and one that waits
would wait for the agent's whole network run.

**"cert.der and key.der do not belong together."** The agent then changes
nothing. A save as described cannot leave such a folder, but the version of the
example before it could, when it was stopped. What to do:

1. When `key.der.tmp` is there, it is most likely the key of `cert.der`: move it
   to `key.der`.
2. Else try `pending-key.der` in the same way.
3. Else start with an empty folder and `--user`.

A folder of that version whose pair fits is used as it is. Its `NAME.tmp` files
are removed after the first complete save.

An ApplicationId or RequestId whose text is longer than 512 bytes cannot be
saved: every run that has to save then fails.

## KeyCredentials to a device (§8.4, §8.6)

A device that talks to a broker or another resource that is not an OPC UA
server (an MQTT broker for PubSub, for example) needs a KeyCredential: a
user name (the CredentialId) and a secret. When the device implements the
KeyCredentialConfiguration Object (§8.6.4), `gdsadm` can push one that the
GDS issues for one of its KeyCredential services (`keycred_service` in
opengdsd.conf, see docs/opengdsd.md):

```sh
gdsadm push keycred urn:example:plc7 --service mqtt \
    --endpoint-url mqtts://broker.example:8883 CONNECTION
gdsadm push keycred-delete urn:example:plc7 --service mqtt CONNECTION
```

`push keycred` connects to the device as for `push now` (the same device
options). It finds the device's KeyCredentialConfiguration Object with the
service's ResourceUri, or makes one with CreateCredential (§8.6.3); the
Object is named after the service and gets the `--endpoint-url` URLs. When
the Object says that this user may not execute UpdateCredential (§8.6.7), or
has no such Method, it stops there. Only then does it ask the GDS for a
credential: StartRequest and FinishRequest for the device's ApplicationUri
(§8.5.5, §8.5.6), which needs the KeyCredentialAdmin role and follows the
GDS's `approval` setting.

StartRequest carries the certificate the device presented on the channel
(§8.4), so the GDS encrypts the secret for the device as an
RsaEncryptedSecret (OPC 10000-4 §7.40.2.4) and `gdsadm` never has it in
plain text: what FinishRequest returns goes to UpdateCredential unchanged.
The SecurityPolicy is one of the service's SecurityPolicyUris (§8.5.4) that
`gdsadm` supports (Basic256Sha256, Aes128_Sha256_RsaOaep,
Aes256_Sha256_RsaPss), the one of the connection to the device if listed.
A service without SecurityPolicyUris is asked for the SecurityPolicy of
`gdsadm`'s own connection to the GDS, which the GDS has to support (§8.5.4).
When the list has none of these and the device's certificate is RSA, nothing
is requested.

Where the device's certificate is not RSA, or the GDS returns a plain secret
all the same, `gdsadm` calls GetEncryptingKey (§8.6.6) and encrypts the
secret itself; a device without that Method (it is Optional), or one that
returns no certificate, gets it encrypted for the certificate of the
connection. Devices that offer only ECC or RSA-DH policies there are refused
with Bad_SecurityPolicyRejected. The secret never goes to the device in
plain text, although §8.6.7 would allow that inside the encrypted channel,
and `gdsadm` writes it nowhere. The GDS keeps only a salted hash of it.

The new credential replaces the device's earlier one in the GDS as soon as it
is issued. A secret that the GDS encrypted for another certificate than the
one the device presents is not sent to the device. The CertificateThumbprint
is read as 40 hex digits, in either case, with or without `:`, `-` and spaces
(§8.5.6 fixes no layout); with anything else in it the secret is not sent
either. An answer without a thumbprint is passed on as it is.

`--poll-seconds` waits for an approval. When the request is still waiting at
the end, or the connection to the GDS is lost while it waits, `gdsadm` prints
its RequestId and the command that goes on:

```sh
gdsadm push keycred urn:example:plc7 --service mqtt ... --request-id 'ns=2;g=...'
```

With `--request-id` no new request is made: FinishRequest, from the same
client certificate (§8.5.6), then the same delivery.

Use `--request-id` with the same device URI and `--service` as the command
that printed it. `gdsadm` cannot check that a request belongs to the device
named: FinishRequest does not say for whom it was made. An encrypted secret
for another certificate than the device's (another device's, or an earlier one
of this device) is not delivered; a plain secret would be.

When the run ends without the credential on the device, `gdsadm` says what to
do next. The lines that begin with `gdsadm:` go to stderr; the report
(`failed at ...`), the RequestId and the command that goes on go to stdout.
The exit code is 1.

| What happened | What `gdsadm` says |
| --- | --- |
| The credential was issued, and the device did not get or did not take it | that the GDS has issued a new credential; run the command again, without `--request-id` |
| UpdateCredential got no answer | that the device may or may not have taken the credential; run the command again, without `--request-id` |
| FinishRequest answered Good, and the answer cannot be used | that the device's old secret is no longer valid; run the command again, without `--request-id` |
| FinishRequest answered Bad_InvalidArgument (the request was collected or cancelled before, or is not one of this service) | that the request is not valid; run the command again, without `--request-id` |
| The request is still waiting | the RequestId and the command that goes on |
| The connection to the GDS was lost while the request waited | that the GDS may have completed the request, and the RequestId and the command that goes on |
| FinishRequest got no answer, or failed without saying that the request ended, in a run without `--request-id` | the same, as a request that may still be open |
| The same in a run with `--request-id` | that the GDS may have completed the request; run the command again as it is, and without `--request-id` if the request is then not valid |
| The GDS refused FinishRequest to this user (Bad_UserAccessDenied or Bad_NotFound), in a run without `--request-id` | the RequestId and the command that goes on |

For a rejected request (Bad_RequestNotAllowed), for a refusal by FinishRequest
in a run with `--request-id`, and for a StartRequest that fails or gets no
answer, `gdsadm` prints the status and no advice.

`push keycred-delete` reads the Object's CredentialId, calls
DeleteCredential (§8.6.8) and then Revoke (§8.5.7) on the GDS for that
CredentialId.

The scheduled push engine does not push KeyCredentials: which device gets
which credential is the administrator's choice, made with these commands.
`push_keycred.h` is the workflow both use, so an embedder can call it with
its own issue callback, or `push_keycred_run_cert` with a callback that has
the secret encrypted for the device.

## Code

| File | What |
| --- | --- |
| `src/client/gdsc_session.c` | Secure sessions: endpoint and policy choice, explicit trust, identities |
| `src/client/gdsc_push.c` | ServerConfiguration and TrustList methods on the device |
| `src/client/gdsc_gds.c` | GDS Directory and CertificateManager methods |
| `src/push/push_workflows.c` | The §7.7 order, ApplyChanges, and CancelChanges after an error |
| `src/push/push_engine.c` | The scheduler: due jobs, workers, looking at the device first |
| `src/push/push_sched.c` | Timing: renewal point, back-off, jitter (no I/O) |
| `src/push/push_rejected.c` | GetRejectedList results as DialogConditions |
| `src/push/push_trust.c` | Whom a trust list vouches for: the device, a rejected client, `gdsadm` itself |
| `src/server/gds_push_slot.c` | The replaceable scheduling slot and the push target list |
| `src/gdsctl/push_targets.c` | `gdsctl push-targets` |
| `src/push/push_setup.c` | Annex G.2 setup: state check, register, push, SecurityAdmin Role |
| `src/client/gdsc_pull_agent.c` | Annex G.1 pull agent for applications |
| `src/common/url_host.c` | The host in a URL, for the names in a CSR and in a certificate |
| `src/client/gdsc_keycred.c` | KeyCredential methods: the GDS's service (§8.5) and the device's Objects (§8.6) |
| `src/push/push_keycred.c` | §8.4 KeyCredential push: find or create, have the credential issued, UpdateCredential |
| `src/daemon/gdsadm_push.c` | `gdsadm apps register`, `gdsadm push now`, `gdsadm push setup` |
| `examples/pull_agent.c` | An application that embeds the pull agent |
| `tests/spec/test_spec_annex_g.c` | Annex G and Reverse Connect spec tests |
| `tests/spec/run_annex_g_vs_opengdsd.sh` | The same end to end with opengdsd |
| `tests/unit/test_pull_agent.c` | The pull agent against a GDS with faults (`fault_gds.c`): lost answers, refused and waiting requests, missing chains, short Reads, Null Variants |
| `tests/integration/pull/run_client_profile_agent.sh` | `examples/pull_agent` under the Auditor's client profile; `pull_probe.c` connects with what it installed |
| `tests/integration/pull/run_pull_agent_files.sh` | The files of `examples/pull_agent`: a stop and a failure at every step of a save (`stop_hook.h`), one run at a time, folders it refuses |
| `tests/integration/test_push_flow.c` | Push engine against `push_test_server`: refusals, cancel, a full push |
| `tests/integration/test_push_engine.c` | The scheduler against `push_test_server`: renewal, trust list, rejected dialog, back-off, standby, issuer list, setup state |
| `tests/unit/test_push_trust.c` | Trusted and issuer lists, chains, CRLs, our own certificate |
| `tests/integration/push/` | End to end: opengdsd, then `gdsadm push now`, then `push_test_server`; `gdsadm` with a GDS that is not `opengdsd` (the Auditor's fake GDS) |
