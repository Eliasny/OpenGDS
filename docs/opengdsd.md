# Running opengdsd

`opengdsd` is the OpenGDS server. It serves the GDS Directory, the
CertificateManager and the DefaultApplicationGroup trust list
(OPC 10000-12 §6 and §7) over OPC UA.

## Processes

| Process | Holds | Talks to |
|---|---|---|
| `opengdsd` | the store (read-write), its own certificate and key, user sessions | clients over OPC UA; `opengds-signer` over a socketpair |
| `opengds-signer` | the CA key (decision G1) | `opengdsd` only; the store read-only |

Both programs, and `gdsadm`, `gdsctl` and `opengds-manager`, print their usage with `--help` and one line `<program> <version>` with `--version`.

There are two ways to run the signer:

- **Production, `signer_socket`:** systemd runs the signer as its own unit under the `opengds-ca` user (`packaging/systemd/opengds-signer.socket` and `opengds-signer@.service`). `opengdsd` connects to `/run/opengds/signer.sock`, which only `opengds-ca` and the `opengds` group can open. The signer holds the CA passphrase through `LoadCredentialEncrypted=`, so `opengdsd` never sees it. The signer reads the store read-only through its membership in the `opengds` group, so `opengdsd` keeps the store group-readable (umask 027).
- **Without systemd (containers), `signer_socket` with `opengds-signer --listen PATH`:** the signer creates a SOCK_SEQPACKET socket at PATH with mode 0660 and serves one `opengdsd` connection at a time, each until it closes. Put the socket in a directory that only the signer and `opengdsd` users can reach, such as a volume shared by the two containers. The signer reads its passphrase from `--passphrase-file`.
- **`signer`:** `opengdsd` starts the signer itself over a socketpair. This is simpler, but both processes run as the same user. A signing request carries only the request id. The signer reads the record and the CSR from the store itself, so it signs only what the store holds.

Without `signer`, the CA runs inside `opengdsd`. That mode is for development only, and the daemon warns about it at startup.

Once its socket, store and CA are open (with `--listen`: at the first connection, once `opengdsd` has created the store), the signer sandboxes itself (`src/common/sandbox.c`), on top of what the systemd unit applies:

- `PR_SET_NO_NEW_PRIVS`.
- Landlock: the CA directory read-write, the store's directory read-only (SQLite then maps its shared-memory file read-only), the passphrase file or `$CREDENTIALS_DIRECTORY` read-only, and nothing else. It also allows no TCP bind or connect and, on kernels with Landlock ABI 6, no signals or abstract sockets outside the process. On kernels without Landlock the signer logs a warning and goes on.
- seccomp: an allowlist of the system calls it uses. Any other call fails with EPERM. `execve`, `ptrace`, `socket`, `connect`, `bind`, `listen`, `bpf`, `keyctl`, `mount` and module loading kill the process, as does new executable memory.

`opengdsd` sandboxes itself the same way once it has started (store, CA or signer connection, own certificate), with a wider profile for the OPC UA server. Every thread of `opengdsd` runs inside it:

- Landlock: `data_dir` read-write, `ca_dir` read-write only with the in-process CA, the configuration and users files read-only, and `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/gai.conf` and `/etc/localtime` read-only. TCP bind is allowed only on `port`. TCP connect is not allowed unless `push = true`, which lets the push engine connect to devices (`docs/push.md`).
- seccomp: the signer's allowlist plus sockets, epoll, timers and threads. `clone` is allowed only with `CLONE_THREAD`, so `fork` fails, and `clone3` answers ENOSYS so that libc falls back to `clone`. `ioctl` is limited to FIONBIO and FIONREAD. `execve`, `ptrace` and the others kill the process.

The `opengds-signer: sandbox:` and `opengdsd: sandbox:` log lines (`Landlock ABI N, seccomp on`) show what applied. seccomp needs libseccomp (2.5 or later) at build time. `-DOPENGDS_SECCOMP=ON` makes it required, and without it the build applies Landlock only. Builds with AddressSanitizer or ThreadSanitizer skip the sandbox.

## First start

1. Create the users file, mode 0600:

   ```sh
   gdsadm hash-password            # reads the password from stdin
   echo "admin DiscoveryAdmin,CertificateAuthorityAdmin,SecurityAdmin <credential>" > /etc/opengds/users
   ```

   - **DiscoveryAdmin** may register, update and unregister applications.
   - **CertificateAuthorityAdmin** may request certificates for any application.
   - **SecurityAdmin** may change Roles and users at run time (see Roles and users) and read the audit history.

   An application can manage itself through a client certificate issued by this GDS (ApplicationSelfAdmin), until that certificate is revoked: it reads, updates and unregisters its own record and calls the certificate methods for itself (see Application records).

2. Store the CA key passphrase. Under systemd it belongs to the signer's unit: `systemd-creds encrypt --name=ca-passphrase - /etc/opengds/ca-passphrase.cred` (see `packaging/systemd/opengds-signer@.service`). Otherwise use a 0600 file named in `ca_passphrase_file`. The passphrase is never passed on argv or in the environment.

3. Write `opengds.conf`. Every key is listed in `src/daemon/config.h`, and `packaging/opengds.conf.example` is an example.

On first start:
- the signer creates its CAs in `ca_dir`: the RSA CA (RSA 3072, SHA-256, 10 years, decision G6), and one each for P-256 and P-384 in subdirectories (docs/ca.md; for Brainpool, Curve25519 and Curve448 see below);
- `opengdsd` registers itself in its own store and gets its certificate through the normal request path, stored in `data_dir/own/`.

## The GDS's own certificate

A client checks that the certificate names the host of the URL it connects to (OPC 10000-4 §6.1.3 Table 100, "Host Name"), so `hostname` in `opengds.conf` lists every name and address the GDS is reached at, separated by commas, at most 8 (§5.5.1: a Server puts all possible HostNames in its certificate):

```
hostname = gds.example.com, gds, 192.0.2.10
```

The first entry is the one that is announced and listened on: `opengdsd` listens on the addresses that name resolves to, and does not start if it cannot. The other entries are names and addresses that lead there; they do not open further listen sockets. Every entry goes into the certificate and into the DiscoveryUrls of the GDS's own record. A name is one host name or IP address, without scheme or port; an IPv6 address may stand in brackets. No label of a name is empty or begins or ends with a hyphen; one dot at the end is allowed and dropped. Without `hostname` the machine's host name is used. With `loopback_only = true` the certificate names `localhost` and `127.0.0.1`. When the certificate in `data_dir/own/` does not name all of them, for instance after `hostname` changed, `opengdsd` gets a new one at its next start. A client that pinned the old certificate itself, rather than the CA, has to be given the new one. At that start the DiscoveryUrls of the GDS's own record are set to what `opengds.conf` says.
A changed `port` changes those DiscoveryUrls and not the certificate. On a machine whose address comes from DHCP, set `hostname` to a name, not to the address.

`application_uri` has to be a URI, for example `urn:plant:gds`: printable ASCII without spaces, with a `:`, at most 1023 characters. An application that registers is held to the same rule. With any other value `opengdsd` does not start: it names the line and the value, and creates nothing.

```
opengdsd: /etc/opengds/opengds.conf:2: application_uri 'mygds' refused: it must be a URI, for example urn:plant:gds: printable ASCII without spaces, with a ':', at most 1023 characters
```

Earlier versions took any text. An installation with such a value does not start after the update until the value is corrected. The next start then gets a new certificate for the new name, as after any change of `application_uri` (below), and every client that was given the old name, or pinned the old certificate, has to be given the new one. The record of the former name stays registered with its certificate. As its name is no URI, FindApplications answers Bad_InvalidArgument for it (OPC 10000-12 §6.5.4): the record cannot be named by URI, and OpenGDS Manager does not list it. The line that `opengdsd` logs about the former record therefore names it by its ApplicationId, and a DiscoveryAdmin removes it with that command:

```
opengdsd: application_uri has changed. The record of the former name, mygds, stays registered with its certificate. When no client needs it any more, remove it: gdsadm apps unregister --id 'nsu=http://opcfoundation.org/UA/GDS/;g=0f8c2a4e-1d5b-4c3a-9a57-2b6f0e1d9c11' CONNECTION
```

The certificate also carries `application_uri`, the GDS's ApplicationUri (OPC 10000-6 §6.2.2), and a client that checks it refuses a certificate with another one (OPC 10000-4 §6.1.3). After `application_uri` changed, `opengdsd` gets a new certificate at its next start and registers a second record, for the new URI. URIs are compared byte for byte: a change of case is a change. A client that pinned the old certificate itself, rather than the CA, has to be given the new one. The record of the former name stays registered, with its certificate. `opengdsd` says so when it writes the new certificate at its start; when that start could not get one and `opengdsd` gets it later while it runs, the log has no line about the former record. When no client needs that record any more, a DiscoveryAdmin removes it: `gdsadm apps unregister '<old URI>' CONNECTION`. Unregistering revokes the certificates of that record, so do it only after `opengdsd` runs with its new certificate.

### Renewal

`opengdsd` renews its certificate itself, when it starts and while it runs. The certificate is due by the rule for applications (`renew_before_days`, see "When an application renews"): with the default, in the last 30 days. Then `opengdsd` makes a new key, has the CA sign a certificate for it, writes `data_dir/own/key.der` and `cert.der`, and serves the new pair without a restart. The push engine presents it from its next job on. A change of the computer's clock is noticed within an hour.

**What clients see:** the SecureChannels that use the old certificate are closed (OPC 10000-12 §7.10.9), so every client loses its connection for a moment and has to connect again, with the default about once in eleven months. A client that trusts the CA needs nothing else. One that pinned the old certificate itself has to be given the new one; the sign-in dialog of the OpenGDS Manager takes a renewed certificate of the same CA by itself (docs/opengds-manager.md).

A renewal is logged as

```
opengdsd: the GDS's own certificate was renewed; valid until 2027-11-24T10:00:00Z
opengdsd: A client that trusted the old certificate itself, and not the CA, has to trust the new one.
```

**If it fails**, the log says at which step and why. What happens then depends on whether the new pair was written.

*Before the new pair is written* (the key, the GDS's record and the signing, or the writing) the old certificate stays in use, and the next try is in an hour:

```
opengdsd: renewing the GDS's own certificate: signing: access denied; the old certificate stays in use, next try in an hour
```

See to the step that is named before the certificate expires. For `signing`: the signer runs, and the log says why it refused; a request that is not signed in time is marked Failed and is not signed later. This step also reads the GDS's own record in the store, and writes it when its DiscoveryUrls are not those of the configuration: a failure of the store shows here too. For `writing data_dir/own/`: the disk is not full and the directory is writable by `opengdsd`. A restart tries at once.

*After it is written* the same pair is handed to the server, then to the push engine, again every minute until it is taken. The server may serve the new certificate already, and a restart serves the pair that is on disk:

```
opengdsd: renewing the GDS's own certificate: the server: remote error; handing the same pair over again in a minute
opengdsd: renewing the GDS's own certificate: the push engine: out of memory; handing the same pair over again in a minute
```

Handing over a pair that the server has already changes nothing and closes no SecureChannel. Only a pair that the server refuses as no pair is dropped, and a new one is made after an hour.

**The write.** Both new files (`key.der.new`, `cert.der.new`) are complete before either replaces the old one. If the program is stopped in between, the next start finishes the write: with `cert.der.new` there, the new pair takes the place of the old one; a `key.der.new` alone is removed. If that fails, `opengdsd` does not start and names the file.

At start `opengdsd` also gets a new certificate when the key in `data_dir/own/` is not the certificate's, and when the CA it uses did not sign it, for instance when the data directory came together with another CA directory. If a new certificate is wanted and cannot be had, for instance because the signer refuses to sign, but the present one has not expired, fits its key and was signed by this CA, `opengdsd` starts with it, says so, and tries again after an hour. A certificate that has expired, does not fit its key or is from another CA stops the start then. A signer that does not answer ends the start in any case: the CA certificate cannot be asked for.

The certificate cannot be managed by push (OPC 10000-12 §7.10): `Server.ServerConfiguration` has no push Methods and no CertificateGroups, which §7.10.1 asks for only from a Server that supports PushManagement. The Object itself stays for MulticastDnsEnabled and UserManagement.

An application that embeds OpenGDS gives the GDS its certificate (`ownCert` and `ownKey` in `gds_server.h`) and renews it with `gds_server_set_own_cert`, which closes the SecureChannels in the same way. It can configure a list of trusted user certificates (`userPkiDir` in `gds_server.h`). The Object then also has CertificateGroups with DefaultUserTokenGroup alone, ApplyChanges and GetRejectedList: a SecurityAdmin reads and changes that list with them, and GetRejectedList returns the user certificates that were refused.

### The CA certificate that is sent with it

The GDS sends its CA certificate after its own in the OpenSecureChannel answer (OPC 10000-6 §6.7.2.3, the SenderCertificate) and nowhere else: GetEndpoints and the CreateSession answer show the GDS's certificate alone. A client that trusts that one certificate, such as the OpenGDS Manager after "Trust this server", can so build the chain without the CA file (OPC 10000-4 §6.1.3). The CA certificate it receives this way only completes the chain; nothing trusts it for that.

Certificate and CA certificates together are at most 6144 bytes, so that they fit into the answer's one chunk; a CA certificate that does not fit is left out, with the ones above it. When the chain that is sent does not end at a self-signed certificate, the start says so, once for each SecurityPolicy:

```
opengds: own certificate (Basic256Sha256): its CA chain is not complete; clients need the missing CA certificate in their trust list
```

This is the case behind a CA plugin whose issuing CA is a subordinate CA whose own issuer it does not give. An application that embeds OpenGDS can put the CA certificates after its certificate in `ownCert`, issuer first, DER; certificates that are not the chain of the first one are refused. `ownCert` in PEM form is refused.

## Clients

Give clients the CA certificate `ca_dir/ca.der` and the CRL `ca_dir/ca.crl` so they can trust the GDS. A GDS client must never trust a GDS on first use.

Clients of other libraries were tried against opengdsd before and after it began to send its CA certificate with its own (24 Dec 2026; the commands are in `tests/compat`). Every result was the same before and after:

| Client | With `ca.der` and `ca.crl` | With only the GDS's certificate trusted |
|---|---|---|
| open62541 1.3.24 and 1.4.23 | connects | not tried |
| OPC Foundation UA-.NETStandard 1.5.378.182 | connects | Bad_CertificateChainIncomplete: it wants the CA certificate in its own store, also when the GDS sends it |
| Python asyncua 3.0.1 | connects, once its certificate validator accepts the ApplicationType DiscoveryServer; as it comes, that validator refuses every DiscoveryServer | not tried |

Sessions run only over SignAndEncrypt. SecurityPolicy None is open only for FindServers and GetEndpoints.

`opengdsd` takes RegisterServer and RegisterServer2 from any server whose channel certificate names its ServerUri. The entry is kept in memory, is listed by FindServers, is dropped an hour after the last registration and is announced by mDNS when `mdns = true`; nothing of it reaches the Directory or the audit log.

A message on a connection has a limit, the same in `opengdsd` and in the clients of OpenGDS: the Acknowledge and the Hello say buffers of 65,536 bytes (less when the peer's are smaller), MaxMessageSize 1,310,720 and MaxChunkCount 320.

- A chunk above the buffer: `opengdsd` sends an Error message with Bad_TcpMessageTooLarge (OPC 10000-6 §7.1.5) and closes the connection.
- A request above MaxMessageSize or MaxChunkCount, which a client must not send (§7.1.2.4): the same Error at the chunk that passes the limit, and the connection is closed. The standard names no status for this; it is what open62541 answers.
- An answer of `opengdsd` to a request above the limit: an Error message with Bad_ResponseTooLarge, and the connection is closed. `opengdsd` cuts the answers in the table below so that they fit. A caller's own request can still get there: thousands of nodes in one Read, a HistoryRead that names several nodes (the first event of every node is kept, also when the answer has no bytes left), or several large calls in one Call request, such as two QueryApplications (each call has the whole budget for itself). The Error and the closed connection are on that caller's own connection.
- A Publish answer above the limit is not delivered. No Error message follows and the connection stays: the notifications in it are lost for that subscription. A subscription's own filter gets there, such as one field of an event selected many times; `opengdsd` keeps its Publish answers to 16 notifications.
- The FindServers list is not cut. It is the library's own answer, made from what servers registered with RegisterServer. When it does not fit into one message, the call is answered with Bad_ResponseTooLarge and the connection is closed, until entries have expired. A call that names the servers it asks for (serverUris) gets only those.
- A server's answer above the limit of an OpenGDS client: the client closes the SecureChannel, the call returns Bad_SecureChannelClosed, and standard error has `Processing the message returned the error code BadTcpMessageTooLarge`.

The sizes a client announces in its Hello do not change what `opengdsd` sends: the library holds an answer against the limit of `opengdsd` only. A page can be up to 1 MiB, so a client needs a MaxMessageSize of at least 1,310,720 (or none), or asks for less (maxRecordsToReturn, the length of a Read, the number of events). OPC 10000-6 §7.1.2.3 says "the Server shall return an Error Message with a Bad_ResponseTooLarge error if a response Message exceeds this value"; `opengdsd` does not do that for a client's smaller size today.

`gdsadm push` and the Manager pages read a server's Roles in parts of at most 1,000 references, and take at most 10,000. The Auditor's programs are not part of this: their Browse requests are as before.

What `opengdsd` cuts so that an answer fits, to at most 1 MiB, Publish by a count:

| Answer | How the rest comes |
|---|---|
| Read of a TrustList file | shorter than asked for (OPC 10000-20 §4.2.4); Read on |
| QueryApplications | fewer records than maxRecordsToReturn, and NextRecordId says where to go on |
| HistoryRead of events | fewer events, and a continuation point |
| GetRejectedList | the older entries are left out (OPC 10000-12, GetRejectedList) |
| Publish | at most 16 notifications; MoreNotifications says there are more |

QueryServers has no way to say that there is more, so it answers Bad_ResponseTooLarge instead (Application records). The FindServers list is not cut (above).

An embedding program changes the server's limits as `gds_server.h` says.

`opengdsd` holds up to `max_sessions` Sessions at once (default 500, at most 1000), and a tenth more SecureChannels. When a table is full, the oldest SecureChannel without an activated Session, or the oldest Session that has not been activated, is closed to make room. A client that has not authenticated cannot hold a slot that an authenticated client needs. When every Session is activated, a new client gets Bad_TooManySessions.

## Announcing the GDS on the network (mDNS)

With `mdns = true` opengdsd is its own LDS-ME (OPC 10000-12 §4.3.4, §5): it announces each endpoint URL on the local subnet as an mDNS service `_opcua-tcp._tcp` with `caps=GDS` (Annex C, Annex D), and answers FindServersOnNetwork with the servers it hears there, itself included. Clients that do not know where the GDS runs find it with any LDS-ME client, for example:

```sh
gdsaudit discover --url opc.tcp://gds.example.com:58810 --network
```

The service instance name is `mdns_server_name` (default: `application_name`, which must then be a valid DNS label: at most 63 bytes, no `.`); open62541 appends the host name to it. `mdns_interface` limits the announce to the interface with that IPv4 address. `mdns` cannot be combined with `loopback_only`. The announce needs UDP port 5353 and multicast group 224.0.0.251 open on the host firewall.

mDNS is off by default. Part 12 §5.2: multicast DNS is insecure by nature and should be disabled where an attacker could impersonate another host. A client still checks the GDS certificate against its trust list (the CA certificate, see Clients), so a forged announce can redirect a client but not make it trust a forged GDS. The announce is built in with `OPENGDS_WITH_MDNS` (CMake, on by default), which needs open62541 built with multicast discovery (`scripts/build_open62541.sh`, `MDNS=MDNSD`, the default).

## Application records

`RegisterApplication` and `UpdateApplication` accept an ApplicationRecordDataType (OPC 10000-12 §6.5.5) that keeps these rules, and answer Bad_InvalidArgument otherwise:

- The ApplicationUri is a URI of printable ASCII characters without spaces. FindApplications (§6.5.4) asks the same of its argument.
- A Server, ClientAndServer or DiscoveryServer has at least one DiscoveryUrl.
- A DiscoveryUrl for reverse connections begins with `rcp+`, such as `rcp+opc.tcp://hmi.plant:4843`. A Client that supports reverse connections has the capability `RCP`, and then all its DiscoveryUrls begin with `rcp+`: one without the other is refused.
- A capability identifier has 1 to 32 bytes and no space, comma or control character. `NA` and `LDS` each stand alone (Annex D). Identifiers that Annex D does not list are accepted.

Registering an ApplicationUri that has a record answers Bad_EntryExists (§6.5.6). The ApplicationUri of a record cannot be changed: UpdateApplication answers Bad_WriteNotSupported (§6.5.7).

A DiscoveryAdmin may update and unregister any record. An application that connects with its certificate from this GDS may do both for its own record (§6.5.7, §6.5.8). Unregistering revokes its certificates.

The certificate the GDS issues is built from the record (docs/ca.md), so an application that changes its own record can change what its next certificate names. Limits apply unless `approval` is `auto`: a renewal that adds a name, or that makes a Client's certificate one for a server, waits for an administrator (below), and while a certificate request of the application is waiting or being signed, an update by the application that adds a name answers Bad_InvalidState. A name here is the first ApplicationName (the certificate's common name), or the host of a DiscoveryUrl of anything but a Client. A device that the GDS keeps up to date by push (docs/push.md) cannot add host names, or change that ApplicationName, itself (Bad_UserAccessDenied); an administrator changes the record, and the next renewal takes the names over. A name an administrator added to the record counts the same at the next renewal, which therefore waits once. A renewal whose certificate only loses names is approved on arrival: a Client whose certificate from an earlier version has DNS names gets one without them.

QueryApplications and QueryServers take LIKE patterns (OPC 10000-4 §7.7.3): `%`, `_`, `\`, `[abc]`, `[a-f]` and `[^abc]`, compared case-sensitively. A pattern with a list that does not end, or with `\` as its last character, matches nothing. An empty filter matches everything.

QueryServers has no NextRecordId; a client continues with the recordId of the last entry (§6.5.11). One answer therefore never splits the URLs of a record: it can hold more entries than maxRecordsToReturn when the first record alone has more. An answer that would have more than 1000 entries, or take more than 1 MiB, is refused with Bad_ResponseTooLarge: ask for fewer with maxRecordsToReturn (100 entries fit whatever the records are like), and go on from the last recordId. QueryApplications returns at most 1000 records and 1 MiB, and sets NextRecordId when there are more, also when it returned fewer than maxRecordsToReturn.

Both queries give the application name that fits the session's locales best: the same locale, else the same language, else the record's first name.

## Certificate requests

`opengdsd` judges a StartSigningRequest when it arrives (OPC 10000-12 §7.9.3), with the same rules as the signer (`docs/ca.md`, Accepted CSRs):

| Checked | Otherwise |
|---|---|
| the request is PKCS #10 in DER, at most 16 KiB, and its signature proves the key | Bad_InvalidArgument |
| its key is one the CertificateType allows, for RSA 2048, 3072 or 4096 bits, and OpenSSL knows its signature algorithm | Bad_NotSupported |
| its subjectAltName holds exactly one URI, byte for byte the ApplicationUri of the registration | Bad_CertificateUriInvalid |

A refused request is not stored, so nobody has to approve it. The other names in the request are ignored: the certificate is always made from the registration (decision G5).

FinishRequest (§7.9.5) answers:

| Answer | Meaning |
|---|---|
| Good | the certificate, for StartNewKeyPairRequest with the private key. A client that lost the answer to a signing request may ask again; a key pair is handed over once |
| Bad_NothingToDo | not approved or not signed yet: ask again later |
| Bad_RequestNotAllowed | the request was refused (by an administrator, the signer or an issuance hold), or the password or private key of a key pair request is gone |
| Bad_InvalidArgument | no such request of this application, or a key pair that was handed over before: start a new one |
| Bad_UserAccessDenied | the caller has no right to the application, or uses another client certificate than the one that started the request |
| Bad_NotFound | the application is not registered |

The client certificate has to be the same for both calls, also for a CertificateAuthorityAdmin who asks for an application (§7.9.5). The store keeps its SHA-256 with the request (schema 7). The update changes the store to schema 7, and an older `opengdsd` does not open it: take a backup before updating (see Backup and restore). Requests that waited before the update to schema 7, requests that a program that embeds OpenGDS makes in process, and requests in a store backend that cannot keep it (before store ABI minor 10) have none and are not checked.

GetCertificateGroups (§7.9.7) is for a CertificateAuthorityAdmin and for the application itself; a DiscoveryAdmin gets Bad_UserAccessDenied.

## When an application renews

GetCertificateStatus (OPC 10000-12 §7.9.10) answers UpdateRequired TRUE when the application has to request a new certificate from the GDS. `opengdsd` answers TRUE for a CertificateGroup the application is not in, when it holds no certificate of that group and type for the application, when the newest one was revoked, even if an older one is still valid, and when the newest one is due: `renew_before_days` days before it expires (default 30, 1 to 3650), but not before two thirds of its lifetime, so that a certificate that lives 30 days or less is not due as soon as it is issued. An application that asks often enough then renews while its certificate is still valid. With `approval = renewals` such a request over a secure channel that uses that certificate needs no administrator, unless its certificate would name something new (see Application records).

## Approving certificate requests

`approval` in the configuration decides which requests are approved on arrival:

| `approval` | Approved on arrival | Waits for an administrator |
|---|---|---|
| `renewals` (default) | a request from an application over a secure channel that uses its newest valid certificate of that group and type (the holder of the prior certificate), when the new certificate would name nothing that one lacks and would not turn a Client's certificate into one for a server | every other request |
| `manual` | none | every request |
| `auto` | every request (test benches) | none |

A waiting request has state Pending. FinishRequest answers Bad_NothingToDo until the request is approved and signed, and Bad_RequestNotAllowed once it is rejected (OPC 10000-12 §7.9.5).

Each waiting request is a standard Part 9 DialogCondition under the `Approvals` object (`ns=1;s=Approvals`), with NodeId `ns=1;g=<RequestId>`. Its ResponseOptionSet is Approve (0) and Reject (1). Only sessions with RegistrationAuthorityAdmin or SecurityAdmin receive these dialogs: their events, live and in ConditionRefresh. Other sessions, anonymous ones too, receive none of them. The same goes for the dialogs' nodes and all their children: other sessions do not find them by Browse or TranslateBrowsePathsToNodeIds, and a Browse or Read of one by its NodeId answers Bad_UserAccessDenied (the Roles the session has at that moment count; Browse needs patch 0014, `docs/upstream/16-browse-targets.md`). The NodeIds of a dialog's children are random GUIDs, so a session without these Roles learns nothing by trying NodeIds; a NodeId it was given earlier still answers Bad_UserAccessDenied while the request waits. The `Approvals` object and `GetCertificateRequest` on it are listed to every session. A session with the RegistrationAuthorityAdmin role answers with Respond2 (or Respond); SecurityAdmin alone cannot answer. Subscribe to events on the Server object and call ConditionRefresh to see every waiting request. A Comment has at most 1,024 bytes of text and 64 of LocaleId; a longer one answers Bad_InvalidArgument, also to the Acknowledge of an alarm, and the record of such a call holds the text or the LocaleId cut to the limit, followed by ` [cut: N bytes]` for the N bytes left out. An alarm's Acknowledge with an EventId over 64 bytes (a real one has 16) is refused as unknown, and its record holds the first 64 bytes followed by the same text.

Every answer is audited as an AuditConditionRespondEventType (OPC 10000-9 §5.6.3, §5.6.4, §5.10.5; see "Audit events"): SourceNode the dialog, SourceName `Method/Respond` or `Method/Respond2`, MethodId, InputArguments as sent (the comment is the second argument; an over-long Comment or LocaleId is cut, as above), SelectedResponse, Status and the user as ClientUserId. The Message is `Certificate request <id> from <ApplicationUri> approved` (or `rejected`; a KeyCredential request says so and names the service), and the dialog's last event has the same Message. A refused answer has the name of its status code as the Message. The store holds the truth: the dialogs are raised again when `opengdsd` restarts. At most 10,000 requests wait at once; beyond that StartSigningRequest answers Bad_ServerTooBusy.

To decide, an administrator can read a waiting request back with `GetCertificateRequest` on the `Approvals` object (`ns=1;s=Approvals.GetCertificateRequest`, RegistrationAuthorityAdmin only). Its input is the dialog's ConditionId; its outputs are the request's ApplicationId, CertificateGroupId, CertificateTypeId and the certificate request (PKCS #10, DER) as the application sent it. OPC 10000-12 has no such read, so this is an OpenGDS method; a request that no longer waits answers Bad_NotFound. The certificate is always made from the registration, never from the names in the request.

From the GDS host:

```sh
gdsadm approvals list --store /var/lib/opengds/opengds.db        # request id and ApplicationUri
gdsadm approvals approve --url opc.tcp://gds.example.com:58810 --user approver \
    --password-file ~/.opengds-pw --trust /var/lib/opengds-signer/ca/ca.der \
    --crl /var/lib/opengds-signer/ca/ca.crl --comment "known device" REQUEST_ID
gdsadm approvals reject ...same options... REQUEST_ID
```

`list` reads the store; `approve` and `reject` call Respond2 over SignAndEncrypt as the named user, who needs the RegistrationAuthorityAdmin role in the users file. The password comes from a file, never the command line, and the GDS certificate is checked against the CA given with `--trust`.

## Key pairs generated by the GDS

StartNewKeyPairRequest (OPC 10000-12 §7.9.4) is for applications that cannot make their own key. The signer generates the key for the requested CertificateType (RSA 2048 for RsaSha256ApplicationCertificateType, the default; for an ECC type a key on its curve, Ed25519 for EccCurve25519 and Ed448 for EccCurve448) and the CA of that key algorithm signs its certificate (docs/ca.md, "One issuing CA per key algorithm"). A type outside the group's CertificateTypes is Bad_InvalidArgument. PrivateKeyFormat is `PFX` or `PEM` (PKCS #8); any other value is Bad_InvalidArgument. With a PrivateKeyPassword (at most 256 bytes) the key is encrypted with AES-256 (the PFX also uses PBKDF2 with 600,000 iterations and a SHA-256 MAC); without one it is delivered unencrypted, over the encrypted session only. SubjectName and DomainNames are ignored: the application record decides both, as for StartSigningRequest. An entry of DomainNames longer than a DNS name can be (253 characters) is Bad_InvalidArgument.

These requests go through the same approval policy as signing requests. The password and the key are never written to disk. `opengdsd` keeps them in memory, the password until the key is generated and the key until FinishRequest returns it once. If `opengdsd` restarts, the node switches to standby, or nobody calls FinishRequest within a day, the request fails with Bad_RequestNotAllowed and the application starts again. At most 64 key pair requests are open at once; beyond that the method answers Bad_ServerTooBusy.

## KeyCredentials

A KeyCredential is a user name and secret that an application uses with a resource that is not an OPC UA server, for example an MQTT broker for PubSub (OPC 10000-12 §8). The administrator lists each resource in the configuration; `opengdsd` then offers a KeyCredentialService Object for it under `KeyCredentialManagement` (§8.5.3):

```
keycred_service = mqtt urn:example:broker http://opcfoundation.org/UA-Profile/Authentication/mqtt-username
```

The three words are the service name (1 to 64 of `A-Z a-z 0-9 . _ -`, the BrowseName of the Object), its ResourceUri and its ProfileUris, comma-separated (at most 8). The key may be repeated for up to 8 services. Each Object has ResourceUri, ProfileUris and SecurityPolicyUris (Basic256Sha256, Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss), the methods StartRequest and FinishRequest, and the optional Revoke.

An application asks with StartRequest (§8.5.5), for itself over its own channel, or a user with the KeyCredentialAdmin role asks for it. RequestedRoles are ignored. Every call needs a SignAndEncrypt session. When the caller gives a PublicKey (an RSA certificate) and a SecurityPolicyUri, the secret is returned encrypted for that certificate as an RsaEncryptedSecret (OPC 10000-4 §7.40.2.4); without them it is returned as plain text inside the encrypted session. ECC policies are refused with Bad_SecurityPolicyRejected.

Requests follow `approval` exactly as certificate requests do: `auto` approves every request, `renewals` approves a repeat request from the application itself for a service where it already holds a credential, and `manual` approves none. A waiting request is a DialogCondition named KeyCredentialRequest under `Approvals`, answered the same way (Respond2, RegistrationAuthorityAdmin). Until then FinishRequest (§8.5.6) answers Bad_RequestNotComplete, and after a rejection Bad_RequestNotAllowed. FinishRequest must come over the same certificate as StartRequest. With CancelRequest TRUE it ends the request without a credential.

On an approved request FinishRequest generates the credential: the CredentialId `opengds-` followed by 32 hex digits, and a secret of 32 random bytes in base64url (43 characters). The secret is returned once and never stored: the store keeps only a salted hash in the format of `mosquitto_passwd` (`$7$`, PBKDF2-SHA512), so a broker can check it. A new credential for the same application and service replaces the earlier one. An application that embeds OpenGDS (UASM) can supply the credentials itself instead, through `gds_server_set_keycred_source` in `gds_plugin.h`: its source makes the CredentialId and secret on a plugin worker and is asked first on Revoke, and the store then keeps only the CredentialId. Revoke (§8.5.7) deletes a credential; KeyCredentialAdmin or the application itself may call it. Unregistering an application deletes its credentials and requests (see "Audit events").

The requests and credentials are in the store (schema 5), so they survive a restart and replicate with it. A store backend without them (before store ABI minor 8) cannot start with a `keycred_service` line.

## AccessTokens (AuthorizationService)

opengdsd can issue AccessTokens (OPC 10000-12 §9.6) for the Server applications registered in its directory. It is off until the configuration turns it on:

```
authorization_service = true
# authorization_service_uri = urn:example:opengds/AuthorizationService   (default: application_uri + "/AuthorizationService")
# access_token_lifetime = 3600      (seconds, 60 to 86400)
# refresh_token_lifetime = 86400    (seconds, 0 to 30 days; 0: no RefreshTokens)
```

- **Who may ask:** a client whose SecureChannel certificate this GDS CA issued and has not revoked (the AccessTokenRequestor privilege, §9.2), over an encrypted SecureChannel. Tokens issued before the revocation are not recalled: they end when they expire.
- **For what:** the ResourceId is the ApplicationUri of a registered Server (any type except Client). Tokens are JWTs (OPC 10000-6 §6.5.2): `iss` is the ServiceUri, `aud` the ResourceId, `sub` the user or the client application, `roles` the Roles described below, and `cnf` binds the token to the client certificate.
- **UserTokenPolicies:** `opengds-session` (Anonymous: the Session's own user, or the client application when the Session has none), `opengds-username` (a user of the users file or one made in the Manager, with the password, sent inside the encrypted channel) and, only in a program that embeds the server with a user certificate trust list (opengdsd has none), `opengds-x509`. Failed checks of a user name or user certificate count towards the lock-out under "Failed sign-ins"; `opengds-session` has no credentials and neither counts nor clears.
- **Roles:** those that a Session of the same identity would have with this client application on this Endpoint: from the users file and from the identity mapping rules (OPC 10000-18 §4), with the Applications and Endpoints lists of each Role applied. A token for no user carries what Application and TrustedApplication rules give the client application, often nothing. `SupportedRoles` lists every Role there is, also those an embedding program adds.
- **Signing key:** an RSA 2048 key that lives in opengds-signer next to the CA keys (`ca_dir/token/`, encrypted under the CA passphrase). Its certificate is issued by the RSA CA for the ServiceUri and renewed automatically 30 days before it expires; ServiceCertificate is that certificate followed by the CA certificate. opengdsd only sends the signer the token to sign, and the signer signs nothing that is not an RS256 JWT.
- **A ServiceCertificate that is no good** (§9.6.4) gets no token signed: before each one the GDS checks that the certificate, the rest of its chain and the CA of the GDS that issued it are inside their validity periods, and that the certificate is not revoked. A certificate that a CA of the GDS issued is checked against the store's mark and that CA's revocation list; it counts as no good when the mark cannot be asked or the list cannot be had (a store without the mark function leaves the list alone to decide). A certificate from another CA is checked against the mark only. One renewal is tried, at most one an hour. Then FinishRequestToken and RefreshToken answer Bad_InternalError, a RefreshToken stays usable, and the log has one line that says why. The renewal does not replace a revoked certificate: the CA hands the same one back while it is for this ServiceUri and more than 30 days from its end. To get a new one, delete `ca_dir/token/token.der` and restart `opengds-signer` and `opengdsd`. No Method and no `gdsadm` command revokes this certificate; only a program that embeds the server can (`gds_server_revoke_serial`).
- **In memory only:** open requests (5 minutes, bound to their Session) and RefreshTokens. A restart or a switchover forgets them, and clients start again with StartRequestToken. Only the client application itself and users of the users file get a RefreshToken; for a user made in the Manager, or a user certificate that only a rule names, it is empty. The standby refuses all token methods.
- **RefreshToken:** it works once, for the client certificate and ResourceId it was issued for, until its own end (`refresh_token_lifetime`), and decides the Roles again, never more than the first token had. No new token comes from it once that client certificate is revoked or expired, the user is no longer in the users file, the user's certificate has ended, or the ResourceId is no longer a registered Server; and of more than 1024 RefreshTokens the one closest to its end is dropped. Roles taken away do not end it: the new token has fewer. A changed password of a users-file user does not end it either, and nor does a user certificate that is revoked or taken out of the trust list. opengdsd reads the users file at start only, and a restart forgets every RefreshToken, so there a changed users file ends them all.
- **Audit:** AccessTokenRequestedAuditEventType for each FinishRequestToken that names a live request, with the outcome as its Status, and AccessTokenIssuedAuditEventType for each token. A call that is refused for its arguments before the request is looked at (for instance more than 64 RequestedRoles) raises none and leaves the request usable. ClientUserId is null for a Session without a user, and the message names the application. Both are visible to SecurityAdmin and AuthorizationServiceAdmin. Passwords, tokens and signatures never appear in the events.

## Brainpool, Curve25519 and Curve448 certificates

`opengdsd` issues for EccBrainpoolP256r1, EccBrainpoolP384r1, EccCurve25519 and EccCurve448 (OPC 10000-12 §7.8.4.13 to §7.8.4.16) where the CA of the type exists. To turn one on, make its directory (`brainpoolP256r1`, `brainpoolP384r1`, `curve25519` or `curve448`) in `ca_dir` and restart. With the packaged services:

```sh
sudo install -d -o opengds-ca -g opengds-ca -m 0700 /var/lib/opengds-signer/ca/brainpoolP256r1
sudo systemctl restart opengds
```

With `signer =` make it as the user `opengdsd` runs as and restart `opengdsd`; with `opengds-signer --listen`, make it as the signer's user and restart the signer, then `opengdsd`. The signer's log then names the CA in its line `opengds-signer: issuing CAs: ...`. A directory that the signer's user cannot write keeps the signer from opening its CA, and its line `opengds-signer: CA in ...` says so: as a service of its own or as the child of `signer =` it then does not start; with `--listen` it opens the CA at the first connection, so it runs and closes each connection.

- Without the directory nothing changes: the type is not in CertificateTypes, and a request for it is Bad_InvalidArgument.
- Every trust list then carries that CA and its CRL, for every application.
- The type cannot be turned off again. A directory that is removed or made anew after certificates were issued makes revoking them fail (docs/ca.md).
- An older OpenGDS does not see these directories: it does not offer the types, its trust lists lose these CAs, and it puts the serial of such a certificate on the RSA CRL, where it revokes nothing. Revoke these certificates before going back to an older version.
- An application cannot connect to the GDS with such a certificate yet.

## Revoking certificates

A session with the CertificateAuthorityAdmin role calls RevokeCertificate (OPC 10000-12 §7.9.6) on the Directory object with the ApplicationId and the certificate. Bad_NotFound means the application is not registered; Bad_InvalidArgument means this GDS did not issue that certificate to that application. UnregisterApplication revokes every certificate of the application before it deletes the record (§6.5.8), also one that the signer finishes in the meantime.

The store marks the certificate revoked first. Then `opengds-signer` puts its serial on a new CRL (CRL number + 1), and only if the store marks that serial revoked, so `opengdsd` cannot revoke a certificate on its own. Revoking again succeeds and changes nothing, so a call that failed at the signer can simply be repeated. A revoked certificate stays on the CRL. When the application's newest certificate is revoked, GetCertificateStatus answers that an update is required, even if an older one is still valid.

**At the GDS** a revoked certificate gives its application no rights from then on, also in a session that is already open: no ApplicationSelfAdmin (§6.2, §7.2), no AccessTokenRequestor (§9.2) and no Role from an Application rule. The session stays open, and is treated like that of an application that connects with a self-signed certificate. An expired application certificate loses the same, also in a session that is already open. A certificate counts as revoked when the store marks it so or when its serial is on the CA's current CRL, even if that CRL is past its nextUpdate. If the store or the signer cannot answer, the application gets no rights either, and opengdsd logs that. A revocation made on another node of the same store and CA is noticed within about a second.

**In the trust lists** the certificate is removed wherever it was an entry, and the new CRL takes the place of the old one (§7.9.6). This covers the application trust list and the trust lists of plugins, and it moves their `LastUpdateTime`, so an application that downloads the list only when that time has changed (§7.6) gets the new CRL at its next check. If this part fails, the caller is still told Good, because the certificate is revoked; the log names the failure, and the next revocation, start or switchover makes up for it.

With gdsadm, as a user with CertificateAuthorityAdmin (revoke) or DiscoveryAdmin (unregister):

```sh
gdsadm certs revoke urn:example:device --revoke-cert device-cert.der CONNECTION
gdsadm apps unregister urn:example:device CONNECTION
```

`apps unregister` also takes the record's ApplicationId in place of the URI, for a record whose name FindApplications refuses:

```sh
gdsadm apps unregister --id 'nsu=http://opcfoundation.org/UA/GDS/;g=0f8c2a4e-1d5b-4c3a-9a57-2b6f0e1d9c11' CONNECTION
```

The id is the last column of `gdsadm apps list --store PATH`. It is a NodeId in its text form (OPC 10000-6 §5.1.12): the namespace is named by its URI, as the store does not hold the GDS's namespace index. The form with the index, which `apps register` and `apps import` print (`ns=2;g=...`), works too. Quote it, as it contains `;`.

CONNECTION is the same as for `gdsadm push now`: `--gds URL --cert DER --key DER --trust DER [--crl DER] --user NAME --password-file FILE`.

## The application trust list

Every application that pulls its trust list from the GDS (GetTrustList, OPC 10000-12 §7.9.9) gets the trust list of the DefaultApplicationGroup. It always holds the GDS CA certificate and its current CRL. A user with CertificateAuthorityAdmin can add more entries with the standard TrustList methods (§7.8.2), for example a self-signed device certificate or another CA with its CRL:

- `AddCertificate` adds one trusted, non-CA certificate. Its issuer must already be in the list.
- `RemoveCertificate` takes the SHA-1 thumbprint. Removing a CA removes its CRLs, and is refused while another entry still needs it.
- `Open` with Write+EraseExisting (0x06), `Write`, then `CloseAndUpdate` replaces the lists named in SpecifiedLists. `Close` without `CloseAndUpdate` discards what was written.

A CA belongs in TrustedCertificates only when everything it issues is to be trusted. IssuerCertificates are there to complete chains and are not trusted themselves (§7.8.2.8); the push engine keeps to that when it connects to a device ([push.md](push.md)).

Every change is validated first (structure, signatures, validity period, revocation) and refused as a whole if one entry fails. A certificate that this GDS revoked is refused with Bad_CertificateRevoked. Copies of the GDS issuing CA certificates and their CRLs in a written list are ignored, and those certificates cannot be removed. The entries are kept in the store, so they survive a restart and replicate with it. Each change moves `LastUpdateTime` and raises a TrustListUpdatedAuditEventType. Only one client can have the list open for writing, and a file handle unused for 60 seconds (`ActivityTimeout`) is closed. A store backend without trust list support (before store ABI minor 5) answers Bad_NotSupported.

`LastUpdateTime` also moves when the list changes in another way (§7.8.2.1): with every new CRL, whether from a revocation, an unregistered application or the CA's regular renewal, and with a new CA certificate. No TrustListUpdatedAuditEventType reports these, because that event belongs to the TrustList's own Methods. The time is worked out from what the store and the CA hold, so every node of the same store and CA gives the same value, also after a restart, and two CRLs of the same second give different ones. It is DateTime.MinValue only while the store or the signer has not answered since the start. After an update from an earlier version, every client that follows `LastUpdateTime` downloads the list once, because the time is worked out in a new way.

## Audit events

`Server.Auditing` is TRUE: opengdsd raises the Part 12 audit events, each an AuditUpdateMethodEventType with MethodId, InputArguments, Status and the caller's user name as ClientUserId:

| Event | Raised by |
|---|---|
| ApplicationRegistrationChangedAuditEventType (§6.5.12) | RegisterApplication, UpdateApplication, UnregisterApplication. A call that the registration rights hook of a program that embeds OpenGDS allowed says so in its Message, with the SHA-256 of the certificate of the SecureChannel |
| CertificateRequestedAuditEventType (§7.9.12) | StartSigningRequest, StartNewKeyPairRequest, accepted or refused; never with the PrivateKeyPassword. A second one, with Status FALSE, when a request that was accepted is rejected later: by the signer, an issuance hold or an administrator, because the GDS's own certificate was not signed in time, because the password or the private key of a key pair request is gone, or because the application was unregistered while it waited (see below). It names the administrator who rejected it, the user who unregistered the application, or the actor of a program that embeds OpenGDS and waits for the request, and otherwise no user |
| CertificateDeliveredAuditEventType (§7.9.13) | FinishRequest that returns a certificate |
| CertificateRevokedAuditEventType (§7.9.14) | RevokeCertificate that succeeded; a failed call is recorded as a plain AuditUpdateMethodEventType |
| TrustListUpdatedAuditEventType (§7.8.2.1) | CloseAndUpdate, AddCertificate, RemoveCertificate |
| KeyCredentialRequestedAuditEventType (§8.5.9) | StartRequest of a KeyCredentialService, accepted or refused. A second one, with Status FALSE, when an administrator rejects the request, or when the application is unregistered while it waits |
| KeyCredentialDeliveredAuditEventType (§8.5.10) | FinishRequest that returns a credential (never the secret) |
| KeyCredentialRevokedAuditEventType (§8.5.11) | Revoke |
| AuditUpdateMethodEventType (OPC 10000-5) | FinishRequest of a KeyCredentialService with CancelRequest TRUE that cancels a waiting request |
| AuditConditionRespondEventType (OPC 10000-9 §5.10.5) | Respond, Respond2 on a dialog |

Each event is written to the store's hash-chained audit log before it is raised, so every event a client sees is in the log. Only calls the session was allowed to make are audited, apart from the requests below ("Refused requests"): a call refused for its roles or security mode, or on a standby, leaves no record, so an unauthorised client cannot fill the log. Events are visible to SecurityAdmin and to the GDS role of the method (DiscoveryAdmin for the directory, CertificateAuthorityAdmin for certificates, KeyCredentialAdmin for KeyCredentials, RegistrationAuthorityAdmin for approvals). The answer to a plugin's dialog goes to the sessions that receive the dialog: its `visibleTo` Roles, or every session when it names none; once the dialog's callback was called, the answer is recorded whatever it returns. KeyCredential events carry the service's ResourceUri. A store backend without the audit log (before store ABI minor 1) raises none and `Server.Auditing` reads FALSE.

**Unregistering with requests that wait.** UnregisterApplication deletes the application's requests with its record. Each certificate request that still waits for an administrator or for the signer, and each KeyCredential request that waits for an administrator or for FinishRequest, gets its "requested" event with Status FALSE and the Message `rejected: the application was unregistered`. These events come after the record is deleted and before the ApplicationRegistrationChangedAuditEventType of the call. A call that does not delete the record writes none. At most 64 certificate requests and 64 KeyCredential requests get one; how many did not is written to the server's log. A store backend that cannot list requests gives none.

The approval dialogs of the deleted requests end too, so nobody is asked about them: each sends one last event with DialogState Inactive, Retain FALSE and the Message `Request withdrawn: the application was unregistered`, and no answer is recorded. Respond on such a dialog then answers Bad_NodeIdUnknown.

**Cancelled KeyCredential requests.** §8.5.9 names its event for a request that the server accepts or rejects, so a FinishRequest that cancels a request that waits for an administrator, or an approved one that was not collected, has the plain record of a Method call instead: an AuditUpdateMethodEventType with Status TRUE, the MethodId of FinishRequest, the user if there is one, and a Message that names the application the request was for: `cancelled by the application <ApplicationUri>`, or `cancelled, for the application <ApplicationUri>` when the caller is not the application itself. Its InputArguments are the two that FinishRequest takes, the RequestId and CancelRequest. SecurityAdmin and KeyCredentialAdmin receive it. A call that cancels nothing leaves no record.

A rejected certificate request is described as one that the signer rejected: ApplicationId, CertificateGroupId, CertificateTypeId and, for a signing request, the CSR. The event of a rejected KeyCredential request has as InputArguments the ApplicationUri, the PublicKey and the SecurityPolicyUri; the RequestedRoles of StartRequest are not kept, and the ResourceUri is left out if the service is no longer configured.

A record holds at most 64 KiB. When the arguments of a call are larger, the largest ones are replaced, in the log and in the event, by a text that says so, for example `[shortened: ByteString, 70000 bytes]`; for a text, a list of texts or an application record its beginning or the ApplicationUri follows.

**Refused requests.** StartSigningRequest, StartNewKeyPairRequest and the StartRequest of a KeyCredentialService are also recorded when they are refused (OPC 10000-12 §7.9.3, §7.9.4, §8.5.9), and when they fail for another reason for a caller without the right to make them. A standby records none of them. The event is that of the request, with Status FALSE, ClientUserId (none for an anonymous session) and a Message with the status code and the SHA-256 of the certificate of the SecureChannel, such as `BadUserAccessDenied; certificate sha256:<64 hex digits>`. Its InputArguments take at most 4 KiB: beyond that the largest are replaced by the text described above. Anyone who can open a session can make such a call, so they are limited: 10 in a session and then one more for every minute, and 100 for all sessions together and then ten more for every minute. A call beyond a limit is answered like any other and only counted. The count is in the Message of the next of these events (`; 37 refused requests before this one were not recorded`), or in a record of its own, an AuditEventType for SecurityAdmin (`37 refused requests were not recorded`), before the next other audit record or when the server stops. A node that stops as a standby does not write the record (its store is read-only): it writes the count to its log only. The limits and the count are kept in memory.

In a program that embeds OpenGDS and sets a registration rights hook, RegisterApplication, UpdateApplication and UnregisterApplication are recorded in the same way and within the same limits when they are refused, and when they fail for another reason for a caller without the right to make them. A call that was allowed by the hook and found its record changed or deleted is refused, and its Message says that the record changed while the hook was asked. A call that was cancelled, timed out or whose Session was closed after the hook allowed it changes nothing and leaves no record. opengdsd records none of these, as before.

Past events are read with the standard HistoryRead service (OPC 10000-11 §6.5.3, ReadEventDetails) on the Server Object, served straight from the store's audit log; no second copy is kept. The Server Object's EventNotifier has HistoryRead set, and `HistoryServerCapabilities` says AccessHistoryEventsCapability TRUE and MaxReturnEventValues 1000. Only a SecurityAdmin over SignAndEncrypt may read the history (others get Bad_UserAccessDenied). StartTime before EndTime reads forward, after it backward (newest first); with only one of them, NumValuesPerNode records from that time. A call returns at most 1,000 records and a continuation point for the rest. Select clauses name fields by BrowseName: the AuditEventType fields, Time, Message, Severity, SourceName and the event type's own fields; a field the record does not have is null. The where clause may be empty or one OfType element; anything else answers Bad_ContentFilterInvalid. The EventId of a record from the history is its place in the log, not the EventId the live event carried. This needs open62541 built with `UA_ENABLE_HISTORIZING` (as `scripts/build_open62541.sh` does); without it the GDS offers no HistoryRead.

## Importing applications

`gdsadm apps import` registers many applications at once. For each record it calls FindApplications, and for one the GDS does not have, the standard RegisterApplication (OPC 10000-12 §6.4 Table 3, §6.5.6), so the GDS checks it exactly as it checks any other registration. Only a new record needs a user with DiscoveryAdmin. It works with any GDS.

```sh
gdsadm apps import plant.csv --dry-run      # check the file; nothing is sent
gdsadm apps import plant.csv CONNECTION
```

A CSV file (RFC 4180, UTF-8) starts with a header row that names its columns, in any order:

| Column | Required | Value |
|---|---|---|
| `ApplicationUri` | yes | the application's URI |
| `ApplicationName` | yes | its name |
| `ApplicationType` | yes | `Server`, `Client` or `ClientAndServer` |
| `ApplicationNameLocale` | no | the name's locale, default `en` |
| `ProductUri` | no | the URI the vendor gave the product, not the ApplicationUri |
| `DiscoveryUrls` | Servers | URLs separated by spaces |
| `ServerCapabilities` | no | Annex D identifiers separated by spaces, e.g. `DA AC` |

```csv
ApplicationUri,ApplicationName,ApplicationType,DiscoveryUrls,ServerCapabilities
urn:plant:press1,"Press 1, hall B",Server,opc.tcp://press1.plant:4840,DA
urn:plant:hmi,HMI,Client,,
```

A JSON file is `{"Applications": [...]}` with each element an ApplicationRecordDataType in the OPC UA JSON encoding (OPC 10000-6 §5.4), for example `{"ApplicationUri": "urn:plant:hmi", "ApplicationType": 1, "ApplicationNames": [{"Locale": "en", "Text": "HMI"}]}`. An ApplicationId in the file is ignored, because the GDS assigns it.

The report has one tab-separated line per record: the line number in the file (or the element number in JSON), the ApplicationUri, and `registered` with the new ApplicationId, `exists`, `differs`, `invalid` or `failed` with the status code. A record whose ApplicationUri is registered already is left as it is, so an import can be run again after fixing the failed rows. It is `exists` when the GDS's record matches the line, and `differs` when it does not, with the names of the fields in a third column: `ApplicationType`, `ApplicationNames` (a name of the line that the record lacks), `ProductUri`, `DiscoveryUrls`, `ServerCapabilities`. A field the line leaves empty is not compared. A difference has to be verified with a DiscoveryAdmin (§6.4 Table 3). When the GDS says that it has a record but does not show it, the line is `exists` with `not compared`. A GDS with more than one record for the ApplicationUri gives `failed` with Bad_TooManyMatches, also for a DiscoveryAdmin to look at. The last line counts the records that were registered, already registered, failed and different; the exit code is 1 when any record was invalid, failed or different. The file may hold at most 100,000 records and 16 MiB.

## Failed sign-ins

**One client application.** After five failed identity checks within five minutes, opengdsd locks the client out for five minutes (OPC 10000-4 §7.40.2.1). A check is a user name and password or a user certificate, at sign-in (ActivateSession), in FinishRequestToken or, for the old password, in ChangePassword. At sign-in this includes what open62541 refuses itself before it asks opengdsd: a password that does not decrypt, a user certificate token with a wrong signature and a user certificate that the user trust list refuses. A check that succeeds forgets only the failures made with the same user name or user certificate, so somebody with an account of his own cannot reset the count of his guesses at another's. Signing in Anonymous forgets nothing.

While locked out, the client's passwords and user certificates are not looked at by opengdsd, and trying does not make the time longer. The answer is Bad_UserAccessDenied: at sign-in the same as for a wrong password, while in FinishRequestToken a wrong password gets Bad_IdentityTokenRejected. ChangePassword answers as for a wrong old password (Bad_IdentityTokenInvalid). Anonymous sign-in still works, so an application can still renew its certificate, and sessions that are already open go on. FinishRequestToken refuses a locked-out client, also with `opengds-session`; RefreshToken, which checks no password or user certificate, does not.

**What the library refuses.** open62541 says of its own refusals only that there was one, so opengdsd counts every ActivateSession that the library refuses for a security reason without asking it. That is also so for a wrong client signature and for an attempt to change the user of an activated Session (Bad_IdentityChangeNotSupported): a client that keeps trying to change the user of an open Session is locked out after five tries in five minutes. Such a failure is made with no user name or user certificate, so no success forgets it. A locked-out client's tokens of this kind are still examined and refused by the library, with the library's own status code. Not counted is a token that fits none of the endpoint's UserTokenPolicies, which is refused before anything in it is looked at. (FinishRequestToken is opengdsd's own, and counts every token it refuses.)

**Who the client is.** An application registered at this GDS, signing in with a certificate from it, is counted under its ApplicationUri, also after a renewal (OPC 10000-4 §5.7.3.1). Any other client is its certificate. Several people at one program therefore share one count, and each program needs a certificate of its own.

**The log.** A lock-out has a line with the ApplicationUri (or the SHA-256 of the certificate) that is locked out. A single refused sign-in has the library's line "ActivateSession: The AccessControl plugin denied the activation with the StatusCode ..." (a refused password or user certificate). What the library refuses itself has "ActivateSession: Could not decrypt/cryptographically validate the UserIdentityToken with the StatusCode ...", "ActivateSession: User token signature check failed with StatusCode ...", "ActivateSession: The client certificate failed the verification in the CertificateGroup with StatusCode ..." (a user certificate the trust list refuses) or "ActivateSession: Client signature check failed with StatusCode ..."; an attempt to change the user of a Session has no line. And a refused identity in FinishRequestToken has the line "opengds: token service: ..." with the ApplicationUri, the kind of identity and the status code. User names are not logged in any of these lines.

**Unknown certificates together.** A new application makes its first contact with a certificate the GDS does not know, so anybody can connect with a new one for every guess. All unknown certificates therefore share a second count. A certificate is unknown when it is not the certificate of a registered application from this GDS (revoked and expired ones are unknown too) and is not a trusted certificate in the application trust list. After five failures, opengdsd checks at most one password or user certificate of unknown certificates every ten seconds and refuses all others at once. What the library refuses itself (see above) is not held back by this: the library examines it whenever it comes, and each one counts as a failure, except from a certificate that is locked out already. This ends after five minutes without a failure; a success does not end it. The log has a line when it starts and one when it ends, with the number of attempts refused.

**What this costs.** While somebody is guessing, an administrator who signs in from a program the GDS does not know can be refused too, also with the right password. To avoid that, do one of these beforehand:

- Trust the certificate of the administrator's program: a CertificateAuthorityAdmin adds it to the application trust list (AddCertificate, see "The application trust list"). The frontends keep theirs in `<config>/opengds/pki/own/cert.der`. Every application that pulls the trust list then trusts that certificate too, and so does every device that the GDS pushes the list to (see [push.md](push.md)).
- Register the program as an application and give it a certificate from this GDS.

All counts are kept in memory only: a restart forgets them. There is a table of 64 known clients (registered applications and trusted certificates) and another of 64 unknown certificates, so unknown ones cannot push out a known client's count; in a full table, entries with the fewest failures go first and locked-out ones last.

## Roles and users

The users file grants Roles to fixed users. On top of it, a **SecurityAdmin**
over SignAndEncrypt can change Roles and users at run time with the standard
OPC 10000-18 methods. The changes are stored in the store (schema 6) and
apply at once to every open session.

- **Role mapping rules** (§4.4): AddIdentity, RemoveIdentity, AddApplication,
  RemoveApplication, AddEndpoint, RemoveEndpoint on each Role under
  `Server.ServerCapabilities.RoleSet`. Users-file grants are listed as fixed
  rules and cannot be removed. Applications and Endpoints are include lists:
  once a Role has entries, it is granted only to those clients, or to Sessions
  on a listed Endpoint (see "Endpoints lists").
  The Anonymous, AuthenticatedUser and TrustedApplication Roles cannot be
  changed (§4.3). Anonymous rules are refused on every Role, and
  AuthenticatedUser and TrustedApplication rules on the administrator Roles.
  Role and GroupId criteria answer Bad_NotSupported (no access tokens yet).
- **Users** (§5): AddUser, ModifyUser, RemoveUser and ChangePassword on
  `Server.ServerConfiguration.UserManagement`. Passwords are hashed with the
  same PBKDF2 as the users file. `password_min_length` (default 15, after
  NIST SP 800-63B-4) sets the minimum; the maximum is 256 characters.
  Disabling or removing a user closes its sessions. Users-file users are
  listed but cannot be changed there. MustChangePassword is not supported.
- **Separation of duties**: one identity may not hold SecurityAdmin,
  CertificateAuthorityAdmin and RegistrationAuthorityAdmin at once
  (Bad_RequestNotAllowed). Set `single_admin = true` only on a one-person
  installation.
- Every change raises an audit event (RoleMappingRuleChangedAuditEventType,
  or AuditUpdateMethodEventType for users; passwords are blanked).

### Endpoints lists

A Role with Endpoints entries is granted only to the Sessions whose Endpoint
one of them matches, also for users of the users file. An Access Token carries
the Roles of a Session of the same identity on the same Endpoint.

- **A Session's Endpoint** is the one that its SecureChannel uses (OPC 10000-18
  §4.4.1): the URL the client named in the Hello that opened the channel
  (OPC 10000-6 §7.1.2.3), and the SecurityMode, SecurityPolicy and transport
  profile of the channel's Endpoint. A Session that moves to another
  SecureChannel has the Endpoint of that one.
- **URLs are compared by their parts**: the scheme `opc.tcp`; the host, a name
  without regard to case and one trailing dot, an address by its value; and the
  port, 4840 when there is none. Nothing is resolved: `localhost` and
  `127.0.0.1` are two Endpoints, and a GDS that is reached by several names
  needs an entry for each. The path is not compared.
- A SecurityMode, SecurityPolicy URI or transport profile URI that an entry
  leaves at its default (Invalid, empty) is not compared (§4.4.2).
- AddEndpoint answers Bad_InvalidArgument for a URL that is not
  `opc.tcp://host[:port]`; a final `/` is allowed, a path is not.
- **SecurityAdmin keeps its own Endpoint**: AddEndpoint and RemoveEndpoint on
  that Role answer Bad_RequestNotAllowed when the list would not admit the
  Session that calls (§4.4.9).
- **The URL is what the client says.** Whoever holds a password, or a device
  with its certificate, and reaches the GDS's port can name any URL. A list
  keeps honest clients to the address that is meant for a task; it ties no Role
  to a network and replaces no firewall. SecurityMode and SecurityPolicy are
  facts of the channel and hold.
- `opengdsd` has Sessions on SignAndEncrypt only (see "Clients"), so an entry
  with the mode None or Sign admits nobody there. An entry with a POLICY_URI
  grants its Role only to Sessions on that SecurityPolicy; `gdsadm` and the
  Manager always choose the strongest one the GDS offers, so an entry with
  another policy never matches them.

At start the log names each Role that has a list, with the number of its
entries and of those that are no `opc.tcp://host[:port]`, which match nothing.
**After an update**, entries that a store already holds count: a Role whose
list was granted to nobody is granted again to the Sessions on a listed
Endpoint, without anybody doing anything. Read the start lines, and remove what
should not be there (`gdsadm roles list`, `remove-endpoint`).

**The way back** when SecurityAdmin's list admits nobody who connects (after a
change of `port` or `hostname`, a restore on another host, or with entries made
before an update): connect as an entry says, with its URL. For a host name, add
it as an alias of the GDS in the administrator's hosts file. For an address,
make the GDS reachable at it again for the repair. Set `port` back if it
changed, and add `--suppress-hostname-invalid` if the certificate does not name
that host. Then `gdsadm roles list` and `remove-endpoint`. An entry that names
a SecurityPolicy other than the strongest one cannot be met with `gdsadm`; an
OPC UA client that lets one choose the policy is needed. An entry that names a
transport profile other than that of UA-TCP, the only one `opengdsd` has, is
met by no client. If no entry can admit a Session (none is an
`opc.tcp://host[:port]` with a mode, policy and transport profile that
`opengdsd` offers), nobody has had the Role since the entries were made: only a
restore of a backup made before them leads out (see "Backup and restore").

### What UserExecutable answers

The UserExecutable attribute of a Method is read for the session that asks:
it "indicates if the Method is currently executable taking user access
rights into account" (OPC 10000-3 §5.7.1). It is FALSE when every call by
that session would be refused for its rights:

| Method | TRUE for |
|---|---|
| RegisterApplication | DiscoveryAdmin |
| UpdateApplication, UnregisterApplication | DiscoveryAdmin, and a session with an application certificate from this GDS |
| RevokeCertificate; TrustList AddCertificate, RemoveCertificate, Write, CloseAndUpdate | CertificateAuthorityAdmin |
| Respond and Respond2 of a waiting request, GetCertificateRequest | RegistrationAuthorityAdmin |
| The Role and user methods of OPC 10000-18 | SecurityAdmin over SignAndEncrypt |
| `ServerConfiguration`: ApplyChanges, GetRejectedList and the user certificate list (only with `userPkiDir`) | SecurityAdmin |
| ChangePassword | every session over SignAndEncrypt |
| Every other method of the `Directory`, its trust list, the KeyCredential services and the AuthorizationService | every session |

The last row is for methods where the arguments decide: an application may
call them for itself. A method that an application embedding OpenGDS bound
answers by its Roles and security mode, and the RolePermissions of a Method
node count as they do for a Call. Methods of a plugin's dialogs, alarms and
trust lists are decided for each Object, which the attribute does not name,
so they can read FALSE for a session that may call them.

A Client may not take TRUE as a promise: the arguments, a hook or the node
role (a standby) can still refuse the call. FALSE changes nothing about a
Call: the method answers with its own StatusCode and audits the refusal.

A program that embeds OpenGDS and sets a registration rights hook
(`gds_server_set_registration_rights_hook`, `gds_plugin.h`) gives the
ApplicationAdmin Privilege (OPC 10000-12 §6.2 Table 2). There RegisterApplication,
UpdateApplication and UnregisterApplication answer TRUE to every session, and
the `Directory` Object has the Property `1:RegisterNeedsDiscoveryAdmin`
(NodeId `ns=1;s=Directory.RegisterNeedsDiscoveryAdmin`, a Boolean) with the
value FALSE: UserExecutable of RegisterApplication is not for the
DiscoveryAdmin Role alone. opengdsd sets no hook and has no such Property.

```sh
gdsadm roles list CONNECTION
gdsadm roles add-identity DiscoveryAdmin UserName alice CONNECTION
gdsadm roles remove-identity DiscoveryAdmin UserName alice CONNECTION
gdsadm roles add-app Observer urn:example:hmi CONNECTION
gdsadm roles remove-app Observer urn:example:hmi CONNECTION
gdsadm roles add-endpoint DiscoveryAdmin opc.tcp://gds.example.com:4840 CONNECTION
gdsadm roles remove-endpoint DiscoveryAdmin 1 CONNECTION
```

CONNECTION is the same as for `gdsadm apps register`; `--user` must be a
SecurityAdmin. Identity types: UserName, Thumbprint (SHA-256 of the user
certificate, upper-case hex), X509Subject, Application, AuthenticatedUser,
TrustedApplication.

`add-endpoint ROLE URL [MODE [POLICY_URI]]` takes the mode `any` (the default:
not compared), `None`, `Sign` or `SignAndEncrypt`. `remove-endpoint ROLE
NUMBER` removes the entry that `roles list` shows as `endpoint NUMBER`, and
prints it. The number is the entry's place in the list as it is when the
command runs: when somebody else may be changing the same list, run `gdsadm
roles list` again right before.

## Inspecting a running GDS

```sh
gdsadm apps list --store /var/lib/opengds/opengds.db
gdsadm certs status --store /var/lib/opengds/opengds.db
```

`gdsadm` opens the store read-only and can be used while `opengdsd` runs. `apps list` prints one record per line, tab-separated: the record number, the id's GUID, the type, the ApplicationUri, and the ApplicationId as `apps unregister --id` takes it. `certs status` prints a line for each application's RsaSha256 certificate, and one more for each ECC type the application has a certificate of, ending with a tab and `EccNistP256`, `EccNistP384`, `EccBrainpoolP256r1`, `EccBrainpoolP384r1`, `EccCurve25519` or `EccCurve448`.

### Watching events live

```sh
gdsadm watch --url opc.tcp://gds.example.com:58810 --user admin \
    --password-file admin.pw --trust ca.der --crl ca.crl [--json] [--count N] [--seconds N]
```

`gdsadm watch` subscribes to every event of the Server object over SignAndEncrypt and prints one line per event: audit events (AuditEventType and its subtypes), alarms, and the DialogConditions of certificate requests that wait for approval. Right after it subscribes it calls ConditionRefresh (OPC 10000-9 §5.5.7), so Conditions that were active before the watch started are shown too, marked `(refresh)`. The user's Roles decide which events the GDS sends: approval dialogs reach RegistrationAuthorityAdmin and SecurityAdmin only, for example.

Each text line holds the UTC time, the severity, the EventType, the source and the message, then the Condition state (`[condition NAME enabled active acked retained]`) and, for audit events, `user=` and `status=`. Control characters are printed as `\xNN`. With `--json` each event is one JSON object on its own line (JSON Lines) with the fields `time`, `eventType`, `eventTypeId`, `severity`, `sourceName`, `sourceNode`, `message`, `eventId` (hex), `conditionId`, `conditionName`, `retain`, `enabled`, `active`, `acked`, `clientUserId`, `status` and `refresh`; a field the event does not have is left out. For the answer to a dialog (AuditConditionRespondEventType) the line also has `response=` and `comment=`, and the object `selectedResponse` and `comment`.

`gdsadm watch` runs until SIGINT or SIGTERM, `--count` events or `--seconds` seconds, then exits 0; it exits 1 if it cannot connect or loses the connection. Its results go to standard output; messages, the OPC UA library's among them, go to standard error.

If ConditionRefresh fails, `gdsadm watch` says so on stderr and shows new events only.

## Checking the audit trail

`gdsctl verify-audit` checks the hash chains of the store's audit log and of the signer's issuance journal, and that the certificates in the store and in the journal are the same ones. As root on the GDS host:

```sh
gdsctl verify-audit --store /var/lib/opengds/opengds.db \
    --journal /var/lib/opengds-signer/ca/issuance.journal
```

With several signers for one store, give `--journal` once for each of them.

A certificate in a journal that is not in the store is a finding, "signed, not committed": the signer answered, and the store does not know the certificate. UnregisterApplication also removes certificates from the store, after it has revoked them (OPC 10000-12 §6.5.8). `verify-audit` recognises those by the CA's CRLs: it takes `ca.crl` and `ca.der` from the directory of each journal and from the CA directories below it (`nistP256/`, `nistP384/`, `brainpoolP256r1/`, `brainpoolP384r1/`, `curve25519/`, `curve448/`). A certificate that is on a CRL and no longer in the store is counted as "revoked, record removed" and is no finding. The age of a CRL does not matter for this.

For a journal that was copied without them, give the CRLs with `--crl FILE` (DER, once per file). A CRL counts only when a CA certificate verifies it: the `ca.der` beside a journal, or one given with `--ca-cert FILE`. It has to be a CA certificate that may sign CRLs. `verify-audit` believes these certificates as they are, since nothing ties them to the store: keep a copied journal in a directory that only the administrator can write, or somebody else could put a CRL and a CA certificate of their own beside it and hide a finding. Without any CRL, `verify-audit` says so, and reports removed certificates as "signed, not committed".

Exit code 0: everything verifies. 1: findings. 2: it could not check, for example because a CRL cannot be read or no CA certificate verifies it.

## Backup and restore

`gdsctl backup` writes the store and the CA directory into one encrypted archive. `opengdsd` and the signer can keep running. As root on the GDS host:

```sh
gdsctl backup --store /var/lib/opengds/opengds.db --ca-dir /var/lib/opengds-signer/ca \
    --out /root/opengds.ogdsbak --passphrase-file /root/backup-passphrase
```

The passphrase file holds the backup passphrase on one line. It is not the CA key passphrase. Nobody can open the archive without it.

The archive holds the store and every file of the CA directory (docs/ca.md): the key, certificate and CRL of every issuing CA, the AccessToken key and the issuance journal. The keys in it stay encrypted under the CA key passphrase.

It does not hold:

- **The CA key passphrase.** Keep it in a safe place, because the restored keys are useless without it. A copy of `/etc/opengds/ca-passphrase.cred` does not replace it: that file is encrypted with a key of its own host.
- **`opengds.conf` and the users file.** Keep copies of them.
- **`data_dir/own/`**, the GDS's own certificate and key. A restore does not need them: `opengdsd` gets a new certificate from the restored CA when it starts.

The archive of a GDS that runs without a signer (neither `signer` nor `signer_socket` set, for development only), or once did, cannot be restored. The CA inside `opengdsd` keeps no issuance journal, so `gdsctl restore` finds the certificates from that time in no journal and stops with exit code 1. `gdsctl backup` runs that check on what it has written and warns when certificates are in no journal of the CA directory; the archive is written all the same, with exit code 0.

### Restoring

Stop `opengdsd` and the signer. `gdsctl restore` never replaces anything, so move the old state away first, all of it: SQLite would apply an old `opengds.db-wal` to the restored store, and `opengdsd` would go on using a certificate it finds in `own/` if the restored CA signed it. As root:

```sh
systemctl stop opengds.service opengds-signer.socket     # the signer ends with its connection
mkdir -m 0700 /root/opengds-old
mv /var/lib/opengds/* /var/lib/opengds-signer/ca /root/opengds-old/

gdsctl restore --archive /root/opengds.ogdsbak --passphrase-file /root/backup-passphrase \
    --store /var/lib/opengds/opengds.db --ca-dir /var/lib/opengds-signer/ca

for d in . nistP256 nistP384 brainpoolP256r1 brainpoolP384r1 curve25519 curve448; do
    [ -f /root/opengds-old/ca/$d/ca.crl ] &&             # the newest CRLs, see below
    cp /root/opengds-old/ca/$d/ca.crl /var/lib/opengds-signer/ca/$d/ca.crl
done

chown opengds:opengds /var/lib/opengds/opengds.db
chmod 0640 /var/lib/opengds/opengds.db                   # the signer reads it through the group
chown -R opengds-ca:opengds-ca /var/lib/opengds-signer/ca
systemctl start opengds-signer.socket opengds.service
```

Restored files have mode 0600, directories 0700, and all belong to the user who ran `gdsctl`. The services cannot use them before the `chown`. On a host where the services never ran, make their directories before the restore:

```sh
install -d -m 0750 -o opengds -g opengds /var/lib/opengds
install -d -m 0700 -o opengds-ca -g opengds-ca /var/lib/opengds-signer
```

The CRLs in the archive are as old as the backup. With them, every certificate revoked since then is valid again. That is why the newest CRLs are copied over them before the start. If the old CA directory is lost, take the CRLs from an application that has updated its trust list since the last revocation. `openssl crl -inform DER -in FILE -noout -issuer -crlnumber` shows the CA of a CRL and its number; the highest number is the newest. The signer does not start with a CRL that its CA did not sign.

Before it puts anything in place, `gdsctl restore` authenticates the archive and checks it as `gdsctl verify-audit` does. A certificate that is in no journal stops the restore; if other nodes signed for the same store, give their journals with `--journal FILE`. "signed, not committed" does not stop it: the signer had signed that certificate, but the store did not have it yet when the backup was made. Certificates that were revoked and removed before the backup are found on the CRLs in the archive and in the directories of the `--journal` files, and counted separately. A CRL there that cannot be verified does not stop the restore: it warns, and uses no CRL.

| Exit code | `gdsctl backup` | `gdsctl restore` |
|---|---|---|
| 0 | archive written | restored |
| 1 | | the check failed, nothing restored |
| 2 | error, no archive | error, nothing restored |

- Restore with the OpenGDS version that made the backup, and upgrade afterwards. A store with another schema version is refused with exit code 2.
- A backup or restore that was cut off, by a power failure for example, can leave files: `opengds.ogdsbak.partial` (and `opengds.ogdsbak.store`, not encrypted, if the store was being copied), or `opengds.db.restoring`, `ca.restoring` and a restored `opengds.db` without a CA directory. The next run stops with exit code 2 and names what is in the way. Delete it and run again.
- What happened after the backup is not in it. Applications registered since then have to register again. Certificates issued since then stay valid, but the GDS does not know them and cannot revoke them. Certificates revoked since then stay revoked through the newest CRLs. The store does not know that, and GetCertificateStatus goes by the store: revoke the ones issued before the backup once more.

## Redundancy

Primary/standby clustering is the UASM cluster plugin. It uses `gds_server_set_role()` and `gds_server_set_service_level()` (issue #14). A standalone `opengdsd` reports ServiceLevel 255.
