# Test peers on the SDK alone

`sdk_server` and `sdk_client` are a Server and a Client written as a device or client maker would write them: on the public API of open62541 (and, in the client, OpenSSL). The other test programs of OpenGDS share code with the GDS, so a shared assumption passes their tests; these two share none, and none with each other.

**The rule: no OpenGDS code inside.** Each program is one C file, links `open62541::open62541` and nothing else, is compiled with no options but the project's warnings and sanitizers, and includes only the SDK, OpenSSL and the C and POSIX headers that `check_rule.sh` lists. The test `sdk_apps_rule` fails otherwise.

They are test peers, no product. The OPC Foundation's Compliance Test Tool was not run against them. They are built on Linux only.

## sdk_server

```
sdk_server --port N --pki DIR [--uri URI] [--trust FILE]... [--crl FILE]...
           [--admin-cert FILE]... [--user NAME:PASSWORD]... [--register URL]
```

An OPC UA server on 127.0.0.1 that takes its certificate and trust list through the library's own push management (ServerConfiguration, OPC 10000-12 §7.10).

- It starts with the newest pair in `DIR/ApplCerts/own`, or makes a self-signed one (`certs/selfsigned.der`, `private/selfsigned.key`).
- `--trust` and `--crl` (DER, at most 8 each) fill the trust list only while DIR holds no trusted certificate, so a restart never undoes a push.
- `--register` registers it with a discovery server at start and every ten minutes, and needs a trust list.
- Nodes in namespace 1, read-only: `s=Device` with `Device.Name`, `.Answer` (42), `.Temperature`, `.Running`, `.Counter` and the Method `Device.Hello(Name)`.

What it does that the SDK's example server does not:

- Node management is off for every session.
- The push Methods are only for a Client with an administrator's certificate (`--admin-cert`) over SignAndEncrypt, by Object and by Method (§7.4).
- No session without security: SecurityPolicy None is open for the discovery services only.
- The deprecated policies (Basic128Rsa15, Basic256) are neither offered in an endpoint nor loaded.

It leaves out what the library has no public call for: a setup state, KeyCredentials, CancelChanges.

The library's certificate stores take a trust list of at most 65535 bytes unless told otherwise, and neither program tells them otherwise.

## sdk_client

```
sdk_client pull --gds URL --pki DIR --trust FILE... [--crl FILE]... [--user NAME --password-file FILE]
                [--app-uri URI] [--app-name NAME] [--poll-seconds N] [--renew] [--key-from-gds]
sdk_client read --pki DIR --url URL [--app-uri URI] [--user NAME --password-file FILE] NODEID...
sdk_client call --pki DIR --url URL [--app-uri URI] [--user NAME --password-file FILE] TEXT
sdk_client endpoints --url URL
```

`pull` is one cycle of the pull model (§7.6): register, request a certificate, fetch it and the trust list. The first run needs `--user`; later runs use the certificate. Exit code 3: the request waits for approval, and the next run asks again. `read` and `call` trust a server only by the list in DIR. `endpoints` prints the security mode and policy of each endpoint.

With `SDK_CLIENT_TEST_STOP_AFTER_FINISH=1` in the environment, a test switch, `pull` exits 1 right after FinishRequest answered Good and stores nothing of the answer. A client that has only its self-signed certificate asks for one at every run, whatever GetCertificateStatus says.

It does not check the server certificate's ApplicationUri or host name (the 1.5 library does not, [gap 5](../../docs/upstream/05-client-server-applicationuri.md)), and it has no schedule of its own.

Files in DIR:

| File | What |
|---|---|
| `own/cert.der`, `own/private/key.der` | its certificate and key |
| `ApplCerts/` | the library's file store, with the trust list from the GDS |
| `gds/request` | a request that waits: its RequestId, which key it was for, the certificate that made it |
| `gds/trustlist.time` | LastUpdateTime of the installed trust list |
| `gds/lock` | one run at a time |

## By hand against a local opengdsd

`opengdsd` runs with `approval = auto`, on port 4840, and `admin` is DiscoveryAdmin and CertificateAuthorityAdmin; `admin.pw` holds the password. `ca_dir` and `data_dir` are `ca` and `data`. B is the build directory.

```sh
GDS=opc.tcp://127.0.0.1:4840
DEV=opc.tcp://127.0.0.1:4841
for c in adm c; do
    $B/tests/sdk/sdk_client pull --gds $GDS --pki $c --trust ca/ca.der --crl ca/ca.crl \
        --app-uri urn:example:$c --user admin --password-file admin.pw
done
$B/tests/sdk/sdk_server --port 4841 --pki dev --uri urn:example:device \
    --trust ca/ca.der --crl ca/ca.crl --admin-cert adm/own/cert.der \
    --admin-cert data/own/cert.der --user operator:operator &

# record the device and give it its first certificate
CONN="--gds $GDS --cert adm/own/cert.der --key adm/own/private/key.der \
--trust ca/ca.der --crl ca/ca.crl --user admin --password-file admin.pw"
$B/src/daemon/gdsadm apps register --uri urn:example:device --name "SDK test server" \
    --type Server --discovery-url $DEV --discovery-url opc.tcp://localhost:4841 $CONN
$B/src/daemon/gdsadm push now urn:example:device \
    --server-cert dev/ApplCerts/own/certs/selfsigned.der $CONN

# read and call
$B/tests/sdk/sdk_client read --pki c --url $DEV --app-uri urn:example:c \
    "ns=1;s=Device.Answer" "ns=1;s=Device.Name" "ns=1;s=Device.Running"
$B/tests/sdk/sdk_client call --pki c --url $DEV --app-uri urn:example:c World
```

The tests that run them are in `tests/integration/sdk`. Other tests use them where they need an ordinary peer:

- `sdk_client pull` is the pulling application in `integration_pull_vs_opengdsd`, `integration_mdns_watch`, `integration_ui_session`, `integration_ui_manager` (but for one renewal with `pull_test_client --break renew-always`) and `integration_ui_pages`.
- `sdk_server` is the server without an endpoint without security in `integration_ui_session`.
