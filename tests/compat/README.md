# Compatibility checks with other clients

opengdsd sends its CA certificate after its own in the OpenSecureChannel answer (OPC 10000-6 §6.7.2.3). These checks show that clients of other libraries still sign in. Nothing here is part of the build or of the tests; they are run by hand against a running `opengdsd`, which needs:

- a user with a password (docs/opengdsd.md, "First start");
- `hostname` in `opengds.conf` naming the host of the URL the client uses;
- `ca_dir/ca.der` and `ca_dir/ca.crl`, given to the client.

## Client certificate

The open62541 and Python clients use a self-signed one:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=compat-client \
    -addext 'subjectAltName=URI:urn:opengds:compat:client,DNS:localhost' \
    -addext 'keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment' \
    -addext 'extendedKeyUsage=clientAuth' \
    -keyout key.pem -outform DER -out cert.der
openssl pkey -in key.pem -outform DER -out key.der
```

## open62541 1.3 and 1.4

Once for `TAG=v1.3.24` and once for `TAG=v1.4.23`, with `REPO` set to the OpenGDS source folder:

```sh
git clone --depth 1 --branch $TAG https://github.com/open62541/open62541 o62-$TAG
cmake -S o62-$TAG -B b-$TAG -DCMAKE_BUILD_TYPE=Release -DUA_ENABLE_ENCRYPTION=OPENSSL \
    -DCMAKE_INSTALL_PREFIX=$PWD/p-$TAG
cmake --build b-$TAG -j3 && cmake --install b-$TAG
cc -std=c11 -o old_client-$TAG $REPO/tests/compat/old_client.c -Ip-$TAG/include \
    p-$TAG/lib/libopen62541.a -lssl -lcrypto
./old_client-$TAG opc.tcp://HOST:PORT cert.der key.der ca.der ca.crl \
    urn:opengds:compat:client USER PASSWORD_FILE
```

It prints `connected`, or the name of the status.

## Python (asyncua)

```sh
python3 -m venv venv && venv/bin/pip install asyncua
venv/bin/python $REPO/tests/compat/asyncua_client.py opc.tcp://HOST:PORT cert.der key.der \
    ca.der ca.crl urn:opengds:compat:client USER PASSWORD_FILE
```

It prints `connected`, or the error. The head of the script says what it checks of the server's certificate. Record the version (`venv/bin/pip show asyncua`) with the result. The validator of asyncua 3.0.1 refuses every server whose ApplicationType is DiscoveryServer, which a GDS is; the script tells it Server for such a one, and prints a note on stderr.

## OPC Foundation .NET reference client

The client is `tools/auditor/reference/dotnet_pull_client`, built inside a checkout of UA-.NETStandard (the version in docs/auditor/client-profile.md) with a .NET SDK that builds it, as `tools/auditor/reference/run_dotnet_client.sh` does. `SDK` is the checkout:

```sh
rm -rf $SDK/Applications/AuditorPullClient
cp -r $REPO/tools/auditor/reference/dotnet_pull_client $SDK/Applications/AuditorPullClient
NBGV_GitEngine=Disabled CustomTestTarget=net8.0 dotnet publish \
    $SDK/Applications/AuditorPullClient/AuditorPullClient.csproj -c Release -f net8.0 -o $PWD/client
```

One run, with a new empty folder for each, and `GDSAUDIT_ACTION` unset:

```sh
GDSAUDIT_CLIENT_DIR=$(mktemp -d) GDSAUDIT_GDS_URL=opc.tcp://HOST:PORT \
GDSAUDIT_GDS_USER=USER GDSAUDIT_GDS_PASSWORD_FILE=PASSWORD_FILE \
GDSAUDIT_GDS_CA=$PWD/ca.der GDSAUDIT_GDS_CRL=$PWD/ca.crl dotnet client/AuditorPullClient.dll
```

It has connected when it prints `connected to <url> (`.

The same client with the GDS's certificate trusted and no CA: take a new folder as `DIR`, write `1` into `DIR/bootstrapped`, copy the certificate to `DIR/pki/trusted/certs/gds-own.der`, and run it with `GDSAUDIT_CLIENT_DIR=DIR` and without `GDSAUDIT_GDS_CA` and `GDSAUDIT_GDS_CRL`.

## Results

See docs/opengdsd.md, Clients.
