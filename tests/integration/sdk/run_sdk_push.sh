#!/bin/sh
# gdsadm push now against sdk_server (tests/sdk/sdk_server.c), whose push
# management is open62541's own (OPC 10000-12 §7.7.2 to §7.7.4, §7.10).
#   1. a device that trusts the GDS CA and an "old plant" CA; client O has a
#      certificate of the old CA and reads from it
#   2. the first push, with the device's self-signed certificate pinned
#   3. the old CA is gone from the device, and O with it
#   4. the renewal, and the endpoints that are offered
#   5. the device restarts with the pushed certificate and list
#   6. a Client the device trusts but no administrator: refused, nothing changes
# Usage: run_sdk_push.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6420}
DEV_PORT=${OPENGDS_DEV_PORT:-6421}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
SDKC="$B/tests/sdk/sdk_client"
SDKS="$B/tests/sdk/sdk_server"
URI_ADM=urn:sdk-apps:push:adm
URI_C=urn:sdk-apps:push:c
URI_O=urn:sdk-apps:push:o
URI_DEV=urn:sdk-apps:push:device

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
DPID=""
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    [ -n "$DPID" ] && kill "$DPID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM

fail() {
    echo "SDK PUSH FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -40 "$l"; }; done
    exit 1
}
expect() { grep -q "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }
wait_log() { # wait_log <pid> <log> <what>
    i=0
    until listening "$2"; do
        i=$((i + 1))
        kill -0 "$1" 2>/dev/null || fail "$3 exited during start"
        [ $i -gt 300 ] && fail "$3 did not start in 30 s"
        sleep 0.1
    done
}

printf 'secret\n' > "$W/admin.pw"
printf 'sdk-push-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,CertificateAuthorityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:sdk-apps:push:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS SDK push
approval = auto
CONF
"$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
PID=$!
wait_log "$PID" "$W/gds.log" opengdsd
GDS="opc.tcp://127.0.0.1:$PORT"
DEV="opc.tcp://127.0.0.1:$DEV_PORT"

# gdsadm's certificate, and client C's
for c in "adm $URI_ADM" "c $URI_C"; do
    # shellcheck disable=SC2086 # two words
    set -- $c
    "$SDKC" pull --gds "$GDS" --pki "$W/$1" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --user admin --password-file "$W/admin.pw" --app-uri "$2" --poll-seconds 30 \
        > "$W/pull-$1.log" 2>&1 || { cat "$W/pull-$1.log"; fail "pull of $1"; }
done
ADM_CERT="$W/adm/own/cert.der"
# conn <dir>: the GDS connection of gdsadm with the certificate in dir
conn() {
    echo --gds "$GDS" --cert "$W/$1/own/cert.der" --key "$W/$1/own/private/key.der" \
        --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" --user admin --password-file "$W/admin.pw"
}

# The old plant CA, its CRL, and client O with a certificate of it
mkdir -p "$W/old" "$W/o/own/private" "$W/o/ApplCerts/trusted/certs" "$W/o/ApplCerts/trusted/crl"
cat > "$W/old/ca.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
O = sdk-apps
CN = Old plant CA
[ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ca]
default_ca = old
[old]
database = $W/old/index
default_md = sha256
default_crl_days = 30
CNF
cat > "$W/old/o.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
O = sdk-apps
CN = Client O
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment
extendedKeyUsage = clientAuth
subjectAltName = URI:$URI_O
authorityKeyIdentifier = keyid
CNF
: > "$W/old/index"
{
    openssl req -x509 -config "$W/old/ca.cnf" -newkey rsa:2048 -nodes -days 30 \
        -keyout "$W/old/ca.key" -out "$W/old/ca.pem" &&
    openssl ca -config "$W/old/ca.cnf" -gencrl -keyfile "$W/old/ca.key" -cert "$W/old/ca.pem" \
        -out "$W/old/crl.pem" &&
    openssl x509 -in "$W/old/ca.pem" -outform DER -out "$W/old-ca.der" &&
    openssl crl -in "$W/old/crl.pem" -outform DER -out "$W/old-ca.crl" &&
    openssl req -new -config "$W/old/o.cnf" -newkey rsa:2048 -nodes -keyout "$W/old/o.key" \
        -out "$W/old/o.csr" &&
    openssl x509 -req -in "$W/old/o.csr" -CA "$W/old/ca.pem" -CAkey "$W/old/ca.key" \
        -set_serial 2 -days 30 -sha256 -extfile "$W/old/o.cnf" -extensions ext -outform DER \
        -out "$W/o/own/cert.der" &&
    openssl pkey -in "$W/old/o.key" -outform DER -out "$W/o/own/private/key.der"
} > "$W/openssl.txt" 2>&1 || { cat "$W/openssl.txt"; fail "openssl: the old plant CA"; }

start_device() { # start_device <log>
    "$SDKS" --port "$DEV_PORT" --pki "$W/dev" --uri "$URI_DEV" --trust "$W/ca/ca.der" \
        --crl "$W/ca/ca.crl" --trust "$W/old-ca.der" --crl "$W/old-ca.crl" \
        --admin-cert "$ADM_CERT" > "$W/$1" 2>&1 &
    DPID=$!
    wait_log "$DPID" "$W/$1" sdk_server
}
read_o() { # read_o <log>
    "$SDKC" read --pki "$W/o" --url "$DEV" --app-uri "$URI_O" i=2259 > "$W/$1" 2>&1
}
# The files of the device's certificates, keys and lists
device_files() {
    (cd "$W/dev/ApplCerts" && find own trusted issuer -type f -exec sha256sum {} + 2>/dev/null | sort)
}
# endpoints <log>: Sign and SignAndEncrypt of the three current policies, and
# nothing else
endpoints() {
    "$SDKC" endpoints --url "$DEV" > "$W/$1" 2>&1 || { cat "$W/$1"; fail "endpoints"; }
    want=""
    for p in Aes128_Sha256_RsaOaep Aes256_Sha256_RsaPss Basic256Sha256; do
        for m in Sign SignAndEncrypt; do
            want="$want$m http://opcfoundation.org/UA/SecurityPolicy#$p
"
        done
    done
    got=$(sed -n 's/^sdk_client: endpoint //p' "$W/$1" | LC_ALL=C sort)
    [ "$got" = "$(printf '%s' "$want" | LC_ALL=C sort)" ] || { cat "$W/$1"; fail "other endpoints"; }
}

echo "=============== 1. the device, and client O of the old CA ==============="
start_device device.log
SELF="$W/dev/ApplCerts/own/certs/selfsigned.der"
expect "^sdk_server: trust list seeded" "$W/device.log"
# O trusts the device as it is now, and the GDS CA for what it becomes
cp "$SELF" "$W/ca/ca.der" "$W/o/ApplCerts/trusted/certs/" || fail "cp"
cp "$W/ca/ca.crl" "$W/o/ApplCerts/trusted/crl/" || fail "cp"
read_o read-o1.log || { cat "$W/read-o1.log"; fail "O cannot read while the old CA is trusted"; }
endpoints endpoints1.log

echo "=============== 2. the first push ==============="
# shellcheck disable=SC2046 # conn's words are file names without spaces
"$GDSADM" apps register --uri "$URI_DEV" --name "SDK test server" --type Server \
    --discovery-url "$DEV" --discovery-url "opc.tcp://localhost:$DEV_PORT" $(conn adm) \
    > "$W/register.log" 2>&1 || { cat "$W/register.log"; fail "apps register"; }
# shellcheck disable=SC2046
"$GDSADM" push now "$URI_DEV" --server-cert "$SELF" $(conn adm) > "$W/push1.log" 2>&1 \
    || { cat "$W/push1.log"; fail "first push"; }
expect "trust list updated, certificate updated, ApplyChanges done" "$W/push1.log"
expect "the device presents the issued certificate" "$W/push1.log"

echo "=============== 3. the old CA is gone ==============="
for f in "$W"/dev/ApplCerts/trusted/*/*; do
    cmp -s "$f" "$W/old-ca.der" && fail "the old CA is still trusted"
    cmp -s "$f" "$W/old-ca.crl" && fail "the old CRL is still there"
done
# The device answers OpenSecureChannel with an Error message, so O's read ends
# with "connect: BadSecurityChecksFailed"; the reason is only in the device's log
read_o read-o2.log
rc=$?
[ $rc -eq 1 ] || { cat "$W/read-o2.log"; fail "O still reads: exit $rc"; }
expect "failed the verification in the CertificateGroup with StatusCode BadCertificateChainIncomplete" \
    "$W/device.log"

echo "=============== 4. the renewal ==============="
ls "$W"/dev/ApplCerts/own/certs/*.der | sort > "$W/certs1.txt"
# shellcheck disable=SC2046
"$GDSADM" push now "$URI_DEV" $(conn adm) > "$W/push2.log" 2>&1 \
    || { cat "$W/push2.log"; fail "renewal"; }
expect "the device presents the issued certificate" "$W/push2.log"
ls "$W"/dev/ApplCerts/own/certs/*.der | sort > "$W/certs2.txt"
[ "$(wc -l < "$W/certs2.txt")" -eq 3 ] || { cat "$W/certs2.txt"; fail "not a third certificate"; }
NEW=$(comm -13 "$W/certs1.txt" "$W/certs2.txt")
openssl x509 -inform DER -in "$W/ca/ca.der" -out "$W/ca.pem" || fail "openssl x509 ca"
openssl x509 -inform DER -in "$NEW" -out "$W/new.pem" || fail "openssl x509"
openssl verify -CAfile "$W/ca.pem" "$W/new.pem" > "$W/verify.txt" 2>&1 \
    || { cat "$W/verify.txt"; fail "the GDS's CA does not vouch for the renewed certificate"; }
endpoints endpoints2.log

echo "=============== 5. restart ==============="
kill "$DPID"
wait "$DPID"
rc=$?
DPID=""
[ $rc -eq 0 ] || fail "sdk_server ended with $rc after SIGTERM"
start_device device2.log
grep "^sdk_server: certificate " "$W/device2.log" | grep -qF " $(basename "$NEW")" \
    || { cat "$W/device2.log"; fail "the device did not start with the renewed certificate"; }
grep -q "^sdk_server: trust list seeded" "$W/device2.log" && fail "the list on disk was seeded anew"
endpoints endpoints3.log
# shellcheck disable=SC2046
"$GDSADM" push now "$URI_DEV" $(conn adm) > "$W/push3.log" 2>&1 \
    || { cat "$W/push3.log"; fail "push after the restart"; }
expect "the device presents the issued certificate" "$W/push3.log"

echo "=============== 6. trusted, but no administrator ==============="
device_files > "$W/files1.txt"
# shellcheck disable=SC2046
if "$GDSADM" push now "$URI_DEV" $(conn c) > "$W/push4.log" 2>&1; then
    cat "$W/push4.log"; fail "a push by a Client that is no administrator succeeded"
fi
expect "BadUserAccessDenied" "$W/push4.log"
expect "^sdk_server: push Method refused" "$W/device2.log"
device_files > "$W/files2.txt"
cmp "$W/files1.txt" "$W/files2.txt" || fail "the refused push changed the device's files"

echo "SDK PUSH PASSED"
