#!/bin/sh
# gdsadm checks that the GDS certificate names the host of the URL it dials
# (OPC 10000-4 §6.1.3 Table 100, "Host Name"), and opengdsd's own certificate
# names every host of `hostname` (§5.5.1).
#   1. opengdsd with `hostname = localhost`: watch, approvals approve and
#      roles list by address are refused, say what the certificate names and
#      what to do
#   2. the same three with --suppress-hostname-invalid: they connect, and each
#      says that the check was suppressed
#   3. --gds-uri: the GDS's own passes, another one does not
#   4. started again with `hostname = localhost, 127.0.0.1` on the same data
#      directory: a new certificate, the address is accepted, and the GDS's
#      own record has the DiscoveryUrls of the new list
#   5. started once more: the certificate stays
# Usage: run_gdsadm_host.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-4930}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
URI="urn:opengds:host-test:gds"
BYNAME="opc.tcp://localhost:$PORT"
BYADDR="opc.tcp://127.0.0.1:$PORT"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; true; }
trap cleanup EXIT INT TERM

fail() {
    echo "GDSADM HOST TEST FAILED: $1"
    for l in "$W"/*.log "$W"/*.txt; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}
expect() { grep -q -- "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }

start_gds() { # start_gds <hostname>
    cat > "$W/opengds.conf" <<CONF
application_uri = $URI
port = $PORT
hostname = $1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
CONF
    : > "$W/gds.log"
    "$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
    PID=$!
    i=0
    until listening "$W/gds.log"; do
        i=$((i + 1))
        kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
        [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
        sleep 0.1
    done
}
stop_gds() {
    kill -TERM "$PID"
    wait "$PID" || fail "opengdsd did not exit cleanly on SIGTERM"
    PID=""
}

printf 'secret\n' > "$W/admin.pw"
printf 'host-test-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,CertificateAuthorityAdmin,RegistrationAuthorityAdmin,SecurityAdmin $CRED" \
    > "$W/users"
chmod 600 "$W/users"
cat > "$W/client.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = gdsadm host test
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign
extendedKeyUsage = clientAuth,serverAuth
subjectAltName = URI:urn:opengds:host-test:gdsadm,DNS:localhost
CNF
openssl req -x509 -config "$W/client.cnf" -newkey rsa:2048 -nodes -sha256 -days 30 \
    -keyout "$W/client.pem" -outform DER -out "$W/client.der" > "$W/openssl.log" 2>&1 \
    || fail "openssl req"
openssl pkey -in "$W/client.pem" -outform DER -out "$W/client.key" || fail "openssl pkey"

# the three kinds of connection: run <name> <url> [options]; exit code of gdsadm
ADM="--password-file $W/admin.pw --trust $W/ca/ca.der --crl $W/ca/ca.crl --user admin"
watch() { url=$1; shift; "$GDSADM" watch --url "$url" $ADM --seconds 1 "$@" > "$W/watch.txt" 2>&1; }
approve() {
    url=$1; shift
    "$GDSADM" approvals approve --url "$url" $ADM "$@" 00000000-0000-0000-0000-000000000001 \
        > "$W/approve.txt" 2>&1
}
roles() {
    url=$1; shift
    "$GDSADM" roles list --gds "$url" $ADM --cert "$W/client.der" --key "$W/client.key" "$@" \
        > "$W/roles.txt" 2>&1
}
refused() { # refused <file>
    expect "BadCertificateHostNameInvalid" "$1"
    expect "does not name the host of $BYADDR (it names: localhost)" "$1"
    expect "--suppress-hostname-invalid" "$1"
}

# the GDS's own record has these DiscoveryUrls and no others: apps import asks
# with FindApplications and says where the record differs
record_has() { # record_has <result> <json list of URLs>
    cat > "$W/record.json" <<JSON
{"Applications": [{"ApplicationUri": "$URI", "ApplicationType": 3,
  "ApplicationNames": [{"Text": "OpenGDS"}], "DiscoveryUrls": [$2],
  "ServerCapabilities": ["GDS"]}]}
JSON
    "$GDSADM" apps import "$W/record.json" --gds "$BYNAME" $ADM --cert "$W/client.der" \
        --key "$W/client.key" > "$W/record.txt" 2>&1
    expect "$URI	$1" "$W/record.txt"
}

echo "=============== 1. by an address the certificate lacks ==============="
start_gds localhost
watch "$BYNAME" || fail "watch by name"
roles "$BYNAME" || fail "roles list by name"
expect "SecurityAdmin" "$W/roles.txt"
watch "$BYADDR" && fail "watch connected"
refused "$W/watch.txt"
approve "$BYADDR" && fail "approve succeeded"
refused "$W/approve.txt"
roles "$BYADDR" && fail "roles list succeeded"
refused "$W/roles.txt"

echo "=============== 2. --suppress-hostname-invalid ==============="
watch "$BYADDR" --suppress-hostname-invalid || fail "watch with the check suppressed"
expect "warning: the certificate of the GDS does not name the host" "$W/watch.txt"
expect "let pass because of --suppress-hostname-invalid" "$W/watch.txt"
# there is no such request: the answer comes from the GDS, so it was reached
approve "$BYADDR" --suppress-hostname-invalid
expect "let pass because of --suppress-hostname-invalid" "$W/approve.txt"
grep -q "BadCertificate" "$W/approve.txt" && fail "approve did not reach the GDS"
roles "$BYADDR" --suppress-hostname-invalid || fail "roles list with the check suppressed"
expect "let pass because of --suppress-hostname-invalid" "$W/roles.txt"

echo "=============== 3. --gds-uri ==============="
watch "$BYNAME" --gds-uri "$URI" || fail "watch with the GDS's ApplicationUri"
roles "$BYNAME" --gds-uri "$URI" || fail "roles list with the GDS's ApplicationUri"
approve "$BYNAME" --gds-uri "$URI"
grep -q "BadServerUriInvalid\|BadCertificate" "$W/approve.txt" && fail "approve: own URI refused"
for c in watch approve roles; do
    "$c" "$BYNAME" --gds-uri urn:opengds:host-test:another && fail "$c with another URI succeeded"
    expect "BadServerUriInvalid" "$W/$c.txt"
done
stop_gds

echo "=============== 4. started again with both names ==============="
cp "$W/data/own/cert.der" "$W/first.der"
start_gds "localhost, 127.0.0.1"
cmp -s "$W/first.der" "$W/data/own/cert.der" && fail "no new certificate"
watch "$BYADDR" || fail "watch by the address the certificate now names"
grep -q "does not name" "$W/watch.txt" && fail "a warning for a named address"
watch "$BYNAME" || fail "watch by name"
roles "$BYADDR" || fail "roles list by the address"
record_has "exists$" "\"$BYNAME\", \"$BYADDR\""
record_has "differs	DiscoveryUrls$" "\"$BYNAME\""
stop_gds

echo "=============== 5. and once more: the certificate stays ==============="
cp "$W/data/own/cert.der" "$W/second.der"
start_gds "localhost, 127.0.0.1"
cmp "$W/second.der" "$W/data/own/cert.der" || fail "a new certificate for nothing"
stop_gds
echo "GDSADM HOST TEST PASSED"
