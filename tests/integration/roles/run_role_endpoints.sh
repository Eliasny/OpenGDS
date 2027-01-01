#!/bin/sh
# A Role with an Endpoints list is granted to the Sessions on a listed
# Endpoint (OPC 10000-18 §4.4.1), changed with gdsadm. opengdsd is reached as
# localhost and as 127.0.0.1, which are two Endpoints.
#   a. no list: registering works by both
#   b. DiscoveryAdmin lists localhost: by localhost (in any case) only
#   c. the address too; entries are removed by their number
#   d. another SecurityMode admits nobody here; what is no URL is refused
#   e. nobody takes SecurityAdmin from himself with an entry
#   f. started again: the start line, the list holds; removed
# Usage: run_role_endpoints.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6401}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
N="opc.tcp://localhost:$PORT"
A="opc.tcp://127.0.0.1:$PORT"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; true; }
trap cleanup EXIT INT TERM

fail() {
    echo "ROLE ENDPOINTS TEST FAILED: $1"
    for l in "$W"/*.log "$W"/*.txt; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}
expect() { grep -qF -- "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }

start_gds() {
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

cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:roles-test:gds
port = $PORT
hostname = localhost, 127.0.0.1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
CONF
printf 'secret\n' > "$W/admin.pw"
printf 'roles-test-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,SecurityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/client.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = gdsadm roles test
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign
extendedKeyUsage = clientAuth,serverAuth
subjectAltName = URI:urn:opengds:roles-test:gdsadm,DNS:localhost
CNF
openssl req -x509 -config "$W/client.cnf" -newkey rsa:2048 -nodes -sha256 -days 30 \
    -keyout "$W/client.pem" -outform DER -out "$W/client.der" > "$W/openssl.log" 2>&1 \
    || fail "openssl req"
openssl pkey -in "$W/client.pem" -outform DER -out "$W/client.key" || fail "openssl pkey"

# adm <url> <gdsadm words...>; output in adm.txt, exit code of gdsadm
adm() {
    url=$1
    shift
    "$GDSADM" "$@" --gds "$url" --user admin --password-file "$W/admin.pw" \
        --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" --cert "$W/client.der" \
        --key "$W/client.key" > "$W/adm.txt" 2>&1
}
APPS=0
# reg <url>: a new application; true if registered, false if refused for the
# user's rights, the test fails on anything else
reg() {
    APPS=$((APPS + 1))
    if adm "$1" apps register --uri "urn:opengds:roles-test:app$APPS" --name x --type Client; then
        expect "registered " "$W/adm.txt"
        return 0
    fi
    expect "RegisterApplication: BadUserAccessDenied" "$W/adm.txt"
    return 1
}
# add <role> <url> [MODE]: by localhost
add() {
    adm "$N" roles add-endpoint "$@" || fail "add-endpoint $*"
    expect "$1 AddEndpoint: done" "$W/adm.txt"
}
rm_first() { # rm_first <role>
    adm "$N" roles remove-endpoint "$1" 1 || fail "remove-endpoint $1 1"
    expect "endpoint 1: " "$W/adm.txt"
    expect "$1 RemoveEndpoint: done" "$W/adm.txt"
}
refused() { # refused <status> <hint> <role> <url> [MODE]
    status=$1 hint=$2
    shift 2
    adm "$N" roles add-endpoint "$@"
    rc=$?
    [ $rc = 1 ] || fail "add-endpoint $*: exit $rc"
    expect "AddEndpoint: $status" "$W/adm.txt"
    expect "$hint" "$W/adm.txt"
}

start_gds

echo "=============== a. no list ==============="
reg "$N" || fail "register by name without a list"
reg "$A" || fail "register by address without a list"

echo "=============== b. DiscoveryAdmin lists localhost ==============="
add DiscoveryAdmin "$N"
reg "$N" || fail "the Role is not granted on the Endpoint its list names"
reg "opc.tcp://LOCALHOST:$PORT" || fail "another spelling of the listed Endpoint"
reg "$A" && fail "registered on an Endpoint that is not listed"
adm "$N" roles list || fail "roles list"
expect "endpoint 1: $N " "$W/adm.txt"

echo "=============== c. and the address ==============="
add DiscoveryAdmin "$A"
reg "$A" || fail "register by the listed address"
rm_first DiscoveryAdmin
rm_first DiscoveryAdmin
adm "$N" roles remove-endpoint DiscoveryAdmin 1
rc=$?
[ $rc = 1 ] || fail "a third remove-endpoint: exit $rc"
expect "DiscoveryAdmin has no Endpoints entry 1" "$W/adm.txt"

echo "=============== d. another mode; no URL ==============="
add DiscoveryAdmin "$N" Sign
reg "$N" && fail "an entry with mode Sign admits a Session on SignAndEncrypt"
rm_first DiscoveryAdmin
HINT="The URL has to be opc.tcp://HOST[:PORT], without a path"
refused BadInvalidArgument "$HINT" Observer "$N/x"
refused BadInvalidArgument "$HINT" Observer "opc.https://localhost:$PORT"

echo "=============== e. SecurityAdmin keeps its own Endpoint ==============="
HINT="has to keep the Endpoint of this connection"
refused BadRequestNotAllowed "$HINT" SecurityAdmin "$A"
refused BadRequestNotAllowed "$HINT" SecurityAdmin "$N" Sign
add SecurityAdmin "$N"
adm "$N" roles list || fail "roles list by the listed Endpoint"
adm "$A" roles list && fail "roles list on an Endpoint that is not listed"
expect "BadUserAccessDenied" "$W/adm.txt"

echo "=============== f. started again ==============="
stop_gds
start_gds
expect "opengds: Role SecurityAdmin has an Endpoints list (entries: 1, no opc.tcp://host[:port]: 0): it is granted only to Sessions on a listed Endpoint" "$W/gds.log"
adm "$N" roles list || fail "roles list by the listed Endpoint after a restart"
adm "$A" roles list && fail "the list did not hold over a restart"
expect "BadUserAccessDenied" "$W/adm.txt"
rm_first SecurityAdmin
adm "$A" roles list || fail "roles list by the address without a list"
stop_gds
echo "ROLE ENDPOINTS TEST PASSED"
