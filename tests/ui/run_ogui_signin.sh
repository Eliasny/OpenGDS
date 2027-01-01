#!/bin/sh
# The frontends' sign-in dialog against opengdsd: see test_ogui_signin.c for
# the steps. The test stops the server for a moment with SIGSTOP.
# Usage: run_ogui_signin.sh <build-dir> <work-dir> [close|renew]
# "close": the steps about windows and sign-ins that go before their answers
# "renew": the trusted server gets a new certificate, then a server of another
#          CA takes its place at the address
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PART=${3:-}
PORT=${OPENGDS_PORT:-5902}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
TEST="$B/tests/ui/test_ogui_signin"
URL="opc.tcp://127.0.0.1:$PORT"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
PID2=""
cleanup() {
    # a stopped server takes no SIGTERM
    [ -n "$PID" ] && { kill -CONT "$PID" 2>/dev/null; kill "$PID" 2>/dev/null; }
    [ -n "$PID2" ] && kill "$PID2" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "UI SIGNIN TEST FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}

printf 'secret-for-the-ui-signin\n' > "$W/admin.pw"
printf 'ui-signin-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,CertificateAuthorityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:ui-signin:gds
application_name = OpenGDS ui signin
port = $PORT
hostname = 127.0.0.1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
CONF

# start_gds <conf> <log>: the server under test, as PID
start_gds() {
    "$GDSD" --config "$1" > "$2" 2>&1 &
    PID=$!
    i=0
    until listening "$2"; do
        i=$((i + 1))
        kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
        [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
        sleep 0.1
    done
}
stop_gds() {
    kill -TERM "$PID"
    wait "$PID" || fail "opengdsd did not exit cleanly"
    PID=""
}

start_gds "$W/opengds.conf" "$W/gds.log"

# a second server on the port an address without one means, 4840
if [ -z "$PART" ]; then
    sed -e 's/^port = .*/port = 4840/' -e "s|^data_dir = .*|data_dir = $W/data2|" \
        -e "s|^ca_dir = .*|ca_dir = $W/ca2|" "$W/opengds.conf" > "$W/second.conf"
    "$GDSD" --config "$W/second.conf" > "$W/second.log" 2>&1 &
    PID2=$!
    i=0
    until listening "$W/second.log"; do
        i=$((i + 1))
        kill -0 "$PID2" 2>/dev/null || fail "the second opengdsd exited during start"
        [ $i -gt 300 ] && fail "the second opengdsd did not start in 30 s"
        sleep 0.1
    done
fi

# run_test <log> [part]
run_test() {
    log=$1
    shift
    XDG_CONFIG_HOME="$W/config" "$TEST" "$URL" "$W/ca/ca.der" "$W/ca/ca.crl" "$W/admin.pw" \
        "$PID" "$@" > "$log" 2>&1
    rc=$?
    cat "$log"
    [ $rc = 0 ] || fail "test_ogui_signin $*"
}

if [ "$PART" = renew ]; then
    run_test "$W/test.log" trust
    stop_gds
    # a certificate that does not name every host of the configuration is
    # renewed at the start: same CA, same ApplicationUri
    sed -e 's/^hostname = .*/hostname = 127.0.0.1, localhost/' "$W/opengds.conf" \
        > "$W/renewed.conf"
    cp "$W/data/own/cert.der" "$W/first.der"
    start_gds "$W/renewed.conf" "$W/renewed.log"
    cmp -s "$W/first.der" "$W/data/own/cert.der" && fail "the certificate was not renewed"
    run_test "$W/test-renewed.log" renewed
    stop_gds
    sed -e "s|^data_dir = .*|data_dir = $W/data3|" -e "s|^ca_dir = .*|ca_dir = $W/ca3|" \
        "$W/opengds.conf" > "$W/other.conf"
    start_gds "$W/other.conf" "$W/other.log"
    run_test "$W/test-other.log" other-ca
else
    run_test "$W/test.log" ${PART:+"$PART"}
fi
stop_gds
if [ -n "$PID2" ]; then
    kill -TERM "$PID2"
    wait "$PID2" || fail "the second opengdsd did not exit cleanly"
    PID2=""
fi
echo "UI SIGNIN TEST PASSED"
