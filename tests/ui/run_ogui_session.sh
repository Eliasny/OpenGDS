#!/bin/sh
# The frontends' session (src/ui/ogui_session.c) against opengdsd: see
# test_ogui_session.c for the steps. sdk_client (tests/sdk) asks for a
# certificate first (approval = manual), so a request waits; the test approves
# it through the session, and sdk_client must then finish. sdk_server
# (tests/sdk) is a second server, one without an endpoint without security.
# Usage: run_ogui_session.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-4858}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
SDKC="$B/tests/sdk/sdk_client"
TEST="$B/tests/ui/test_ogui_session"
SDKS="$B/tests/sdk/sdk_server"
SDK_PORT=${OPENGDS_SDK_PORT:-6440}
SDK_URL="opc.tcp://127.0.0.1:$SDK_PORT"
URL="opc.tcp://127.0.0.1:$PORT"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
PC=""
SPID=""
cleanup() {
    [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    [ -n "$PC" ] && kill "$PC" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "UI SESSION TEST FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}

printf 'secret-for-the-ui-session\n' > "$W/admin.pw"
printf 'ui-session-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "registrar DiscoveryAdmin,CertificateAuthorityAdmin $CRED" > "$W/users"
echo "approver RegistrationAuthorityAdmin $CRED" >> "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:ui-session:gds
application_name = OpenGDS ui session
port = $PORT
hostname = 127.0.0.1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
approval = manual
CONF

"$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
PID=$!
i=0
until listening "$W/gds.log"; do
    i=$((i + 1))
    kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
    [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
    sleep 0.1
done

"$SDKS" --port "$SDK_PORT" --pki "$W/sdk" > "$W/sdk.log" 2>&1 &
SPID=$!
i=0
until listening "$W/sdk.log"; do
    i=$((i + 1))
    kill -0 "$SPID" 2>/dev/null || fail "sdk_server exited during start"
    [ $i -gt 300 ] && fail "sdk_server did not start in 30 s"
    sleep 0.1
done

# a request that waits for approval before the session subscribes
"$SDKC" pull --gds "$URL" --pki "$W/pki" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user registrar --password-file "$W/admin.pw" --app-uri "urn:opengds:ui-session:device" \
    --poll-seconds 90 > "$W/pull.log" 2>&1 &
PC=$!
i=0
until "$GDSADM" approvals list --store "$W/data/opengds.db" 2>/dev/null | grep -q "urn:opengds:ui-session:device"; do
    i=$((i + 1))
    kill -0 "$PC" 2>/dev/null || fail "the pull client exited before its request waited"
    [ $i -gt 300 ] && fail "no request waits after 30 s"
    sleep 0.1
done

XDG_CONFIG_HOME="$W/config" "$TEST" "$URL" "$W/ca/ca.der" "$W/ca/ca.crl" "$W/admin.pw" \
    "$SDK_URL" "$W/sdk/ApplCerts/own/certs/selfsigned.der" > "$W/test.log" 2>&1
RC=$?
cat "$W/test.log"
[ $RC = 0 ] || fail "test_ogui_session"
wait "$PC" || fail "the pull client did not finish after the approval"
PC=""
grep -q "sdk_client: PULL COMPLETE" "$W/pull.log" || fail "pull workflow"
# the approval was audited with the session's user and comment
"$GDSADM" approvals list --store "$W/data/opengds.db" | grep -q "urn:opengds:ui-session:device" \
    && fail "the request still waits"
kill -TERM "$PID"
wait "$PID" || fail "opengdsd did not exit cleanly"
PID=""
echo "UI SESSION TEST PASSED"
