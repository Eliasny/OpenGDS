#!/bin/sh
# gdsaudit against sdk_server (tests/sdk/sdk_server.c), which lists no
# endpoint without security: every part that reads a server's endpoints.
#   1. discover: FindServers and GetEndpoints
#   2. server profile: --tofu reads the certificate, and a test gets past the
#      snapshot of the target
#   3. client profile, CLI-REG-03: the record's DiscoveryUrl is sdk_server's,
#      which answers with the record's ApplicationUri, so the verdict is Pass
# Usage: run_sdk_auditor.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
DEV_PORT=${OPENGDS_DEV_PORT:-6441}
GDS_PORT=${OPENGDS_PORT:-6442} # the probe server has the next one
AUD="$B/tools/auditor/gdsaudit"
PULL="$B/tools/auditor/pull_test_client"
SDKS="$B/tests/sdk/sdk_server"
DEV="opc.tcp://127.0.0.1:$DEV_PORT"
# the URI pull_test_client registers under
URI=urn:opengds:test:pullclient

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
DPID=""
cleanup() {
    [ -n "$DPID" ] && kill "$DPID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "SDK AUDITOR FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -40 "$l"; }; done
    exit 1
}

"$AUD" server --work "$W/aud" --init-only > "$W/init.log" 2>&1 || fail "server --init-only"
"$SDKS" --port "$DEV_PORT" --pki "$W/dev" --uri "$URI" --trust "$W/aud/own/cert.der" \
    --trust "$W/aud/admin/own/cert.der" --admin-cert "$W/aud/admin/own/cert.der" \
    > "$W/device.log" 2>&1 &
DPID=$!
i=0
until listening "$W/device.log"; do
    i=$((i + 1))
    kill -0 "$DPID" 2>/dev/null || fail "sdk_server exited during start"
    [ $i -gt 300 ] && fail "sdk_server did not start in 30 s"
    sleep 0.1
done

echo "=============== 1. discover ==============="
"$AUD" discover --url "$DEV" > "$W/discover.log" 2>&1 || fail "discover"
grep -q "^server	$URI	" "$W/discover.log" || fail "no server record"
grep -q "^endpoint	$DEV	http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256	signandencrypt	" \
    "$W/discover.log" || fail "no Basic256Sha256 SignAndEncrypt endpoint"
grep -q "^error	" "$W/discover.log" && fail "an error record"

echo "=============== 2. server profile ==============="
# SRV-CAP-09 counts as a test that changes the target
"$AUD" server --url "$DEV" --tofu --work "$W/aud" --allow-changes --only SRV-CAP-09 \
    > "$W/server.log" 2>&1
rc=$?
grep -q "snapshot: " "$W/server.log" || fail "no snapshot (exit $rc)"
grep -q "snapshot failed\|setup: snapshot" "$W/server.log" && fail "the snapshot failed"

echo "=============== 3. client profile, CLI-REG-03 ==============="
# Not --from-env: pull_test_client would serve the DiscoveryUrl itself
cat > "$W/client.sh" <<CLIENT
#!/bin/sh
exec "$PULL" --gds "\$GDSAUDIT_GDS_URL" --pki "\$GDSAUDIT_CLIENT_DIR" \\
    --trust "\$GDSAUDIT_GDS_CA" --crl "\$GDSAUDIT_GDS_CRL" --user "\$GDSAUDIT_GDS_USER" \\
    --password-file "\$GDSAUDIT_GDS_PASSWORD_FILE" --discovery-url "$DEV"
CLIENT
chmod 700 "$W/client.sh"
echo "CLI-REG-03,pass" > "$W/expect.csv"
"$AUD" client --listen "$GDS_PORT" --work "$W/client" --cycle-timeout 60 --only CLI-REG-03 \
    --expect "$W/expect.csv" -- "$W/client.sh" > "$W/client.log" 2>&1
rc=$?
[ $rc -eq 0 ] || fail "CLI-REG-03 is not Pass (exit $rc)"

echo "SDK AUDITOR PASSED"
