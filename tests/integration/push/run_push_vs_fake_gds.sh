#!/bin/sh
# gdsadm with a GDS that is not opengdsd: the Auditor's fake GDS. gdsadm finds
# the record that is there with FindApplications (OPC 10000-12 §6.4 Table 3);
# the Bad_EntryExists of RegisterApplication (§6.5.6) is tested by
# unit_register_new.
#   1. gdsadm gets its certificate from that GDS (pull_test_client)
#   2. gdsadm apps import twice: the second run finds every record registered
#      already and succeeds; then with another name for one of them, which is
#      reported as different
#   3. gdsadm push setup of a device that the GDS has another record of: the
#      record is used, and each field that differs from what the device says
#      about itself is printed (§6.4 Table 3), long values cut and control
#      characters escaped
# gdsaudit starts the fake GDS and runs this script again as its trigger hook
# (docs/auditor/client-profile.md), with --hook and the GDS in the environment.
# Usage: run_push_vs_fake_gds.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
HOOK=no
[ "${1:-}" = --hook ] && { HOOK=yes; shift; }
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-4876} # gdsaudit's probe server has PORT+1
DEV_PORT=$((PORT + 2))
AUDIT="$B/tools/auditor/gdsaudit"
GDSADM="$B/src/daemon/gdsadm"
PULL="$B/tools/auditor/pull_test_client"
DEV="$B/tools/auditor/push_test_server"
DEV_URI="urn:opengds:test:pushserver"

if [ $HOOK = no ]; then
    SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
    rm -rf "$W"
    mkdir -p "$W"
    chmod 700 "$W"
    W=$(cd "$W" && pwd)
    # CLI-REG-01 takes one cycle, so the hook runs once; the verdict is not used
    "$AUDIT" client --listen "$PORT" --work "$W/fake" --cycle-timeout 240 --only CLI-REG-01 \
        -- /bin/sh "$SELF" --hook "$B" "$W" > "$W/gdsaudit.txt" 2>&1
    cat "$W/fake/trigger.log"
    [ -f "$W/passed" ] && exit 0
    echo "GDSADM WITH THE FAKE GDS FAILED"
    cat "$W/gdsaudit.txt"
    exit 1
fi

DPID=""
cleanup() { [ -n "$DPID" ] && kill "$DPID" 2>/dev/null; true; }
trap cleanup EXIT INT TERM
fail() {
    echo "FAILED: $1"
    [ -f "$W/device.log" ] && { echo "--- tail of $W/device.log"; tail -40 "$W/device.log"; }
    exit 1
}
expect() { grep -q "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }

echo "=============== 1. gdsadm's certificate from the fake GDS ==============="
GDS="--gds $GDSAUDIT_GDS_URL --trust $GDSAUDIT_GDS_CA --crl $GDSAUDIT_GDS_CRL \
--user $GDSAUDIT_GDS_USER --password-file $GDSAUDIT_GDS_PASSWORD_FILE"
# shellcheck disable=SC2086 # GDS and CONN are words without spaces
"$PULL" $GDS --pki "$W/pki-adm" --app-uri urn:opengds:fake-gds-test:gdsadm > "$W/adm-cert.txt" 2>&1 \
    || { cat "$W/adm-cert.txt"; fail "gdsadm certificate"; }
CONN="$GDS --cert $W/pki-adm/own/cert.der --key $W/pki-adm/own/private/key.der"

echo "=============== 2. gdsadm apps import, twice ==============="
cat > "$W/import.csv" <<'CSV'
ApplicationUri,ApplicationName,ApplicationType,DiscoveryUrls,ServerCapabilities
urn:opengds:test:import:press,Press,Server,opc.tcp://press.invalid:4840,DA
urn:opengds:test:import:hmi,HMI,Client,,
CSV
# shellcheck disable=SC2086
"$GDSADM" apps import "$W/import.csv" $CONN > "$W/import1.txt" 2>&1 \
    || { cat "$W/import1.txt"; fail "apps import"; }
expect "2 registered, 0 already registered, 0 failed" "$W/import1.txt"
# shellcheck disable=SC2086
"$GDSADM" apps import "$W/import.csv" $CONN > "$W/import2.txt" 2>&1 \
    || { cat "$W/import2.txt"; fail "the same import again"; }
cat "$W/import2.txt"
expect "0 registered, 2 already registered, 0 failed" "$W/import2.txt"
sed 's/,Press,/,Other press,/' "$W/import.csv" > "$W/renamed.csv"
# shellcheck disable=SC2086
"$GDSADM" apps import "$W/renamed.csv" $CONN > "$W/import3.txt" 2>&1 \
    && { cat "$W/import3.txt"; fail "an import with a record that differs succeeded"; }
cat "$W/import3.txt"
expect "^2	urn:opengds:test:import:press	differs	ApplicationNames$" "$W/import3.txt"
expect "0 registered, 1 already registered, 0 failed, 1 different" "$W/import3.txt"
# a record that is there is not registered again
# shellcheck disable=SC2086
"$GDSADM" apps register --uri urn:opengds:test:import:hmi --name HMI --type Client $CONN \
    > "$W/register1.txt" 2>&1 && { cat "$W/register1.txt"; fail "a second registration succeeded"; }
expect "RegisterApplication: BadEntryExists" "$W/register1.txt"

echo "=============== 3. gdsadm push setup, with a record that differs ==============="
printf 'secret\n' > "$W/setup.pw"
chmod 600 "$W/setup.pw"
# Room for one Session: setup closes each Session before it opens the next,
# also after ApplyChanges closed the SecureChannel (12 §7.10.9)
"$DEV" --port "$DEV_PORT" --pki "$W/pki-dev" --setup --admin setup:secret --max-sessions 1 \
    > "$W/device.log" 2>&1 &
DPID=$!
i=0
until listening "$W/device.log"; do
    i=$((i + 1))
    kill -0 "$DPID" 2>/dev/null || fail "push_test_server exited during start"
    [ $i -gt 300 ] && fail "push_test_server did not start in 30 s"
    sleep 0.1
done
DEV_CERT=$(ls "$W"/pki-dev/ApplCerts/own/certs/selfsigned*.der 2>/dev/null | head -1)
[ -n "$DEV_CERT" ] || fail "device has no self-signed certificate"
# With "clear the screen" in it (CSI is U+009B), and a two-byte character that
# starts at the last of the 200 bytes gdsadm prints
NAME=$(printf 'Pump 7 \302\2332J %0187d\303\266 and more' 0 | tr 0 x)
# shellcheck disable=SC2086
"$GDSADM" apps register --uri "$DEV_URI" --name "$NAME" --type ClientAndServer \
    --discovery-url opc.tcp://pump7.invalid:4840 $CONN > "$W/register2.txt" 2>&1 \
    || { cat "$W/register2.txt"; fail "apps register"; }
# shellcheck disable=SC2086
"$GDSADM" push setup --server-url "opc.tcp://127.0.0.1:$DEV_PORT" --server-uri "$DEV_URI" \
    --server-cert "$DEV_CERT" --setup-user setup --setup-password-file "$W/setup.pw" $CONN \
    > "$W/setup.txt" 2>&1 || { cat "$W/setup.txt"; fail "push setup"; }
cat "$W/setup.txt"
expect "^$DEV_URI is registered already; using that record" "$W/setup.txt"
D="^the GDS's record differs:"
expect "$D ApplicationType ClientAndServer (device: Server)$" "$W/setup.txt"
expect "$D ApplicationName Pump 7 \\\\xc2\\\\x9b2J x\{187\}\.\.\. (device: OpenGDS Push Test Server)$" \
    "$W/setup.txt"
expect "$D ProductUri none (device: http.*)$" "$W/setup.txt"
expect "$D DiscoveryUrls opc.tcp://pump7.invalid:4840 (device: opc.tcp://.*:$DEV_PORT.*)$" "$W/setup.txt"
expect "after: State Running; the device left the application setup state" "$W/setup.txt"
echo "GDSADM WITH THE FAKE GDS PASSED"
: > "$W/passed"
