#!/bin/sh
# An SDK client reads from an SDK server (tests/sdk), both with certificates of
# opengdsd: the device by push (OPC 10000-12 §7.7), the clients by pull (§7.6).
#   1. the device registers itself with RegisterServer2: FindServers lists it,
#      the Directory does not (§6.4)
#   2. the device is recorded and gets its first certificate by push
#   3. client C reads and calls, anonymous and with a user name
#   4. C's certificate is revoked; the push engine takes the new CRL to the device
#   5. the device refuses C
#   6. client E still reads
#   7. the device's certificate is revoked; E pulls the CRL and refuses the device
# Usage: run_sdk_pair.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6430}
DEV_PORT=${OPENGDS_DEV_PORT:-6431}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
GDSCTL="$B/src/gdsctl/gdsctl"
AUDIT="$B/tools/auditor/gdsaudit"
SDKC="$B/tests/sdk/sdk_client"
SDKS="$B/tests/sdk/sdk_server"
URI_ADM=urn:sdk-apps:pair:adm
URI_C=urn:sdk-apps:pair:c
URI_E=urn:sdk-apps:pair:e
URI_DEV=urn:sdk-apps:pair:device

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
DPID=""
# The device first, and waited for: it deregisters from the GDS as it ends
cleanup() {
    [ -n "$DPID" ] && kill "$DPID" 2>/dev/null && wait "$DPID"
    [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID"
    PID="" DPID=""
}
trap cleanup EXIT
trap "exit 1" INT TERM

fail() {
    echo "SDK PAIR FAILED: $1"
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
printf 'operator\n' > "$W/operator.pw"
printf 'wrong\n' > "$W/wrong.pw"
printf 'sdk-pair-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/operator.pw" "$W/wrong.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,CertificateAuthorityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:sdk-apps:pair:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS SDK pair
approval = auto
push = true
push_interval = 1
push_jitter = 0
push_backoff_min = 1
push_rejected_interval = 0
CONF
"$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
PID=$!
wait_log "$PID" "$W/gds.log" opengdsd
GDS="opc.tcp://127.0.0.1:$PORT"
DEV="opc.tcp://127.0.0.1:$DEV_PORT"

# pull <dir> <uri> <log> [--user ...]
pull() {
    dir=$1 uri=$2 log=$3
    shift 3
    "$SDKC" pull --gds "$GDS" --pki "$W/$dir" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --app-uri "$uri" --poll-seconds 30 "$@" > "$W/$log" 2>&1 \
        || { cat "$W/$log"; fail "pull of $dir"; }
}
pull adm "$URI_ADM" pull-adm.log --user admin --password-file "$W/admin.pw"
pull c "$URI_C" pull-c.log --user admin --password-file "$W/admin.pw"
pull e "$URI_E" pull-e.log --user admin --password-file "$W/admin.pw"
# conn: the GDS connection of gdsadm
conn() {
    echo --gds "$GDS" --cert "$W/adm/own/cert.der" --key "$W/adm/own/private/key.der" \
        --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" --user admin --password-file "$W/admin.pw"
}
# use <read|call> <client> <log> <argument>...
use() {
    what=$1 who=$2 log=$3
    shift 3
    uri=$URI_C
    [ "$who" = e ] && uri=$URI_E
    "$SDKC" "$what" --pki "$W/$who" --url "$DEV" --app-uri "$uri" "$@" > "$W/$log" 2>&1
}
# revoke <uri> <certificate file> <log>
revoke() {
    # shellcheck disable=SC2046 # conn's words are file names without spaces
    "$GDSADM" certs revoke "$1" --revoke-cert "$2" $(conn) > "$W/$3" 2>&1 \
        || { cat "$W/$3"; fail "certs revoke of $1"; }
}

echo "=============== 1. the device registers itself ==============="
# --admin-cert: gdsadm, and the GDS's own certificate for the push engine
"$SDKS" --port "$DEV_PORT" --pki "$W/dev" --uri "$URI_DEV" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --admin-cert "$W/adm/own/cert.der" \
    --admin-cert "$W/data/own/cert.der" --user operator:operator --register "$GDS" \
    > "$W/device.log" 2>&1 &
DPID=$!
wait_log "$DPID" "$W/device.log" sdk_server
# The library may log failures of a second request after this line
i=0
until grep -q "RegisterServer2 succeeded" "$W/device.log"; do
    i=$((i + 1))
    [ $i -gt 300 ] && fail "the device did not register in 30 s"
    sleep 0.1
done
"$AUDIT" discover --url "$GDS" > "$W/discover.tsv" 2>&1 \
    || { cat "$W/discover.tsv"; fail "gdsaudit discover"; }
expect "^server	$URI_DEV	" "$W/discover.tsv"
# What opengdsd does today: a RegisterServer2 leaves no record
"$GDSADM" apps list --store "$W/data/opengds.db" > "$W/apps.txt" || fail "gdsadm apps list"
grep -qF "$URI_DEV" "$W/apps.txt" && fail "the registration made a record"

echo "=============== 2. recorded, and the first push ==============="
SELF="$W/dev/ApplCerts/own/certs/selfsigned.der"
# shellcheck disable=SC2046
"$GDSADM" apps register --uri "$URI_DEV" --name "SDK test server" --type Server \
    --discovery-url "$DEV" --discovery-url "opc.tcp://localhost:$DEV_PORT" $(conn) \
    > "$W/register.log" 2>&1 || { cat "$W/register.log"; fail "apps register"; }
# shellcheck disable=SC2046
"$GDSADM" push now "$URI_DEV" --server-cert "$SELF" $(conn) > "$W/push.log" 2>&1 \
    || { cat "$W/push.log"; fail "first push"; }
expect "the device presents the issued certificate" "$W/push.log"

echo "=============== 3. client C reads and calls ==============="
values() { # values <log>
    for v in "Answer 42" "Name SDK test server" "Running true"; do
        grep -qx "sdk_client: value ns=1;s=Device.$v" "$W/$1" \
            || { cat "$W/$1"; fail "'$v' not read"; }
    done
}
use read c read1.log "ns=1;s=Device.Answer" "ns=1;s=Device.Name" "ns=1;s=Device.Running" \
    || { cat "$W/read1.log"; fail "C cannot read"; }
values read1.log
use read c read2.log --user operator --password-file "$W/operator.pw" \
    "ns=1;s=Device.Answer" "ns=1;s=Device.Name" "ns=1;s=Device.Running" \
    || { cat "$W/read2.log"; fail "C cannot read as operator"; }
values read2.log
use read c read3.log --user operator --password-file "$W/wrong.pw" "ns=1;s=Device.Answer"
rc=$?
[ $rc -eq 1 ] || { cat "$W/read3.log"; fail "a wrong password: exit $rc"; }
use call c call.log World || { cat "$W/call.log"; fail "C cannot call"; }
expect "result Hello World" "$W/call.log"

echo "=============== 4. C's certificate is revoked ==============="
# Adding the target alone writes nothing: the device holds the list already. The
# revocation changes the list, and that makes the target due
"$GDSCTL" push-targets add --store "$W/data/opengds.db" --uri "$URI_DEV" \
    > "$W/target.log" 2>&1 || { cat "$W/target.log"; fail "push-targets add"; }
revoke "$URI_C" "$W/c/own/cert.der" revoke-c.log
has_crl() {
    for f in "$W"/dev/ApplCerts/trusted/crl/*; do
        cmp -s "$f" "$W/ca/ca.crl" && return 0
    done
    return 1
}
i=0
until has_crl; do
    i=$((i + 1))
    [ $i -gt 300 ] && fail "the new CRL did not reach the device in 30 s"
    sleep 0.1
done

echo "=============== 5. the device refuses C ==============="
use read c read4.log "ns=1;s=Device.Answer"
rc=$?
[ $rc -eq 1 ] || { cat "$W/read4.log"; fail "revoked C still reads: exit $rc"; }
expect "StatusCode BadCertificateRevoked" "$W/device.log"

echo "=============== 6. client E still reads ==============="
use read e read5.log "ns=1;s=Device.Answer" || { cat "$W/read5.log"; fail "E cannot read"; }

echo "=============== 7. the device's certificate is revoked ==============="
# The engine does not renew it: it no longer connects to the device
ISSUED=""
for f in "$W"/dev/ApplCerts/own/certs/*.der; do
    [ "$f" = "$SELF" ] || ISSUED=$f
done
revoke "$URI_DEV" "$ISSUED" revoke-dev.log
pull e "$URI_E" pull-e2.log
use read e read6.log "ns=1;s=Device.Answer"
rc=$?
[ $rc -eq 1 ] || { cat "$W/read6.log"; fail "E still reads: exit $rc"; }
expect "^sdk_client: connect: BadCertificateRevoked" "$W/read6.log"

echo "SDK PAIR PASSED"
