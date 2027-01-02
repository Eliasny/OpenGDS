#!/bin/sh
# OpenGDS Manager (src/ui/manager, docs/opengds-manager.md) against a real
# opengdsd: a small plant is imported, four of its applications get
# certificates, then the GDS restarts with approval = manual and two
# requests wait (a first certificate and a renewal). The Manager signs in
# and opens every item of the tree, then disconnects and signs in again
# (--smoke); its Connect/Disconnect tool and File menu must follow the
# session all the way. With a picture directory it also takes a picture of
# each page (--screenshot). The data behind the buttons is checked per user
# (test_ogm_rights.c), and the buttons and the status bar for the
# administrator and, in runs of their own, for the three other users. Last,
# the GDS is stopped under a signed-in Manager (--lost), which must offer
# Connect again. The applications' certificates are pulled with sdk_client
# (tests/sdk), the renewal of hmi1 with pull_test_client.
# Usage: run_manager.sh <build-dir> <work-dir> [picture-dir]
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
SHOTS=${3:-}
PORT=${OPENGDS_PORT:-4859}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
PULL="$B/tools/auditor/pull_test_client"
SDKC="$B/tests/sdk/sdk_client"
MANAGER="$B/src/ui/opengds-manager"
RIGHTS="$B/tests/ui/test_ogm_rights"
URL="opc.tcp://127.0.0.1:$PORT"
P=urn:example:plant

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
MP=""
cleanup() {
    [ -n "$MP" ] && kill "$MP" 2>/dev/null
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "MANAGER TEST FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}

printf 'secret-for-the-manager-test\n' > "$W/admin.pw"
printf 'manager-test-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
# one administrator holding every role (single_admin), as on a small site
{
    echo "admin DiscoveryAdmin,CertificateAuthorityAdmin,RegistrationAuthorityAdmin,SecurityAdmin $CRED"
    echo "registrar DiscoveryAdmin,CertificateAuthorityAdmin $CRED"
    echo "approver RegistrationAuthorityAdmin $CRED"
    echo "operator Observer $CRED"
} > "$W/users"
chmod 600 "$W/users"

conf() { # conf <approval>
    cat > "$W/opengds.conf" <<CONF
application_uri = urn:example:plant:gds
application_name = Plant GDS
port = $PORT
hostname = 127.0.0.1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = Example Plant
single_admin = true
approval = $1
CONF
}
start_gds() {
    : > "$W/gds.log"
    "$GDSD" --config "$W/opengds.conf" >> "$W/gds.log" 2>&1 &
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
    wait "$PID" || fail "opengdsd did not exit cleanly"
    PID=""
}
pull() { # pull <app-uri> <pki-dir> [extra...]
    u=$1 k=$2
    shift 2
    "$SDKC" pull --gds "$URL" --pki "$k" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --user registrar --password-file "$W/admin.pw" --app-uri "$u" "$@"
}

conf auto
start_gds

# the tools' own certificate, for gdsadm
pull "$P:engineering" "$W/pki-tools" > "$W/tools.log" 2>&1 || fail "tools certificate"
CONN="--gds $URL --cert $W/pki-tools/own/cert.der --key $W/pki-tools/own/private/key.der \
--trust $W/ca/ca.der --crl $W/ca/ca.crl --user admin --password-file $W/admin.pw"

cat > "$W/plant.csv" <<CSV
ApplicationUri,ApplicationName,ApplicationType,DiscoveryUrls,ServerCapabilities
$P:press1,"Press 1, hall B",Server,opc.tcp://press1.plant.example:4840,DA
$P:press2,"Press 2, hall B",Server,opc.tcp://press2.plant.example:4840,DA
$P:filler,Filler line 3,Server,opc.tcp://filler3.plant.example:4840,DA AC
$P:historian,Plant historian,ClientAndServer,opc.tcp://historian.plant.example:4840,HD
$P:hmi1,Operator HMI 1,Client,,
$P:hmi2,Operator HMI 2,Client,,
$P:mes,MES gateway,ClientAndServer,opc.tcp://mes.plant.example:48010,DA
CSV
# shellcheck disable=SC2086
"$GDSADM" apps import "$W/plant.csv" $CONN > "$W/import.log" 2>&1 || fail "apps import"

# certificates for four of them
for a in press1 filler historian hmi1; do
    pull "$P:$a" "$W/pki-$a" > "$W/pull-$a.log" 2>&1 || fail "certificate for $a"
done
stop_gds

# requests wait from now on: a first certificate (press2), a renewal (hmi1)
conf manual
start_gds
# (the client asks once and leaves its request waiting: exit 3)
pull "$P:press2" "$W/pki-press2" --poll-seconds 0 > "$W/wait-press2.log" 2>&1
RC=$?
[ $RC = 3 ] || fail "request of press2: exit $RC, not 3"
grep -q "^sdk_client: pending " "$W/wait-press2.log" || fail "request of press2 does not wait"
# the stand-in, for its --break renew-always: hmi1 renews a certificate that is
# still good
"$PULL" --gds "$URL" --pki "$W/pki-hmi1" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user registrar --password-file "$W/admin.pw" --app-uri "$P:hmi1" --break renew-always \
    > "$W/wait-hmi1.log" 2>&1 || fail "request of hmi1"
N=$("$GDSADM" approvals list --store "$W/data/opengds.db" | grep -c "$P:press2\|$P:hmi1")
[ "$N" = 2 ] || fail "$N requests wait, not 2"

# the data behind the buttons, per user
XDG_CONFIG_HOME="$W/config" "$RIGHTS" "$URL" "$W/ca/ca.der" "$W/ca/ca.crl" "$W/admin.pw" \
    > "$W/rights.log" 2>&1 || fail "test_ogm_rights"
cat "$W/rights.log"

USER_NAME=admin
run_manager() {
    XDG_CONFIG_HOME="$W/config" GSETTINGS_BACKEND=memory GTK_A11Y=none NO_AT_BRIDGE=1 \
        GSK_RENDERER=cairo "$MANAGER" --connect "$URL" --user "$USER_NAME" --password-file "$W/admin.pw" \
        --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" "$@"
}
run_manager --smoke > "$W/smoke.log" 2>&1 || fail "opengds-manager --smoke"
cat "$W/smoke.log"
# without a session Connect, with one Disconnect, at every step
for step in "at start: the first tool is Connect " "signed in: the first tool is Disconnect " \
    "after Disconnect: the first tool is Connect " "signed in again: the first tool is Disconnect "; do
    grep -q "^$step" "$W/smoke.log" || fail "the smoke run did not get to \"$step\""
done

# works <log> <page> <actions>: the page has exactly these buttons on and off
works() {
    grep -qxF "page $2: $3" "$W/$1" || fail "$1: page $2 is not \"$3\""
}
# named <log> <user text>: the status bar's part for the user
named() {
    grep -q "^status: " "$W/$1" || fail "$1: no status bar"
    grep "^status: " "$W/$1" | grep -qF " | $2 | " || fail "$1: the status bar does not say \"$2\""
}
# the administrator: no application and no user is selected in this run
named smoke.log "admin (DiscoveryAdmin, RegistrationAuthorityAdmin, CertificateAuthorityAdmin, SecurityAdmin)"
works smoke.log apps "app-register=1 app-edit=0 app-unregister=0 app-view-cert=0 app-revoke=0"
works smoke.log requests "req-approve=1 req-reject=1 req-view=1 req-goto-app=1"
works smoke.log groups.app "tl-add-cert=1 tl-add-crl=1 tl-remove=1 tl-view=1 tl-export=1"
works smoke.log access.users "user-add=1 user-password=0 user-disable=0 user-remove=0"
works smoke.log audit "audit-export=1 audit-pause=1"

# "127.1" is the server's address and in no name of its certificate. The advice
# to pass --suppress-hostname-invalid follows the refusal for the host name
# only, not another failure of a run that was given it (nobody is no user)
(URL="opc.tcp://127.1:$PORT"; USER_NAME=nobody; run_manager --smoke) > "$W/host1.log" 2>&1 \
    && fail "a certificate without the host was let pass"
cat "$W/host1.log"
grep -q "BadCertificateHostNameInvalid\|does not name the host" "$W/host1.log" \
    && grep -q "or pass --suppress-hostname-invalid" "$W/host1.log" \
    || fail "no advice with the refusal for the host name"
(URL="opc.tcp://127.1:$PORT"; USER_NAME=nobody; run_manager --smoke --suppress-hostname-invalid) \
    > "$W/host2.log" 2>&1 && fail "a user that does not exist signed in"
cat "$W/host2.log"
grep -q "warning: the server's certificate does not name the host .*let pass because of --suppress-hostname-invalid" \
    "$W/host2.log" || fail "the mismatch that was let pass is not said"
grep -q "or pass --suppress-hostname-invalid" "$W/host2.log" \
    && fail "advised to pass the option that was given"

if [ -n "$SHOTS" ]; then
    mkdir -p "$SHOTS"
    OGM_SELECT_APP=$P:press1 run_manager --screenshot "$SHOTS" > "$W/shots.log" 2>&1 \
        || fail "opengds-manager --screenshot"
    cat "$W/shots.log"
    for shot in applications certificate-request trust-list users roles audit-log; do
        grep -q "wrote .*/$shot.png" "$W/shots.log" || fail "the picture $shot.png was not written"
    done
fi

# the other users: what works on each page, and the status bar
for USER_NAME in registrar approver operator; do
    mkdir -p "$W/shots-$USER_NAME"
    OGM_SELECT_APP=$P:press1 run_manager --screenshot "$W/shots-$USER_NAME" \
        > "$W/user-$USER_NAME.log" 2>&1 || fail "opengds-manager --screenshot as $USER_NAME"
    cat "$W/user-$USER_NAME.log"
    # no user is selected, and only a SecurityAdmin reads the audit log
    works "user-$USER_NAME.log" access.users "user-add=0 user-password=0 user-disable=0 user-remove=0"
    works "user-$USER_NAME.log" audit "audit-export=0 audit-pause=1"
done
USER_NAME=admin
# the two waiting requests are told to RegistrationAuthorityAdmin and
# SecurityAdmin; for the others no number is shown, not 0
for u in approver registrar operator; do
    case $u in
    approver)
        grep "^status: " "$W/user-$u.log" | grep -qF "2 requests waiting" \
            || fail "user-$u.log: the status bar does not show the 2 waiting requests" ;;
    *)
        ! grep "^status: " "$W/user-$u.log" | grep -qF "waiting" \
            || fail "user-$u.log: the status bar shows a number of waiting requests" ;;
    esac
done
# press1 is selected, and it has a certificate
named user-registrar.log "registrar (DiscoveryAdmin, CertificateAuthorityAdmin)"
works user-registrar.log apps "app-register=1 app-edit=1 app-unregister=1 app-view-cert=1 app-revoke=1"
works user-registrar.log requests "req-approve=0 req-reject=0 req-view=0 req-goto-app=0"
works user-registrar.log groups.app "tl-add-cert=1 tl-add-crl=1 tl-remove=1 tl-view=1 tl-export=1"
# (GetApplication refuses an approver, so there is no application to go to
# and no certificate of press1)
named user-approver.log "approver (RegistrationAuthorityAdmin)"
works user-approver.log apps "app-register=0 app-edit=0 app-unregister=0 app-view-cert=0 app-revoke=0"
works user-approver.log requests "req-approve=1 req-reject=1 req-view=1 req-goto-app=0"
works user-approver.log groups.app "tl-add-cert=0 tl-add-crl=0 tl-remove=0 tl-view=1 tl-export=1"
named user-operator.log "operator"
works user-operator.log apps "app-register=0 app-edit=0 app-unregister=0 app-view-cert=0 app-revoke=0"
works user-operator.log requests "req-approve=0 req-reject=0 req-view=0 req-goto-app=0"
works user-operator.log groups.app "tl-add-cert=0 tl-add-crl=0 tl-remove=0 tl-view=1 tl-export=1"

# a lost connection: the GDS goes away under the signed-in Manager
run_manager --lost > "$W/lost.log" 2>&1 &
MP=$!
i=0
until grep -q "^waiting for the connection to end" "$W/lost.log" 2>/dev/null; do
    i=$((i + 1))
    kill -0 "$MP" 2>/dev/null || fail "opengds-manager --lost ended before it had signed in"
    [ $i -gt 1200 ] && fail "opengds-manager --lost did not sign in in 120 s"
    sleep 0.1
done
stop_gds
wait "$MP" || fail "opengds-manager --lost"
MP=""
cat "$W/lost.log"
grep -q "^connection lost: the first tool is Connect " "$W/lost.log" \
    || fail "the Manager did not see the connection end"
echo "MANAGER TEST PASSED"
