#!/bin/sh
# T1 pull tracer: opengdsd with opengds-signer, end to end on localhost.
#   1. gdsaudit gds: every T0 spec test, verdicts pinned in expected/opengds.csv
#   2. sdk_client (tests/sdk): register, sign, FinishRequest, trust list
#   2b. test_cert_rules: the codes for certificate requests (12 §7.9), from two
#      channels with different client certificates
#   3. restart opengdsd: records, certificates and the GDS's own certificate
#      persist; the client finds itself registered and up to date
#   4. gdsadm reads the store while opengdsd runs
#   5. the production split: opengds-signer socket-activated in its own
#      process tree (systemd-socket-activate, as opengds-signer.socket does),
#      opengdsd connecting through signer_socket
#   6. opengds-signer --listen (hosts without systemd, e.g. containers):
#      started before opengdsd has created the store (a first start), then
#      one signer serves successive opengdsd connections
#   7. approval = manual: the request waits until `gdsadm approvals approve`
#      answers its dialog as a RegistrationAuthorityAdmin
#   8. gdsctl backup while opengdsd runs, gdsctl restore to new places:
#      opengdsd goes on from there with the same CAs, token key and clients
#   9. a client that follows the TrustList's LastUpdateTime (OPC 10000-12
#      §7.6) leaves an unchanged list alone, and fetches the new CRL in its
#      first run after `gdsadm certs revoke`
#  10. a fresh GDS: register, issue, unregister by URI and by ApplicationId;
#      gdsctl verify-audit and restore find the removed certificates on the
#      CRL, no finding
# Usage: run_pull_vs_opengdsd.sh <build-dir> <work-dir> <expected.csv>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening(), listening_unix()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
EXPECT=${3:?expected csv}
PORT=${OPENGDS_PORT:-4854}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
GDSCTL="$B/src/gdsctl/gdsctl"
AUDIT="$B/tools/auditor/gdsaudit"
SDKC="$B/tests/sdk/sdk_client"
RULES="$B/tests/integration/pull/test_cert_rules"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; true; }
trap cleanup EXIT INT TERM

fail() {
    echo "PULL TRACER FAILED: $1"
    for l in "$W"/gds*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -40 "$l"; }; done
    exit 1
}
expect() { grep -q "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }

start_gds() { # start_gds <log>
    "$GDSD" --config "$W/opengds.conf" > "$1" 2>&1 &
    PID=$!
    i=0
    until listening "$1"; do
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

printf 'secret\n' > "$W/registrar.pw"
printf 'pull-tracer-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/registrar.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/registrar.pw") || fail "gdsadm hash-password"
echo "registrar DiscoveryAdmin,CertificateAuthorityAdmin,SecurityAdmin,KeyCredentialAdmin $CRED" > "$W/users"
echo "approver RegistrationAuthorityAdmin $CRED" >> "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:pull-tracer:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS pull tracer
approval = auto
keycred_service = mqtt urn:opengds:pull-tracer:broker http://opcfoundation.org/UA-Profile/Authentication/mqtt-username
authorization_service = true
CONF

cp "$W/opengds.conf" "$W/base.conf"

echo "=============== 1. gdsaudit gds -> opengdsd ==============="
start_gds "$W/gds1.log"
"$AUDIT" gds --url "opc.tcp://127.0.0.1:$PORT" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user registrar --password-file "$W/registrar.pw" --work "$W/auditor" \
    --allow-changes --poll-seconds 10 --expect "$EXPECT" || fail "gdsaudit verdicts differ"

echo "=============== 2. sdk_client -> opengdsd ==============="
"$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-pull" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
    --app-uri urn:opengds:test:pullclient > "$W/pull1.log" 2>&1 \
    || { cat "$W/pull1.log"; fail "first pull run"; }
expect "sdk_client: PULL COMPLETE" "$W/pull1.log"
OWN1=$(sha256sum "$W/data/own/cert.der" | cut -d' ' -f1)

echo "=============== 2b. certificate requests: codes, and the same client certificate ==============="
"$RULES" "opc.tcp://127.0.0.1:$PORT" "$W/ca/ca.der" "$W/ca/ca.crl" registrar "$W/registrar.pw" \
    || fail "the rules for certificate requests"

echo "=============== 3. restart: state persists ==============="
stop_gds
start_gds "$W/gds2.log"
grep -q "issuing the GDS's own certificate" "$W/gds2.log" && fail "own certificate reissued"
OWN2=$(sha256sum "$W/data/own/cert.der" | cut -d' ' -f1)
[ "$OWN1" = "$OWN2" ] || fail "own certificate changed across restart"
"$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-pull" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
    --app-uri urn:opengds:test:pullclient > "$W/pull2.log" 2>&1 \
    || { cat "$W/pull2.log"; fail "second pull run"; }
expect "sdk_client: already registered" "$W/pull2.log"
expect "sdk_client: updateRequired = false" "$W/pull2.log"

echo "=============== 4. gdsadm reads the live store ==============="
"$GDSADM" apps list --store "$W/data/opengds.db" > "$W/apps.txt" || fail "gdsadm apps list"
expect "urn:opengds:pull-tracer:gds" "$W/apps.txt"
"$GDSADM" certs status --store "$W/data/opengds.db" > "$W/certs.txt" || fail "gdsadm certs status"
expect "valid until" "$W/certs.txt"
cat "$W/apps.txt"
stop_gds

echo "=============== 5. socket-activated signer (signer_socket) ==============="
if command -v systemd-socket-activate > /dev/null 2>&1; then
    # a short path: sun_path holds at most 107 bytes
    SOCKDIR=$(mktemp -d /tmp/ogs-pull.XXXXXX)
    SOCK="$SOCKDIR/signer.sock"
    systemd-socket-activate --seqpacket -a -l "$SOCK" \
        "$SIGNER" --fd systemd --store "$W/data/opengds.db" --ca-dir "$W/ca" \
        --passphrase-file "$W/ca.pw" > "$W/activate.log" 2>&1 &
    ACT=$!
    trap 'cleanup; kill "$ACT" 2>/dev/null; rm -rf "$SOCKDIR"; true' EXIT INT TERM
    i=0
    until listening_unix "$SOCK"; do
        i=$((i + 1)); [ $i -gt 100 ] && fail "socket activation did not listen"; sleep 0.1
    done
    sed -e '/^signer = /d' -e '/^ca_passphrase_file = /d' "$W/opengds.conf" > "$W/socket.conf"
    echo "signer_socket = $SOCK" >> "$W/socket.conf"
    cp "$W/socket.conf" "$W/opengds.conf"
    start_gds "$W/gds3.log"
    "$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-pull2" --trust "$W/ca/ca.der" \
        --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
        --app-uri "urn:opengds:pull-tracer:second" > "$W/pull3.log" 2>&1 \
        || { cat "$W/pull3.log" "$W/activate.log"; fail "pull through the socket-activated signer"; }
    expect "sdk_client: PULL COMPLETE" "$W/pull3.log"
    stop_gds
    kill "$ACT" 2>/dev/null
    ACT="" # gone: the trap below must not signal its number again
else
    echo "SKIPPED: systemd-socket-activate not installed"
fi
echo "=============== 6. listening signer (--listen) ==============="
LDIR=$(mktemp -d /tmp/ogs-listen.XXXXXX)
LSOCK="$LDIR/signer.sock"
# the one trap, so it also removes what step 5 made
trap 'cleanup; kill "$LST" ${ACT:-} 2>/dev/null; rm -rf "$LDIR" ${SOCKDIR:-}; true' EXIT INT TERM
LST=""
# data-listen does not exist yet: opengdsd creates the store after the
# signer starts. As root, the signer runs the production way: its own uid
# (65534) in opengdsd's group (0 here), its own CA directory, and the
# store mounted read-only (ReadOnlyPaths= in signer@, :ro in compose).
if [ "$(id -u)" = 0 ] && command -v setpriv > /dev/null && command -v unshare > /dev/null \
   && unshare -m true 2> /dev/null; then
    SEP=1
    mkdir -p "$W/data-listen" "$LDIR/store" "$LDIR/ca"
    chmod 0750 "$W/data-listen" "$LDIR"
    cp "$W/ca.pw" "$LDIR/ca.pw"
    cp -pR "$W/ca/." "$LDIR/ca/" # the same CAs, now owned by the signer's user
    chown -R 65534:0 "$LDIR"
    chmod 0711 "$W" # opengdsd's work dir: the signer may only traverse it
    LCA="$LDIR/ca"
    unshare -m sh -c 'mount --bind "$1" "$2" && mount -o remount,bind,ro "$2" && shift 2 && \
        exec setpriv --reuid 65534 --regid 0 --clear-groups -- "$@"' sh \
        "$W/data-listen" "$LDIR/store" \
        "$SIGNER" --listen "$LSOCK" --store "$LDIR/store/opengds.db" --ca-dir "$LCA" \
        --passphrase-file "$LDIR/ca.pw" > "$W/listen.log" 2>&1 &
    LST=$!
else
    SEP=0
    echo "(signer under the same uid: separate-user check needs root, setpriv and unshare)"
    LCA="$W/ca"
    "$SIGNER" --listen "$LSOCK" --store "$W/data-listen/opengds.db" --ca-dir "$LCA" \
        --passphrase-file "$W/ca.pw" > "$W/listen.log" 2>&1 &
    LST=$!
fi
i=0
until listening_unix "$LSOCK"; do
    i=$((i + 1)); kill -0 "$LST" 2>/dev/null || { cat "$W/listen.log"; fail "signer --listen exited"; }
    [ $i -gt 100 ] && fail "signer --listen did not listen"; sleep 0.1
done
[ "$(stat -c %a "$LSOCK")" = "660" ] || fail "--listen socket mode is $(stat -c %a "$LSOCK"), not 660"
sed -e '/^signer = /d' -e '/^signer_socket = /d' -e '/^ca_passphrase_file = /d' \
    -e "s#^data_dir = .*#data_dir = $W/data-listen#" "$W/opengds.conf" > "$W/listen.conf"
echo "signer_socket = $LSOCK" >> "$W/listen.conf"
cp "$W/listen.conf" "$W/opengds.conf"
for n in 1 2; do # the second start is a second connection to the same signer
    start_gds "$W/gds-listen$n.log"
    "$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-listen$n" --trust "$LCA/ca.der" \
        --crl "$LCA/ca.crl" --user registrar --password-file "$W/registrar.pw" \
        --app-uri "urn:opengds:pull-tracer:listen$n" > "$W/pull-listen$n.log" 2>&1 \
        || { cat "$W/pull-listen$n.log" "$W/listen.log"; fail "pull through signer --listen ($n)"; }
    expect "sdk_client: PULL COMPLETE" "$W/pull-listen$n.log"
    [ "$(stat -c %a "$W/data-listen/opengds.db")" = "640" ] || fail "store is not 0640"
    stop_gds
done
[ "$SEP" = 1 ] && echo "signer ran as uid 65534 on a read-only store mount"
kill -0 "$LST" 2>/dev/null || { cat "$W/listen.log"; fail "signer --listen exited after a connection"; }
kill "$LST" 2>/dev/null
echo "=============== 7. manual approval (gdsadm approvals) ==============="
sed -e 's/^approval = .*/approval = manual/' "$W/base.conf" > "$W/opengds.conf"
start_gds "$W/gds-manual.log"
"$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-manual" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
    --app-uri "urn:opengds:pull-tracer:manual" --poll-seconds 60 > "$W/pull-manual.log" 2>&1 &
PC=$!
RID=""
i=0
until [ -n "$RID" ]; do
    i=$((i + 1)); [ $i -gt 300 ] && { cat "$W/pull-manual.log"; fail "no request waits for approval"; }
    sleep 0.1
    RID=$("$GDSADM" approvals list --store "$W/data/opengds.db" | grep "urn:opengds:pull-tracer:manual" | cut -f1)
done
echo "waiting: $RID"
ADM="--url opc.tcp://127.0.0.1:$PORT --password-file $W/registrar.pw --trust $W/ca/ca.der --crl $W/ca/ca.crl"
# shellcheck disable=SC2086 # ADM is a list of words
"$GDSADM" approvals approve $ADM --user registrar "$RID" > "$W/approve-denied.log" 2>&1 \
    && fail "a CertificateAuthorityAdmin without RegistrationAuthorityAdmin approved"
expect "BadUserAccessDenied" "$W/approve-denied.log"
# shellcheck disable=SC2086
"$GDSADM" approvals approve $ADM --user approver --comment "pull tracer" "$RID" \
    > "$W/approve.log" 2>&1 || { cat "$W/approve.log"; fail "gdsadm approvals approve"; }
wait "$PC" || { cat "$W/pull-manual.log"; fail "pull after approval"; }
expect "sdk_client: PULL COMPLETE" "$W/pull-manual.log"
"$GDSADM" approvals list --store "$W/data/opengds.db" > "$W/pending.txt"
[ -s "$W/pending.txt" ] && { cat "$W/pending.txt"; fail "requests still wait after approval"; }

echo "=============== 8. gdsctl backup and restore ==============="
printf 'pull-tracer-backup-passphrase\n' > "$W/backup.pw"
chmod 600 "$W/backup.pw"
"$GDSCTL" backup --store "$W/data/opengds.db" --ca-dir "$W/ca" --out "$W/pull.ogdsbak" \
    --passphrase-file "$W/backup.pw" --kdf-cost 10 || fail "gdsctl backup of a running opengdsd"
stop_gds
R="$W/restored"
mkdir -p "$R/data"
"$GDSCTL" restore --archive "$W/pull.ogdsbak" --passphrase-file "$W/backup.pw" \
    --store "$R/data/opengds.db" --ca-dir "$R/ca" || fail "gdsctl restore"
diff -r "$W/ca" "$R/ca" || fail "the restored CA directory differs"
sed -e "s#^data_dir = .*#data_dir = $R/data#" -e "s#^ca_dir = .*#ca_dir = $R/ca#" \
    "$W/base.conf" > "$W/opengds.conf"
start_gds "$W/gds-restored.log"
# a client from before the backup, then a new one; both trust the original CA
"$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-pull" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
    --app-uri urn:opengds:test:pullclient > "$W/pull-restored1.log" 2>&1 \
    || { cat "$W/pull-restored1.log"; fail "pull after the restore"; }
expect "sdk_client: already registered" "$W/pull-restored1.log"
expect "sdk_client: updateRequired = false" "$W/pull-restored1.log"
"$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-restored" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
    --app-uri "urn:opengds:pull-tracer:restored" > "$W/pull-restored2.log" 2>&1 \
    || { cat "$W/pull-restored2.log"; fail "new client after the restore"; }
expect "sdk_client: PULL COMPLETE" "$W/pull-restored2.log"
stop_gds
for f in ca.der nistP256/ca.der nistP384/ca.der token/token.der; do
    cmp "$W/ca/$f" "$R/ca/$f" || fail "opengdsd made a new $f after the restore"
done
echo "=============== 9. a revocation reaches the next pull run ==============="
cp "$W/base.conf" "$W/opengds.conf"
start_gds "$W/gds-revoke.log"
pull_run() { # pull_run <pki> <name in the ApplicationUri> <log>
    "$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$1" --trust "$W/ca/ca.der" \
        --crl "$W/ca/ca.crl" --user registrar --password-file "$W/registrar.pw" \
        --app-uri "urn:opengds:pull-tracer:$2" > "$3" 2>&1 || { cat "$3"; fail "pull run of $2"; }
}
pull_run "$W/pki-revoked" revoked "$W/pull-revoked.log"
# another certificate issued, and a restart: the list is still the same
pull_run "$W/pki-manual" manual "$W/pull-same.log"
expect "sdk_client: trust list unchanged since the last download: skipped" "$W/pull-same.log"
"$GDSADM" certs revoke urn:opengds:pull-tracer:revoked --revoke-cert "$W/pki-revoked/own/cert.der" \
    --gds "opc.tcp://127.0.0.1:$PORT" --cert "$W/pki-manual/own/cert.der" \
    --key "$W/pki-manual/own/private/key.der" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user registrar --password-file "$W/registrar.pw" > "$W/revoke.log" 2>&1 \
    || { cat "$W/revoke.log"; fail "gdsadm certs revoke"; }
pull_run "$W/pki-manual" manual "$W/pull-changed.log"
grep -q "skipped" "$W/pull-changed.log" && fail "the trust list was not fetched after a revocation"
FOUND=no
for f in "$W/pki-manual/ApplCerts/trusted/crl/"*; do cmp -s "$f" "$W/ca/ca.crl" && FOUND=yes; done
[ "$FOUND" = yes ] || fail "the client does not have the CA's new CRL"
pull_run "$W/pki-manual" manual "$W/pull-same2.log"
expect "sdk_client: trust list unchanged since the last download: skipped" "$W/pull-same2.log"
stop_gds
echo "=============== 10. verify-audit after UnregisterApplication ==============="
sed -e "s#^data_dir = .*#data_dir = $W/data-audit#" -e "s#^ca_dir = .*#ca_dir = $W/ca-audit#" \
    "$W/base.conf" > "$W/opengds.conf"
start_gds "$W/gds-audit.log"
C="$W/ca-audit"
for n in gone byid stays; do
    "$SDKC" pull --gds "opc.tcp://127.0.0.1:$PORT" --pki "$W/pki-$n" --trust "$C/ca.der" \
        --crl "$C/ca.crl" --user registrar --password-file "$W/registrar.pw" \
        --app-uri "urn:opengds:pull-tracer:$n" > "$W/pull-$n.log" 2>&1 \
        || { cat "$W/pull-$n.log"; fail "pull run of $n"; }
done
audit() { # audit <log>
    "$GDSCTL" verify-audit --store "$W/data-audit/opengds.db" --journal "$C/issuance.journal" \
        > "$1" 2>&1 || { cat "$1"; fail "gdsctl verify-audit"; }
}
audit "$W/audit-before.log"
expect " 0 revoked, record removed" "$W/audit-before.log"
unregister() { # unregister <log> <URI, or --id ID>...
    log=$1
    shift
    "$GDSADM" apps unregister "$@" --gds "opc.tcp://127.0.0.1:$PORT" \
        --cert "$W/pki-stays/own/cert.der" --key "$W/pki-stays/own/private/key.der" \
        --trust "$C/ca.der" --crl "$C/ca.crl" --user registrar \
        --password-file "$W/registrar.pw" > "$log" 2>&1
}
unregister "$W/unregister.log" urn:opengds:pull-tracer:gone \
    || { cat "$W/unregister.log"; fail "gdsadm apps unregister"; }
audit "$W/audit-after.log"
expect " 1 revoked, record removed" "$W/audit-after.log"
expect "^findings: 0$" "$W/audit-after.log"
# the same by the ApplicationId: the last column of apps list
"$GDSADM" apps list --store "$W/data-audit/opengds.db" > "$W/apps-byid.txt" || fail "gdsadm apps list"
BYID=$(awk -F '\t' '$4 == "urn:opengds:pull-tracer:byid" { print $NF }' "$W/apps-byid.txt")
[ -n "$BYID" ] || { cat "$W/apps-byid.txt"; fail "no ApplicationId for byid"; }
usage_error() { # usage_error <URI, or --id ID>...
    unregister "$W/usage.log" "$@"
    rc=$?
    [ "$rc" = 2 ] || { cat "$W/usage.log"; fail "apps unregister $*: exit $rc, not 2"; }
    expect "^usage: gdsadm apps unregister" "$W/usage.log"
}
usage_error urn:opengds:pull-tracer:byid --id "$BYID" # both
usage_error --id "$BYID" urn:opengds:pull-tracer:byid
usage_error                                          # neither
usage_error --id urn:opengds:pull-tracer:byid        # no NodeId
usage_error --id "ns=0;i=0"                          # the null NodeId
usage_error --id "nsu=urn:another;g=00000001-0000-0000-0000-000000000000"
unregister "$W/unregister-byid.log" --id "$BYID" \
    || { cat "$W/unregister-byid.log"; fail "gdsadm apps unregister --id"; }
grep -qF "unregistered $BYID; its certificates are revoked" "$W/unregister-byid.log" \
    || { cat "$W/unregister-byid.log"; fail "what apps unregister --id prints"; }
"$GDSADM" apps list --store "$W/data-audit/opengds.db" > "$W/apps-byid.txt" || fail "gdsadm apps list"
grep -q "pull-tracer:byid" "$W/apps-byid.txt" && { cat "$W/apps-byid.txt"; fail "byid is still there"; }
audit "$W/audit-byid.log"
expect " 2 revoked, record removed" "$W/audit-byid.log"
expect "^findings: 0$" "$W/audit-byid.log"
"$GDSCTL" backup --store "$W/data-audit/opengds.db" --ca-dir "$C" --out "$W/audit.ogdsbak" \
    --passphrase-file "$W/backup.pw" --kdf-cost 10 || fail "gdsctl backup after unregister"
stop_gds
mkdir -p "$W/restored-audit"
"$GDSCTL" restore --archive "$W/audit.ogdsbak" --passphrase-file "$W/backup.pw" \
    --store "$W/restored-audit/opengds.db" --ca-dir "$W/restored-audit/ca" \
    > "$W/restore-audit.log" 2>&1 || { cat "$W/restore-audit.log"; fail "gdsctl restore"; }
expect " 0 signed but not committed, 2 revoked, record removed" "$W/restore-audit.log"
echo "PULL TRACER PASSED"
