#!/bin/sh
# The server profile against push_test_server --variant: behaviour that OPC
# 10000-12 allows and the good target does not have. No test may Fail, the
# verdicts are pinned (expected/variant_<name>.csv), and the target gets its
# snapshot back.
#   apply-at-once    no transactions: a change is applied before the response,
#                    ApplyChangesRequired FALSE, ApplyChanges has nothing to do
#   no-transactions  ApplyChangesRequired TRUE without SupportsTransactions,
#                    and no CancelChanges
#   restarts         a new certificate shuts the server down, announced, and it
#                    is back some seconds later
#   empty-slot       a CertificateType without a certificate
#   event-subtypes   the audit events are of subtypes
#   kc-delete-keeps  DeleteCredential keeps the Object without a credential
#   lists-at-once    no transactions: a trust list is in use before the
#                    response, a certificate waits for ApplyChanges
#   no-delete        no DeleteCertificate
#   audit-late       an audit event follows its change seconds later, after
#                    unrelated events
#   kc-other-profile CreateCredential takes one ProfileUri only, another one
#   expired-time-invalid  an expired client certificate is refused with
#                    Bad_CertificateTimeInvalid (with a fault that lists it)
#   expired-at-once  apply-at-once, and an expired certificate is accepted
#                    and in use at once
#   rejected-too-large  GetRejectedList answers Bad_ResponseTooLarge: the list
#                    does not fit into a message
# Usage: run_variants.sh <bindir> <workdir> <expected-dir> <port>
#   ONLY  run only this variant
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../../tests/listening.sh" # listening()
B=$(cd "$1" && pwd)
rm -rf "$2"
mkdir -p "$2"
chmod 700 "$2"
W=$(cd "$2" && pwd)
E=$(cd "$3" && pwd)
PORT=$4
ONLY=${ONLY:-}
RC=0
SRV=""
# the server's pid is in $W/server.pid: --restart-cmd replaces it
trap '[ -n "$SRV" ] && kill "$(cat "$W/server.pid")" 2>/dev/null; true' EXIT INT TERM

"$B/gdsaudit" server --work "$W/aud" --init-only > /dev/null || exit 2
# two names: push_test_server stores each --trust file under its own
cp "$W/aud/own/cert.der" "$W/auditor-plain.der"
cp "$W/aud/admin/own/cert.der" "$W/auditor-admin.der"

# variant <name> <tests> [push_test_server options]
variant() {
    name=$1
    tests=$2
    shift 2
    PORT=$((PORT + 1))
    [ -n "$ONLY" ] && [ "$ONLY" != "$name" ] && return
    echo "=== push_test_server --variant $name"
    set -- --port "$PORT" --pki "$W/pki-$name" --variant "$name" \
        --trust "$W/auditor-plain.der" --trust "$W/auditor-admin.der" \
        --admin-cert "$W/auditor-admin.der" "$@"
    # --restart-cmd: stop the server and start it again on the same PKI
    {
        echo '#!/bin/sh'
        echo "pid=\$(cat '$W/server.pid')"
        echo 'kill "$pid"; while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done'
        printf "'%s' " "$B/push_test_server" "$@"
        echo ">> '$W/server-$name.log' 2>&1 &"
        echo "echo \$! > '$W/server.pid'"
    } > "$W/restart.sh"
    "$B/push_test_server" "$@" > "$W/server-$name.log" 2>&1 &
    SRV=$!
    echo "$SRV" > "$W/server.pid"
    i=0
    until listening "$W/server-$name.log"; do
        i=$((i + 1))
        if [ $i -gt 100 ]; then
            echo "push_test_server did not start:"
            cat "$W/server-$name.log"
            exit 2
        fi
        sleep 0.1
    done
    "$B/gdsaudit" server --url "opc.tcp://127.0.0.1:$PORT" --tofu --work "$W/aud" \
        --slow --allow-changes --settle-timeout 40 --restart-cmd "sh '$W/restart.sh'" \
        --only "$tests" --expect "$E/variant_$name.csv" > "$W/$name.tap" 2>&1
    got=$?
    kill "$(cat "$W/server.pid")" 2>/dev/null
    wait "$SRV" 2>/dev/null
    SRV=""
    cat "$W/$name.tap"
    if [ $got -ne 0 ] || grep -q "verdict: fail" "$W/$name.tap" ||
       grep -q "^# restore FAILED" "$W/$name.tap"; then
        echo "FAILED: $name: exit code $got, a Fail, or the snapshot was not restored"
        tail -40 "$W/server-$name.log"
        RC=1
    fi
}

CHANGE=SRV-TL-02,SRV-UPD-01,SRV-TXN-03
variant apply-at-once "SRV-CAP-08,$CHANGE,SRV-TL-04,SRV-TL-07,SRV-TL-12,SRV-UPD-03,SRV-UPD-09,SRV-UPD-11,SRV-UPD-13,SRV-TXN-01,SRV-TXN-08,SRV-TXN-10,SRV-TXN-11,SRV-TXN-12,SRV-WIRE-01,SRV-WIRE-02,SRV-WIRE-05,SRV-WIRE-07"
variant no-transactions "$CHANGE,SRV-TL-04,SRV-UPD-09,SRV-TXN-08,SRV-TXN-10,SRV-TXN-11"
variant restarts "$CHANGE,SRV-UPD-13,SRV-TXN-11,SRV-WIRE-01,SRV-WIRE-03,SRV-AUD-02"
variant empty-slot "SRV-CAP-03,SRV-CAP-09,$CHANGE,SRV-UPD-11"
variant event-subtypes "$CHANGE,SRV-AUD-01,SRV-AUD-02"
variant kc-delete-keeps "SRV-KC-01,SRV-KC-04,SRV-KC-05,SRV-KC-09,SRV-KC-10"
variant rejected-too-large "SRV-REJ-03,SRV-REJ-04"
PORT=$((PORT + 23)) # 6291 to 6296: 6270 and 6271 belong to another test
variant lists-at-once "$CHANGE,SRV-PER-04"
variant no-delete "$CHANGE,SRV-UPD-13,SRV-TXN-02"
variant audit-late "$CHANGE,SRV-AUD-01,SRV-AUD-02"
variant kc-other-profile "SRV-KC-01,SRV-KC-02"
variant expired-time-invalid "SRV-REJ-02" --break rejected-records-expired
variant expired-at-once "SRV-TL-02,SRV-UPD-01,SRV-UPD-08,SRV-TXN-03,SRV-RESTORE"
# without this the way back from an expired certificate would not be walked
if { [ -z "$ONLY" ] || [ "$ONLY" = expired-at-once ]; } &&
    ! grep -q "UpdateCertificate accepted t-expired" "$W/expired-at-once.tap"; then
    echo "FAILED: expired-at-once: t-expired was not accepted"
    RC=1
fi

[ $RC -eq 0 ] && echo "allowed behaviour: no Fail, the pinned verdicts"
exit $RC
