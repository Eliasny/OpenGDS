#!/bin/sh
# The server profile against push_test_server --variant: behaviour that OPC
# 10000-12 allows and the good target does not have. No test may Fail, the
# verdicts are pinned (expected/variant_<name>.csv), and the target gets its
# snapshot back.
#   apply-at-once    no transactions: a change is applied before the response,
#                    ApplyChangesRequired FALSE, ApplyChanges has nothing to do
#   no-transactions  ApplyChangesRequired TRUE without SupportsTransactions
#   restarts         a new certificate shuts the server down, announced, and it
#                    is back some seconds later
#   empty-slot       a CertificateType without a certificate
#   event-subtypes   the audit events are of subtypes
#   kc-delete-keeps  DeleteCredential keeps the Object without a credential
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
trap '[ -n "$SRV" ] && kill "$SRV" 2>/dev/null; true' EXIT INT TERM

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
    "$B/push_test_server" --port "$PORT" --pki "$W/pki-$name" --variant "$name" \
        --trust "$W/auditor-plain.der" --trust "$W/auditor-admin.der" \
        --admin-cert "$W/auditor-admin.der" "$@" > "$W/server-$name.log" 2>&1 &
    SRV=$!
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
        --slow --allow-changes --settle-timeout 40 --only "$tests" --expect "$E/variant_$name.csv" \
        > "$W/$name.tap" 2>&1
    got=$?
    kill "$SRV" 2>/dev/null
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

[ $RC -eq 0 ] && echo "allowed behaviour: no Fail, the pinned verdicts"
exit $RC
