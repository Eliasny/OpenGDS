#!/bin/sh
# The server profile against push_test_server with a fault, a small limit or a
# slow restart that the mutant runs (run_vs_push.sh) do not have: the verdicts
# are pinned (expected/fault_<name>.csv).
#   accepted-uri         a change in use at once, and a wrong URI accepted:
#                        SRV-UPD-03 fails, the right certificate is put back
#   queued-uri           no transactions, no CancelChanges, and a wrong URI
#                        queued: SRV-UPD-03 fails, and it is never applied
#   no-audit-event       no TrustListUpdated event, and idle sessions are
#                        closed after 6 s, before the settle timeout: still a
#                        Fail of SRV-AUD-01
#   queued-key           a wrong key accepted, and no CancelChanges: the
#                        certificate queued by SRV-TXN-10 is never applied
#   accepted-key         the server is asked to apply a wrong key at once, and
#                        says so, as queued-key requires that it does not. Its
#                        library fails to install the key, so the call is
#                        refused (SRV-UPD-02 passes), and the restore of that
#                        server then succeeds in some runs only
#   late-wrong-key       a wrong key accepted, answered after the request
#                        limit: SRV-TXN-10 never applies it
#   late-wrong-key-upd   the same at SRV-UPD-02: nothing that builds on that
#                        Session is applied
#   uncertain-wrong-key  a wrong key accepted, answered with an Uncertain
#                        status: SRV-TXN-10 never applies it
#   slow-apply           a change is in use 18 s after its ApplyChanges, and
#                        each channel and Session of the Auditor raises audit
#                        events meanwhile: SRV-AUD-01 and -02 pass
#   kept-crl-session     a revoked certificate's session stays, and idle
#                        sessions are closed after 6 s: still a Fail
#   delete-noop          an Object that never showed its credential: not a
#                        Pass of SRV-KC-09
#   no-endpoint-cert     the certificate in use is deleted: a Fail, and the
#                        restore is incomplete
#   kept-session         a removed certificate's session stays, and idle
#                        sessions are closed after 6 s: still a Fail
#   idle-handle          an idle file handle stays, and idle sessions are
#                        closed after 6 s: still a Fail
#   silent-add           AddCertificate is never answered: Not tested
#   one-session-restore  one Session: the Auditor holds one at a time, and
#                        the restore passes
#   lost-restore         the admin session is lost for good: the restore fails
#   long-away            a restart of 35 s: the time counts from the response
#   one-session-at-once  one Session, and the change closes its channel:
#                        Not tested, no crash
# Usage: run_faults.sh <bindir> <workdir> <expected-dir> <port>
#   ONLY  run only this one
#   LAST  (set here) a line the server prints at its end: it is then ended
#         with SIGINT, which alone lets it print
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
# KILL: a process stopped by --lose-admin hang does not end on TERM
trap '[ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null; true' EXIT INT TERM

"$B/gdsaudit" server --work "$W/aud" --init-only > /dev/null || exit 2
# two names: push_test_server stores each --trust file under its own
cp "$W/aud/own/cert.der" "$W/auditor-plain.der"
cp "$W/aud/admin/own/cert.der" "$W/auditor-admin.der"

# fault <name> <exit code> <tests> <gdsaudit options> [push_test_server options]
# (exit code 1: the run cannot restore the target; any: 0 or 1, as that is not
# the point)
fault() {
    name=$1
    want=$2
    tests=$3
    opts=$4
    shift 4
    PORT=$((PORT + 1))
    [ -n "$ONLY" ] && [ "$ONLY" != "$name" ] && return
    echo "=== $name: push_test_server $*"
    "$B/push_test_server" --port "$PORT" --pki "$W/pki-$name" \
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
    # shellcheck disable=SC2086 # opts is a list of options
    "$B/gdsaudit" server --url "opc.tcp://127.0.0.1:$PORT" --tofu --work "$W/aud" \
        --allow-changes $opts --only "$tests" --expect "$E/fault_$name.csv" \
        > "$W/$name.tap" 2>&1
    got=$?
    if [ -n "${LAST:-}" ]; then
        kill -INT "$SRV" 2>/dev/null
        i=0
        until grep -q "$LAST" "$W/server-$name.log" || [ $i -gt 100 ]; do
            i=$((i + 1))
            sleep 0.1
        done
    fi
    kill -KILL "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null
    SRV=""
    cat "$W/$name.tap"
    if { [ "$want" != any ] && [ $got -ne "$want" ]; } || [ $got -gt 1 ] || ! grep -q "^# expectations: 0 mismatch" "$W/$name.tap"; then
        echo "FAILED: $name: exit code $got, want $want, or a verdict not as pinned"
        tail -40 "$W/server-$name.log"
        RC=1
    fi
}

CHANGE=SRV-TL-02,SRV-UPD-01,SRV-TXN-03
fault accepted-uri 0 "SRV-TL-02,SRV-UPD-01,SRV-UPD-03,SRV-TXN-03" "--settle-timeout 20" \
    --variant apply-at-once --break update-no-uri-check
fault delete-noop 0 "SRV-KC-01,SRV-KC-09" "" --break kc-delete-noop
fault no-endpoint-cert 1 "SRV-TL-02,SRV-UPD-01,SRV-UPD-13,SRV-RESTORE" "--settle-timeout 10" \
    --break delete-drops-endpoint
fault kept-session 0 "$CHANGE,SRV-WIRE-07" "--settle-timeout 15" \
    --break wire-keep-removed-sessions --session-timeout 6000
fault idle-handle 0 "SRV-TL-02,SRV-TL-18" "--slow --settle-timeout 20" \
    --break no-activity-timeout --session-timeout 6000
fault silent-add 0 "SRV-TL-02,SRV-TL-09" "--request-timeout 5 --settle-timeout 10" \
    --break addcert-silent
grep -q "^# 1 test(s) Not tested because .*AddCertificate (BadTimeout)" "$W/silent-add.tap" ||
    { [ -n "$ONLY" ] && [ "$ONLY" != silent-add ]; } ||
    { echo "FAILED: silent-add: the report does not name the call"; RC=1; }
fault one-session-restore 0 "$CHANGE,SRV-RESTORE" "--settle-timeout 20" \
    --max-sessions 1 --session-timeout 10000
fault lost-restore 1 "$CHANGE,SRV-WIRE-04,SRV-RESTORE" "--request-timeout 5 --settle-timeout 10" \
    --lose-admin hang
fault long-away 0 "$CHANGE" "--settle-timeout 90" --variant restarts --away 35
fault one-session-at-once 0 "SRV-TL-02,SRV-UPD-01" "--settle-timeout 20" \
    --variant apply-at-once --max-sessions 1 --session-timeout 10000

# the ports from 6297: 6291 to 6296 are run_variants.sh's
PORT=$((PORT + 6))
fault queued-uri 0 "SRV-TL-02,SRV-UPD-01,SRV-UPD-03,SRV-TXN-03,SRV-RESTORE" \
    "--settle-timeout 20" --variant no-transactions --break update-no-uri-check
if { [ -z "$ONLY" ] || [ "$ONLY" = queued-uri ]; } &&
    grep -q "put in use a certificate with another ApplicationUri" "$W/server-queued-uri.log"; then
    echo "FAILED: queued-uri: the wrong certificate was applied"
    RC=1
fi
fault kept-crl-session 0 "$CHANGE,SRV-WIRE-08" "--settle-timeout 15" \
    --break wire-crl-no-reeval --session-timeout 6000
# the positive control of queued-uri: the same fault, applied at once
if { [ -z "$ONLY" ] || [ "$ONLY" = accepted-uri ]; } &&
    ! grep -q "put in use a certificate with another ApplicationUri" "$W/server-accepted-uri.log"; then
    echo "FAILED: accepted-uri: the server does not say that it applied the wrong certificate"
    RC=1
fi

# the ports from 6281 again: those runs are over, and this file has no other
# free one
PORT=6280
fault no-audit-event 0 "SRV-AUD-01" "--settle-timeout 15" \
    --break audit-no-trustlist-event --session-timeout 6000
fault queued-key 0 "SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-TXN-10,SRV-TXN-12,SRV-RESTORE" \
    "--settle-timeout 20" --break update-no-key-check --break transactions-no-cancel
# without this the line below would hold for a run that never got to the fault
if { [ -z "$ONLY" ] || [ "$ONLY" = queued-key ]; } &&
    ! grep -q "UpdateCertificate(t-wrongkey) was accepted" "$W/queued-key.tap"; then
    echo "FAILED: queued-key: the wrong certificate was not accepted"
    RC=1
fi
if { [ -z "$ONLY" ] || [ "$ONLY" = queued-key ]; } &&
    grep -q "put in use a certificate whose key" "$W/server-queued-key.log"; then
    echo "FAILED: queued-key: the wrong certificate was applied"
    RC=1
fi
fault accepted-key any "SRV-TL-02,SRV-UPD-01,SRV-UPD-02" "--settle-timeout 10" \
    --variant apply-at-once --break update-no-key-check
if { [ -z "$ONLY" ] || [ "$ONLY" = accepted-key ]; } &&
    ! grep -q "put in use a certificate whose key" "$W/server-accepted-key.log"; then
    echo "FAILED: accepted-key: the server does not say that it was asked to apply a wrong key"
    RC=1
fi
fault late-wrong-key 0 "SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-TXN-10,SRV-RESTORE" \
    "--request-timeout 5 --settle-timeout 20" --break update-wrong-key-late
fault late-wrong-key-upd 0 "SRV-TL-02,SRV-UPD-01,SRV-UPD-02,SRV-TXN-03,SRV-RESTORE" \
    "--request-timeout 5 --settle-timeout 20" --break update-wrong-key-late
for name in late-wrong-key late-wrong-key-upd; do
    [ -n "$ONLY" ] && [ "$ONLY" != $name ] && continue
    if grep -q "put in use a certificate whose key" "$W/server-$name.log"; then
        echo "FAILED: $name: the wrong certificate was applied"
        RC=1
    fi
done
LAST="^session events raised: "
fault slow-apply 0 "SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-AUD-01,SRV-AUD-02" \
    "--settle-timeout 60" --apply-delay 18 --session-events
LAST=
# without these the verdicts would also hold with no change late and no event
# to drop: more events than the Auditor holds (128)
if [ -z "$ONLY" ] || [ "$ONLY" = slow-apply ]; then
    if ! grep -q -e "--apply-delay: put in use" "$W/server-slow-apply.log"; then
        echo "FAILED: slow-apply: no change was delayed"
        RC=1
    fi
    n=$(sed -n 's/^session events raised: //p' "$W/server-slow-apply.log")
    if [ "${n:-0}" -le 128 ]; then
        echo "FAILED: slow-apply: ${n:-no} session events raised, more than 128 expected"
        RC=1
    fi
fi
fault uncertain-wrong-key 0 "SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-TXN-10,SRV-RESTORE" \
    "--settle-timeout 20" --break update-wrong-key-uncertain
if [ -z "$ONLY" ] || [ "$ONLY" = uncertain-wrong-key ]; then
    if ! grep -q "UpdateCertificate(t-wrongkey) -> Uncertain" "$W/uncertain-wrong-key.tap"; then
        echo "FAILED: uncertain-wrong-key: the answer was not Uncertain"
        RC=1
    fi
    if grep -q "put in use a certificate whose key" "$W/server-uncertain-wrong-key.log"; then
        echo "FAILED: uncertain-wrong-key: the wrong certificate was applied"
        RC=1
    fi
fi

[ $RC -eq 0 ] && echo "the pinned verdicts"
exit $RC
