#!/bin/sh
# Read-only runs of the server profile in which the Auditor's own admin
# connection fails. That says nothing about the target: the tests are Not
# tested, none is a Fail, and the exit code is 3.
#   refused  the target does not trust the admin identity
# The other runs lose the open admin session (push_test_server --lose-admin):
#   killed   the target's process dies
#   closed   the target ends the session
#   hanging  the target answers no more (about 100 s: each test waits for its
#            own timeout)
# The last runs write to the target (--allow-changes):
#   slow     CreateSigningRequest takes 7 s: within --request-timeout (30 s),
#            so SRV-CSR-01 passes
#   stall    the target keeps the session of a removed certificate and answers
#            nothing for 8 s while SRV-WIRE-07 watches it: still a Fail
#   silent   the same for 17 s, past --settle-timeout 10: whether the session
#            is open is not known, SRV-WIRE-07 is Not tested
#   norole   the target trusts the admin identity but does not give it the
#            SecurityAdmin Role: Not tested
#   few      the target allows two Sessions, and the one that ApplyChanges cut
#            off still counts: SRV-TXN-11 gets no second one. It is Not tested,
#            and the target gets its snapshot back
#   one      the target allows one Session: the tests that need a second are
#            Not tested, none is a Fail, and the snapshot comes back
# The same losses in a run that writes (--allow-changes), verdicts pinned:
#   lost-hang, lost-close  no Fail, and no verdict that the loss could have made
# Two more runs have no target at all: nobody listens, so nothing is run and
# the exit code is 2, with --tofu and with --server-cert.
# Usage: run_own_connection.sh <bindir> <workdir> <expected-dir> <port> [writes]
#   writes: only the runs "one" and "lost-*", which are a test of their own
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
RC=0
SRV=""
# KILL: a process stopped by --lose-admin hang does not end on TERM
trap '[ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null; true' EXIT INT TERM

"$B/gdsaudit" server --work "$W/aud" --init-only > /dev/null || exit 2
# two names: push_test_server stores each --trust file under its own
cp "$W/aud/own/cert.der" "$W/auditor-plain.der"
cp "$W/aud/admin/own/cert.der" "$W/auditor-admin.der"

# start <name> [options]: a fresh push_test_server on the next port that
# trusts the Auditor's plain identity
start() {
    name=$1
    shift
    PORT=$((PORT + 1))
    "$B/push_test_server" --port "$PORT" --pki "$W/pki-$name" \
        --trust "$W/auditor-plain.der" "$@" > "$W/server-$name.log" 2>&1 &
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
}
# start_losing <name> <how>: it trusts the admin identity as well and loses
# its session when SRV-SEC-06 closes the anonymous one
start_losing() {
    start "$1" --trust "$W/auditor-admin.der" --admin-cert "$W/auditor-admin.der" \
        --lose-admin "$2"
}
stop() {
    kill -KILL "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null
    SRV=""
}
failed() { # failed <name> <message>
    echo "FAILED: $1: $2"
    cat "$W/$1.tap"
    RC=1
}
# audit <name> <exit code> [options]: a read-only run, TAP into <name>.tap
audit() {
    name=$1
    want=$2
    shift 2
    "$B/gdsaudit" server --url "opc.tcp://127.0.0.1:$PORT" --tofu --work "$W/aud" "$@" \
        > "$W/$name.tap" 2>&1
    got=$?
    [ $got -eq "$want" ] || failed "$name" "exit code $got, want $want"
}
# not_tested <name> <test> <evidence>: that test is Not tested, for this reason
not_tested() {
    grep -A1 " - $2 " "$W/$1.tap" | grep -q "verdict: not_tested ([0-9]* ms) $3" ||
        failed "$1" "$2 should be not_tested with \"$3\""
}

if [ "${5:-}" = writes ]; then
    echo "=== one: the target allows one session"
    start one --trust "$W/auditor-admin.der" --admin-cert "$W/auditor-admin.der" --max-sessions 1
    audit one 3 --allow-changes --only SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-TXN-11
    stop
    if grep -q "verdict: fail" "$W/one.tap"; then
        failed one "a test failed"
    fi
    grep -q "^# restore: snapshot pushed back and applied" "$W/one.tap" ||
        failed one "the snapshot was not restored"

LOSING=SRV-SEC-03,SRV-SEC-04,SRV-SEC-05,SRV-SEC-06,SRV-TL-02,SRV-UPD-01,SRV-UPD-10
LOSING=$LOSING,SRV-TXN-01,SRV-TXN-03,SRV-TXN-04,SRV-TXN-10,SRV-KC-01,SRV-KC-02
    # write runs that lose the admin session. close: the next test opens a new one
    for how in hang close; do
        echo "=== lost-$how: a run that writes loses its session"
        start_losing "lost-$how" "$how"
        audit "lost-$how" 0 --allow-changes --request-timeout 5 --settle-timeout 10 \
            --only "$LOSING" --expect "$E/own_connection_lost_$how.csv"
        stop
        if grep -q "verdict: fail" "$W/lost-$how.tap"; then
            failed "lost-$how" "a test failed"
        fi
    done
    [ $RC -eq 0 ] && echo "one session, or the session lost in a write run: no Fail"
    exit $RC
fi

# nobody <name> [options]: a port no test listens on
nobody() {
    name=$1
    shift
    "$B/gdsaudit" server --url "opc.tcp://127.0.0.1:$NOBODY" --work "$W/aud" "$@" \
        > "$W/$name.tap" 2>&1
    got=$?
    [ $got -eq 2 ] || failed "$name" "exit code $got, want 2"
    grep -q "^target opc.tcp://127.0.0.1:$NOBODY: no answer to GetEndpoints -> Bad" "$W/$name.tap" ||
        failed "$name" "no line with the address and the status"
    if grep -qE "^(not )?ok " "$W/$name.tap"; then
        failed "$name" "tests were run"
    fi
}
echo "=== nobody listens"
NOBODY=$((PORT + 19))
nobody absent-tofu --tofu
nobody absent-cert --server-cert "$W/auditor-plain.der"

echo "=== refused: the target does not trust the admin identity"
start refused
audit refused 3
audit refused-pins 0 --expect "$E/own_connection_refused.csv"
stop
not_tested refused SRV-REJ-03 "setup: admin session -> Bad"
not_tested refused SRV-REJ-04 "setup: admin session -> Bad"

echo "=== killed: the connection breaks"
start_losing killed kill
audit killed 3 --only SRV-SEC-06,SRV-REJ-03
stop
not_tested killed SRV-REJ-03 "GetRejectedList -> Bad[A-Za-z]*Closed (no answer"

echo "=== closed: the target ends the session"
start_losing closed close
audit closed 3 --only SRV-SEC-06,SRV-REJ-03
stop
not_tested closed SRV-REJ-03 "GetRejectedList -> BadSession[A-Za-z]* (no answer"

echo "=== hanging: the target answers no more"
start_losing hanging hang
# 5 s for each answer that never comes, not 30
audit hanging 0 --request-timeout 5 --expect "$E/own_connection_lost.csv"
stop
# still on the first session: each test made its own call and got no answer
not_tested hanging SRV-REJ-04 "DefaultApplicationGroup GetRejectedList -> BadTimeout (no answer"

echo "=== slow: CreateSigningRequest takes 7 s"
start slow --trust "$W/auditor-admin.der" --admin-cert "$W/auditor-admin.der" --slow-csr 7
audit slow 0 --allow-changes --only SRV-CSR-01
stop
grep -q "^ok [0-9]* - SRV-CSR-01 " "$W/slow.tap" || failed slow "SRV-CSR-01 did not pass"

# watch <name> <stall> <settle> <exit code>: SRV-WIRE-07 (it builds on
# SRV-TL-02 to SRV-TXN-03) against a target that keeps the session and stops answering
watch() {
    start "$1" --trust "$W/auditor-admin.der" --admin-cert "$W/auditor-admin.der" \
        --break wire-keep-removed-sessions --stall "$2"
    audit "$1" "$4" --allow-changes --only SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-WIRE-07 \
        --settle-timeout "$3"
    stop
    grep -q "^# restore: snapshot pushed back and applied" "$W/$1.tap" ||
        failed "$1" "the snapshot was not restored"
}
echo "=== stall: no answer for 8 s, then the session is still there"
watch stall 8 15 1
grep -A1 " - SRV-WIRE-07 " "$W/stall.tap" |
    grep -q "verdict: fail ([0-9]* ms) .* is still open after the settle timeout" ||
    failed stall "SRV-WIRE-07 should be fail with \"still open after the settle timeout\""

echo "=== silent: no answer past the settle timeout"
watch silent 17 10 3
not_tested silent SRV-WIRE-07 "the session of peer-good .*: no answer to a Read for"

echo "=== norole: the admin identity has no SecurityAdmin Role"
start norole --trust "$W/auditor-admin.der"
audit norole 3 --allow-changes
stop
if grep -q "^not ok " "$W/norole.tap"; then
    failed norole "a test failed"
fi
# the pins hold the verdicts; a second run, on a target of its own, checks them
start norole-pins --trust "$W/auditor-admin.der"
audit norole-pins 0 --allow-changes --expect "$E/own_connection_norole.csv"
stop
not_tested norole SRV-REJ-03 "setup: admin session -> BadUserAccessDenied"

echo "=== few: the target allows two sessions"
start few --trust "$W/auditor-admin.der" --admin-cert "$W/auditor-admin.der" --max-sessions 2
audit few 3 --allow-changes --only SRV-TL-02,SRV-UPD-01,SRV-TXN-03,SRV-TXN-11
stop
not_tested few SRV-TXN-11 "setup: t-good2 .* -> BadTooManySessions"
grep -q "^# restore: snapshot pushed back and applied" "$W/few.tap" ||
    failed few "the snapshot was not restored"

[ $RC -eq 0 ] && echo "own connection refused or lost: Not tested, no verdict about the target"
exit $RC
