#!/bin/sh
# Every thread of opengdsd is inside its sandbox: opengdsd with opengds-signer,
# the push engine and the renewal of its own certificate, so that every kind of
# thread exists, and then what /proc says of each.
# Landlock has no line in /proc; seccomp stands for both, because one call
# (gds_sandbox_apply) applies both to the same thread.
# Ends as skipped (77) where opengdsd puts no seccomp filter on itself.
# Usage: run_sandbox_threads.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6404}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
# the server thread, the signing worker, two push workers, the push engine's
# timer and the renewal of the own certificate
THREADS=6

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; true; }
trap cleanup EXIT INT TERM

fail() {
    echo "SANDBOX THREADS FAILED: $1"
    [ -f "$W/gds.log" ] && { echo "--- tail of $W/gds.log"; tail -40 "$W/gds.log"; }
    exit 1
}
skip() {
    echo "skipped: $1"
    exit 77
}
# field <name> <status file>
field() { awk -v name="$1:" '$1 == name { print $2 }' "$2"; }

[ -r /proc/self/status ] || skip "no /proc here"

printf 'secret\n' > "$W/admin.pw"
printf 'sandbox-threads-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:sandbox-threads:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
push = true
push_concurrency = 2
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

# A container's own filter shows as "Seccomp: 2" too, so the log has to say
# that opengdsd added one.
MODE=$(field Seccomp "/proc/$PID/status")
[ "$MODE" = 2 ] || skip "the main thread has Seccomp ${MODE:-unknown}, not 2"
grep -q "opengdsd: sandbox: .*seccomp on" "$W/gds.log" \
    || skip "$(grep 'sandbox:' "$W/gds.log" || echo 'opengdsd reports no sandbox')"

# until all are there and no more come: at most 10 s
i=0
last=0
while :; do
    set -- "/proc/$PID/task"/*
    [ $# -ge $THREADS ] && [ $# = "$last" ] && break
    last=$#
    i=$((i + 1))
    [ $i -gt 100 ] && fail "$# threads after 10 s, expected $THREADS"
    sleep 0.1
done
[ $# = $THREADS ] || fail "$# threads, expected $THREADS"

# Seccomp_filters (Linux 5.9) tells opengdsd's filter from a container's alone
FILTERS=$(field Seccomp_filters "/proc/$PID/status")
outside=0
for t in "$@"; do
    mode=$(field Seccomp "$t/status")
    privs=$(field NoNewPrivs "$t/status")
    filters=$(field Seccomp_filters "$t/status")
    if [ "$mode" != 2 ] || [ "$privs" != 1 ] || [ "$filters" != "$FILTERS" ]; then
        echo "outside the sandbox: thread ${t##*/} ($(cat "$t/comm")): Seccomp $mode," \
            "NoNewPrivs $privs, ${filters:-unknown} filters (main thread: ${FILTERS:-unknown})"
        outside=$((outside + 1))
    fi
done
[ $outside = 0 ] || fail "$outside of $# threads outside the sandbox"

kill -TERM "$PID"
wait "$PID" || fail "opengdsd did not exit cleanly on SIGTERM"
PID=""
echo "SANDBOX THREADS PASSED: $# threads"
