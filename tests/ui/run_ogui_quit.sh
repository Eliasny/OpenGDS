#!/bin/sh
# The OpenGDS Manager's end (src/ui/manager): signed in to a real opengdsd,
# it is quit with Ctrl+Q while the server answers, while the server is
# stopped, and while a call to the stopped server is not answered. Each time
# it must be gone soon, with no session thread left for the exit handlers to
# run under (atexit_threads.c).
# Usage: run_ogui_quit.sh <build-dir> <work-dir> <libatexit_threads.so>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
SHIM=${3:?exit handler library}
PORT=${OPENGDS_PORT:-5903}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
MANAGER="$B/src/ui/opengds-manager"
URL="opc.tcp://127.0.0.1:$PORT"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
MP=""
cleanup() {
    [ -n "$MP" ] && kill "$MP" 2>/dev/null
    # a stopped server takes no SIGTERM
    [ -n "$PID" ] && { kill -CONT "$PID" 2>/dev/null; kill "$PID" 2>/dev/null; }
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "UI QUIT TEST FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}

printf 'secret-for-the-ui-quit\n' > "$W/admin.pw"
printf 'ui-quit-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,CertificateAuthorityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:ui-quit:gds
application_name = OpenGDS ui quit
port = $PORT
hostname = 127.0.0.1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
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

# quit <name> <server: run|stop> [refresh]: MS is the time until the program
# itself was done: until its exit handlers ran, or, where it left without
# them, until it was gone.
quit() {
    n=$1 server=$2 first=${3:-}
    # --lost signs in and then waits. verify_asan_link_order: the preloaded
    # library comes before the sanitizer's runtime. detect_leaks: the search
    # takes many seconds and would count into the time (run_manager.sh
    # searches at its quits).
    XDG_CONFIG_HOME="$W/config" GSETTINGS_BACKEND=memory GTK_A11Y=none NO_AT_BRIDGE=1 \
        GSK_RENDERER=cairo GDK_BACKEND=x11 LD_PRELOAD="$SHIM" \
        ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verify_asan_link_order=0:detect_leaks=0" \
        "$MANAGER" --connect "$URL" --user admin --password-file "$W/admin.pw" \
        --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" --lost > "$W/$n.log" 2>&1 &
    MP=$!
    i=0
    until grep -q "^waiting for the connection to end" "$W/$n.log"; do
        i=$((i + 1))
        kill -0 "$MP" 2>/dev/null || fail "$n: the Manager ended before it had signed in"
        [ $i -gt 600 ] && fail "$n: no sign-in in 60 s"
        sleep 0.1
    done
    i=0
    while :; do
        id=$(xdotool search --onlyvisible --name "OpenGDS Manager\$" 2>/dev/null | head -1)
        if [ -n "$id" ] && xdotool windowfocus "$id" 2>/dev/null &&
            [ "$(xdotool getwindowfocus 2>/dev/null)" = "$id" ]; then
            break
        fi
        i=$((i + 1))
        [ $i -gt 100 ] && fail "$n: the window did not take the keyboard in 10 s"
        sleep 0.1
    done
    [ "$server" = stop ] && kill -STOP "$PID"
    if [ -n "$first" ]; then
        # F5 first, with time for the worker to begin the call: a call that
        # still waits in the queue at Ctrl+Q is dropped, not waited for
        xdotool key F5
        sleep 1
    fi
    start=$(date +%s%N)
    xdotool key ctrl+q
    i=0
    MS=""
    while kill -0 "$MP" 2>/dev/null; do
        [ -z "$MS" ] && grep -q "^atexit: " "$W/$n.log" &&
            MS=$((($(date +%s%N) - start) / 1000000))
        i=$((i + 1))
        [ $i -gt 900 ] && fail "$n: still there 90 s after Ctrl+Q"
        sleep 0.1
    done
    [ -n "$MS" ] || MS=$((($(date +%s%N) - start) / 1000000))
    wait "$MP" || fail "$n: exit status $?"
    MP=""
    kill -CONT "$PID"
    echo "$n: done after $MS ms"
    cat "$W/$n.log"
    grep -q "session thread(s) still running" "$W/$n.log" &&
        ! grep -q "^atexit: 0 session thread(s)" "$W/$n.log" &&
        fail "$n: the session's thread ran on into the exit handlers"
    # the client's own timeout for a call is 10 s
    [ "$MS" -lt 8000 ] || fail "$n: $MS ms to go"
}

quit answering run
grep -q "^atexit: 0 session" "$W/answering.log" || fail "answering: the exit handler did not run"
quit stopped stop
grep -q "^atexit: 0 session" "$W/stopped.log" || fail "stopped: the exit handler did not run"
# Refresh: its call is not answered, and the thread stays in it
quit pending stop refresh
[ "$MS" -gt 2500 ] || fail "pending: done after $MS ms, so no call was pending"

kill -TERM "$PID"
wait "$PID" || fail "opengdsd did not exit cleanly"
PID=""
echo "UI QUIT TEST PASSED"
