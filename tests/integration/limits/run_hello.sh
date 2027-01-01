#!/bin/sh
# The Hello of the command line clients says the limits of OpenGDS's messages
# (common/limits.h): buffers of 65536 bytes, MaxMessageSize 1310720,
# MaxChunkCount 320.
# Usage: run_hello.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6490}
URL="opc.tcp://127.0.0.1:$PORT"
WANT="65536 65536 1310720 320"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM

fail() {
    echo "HELLO TEST FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -20 "$l"; }; done
    exit 1
}

printf 'secret\n' > "$W/user.pw"
chmod 600 "$W/user.pw"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=hello -days 1 -keyout "$W/key.pem" \
    -outform DER -out "$W/trust.der" > "$W/openssl.log" 2>&1 || fail "openssl req"

"$B/tests/integration/limits/hello_sink" "$PORT" > "$W/sink.log" 2>&1 &
PID=$!
i=0
until grep -q '^ready$' "$W/sink.log"; do
    i=$((i + 1))
    kill -0 "$PID" 2>/dev/null || fail "hello_sink exited"
    [ $i -gt 100 ] && fail "hello_sink did not start in 10 s"
    sleep 0.1
done

# check <client> <hellos before>: every new Hello says the limits
check() {
    got=$(grep -v '^ready$' "$W/sink.log" | tail -n +$(($2 + 1)))
    [ -n "$got" ] || fail "$1 sent no Hello"
    echo "$got" | grep -v "^$WANT\$" && fail "$1: the Hello does not say $WANT"
    echo "$1: $WANT"
}
hellos() { grep -vc '^ready$' "$W/sink.log"; }

n=$(hellos)
timeout 30 "$B/src/daemon/gdsadm" watch --url "$URL" --user someone --password-file "$W/user.pw" \
    --trust "$W/trust.der" --seconds 5 > "$W/watch.log" 2>&1
rc=$?
[ $rc -ne 0 ] && [ $rc -ne 124 ] || fail "gdsadm watch: exit $rc"
check "gdsadm watch" "$n"

n=$(hellos)
timeout 30 "$B/tools/auditor/gdsaudit" discover --url "$URL" > "$W/discover.log" 2>&1
[ $? -ne 124 ] || fail "gdsaudit discover did not end"
check "gdsaudit discover" "$n"
echo "HELLO TEST OK"
