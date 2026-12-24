#!/bin/sh
# What the mock GDS does with its records (test_mock_records).
# Usage: run_mock_records.sh <bindir> <test_mock_records> <workdir> <port>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../../tests/listening.sh" # listening()
B=$(cd "$1" && pwd)
T=$2
rm -rf "$3"
mkdir -p "$3"
W=$(cd "$3" && pwd)
PORT=$4
GDS=""
trap '[ -n "$GDS" ] && kill "$GDS" 2>/dev/null; true' EXIT INT TERM

# full: with UnregisterApplication
"$B/mock_gds" --port "$PORT" --ca-dir "$W/ca" --user registrar:secret --break full \
    > "$W/mock_gds.log" 2>&1 &
GDS=$!
i=0
until listening "$W/mock_gds.log"; do
    i=$((i + 1))
    if [ $i -gt 100 ]; then echo "mock GDS did not start:"; cat "$W/mock_gds.log"; exit 2; fi
    sleep 0.1
done
"$T" "opc.tcp://127.0.0.1:$PORT" "$W/ca"
RC=$?
[ $RC -eq 0 ] || tail -20 "$W/mock_gds.log"
exit $RC
