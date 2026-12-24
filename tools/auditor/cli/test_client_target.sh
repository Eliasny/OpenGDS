#!/bin/sh
# The client profile's run_started event names the fake GDS and its port.
# No trigger, so every test is Not tested (exit 3).
# Usage: test_client_target.sh <gdsaudit> <workdir>
#   GDS_PORT  the fake GDS (default 6241; the probe server has the next one)
# SPDX-License-Identifier: MPL-2.0
set -u
A=$1
mkdir -p "$2"
W=$(cd "$2" && pwd)
rm -rf "$W/work" "$W/e.jsonl"
PORT=${GDS_PORT:-6241}
fail() { echo "FAIL: $*"; echo "--- output"; cat "$W/out.log"; echo "--- events"; cat "$W/e.jsonl"; exit 1; }

"$A" client --listen "$PORT" --work "$W/work" --events "$W/e.jsonl" --only CLI-CSR-01 \
    > "$W/out.log" 2>&1
RC=$?
[ $RC -eq 3 ] || fail "exit $RC"
head -n 1 "$W/e.jsonl" | grep -qF "\"target\":\"fake GDS on port $PORT\"" ||
    fail "the first event does not name the target"
echo "ok: the run names its target"
