#!/bin/sh
# gdsaudit-gui --clicks (ui/clicks.c) on a virtual display, against a
# push_test_server, with plans, saved targets and stored runs made here.
# Usage: run_gui_clicks.sh <bindir> <workdir> <xvfb-run>
#   PUSH_PORT  port (default 6251)
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../../tests/listening.sh" # listening()
B=$(cd "$1" && pwd)
XVFB=$3
rm -rf "$2"
mkdir -p "$2"
chmod 700 "$2"
W=$(cd "$2" && pwd)
PORT=${PUSH_PORT:-6251}
SERVER=
trap '[ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null; true' EXIT INT TERM
export XDG_CONFIG_HOME="$W/config" XDG_DATA_HOME="$W/data"

# same fixture as profile_server/run_vs_push.sh
"$B/gdsaudit" server --work "$W/auditor" --init-only || exit 2
# distinct file names: the target's PKI store keys files by name
cp "$W/auditor/own/cert.der" "$W/auditor-plain.der"
cp "$W/auditor/admin/own/cert.der" "$W/auditor-admin.der"
printf 'operator\n' > "$W/user.pw"
chmod 600 "$W/user.pw"
"$B/push_test_server" --port "$PORT" --pki "$W/pki" \
    --trust "$W/auditor-plain.der" --trust "$W/auditor-admin.der" \
    --admin-cert "$W/auditor-admin.der" --user operator:operator > "$W/server.log" 2>&1 &
SERVER=$!
i=0
until listening "$W/server.log"; do
    i=$((i + 1))
    if [ $i -gt 100 ]; then echo "push_test_server did not start:"; cat "$W/server.log"; exit 2; fi
    sleep 0.1
done

"$XVFB" -a "$B/gdsaudit-gui" --clicks "$W"
