#!/bin/sh
# gdsaudit-gui --clicks (ui/clicks.c) on a virtual display, against a
# push_test_server, with plans, saved targets and stored runs made here.
# Usage: run_gui_clicks.sh <bindir> <workdir> <xvfb-run>
#   PUSH_PORT  port (default 6253)
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../../tests/listening.sh" # listening()
B=$(cd "$1" && pwd)
XVFB=$3
rm -rf "$2"
mkdir -p "$2"
chmod 700 "$2"
W=$(cd "$2" && pwd)
PORT=${PUSH_PORT:-6253}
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

URL="opc.tcp://127.0.0.1:$PORT"
# the plan the window starts with, and a plan file of its own
plan() { # file, extra top-level lines, tests.only
    printf 'profile = "server"\n%s\n[target]\nurl = "%s"\ntofu = true\n' "$2" "$URL" > "$1"
    printf '[identity]\nwork = "%s"\nuser = "operator"\npassword_file = "%s"\n' \
        "$W/auditor" "$W/user.pw" >> "$1"
    printf '[tests]\nonly = "%s"\n' "$3" >> "$1"
}
mkdir -p "$XDG_CONFIG_HOME/gdsaudit"
# (its name is one that the version before took from a saved target)
plan "$XDG_CONFIG_HOME/gdsaudit/last-plan.toml" 'name = "Old box"' SRV-TL
plan "$W/line3.toml" 'name = "Line 3"' SRV-SEC
plan "$W/full.toml" 'preset = "full"' SRV
echo 'allow_changes = true' >> "$W/full.toml"
printf 'profile = "client"\n[identity]\nwork = "%s"\n' "$W/auditor" > "$W/client.toml"
plan "$W/cert.toml" 'preset = "certification"' SRV
echo 'allow_changes = true' >> "$W/cert.toml"
# a GDS plan with two CRLs (opened, never run)
printf 'profile = "gds"\n[target]\nurl = "%s"\ntrust = ["ca.der"]\ncrl = ["a.crl", "b.crl"]\n' \
    "$URL" > "$W/gds.toml"
printf '[identity]\nwork = "%s"\n' "$W/auditor" >> "$W/gds.toml"

# saved targets, one for a device and one for a client; the device's as the
# version before wrote it, with its name as the plan's
printf '[Push box]\nprofile=server\nname=Push box\nurl=%s\ntofu=true\nwork=%s\n\n' "$URL" "$W/auditor" \
    > "$XDG_CONFIG_HOME/gdsaudit/targets.ini"
printf '[Bench client]\nprofile=client\nlisten_port=4999\nwork=%s\n' "$W/auditor" \
    >> "$XDG_CONFIG_HOME/gdsaudit/targets.ini"

# stored runs: what headless read-only runs leave
for run in 20260101-000000-server 20260102-000000-server; do
    d="$XDG_DATA_HOME/gdsaudit/runs/$run"
    mkdir -p "$d"
    "$B/gdsaudit" server --url "$URL" --tofu --work "$W/auditor" --user operator \
        --user-password-file "$W/user.pw" --only SRV-SEC --events "$d/events.jsonl" > "$d/output.log" 2>&1
    rc=$?
    if [ $rc -ne 0 ] && [ $rc -ne 1 ] && [ $rc -ne 3 ]; then cat "$d/output.log"; exit 2; fi
done

"$XVFB" -a "$B/gdsaudit-gui" --clicks "$W"
