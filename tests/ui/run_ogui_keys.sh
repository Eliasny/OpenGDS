#!/bin/sh
# The shell's keyboard shortcuts with real key presses: test_ogui_shell.c
# ("--keys") opens the window and checks what each key did; this script
# sends the keys with xdotool, on the display of xvfb-run. No window
# manager runs there, so the script gives a window the keyboard itself.
# Each step ends with F12, which the test takes as "check now".
# Usage: run_ogui_keys.sh <test_ogui_shell> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
TEST=${1:?test program}
W=${2:?work dir}

rm -rf "$W"
mkdir -p "$W"
LOG="$W/keys.log"
PID=""
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "UI KEYS TEST FAILED: $1"
    cat "$LOG"
    exit 1
}

"$TEST" --keys > "$LOG" 2>&1 &
PID=$!

ready() { # ready <step>: the test has set the window up for it
    i=0
    until grep -q "^READY $1\$" "$LOG"; do
        kill -0 "$PID" 2>/dev/null || fail "the test ended before step $1"
        i=$((i + 1))
        [ $i -gt 300 ] && fail "step $1 did not begin in 30 s"
        sleep 0.1
    done
}
focus() { # focus <title>: give that window the keyboard
    i=0
    while :; do
        id=$(xdotool search --name "^$1\$" 2>/dev/null | head -1)
        if [ -n "$id" ] && xdotool windowfocus "$id" 2>/dev/null &&
            [ "$(xdotool getwindowfocus 2>/dev/null)" = "$id" ]; then
            return 0
        fi
        i=$((i + 1))
        [ $i -gt 100 ] && fail "the window \"$1\" did not take the keyboard in 10 s"
        sleep 0.1
    done
}

ready 1 # an entry, "hello" selected
focus "Shortcut test"
xdotool key ctrl+c F12
ready 2 # a property's value, "urn" selected
xdotool key ctrl+c F12
ready 3 # a table row
xdotool key ctrl+c F12
ready 4 # an empty entry
xdotool type abc
xdotool key ctrl+f
xdotool type def
xdotool key ctrl+f
xdotool type g
xdotool key F12
ready 5 # the entry again
xdotool key F5 ctrl+q F12
ready 6 # a dialog with an entry
focus "Unregister"
xdotool type ab
xdotool key F5 ctrl+f ctrl+q
xdotool type cd
xdotool key ctrl+a ctrl+c F12

escape() { # escape <step> <title>: the window of that title, then Escape
    ready "$1"
    focus "$2"
    xdotool key Escape
    sleep 0.3 # the window goes; F12 is for the program's own one
    focus "Shortcut test"
    xdotool key F12
}
escape 7 "About"
escape 8 "Remove"
escape 9 "Viewer"
escape 10 "Trust this server."
escape 11 "Register an application"
escape 12 "Sign in"
ready 13 # the Register form, the cursor in Discovery URLs
focus "Register an application"
xdotool key Tab F12
ready 14 # three tabs, the third shown; the x of the first
focus "Shortcut test"
at=$(sed -n 's/^AT //p' "$LOG" | tail -1)
[ -n "$at" ] || fail "no place for the pointer"
# shellcheck disable=SC2086 # two numbers
xdotool mousemove --window "$(xdotool getwindowfocus)" $at click 1
sleep 0.5
xdotool key F12

i=0
while kill -0 "$PID" 2>/dev/null; do
    i=$((i + 1))
    [ $i -gt 300 ] && fail "the test did not end within 30 s of the last keys"
    sleep 0.1
done
wait "$PID"
RC=$?
PID=""
[ $RC = 0 ] || fail "test_ogui_shell --keys"
cat "$LOG"
echo "UI KEYS TEST PASSED"
