#!/bin/sh
# The rule of tests/sdk: each program is one file on the public API of
# open62541 and OpenSSL, with nothing of OpenGDS.
# Usage: check_rule.sh <source-dir> <rule-dir> <open62541-include>
#        <openssl-include> <program>...
# SPDX-License-Identifier: MPL-2.0
set -u
SRC=$1
RULE=$2
O6=$3
SSL=$4
shift 4

bad=0
fail() {
    echo "sdk_apps_rule: $1: $2"
    bad=1
}
std="assert ctype dirent errno fcntl inttypes limits signal stdbool stddef stdint stdio stdlib string time unistd sys/stat sys/types"

for t in "$@"; do
    f="$RULE/$t.txt"
    [ -f "$f" ] || { fail "$f" "no such file"; continue; }
    link=$(sed -n 's/^link=//p' "$f")
    inc=$(sed -n 's/^include=//p' "$f")
    sources=$(sed -n 's/^sources=//p' "$f")
    [ "$link" = "open62541::open62541" ] || fail "$t" "links '$link', not open62541::open62541 alone"
    [ "$sources" = "$t.c" ] || fail "$t" "its sources are '$sources', not $t.c alone"
    ifs=$IFS
    IFS=';'
    for d in $inc; do
        [ "$d" = "$O6" ] || [ "$d" = "$SSL" ] || fail "$t" "include directory $d"
    done
    IFS=$ifs
    c="$SRC/$t.c"
    [ -f "$c" ] || { fail "$c" "no such file"; continue; }
    # every #include line, also one written as "# include"
    while IFS= read -r line; do
        name=$(printf '%s\n' "$line" | sed -n 's/^[[:space:]]*#[[:space:]]*include[[:space:]]*<\([^>]*\)>.*/\1/p')
        case $name in
        '') fail "$c" "not an include in angle brackets: $line" ;;
        *..*) fail "$c" "include path with '..': $name" ;;
        open62541/* | openssl/*) ;;
        *)
            ok=0
            for s in $std; do [ "$name" = "$s.h" ] && ok=1; done
            [ "$ok" = 1 ] || fail "$c" "includes <$name>"
            ;;
        esac
    done <<INCLUDES
$(grep '^[[:space:]]*#[[:space:]]*include' "$c")
INCLUDES
done
exit $bad
