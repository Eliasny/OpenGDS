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
    options=$(sed -n 's/^options=//p' "$f")
    definitions=$(sed -n 's/^definitions=//p' "$f")
    sanitize=$(sed -n 's/^sanitize=//p' "$f")
    [ "$link" = "open62541::open62541" ] || fail "$t" "links '$link', not open62541::open62541 alone"
    [ "$sources" = "$t.c" ] || fail "$t" "its sources are '$sources', not $t.c alone"
    ifs=$IFS
    IFS=';'
    for d in $inc; do
        [ "$d" = "$O6" ] || [ "$d" = "$SSL" ] || fail "$t" "include directory $d"
    done
    # what CMakeLists.txt sets for the two, and what the project sets for every
    # target (cmake/sanitizers.cmake, OPENGDS_FUZZ); anything else, and so any
    # -include, -imacros, -I or -isystem, fails
    for o in $options; do
        case $o in
        -Wall | -Wextra | -Werror | -g) ;;
        -fno-sanitize-recover=all | -fno-omit-frame-pointer | -fno-sanitize=function) ;;
        -fsanitize=fuzzer-no-link) ;;
        "-fsanitize=$sanitize") [ -n "$sanitize" ] || fail "$t" "compile option $o" ;;
        *) fail "$t" "compile option $o" ;;
        esac
    done
    for o in $definitions; do
        [ "$o" = "_DEFAULT_SOURCE" ] || fail "$t" "compile definition $o"
    done
    IFS=$ifs
    c="$SRC/$t.c"
    [ -f "$c" ] || { fail "$c" "no such file"; continue; }
    # a quoted file name, wherever on the line the '#' stands, also as "%:"
    gap='([[:space:]]|/[*]([^*]|[*]+[^*/])*[*]+/)*'
    quoted=$(grep -E "(#|%:)${gap}include(_next)?${gap}\"" "$c")
    [ -z "$quoted" ] || fail "$c" "includes a quoted file name: $quoted"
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
