#!/bin/sh
# OpenGDS - every configuration of open62541 gets the limits on a message
# (src/common/ua_limits.h): a client in src and tools/auditor, a server in src.
# The Auditor's own servers stand in for a faulty peer and are left out.
# Usage: limits_rule.sh SOURCE_DIR
# SPDX-License-Identifier: MPL-2.0
set -u
cd "$1" || exit 1
# rule FILE MADE LIMITED: as many lines with LIMITED as with MADE, or more
rule() {
    made=$(grep -cF "$2" "$1")
    limited=$(grep -cF "$3" "$1")
    [ "$limited" -ge "$made" ] && return 0
    echo "$1: $made lines with $2 but $limited with $3"
    return 1
}
files=$(find src tools/auditor -name '*.c' ! -path 'tools/auditor/selftest/*' \
             ! -name fake_gds.c ! -name probe.c ! -name mock_gds.c | sort)
[ -n "$files" ] || { echo "no source files under $1" >&2; exit 1; }
bad=0
clients=0
for f in $files; do
    rule "$f" 'UA_ClientConfig_setDefault(' 'gds_ua_limits_client(' || bad=1
    clients=$((clients + $(grep -cF 'UA_ClientConfig_setDefault(' "$f")))
    case $f in
    src/*) rule "$f" 'UA_ServerConfig_setBasics' 'gds_ua_limits_server(' || bad=1 ;;
    esac
done
# the rule has something to check
[ "$clients" -gt 0 ] || { echo "no client configuration found"; bad=1; }
exit $bad
