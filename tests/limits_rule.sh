#!/bin/sh
# OpenGDS - every client and server that src and tools/auditor make with
# open62541 gets the limits on a message (src/common/ua_limits.h).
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
# also FILE REGEX LIMITED: a file with a line like REGEX has one with LIMITED
also() {
    grep -qE "$2" "$1" || return 0
    grep -qF "$3" "$1" && return 0
    echo "$1: a line like $2 and none with $3"
    return 1
}
# The Auditor's own servers are left out, by name: its stand-ins (selftest/,
# fake_gds.c, mock_gds.c) and its probe server (probe.c) play a peer, faults
# included
files=$(find src tools/auditor -name '*.c' ! -path 'tools/auditor/selftest/*' \
             ! -path tools/auditor/profile_client/fake_gds.c \
             ! -path tools/auditor/profile_client/mock_gds.c \
             ! -path tools/auditor/profile_client/probe.c | sort)
[ -n "$files" ] || { echo "no source files under $1" >&2; exit 1; }
bad=0
clients=0
for f in $files; do
    rule "$f" 'UA_ClientConfig_setDefault(' 'gds_ua_limits_client(' || bad=1
    rule "$f" 'UA_Client_new(' 'gds_ua_limits_client(' || bad=1
    rule "$f" 'UA_ServerConfig_setBasics' 'gds_ua_limits_server(' || bad=1
    also "$f" 'UA_ClientConfig_setDefaultEncryption\(' 'gds_ua_limits_client(' || bad=1
    also "$f" 'UA_ServerConfig_set(Default|Minimal)[A-Za-z_]*\(|UA_Server_new\(' \
         'gds_ua_limits_server(' || bad=1
    clients=$((clients + $(grep -cF 'UA_ClientConfig_setDefault(' "$f")))
done
# the rule has something to check
[ "$clients" -gt 0 ] || { echo "no client configuration found"; bad=1; }
exit $bad
