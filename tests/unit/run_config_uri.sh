#!/bin/sh
# opengdsd does not start when application_uri is no URI: exit 2, the line and
# the value, and nothing created
# Usage: run_config_uri.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)

fail() {
    echo "CONFIG URI TEST FAILED: $1"
    cat "$W/err.txt"
    exit 1
}

# everything a start needs, so that only the value stops it
printf 'secret\n' > "$W/admin.pw"
printf 'config-uri-test-ca-passphrase\n' > "$W/ca.pw"
CRED=$("$B/src/daemon/gdsadm" hash-password < "$W/admin.pw") || exit 1
echo "admin DiscoveryAdmin $CRED" > "$W/users"
chmod 600 "$W/admin.pw" "$W/ca.pw" "$W/users"

refused() { # refused <value> <value as printed>
    cat > "$W/opengds.conf" <<CONF
# line 2 is the one at fault
application_uri = $1
port = 0
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
ca_passphrase_file = $W/ca.pw
CONF
    # one that starts all the same is stopped, and the status is then 124
    timeout 60 "$B/src/daemon/opengdsd" --config "$W/opengds.conf" > "$W/err.txt" 2>&1
    rc=$?
    [ $rc -eq 2 ] || fail "'$1': exit status $rc, not 2"
    want="opengdsd: $W/opengds.conf:2: application_uri '$2' refused: it must be a URI, \
for example urn:plant:gds: printable ASCII without spaces, with a ':', at most 1023 characters"
    [ "$(cat "$W/err.txt")" = "$want" ] || fail "'$1': not the message '$want'"
    [ ! -e "$W/data" ] && [ ! -e "$W/ca" ] || fail "'$1': data_dir or ca_dir was created"
}

refused mygds mygds
# a byte that is not ASCII, and more than 80 bytes
a76=$(printf '%076d' 0 | tr 0 a)
refused "$(printf 'urn:\303\244')$a76" "urn:??$(printf '%.74s' "$a76")..."
echo "CONFIG URI TEST PASSED"
