#!/bin/sh
# The Auditor looks at the dates of its own and the administrator's identity
# before it connects: outside the validity period is exit code 2, less than
# 30 days left is a note. No target: the URL is one nobody listens on.
# Usage: test_identity.sh <gdsaudit> <test_identity> <workdir>
# SPDX-License-Identifier: MPL-2.0
set -u
A=$1
T=$2
rm -rf "$3"
mkdir -p "$3"
W=$(cd "$3" && pwd)
URL=opc.tcp://127.0.0.1:1
fail() { echo "FAIL: $*"; echo "--- stdout"; cat "$W/out"; echo "--- stderr"; cat "$W/err"; exit 1; }
# redate <cert> <key> <from> <to>: days from now
redate() { "$T" redate "$1" "$2" "$3" "$4" || exit 1; }
day() { date -u -d "$1 days" +%Y-%m-%d; }

# run <profile> [options]: exit code in RC
run() {
    profile=$1
    shift
    if [ "$profile" = gds ]; then
        set -- gds --url $URL --trust "$W/w/own/cert.der" "$@"
    else
        set -- server --url $URL --tofu "$@"
    fi
    "$A" "$@" --work "$W/w" > "$W/out" 2> "$W/err"
    RC=$?
}
# stops <line on stderr>: the run ended on the certificate, before any connection
stops() {
    [ $RC -eq 2 ] || fail "exit $RC"
    grep -qxF "$1" "$W/err" || fail "stderr has no line: $1"
    ! grep -q GetEndpoints "$W/err" || fail "the target was called"
}
# goes_on: it got as far as the target
goes_on() { grep -q "no answer to GetEndpoints" "$W/err" || fail "the run did not go on"; }
REMEDY="run gdsaudit again and put the new certificate on the target's trust list"

"$A" server --work "$W/w" --init-only > "$W/out" 2> "$W/err" || fail "--init-only"
own=$W/w/own
adm=$W/w/admin/own

run server
goes_on
! grep -q expires "$W/out" || fail "a note for a fresh certificate"

redate "$own/cert.der" "$own/key.der" -40 10
for profile in server gds; do
    run $profile
    goes_on
    grep -qxF "# the Auditor's certificate $own/cert.der expires on $(day 10)" "$W/out" ||
        fail "$profile: no note with 10 days left"
done

redate "$own/cert.der" "$own/key.der" -40 -10
for profile in server gds; do
    run $profile
    stops "the Auditor's certificate $own/cert.der expired on $(day -10): delete $own, $REMEDY"
done

redate "$own/cert.der" "$own/key.der" 10 40
run server
stops "the Auditor's certificate $own/cert.der is not valid before $(day 10): check this computer's clock, or delete $own, $REMEDY"

redate "$own/cert.der" "$own/key.der" -40 400
redate "$adm/cert.der" "$adm/key.der" -40 -10
run server
stops "the Auditor's certificate $adm/cert.der expired on $(day -10): delete $adm, $REMEDY"

# with a user name for the administrator that certificate is not used
printf 'secret\n' > "$W/pw"
run server --admin-user admin --admin-password-file "$W/pw"
goes_on

cp "$adm/cert.der" "$W/given.der"
cp "$adm/key.der" "$W/given.key.der"
run server --admin-cert "$W/given.der" --admin-key "$W/given.key.der"
stops "the certificate given with --admin-cert $W/given.der expired on $(day -10): give a valid one with --admin-cert and --admin-key and put it on the target's trust list"
echo "ok: the dates of the identities are checked before the first connection"
