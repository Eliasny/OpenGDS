#!/bin/sh
# An SDK client (tests/sdk/sdk_client.c: public open62541 API alone) pulls its
# certificate and trust list from opengdsd (OPC 10000-12 §6.4, §7.6, §7.9).
#   1. approval = renewals: the first request of client A waits (§7.9.5)
#   2. an administrator approves; the same pull completes
#   3. nothing to do: no request, and the trust list is not read again
#   4. --renew: approved on arrival, with a new key
#   5. client B, whose key the GDS makes (§7.9.4), approved while it polls
#   6. A's certificate revoked: A is refused, B gets the new CRL
#   7. client C loses the answer that holds its key: it gets one with the
#      second pull after that
# Usage: run_sdk_pull.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6410}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
SDKC="$B/tests/sdk/sdk_client"
URI_A=urn:sdk-apps:pull:a
URI_B=urn:sdk-apps:pull:b
URI_C=urn:sdk-apps:pull:c

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
CPID=""
cleanup() {
    [ -n "$CPID" ] && kill "$CPID" 2>/dev/null
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM

fail() {
    echo "SDK PULL FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -40 "$l"; }; done
    exit 1
}
expect() { grep -q "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }

printf 'secret\n' > "$W/registrar.pw"
printf 'approver-secret\n' > "$W/approver.pw"
printf 'sdk-pull-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/registrar.pw" "$W/approver.pw" "$W/ca.pw"
RCRED=$("$GDSADM" hash-password < "$W/registrar.pw") || fail "gdsadm hash-password"
ACRED=$("$GDSADM" hash-password < "$W/approver.pw") || fail "gdsadm hash-password"
{
    echo "registrar DiscoveryAdmin,CertificateAuthorityAdmin $RCRED"
    echo "approver RegistrationAuthorityAdmin $ACRED"
} > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:sdk-apps:pull:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS SDK pull
approval = renewals
CONF
"$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
PID=$!
i=0
until listening "$W/gds.log"; do
    i=$((i + 1))
    kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
    [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
    sleep 0.1
done
GDS="opc.tcp://127.0.0.1:$PORT"

# pull <dir> <uri> <log> [<option>...]: the exit status is the client's
pull() {
    dir=$1 uri=$2 log=$3
    shift 3
    "$SDKC" pull --gds "$GDS" --pki "$W/$dir" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --app-uri "$uri" "$@" > "$W/$log" 2>&1
}
AS_REGISTRAR="--user registrar --password-file $W/registrar.pw"
# waiting_id <uri>: the id of the request that waits for approval
waiting_id() {
    "$GDSADM" approvals list --store "$W/data/opengds.db" | grep "$1" | cut -f1
}
approve() {
    "$GDSADM" approvals approve --url "$GDS" --user approver --password-file "$W/approver.pw" \
        --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" "$1" > "$W/approve.log" 2>&1 \
        || { cat "$W/approve.log"; fail "gdsadm approvals approve"; }
}
# pubkey of <der certificate> and <der private key>
cert_pubkey() { openssl x509 -inform DER -in "$1" -noout -pubkey; }
key_pubkey() { openssl pkey -inform DER -in "$1" -pubout; }
# verified <cert.der>: the GDS's CA vouches for it, its CRL does not list it
verified() {
    openssl x509 -inform DER -in "$1" -out "$W/check.pem" || return 1
    openssl x509 -inform DER -in "$W/ca/ca.der" -out "$W/ca.pem" || return 1
    openssl crl -inform DER -in "$W/ca/ca.crl" -out "$W/crl.pem" || return 1
    openssl verify -CAfile "$W/ca.pem" -CRLfile "$W/crl.pem" -crl_check "$W/check.pem" \
        > "$W/verify.txt" 2>&1
}

echo "=============== 1. the first request waits for approval ==============="
# shellcheck disable=SC2086 # AS_REGISTRAR is a list of words
pull a "$URI_A" pull1.log $AS_REGISTRAR --poll-seconds 4
rc=$?
[ $rc -eq 3 ] || { cat "$W/pull1.log"; fail "pull exit $rc, not 3"; }
expect "^sdk_client: registered " "$W/pull1.log"
expect "^sdk_client: updateRequired = true" "$W/pull1.log"
expect "^sdk_client: pending " "$W/pull1.log"
RID=$(waiting_id "$URI_A")
[ -n "$RID" ] || fail "gdsadm approvals list does not show the request"
# the first certificate is the client's own, self-signed, RSA 2048
openssl x509 -inform DER -in "$W/a/own/cert.der" -noout -text > "$W/first.txt" || fail "openssl x509"
expect "Public-Key: (2048 bit)" "$W/first.txt"

echo "=============== 2. approved: the same pull completes ==============="
approve "$RID"
# shellcheck disable=SC2086
pull a "$URI_A" pull2.log $AS_REGISTRAR --poll-seconds 30 || { cat "$W/pull2.log"; fail "pull"; }
expect "^sdk_client: already registered " "$W/pull2.log"
expect "^sdk_client: certificate installed " "$W/pull2.log"
expect "^sdk_client: PULL COMPLETE" "$W/pull2.log"
verified "$W/a/own/cert.der" || { cat "$W/verify.txt"; fail "the GDS's CA does not vouch for A"; }
[ "$(stat -c %a "$W/a/own/private/key.der")" = 600 ] || fail "the key file does not have mode 600"

echo "=============== 3. nothing to do ==============="
pull a "$URI_A" pull3.log --poll-seconds 30 || { cat "$W/pull3.log"; fail "second pull"; }
expect "^sdk_client: updateRequired = false" "$W/pull3.log"
expect "^sdk_client: trust list unchanged since the last download: skipped" "$W/pull3.log"

echo "=============== 4. --renew: no approval, a new key ==============="
cp "$W/a/own/cert.der" "$W/a-before.der"
cp "$W/a/own/private/key.der" "$W/a-before.key"
pull a "$URI_A" pull4.log --renew --poll-seconds 30 || { cat "$W/pull4.log"; fail "renewal"; }
expect "^sdk_client: certificate installed " "$W/pull4.log"
cmp -s "$W/a-before.der" "$W/a/own/cert.der" && fail "the renewal kept the certificate"
cmp -s "$W/a-before.key" "$W/a/own/private/key.der" && fail "the renewal kept the key"
[ "$(cert_pubkey "$W/a/own/cert.der")" = "$(key_pubkey "$W/a/own/private/key.der")" ] \
    || fail "A's certificate and key do not fit"
verified "$W/a/own/cert.der" || { cat "$W/verify.txt"; fail "the GDS's CA does not vouch for A"; }

echo "=============== 5. client B, whose key the GDS makes ==============="
# shellcheck disable=SC2086
pull b "$URI_B" pullb1.log $AS_REGISTRAR --key-from-gds --poll-seconds 60 &
CPID=$!
RID=""
i=0
until [ -n "$RID" ]; do
    i=$((i + 1)); [ $i -gt 300 ] && { cat "$W/pullb1.log"; fail "no request of B waits"; }
    sleep 0.1
    RID=$(waiting_id "$URI_B")
done
approve "$RID"
wait "$CPID" || { cat "$W/pullb1.log"; fail "pull of B"; }
CPID=""
expect "^sdk_client: PULL COMPLETE" "$W/pullb1.log"
[ "$(cert_pubkey "$W/b/own/cert.der")" = "$(key_pubkey "$W/b/own/private/key.der")" ] \
    || fail "B's certificate and the key from the GDS do not fit"
verified "$W/b/own/cert.der" || { cat "$W/verify.txt"; fail "the GDS's CA does not vouch for B"; }

echo "=============== 6. A's certificate revoked ==============="
# gdsadm with B's certificate and the registrar
# shellcheck disable=SC2086
"$GDSADM" certs revoke "$URI_A" --revoke-cert "$W/a/own/cert.der" --gds "$GDS" \
    --cert "$W/b/own/cert.der" --key "$W/b/own/private/key.der" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" $AS_REGISTRAR > "$W/revoke.log" 2>&1 \
    || { cat "$W/revoke.log"; fail "gdsadm certs revoke"; }
pull a "$URI_A" pull5.log --poll-seconds 4
rc=$?
[ $rc -eq 1 ] || { cat "$W/pull5.log"; fail "pull of the revoked client: exit $rc, not 1"; }
expect "BadUserAccessDenied" "$W/pull5.log"
pull b "$URI_B" pullb2.log --poll-seconds 30 || { cat "$W/pullb2.log"; fail "pull of B"; }
expect "^sdk_client: trust list installed: " "$W/pullb2.log"
found=0
for f in "$W"/b/ApplCerts/trusted/crl/*; do
    cmp -s "$f" "$W/ca/ca.crl" && found=1
done
[ "$found" = 1 ] || fail "B does not have the CA's new CRL"

echo "=============== 7. client C loses the answer with its key ==============="
# shellcheck disable=SC2086
pull c "$URI_C" pullc1.log $AS_REGISTRAR --key-from-gds --poll-seconds 4
rc=$?
[ $rc -eq 3 ] || { cat "$W/pullc1.log"; fail "first pull of C: exit $rc, not 3"; }
approve "$(waiting_id "$URI_C")"
# the GDS hands the key over and the run ends before anything is stored
# shellcheck disable=SC2086
(
    export SDK_CLIENT_TEST_STOP_AFTER_FINISH=1
    pull c "$URI_C" pullc2.log $AS_REGISTRAR --key-from-gds --poll-seconds 30
)
rc=$?
[ $rc -eq 1 ] || { cat "$W/pullc2.log"; fail "stopped pull of C: exit $rc, not 1"; }
expect "^sdk_client: stopped after FinishRequest" "$W/pullc2.log"
cp "$W/c/own/cert.der" "$W/c-self-signed.der"
# the GDS hands a generated key over once: the request is of no use now
# shellcheck disable=SC2086
pull c "$URI_C" pullc3.log $AS_REGISTRAR --key-from-gds --poll-seconds 30
rc=$?
[ $rc -eq 1 ] || { cat "$W/pullc3.log"; fail "pull after the lost answer: exit $rc, not 1"; }
expect "^sdk_client: FinishRequest: BadInvalidArgument" "$W/pullc3.log"
# the GDS holds a certificate for C, C has none of it: a new request, which
# waits like the first one
# shellcheck disable=SC2086
pull c "$URI_C" pullc4.log $AS_REGISTRAR --key-from-gds --poll-seconds 60 &
CPID=$!
RID=""
i=0
until [ -n "$RID" ]; do
    i=$((i + 1)); [ $i -gt 300 ] && { cat "$W/pullc4.log"; fail "no request of C waits"; }
    sleep 0.1
    RID=$(waiting_id "$URI_C")
done
approve "$RID"
wait "$CPID" || { cat "$W/pullc4.log"; fail "pull of C"; }
CPID=""
expect "^sdk_client: updateRequired = false" "$W/pullc4.log"
expect "^sdk_client: certificate installed " "$W/pullc4.log"
cmp -s "$W/c-self-signed.der" "$W/c/own/cert.der" && fail "C is still self-signed"
verified "$W/c/own/cert.der" || { cat "$W/verify.txt"; fail "the GDS's CA does not vouch for C"; }

echo "SDK PULL PASSED"
