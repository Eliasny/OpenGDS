#!/bin/sh
# T2 push tracer gate (OpenGDS plan, T2): gdsadm push now -> opengdsd ->
# push_test_server, end to end on localhost, all over standard OPC UA.
#   1. opengdsd with opengds-signer; gdsadm gets its own certificate from it
#      (pull_test_client stands in for that step)
#   2. the device (push_test_server) starts with its self-signed certificate,
#      trusts the GDS CA and maps gdsadm's certificate to SecurityAdmin
#   3. gdsadm apps register: the device's record in the GDS, with the
#      ProductUri from --product-uri; a record without that option has none
#   3b. gdsadm push now with a --cert from elsewhere, which the device trusts
#      and the GDS's trust list does not: stopped before the write, because the
#      device would no longer trust gdsadm (12 §7.7.2 Table 22); the device's
#      trust list is unchanged
#   4. gdsadm push now --server-cert: first push, the trust list from
#      GetTrustList, then a certificate the GDS signed, then ApplyChanges; the
#      session with the GDS ends before that (12 §6.3)
#   5. gdsadm push now again: the device is now trusted through the GDS CA
#   6. a user without CertificateAuthorityAdmin is refused by the GDS before
#      the device is touched (CancelChanges after a failed step is covered by
#      tests/integration/test_push_flow.c)
#   6b. a device whose certificate request has no subjectAltName (12 §7.9.3
#      Bad_CertificateUriInvalid): refused, gdsadm says why, nothing changes
#   7. gdsadm certs status shows the device's certificate in the store
#   7b. gdsadm push keycred: a KeyCredential from the GDS's KeyCredential
#       service pushed to the device (12 §8.4, §8.6), encrypted by the GDS
#       for the device's certificate, pushed again into the same Object,
#       refused without KeyCredentialAdmin, then deleted on the device and
#       revoked on the GDS (keycred-delete)
#   7c. approval = manual: the request is still waiting when --poll-seconds
#       ends; the command gdsadm prints, with an argument that needs quoting,
#       collects it after the approval; run once more, it says that the GDS no
#       longer has the request
#   7c2. opengdsd is killed while a request waits: stdout holds one command,
#       and that command delivers the credential once opengdsd is back
#   7d. a device that holds a credential refuses the next one: gdsadm says
#       that the old secret is no longer known to the GDS
#   7e. a device without one refuses: the same report without that sentence
#   8-10. certs revoke and apps unregister (the CRL is checked with openssl)
#   11. gdsadm apps import of a CSV and a JSON file: per-record report,
#       already registered records left alone, those that differ reported,
#       DiscoveryAdmin required for a new record only
#   12. gdsadm roles (OPC 10000-18 §4.4): a SecurityAdmin maps the viewer to
#       DiscoveryAdmin, which lets the viewer register; a non-SecurityAdmin is
#       refused; add-app/remove-app and remove-identity round trip
#   13. gdsadm push setup by an address the device's record lacks: the
#       certificate would not name it, so the device is left as it is; with
#       --suppress-device-hostname-invalid the setup completes
#   14. gdsadm push now the same way: by an address the device's certificate
#       names and its record lacks, stopped before anything is written; by an
#       address the record names, pushed
# Usage: run_push_vs_opengdsd.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-4874}
DEV_PORT=${OPENGDS_DEV_PORT:-4875}
DEV2_PORT=$((DEV_PORT + 1))
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
PULL="$B/tools/auditor/pull_test_client"
DEV="$B/tools/auditor/push_test_server"
DEV_URI="urn:opengds:test:pushserver"
PRODUCT_URI="http://opengds.invalid/products/push-test-server"
PLAIN_URI="urn:opengds:push-tracer:no-product"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
DPID=""
D2PID=""
GPID=""
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    [ -n "$DPID" ] && kill "$DPID" 2>/dev/null
    [ -n "$D2PID" ] && kill "$D2PID" 2>/dev/null
    [ -n "$GPID" ] && kill "$GPID" 2>/dev/null
    true
}
trap cleanup EXIT INT TERM

fail() {
    echo "PUSH TRACER FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -40 "$l"; }; done
    exit 1
}
expect() { grep -q "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }
wait_log() { # wait_log <pid> <log> <what>
    i=0
    until listening "$2"; do
        i=$((i + 1))
        kill -0 "$1" 2>/dev/null || fail "$3 exited during start"
        [ $i -gt 300 ] && fail "$3 did not start in 30 s"
        sleep 0.1
    done
}

printf 'secret\n' > "$W/admin.pw"
printf 'viewer-secret\n' > "$W/viewer.pw"
printf 'secadm-secret\n' > "$W/secadm.pw"
printf 'ra-secret\n' > "$W/ra.pw"
printf 'push-tracer-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/viewer.pw" "$W/secadm.pw" "$W/ra.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
VCRED=$("$GDSADM" hash-password < "$W/viewer.pw") || fail "gdsadm hash-password"
SCRED=$("$GDSADM" hash-password < "$W/secadm.pw") || fail "gdsadm hash-password"
RCRED=$("$GDSADM" hash-password < "$W/ra.pw") || fail "gdsadm hash-password"
{
    echo "admin DiscoveryAdmin,CertificateAuthorityAdmin,KeyCredentialAdmin $CRED"
    echo "viewer - $VCRED"
    echo "secadm SecurityAdmin $SCRED"
    echo "ra RegistrationAuthorityAdmin $RCRED"
} > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:push-tracer:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS push tracer
approval = auto
keycred_service = mqtt urn:opengds:push-tracer:broker http://opcfoundation.org/UA-Profile/Authentication/mqtt-username
CONF

echo "=============== 1. opengdsd, and gdsadm's own certificate ==============="
"$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
PID=$!
wait_log "$PID" "$W/gds.log" opengdsd
GDS="opc.tcp://127.0.0.1:$PORT"
"$PULL" --gds "$GDS" --pki "$W/pki-adm" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user admin --password-file "$W/admin.pw" --app-uri urn:opengds:push-tracer:gdsadm \
    > "$W/adm-cert.txt" 2>&1 || { cat "$W/adm-cert.txt"; fail "gdsadm certificate"; }
ADM_CERT="$W/pki-adm/own/cert.der"
ADM_KEY="$W/pki-adm/own/private/key.der"
[ -f "$ADM_CERT" ] && [ -f "$ADM_KEY" ] || fail "no gdsadm certificate in $W/pki-adm/own"
conn() { # conn <user> <password-file> [<cert> <key>]
    echo --gds "$GDS" --cert "${3:-$ADM_CERT}" --key "${4:-$ADM_KEY}" --trust "$W/ca/ca.der" \
        --crl "$W/ca/ca.crl" --user "$1" --password-file "$2"
}
# A certificate from elsewhere (step 3b): self-signed, unknown to the GDS
cat > "$W/foreign.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
O = OpenGDS push tracer
CN = gdsadm from elsewhere
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign
extendedKeyUsage = clientAuth,serverAuth
subjectAltName = URI:urn:opengds:push-tracer:foreign,DNS:localhost
CNF
openssl req -x509 -config "$W/foreign.cnf" -newkey rsa:2048 -nodes -sha256 -days 30 \
    -keyout "$W/foreign.pem" -outform DER -out "$W/foreign.der" > "$W/openssl.txt" 2>&1 \
    || { cat "$W/openssl.txt"; fail "openssl req"; }
openssl pkey -in "$W/foreign.pem" -outform DER -out "$W/foreign.key" || fail "openssl pkey"

echo "=============== 2. the device, self-signed, trusting the GDS CA ==============="
# --break deprecated-policy adds Basic128Rsa15/Basic256 endpoints, which
# present the RsaMinApplicationCertificateType certificate: the push replaces
# only the RsaSha256 one (12 §7.8.4), and gdsadm must not expect it on them.
# Room for one Session: a command gets its own only if the one before it closed
# its Session, also after ApplyChanges closed the SecureChannel (12 §7.10.9).
"$DEV" --port "$DEV_PORT" --pki "$W/pki-dev" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --trust "$W/foreign.der" --admin-cert "$ADM_CERT" --admin-cert "$W/foreign.der" \
    --max-sessions 1 --break deprecated-policy > "$W/device.log" 2>&1 &
DPID=$!
wait_log "$DPID" "$W/device.log" push_test_server
DEV_CERT=$(ls "$W"/pki-dev/ApplCerts/own/certs/selfsigned*.der 2>/dev/null | head -1)
[ -n "$DEV_CERT" ] || fail "device has no self-signed certificate"

echo "=============== 3. gdsadm apps register ==============="
# shellcheck disable=SC2046 # conn's words are file names without spaces
"$GDSADM" apps register --uri "$DEV_URI" --name "OpenGDS push test server" --type Server \
    --product-uri "$PRODUCT_URI" --discovery-url "opc.tcp://127.0.0.1:$DEV_PORT" \
    $(conn admin "$W/admin.pw") > "$W/register.txt" 2>&1 \
    || { cat "$W/register.txt"; fail "apps register"; }
expect "registered $DEV_URI" "$W/register.txt"
# shellcheck disable=SC2046
"$GDSADM" apps register --uri "$PLAIN_URI" --name "No product" --type Client \
    $(conn admin "$W/admin.pw") > "$W/register2.txt" 2>&1 \
    || { cat "$W/register2.txt"; fail "apps register without --product-uri"; }
# in_record <ApplicationUri> <text>: how often text stands in the stored record
in_record() {
    python3 - "$W/data/opengds.db" "$1" "$2" <<'PY'
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
(record,), = con.execute("SELECT record FROM applications WHERE uri = ?", (sys.argv[2],))
print(record.count(sys.argv[3].encode()))
PY
}
[ "$(in_record "$DEV_URI" "$PRODUCT_URI")" = 1 ] || fail "the record does not have the --product-uri"
for u in "$DEV_URI" "$PLAIN_URI"; do
    [ "$(in_record "$u" "$u")" = 1 ] || fail "$u stands in more than the record's ApplicationUri"
done

echo "=============== 3b. a --cert the GDS's trust list does not vouch for ==============="
dev_lists() { # the certificates and CRLs in the device's trust list
    (cd "$W/pki-dev/ApplCerts" && find trusted issuer -type f -exec sha256sum {} + 2>/dev/null | sort)
}
dev_lists > "$W/lists1.txt"
[ "$(wc -l < "$W/lists1.txt")" -eq 3 ] || { cat "$W/lists1.txt"; fail "not the trust list the device started with"; }
# shellcheck disable=SC2046
if "$GDSADM" push now "$DEV_URI" --server-cert "$DEV_CERT" \
    $(conn admin "$W/admin.pw" "$W/foreign.der" "$W/foreign.key") > "$W/push0.txt" 2>&1; then
    cat "$W/push0.txt"; fail "a push after which the device refuses gdsadm succeeded"
fi
cat "$W/push0.txt"
expect "does not vouch for --cert: BadCertificateUntrusted" "$W/push0.txt"
expect "nothing was changed on the device" "$W/push0.txt"
dev_lists > "$W/lists2.txt"
cmp "$W/lists1.txt" "$W/lists2.txt" || fail "the push that was stopped changed the device's trust list"

echo "=============== 4. gdsadm push now (first push, pinned device certificate) ==============="
# shellcheck disable=SC2046
"$GDSADM" push now "$DEV_URI" --server-cert "$DEV_CERT" $(conn admin "$W/admin.pw") \
    > "$W/push1.txt" 2>&1 || { cat "$W/push1.txt"; fail "first push"; }
cat "$W/push1.txt"
expect "trust list updated, certificate updated, ApplyChanges done" "$W/push1.txt"
expect "the device presents the issued certificate" "$W/push1.txt"
last_time() { # last_time <log> <text>: the time of the last line with it
    sed -n "s/^\[\([0-9-]* [0-9:.]*\) .*$2.*/\1/p" "$1" | tail -1
}
CLOSED=$(last_time "$W/gds.log" "Closing the Session")
APPLIED=$(last_time "$W/device.log" "ApplyChanges -> Good")
[ -n "$CLOSED" ] && [ -n "$APPLIED" ] || fail "no closed session or no ApplyChanges in the logs"
[ "$(printf '%s\n%s\n' "$CLOSED" "$APPLIED" | sort | head -1)" = "$CLOSED" ] \
    || fail "the session with the GDS was open until $CLOSED, after ApplyChanges at $APPLIED"

echo "=============== 5. gdsadm push now (device trusted through the GDS CA) ==============="
# shellcheck disable=SC2046
"$GDSADM" push now "$DEV_URI" $(conn admin "$W/admin.pw") \
    > "$W/push2.txt" 2>&1 || { cat "$W/push2.txt"; fail "second push"; }
expect "the device presents the issued certificate" "$W/push2.txt"

echo "=============== 5b. a device address its certificate lacks ==============="
# "127.1" is 127.0.0.1 and in no name of the device's certificate
# (OPC 10000-4 §6.1.3 Table 100, "Host Name")
OTHER="opc.tcp://127.1:$DEV_PORT"
dev_lists > "$W/lists3.txt"
# shellcheck disable=SC2046
if "$GDSADM" push now "$DEV_URI" --server-url "$OTHER" $(conn admin "$W/admin.pw") \
    > "$W/push-other.txt" 2>&1; then
    cat "$W/push-other.txt"; fail "a push to a device under another name succeeded"
fi
expect "BadCertificateHostNameInvalid" "$W/push-other.txt"
expect "certificate of the device does not name the host of $OTHER" "$W/push-other.txt"
expect "or pass --suppress-device-hostname-invalid" "$W/push-other.txt"
dev_lists > "$W/lists4.txt"
cmp "$W/lists3.txt" "$W/lists4.txt" || fail "the refused push changed the device's trust list"
# the option for the GDS does not cover the device
# shellcheck disable=SC2046
"$GDSADM" push now "$DEV_URI" --server-url "$OTHER" --suppress-hostname-invalid \
    $(conn admin "$W/admin.pw") > "$W/push-other2.txt" 2>&1 \
    && { cat "$W/push-other2.txt"; fail "--suppress-hostname-invalid let the device pass"; }
expect "BadCertificateHostNameInvalid" "$W/push-other2.txt"
# shellcheck disable=SC2046
"$GDSADM" push now "$DEV_URI" --server-url "$OTHER" --suppress-device-hostname-invalid \
    $(conn admin "$W/admin.pw") > "$W/push-other3.txt" 2>&1 \
    || { cat "$W/push-other3.txt"; fail "push with the device check suppressed"; }
expect "let pass because of --suppress-device-hostname-invalid" "$W/push-other3.txt"
expect "the device presents the issued certificate" "$W/push-other3.txt"

echo "=============== 6. no CertificateAuthorityAdmin: refused ==============="
# shellcheck disable=SC2046
if "$GDSADM" push now "$DEV_URI" $(conn viewer "$W/viewer.pw") > "$W/push3.txt" 2>&1; then
    cat "$W/push3.txt"; fail "a push without CertificateAuthorityAdmin succeeded"
fi
cat "$W/push3.txt"
expect "BadUserAccessDenied" "$W/push3.txt"

echo "=============== 6b. a certificate request without the ApplicationUri ==============="
"$DEV" --port "$DEV2_PORT" --pki "$W/pki-dev2" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --admin-cert "$ADM_CERT" --break csr-no-san > "$W/device2.log" 2>&1 &
D2PID=$!
wait_log "$D2PID" "$W/device2.log" "push_test_server (csr-no-san)"
DEV2_CERT=$(ls "$W"/pki-dev2/ApplCerts/own/certs/selfsigned*.der 2>/dev/null | head -1)
[ -n "$DEV2_CERT" ] || fail "device 2 has no self-signed certificate"
# shellcheck disable=SC2046
if "$GDSADM" push now "$DEV_URI" --server-url "opc.tcp://127.0.0.1:$DEV2_PORT" \
    --server-cert "$DEV2_CERT" $(conn admin "$W/admin.pw") > "$W/push4.txt" 2>&1; then
    cat "$W/push4.txt"; fail "a certificate request without the ApplicationUri was signed"
fi
cat "$W/push4.txt"
expect "BadCertificateUriInvalid" "$W/push4.txt"
expect "does not carry the registered ApplicationUri" "$W/push4.txt"
expect "failed at sign: no certificate from the GDS" "$W/push4.txt"
expect "ApplyChanges not called" "$W/push4.txt"
kill "$D2PID"
wait "$D2PID" 2>/dev/null
D2PID=""

echo "=============== 7. the store has the device's certificate ==============="
"$GDSADM" certs status --store "$W/data/opengds.db" > "$W/certs.txt" || fail "certs status"
grep "$DEV_URI" "$W/certs.txt" | grep -q "valid until" || { cat "$W/certs.txt"; fail "no device certificate"; }
grep "$DEV_URI" "$W/certs.txt"

# revoked <cert.der>: the certificate fails a CRL check against the GDS CA's current CRL
revoked() {
    openssl x509 -inform DER -in "$1" -out "$W/check.pem" || fail "openssl x509 $1"
    openssl x509 -inform DER -in "$W/ca/ca.der" -out "$W/ca.pem" || fail "openssl x509 ca"
    openssl crl -inform DER -in "$W/ca/ca.crl" -out "$W/crl.pem" || fail "openssl crl"
    openssl verify -CAfile "$W/ca.pem" -CRLfile "$W/crl.pem" -crl_check "$W/check.pem" \
        > "$W/verify.txt" 2>&1 && return 1
    grep -q "certificate revoked" "$W/verify.txt"
}
# The device certificates the GDS issued, newest first, taken from the GDS's
# store (read-only): the device's own file store may still be rewriting
# its files after a push, and two files can share an mtime.
NEWEST="$W/issued-newest.der"
OLDER="$W/issued-older.der"
python3 - "$W/data/opengds.db" "$DEV_URI" "$NEWEST" "$OLDER" <<'PY' || fail "the store should hold two certificates issued to the device"
import sqlite3, sys
db, uri, newest, older = sys.argv[1:5]
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
rows = con.execute("SELECT c.der FROM certificates c JOIN applications a ON a.id = c.app_id "
                   "WHERE a.uri = ? ORDER BY c.rowid DESC LIMIT 2", (uri,)).fetchall()
if len(rows) != 2:
    sys.exit(f"{len(rows)} certificates issued to {uri}")
for path, (der,) in zip((newest, older), rows):
    with open(path, "wb") as f:
        f.write(der)
PY

echo "=============== 7b. gdsadm push keycred ==============="
# kc_ids: the CredentialIds the GDS's store holds for the device
kc_ids() {
    python3 - "$W/data/opengds.db" "$DEV_URI" <<'PY'
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
for (i,) in con.execute("SELECT k.id FROM kc_credentials k JOIN applications a ON a.id = k.app_id "
                        "WHERE a.uri = ? AND k.service = 'mqtt'", (sys.argv[2],)):
    print(i)
PY
}
# shellcheck disable=SC2046
"$GDSADM" push keycred "$DEV_URI" --service mqtt --endpoint-url mqtts://127.0.0.1:1883 \
    $(conn admin "$W/admin.pw") > "$W/kc1.txt" 2>&1 || { cat "$W/kc1.txt"; fail "push keycred"; }
cat "$W/kc1.txt"
expect "pushed to .* (new Object, http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss)" "$W/kc1.txt"
ID1=$(sed -n 's/^credential \(opengds-[0-9A-Fa-f]*\) pushed.*/\1/p' "$W/kc1.txt")
[ -n "$ID1" ] || fail "no CredentialId in the report"
[ "$(kc_ids)" = "$ID1" ] || fail "the GDS store does not hold exactly $ID1 for the device"
expect "UpdateCredential: a secret of 43 bytes" "$W/device.log"
# StartRequest named the certificate the device presents, and nothing after it
python3 - "$W/data/opengds.db" "$NEWEST" <<'PY' || fail "StartRequest did not ask for encryption for the device's certificate"
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
(key, policy), = con.execute("SELECT public_key, policy FROM kc_requests ORDER BY rowid DESC LIMIT 1")
with open(sys.argv[2], "rb") as f:
    sys.exit(not (key == f.read() and policy.endswith("#Aes256_Sha256_RsaPss")))
PY
# shellcheck disable=SC2046
"$GDSADM" push keycred "$DEV_URI" --service mqtt $(conn admin "$W/admin.pw") \
    > "$W/kc2.txt" 2>&1 || { cat "$W/kc2.txt"; fail "second push keycred"; }
expect "pushed to .* (existing Object" "$W/kc2.txt"
ID2=$(sed -n 's/^credential \(opengds-[0-9A-Fa-f]*\) pushed.*/\1/p' "$W/kc2.txt")
[ -n "$ID2" ] && [ "$ID2" != "$ID1" ] || fail "the second push did not issue a new credential"
[ "$(kc_ids)" = "$ID2" ] || fail "the new credential did not replace $ID1 in the store"
# shellcheck disable=SC2046
if "$GDSADM" push keycred "$DEV_URI" --service mqtt $(conn viewer "$W/viewer.pw") \
    > "$W/kc3.txt" 2>&1; then
    cat "$W/kc3.txt"; fail "a KeyCredential push without KeyCredentialAdmin succeeded"
fi
expect "BadUserAccessDenied" "$W/kc3.txt"
[ "$(kc_ids)" = "$ID2" ] || fail "a refused push changed the store"
# shellcheck disable=SC2046
"$GDSADM" push keycred-delete "$DEV_URI" --service mqtt $(conn admin "$W/admin.pw") \
    > "$W/kc4.txt" 2>&1 || { cat "$W/kc4.txt"; fail "push keycred-delete"; }
cat "$W/kc4.txt"
expect "credential $ID2 deleted on" "$W/kc4.txt"
expect "credential $ID2 revoked on the GDS" "$W/kc4.txt"
[ -z "$(kc_ids)" ] || fail "the GDS store still holds a credential for the device"

echo "=============== 7c. an approval that comes after --poll-seconds ==============="
kc_requests() {
    python3 - "$W/data/opengds.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
print(con.execute("SELECT count(*) FROM kc_requests").fetchone()[0])
PY
}
restart_gds() { # restart_gds <approval> <log>
    [ -z "$PID" ] || { kill "$PID" && wait "$PID" 2>/dev/null; }
    sed "s/^approval = .*/approval = $1/" "$W/opengds.conf" > "$W/opengds-$1.conf"
    "$GDSD" --config "$W/opengds-$1.conf" > "$2" 2>&1 &
    PID=$!
    wait_log "$PID" "$2" opengdsd
}
restart_gds manual "$W/gds-manual.log"
# a file name the printed command has to quote
ODD="$W/pw file's \$x"
cp -p "$W/admin.pw" "$ODD"
if "$GDSADM" push keycred "$DEV_URI" --service mqtt --endpoint-url mqtts://127.0.0.1:1883 \
    --poll-seconds 1 --gds "$GDS" --cert "$ADM_CERT" --key "$ADM_KEY" --trust "$W/ca/ca.der" \
    --crl "$W/ca/ca.crl" --user admin --password-file "$ODD" > "$W/kc5.txt" 2>&1; then
    cat "$W/kc5.txt"; fail "a request nobody approved was delivered"
fi
cat "$W/kc5.txt"
expect "failed at issue the credential: BadRequestNotComplete" "$W/kc5.txt"
RID=$(sed -n 's/.*RequestId: ns=[0-9]*;g=\([0-9A-Fa-f-]*\)$/\1/p' "$W/kc5.txt")
[ -n "$RID" ] || fail "no RequestId"
RESUME=$(sed -n 's/^  \(.*--request-id .*\)$/\1/p' "$W/kc5.txt")
[ -n "$RESUME" ] || fail "no command to go on with"
ASKED=$(kc_requests)
# still waiting: the same command again, with one --request-id
sh -c "$RESUME" > "$W/kc6.txt" 2>&1 && { cat "$W/kc6.txt"; fail "not approved yet, but delivered"; }
grep -qxF "  $RESUME" "$W/kc6.txt" || { cat "$W/kc6.txt"; fail "not the same command again"; }
"$GDSADM" approvals approve --url "$GDS" --user ra --password-file "$W/ra.pw" \
    --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" "$RID" > "$W/kc-approve.txt" 2>&1 \
    || { cat "$W/kc-approve.txt"; fail "approvals approve"; }
sh -c "$RESUME" > "$W/kc7.txt" 2>&1 || { cat "$W/kc7.txt"; fail "push keycred --request-id"; }
cat "$W/kc7.txt"
expect "pushed to .* (existing Object, .*#Aes256_Sha256_RsaPss)" "$W/kc7.txt"
ID3=$(sed -n 's/^credential \(opengds-[0-9A-Fa-f]*\) pushed.*/\1/p' "$W/kc7.txt")
[ -n "$ID3" ] && [ "$(kc_ids)" = "$ID3" ] || fail "the store does not hold the collected credential"
[ "$(kc_requests)" = "$ASKED" ] || fail "--request-id made a new request"
# the request was collected: the same command says so (§8.5.6)
sh -c "$RESUME" > "$W/kc7.txt" 2>&1 && { cat "$W/kc7.txt"; fail "collected twice"; }
expect "The request is not valid: the GDS no longer has this request .* Run the command again without --request-id\.$" "$W/kc7.txt"

echo "=============== 7c2. the GDS goes away while a request waits ==============="
# shellcheck disable=SC2046
"$GDSADM" push keycred "$DEV_URI" --service mqtt --poll-seconds 60 $(conn admin "$W/admin.pw") \
    > "$W/kc10.out" 2> "$W/kc10.err" &
GPID=$!
i=0
until [ "$(kc_requests)" -gt "$ASKED" ]; do
    i=$((i + 1))
    kill -0 "$GPID" 2>/dev/null || { cat "$W/kc10.out" "$W/kc10.err"; fail "no request to wait for"; }
    [ $i -gt 300 ] && fail "no StartRequest in 30 s"
    sleep 0.1
done
# opengdsd answers in turn: after this call it has answered the StartRequest
# shellcheck disable=SC2046
"$GDSADM" roles list $(conn secadm "$W/secadm.pw") > "$W/kc-roles.txt" 2>&1 \
    || { cat "$W/kc-roles.txt"; fail "roles list"; }
kill -9 "$PID"
wait "$PID" 2>/dev/null
PID=""
wait "$GPID" && fail "a request nobody approved was delivered"
GPID=""
cat "$W/kc10.out" "$W/kc10.err"
# one instruction: the command on stdout, to which stderr points
[ "$(grep -c '^  ' "$W/kc10.out")" = 1 ] || fail "not exactly one command line on stdout"
grep -qE "connection to the GDS was lost while|may still be open at the GDS" "$W/kc10.out" \
    || fail "no report of the request that is left"
expect "Use the command below\.$" "$W/kc10.err"
grep -q "Run the command" "$W/kc10.err" && fail "a second instruction"
RESUME=$(sed -n 's/^  \(.*--request-id .*\)$/\1/p' "$W/kc10.out")
RID=$(printf '%s\n' "$RESUME" | sed -n 's/.*--request-id .*g=\([0-9A-Fa-f-]*\).*/\1/p')
[ -n "$RID" ] || fail "no command to go on with"
restart_gds manual "$W/gds-manual2.log"
"$GDSADM" approvals approve --url "$GDS" --user ra --password-file "$W/ra.pw" \
    --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" "$RID" > "$W/kc-approve2.txt" 2>&1 \
    || { cat "$W/kc-approve2.txt"; fail "approvals approve"; }
ASKED=$(kc_requests)
sh -c "$RESUME" > "$W/kc11.txt" 2>&1 || { cat "$W/kc11.txt"; fail "push keycred after the GDS is back"; }
cat "$W/kc11.txt"
ID3=$(sed -n 's/^credential \(opengds-[0-9A-Fa-f]*\) pushed.*/\1/p' "$W/kc11.txt")
[ -n "$ID3" ] && [ "$(kc_ids)" = "$ID3" ] || fail "the store does not hold the collected credential"
[ "$(kc_requests)" = "$ASKED" ] || fail "--request-id made a new request"
restart_gds auto "$W/gds-auto.log"

echo "=============== 7d. a refused credential, on a device that holds one ==============="
# A second certificate from the GDS: the device's channel takes it, but it is
# not mapped to SecurityAdmin there, so UpdateCredential refuses it
ADM2_URI="urn:opengds:push-tracer:gdsadm2"
"$PULL" --gds "$GDS" --pki "$W/pki-adm2" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user admin --password-file "$W/admin.pw" --app-uri "$ADM2_URI" \
    > "$W/adm2-cert.txt" 2>&1 || { cat "$W/adm2-cert.txt"; fail "a second gdsadm certificate"; }
# shellcheck disable=SC2046
if "$GDSADM" push keycred "$DEV_URI" --service mqtt \
    $(conn admin "$W/admin.pw" "$W/pki-adm2/own/cert.der" "$W/pki-adm2/own/private/key.der") \
    > "$W/kc8.txt" 2>&1; then
    cat "$W/kc8.txt"; fail "a credential the device refused was reported as delivered"
fi
cat "$W/kc8.txt"
ID4=$(kc_ids)
[ -n "$ID4" ] && [ "$ID4" != "$ID3" ] || fail "no new credential in the store"
expect "The GDS has issued a new credential (id $ID4), but the device did not take it: UpdateCredential failed with BadUserAccessDenied. The device still uses its old secret, which the GDS no longer knows. Run the same command again" "$W/kc8.txt"
# shellcheck disable=SC2046
"$GDSADM" apps unregister "$ADM2_URI" $(conn admin "$W/admin.pw") \
    > "$W/unreg2.txt" 2>&1 || { cat "$W/unreg2.txt"; fail "apps unregister of the second gdsadm"; }

echo "=============== 7e. a refused credential, on a device without one ==============="
kill "$DPID" && wait "$DPID" 2>/dev/null
"$DEV" --port "$DEV_PORT" --pki "$W/pki-dev" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --admin-cert "$ADM_CERT" --break kc-update-refuse > "$W/refusing-device.log" 2>&1 &
DPID=$!
wait_log "$DPID" "$W/refusing-device.log" "push_test_server --break kc-update-refuse"
# shellcheck disable=SC2046
if "$GDSADM" push keycred "$DEV_URI" --service mqtt $(conn admin "$W/admin.pw") \
    > "$W/kc9.txt" 2>&1; then
    cat "$W/kc9.txt"; fail "a credential the device refused was reported as delivered"
fi
cat "$W/kc9.txt"
ID5=$(kc_ids)
[ -n "$ID5" ] && [ "$ID5" != "$ID4" ] || fail "no new credential in the store"
expect "The GDS has issued a new credential (id $ID5), but the device did not take it: UpdateCredential failed with BadInvalidArgument. Run the same command again" "$W/kc9.txt"

echo "=============== 8. gdsadm certs revoke (no CertificateAuthorityAdmin: refused) ==============="
# shellcheck disable=SC2046
if "$GDSADM" certs revoke "$DEV_URI" --revoke-cert "$NEWEST" $(conn viewer "$W/viewer.pw") \
    > "$W/revoke0.txt" 2>&1; then
    cat "$W/revoke0.txt"; fail "a revoke without CertificateAuthorityAdmin succeeded"
fi
expect "BadUserAccessDenied" "$W/revoke0.txt"
revoked "$NEWEST" && fail "refused revoke still put the certificate on the CRL"

echo "=============== 9. gdsadm certs revoke ==============="
# shellcheck disable=SC2046
"$GDSADM" certs revoke "$DEV_URI" --revoke-cert "$NEWEST" $(conn admin "$W/admin.pw") \
    > "$W/revoke1.txt" 2>&1 || { cat "$W/revoke1.txt"; fail "certs revoke"; }
expect "revoked" "$W/revoke1.txt"
revoked "$NEWEST" || { cat "$W/verify.txt"; fail "the revoked certificate is not on the CRL"; }
revoked "$OLDER" && fail "the other certificate was revoked too"
# a certificate the GDS did not issue to this application
# shellcheck disable=SC2046
if "$GDSADM" certs revoke "$DEV_URI" --revoke-cert "$DEV_CERT" $(conn admin "$W/admin.pw") \
    > "$W/revoke2.txt" 2>&1; then
    cat "$W/revoke2.txt"; fail "revoking a self-signed certificate succeeded"
fi
expect "BadInvalidArgument" "$W/revoke2.txt"

echo "=============== 10. gdsadm apps unregister revokes the rest ==============="
# shellcheck disable=SC2046
"$GDSADM" apps unregister "$DEV_URI" $(conn admin "$W/admin.pw") \
    > "$W/unreg.txt" 2>&1 || { cat "$W/unreg.txt"; fail "apps unregister"; }
expect "unregistered $DEV_URI" "$W/unreg.txt"
revoked "$OLDER" || { cat "$W/verify.txt"; fail "unregister left a certificate off the CRL"; }

echo "=============== 11. gdsadm apps import (CSV, then JSON) ==============="
cat > "$W/import.csv" <<'CSV'
ApplicationUri,ApplicationName,ApplicationType,DiscoveryUrls,ServerCapabilities
urn:opengds:test:import:press,"Press 1, hall B",Server,opc.tcp://press.invalid:4840,DA
urn:opengds:test:import:hmi,HMI,Client,,
urn:opengds:test:import:nourl,No URL,Server,,
urn:opengds:test:import:press,Press again,Server,opc.tcp://press.invalid:4840,
CSV
"$GDSADM" apps import "$W/import.csv" --dry-run > "$W/import0.txt" 2>&1 && \
    { cat "$W/import0.txt"; fail "a dry run with an invalid record succeeded"; }
expect "3 record(s) ok, 1 invalid (dry run" "$W/import0.txt"
# shellcheck disable=SC2046
"$GDSADM" apps import "$W/import.csv" $(conn admin "$W/admin.pw") > "$W/import1.txt" 2>&1 && \
    { cat "$W/import1.txt"; fail "an import with an invalid record succeeded"; }
cat "$W/import1.txt"
expect "2 registered, 0 already registered, 1 failed, 1 different" "$W/import1.txt"
expect "^5	urn:opengds:test:import:press	differs	ApplicationNames$" "$W/import1.txt"
grep "^4	urn:opengds:test:import:nourl	invalid" "$W/import1.txt" > /dev/null || fail "no line for the invalid record"
cat > "$W/import.json" <<'JSON'
{"Applications": [
  {"ApplicationUri": "urn:opengds:test:import:hmi", "ApplicationType": 1,
   "ApplicationNames": [{"Locale": "en", "Text": "HMI"}]},
  {"ApplicationUri": "urn:opengds:test:import:scada", "ApplicationType": 1,
   "ApplicationNames": [{"Locale": "en", "Text": "SCADA"}]}
]}
JSON
# shellcheck disable=SC2046
"$GDSADM" apps import "$W/import.json" $(conn admin "$W/admin.pw") > "$W/import2.txt" 2>&1 || \
    { cat "$W/import2.txt"; fail "JSON import"; }
expect "1 registered, 1 already registered, 0 failed" "$W/import2.txt"
# DiscoveryAdmin is needed for a record that is not there yet
cat > "$W/import-new.json" <<'JSON'
{"Applications": [
  {"ApplicationUri": "urn:opengds:test:import:new", "ApplicationType": 1,
   "ApplicationNames": [{"Locale": "en", "Text": "New"}]}
]}
JSON
# shellcheck disable=SC2046
"$GDSADM" apps import "$W/import-new.json" $(conn viewer "$W/viewer.pw") > "$W/import3.txt" 2>&1 && \
    { cat "$W/import3.txt"; fail "an import without DiscoveryAdmin succeeded"; }
expect "BadUserAccessDenied" "$W/import3.txt"
# and not for one that is
# shellcheck disable=SC2046
"$GDSADM" apps register --uri urn:opengds:test:import:hmi --name HMI --type Client \
    $(conn viewer "$W/viewer.pw") > "$W/register-viewer.txt" 2>&1 && \
    { cat "$W/register-viewer.txt"; fail "a second registration succeeded"; }
expect "RegisterApplication: BadEntryExists" "$W/register-viewer.txt"
# the line names the call that failed, here before anything was registered
# shellcheck disable=SC2046
"$GDSADM" apps register --uri "no uri" --name X --type Client \
    $(conn admin "$W/admin.pw") > "$W/register-nouri.txt" 2>&1 && \
    { cat "$W/register-nouri.txt"; fail "a registration without a URI succeeded"; }
expect "FindApplications: BadInvalidArgument" "$W/register-nouri.txt"
"$GDSADM" apps list --store "$W/data/opengds.db" > "$W/apps.txt" || fail "apps list"
for u in press hmi scada; do
    grep -q "urn:opengds:test:import:$u" "$W/apps.txt" || { cat "$W/apps.txt"; fail "import:$u not in the store"; }
done

echo "=============== 12. gdsadm roles (OPC 10000-18) ==============="
# shellcheck disable=SC2046
"$GDSADM" roles add-identity DiscoveryAdmin UserName viewer $(conn admin "$W/admin.pw") \
    > "$W/roles0.txt" 2>&1 && { cat "$W/roles0.txt"; fail "a non-SecurityAdmin changed a Role"; }
expect "BadUserAccessDenied" "$W/roles0.txt"
# shellcheck disable=SC2046
"$GDSADM" roles add-identity DiscoveryAdmin UserName viewer $(conn secadm "$W/secadm.pw") \
    > "$W/roles1.txt" 2>&1 || { cat "$W/roles1.txt"; fail "roles add-identity"; }
# shellcheck disable=SC2046
"$GDSADM" roles list $(conn secadm "$W/secadm.pw") > "$W/roles3.txt" 2>&1 || { cat "$W/roles3.txt"; fail "roles list"; }
cat "$W/roles3.txt"
expect "identity UserName viewer" "$W/roles3.txt"
expect "identity UserName secadm" "$W/roles3.txt"
# shellcheck disable=SC2046
"$GDSADM" apps import "$W/import-new.json" $(conn viewer "$W/viewer.pw") > "$W/roles4.txt" 2>&1 || \
    { cat "$W/roles4.txt"; fail "the viewer, now a DiscoveryAdmin, could not register"; }
expect "1 registered, 0 already registered, 0 failed" "$W/roles4.txt"
# an Applications entry restricts the Role to that client (§4.4.7): listed,
# then removed again so gdsadm keeps DiscoveryAdmin
# shellcheck disable=SC2046
"$GDSADM" roles add-app Observer urn:opengds:test:roles:tool $(conn secadm "$W/secadm.pw") \
    > "$W/roles2.txt" 2>&1 || { cat "$W/roles2.txt"; fail "roles add-app"; }
# shellcheck disable=SC2046
"$GDSADM" roles list $(conn secadm "$W/secadm.pw") > "$W/roles8.txt" 2>&1 || fail "roles list"
expect "application urn:opengds:test:roles:tool" "$W/roles8.txt"
# shellcheck disable=SC2046
"$GDSADM" roles remove-app Observer urn:opengds:test:roles:tool $(conn secadm "$W/secadm.pw") \
    > "$W/roles9.txt" 2>&1 || { cat "$W/roles9.txt"; fail "roles remove-app"; }
# shellcheck disable=SC2046
"$GDSADM" roles remove-identity DiscoveryAdmin UserName viewer $(conn secadm "$W/secadm.pw") \
    > "$W/roles5.txt" 2>&1 || { cat "$W/roles5.txt"; fail "roles remove-identity"; }
# shellcheck disable=SC2046
"$GDSADM" roles remove-identity DiscoveryAdmin UserName viewer $(conn secadm "$W/secadm.pw") \
    > "$W/roles6.txt" 2>&1 && { cat "$W/roles6.txt"; fail "a second remove-identity succeeded"; }
expect "BadNotFound" "$W/roles6.txt"
# shellcheck disable=SC2046
"$GDSADM" roles list $(conn secadm "$W/secadm.pw") > "$W/roles7.txt" 2>&1 || fail "roles list"
grep -q "identity UserName viewer" "$W/roles7.txt" && { cat "$W/roles7.txt"; fail "the rule is still listed"; }
echo "=============== 13. push setup by an address the record lacks ==============="
kill "$DPID" && wait "$DPID" 2>/dev/null
"$DEV" --port "$DEV_PORT" --pki "$W/pki-setup" --setup --admin setup:secret > "$W/setup-device.log" 2>&1 &
DPID=$!
wait_log "$DPID" "$W/setup-device.log" "push_test_server --setup"
SETUP_CERT=$(ls "$W"/pki-setup/ApplCerts/own/certs/selfsigned*.der 2>/dev/null | head -1)
[ -n "$SETUP_CERT" ] || fail "device has no self-signed certificate"
setup_state() { # the device's certificates, keys and lists
    (cd "$W/pki-setup/ApplCerts" && find . -type f -exec sha256sum {} + 2>/dev/null | grep -v rejected | sort)
}
push_setup() { # push_setup [option]
    # shellcheck disable=SC2046
    "$GDSADM" push setup --server-url "opc.tcp://127.0.0.1:$DEV_PORT" --server-uri "$DEV_URI" \
        --server-cert "$SETUP_CERT" --setup-user setup --setup-password-file "$W/admin.pw" "$@" \
        $(conn admin "$W/admin.pw")
}
# the record the certificate comes from names another address. (A device
# built on open62541 lists the host it was dialled by among its DiscoveryUrls,
# so only a record made beforehand lacks it here.)
# shellcheck disable=SC2046
"$GDSADM" apps register --uri "$DEV_URI" --name "OpenGDS push test server" --type Server \
    --discovery-url "opc.tcp://press.invalid:$DEV_PORT" $(conn admin "$W/admin.pw") \
    > "$W/register3.txt" 2>&1 || { cat "$W/register3.txt"; fail "apps register"; }
setup_state > "$W/state1.txt"
push_setup > "$W/setup1.txt" 2>&1 && { cat "$W/setup1.txt"; fail "push setup left the device with a certificate that lacks its address"; }
cat "$W/setup1.txt"
expect "failed at sign: BadCertificateHostNameInvalid" "$W/setup1.txt"
expect "trust list unchanged, certificate unchanged, ApplyChanges not called" "$W/setup1.txt"
expect "the device was not changed: its record names press.invalid, and the URL used for the device has the host 127.0.0.1$" \
    "$W/setup1.txt"
expect "use a URL whose host the record names, .* or pass --suppress-device-hostname-invalid" "$W/setup1.txt"
setup_state > "$W/state2.txt"
cmp "$W/state1.txt" "$W/state2.txt" || fail "the refused setup changed the device"
# it is still in the setup state: the setup runs, and completes
push_setup --suppress-device-hostname-invalid > "$W/setup2.txt" 2>&1 \
    || { cat "$W/setup2.txt"; fail "push setup with the device check suppressed"; }
cat "$W/setup2.txt"
expect "let pass because of --suppress-device-hostname-invalid" "$W/setup2.txt"
expect "after: State Running; the device left the application setup state" "$W/setup2.txt"

echo "=============== 14. push now by an address the record lacks ==============="
kill "$DPID" && wait "$DPID" 2>/dev/null
# the record names localhost alone; the new device's self-signed certificate
# names 127.0.0.1 too, so it can be connected to by that
# shellcheck disable=SC2046
"$GDSADM" apps unregister "$DEV_URI" $(conn admin "$W/admin.pw") > "$W/unreg2.txt" 2>&1 \
    || { cat "$W/unreg2.txt"; fail "apps unregister"; }
# shellcheck disable=SC2046
"$GDSADM" apps register --uri "$DEV_URI" --name "OpenGDS push test server" --type Server \
    --discovery-url "opc.tcp://localhost:$DEV_PORT" $(conn admin "$W/admin.pw") \
    > "$W/register4.txt" 2>&1 || { cat "$W/register4.txt"; fail "apps register"; }
"$DEV" --port "$DEV_PORT" --pki "$W/pki-now" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --admin-cert "$ADM_CERT" > "$W/now-device.log" 2>&1 &
DPID=$!
wait_log "$DPID" "$W/now-device.log" push_test_server
NOW_CERT=$(ls "$W"/pki-now/ApplCerts/own/certs/selfsigned*.der 2>/dev/null | head -1)
[ -n "$NOW_CERT" ] || fail "device has no self-signed certificate"
now_state() { # the device's certificates, keys and lists
    (cd "$W/pki-now/ApplCerts" && find . -type f -exec sha256sum {} + 2>/dev/null | grep -v rejected | sort)
}
push_now() { # push_now <host>
    # shellcheck disable=SC2046
    "$GDSADM" push now "$DEV_URI" --server-url "opc.tcp://$1:$DEV_PORT" --server-cert "$NOW_CERT" \
        $(conn admin "$W/admin.pw")
}
now_state > "$W/state3.txt"
push_now 127.0.0.1 > "$W/now1.txt" 2>&1 \
    && { cat "$W/now1.txt"; fail "push now left the device with a certificate that lacks its address"; }
cat "$W/now1.txt"
expect "failed at sign: BadCertificateHostNameInvalid" "$W/now1.txt"
expect "trust list unchanged, certificate unchanged, ApplyChanges not called" "$W/now1.txt"
expect "the device was not changed: its record names localhost, and the URL used for the device has the host 127.0.0.1$" \
    "$W/now1.txt"
expect "use a URL whose host the record names, .* or pass --suppress-device-hostname-invalid" "$W/now1.txt"
now_state > "$W/state4.txt"
cmp "$W/state3.txt" "$W/state4.txt" || fail "the refused push changed the device"
push_now localhost > "$W/now2.txt" 2>&1 || { cat "$W/now2.txt"; fail "push now by the record's address"; }
cat "$W/now2.txt"
expect "trust list updated, certificate updated, ApplyChanges done" "$W/now2.txt"
expect "the device presents the issued certificate" "$W/now2.txt"
echo "PUSH TRACER PASSED"
