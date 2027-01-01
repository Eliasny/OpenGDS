#!/bin/sh
# The Brainpool, Ed25519 and Ed448 certificate types: opengdsd with
# opengds-signer, on localhost.
#   1. a first start: three types, as before
#   2. the four CA directories made, restart: seven CAs, the three unchanged
#   3. test_cert_types types: each type over the wire (12 §7.8.4.13 to
#      §7.8.4.16)
#   4. gdsadm certs status names them
#   5. gdsctl backup while opengdsd runs, gdsctl restore to new places:
#      opengdsd goes on from there with the same seven CAs
#   6. gdsadm apps unregister, then gdsctl verify-audit: no finding
# Usage: run_types_vs_opengdsd.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-6480}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
GDSCTL="$B/src/gdsctl/gdsctl"
TYPES="$B/tests/integration/pull/test_cert_types"
NEW="brainpoolP256r1 brainpoolP384r1 curve25519 curve448"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; true; }
trap cleanup EXIT INT TERM

fail() {
    echo "CERTIFICATE TYPES FAILED: $1"
    for l in "$W"/gds*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -40 "$l"; }; done
    exit 1
}
expect() { grep -q "$1" "$2" || { cat "$2"; fail "'$1' not found in $2"; }; }

start_gds() { # start_gds <log>
    "$GDSD" --config "$W/opengds.conf" > "$1" 2>&1 &
    PID=$!
    i=0
    until listening "$1"; do
        i=$((i + 1))
        kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
        [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
        sleep 0.1
    done
}
stop_gds() {
    kill -TERM "$PID"
    wait "$PID" || fail "opengdsd did not exit cleanly on SIGTERM"
    PID=""
}
types() { # types <mode> <ca-dir>
    "$TYPES" "$1" "opc.tcp://127.0.0.1:$PORT" "$2/ca.der" "$2/ca.crl" registrar \
        "$W/registrar.pw" "$2" "$W" || fail "test_cert_types $1"
}

printf 'secret\n' > "$W/registrar.pw"
printf 'cert-types-ca-passphrase\n' > "$W/ca.pw"
printf 'cert-types-backup-passphrase\n' > "$W/backup.pw"
chmod 600 "$W/registrar.pw" "$W/ca.pw" "$W/backup.pw"
CRED=$("$GDSADM" hash-password < "$W/registrar.pw") || fail "gdsadm hash-password"
echo "registrar DiscoveryAdmin,CertificateAuthorityAdmin,SecurityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:cert-types:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS certificate types
approval = auto
CONF

echo "=============== 1. without the four directories ==============="
start_gds "$W/gds1.log"
expect "issuing CAs: RSA, P-256, P-384$" "$W/gds1.log"
types without "$W/ca"
stop_gds

echo "=============== 2. the directories made ==============="
(cd "$W/ca" && sha256sum ca.der nistP256/ca.der nistP384/ca.der) > "$W/three.sha" ||
    fail "the three CA certificates"
for d in $NEW; do mkdir -m 700 "$W/ca/$d" || fail "mkdir $d"; done
start_gds "$W/gds2.log"
expect "issuing CAs: RSA, P-256, P-384, brainpoolP256r1, brainpoolP384r1, curve25519, curve448$" \
    "$W/gds2.log"
(cd "$W/ca" && sha256sum -c "$W/three.sha") || fail "one of the three CA certificates changed"

echo "=============== 3. the four types ==============="
types types "$W/ca"

echo "=============== 4. gdsadm certs status ==============="
"$GDSADM" certs status --store "$W/data/opengds.db" > "$W/certs.txt" || fail "gdsadm certs status"
cat "$W/certs.txt"
for n in EccBrainpoolP256r1 EccBrainpoolP384r1 EccCurve25519 EccCurve448; do
    grep -q "urn:opengds:test:cert-types.*valid until .*	$n\$" "$W/certs.txt" ||
        fail "no line for $n"
done
# it has no RsaSha256 certificate and four others: no line says it has none
grep -q "urn:opengds:test:cert-types.*no certificate" "$W/certs.txt" &&
    fail "a 'no certificate' line for the application"

echo "=============== 5. gdsctl backup and restore ==============="
"$GDSCTL" backup --store "$W/data/opengds.db" --ca-dir "$W/ca" --out "$W/types.ogdsbak" \
    --passphrase-file "$W/backup.pw" --kdf-cost 10 || fail "gdsctl backup of a running opengdsd"
stop_gds
R="$W/restored"
mkdir -p "$R/data"
"$GDSCTL" restore --archive "$W/types.ogdsbak" --passphrase-file "$W/backup.pw" \
    --store "$R/data/opengds.db" --ca-dir "$R/ca" || fail "gdsctl restore"
for d in $NEW; do
    cmp "$W/ca/$d/ca.der" "$R/ca/$d/ca.der" || fail "the restored $d/ca.der differs"
done
sed -i -e "s#^data_dir = .*#data_dir = $R/data#" -e "s#^ca_dir = .*#ca_dir = $R/ca#" \
    "$W/opengds.conf"
start_gds "$W/gds-restored.log"
types restored "$R/ca"
for d in $NEW; do
    cmp "$W/ca/$d/ca.der" "$R/ca/$d/ca.der" || fail "opengdsd made a new $d CA after the restore"
done

echo "=============== 6. unregister, then verify-audit ==============="
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=cert types admin" \
    -addext "subjectAltName=URI:urn:opengds:test:cert-types:admin" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment" \
    -addext "extendedKeyUsage=clientAuth" -keyout "$W/admin.pem" -outform DER \
    -out "$W/admin.der" > "$W/openssl.log" 2>&1 || { cat "$W/openssl.log"; fail "openssl req"; }
openssl pkey -in "$W/admin.pem" -outform DER -out "$W/admin.key.der" || fail "openssl pkey"
chmod 600 "$W/admin.pem" "$W/admin.key.der"
"$GDSADM" apps unregister urn:opengds:test:cert-types --gds "opc.tcp://127.0.0.1:$PORT" \
    --cert "$W/admin.der" --key "$W/admin.key.der" --trust "$R/ca/ca.der" --crl "$R/ca/ca.crl" \
    --user registrar --password-file "$W/registrar.pw" > "$W/unregister.log" 2>&1 ||
    { cat "$W/unregister.log"; fail "gdsadm apps unregister"; }
"$GDSCTL" verify-audit --store "$R/data/opengds.db" --journal "$R/ca/issuance.journal" \
    > "$W/audit.log" 2>&1 || { cat "$W/audit.log"; fail "gdsctl verify-audit"; }
cat "$W/audit.log"
expect "^findings: 0$" "$W/audit.log"
stop_gds
echo "CERTIFICATE TYPES PASSED"
