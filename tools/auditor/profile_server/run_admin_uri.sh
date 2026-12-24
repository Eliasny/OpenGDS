#!/bin/sh
# --admin-cert with an ApplicationUri of its own: the Auditor announces that
# URI (OPC 10000-4 §5.7.2). push_test_server refuses a Session whose
# clientDescription names another one (the library's default,
# allowAllCertificateUris). A certificate without one gets a note.
# Usage: run_admin_uri.sh <bindir> <workdir> <port>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../../tests/listening.sh" # listening()
B=$(cd "$1" && pwd)
rm -rf "$2"
mkdir -p "$2"
chmod 700 "$2"
W=$(cd "$2" && pwd)
PORT=$3
O=${OPENSSL:-openssl}
SRV=""
trap '[ -n "$SRV" ] && kill "$SRV" 2>/dev/null; true' EXIT INT TERM
cd "$W" || exit 2

# identity <name> <subjectAltName>: a self-signed application certificate
identity() {
    cat > "$1.cnf" <<CNF
[req]
distinguished_name=dn
[dn]
[ext]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign
extendedKeyUsage=serverAuth,clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=$2
CNF
    "$O" req -x509 -newkey rsa:2048 -nodes -keyout "$1.pem" -outform DER -out "$1.der" \
        -subj "/CN=$1" -days 30 -config "$1.cnf" -extensions ext >> openssl.log 2>&1 &&
        "$O" pkey -in "$1.pem" -outform DER -out "$1.key.der" >> openssl.log 2>&1 ||
        { echo "openssl failed:"; cat openssl.log; exit 2; }
}
identity other-uri URI:urn:opengds:test:another-admin,DNS:localhost
identity no-uri DNS:localhost

"$B/gdsaudit" server --work "$W/aud" --init-only > /dev/null || exit 2
"$B/push_test_server" --port "$PORT" --pki "$W/pki" --trust "$W/aud/own/cert.der" \
    --trust "$W/other-uri.der" --admin-cert "$W/other-uri.der" > server.log 2>&1 &
SRV=$!
i=0
until listening server.log; do
    i=$((i + 1))
    if [ $i -gt 100 ]; then echo "push_test_server did not start:"; cat server.log; exit 2; fi
    sleep 0.1
done

audit() { # audit <certificate name>
    "$B/gdsaudit" server --url "opc.tcp://127.0.0.1:$PORT" --tofu --work "$W/aud" \
        --admin-cert "$W/$1.der" --admin-key "$W/$1.key.der" --only SRV-CAP-01
}
RC=0
NOTE="# the certificate given with --admin-cert names no ApplicationUri; a server may refuse it"
audit other-uri > other.tap 2>&1
if ! grep -q "^ok .* SRV-CAP-01" other.tap || ! grep -q "verdict: pass" other.tap ||
    grep -qF "$NOTE" other.tap; then
    echo "FAILED: with an admin certificate of another ApplicationUri SRV-CAP-01 should pass"
    cat other.tap
    RC=1
fi
audit no-uri > none.tap 2>&1
G=$?
if [ "$(grep -cxF "$NOTE" none.tap)" != 1 ] || [ $G -eq 2 ]; then
    echo "FAILED: a certificate without an ApplicationUri gets one note and no error (exit $G)"
    cat none.tap
    RC=1
fi
[ $RC -eq 0 ] && echo "--admin-cert: its ApplicationUri is announced; one without gets a note"
exit $RC
