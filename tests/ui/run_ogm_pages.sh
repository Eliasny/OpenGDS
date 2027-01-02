#!/bin/sh
# OpenGDS Manager's pages against opengdsd: see test_ogm_pages.c for the
# steps. The applications' certificates and requests are sdk_client's
# (tests/sdk). Two requests wait, the test's certificates and revocation lists
# are made here with openssl ca (one directory per CA, no
# authorityKeyIdentifier in a list, and each list's number set here, so
# "newer" never depends on the clock). The test stops the server with SIGSTOP
# and kills it at the end.
# Usage: run_ogm_pages.sh <build-dir> <work-dir>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PORT=${OPENGDS_PORT:-4865}
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
SDKC="$B/tests/sdk/sdk_client"
TEST="$B/tests/ui/test_ogm_pages"
URL="opc.tcp://127.0.0.1:$PORT"
P=urn:example:plant

rm -rf "$W"
mkdir -p "$W/pki"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PID=""
cleanup() {
    # a stopped server takes no SIGTERM
    [ -n "$PID" ] && { kill -CONT "$PID" 2>/dev/null; kill "$PID" 2>/dev/null; }
    true
}
trap cleanup EXIT INT TERM
fail() {
    echo "UI PAGES TEST FAILED: $1"
    for l in "$W"/*.log; do [ -f "$l" ] && { echo "--- tail of $l"; tail -30 "$l"; }; done
    exit 1
}

printf 'secret-for-the-pages-test\n' > "$W/admin.pw"
printf 'pages-test-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
{
    echo "admin DiscoveryAdmin,CertificateAuthorityAdmin,RegistrationAuthorityAdmin,SecurityAdmin $CRED"
    echo "approver RegistrationAuthorityAdmin $CRED"
    echo "secadmin SecurityAdmin $CRED"
    echo "operator Observer $CRED"
} > "$W/users"
chmod 600 "$W/users"

conf() { # conf <approval>
    cat > "$W/opengds.conf" <<CONF
application_uri = urn:example:plant:gds
application_name = Plant GDS
port = $PORT
hostname = 127.0.0.1
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = Example Plant
single_admin = true
approval = $1
CONF
}
start_gds() {
    : > "$W/gds.log"
    "$GDSD" --config "$W/opengds.conf" >> "$W/gds.log" 2>&1 &
    PID=$!
    i=0
    until listening "$W/gds.log"; do
        i=$((i + 1))
        kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
        [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
        sleep 0.1
    done
}
pull() { # pull <app-uri> <pki-dir> [extra...]
    u=$1 k=$2
    shift 2
    "$SDKC" pull --gds "$URL" --pki "$k" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --user admin --password-file "$W/admin.pw" --app-uri "$u" "$@"
}

conf auto
start_gds
# the tools' own certificate, for gdsadm
pull "$P:engineering" "$W/pki-tools" > "$W/tools.log" 2>&1 || fail "tools certificate"
cat > "$W/plant.csv" <<CSV
ApplicationUri,ApplicationName,ApplicationType,DiscoveryUrls,ServerCapabilities
$P:press2,"Press 2, hall B",Server,opc.tcp://press2.plant.example:4840,DA
$P:hmi1,Operator HMI 1,Client,,
CSV
"$GDSADM" apps import "$W/plant.csv" --gds "$URL" --cert "$W/pki-tools/own/cert.der" \
    --key "$W/pki-tools/own/private/key.der" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --user admin --password-file "$W/admin.pw" > "$W/import.log" 2>&1 || fail "apps import"
kill -TERM "$PID"
wait "$PID" || fail "opengdsd did not exit cleanly"
PID=""

# two requests wait
conf manual
start_gds
# each asks once and leaves its request waiting: exit 3
for a in press2 hmi1; do
    pull "$P:$a" "$W/pki-$a" --poll-seconds 0 > "$W/wait-$a.log" 2>&1
    RC=$?
    [ $RC = 3 ] || fail "request of $a: exit $RC, not 3"
    grep -q "^sdk_client: pending " "$W/wait-$a.log" || fail "request of $a does not wait"
done

# ---- the certificates and lists of the trust list's steps ----
K="$W/pki"
ssl() { openssl "$@" >> "$W/openssl.log" 2>&1 || fail "openssl $1 $2"; }
cadir() { # cadir <name>: a database for openssl ca
    mkdir -p "$K/$1.db/new"
    : > "$K/$1.db/index.txt"
    echo 01 > "$K/$1.db/serial"
    echo 01 > "$K/$1.db/crlnumber"
    cat > "$K/$1.cnf" <<CONF
[ca]
default_ca = d
[d]
database = $K/$1.db/index.txt
new_certs_dir = $K/$1.db/new
serial = $K/$1.db/serial
crlnumber = $K/$1.db/crlnumber
certificate = $K/$1.pem
private_key = $K/$1.key
default_md = sha256
default_days = 30
default_crl_days = 30
policy = p
unique_subject = no
[p]
commonName = supplied
organizationName = optional
[cax]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[delta]
2.5.29.27 = critical,DER:02:01:02
CONF
}
key() { ssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$K/$1.key"; }
der() { ssl x509 -in "$K/$1.pem" -outform der -out "$K/$1.der"; }
root() { # root <name> <common name>: a self-signed CA
    key "$1"
    ssl req -x509 -new -key "$K/$1.key" -subj "/CN=$2" -days 30 \
        -addext basicConstraints=critical,CA:TRUE \
        -addext keyUsage=critical,keyCertSign,cRLSign -out "$K/$1.pem"
    cadir "$1"
    der "$1"
}
issue() { # issue <ca> <name> <common name> <extensions file>
    key "$2"
    ssl req -new -key "$K/$2.key" -subj "/CN=$3" -out "$K/$2.csr"
    ssl ca -batch -notext -config "$K/$1.cnf" -in "$K/$2.csr" -extfile "$4" -out "$K/$2.pem"
    der "$2"
}
crl() { # crl <ca> <name> <number> [extensions section]
    printf '%02d\n' "$3" > "$K/$1.db/crlnumber"
    ssl ca -config "$K/$1.cnf" -gencrl ${4:+-crlexts "$4"} -out "$K/$2.pem"
    ssl crl -in "$K/$2.pem" -outform der -out "$K/$2.der"
}
leafext() { # leafext <name>
    cat > "$K/$1.ext" <<CONF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = URI:urn:test:$1,DNS:$1.test
CONF
}
cat > "$K/ca.ext" <<CONF
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
CONF

root ca1 "Test CA 1"
root ca1b "Test CA 1"
root ca2 "Test CA 2"
root lost "Test CA elsewhere"
issue lost sub "Test CA below it" "$K/ca.ext"
leafext leaf
leafext leaf2
issue ca1 leaf "Test leaf" "$K/leaf.ext"
issue ca1 leaf2 "Test leaf 2" "$K/leaf2.ext"
# end-entity and self-signed
leafext other
key other
ssl req -x509 -new -key "$K/other.key" -subj "/CN=Test other" -days 30 \
    -addext basicConstraints=critical,CA:FALSE \
    -addext keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign \
    -addext extendedKeyUsage=serverAuth,clientAuth \
    -addext subjectAltName=URI:urn:test:other,DNS:other.test -out "$K/other.pem"
der other
# a CA that ran out in 2021
key oldca
cadir oldca
ssl req -new -key "$K/oldca.key" -subj "/CN=Test old CA" -out "$K/oldca.csr"
ssl ca -batch -notext -selfsign -config "$K/oldca.cnf" -in "$K/oldca.csr" -extensions cax \
    -startdate 20200101000000Z -enddate 20210101000000Z -out "$K/oldca.pem"
der oldca
# a CA with the name of the GDS's own and another key
key gdslike
ssl x509 -x509toreq -inform der -in "$W/ca/ca.der" -signkey "$K/gdslike.key" -out "$K/gdslike.csr"
ssl x509 -req -in "$K/gdslike.csr" -signkey "$K/gdslike.key" -days 30 -extfile "$K/ca.ext" \
    -out "$K/gdslike.pem"
cadir gdslike
der gdslike

crl ca1 crl1 1
crl ca1 delta3 3 delta
ssl ca -config "$K/ca1.cnf" -revoke "$K/leaf2.pem"
crl ca1 crl2 2
ssl ca -config "$K/ca1.cnf" -revoke "$K/leaf.pem"
crl ca1 crl4 4
crl ca1b crlb 10
crl ca2 delta-ca2 1 delta
crl ca2 crl-ca2 2
crl gdslike crl-gdslike 1
crl lost crl-lost 1

XDG_CONFIG_HOME="$W/config" "$TEST" "$URL" "$W/ca/ca.der" "$W/ca/ca.crl" "$W/admin.pw" "$PID" "$K" \
    > "$W/test.log" 2>&1
RC=$?
cat "$W/test.log"
[ $RC = 0 ] || fail "test_ogm_pages"
# the test's last step killed it
wait "$PID" 2>/dev/null
kill -0 "$PID" 2>/dev/null && fail "opengdsd is still there"
PID=""
echo "UI PAGES TEST PASSED"
