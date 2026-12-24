#!/bin/sh
# examples/pull_agent replaces its files as one set (OPC 10000-12 §7.6 Table
# 21, "Persist TrustList": "They must be persisted at the same time to ensure a
# consistent setup"), against opengdsd. pull_agent_stop is the example with the
# steps of its save counted (stop_hook.h). Three parts, with an opengdsd and a
# pair of ports each, so that they run side by side: part 1 is 1 to 3 below,
# part 2 is 4, part 3 is 5 to 7.
#   1. a first run, and a second one that changes nothing
#   2. a first run that fails at connect leaves no key behind
#   3. a stop at every step of a save that replaces the certificate
#   4. the same with that step failing in place of the stop
#   5. a stop at every step of a save that removes a pending request
#   6. a second run on the same folder is refused
#   7. folders the agent refuses, and leaves as they are
# "settled" in 3 to 6: the next start finds the former state or the new one.
# Usage: run_pull_agent_files.sh <build-dir> <work-dir> <part>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../listening.sh" # listening()
B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
PART=${3:?part}
case $PART in 1 | 2 | 3) ;; *) echo "no part $PART"; exit 2 ;; esac
PORT=${OPENGDS_PORT:-$((5928 + 2 * PART))} # 5930, 5932, 5934
DEAD_PORT=$((PORT + 1)) # nothing listens here
GDSD="$B/src/daemon/opengdsd"
SIGNER="$B/src/signer/opengds-signer"
GDSADM="$B/src/daemon/gdsadm"
AGENT="$B/examples/pull_agent"
STOP="$B/tests/integration/pull/pull_agent_stop"
GDS="opc.tcp://127.0.0.1:$PORT"
NAMES="cert.der key.der app-id pending-id pending-key.der trustlist.bin trustlist-time lock \
issuer0.der issuer1.der issuer2.der issuer3.der issuer4.der issuer5.der issuer6.der issuer7.der"

rm -rf "$W"
mkdir -p "$W"
chmod 700 "$W"
W=$(cd "$W" && pwd)
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null; done; true; }
trap cleanup EXIT INT TERM

fail() {
    echo "PULL AGENT FILES FAILED: $1"
    [ -f "$W/out.txt" ] && { echo "--- the last run"; tail -20 "$W/out.txt"; }
    [ -n "${D:-}" ] && { echo "--- $D"; ls -lA "$D"; }
    echo "--- tail of gds.log"; tail -20 "$W/gds.log"
    exit 1
}

printf 'secret\n' > "$W/admin.pw"
printf 'agent-files-ca-passphrase\n' > "$W/ca.pw"
chmod 600 "$W/admin.pw" "$W/ca.pw"
CRED=$("$GDSADM" hash-password < "$W/admin.pw") || fail "gdsadm hash-password"
echo "admin DiscoveryAdmin,CertificateAuthorityAdmin $CRED" > "$W/users"
chmod 600 "$W/users"
cat > "$W/opengds.conf" <<CONF
application_uri = urn:opengds:files:gds
port = $PORT
loopback_only = true
data_dir = $W/data
users_file = $W/users
ca_dir = $W/ca
signer = $SIGNER
ca_passphrase_file = $W/ca.pw
organization = OpenGDS agent files
approval = auto
CONF
"$GDSD" --config "$W/opengds.conf" > "$W/gds.log" 2>&1 &
PID=$!
PIDS="$PID"
i=0
until listening "$W/gds.log"; do
    i=$((i + 1))
    kill -0 "$PID" 2>/dev/null || fail "opengdsd exited during start"
    [ $i -gt 300 ] && fail "opengdsd did not start in 30 s"
    sleep 0.1
done

# run <program> <dir> <application> [<GDS URL>]; output in $W/out.txt
run() {
    "$1" --gds "${4:-$GDS}" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --app-uri "urn:opengds:files:$3" --name "Files $3" --dir "$2" \
        --user admin --password-file "$W/admin.pw" > "$W/out.txt" 2>&1
}
said() { grep -q "$1" "$W/out.txt"; }

only_names() { # only_names <dir>; key.der.tmp as in $W/old is allowed too
    for f in "$1"/* "$1"/.[!.]*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        n=${f##*/}
        case " $NAMES " in *" $n "*) continue ;; esac
        [ "$n" = key.der.tmp ] && cmp -s "$f" "$W/old/key.der.tmp" && continue
        fail "$n is left in $1"
    done
}
pair_fits() { # pair_fits <dir>
    c=$(openssl x509 -inform DER -in "$1/cert.der" -noout -pubkey) || fail "no certificate in $1"
    k=$(openssl pkey -inform DER -in "$1/key.der" -pubout) || fail "no key in $1"
    [ "$c" = "$k" ] || fail "cert.der and key.der in $1 are no pair"
}
# settled <dir> <old dir> <application> replace|remove; sets STATE to old or new
settled() {
    run "$AGENT" "$1" "$3" "opc.tcp://127.0.0.1:$DEAD_PORT"
    [ $? -eq 1 ] && said "failed at connect" || fail "$1 is not loaded"
    only_names "$1"
    pair_fits "$1"
    if diff -r -x lock "$1" "$2" > /dev/null 2>&1; then
        STATE=old
        return
    fi
    STATE=new
    if [ "$4" = remove ]; then
        [ ! -e "$1/pending-id" ] && [ ! -e "$1/pending-key.der" ] \
            && diff -r -x lock -x 'pending*' "$1" "$2" > /dev/null \
            || fail "$1 is neither the former state nor the new one"
        return
    fi
    cmp -s "$1/cert.der" "$2/cert.der" && fail "$1 has the former certificate and other files"
    openssl x509 -inform DER -in "$1/cert.der" | openssl verify -CAfile "$W/ca.pem" > /dev/null \
        || fail "the new certificate in $1 is not from the CA"
    for n in issuer0.der app-id trustlist.bin trustlist-time; do
        [ -s "$1/$n" ] || fail "$n is missing in $1"
    done
    [ ! -e "$1/pending-id" ] && [ ! -e "$1/pending-key.der" ] || fail "a pending request in $1"
}

openssl x509 -inform DER -in "$W/ca/ca.der" -out "$W/ca.pem" || fail "openssl x509"
# first_run: $W/first, the folder of a first run; D is set to it
first_run() {
    D="$W/first"
    mkdir "$D"
    run "$AGENT" "$D" first || fail "first run"
}

# A folder with a self-signed pair and, as a version before could leave it, a
# key.der.tmp
mkdir "$W/old"
cat > "$W/own.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = Files stop
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign
extendedKeyUsage = clientAuth,serverAuth
subjectAltName = URI:urn:opengds:files:stop
CNF
openssl req -x509 -config "$W/own.cnf" -newkey rsa:2048 -nodes -sha256 -days 30 \
    -keyout "$W/own.pem" -outform DER -out "$W/old/cert.der" > "$W/openssl.txt" 2>&1 \
    || fail "openssl req"
openssl pkey -in "$W/own.pem" -outform DER -out "$W/old/key.der" || fail "openssl pkey"
openssl genpkey -algorithm RSA -outform DER -out "$W/old/key.der.tmp" 2> "$W/openssl.txt" \
    || fail "openssl genpkey"

# every_step STOP|FAIL: the complete run renews the certificate
every_step() {
    N=1
    OLD_STATES=0
    NEW_STATES=0
    INSIDE=0
    while :; do
        D="$W/step"
        rm -rf "$D"
        cp -pR "$W/old" "$D"
        env "PULL_AGENT_$1_AT=$N" "$STOP" --gds "$GDS" --trust "$W/ca/ca.der" \
            --crl "$W/ca/ca.crl" --app-uri urn:opengds:files:stop --name "Files stop" --dir "$D" \
            --user admin --password-file "$W/admin.pw" > "$W/out.txt" 2>&1
        RC=$?
        [ $RC -eq 0 ] && break
        if [ "$1" = STOP ]; then
            [ $RC -eq 9 ] || fail "step $N: exit $RC"
        else
            [ $RC -eq 1 ] && said "pull_agent: writing $D: " || fail "step $N: exit $RC"
        fi
        if [ -e "$D/commit" ]; then # and once more, inside the recovery
            PULL_AGENT_STOP_AT=2 run "$STOP" "$D" stop
            [ $? -eq 9 ] || fail "step $N: no stop in the recovery"
            INSIDE=$((INSIDE + 1))
        fi
        settled "$D" "$W/old" stop replace
        if [ $STATE = old ]; then
            OLD_STATES=$((OLD_STATES + 1))
        else
            NEW_STATES=$((NEW_STATES + 1))
        fi
        run "$AGENT" "$D" stop || fail "step $N: the next run"
        cp "$D/cert.der" "$W/kept.der"
        run "$AGENT" "$D" stop && said "update required: no" && cmp -s "$D/cert.der" "$W/kept.der" \
            || fail "step $N: the run after the next one"
        N=$((N + 1))
        [ $N -le 60 ] || fail "more than 60 steps"
    done
    [ $N -ge 30 ] || fail "only $((N - 1)) steps"
    [ ! -e "$D/key.der.tmp" ] || fail "a complete run left key.der.tmp"
    settled "$D" "$W/old" stop replace
    [ $STATE = new ] || fail "a complete run changed nothing"
    echo "ok: $((N - 1)) steps; after them the former state $OLD_STATES times, the new one \
$NEW_STATES times; $INSIDE times stopped in the recovery too"
}

if [ "$PART" = 1 ]; then

echo "=============== 1. a first run, then one that changes nothing ==============="
first_run
[ "$(stat -c %a "$D/key.der")" = 600 ] && [ "$(stat -c %a "$D/lock")" = 600 ] \
    || fail "key.der or lock is not 0600"
only_names "$D"
pair_fits "$D"
cp -pR "$D" "$W/first.copy"
run "$AGENT" "$D" first || fail "second run"
said "update required: no" || fail "the second run renewed"
diff -r "$D" "$W/first.copy" > /dev/null || fail "the second run changed files"
echo "ok"

echo "=============== 2. a first run that fails ==============="
D="$W/unreached"
mkdir "$D"
run "$AGENT" "$D" unreached "opc.tcp://127.0.0.1:$DEAD_PORT"
[ $? -eq 1 ] && said "failed at connect" || fail "a run without a GDS"
[ "$(ls -A "$D")" = lock ] || fail "a failed first run left files"
run "$AGENT" "$D" unreached || fail "the run after it"
echo "ok"

echo "=============== 3. a stop at every step, replacing ==============="
every_step STOP

fi # part 1

if [ "$PART" = 2 ]; then

echo "=============== 4. a failure at every step, replacing ==============="
every_step FAIL

fi # part 2

if [ "$PART" = 3 ]; then

echo "=============== 5. a stop at every step, removing ==============="
first_run
rm -rf "$W/pending"
cp -pR "$W/first" "$W/pending"
run "$AGENT" "$W/pending" first || fail "the run before"
printf 'ns=1;g=6F3A9C21-5B7E-4D10-9A2C-8E1F0B4D7C55' > "$W/pending/pending-id"
openssl genpkey -algorithm RSA -outform DER -out "$W/pending/pending-key.der" \
    2> "$W/openssl.txt" || fail "openssl genpkey"
N=1
OLD_STATES=0
NEW_STATES=0
while :; do
    D="$W/step"
    rm -rf "$D"
    cp -pR "$W/pending" "$D"
    PULL_AGENT_STOP_AT=$N run "$STOP" "$D" first
    RC=$?
    [ $RC -eq 9 ] || break
    settled "$D" "$W/pending" first remove
    if [ $STATE = old ]; then
        OLD_STATES=$((OLD_STATES + 1))
    else
        NEW_STATES=$((NEW_STATES + 1))
    fi
    run "$AGENT" "$D" first || run "$AGENT" "$D" first || fail "step $N: the next runs"
    N=$((N + 1))
    [ $N -le 60 ] || fail "more than 60 steps"
done
[ $RC -eq 1 ] && said "failed at StartSigningRequest/FinishRequest" || fail "the complete run: exit $RC"
[ $N -ge 30 ] || fail "only $((N - 1)) steps"
settled "$D" "$W/pending" first remove
[ $STATE = new ] || fail "the complete run kept the request"
echo "ok: $((N - 1)) steps; after them the former state $OLD_STATES times, the new one \
$NEW_STATES times"

echo "=============== 6. a second run on the same folder ==============="
D="$W/step"
rm -rf "$D"
cp -pR "$W/old" "$D"
PULL_AGENT_PAUSE_AT=1 "$STOP" --gds "$GDS" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
    --app-uri urn:opengds:files:stop --name "Files stop" --dir "$D" --user admin \
    --password-file "$W/admin.pw" > "$W/paused.txt" 2>&1 &
FIRST=$!
PIDS="$PIDS $FIRST"
i=0
until grep -q "^paused" "$W/paused.txt"; do
    i=$((i + 1))
    kill -0 "$FIRST" 2>/dev/null || { cat "$W/paused.txt"; fail "the first run ended"; }
    [ $i -gt 600 ] && fail "the first run did not pause"
    sleep 0.1
done
run "$AGENT" "$D" stop
[ $? -eq 1 ] && grep -qFx "pull_agent: another run is using $D" "$W/out.txt" \
    || fail "a second run was not refused"
wait "$FIRST" || { cat "$W/paused.txt"; fail "the first run"; }
settled "$D" "$W/old" stop replace
[ $STATE = new ] || fail "the first run changed nothing"
echo "ok"

echo "=============== 7. what load refuses ==============="
listing() { # names, sizes and contents; for a link its target
    for f in "$1"/*; do
        if [ -L "$f" ]; then
            echo "${f##*/} -> $(readlink "$f")"
        else
            echo "${f##*/} $(stat -c %s "$f") $(sha256sum < "$f")"
        fi
    done
}
fresh() {
    D="$W/bad"
    rm -rf "$D"
    cp -pR "$W/first" "$D"
}
refused() { # refused <what> <the line on stderr>
    listing "$D" > "$W/before.txt"
    "$AGENT" --gds "$GDS" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --app-uri urn:opengds:files:first --name "Files first" --dir "$D" --user admin \
        --password-file "$W/admin.pw" > "$W/out.txt" 2> "$W/err.txt"
    RC=$?
    cat "$W/err.txt" >> "$W/out.txt"
    [ $RC -eq 1 ] || fail "$1: exit $RC"
    grep -qFx "$2" "$W/err.txt" || fail "$1: not said: $2"
    said "failed at" && fail "$1: the GDS was asked"
    listing "$D" | diff "$W/before.txt" - || fail "$1: the folder changed"
    echo "ok: $1"
}
fresh
mv "$D/key.der" "$D/key.der.tmp"
cp "$W/old/key.der" "$D/key.der"
cp "$D/key.der.tmp" "$W/kept.key"
refused "another key, the right one in key.der.tmp" \
    "pull_agent: $D/cert.der and $D/key.der do not belong together; nothing was changed"
cmp -s "$D/key.der.tmp" "$W/kept.key" || fail "key.der.tmp was touched"
mv "$D/key.der.tmp" "$D/key.der"
run "$AGENT" "$D" first || fail "the run after the key was moved back"
fresh
rm "$D/cert.der"
refused "no cert.der" \
    "pull_agent: $D/cert.der and $D/key.der do not belong together; nothing was changed"
fresh
rm "$D/cert.der" "$D/key.der"
ln -s "$W/nowhere" "$D/cert.der"
ln -s "$W/nowhere" "$D/key.der"
refused "dangling links for the pair" "pull_agent: reading the files: i/o error"
fresh
head -c 4194305 /dev/zero > "$D/trustlist.bin"
refused "a trustlist.bin above its limit" "pull_agent: reading the files: input above limit"
fresh
head -c 513 /dev/zero > "$D/app-id"
refused "an app-id above its limit" "pull_agent: reading the files: input above limit"

fi # part 3

echo "PULL AGENT FILES PASSED"
