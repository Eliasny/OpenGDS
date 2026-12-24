#!/bin/sh
# Run the GDS profile (gdsaudit gds) against variants of the mock GDS: faults
# that a test must catch, and behaviour that the specification leaves open,
# which no test may fail (profile_client/mock_gds.h lists them). In the CSV
# file an "@" line starts a run, the lines below it are its tests and the
# verdict each must get:
#   @ VARIANT... [no-anonymous] [no-outsider] [no-user] [read-only]
#   test,verdict
#   ~ text that the run's output must hold
# no-anonymous: the mock refuses Anonymous Sessions; no-outsider: gdsaudit
# gets no --outsider-user; no-user: gdsaudit gets no user at all; read-only:
# gdsaudit gets no --allow-changes.
# Usage: run_mock_variants.sh <bindir> <workdir> <expected.csv>
# SPDX-License-Identifier: MPL-2.0
set -u
. "$(dirname "$0")/../../../tests/listening.sh" # listening()
B=$(cd "$1" && pwd)
W=$2
CSV=$3
PORT=${GDS_PORT:-6243}
rm -rf "$W"
mkdir -p "$W"
W=$(cd "$W" && pwd)
GDS=""
trap '[ -n "$GDS" ] && kill "$GDS" 2>/dev/null; true' EXIT INT TERM
printf 'secret\n' > "$W/registrar.pw"
printf 'guest\n' > "$W/visitor.pw"
chmod 600 "$W/registrar.pw" "$W/visitor.pw"

start_mock() { # log file, mock_gds options...
    log=$1
    shift
    : > "$log"
    "$B/mock_gds" --port "$PORT" --ca-dir "$W/ca" --user registrar:secret \
        --visitor visitor:guest --approve-after 0 "$@" > "$log" 2>&1 &
    GDS=$!
    i=0
    until listening "$log"; do
        i=$((i + 1))
        if [ $i -gt 100 ]; then echo "mock GDS did not start:"; cat "$log"; return 1; fi
        sleep 0.1
    done
}

one() { # number of the run
    names="" anonymous=yes outsider=yes user=yes changes=yes
    for v in $(cat "$W/$1.run"); do
        case $v in
        no-anonymous) anonymous="" ;;
        no-outsider) outsider="" ;;
        no-user) user="" outsider="" ;;
        read-only) changes="" ;;
        *) names="$names${names:+,}$v" ;;
        esac
    done
    n=$1
    start_mock "$W/$n.log" --break "$names" ${anonymous:+--anonymous} || return 1
    set -- --url "opc.tcp://127.0.0.1:$PORT" --trust "$W/ca/ca.der" --crl "$W/ca/ca.crl" \
        --work "$W/auditor" --poll-seconds 10 --expect "$W/$n.csv" \
        --only "$(sed 's/^/=/; s/,.*//' "$W/$n.csv" | paste -sd, -)"
    [ -n "$changes" ] && set -- "$@" --allow-changes
    [ -n "$user" ] && set -- "$@" --user registrar --password-file "$W/registrar.pw"
    [ -n "$outsider" ] &&
        set -- "$@" --outsider-user visitor --outsider-password-file "$W/visitor.pw"
    "$B/gdsaudit" gds "$@" > "$W/$n.out"
    rc=$?
    cat "$W/$n.out"
    while IFS= read -r says; do
        if ! grep -qF -- "$says" "$W/$n.out"; then
            echo "not ok: the run does not say \"$says\""
            rc=1
        fi
    done < "$W/$n.says"
    kill "$GDS"
    wait "$GDS" 2>/dev/null
    GDS=""
    return $rc
}

RUNS=0
while IFS= read -r line; do
    case $line in
    '@ '*)
        RUNS=$((RUNS + 1))
        printf '%s\n' "${line#@ }" > "$W/$RUNS.run"
        : > "$W/$RUNS.csv"
        : > "$W/$RUNS.says"
        ;;
    '' | '#'*) ;;
    '~ '*) printf '%s\n' "${line#\~ }" >> "$W/$RUNS.says" ;;
    *) printf '%s\n' "$line" >> "$W/$RUNS.csv" ;;
    esac
done < "$CSV"

FAILED=0
r=0
while [ $r -lt $RUNS ]; do
    r=$((r + 1))
    echo "# run $r: $(cat "$W/$r.run")"
    if ! one $r; then
        echo "not ok: run $r ($(cat "$W/$r.run"))"
        FAILED=$((FAILED + 1))
    fi
done
echo "# mock variants: $RUNS runs, $FAILED with another verdict than expected"
[ $RUNS -gt 0 ] && [ $FAILED -eq 0 ]
