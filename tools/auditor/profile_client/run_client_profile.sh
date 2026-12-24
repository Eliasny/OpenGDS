#!/bin/sh
# Run the client profile (gdsaudit client) against the pull test client:
# once as the good client against the pinned verdicts, then once per
# --break mutant, each of which must trip its test with its verdict, and per
# variant of allowed behaviour, which must get the verdict in mutants.csv.
# Text after "~" at the end of a line must appear in the run's output.
# "slow" runs the slow tests (the client's own schedule, a 20 s cycle
# period) for the good client and their mutants, from slow.csv. They measure
# times, which load disturbs both ways, so a line of "slow" without its verdict
# is measured once more and fails only if the second run fails too.
# The first line of a shard of "mutants" or "slow" makes the keys of the test
# CAs and of the fake GDS; the following lines get a copy.
# Usage: run_client_profile.sh <bindir> <workdir> <expected-dir> [good|mutants|slow]
#   GDS_PORT   port of the Auditor's GDS (default 4853). The next one is the
#              probe server's, and the one after it the client's own
#              (@CLIENT_PORT@ in mutants.csv)
#   SHARD      k/n: run every n-th line of mutants.csv or slow.csv from the k-th
# SPDX-License-Identifier: MPL-2.0
set -u
B=$(cd "$1" && pwd)
W=$2
E=$(cd "$3" && pwd)
WHAT=${4:-good}
PORT=${GDS_PORT:-4853}
SHARD=${SHARD:-1/1}
SK=${SHARD%/*}
SN=${SHARD#*/}
rm -rf "$W"
mkdir -p "$W"
W=$(cd "$W" && pwd)

run() { # workdir, gdsaudit options..., -- trigger...
    d=$1
    shift
    "$B/gdsaudit" client --listen "$PORT" --work "$d" --cycle-timeout 60 "$@"
}

# What a run makes anew unless it finds it: the keys of the five test CAs and
# of the fake GDS. Only files no run rewrites (the fake GDS writes ca.crl at
# every start). The client's own identity stays new in every run.
CA_FILES="ca/ca.der ca/ca.key.der ca/fakegds.der ca/fakegds.key.der"
for d in ca-x ca-y ca-other ca-rogue; do
    CA_FILES="$CA_FILES $d/ca.der $d/ca.key.der"
done

copy_cas() { # from, to
    for f in $CA_FILES; do
        mkdir -p "$2/${f%/*}" && cp -p "$1/$f" "$2/$f" || return 1
    done
}

run_line() { # workdir: the current line of the CSV; the report stays in workdir.tap
    if [ -d "$W/cas" ]; then
        copy_cas "$W/cas" "$1" || return 1
    fi
    # shellcheck disable=SC2086 # brk and extra are option lists
    run "$1" $SLOW --only "$test" --expect "$EXP" -- \
        "$B/pull_test_client" --from-env $brk $extra > "$1.tap"
    rc=$?
    cat "$1.tap"
    # standard output is the report: no message of the OPC UA library in it
    if grep -q '^\[[0-9][0-9][0-9][0-9]-' "$1.tap"; then
        echo "not ok: mutant $mutant: a library message on standard output"
        echo fail >> "$W/failed"
    fi
    if [ -n "$says" ] && ! grep -qF -- "$says" "$1.tap"; then
        echo "not ok: the run does not say \"$says\""
        rc=1
    fi
    # kept only when complete: a CA with half its files is refused
    if [ ! -d "$W/cas" ] && copy_cas "$1" "$W/cas.new"; then
        mv "$W/cas.new" "$W/cas"
    fi
    return $rc
}

if [ "$WHAT" = good ]; then
    run "$W/good" --expect "$E/pull_test_client.csv" -- "$B/pull_test_client" --from-env
    RC=$?
    echo "# gdsaudit exit code $RC"
    [ $RC -ne 0 ] && tail -40 "$W/good/trigger.log"
    # the probe server answers at once: the client never waits out its 5 s
    if grep -q 'probe connection -> BadTimeout' "$W/good/trigger.log"; then
        echo "not ok: $(grep -c 'probe connection -> BadTimeout' "$W/good/trigger.log") connections to the probe server timed out"
        RC=1
    fi
    exit $RC
fi

FAILED=0
CSV=$E/mutants.csv
SLOW=""
if [ "$WHAT" = slow ]; then
    CSV=$E/slow.csv
    SLOW="--slow --cycle-period 20"
fi
IDX=0
grep -v '^#' "$CSV" | while IFS=, read -r mutant test verdict extra; do
    [ -z "$mutant" ] && continue
    IDX=$((IDX + 1)) # one work directory per line: a name may have several
    [ $(( (IDX - 1) % SN + 1 )) -ne "$SK" ] && continue
    D="$W/$IDX-$mutant-$test"
    EXP=$D.csv
    printf '%s,%s\n' "$test" "$verdict" > "$EXP"
    if [ "$mutant" = - ]; then brk=""; else brk="--break $mutant"; fi
    says=""
    case $extra in
    *~*) says=${extra#*~} extra=${extra%%~*} ;;
    esac
    extra=$(printf '%s' "$extra" | sed "s/@CLIENT_PORT@/$((PORT + 2))/")
    echo "# mutant $mutant: $test must be $verdict"
    run_line "$D"
    RC=$?
    if [ $RC -ne 0 ] && [ "$WHAT" = slow ]; then
        echo "# mutant $mutant: not $test's verdict, measured again"
        D=$D-again
        run_line "$D"
        RC=$?
    fi
    if [ $RC -ne 0 ]; then
        echo "not ok: mutant $mutant (exit $RC)"
        tail -20 "$D/trigger.log"
        echo fail >> "$W/failed"
    fi
done
[ -f "$W/failed" ] && FAILED=1
echo "# mutants: $( [ $FAILED -eq 0 ] && echo all tripped || echo some did not trip)"
exit $FAILED
