#!/bin/sh
# Run the client profile (gdsaudit client) against the pull test client:
# once as the good client against the pinned verdicts, then once per
# --break mutant, each of which must trip its test with its verdict.
# "slow" runs the slow tests (the client's own schedule, a 20 s cycle
# period) for the good client and their mutants, from slow.csv. They measure
# times, which load disturbs both ways, so a line of "slow" without its verdict
# is measured once more and fails only if the second run fails too.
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

run_line() { # workdir: the current line of the CSV
    # shellcheck disable=SC2086 # brk and extra are option lists
    run "$1" $SLOW --only "$test" --expect "$W/$test-$mutant.csv" -- \
        "$B/pull_test_client" --from-env $brk $extra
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
    IDX=$((IDX + 1))
    [ $(( (IDX - 1) % SN + 1 )) -ne "$SK" ] && continue
    printf '%s,%s\n' "$test" "$verdict" > "$W/$test-$mutant.csv"
    if [ "$mutant" = - ]; then brk=""; else brk="--break $mutant"; fi
    extra=$(printf '%s' "$extra" | sed "s/@CLIENT_PORT@/$((PORT + 2))/")
    echo "# mutant $mutant: $test must be $verdict"
    D=$W/$mutant-$test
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
