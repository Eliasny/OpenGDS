#!/bin/sh
# examples/pull_agent under the Auditor's client profile (gdsaudit client,
# docs/auditor/client-profile.md). It is a ClientAndServer here, so its
# CertificateRequests have to name a host.
#
# With a CSV of TEST,verdict lines it runs those tests, each on its own, and
# compares the verdicts. Without one it runs the whole profile (several
# minutes) for you to read.
#
# The script is its own trigger hook ("hook" as the first argument): one run of
# pull_agent per cycle. The program keeps all it has in its files, so there is
# nothing to do for a restart. It has no schedule of its own. It connects to the
# GDS only: for the profile's probe server pull_probe stands for the
# application, with what pull_agent left in its folder.
# Usage: run_client_profile_agent.sh <build-dir> <work-dir> [<verdicts.csv>]
# SPDX-License-Identifier: MPL-2.0
set -u
if [ "${1:-}" = hook ]; then
    AGENT=$2
    case ${GDSAUDIT_ACTION:-cycle} in
    probe) exec "$3" "$GDSAUDIT_CLIENT_DIR" urn:opengds:test:pull-agent "$GDSAUDIT_PROBE_URL" ;;
    cycle) ;;
    restart) exit 0 ;;
    *) echo "pull_agent cannot do this: $GDSAUDIT_ACTION" >&2 && exit 2 ;;
    esac
    set -- --gds "$GDSAUDIT_GDS_URL" --trust "$GDSAUDIT_GDS_CA" --crl "$GDSAUDIT_GDS_CRL" \
        --app-uri urn:opengds:test:pull-agent --name "Pull agent" --dir "$GDSAUDIT_CLIENT_DIR" \
        --type ClientAndServer --discovery-url opc.tcp://localhost:4999
    if [ -n "${GDSAUDIT_PROMPT_USER:-}" ]; then
        set -- "$@" --user "$GDSAUDIT_PROMPT_USER" --password-file "$GDSAUDIT_PROMPT_PASSWORD_FILE"
    elif [ -n "${GDSAUDIT_GDS_USER:-}" ]; then
        set -- "$@" --user "$GDSAUDIT_GDS_USER" --password-file "$GDSAUDIT_GDS_PASSWORD_FILE"
    fi
    exec "$AGENT" "$@"
fi

B=$(cd "${1:?build dir}" && pwd)
W=${2:?work dir}
rm -rf "$W"
mkdir -p "$W"

run() { # run <work-dir> [<gdsaudit option>...]
    d=$1
    shift
    "$B/tools/auditor/gdsaudit" client --listen "${GDS_PORT:-4911}" --work "$d" --cycle-timeout 60 \
        "$@" -- /bin/sh "$0" hook "$B/examples/pull_agent" \
        "$B/tests/integration/pull/pull_probe"
}

if [ $# -lt 3 ]; then
    run "$W/all"
    exit $?
fi
FAILED=0
for t in $(grep -v '^#' "$3" | cut -d, -f1); do
    run "$W/$t" --only "$t" --expect "$3" > "$W/$t.txt" 2>&1
    RC=$?
    grep "^ok\|^not ok\|verdict:\|EXPECT" "$W/$t.txt"
    if [ $RC -ne 0 ] || ! grep -q "verdict:" "$W/$t.txt"; then
        echo "FAILED: $t (gdsaudit exit code $RC)"
        cat "$W/$t.txt"
        tail -n 20 "$W/$t/trigger.log"
        FAILED=1
    fi
done
exit $FAILED
