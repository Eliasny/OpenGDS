#!/bin/sh
# Import the Lucide icons the frontends use (docs/ui-base.md, "Icons").
# Lucide is ISC licensed (LICENSE.lucide); the drawings Elias approved use it.
# Each icon is written twice: NAME.svg in the panel grey #4a545e and
# NAME-light.svg in white for primary buttons, both with stroke width 1.75,
# because GTK's symbolic recolouring fills paths and Lucide draws strokes.
# Usage: import.sh <lucide-static package dir> < names.txt
# SPDX-License-Identifier: MPL-2.0
set -eu
src=${1:?lucide-static package directory}
dir=$(dirname "$0")
while read -r n; do
    [ -n "$n" ] || continue
    f="$src/icons/$n.svg"
    [ -f "$f" ] || { echo "no icon $n" >&2; exit 1; }
    body=$(sed -e '/^<!--/d' -e 's/ class="[^"]*"//' -e 's/stroke-width="2"/stroke-width="1.75"/' "$f")
    printf '%s\n' "$body" | sed 's/currentColor/#4a545e/' > "$dir/ogui-$n.svg"
    printf '%s\n' "$body" | sed 's/currentColor/#ffffff/' > "$dir/ogui-$n-light.svg"
done
