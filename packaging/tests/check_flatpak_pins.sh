#!/bin/sh
# The Flatpak manifest builds OpenSSL and open62541 itself (no network in
# flatpak-builder's build step), so it repeats their pins. Check that it
# names the same OpenSSL version and SHA-256, open62541 tag and commit, and
# every patch in docs/upstream/patches/v1.5.11, in order.
# Usage: check_flatpak_pins.sh <source dir>
# SPDX-License-Identifier: MPL-2.0
set -eu
SRC=$1
M="$SRC/packaging/flatpak/org.opengds.Auditor.yml"
pin() { sed -n "s/^$1=\\(.*\\)$/\\1/p" "$2"; }
fail=0
need() { # need <what> <text>
    grep -qF -- "$2" "$M" || { echo "manifest lacks $1: $2"; fail=1; }
}
V=$(pin VERSION "$SRC/scripts/build_openssl.sh")
need "the OpenSSL tarball" "openssl-$V/openssl-$V.tar.gz"
need "the OpenSSL SHA-256" "sha256: $(pin SHA256 "$SRC/scripts/build_openssl.sh")"
need "the open62541 tag" "tag: $(pin TAG "$SRC/scripts/build_open62541.sh")"
need "the open62541 commit" "commit: $(pin COMMIT "$SRC/scripts/build_open62541.sh")"
want=$(cd "$SRC/docs/upstream/patches/v1.5.11" && ls -1 ./*.patch | sed 's|^\./||')
have=$(sed -n 's|^ *path: \.\./\.\./docs/upstream/patches/v1\.5\.11/||p' "$M")
if [ "$want" != "$have" ]; then
    echo "manifest patches differ from docs/upstream/patches/v1.5.11:"
    echo "want:"; echo "$want"; echo "have:"; echo "$have"
    fail=1
fi
# Each patch is a source of three lines at the same depth. A line that is
# indented wrongly still has the right text, but the file is no YAML any more.
form=$(awk '
    path && path == NR - 1 && $0 != "        dest: opengds-patches" { print NR ": " $0 }
    /^[^#]*docs\/upstream\/patches\// {
        if(before != "      - type: file" || substr($0, 1, 14) != "        path: ")
            print NR ": " $0
        path = NR
    }
    { before = $0 }' "$M")
if [ -n "$form" ]; then
    echo "manifest lines out of form:"; echo "$form"
    fail=1
fi
[ "$fail" = 0 ] && echo "Flatpak pins match the build scripts"
exit "$fail"
