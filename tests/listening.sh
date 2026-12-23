# Sourced by the test scripts that start a server and then connect to it:
#     until listening "$LOG"; do ...; sleep 0.1; done
# One log per loop, and a new or emptied log for every start of a server.
#
# listening LOG: true once the server that writes LOG takes connections.
# open62541 logs "Creating listen socket ... on port N" before it calls
# listen(), one line for 0.0.0.0 and then one for ::, so a client that is
# started on that line alone is refused now and then on a busy machine.
# Here every socket the log names must also be in the kernel's table (state
# 0A, LISTEN), and the log must still name the same number at the next call:
# listening_was is the number seen open at the last call, 0 for none.
# The table is counted per port, so a server left over on the same port
# counts as well (docs/HANDOVER.md, "Leftover servers").
#
# listening_unix PATH: the same for a Unix socket, whose file exists as soon
# as it is bound (flag 00010000: it listens).
# SPDX-License-Identifier: MPL-2.0
listening_was=0
listening() {
    set -- "$1" /proc/net/tcp
    [ -e /proc/net/tcp6 ] && set -- "$@" /proc/net/tcp6
    listening_now=$(awk '
        FILENAME == ARGV[1] {
            if(sub(/.*TCP.*Creating listen socket.* on port /, "")) {
                named++
                port[sprintf(":%04X", $0 + 0)] = 1
            }
            next
        }
        $4 == "0A" && substr($2, length($2) - 4) in port { open++ }
        END { print(named > 0 && open >= named ? named : 0) }' "$@" 2>/dev/null) || listening_now=0
    if [ "${listening_now:-0}" != 0 ] && [ "$listening_now" = "$listening_was" ]; then
        listening_was=0
        return 0
    fi
    listening_was=$listening_now
    return 1
}
listening_unix() {
    awk -v path="$1" '$4 == "00010000" && $8 == path { found = 1 } END { exit !found }' \
        /proc/net/unix 2>/dev/null
}
