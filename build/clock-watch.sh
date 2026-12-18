#!/bin/sh
# Restarts named when the clock of the box is set right.
#
# A box with an empty clock battery starts months in the past until the internet
# time arrives. named then takes its stored root keys for keys of the future,
# trusts none of them, and looks again only after an hour or more: no outside
# name works for that long, although the clock is right by then. Started with the
# right clock it works at once. The names of the packages survive the restart.

# the date minus the time since the start: changes only when somebody sets the clock
offset() { echo $(($(date +%s) - $(cut -d. -f1 /proc/uptime))); }

last=$(offset)
while sleep "${1:-10}"; do
    now=$(offset)
    jump=$((now - last))
    last=$now
    if [ "${jump#-}" -gt 60 ]; then
        echo "The clock was changed by $jump s: restarting named"
        killall named
    fi
done
