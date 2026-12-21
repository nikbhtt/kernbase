#!/bin/sh
# Read-only collector for kernbase. Run on each of your own hosts, then copy the
# three files to one folder. It changes nothing on the host.
#   sh collect.sh            -> ./$(hostname -s).sysctl / .mounts / .modules
#   sh collect.sh /tmp/out   -> same, in /tmp/out
set -eu
out="${1:-.}"
name="$(hostname -s 2>/dev/null || hostname)"
mkdir -p "$out"
sysctl -a 2>/dev/null > "$out/$name.sysctl" || true   # non-zero when some keys are root-only
cat /proc/mounts > "$out/$name.mounts"
cat /proc/modules > "$out/$name.modules" 2>/dev/null || true
echo "wrote $out/$name.sysctl, $out/$name.mounts, $out/$name.modules"
