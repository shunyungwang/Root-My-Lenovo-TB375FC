#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Based on CVE-2026-98260 cleanup script by woshigenm <woshigenm@gmail.com>.
# Shunyung Wang, 2026.

# Optional cleanup from the UI.  Never kill a parked exploit: the 98260
# launcher holds zombies whose reaping panics the kernel, and 99491 may have
# left a fatal state behind.  A same-boot PARKED marker makes this script
# refuse even if the process name check misses the worker.
set -u
D=$(cd "$(dirname "$0")" && pwd)
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$BOOT_ID" ] || BOOT_ID=unknown
PARKED="$D/PARKED"

if [ -f "$PARKED" ]; then
    if [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
        echo "[clean] this boot is marked PARKED after a fatal root failure; reboot before cleaning"
        echo CLEAN_OK
        exit 0
    fi
    rm -f "$PARKED"
fi
if [ -n "$(pgrep -f "$D/magicroot" 2>&1)" ] || [ -n "$(pgrep -f "$D/cve99491" 2>&1)" ]; then
    echo "[clean] exploit process still present; not killing it"
    echo CLEAN_OK
    exit 0
fi
rm -rf "$D"
echo CLEAN_OK
