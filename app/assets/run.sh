#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Based on CVE-2026-98260 app flow by woshigenm <woshigenm@gmail.com>.
# Adapted for boot.img kernel 6.1.172 and multi-manager support by Shunyung Wang, 2026.

# CVE-2026-98260 app entry, executed as shell (uid 2000) through Shizuku.
# Extracts ksud and the KMI kernelsu.ko from the selected/installed SU manager,
# patches the module for this boot from the boot.img-derived symbol table,
# loads it with allow_shell=1, grants root, and installs ksud userspace.
set -u
D=$(cd "$(dirname "$0")" && pwd)
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$BOOT_ID" ] || BOOT_ID=unknown
PARKED="$D/PARKED"

# A parked state (98260: launcher holds a stale timer zombie; 99491: fatal
# failure after the kcmp hold) makes another run in the same boot unsafe, so
# it must be refused.  After a real reboot the marker is stale and is removed.
if [ -f "$PARKED" ]; then
    if [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
        echo "FAIL=parked_state (same boot already had a fatal failure; reboot is required)"
        exit 1
    fi
    rm -f "$PARKED"
fi

SO="${1:-}"
if [ -f "$D/libmagicroot.so" ]; then
    SO="$D/libmagicroot.so"
fi
if [ -z "$SO" ] || [ ! -f "$SO" ]; then
    echo "FAIL=missing_native_lib"
    exit 1
fi
chmod 755 "$D/magicroot"
if [ ! -x "$D/magicroot" ]; then
    echo "FAIL=missing_launcher"
    exit 1
fi

export CVE_SO="$SO"
export CVE_ROOT_SCRIPT="$D/root_stage.sh"
echo "CVE-2026-98260 uid=$(id -u) selinux=$(getenforce) kernel=$(uname -r) so=$SO"
echo "author=Shunyung Wang"

# A module loaded by another path.  If its userspace is already installed,
# reuse it; if shell su is unavailable, try the GRANT_ROOT bootstrap once.
if grep -q '^kernelsu ' /proc/modules; then
    echo "[ksu] module already live; probe existing userspace"
    if ! "$D/magicroot" --check; then
        echo "FAIL=precheck"
        exit 1
    fi
    OUT=$(su -c id 2>&1)
    rc=$?
    echo "$OUT"
    if [ "$rc" -eq 0 ] && echo "$OUT" | grep -q 'u:r:ksu:s0'; then
        echo DONE
        exit 0
    fi
    echo "[ksu] shell su unavailable; trying GRANT_ROOT bootstrap"
    if "$D/magicroot" ksugrant; then
        OUT=$(su -c id 2>&1)
        rc=$?
        echo "$OUT"
        if [ "$rc" -eq 0 ] && echo "$OUT" | grep -q 'u:r:ksu:s0'; then
            echo DONE
            exit 0
        fi
    fi
    echo "FAIL=su_unavailable (GRANT_ROOT bootstrap failed; module may lack"
    echo " allow_shell=1, or /data/adb/ksud is missing)"
    exit 1
fi

# Find the installed SU manager.  CVE_MANAGER_PKG comes from the app selector:
# "auto" scans every known KernelSU-family manager, otherwise only the chosen
# package (plus its variants) is used.  Most managers ship libksud.so (FinaSU
# repacks may rename it to libsud.so); SukiSU Ultra/Nova randomize the daemon
# file name (lib<hash>.so), so fall back to the multi-MB ksud library.
ALL_MANAGERS="me.weishu.kernelsu me.weishu.kernelsu.pr \
com.rifsxd.ksunext com.rifsxd.ksunext.pr \
me.yuki.fina me.yuki.fina.pr \
com.resukisu.resukisu com.resukisu.resukisu.pr org.bakasu.bakasu \
com.sukisu.nova com.sukisu.nova.pr \
com.sukisu.ultra com.sukisu.ultra.pr \
org.rouyashiki.yukisu com.anatdx.yukisu org.rouyashiki.yukisu.pr \
com.derq31.kernelsu com.king.kernelsu"
REQ_MGR="${CVE_MANAGER_PKG:-auto}"
if [ -z "$REQ_MGR" ] || [ "$REQ_MGR" = "auto" ]; then
    CANDIDATES="$ALL_MANAGERS"
else
    case "$REQ_MGR" in
        me.weishu.kernelsu|com.rifsxd.ksunext|me.yuki.fina)
            CANDIDATES="$REQ_MGR $REQ_MGR.pr" ;;
        com.resukisu.resukisu)
            CANDIDATES="$REQ_MGR $REQ_MGR.pr org.bakasu.bakasu" ;;
        com.sukisu.nova|com.sukisu.ultra)
            CANDIDATES="$REQ_MGR $REQ_MGR.pr" ;;
        org.rouyashiki.yukisu)
            CANDIDATES="$REQ_MGR com.anatdx.yukisu $REQ_MGR.pr" ;;
        *)
            CANDIDATES="$REQ_MGR" ;;
    esac
fi
MGR=""
MANAGER_LIB=""
APK=""
APK_DIR=""
for p in $CANDIDATES; do
    APK=$(pm path "$p" 2>&1 | sed -n 's/^package://p' | head -1)
    [ -n "$APK" ] || continue
    LIB=""
    for rel in lib/arm64/libksud.so lib/arm64-v8a/libksud.so \
               lib/arm64/libsud.so lib/arm64-v8a/libsud.so; do
        c="${APK%/*}/$rel"
        if [ -r "$c" ]; then
            LIB="$c"
            break
        fi
    done
    if [ -z "$LIB" ]; then
        # SukiSU Ultra/Nova randomize the ksud daemon file name.  The daemon
        # is the multi-MB arm64 library while JNI helpers are a few hundred
        # KB at most; pick the largest >= 1 MB library.
        BEST=""
        BEST_SZ=0
        for d in "${APK%/*}/lib/arm64" "${APK%/*}/lib/arm64-v8a"; do
            [ -d "$d" ] || continue
            for f in "$d"/lib*.so; do
                [ -r "$f" ] || continue
                sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
                [ "$sz" -ge 1000000 ] || continue
                if [ "$sz" -gt "$BEST_SZ" ]; then
                    BEST="$f"
                    BEST_SZ=$sz
                fi
            done
        done
        [ -n "$BEST" ] && LIB="$BEST"
    fi
    [ -n "$LIB" ] || continue
    MGR=$p
    MANAGER_LIB=$LIB
    APK_DIR=${APK%/*}
    break
done
if [ -z "$MGR" ]; then
    if [ "$REQ_MGR" = "auto" ]; then
        echo "FAIL=no_su_manager (install a KernelSU-family manager APK first)"
    else
        echo "FAIL=manager_not_installed_or_no_libksud ($REQ_MGR)"
    fi
    exit 1
fi
export CVE_MANAGER_PKG="$MGR"
echo "[ksu] selected manager=$MGR lib=$MANAGER_LIB"

KREL=$(uname -r)
KMI_ANDROID=$(printf '%s' "$KREL" | sed -n 's/.*-android\([0-9][0-9]*\).*/\1/p')
KMI_MM=$(printf '%s' "$KREL" | cut -d. -f1-2)
if [ -z "$KMI_ANDROID" ]; then
    echo "FAIL=bad_kmi"
    exit 1
fi
KMI="android${KMI_ANDROID}-${KMI_MM}"
MGR_VER=$(dumpsys package "$MGR" 2>/dev/null | sed -n 's/.*versionName=//p' | head -1)
[ -n "$MGR_VER" ] || MGR_VER=unknown
APK_STAMP=$(stat -c '%s-%Y' "$APK" 2>/dev/null || echo unknown)
CACHE="$D/cache"
CACHE_KEY="${MGR}|${MGR_VER}|${APK_STAMP}|${KREL}|${KMI}"
mkdir -p "$CACHE" 2>/dev/null

# Load the kernel profile staged by the app (device/kernel offsets, symbol
# table name, supported exploits).  CVE_PROFILE comes from the app; otherwise
# match profiles/*.profile by uname.  The profile release must match exactly.
if [ -z "${CVE_PROFILE:-}" ]; then
    for pf in "$D"/profiles/*.profile; do
        [ -r "$pf" ] || continue
        if [ "$(sed -n 's/^release=//p' "$pf" | head -1)" = "$KREL" ]; then
            CVE_PROFILE="$pf"
            break
        fi
    done
fi
if [ -z "${CVE_PROFILE:-}" ] || [ ! -r "$CVE_PROFILE" ]; then
    echo "FAIL=missing_profile (no profile for kernel $KREL)"
    exit 1
fi
PROFILE_REL=$(sed -n 's/^release=//p' "$CVE_PROFILE" | head -1)
if [ "$PROFILE_REL" != "$KREL" ]; then
    echo "FAIL=profile_mismatch (profile=$PROFILE_REL kernel=$KREL)"
    exit 1
fi
export CVE_PROFILE
EXPLOIT="${CVE_EXPLOIT:-98260}"
export CVE_EXPLOIT="$EXPLOIT"
PROFILE_EXPLOITS=$(sed -n 's/^exploits=//p' "$CVE_PROFILE" | head -1)
case ",$PROFILE_EXPLOITS," in
    *",$EXPLOIT,"*) ;;
    *)
        echo "FAIL=exploit_not_in_profile (CVE-2026-$EXPLOIT)"
        exit 1
        ;;
esac

# Symbol table name comes from the profile (fallback: ko-syms-<release>.txt).
SYMS=$(sed -n 's/^syms=//p' "$CVE_PROFILE" | head -1)
[ -n "$SYMS" ] || SYMS="ko-syms-${KREL}.txt"
if [ ! -r "$D/$SYMS" ]; then
    echo "FAIL=missing_ko_syms ($SYMS; profile ${CVE_PROFILE##*/})"
    exit 1
fi

if [ -f "$CACHE/key" ] && [ "$(cat "$CACHE/key" 2>/dev/null)" = "$CACHE_KEY" ] \
   && [ -s "$CACHE/kernelsu.ko" ] && [ -x "$CACHE/ksud" ]; then
    echo "[ksu] cache hit manager=$MGR ver=$MGR_VER kmi=$KMI"
    cp -f "$CACHE/ksud" "$D/ksud" || { echo "FAIL=stage_ksud"; exit 1; }
    cp -f "$CACHE/kernelsu.ko" "$D/kernelsu.ko" || { echo "FAIL=stage_ko"; exit 1; }
    chmod 755 "$D/ksud"
else
    echo "[ksu] extracting ksud + KMI module from installed manager"
    cp -f "$MANAGER_LIB" "$D/ksud" || { echo "FAIL=stage_ksud"; exit 1; }
    chmod 755 "$D/ksud"
    rm -f "$D/kernelsu.ko"
    # Try the usual KernelSU-family module names for this KMI.
    for name in "${KMI}_kernelsu.ko" "${KMI}_finasu.ko" "${KMI}_ksu.ko" \
                "${KMI}.ko" "kernelsu.ko" "finasu.ko"; do
        rm -f "$D/kernelsu.ko"
        "$D/ksud" debug extract-binary "$name" "$D/kernelsu.ko" \
            >"$D/extract.log" 2>&1
        if [ -s "$D/kernelsu.ko" ]; then
            echo "[ksu] extracted module name=$name"
            break
        fi
    done
    if [ ! -s "$D/kernelsu.ko" ]; then
        # YukiSU v1.9+ removed "debug extract-binary".  Its embedded LKM
        # assets live in one solid XZ pack in the ksud binary.  Decompress
        # with the manager's bundled busybox and split out the module that
        # matches the running kernel.
        echo "[ksu] extract-binary unavailable; trying embedded LKM pack"
        rm -f "$D/lkm.pack" "$D/ksud.xz" "$D/lkm.log" "$D/kernelsu.ko"
        BB=""
        for rel in lib/arm64/libbusybox.so lib/arm64-v8a/libbusybox.so; do
            src="$APK_DIR/$rel"
            if [ -r "$src" ]; then
                cp -f "$src" "$D/busybox" && chmod 755 "$D/busybox" && BB="$D/busybox"
                break
            fi
        done
        if [ -n "$BB" ]; then
            "$D/magicroot" yukisu-xz "$D/ksud" "$D/ksud.xz" >"$D/lkm.log" 2>&1
            if [ -s "$D/ksud.xz" ]; then
                "$BB" unxz -c "$D/ksud.xz" >"$D/lkm.pack" 2>>"$D/lkm.log"
                if [ -s "$D/lkm.pack" ]; then
                    "$D/magicroot" yukisu-split "$D/lkm.pack" "$KREL" "$D/kernelsu.ko" >>"$D/lkm.log" 2>&1
                fi
            fi
        fi
        if [ -s "$D/kernelsu.ko" ]; then
            echo "[ksu] extracted embedded module for $KREL"
        fi
        rm -f "$D/lkm.pack" "$D/ksud.xz"
    fi
    if [ ! -s "$D/kernelsu.ko" ]; then
        echo "FAIL=extract_ko (no ${KMI} module found in manager $MGR)"
        tail -5 "$D/extract.log" 2>/dev/null
        tail -5 "$D/lkm.log" 2>/dev/null
        exit 1
    fi
    # Publish the cache atomically: data first, key last.
    if cp -f "$D/ksud" "$CACHE/ksud.tmp" &&
       chmod 755 "$CACHE/ksud.tmp" &&
       mv -f "$CACHE/ksud.tmp" "$CACHE/ksud" &&
       cp -f "$D/kernelsu.ko" "$CACHE/kernelsu.ko.tmp" &&
       mv -f "$CACHE/kernelsu.ko.tmp" "$CACHE/kernelsu.ko" &&
       printf '%s\n' "$CACHE_KEY" > "$CACHE/key.tmp" &&
       mv -f "$CACHE/key.tmp" "$CACHE/key"; then
        echo "[ksu] cache stored manager=$MGR ver=$MGR_VER kmi=$KMI"
    else
        rm -f "$CACHE/ksud.tmp" "$CACHE/kernelsu.ko.tmp" "$CACHE/key.tmp"
        echo "[ksu] cache store skipped"
    fi
fi
echo "[ksu] manager=$MGR ko=$(ls -l "$D/kernelsu.ko" | awk '{print $5}')B kmi=$KMI"
echo "[ksu] syms=$SYMS"
export CVE_KSU_MODE=1
export CVE_KSU_KO="$D/kernelsu.ko"
export CVE_KSU_PATCHED="$D/ksu-patched.ko"
export CVE_KSU_SYMS="$D/$SYMS"
export CVE_KREL="$KREL"
export CVE_KSUD="$D/ksud"
export CVE_PARKED_FILE="$PARKED"

# CVE-2026-99491 (Wacom HID write -> KernelSU).  Same manager/ksud extraction
# and root_stage.sh as the 98260 path; the exploit binary patches the module,
# loads it from the cap-check child and runs root_stage itself.
if [ "${CVE_EXPLOIT:-98260}" = "99491" ]; then
    chmod 755 "$D/cve99491" 2>/dev/null
    if [ ! -x "$D/cve99491" ]; then
        echo "FAIL=missing_asset (cve99491)"
        exit 1
    fi
    echo "[99491] wacom HID exploit uid=$(id -u) selinux=$(getenforce) manager=$MGR"
    export CVE_MANAGER_PKG="$MGR"
    export CVE_ROOT_SCRIPT="$D/root_stage.sh"
    LOG="$D/run99491.log"
    : > "$LOG"
    "$D/cve99491" > "$LOG" 2>&1 &
    worker_pid=$!
    ok=0
    seen=0
    while :; do
        total=$(wc -l < "$LOG")
        [ -n "$total" ] || total=0
        if [ "$total" -gt "$seen" ]; then
            tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
            seen=$total
        fi
        if grep -q '^ROOT DONE$' "$LOG"; then
            ok=1
            break
        fi
        if grep -q '^ROOT FAIL$' "$LOG"; then
            ok=2
            break
        fi
        if ! kill -0 "$worker_pid" 2>/dev/null; then
            total=$(wc -l < "$LOG")
            [ -n "$total" ] || total=0
            if [ "$total" -gt "$seen" ]; then
                tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
                seen=$total
            fi
            if wait "$worker_pid" 2>/dev/null; then
                ok=1
            else
                ok=2
            fi
            break
        fi
        sleep 1
    done
    total=$(wc -l < "$LOG")
    [ -n "$total" ] || total=0
    if [ "$total" -gt "$seen" ]; then
        tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
        seen=$total
    fi
    if [ -f "$PARKED" ] && [ "$(cat "$PARKED" 2>/dev/null)" = "$BOOT_ID" ]; then
        echo "PARKED=1"
        ok=2
    fi
    if [ "$ok" = 1 ]; then
        echo "manager=$MGR"
        echo DONE
        exit 0
    fi
    echo "FAIL=cve99491"
    exit 1
fi

# Run the launcher in the background with stdout/stderr in a regular file.
# Do not use a pipeline: the shell would wait for the keeper even after the
# reader stops at KSU_CHAIN_OK, and a worker that parks on a held zombie would
# make the App job hang.  Poll the log instead; the launcher has its own
# session (lifecycle.h), so it survives run.sh exiting.
LOG="$D/run.log"
: > "$LOG"
"$D/magicroot" > "$LOG" 2>&1 &
launcher_pid=$!
ok=0
held=0
seen=0
while :; do
    total=$(wc -l < "$LOG")
    [ -n "$total" ] || total=0
    if [ "$total" -gt "$seen" ]; then
        tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
        seen=$total
    fi
    if grep -q '^KSU_CHAIN_HELD$' "$LOG"; then
        held=1
    fi
    if grep -q '^KSU_CHAIN_OK$' "$LOG"; then
        ok=1
        break
    fi
    if grep -q '^KSU_CHAIN_FAIL$' "$LOG"; then
        ok=2
        break
    fi
    if ! kill -0 "$launcher_pid" 2>/dev/null; then
        # One final read after the launcher disappeared, then classify.
        total=$(wc -l < "$LOG")
        [ -n "$total" ] || total=0
        if [ "$total" -gt "$seen" ]; then
            tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
            seen=$total
        fi
        break
    fi
    sleep 1
done

if [ "$held" = 1 ]; then
    printf '%s\n' "$BOOT_ID" > "$PARKED" || true
    echo "PARKED=1"
fi
# The keeper writes the same marker if the worker died before emitting a
# status line; surface it to the App even when the poll saw no HELD line.
if [ -f "$PARKED" ] && [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
    echo "PARKED=1"
fi
if [ "$ok" = 1 ]; then
    echo "manager=$MGR"
    echo DONE
    exit 0
fi
if [ "$ok" = 2 ]; then
    echo "FAIL=ksu_chain"
    exit 1
fi
echo "FAIL=launcher_exited"
exit 1
