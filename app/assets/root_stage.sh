#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Based on CVE-2026-98260 root stage by woshigenm <woshigenm@gmail.com>.
# Multi-manager support and launch handoff by Shunyung Wang, 2026.

# Runs after GRANT_ROOT, as the KernelSU root profile (uid 0, u:r:ksu:s0).
# Installs the ksud userspace already staged by run.sh and opens the selected
# SU manager app.
set -u
D=$(cd "$(dirname "$0")" && pwd)
log() { echo "[stage] $*"; }

log "uid=$(id -u) ctx=$(cat /proc/self/attr/current)"
if grep -q '^kernelsu ' /proc/modules; then
    log "kernelsu live"
else
    log "kernelsu missing"
fi
if [ "$(id -u)" != "0" ]; then
    log "not uid 0"
    echo STAGE_FAIL
    exit 1
fi

if [ -x "$D/ksud" ]; then
    # A userspace installed by a different injection chain (other ksud uapi)
    # leaves the live module's su hook unable to resolve /system/bin/su.
    # Move it aside so ksud install rebuilds a matching /data/adb/ksu.
    if [ -d /data/adb/ksu ] && [ ! -e /data/adb/ksu.bak ]; then
        mv /data/adb/ksu /data/adb/ksu.bak 2>>"$D/root_stage.log"
        log "ksu_moved=1 stale=$?"
    fi
    mkdir -p /data/adb/ksu/bin /data/adb/modules 2>>"$D/root_stage.log"
    cp -f "$D/ksud" /data/adb/ksud 2>>"$D/root_stage.log"
    chmod 755 /data/adb/ksud 2>>"$D/root_stage.log"
    log "ksud_version=$("$D/ksud" --version 2>&1 | head -1)"
fi
if [ -x /data/adb/ksud ]; then
    /data/adb/ksud install >>"$D/root_stage.log" 2>&1
    log "ksud_install_rc=$?"
    ln -sf /data/adb/ksud /data/adb/ksu/bin/su 2>>"$D/root_stage.log"
    ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud 2>>"$D/root_stage.log"
    # Do not run "ksud late-load" here: it restarts the manager and re-enables
    # shell_su_adb_only.  Feature flags are best-effort across forks.
    /data/adb/ksud feature set su_compat 1 >>"$D/root_stage.log" 2>&1 || true
    log "su_compat_rc=$?"
    # Allow su from shell-uid processes spawned by the app/Shizuku.
    /data/adb/ksud feature set shell_su_adb_only 0 >>"$D/root_stage.log" 2>&1 || true
    log "shell_su_adb_only_rc=$?"
    echo 1 > /sys/fs/selinux/enforce 2>>"$D/root_stage.log"
    log "enforce_rc=$? now=$(getenforce)"
    /data/adb/ksud debug mark refresh >>"$D/root_stage.log" 2>&1 || true
else
    log "ksud missing"
    echo STAGE_FAIL
    exit 1
fi

# Hand off to the selected SU manager (SHA-1 of the package is not needed;
# monkey resolves the launcher activity for every KernelSU-family manager).
if [ -n "${CVE_MANAGER_PKG:-}" ] && [ "${CVE_MANAGER_PKG}" != "auto" ]; then
    am force-stop "$CVE_MANAGER_PKG" >>"$D/root_stage.log" 2>&1 || \
        log "manager_stop_failed (continuing)"
    monkey -p "$CVE_MANAGER_PKG" -c android.intent.category.LAUNCHER 1 \
        >>"$D/root_stage.log" 2>&1 || log "manager_launch_failed"
    log "manager_launch=$CVE_MANAGER_PKG"
fi
log "id: $(id)"
echo ROOT_STAGE_OK
