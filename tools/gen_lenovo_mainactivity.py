#!/usr/bin/env python3
"""Generate the Root My Lenovo MainActivity.java from the S25 UI source."""
import pathlib
import sys

base = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
src = base.read_text(encoding="utf-8")


def rep(old, new):
    global src
    if old not in src:
        sys.exit("missing pattern:\n" + old[:300])
    src = src.replace(old, new, 1)


# ---- header / package ----
rep(src[:src.index("package com.shunyung.rootmygalaxy;")], r'''/*
 * SPDX-License-Identifier: MIT
 * Root My Lenovo — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Lenovo TB375FC)
 * Based on the CVE-2026-98260 app by woshigenm <woshigenm@gmail.com>.
 * Redesigned UI (from Root My Galaxy), bilingual UI, one-tap flow and
 * multi-SU-manager support by Shunyung Wang, 2026.
 */

package com.shunyung.rootmylenovo;
''')

# ---- constants ----
start = src.index('    private static final String TAG = "RootMyGalaxy";')
end = src.index("    private static final int REQ_SHIZUKU = 1001;\n") + len(
    "    private static final int REQ_SHIZUKU = 1001;\n")
src = src[:start] + r'''    private static final String TAG = "RootMyLenovo";
    private static final String APP_NAME = "Root My Lenovo";
    private static final String VERSION = "2.1.1";
    private static final String AUTHOR = "Shunyung Wang";
    private static final String REPO = "Root-My-Lenovo-TB375FC";
    private static final String TARGET_KERNEL =
            "6.1.172-android14-11-g1c369adfa332-ab16037590";
    private static final String WORK = "/data/local/tmp/cve98260";
    private static final String PREFS = "rootmylenovo";
    private static final String PREF_LANG = "lang";
    private static final String PREF_EXPLOIT = "exploit";
    private static final String PREF_MANAGER = "manager";
    private static final String[] BASE_ASSETS = {
            "magicroot", "cve99491", "run.sh", "clean.sh", "root_stage.sh",
            "boot-info.txt"
    };
    private static final String[] EXPLOIT_MODES = {"98260", "99491"};
    private static final String[] MANAGER_NAMES = {
            "KernelSU", "KernelSU Next", "FinaSU", "BakaSU / ReSukiSU",
            "SukiSU Ultra", "YukiSU", "SukiSU Nova",
    };
    private static final String[] MANAGER_PKGS = {
            "auto",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "me.yuki.fina",
            "com.resukisu.resukisu",
            "com.sukisu.ultra",
            "org.rouyashiki.yukisu",
            "com.sukisu.nova",
    };
    // Variants for each row above (.pr builds, old packages, alias packages).
    private static final String[][] MANAGER_VARIANTS = {
            {"me.weishu.kernelsu", "me.weishu.kernelsu.pr"},
            {"com.rifsxd.ksunext", "com.rifsxd.ksunext.pr"},
            {"me.yuki.fina", "me.yuki.fina.pr"},
            {"com.resukisu.resukisu", "com.resukisu.resukisu.pr", "org.bakasu.bakasu"},
            {"com.sukisu.ultra", "com.sukisu.ultra.pr"},
            {"org.rouyashiki.yukisu", "com.anatdx.yukisu", "org.rouyashiki.yukisu.pr"},
            {"com.sukisu.nova", "com.sukisu.nova.pr"},
    };
    private static final String[] MANAGER_ALIASES = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr",
            "com.rifsxd.ksunext", "com.rifsxd.ksunext.pr",
            "me.yuki.fina", "me.yuki.fina.pr",
            "com.resukisu.resukisu", "com.resukisu.resukisu.pr", "org.bakasu.bakasu",
            "com.sukisu.nova", "com.sukisu.nova.pr",
            "com.sukisu.ultra", "com.sukisu.ultra.pr",
            "org.rouyashiki.yukisu", "com.anatdx.yukisu", "org.rouyashiki.yukisu.pr",
            "com.derq31.kernelsu", "com.king.kernelsu",
    };
    private static final int REQ_SHIZUKU = 1001;
''' + src[end:]

rep(r'''    private String lang = "zh";
    private String runningKernel = "?";
    private KernelProfiles profiles;
    private String profilesError;
    private KernelProfiles.Profile activeProfile;''', r'''    private String lang = "zh";
    private String runningKernel = "?";
    private boolean kernelMatch;''')
rep(r'''    private int manager98260Pos;
    private int manager99491Pos;''', r'''    private int managerPos;''')
rep(r'''getString(PREF_LANG, "en");''', r'''getString(PREF_LANG, "zh");''')

# ---- onCreate: kernel check ----
rep(r'''        runningKernel = System.getProperty("os.version", "?");
        try {
            profiles = KernelProfiles.load(getAssets());
            profilesError = null;
        } catch (KernelProfiles.ProfileException e) {
            profiles = null;
            profilesError = e.getMessage();
        }
        activeProfile = profiles == null ? null : profiles.selectByRelease(runningKernel);
''', r'''        runningKernel = System.getProperty("os.version", "?");
        kernelMatch = TARGET_KERNEL.equals(runningKernel);
''')
rep(r'''dot.setBackground(circle(activeProfile != null ? SUCCESS : ERROR));''',
    r'''dot.setBackground(circle(kernelMatch ? SUCCESS : ERROR));''')

rep(r'''        manager98260Pos = bootPrefs.getInt(PREF_MANAGER_98260, 0);
        if (manager98260Pos < 0 || manager98260Pos >= MANAGER_PKGS.length)
            manager98260Pos = 0;
        manager99491Pos = bootPrefs.getInt(PREF_MANAGER_99491, 0);
        if (manager99491Pos < 0 || manager99491Pos >= MANAGER_PKGS_99491.length)
            manager99491Pos = 0;
        exploitSpinner.setSelection(startExploit, false);
        managerSpinner.setSelection(startExploit == 1 ? manager99491Pos : manager98260Pos, false);
''', r'''        managerPos = bootPrefs.getInt(PREF_MANAGER, 0);
        if (managerPos < 0 || managerPos >= MANAGER_PKGS.length)
            managerPos = 0;
        exploitSpinner.setSelection(startExploit, false);
        managerSpinner.setSelection(managerPos, false);
''')
rep(r'''                if (is99491()) {
                    manager99491Pos = position;
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                            .putInt(PREF_MANAGER_99491, position).apply();
                } else {
                    manager98260Pos = position;
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                            .putInt(PREF_MANAGER_98260, position).apply();
                }
''', r'''                managerPos = position;
                getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putInt(PREF_MANAGER, position).apply();
''')
rep(r'''                if (managerAdapter != null)
                    managerAdapter.notifyDataSetChanged();
                if (managerSpinner != null)
                    managerSpinner.setSelection("99491".equals(mode) ? manager99491Pos : manager98260Pos, false);
                if ("99491".equals(mode))
                    log(t("已切換到 CVE-2026-99491 — 支援 OneSU、KernelSU、KernelSU Next、BakaSU／ReSukiSU",
                            "Switched to CVE-2026-99491 — supports OneSU, KernelSU, KernelSU Next, BakaSU/ReSukiSU"));
                else
                    log(t("已切換到 CVE-2026-98260", "Switched to CVE-2026-98260"));
''', r'''                if ("99491".equals(mode))
                    log(t("已切換到 CVE-2026-99491（Wacom HID，Lenovo 尚未實機驗證）",
                            "Switched to CVE-2026-99491 (Wacom HID, not device-tested on Lenovo)"));
                else
                    log(t("已切換到 CVE-2026-98260（POSIX CPU timer）",
                            "Switched to CVE-2026-98260 (POSIX CPU timer)"));
''')
rep(r'''        if (profilesError != null)
            log(t("核心設定檔錯誤：", "Kernel profile error: ") + profilesError);
        log(t("核心設定檔：", "Kernel profile: ")
                + (activeProfile != null
                ? activeProfile.core.release + " (" + activeProfile.core.displayName + ")"
                : t("目前核心不支援", "current kernel not supported")));
        log(t("支援漏洞：CVE-2026-98260、CVE-2026-99491（OneSU／KernelSU／KernelSU Next／BakaSU-ReSukiSU）",
                "Exploits: CVE-2026-98260, CVE-2026-99491 (OneSU / KernelSU / KernelSU Next / BakaSU-ReSukiSU)"));
''', r'''        log(t("目標核心：", "Target kernel: ") + TARGET_KERNEL
                + (kernelMatch ? t("（目前核心相符）", " (current kernel matched)")
                : t("（目前核心不符）", " (current kernel differs)")));
        log(t("漏洞：CVE-2026-98260（已驗證）、CVE-2026-99491（Lenovo 尚未實機驗證）",
                "Exploits: CVE-2026-98260 (verified), CVE-2026-99491 (not device-tested on Lenovo)"));
        log(t("Root 方式：Lenovo KernelSU 模組載入 + ksud 安裝",
                "Root method: Lenovo KernelSU module load + ksud install"));
''')

# ---- applyLanguage ----
rep(r'''        if (statusTitleView != null) {
            statusTitleView.setText(profilesError != null
                    ? t("核心設定檔錯誤", "Kernel profile error")
                    : activeProfile != null
                    ? t("核心剖面相符", "Kernel profile matched")
                    : t("核心不支援", "Kernel not supported"));
            statusTitleView.setTextColor(activeProfile != null ? SUCCESS : ERROR);
        }
        if (kernelView != null)
            kernelView.setText(runningKernel + "\n"
                    + (profilesError != null
                    ? t("設定檔無效：", "Invalid profiles: ") + profilesError
                    : activeProfile != null
                    ? activeProfile.core.displayName + "\n" + verifiedSummary()
                    : t("本工具只支援 ", "This tool only supports ")
                            + (profiles != null ? profiles.supportedReleasesText() : "?")));
''', r'''        if (statusTitleView != null) {
            statusTitleView.setText(kernelMatch
                    ? t("核心相符", "Kernel matched")
                    : t("核心不支援", "Kernel not supported"));
            statusTitleView.setTextColor(kernelMatch ? SUCCESS : ERROR);
        }
        if (kernelView != null)
            kernelView.setText(runningKernel + "\n"
                    + (kernelMatch
                    ? t("目標：", "Target: ") + TARGET_KERNEL + "\n" + verifiedSummary()
                    : t("本工具只支援 ", "This tool only supports ") + TARGET_KERNEL));
''')

# ---- manager/exploit label helpers ----
start = src.index("    private int managerCount() {\n")
end = src.index("    private void showAbout() {\n")
src = src[:start] + r'''    private int managerCount() {
        return MANAGER_PKGS.length;
    }

    private String managerLabel(int position) {
        if (position <= 0 || position >= MANAGER_PKGS.length)
            return t("自動偵測已安裝的 SU 管理器", "Auto-detect installed SU manager");
        return MANAGER_NAMES[position - 1] + "  ·  " + MANAGER_PKGS[position];
    }

    private String exploitLabel(int position) {
        String base = position == 1
                ? "CVE-2026-99491 · Wacom HID UAF"
                : "CVE-2026-98260 · POSIX CPU timer UAF";
        return base + "  ·  " + exploitStatusText(position == 1 ? "99491" : "98260");
    }

    private String exploitStatusText(String exploit) {
        if (!kernelMatch)
            return t("不支援目前核心", "kernel not supported");
        return "99491".equals(exploit)
                ? t("未實機驗證", "unverified")
                : t("已驗證", "verified");
    }

    private String verifiedSummary() {
        return "CVE-2026-98260: " + exploitStatusText("98260")
                + " · CVE-2026-99491: " + exploitStatusText("99491");
    }

    private String profileInfoText() {
        return t("目標核心：", "Target kernel: ") + TARGET_KERNEL + "\n"
                + t("目前核心：", "Current kernel: ") + runningKernel + "\n"
                + verifiedSummary();
    }

''' + src[end:]

# ---- showAbout ----
start = src.index("    private void showAbout() {\n")
end = src.index("    // ---------- Style helpers ----------")
src = src[:start] + r'''    private void showAbout() {
        new AlertDialog.Builder(this)
                .setTitle(t("關於 ", "About ") + APP_NAME)
                .setMessage(APP_NAME + " v" + VERSION + "\n"
                        + t("作者：", "Author: ") + AUTHOR + "\n"
                        + t("倉庫：", "Repository: ") + REPO + "\n\n"
                        + t("裝置：Lenovo Tab Plus（TB375FC）\n", "Device: Lenovo Tab Plus (TB375FC)\n")
                        + profileInfoText() + "\n\n"
                        + "CVE-2026-98260 — Linux kernel POSIX CPU timer use-after-free.\n"
                        + "CVE-2026-99491 — Wacom HID use-after-free.\n\n"
                        + t("支援管理器：KernelSU、KernelSU Next、FinaSU、BakaSU／ReSukiSU、"
                                + "SukiSU Ultra、YukiSU、SukiSU Nova。\n"
                                + "Root 方式沿用 Lenovo 的 KernelSU 模組載入與 ksud 安裝流程。\n"
                                + "CVE-2026-99491 為移植版，尚未在 Lenovo 實機驗證，可能失敗或造成核心 panic。\n\n"
                                + "僅供在自己的裝置上測試與研究。",
                        "Supported managers: KernelSU, KernelSU Next, FinaSU, BakaSU/ReSukiSU, "
                                + "SukiSU Ultra, YukiSU, SukiSU Nova.\n"
                                + "Root uses the Lenovo KernelSU module load + ksud install flow.\n"
                                + "CVE-2026-99491 is a port and has not been device-tested on Lenovo; "
                                + "it may fail or panic the kernel.\n\n"
                                + "For testing and research on devices you own."))
                .setPositiveButton(t("關閉", "Close"), null)
                .show();
    }

''' + src[end:]

# ---- requestOneClick ----
start = src.index("    private void requestOneClick() {\n")
end = src.index("    private void requestOneClickAfterProfileCheck() {\n")
src = src[:start] + r'''    private void requestOneClick() {
        if (JobState.current() != null) {
            log(t("已有任務正在執行，請稍候", "A job is already running, please wait"));
            return;
        }
        if (!kernelMatch) {
            log(t("核心版本不符：目前=", "Kernel mismatch: current=") + runningKernel);
            log(t("本工具只支援 ", "This tool only supports ") + TARGET_KERNEL
                    + t(" — 已中止", " — aborted"));
            return;
        }
        if (is99491()) {
            new AlertDialog.Builder(this)
                    .setTitle(t("尚未實機驗證的漏洞", "Not device-tested"))
                    .setMessage(t("CVE-2026-99491 的 Lenovo TB375FC 移植版尚未在實機驗證，"
                                    + "可能失敗或造成核心 panic。仍要繼續嗎？",
                            "The CVE-2026-99491 port for the Lenovo TB375FC has not been "
                                    + "tested on a device. It may fail or panic the kernel. Continue?"))
                    .setPositiveButton(t("繼續", "Continue"),
                            (d, w) -> requestOneClickAfterProfileCheck())
                    .setNegativeButton(t("取消", "Cancel"),
                            (d, w) -> log(t("已取消未驗證漏洞", "Cancelled unverified exploit")))
                    .show();
            return;
        }
        requestOneClickAfterProfileCheck();
    }

''' + src[end:]

# ---- remove 99491 manager gate ----
start = src.index('''        if (is99491()) {
            String mgr = resolve99491Manager();''')
end = src.index("        try {\n", start)
src = src[:start] + src[end:]

# ---- manager selection helpers ----
start = src.index("    private String selectedManagerPkg() {\n")
end = src.index("    private void startOneClickThread() {\n")
src = src[:start] + r'''    private String selectedManagerPkg() {
        int pos = managerSpinner != null ? managerSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= MANAGER_PKGS.length)
            return "auto";
        return MANAGER_PKGS[pos];
    }

''' + src[end:]

rep(r'''        final String mode = selectedExploit();
        String resolved = "99491".equals(mode) ? resolve99491Manager() : selectedManagerPkg();
        final String mgrPkg = resolved != null ? resolved : selectedManagerPkg();
''', r'''        final String mode = selectedExploit();
        final String mgrPkg = selectedManagerPkg();
''')
rep(r'''                StringBuilder env = new StringBuilder();
                env.append("CVE_MANAGER_PKG=").append(shellQuote(mgrPkg))
                        .append(" CVE_EXPLOIT_MODE=").append(shellQuote(mode));
                if (activeProfile != null && profiles != null) {
                    env.append(" CVE_PROFILE_ENV=")
                            .append(shellQuote(WORK + "/" + profiles.envAssetPath(activeProfile)));
                }
                if ("99491".equals(mode)) {
                    env.append(" CVE_KSU_MANAGER=").append(shellQuote(mgrPkg));
                    env.append(" CVE99491_MANAGER=").append(shellQuote(mgrPkg));
                    env.append(" CVE99491_FLAVOR=").append(shellQuote(selectedFlavor99491()));
                    Integer appid = managerAppId(mgrPkg);
                    if (appid != null)
                        env.append(" CVE_KSU_MANAGER_APPID=").append(appid);
                    String lib = managerKsudLib(mgrPkg);
                    if (lib != null && !lib.isEmpty())
                        env.append(" CVE_KSU_MANAGER_LIB=").append(shellQuote(lib));
                }
''', r'''                StringBuilder env = new StringBuilder();
                env.append("CVE_MANAGER_PKG=").append(shellQuote(mgrPkg))
                        .append(" CVE_EXPLOIT=").append(shellQuote(mode));
''')

# ---- remove resolve99491Manager ----
start = src.index("    /** Installed manager package for the selected 99491 row/auto, or null. */\n")
end = src.index("    private String resolveManagerPkg(String requested) {\n")
src = src[:start] + src[end:]

# ---- deploy ----
rep(r'''            profiles.verifyAssetHash(name);
''', "")
start = src.index("    private String[] deployNames() throws Exception {\n")
end = src.index("    private void stageAsset(String name) throws Exception {\n")
src = src[:start] + r'''    private String[] deployNames() {
        ArrayList<String> names = new ArrayList<>();
        for (String n : BASE_ASSETS)
            names.add(n);
        java.util.Collections.sort(names);
        return names.toArray(new String[0]);
    }

''' + src[end:]

rep(r'''    private void stageAsset(String name) throws Exception {
        boolean script = name.endsWith(".sh");
        boolean text = script || name.endsWith(".txt") || name.endsWith(".md")
                || name.endsWith(".env") || name.endsWith(".json");
        if (!text) {
            try (InputStream in = getAssets().open(name)) {
                stageStream(in, WORK + "/" + name, name, "644", -1);
            }
            return;
        }
''', r'''    private void stageAsset(String name) throws Exception {
        boolean script = name.endsWith(".sh");
        boolean exec = script || "magicroot".equals(name) || "cve99491".equals(name);
        boolean text = script || name.endsWith(".txt") || name.endsWith(".md")
                || name.endsWith(".env") || name.endsWith(".json");
        if (!text) {
            try (InputStream in = getAssets().open(name)) {
                stageStream(in, WORK + "/" + name, name, exec ? "755" : "644", -1);
            }
            return;
        }
''')
rep(r'''                    script ? "755" : "644", norm.length);''',
    r'''                    exec ? "755" : "644", norm.length);''')

# ---- log export ----
rep(r'''                        String raw = shellCommand("cat " + shellQuote(WORK + "/run.log")
                                + " 2>/dev/null", true, true);
                        if (raw != null && !raw.isEmpty())
                            all.append("===== raw run.log =====\n").append(raw);
''', r'''                        String raw = shellCommand("cat " + shellQuote(WORK + "/run.log")
                                + " 2>/dev/null", true, true);
                        if (raw != null && !raw.isEmpty())
                            all.append("===== raw run.log =====\n").append(raw);
                        String raw94 = shellCommand("cat " + shellQuote(WORK + "/run99491.log")
                                + " 2>/dev/null", true, true);
                        if (raw94 != null && !raw94.isEmpty())
                            all.append("===== raw run99491.log =====\n").append(raw94);
''')
src = src.replace("/sdcard/rootmygalaxy.log", "/sdcard/rootmylenovo.log")
src = src.replace('"Root My Galaxy log"', '"Root My Lenovo log"')
src = src.replace("rootmygalaxy-", "rootmylenovo-")

out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(src, encoding="utf-8")
print("wrote", out, len(src), "bytes")
