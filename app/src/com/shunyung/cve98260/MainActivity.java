/*
 * SPDX-License-Identifier: MIT
 * TimerRoot — CVE-2026-98260 One-Tap Root (TimeRoot-TB375FC)
 * Based on the CVE-2026-98260 app by woshigenm <woshigenm@gmail.com>.
 * Redesigned UI, bilingual UI, one-tap flow and multi-SU-manager support by
 * Shunyung Wang, 2026.
 */

package com.shunyung.cve98260;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuBinderWrapper;

public class MainActivity extends Activity {
    private static final String TAG = "TimerRoot";
    private static final String APP_NAME = "TimerRoot";
    private static final String VERSION = "1.0";
    private static final String AUTHOR = "Shunyung Wang";
    private static final String REPO = "TimeRoot-TB375FC";
    private static final String TARGET_KERNEL =
            "6.1.172-android14-11-g1c369adfa332-ab16037590";
    private static final String WORK = "/data/local/tmp/cve98260";
    private static final String PREFS = "timeroot";
    private static final String PREF_LANG = "lang";
    private static final String[] BASE_ASSETS = {
            "magicroot", "run.sh", "clean.sh", "root_stage.sh", "boot-info.txt"
    };
    private static final String[] MANAGER_NAMES = {
            "", "KernelSU", "KernelSU Next", "FinaSU", "BakaSU",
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
    private static final int MAX_UI_LINES = 600;
    private static final ThreadLocal<SimpleDateFormat> TS = ThreadLocal.withInitial(
            () -> new SimpleDateFormat("HH:mm:ss", Locale.US));

    // Palette
    private static final int BG_TOP = 0xFF060A13;
    private static final int BG_BOTTOM = 0xFF0E1729;
    private static final int CARD = 0xFF121B2E;
    private static final int CARD_DEEP = 0xFF0C1322;
    private static final int FIELD = 0xFF0E1829;
    private static final int STROKE = 0xFF22304A;
    private static final int TEXT_PRIMARY = 0xFFF2F6FF;
    private static final int TEXT_SECONDARY = 0xFF93A4C3;
    private static final int ACCENT_A = 0xFF4F8CFF;
    private static final int ACCENT_B = 0xFF7C5CFF;
    private static final int SUCCESS = 0xFF3DDC97;
    private static final int ERROR = 0xFFFF6B6B;

    private String lang = "zh";
    private boolean kernelMatch;
    private String runningKernel = "?";
    private ListView logList;
    private LogAdapter logAdapter;
    private final ArrayList<String> logLines = new ArrayList<>();
    private final ArrayList<String> pendingLogs = new ArrayList<>();
    private boolean logFlushPosted;
    private Button runButton;
    private Button cleanButton;
    private Button exportButton;
    private TextView langButton;
    private TextView subtitleView;
    private TextView bylineView;
    private TextView statusTitleView;
    private TextView kernelView;
    private TextView managerLabelView;
    private TextView logTitleView;
    private TextView copyView;
    private Spinner managerSpinner;
    private boolean pendingOneClick;
    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (request, result) -> {
                log(t("Shizuku 權限結果=", "Shizuku permission result=") + result);
                if (result == PackageManager.PERMISSION_GRANTED && pendingOneClick) {
                    pendingOneClick = false;
                    startOneClickThread();
                }
            };

    private boolean zh() {
        return !"en".equals(lang);
    }

    private String t(String zhText, String enText) {
        return zh() ? zhText : enText;
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        lang = getSharedPreferences(PREFS, MODE_PRIVATE).getString(PREF_LANG, "zh");
        if (!"en".equals(lang))
            lang = "zh";
        getWindow().setStatusBarColor(BG_TOP);
        getWindow().setNavigationBarColor(BG_BOTTOM);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM, new int[]{BG_TOP, BG_BOTTOM});
        root.setBackground(bg);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(bars.left + dp(18), bars.top + dp(14),
                    bars.right + dp(18), bars.bottom + dp(14));
            return insets;
        });

        // ---------- Header ----------
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setOnClickListener(v -> showAbout());

        ImageView icon = new ImageView(this);
        icon.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
        int iconSize = dp(52);
        header.addView(icon, new LinearLayout.LayoutParams(iconSize, iconSize));

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(14), 0, dp(6), 0);
        TextView title = new TextView(this);
        title.setText(APP_NAME);
        title.setTextColor(TEXT_PRIMARY);
        title.setTextSize(27f);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        title.setIncludeFontPadding(false);
        titles.addView(title);

        subtitleView = new TextView(this);
        subtitleView.setTextColor(0xFF8FB4FF);
        subtitleView.setTextSize(11.5f);
        subtitleView.setPadding(0, dp(3), 0, 0);
        titles.addView(subtitleView);

        bylineView = new TextView(this);
        bylineView.setTextColor(TEXT_SECONDARY);
        bylineView.setTextSize(11f);
        bylineView.setPadding(0, dp(1), 0, 0);
        titles.addView(bylineView);
        header.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        langButton = new TextView(this);
        langButton.setTextSize(12f);
        langButton.setTextColor(0xFF8FB4FF);
        langButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        langButton.setGravity(Gravity.CENTER);
        langButton.setPadding(dp(12), dp(7), dp(12), dp(7));
        langButton.setBackground(rounded(FIELD, 18, STROKE, 1));
        langButton.setOnClickListener(v -> toggleLanguage());
        header.addView(langButton);
        root.addView(header);

        // ---------- Status card ----------
        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackground(rounded(CARD, 18, STROKE, 1));
        statusCard.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = dp(16);
        root.addView(statusCard, cardLp);

        runningKernel = System.getProperty("os.version", "?");
        kernelMatch = TARGET_KERNEL.equals(runningKernel);

        LinearLayout statusRow = new LinearLayout(this);
        statusRow.setOrientation(LinearLayout.HORIZONTAL);
        statusRow.setGravity(Gravity.CENTER_VERTICAL);
        View dot = new View(this);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        dotBg.setColor(kernelMatch ? SUCCESS : ERROR);
        dot.setBackground(dotBg);
        statusRow.addView(dot, new LinearLayout.LayoutParams(dp(10), dp(10)));

        statusTitleView = new TextView(this);
        statusTitleView.setTextSize(14f);
        statusTitleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        statusTitleView.setPadding(dp(10), 0, 0, 0);
        statusRow.addView(statusTitleView);
        statusCard.addView(statusRow);

        kernelView = new TextView(this);
        kernelView.setTextColor(TEXT_SECONDARY);
        kernelView.setTextSize(11f);
        kernelView.setTypeface(Typeface.MONOSPACE);
        kernelView.setPadding(0, dp(8), 0, 0);
        kernelView.setLineSpacing(dp(2), 1f);
        statusCard.addView(kernelView);

        // ---------- Manager selector ----------
        managerLabelView = new TextView(this);
        managerLabelView.setTextSize(10.5f);
        managerLabelView.setLetterSpacing(0.14f);
        managerLabelView.setTextColor(TEXT_SECONDARY);
        managerLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        labelLp.topMargin = dp(16);
        labelLp.bottomMargin = dp(6);
        root.addView(managerLabelView, labelLp);

        managerSpinner = new Spinner(this);
        managerSpinner.setBackground(rounded(FIELD, 14, STROKE, 1));
        managerSpinner.setPadding(dp(8), 0, dp(8), 0);
        managerSpinner.setAdapter(new ManagerAdapter());
        root.addView(managerSpinner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(50)));

        // ---------- Primary action ----------
        runButton = new Button(this);
        runButton.setTextColor(Color.WHITE);
        runButton.setTextSize(16f);
        runButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        runButton.setAllCaps(false);
        runButton.setStateListAnimator(null);
        runButton.setBackground(primaryButtonBg());
        LinearLayout.LayoutParams runLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(54));
        runLp.topMargin = dp(16);
        root.addView(runButton, runLp);

        // ---------- Secondary actions ----------
        LinearLayout secondary = new LinearLayout(this);
        secondary.setOrientation(LinearLayout.HORIZONTAL);
        cleanButton = ghostButton("");
        exportButton = ghostButton("");
        LinearLayout.LayoutParams ghostLp1 = new LinearLayout.LayoutParams(
                0, dp(44), 1f);
        ghostLp1.topMargin = dp(10);
        ghostLp1.rightMargin = dp(5);
        LinearLayout.LayoutParams ghostLp2 = new LinearLayout.LayoutParams(
                0, dp(44), 1f);
        ghostLp2.topMargin = dp(10);
        ghostLp2.leftMargin = dp(5);
        secondary.addView(cleanButton, ghostLp1);
        secondary.addView(exportButton, ghostLp2);
        root.addView(secondary);

        // ---------- Log card ----------
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(rounded(CARD_DEEP, 16, STROKE, 1));
        LinearLayout.LayoutParams logCardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        logCardLp.topMargin = dp(12);
        root.addView(logCard, logCardLp);

        LinearLayout logHeader = new LinearLayout(this);
        logHeader.setOrientation(LinearLayout.HORIZONTAL);
        logHeader.setGravity(Gravity.CENTER_VERTICAL);
        logHeader.setPadding(dp(14), dp(10), dp(14), dp(4));
        logTitleView = new TextView(this);
        logTitleView.setTextSize(10.5f);
        logTitleView.setLetterSpacing(0.14f);
        logTitleView.setTextColor(TEXT_SECONDARY);
        logTitleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        logHeader.addView(logTitleView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        copyView = new TextView(this);
        copyView.setTextColor(ACCENT_A);
        copyView.setTextSize(12f);
        copyView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        copyView.setPadding(dp(10), dp(4), dp(2), dp(4));
        copyView.setOnClickListener(v -> copyUiLog());
        logHeader.addView(copyView);
        logCard.addView(logHeader);

        logList = new ListView(this);
        logList.setBackgroundColor(Color.TRANSPARENT);
        logList.setCacheColorHint(Color.TRANSPARENT);
        logList.setDivider(null);
        logList.setDividerHeight(0);
        logList.setSelector(new ColorDrawable(Color.TRANSPARENT));
        logList.setOverScrollMode(View.OVER_SCROLL_NEVER);
        logList.setSmoothScrollbarEnabled(false);
        logList.setTranscriptMode(ListView.TRANSCRIPT_MODE_NORMAL);
        logList.setPadding(dp(10), dp(2), dp(10), dp(8));
        logList.setClipToPadding(false);
        logAdapter = new LogAdapter();
        logList.setAdapter(logAdapter);
        logCard.addView(logList, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        WindowInsetsController controller = getWindow().getDecorView().getWindowInsetsController();
        if (controller != null) {
            controller.setSystemBarsAppearance(0,
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                            | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
        }

        Shizuku.addRequestPermissionResultListener(permissionListener);

        runButton.setOnClickListener(v -> requestOneClick());
        cleanButton.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(t("清理", "Clean Up"))
                .setMessage(t("移除 " + WORK + " 內的暫存檔案。\n"
                                + "若仍有暫停的啟動器或漏洞程序，腳本會拒絕清理。切勿強制終止暫停的啟動器。要繼續嗎？",
                        "Remove temporary files in " + WORK + ".\n"
                                + "The script refuses to clean while a parked launcher or "
                                + "exploit process is present. Never kill a parked launcher. Continue?"))
                .setPositiveButton(t("清理", "Clean"), (d, w) -> startClean())
                .setNegativeButton(t("取消", "Cancel"), null)
                .show());
        exportButton.setOnClickListener(v -> exportLogToSdcard());

        applyLanguage();

        log(APP_NAME + " v" + VERSION + " — " + t("作者 ", "by ") + AUTHOR);
        log(t("boot.img 核心剖面：", "boot.img kernel profile: ") + TARGET_KERNEL);
        log(t("請先啟動 Shizuku，再按「一鍵 Root」",
                "Start Shizuku first, then tap One-Tap Root"));
        JobState active = JobState.current();
        if (active != null)
            log(t("背景任務仍在執行：", "Background job still running: ")
                    + active.describe() + t(" — 控制項已鎖定", " — controls locked"));
        applyJobState();
        autoRequestShizuku();
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        super.onDestroy();
    }

    private void toggleLanguage() {
        lang = zh() ? "en" : "zh";
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        prefs.edit().putString(PREF_LANG, lang).apply();
        applyLanguage();
    }

    private void applyLanguage() {
        if (subtitleView != null)
            subtitleView.setText(t("CVE-2026-98260 · 一鍵 Root · v" + VERSION,
                    "CVE-2026-98260 · One-Tap Root · v" + VERSION));
        if (bylineView != null)
            bylineView.setText(t("作者 ", "by ") + AUTHOR + "  ·  " + REPO);
        if (langButton != null)
            langButton.setText(zh() ? "EN" : "繁中");
        if (statusTitleView != null) {
            statusTitleView.setText(kernelMatch
                    ? t("核心剖面相符", "Kernel profile matched")
                    : t("核心不支援", "Kernel not supported"));
            statusTitleView.setTextColor(kernelMatch ? SUCCESS : ERROR);
        }
        if (kernelView != null)
            kernelView.setText(runningKernel + "\n"
                    + (kernelMatch
                    ? t("boot.img 剖面已驗證 — 可以開始 Root",
                            "boot.img profile verified — ready to root")
                    : t("本工具只支援 " + TARGET_KERNEL,
                            "This tool only supports " + TARGET_KERNEL)));
        if (managerLabelView != null)
            managerLabelView.setText(t("SU 管理器", "SU MANAGER"));
        if (managerSpinner != null) {
            int sel = managerSpinner.getSelectedItemPosition();
            if (sel < 0)
                sel = 0;
            managerSpinner.setAdapter(new ManagerAdapter());
            managerSpinner.setSelection(sel);
        }
        if (runButton != null)
            runButton.setText(t("一鍵 Root", "One-Tap Root"));
        if (cleanButton != null)
            cleanButton.setText(t("清理", "Clean Up"));
        if (exportButton != null)
            exportButton.setText(t("匯出日誌", "Export Log"));
        if (logTitleView != null)
            logTitleView.setText(t("即時日誌", "LIVE LOG"));
        if (copyView != null)
            copyView.setText(t("複製", "Copy"));
    }

    private String managerLabel(int position) {
        if (position <= 0 || position >= MANAGER_PKGS.length)
            return t("自動偵測已安裝的 SU 管理器", "Auto-detect installed SU manager");
        return MANAGER_NAMES[position] + "  ·  " + MANAGER_PKGS[position];
    }

    private void showAbout() {
        new AlertDialog.Builder(this)
                .setTitle(t("關於 ", "About ") + APP_NAME)
                .setMessage(APP_NAME + " v" + VERSION + "\n"
                        + t("作者：", "Author: ") + AUTHOR + "\n"
                        + t("倉庫：", "Repository: ") + REPO + "\n\n"
                        + t("boot.img 核心剖面：\n", "Kernel profile from boot.img:\n")
                        + TARGET_KERNEL + "\n\n"
                        + "CVE-2026-98260 — Linux kernel POSIX CPU timer use-after-free.\n\n"
                        + t("支援的管理器：KernelSU、KernelSU Next、FinaSU、BakaSU、"
                                + "SukiSU Ultra、YukiSU、SukiSU Nova。\n\n"
                                + "僅供在自己的裝置上測試與研究。",
                        "Supported managers: KernelSU, KernelSU Next, FinaSU, BakaSU, "
                                + "SukiSU Ultra, YukiSU, SukiSU Nova.\n\n"
                                + "For testing and research on devices you own."))
                .setPositiveButton(t("關閉", "Close"), null)
                .show();
    }

    // ---------- Style helpers ----------

    private GradientDrawable rounded(int fill, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setColor(fill);
        g.setCornerRadius(dp((int) radiusDp));
        if (strokeDp > 0)
            g.setStroke(dp((int) strokeDp), strokeColor);
        return g;
    }

    private StateListDrawable primaryButtonBg() {
        StateListDrawable sl = new StateListDrawable();
        GradientDrawable disabled = rounded(0xFF26324A, 16, 0, 0);
        GradientDrawable normal = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT, new int[]{ACCENT_A, ACCENT_B});
        normal.setCornerRadius(dp(16));
        sl.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        sl.addState(new int[]{}, normal);
        return sl;
    }

    private StateListDrawable ghostButtonBg() {
        StateListDrawable sl = new StateListDrawable();
        GradientDrawable disabled = rounded(0xFF0D1422, 13, 0xFF1A2539, 1);
        GradientDrawable normal = rounded(0xFF111B2E, 13, STROKE, 1);
        sl.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        sl.addState(new int[]{}, normal);
        return sl;
    }

    private Button ghostButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(0xFFC9D6EE);
        b.setTextSize(13f);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setAllCaps(false);
        b.setStateListAnimator(null);
        b.setBackground(ghostButtonBg());
        return b;
    }

    private final class ManagerAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return MANAGER_PKGS.length;
        }

        @Override
        public Object getItem(int position) {
            return managerLabel(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        private TextView makeView(int position, boolean dropdown) {
            TextView tv = new TextView(MainActivity.this);
            tv.setText(managerLabel(position));
            tv.setTextColor(TEXT_PRIMARY);
            tv.setTextSize(13.5f);
            tv.setSingleLine(true);
            tv.setGravity(Gravity.CENTER_VERTICAL);
            tv.setPadding(dp(14), dp(10), dp(14), dp(10));
            if (dropdown)
                tv.setBackgroundColor(0xFF142036);
            return tv;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            return makeView(position, false);
        }

        @Override
        public View getDropDownView(int position, View convertView, ViewGroup parent) {
            return makeView(position, true);
        }
    }

    // ---------- State / workflow ----------

    private void applyJobState() {
        setControlsEnabled(JobState.current() == null);
    }

    private void setControlsEnabled(boolean enabled) {
        if (runButton != null) {
            runButton.setEnabled(enabled);
            runButton.setAlpha(enabled ? 1f : 0.55f);
        }
        if (cleanButton != null) {
            cleanButton.setEnabled(enabled);
            cleanButton.setAlpha(enabled ? 1f : 0.45f);
        }
        if (exportButton != null)
            exportButton.setAlpha(enabled ? 1f : 0.45f);
        if (managerSpinner != null) {
            managerSpinner.setEnabled(enabled);
            managerSpinner.setAlpha(enabled ? 1f : 0.5f);
        }
        if (langButton != null)
            langButton.setAlpha(1f);
    }

    private void autoRequestShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                log(t("Shizuku 尚未執行 — 請先啟動 Shizuku",
                        "Shizuku is not running — start Shizuku first"));
            } else if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                log(t("Shizuku 權限已授予", "Shizuku permission granted"));
            }
        } catch (Throwable e) {
            log(t("Shizuku 狀態檢查失敗：", "Shizuku status check failed: ") + e);
        }
    }

    private void requestOneClick() {
        if (JobState.current() != null) {
            log(t("已有任務正在執行，請稍候", "A job is already running, please wait"));
            return;
        }
        String running = System.getProperty("os.version", "?");
        if (!TARGET_KERNEL.equals(running)) {
            log(t("核心版本不符：目前=", "Kernel mismatch: current=") + running);
            log(t("本工具只支援 boot.img 核心 " + TARGET_KERNEL + " — 已中止",
                    "This tool only supports boot.img kernel " + TARGET_KERNEL + " — aborted"));
            return;
        }
        try {
            if (!Shizuku.pingBinder()) {
                log(t("Shizuku 尚未執行 — 請啟動 Shizuku 並允許 ADB 存取",
                        "Shizuku is not running — start Shizuku and allow ADB access"));
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startOneClickThread();
            } else {
                pendingOneClick = true;
                log(t("正在請求 Shizuku 權限 — 授權後會自動繼續",
                        "Requesting Shizuku permission — continuing automatically after grant"));
                Shizuku.requestPermission(REQ_SHIZUKU);
            }
        } catch (Throwable e) {
            log(t("Shizuku 檢查失敗：", "Shizuku check failed: ") + e);
        }
    }

    private String selectedManagerPkg() {
        int pos = managerSpinner != null ? managerSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= MANAGER_PKGS.length)
            return "auto";
        return MANAGER_PKGS[pos];
    }

    private void startOneClickThread() {
        final JobState js = JobState.tryStart(JobState.Kind.RUN);
        if (js == null) {
            log(t("已有任務正在執行，請稍後再試", "A job is already running, try again later"));
            return;
        }
        final String mgrPkg = selectedManagerPkg();
        startJobKeepAlive();
        setControlsEnabled(false);
        new Thread(() -> {
            boolean done = false, failed = false, parked = false;
            String usedManager = null;
            try {
                log(t("=== 一鍵 Root 開始 === 管理器=", "=== One-Tap Root started === manager=")
                        + mgrPkg);
                deployAll();
                String so = magicSoPath();
                String soCheck = shell("test -r " + shellQuote(so)
                        + " && echo OK || echo MISSING");
                if (!soCheck.contains("OK")) {
                    String fb = WORK + "/libmagicroot.so";
                    if (shell("test -r " + shellQuote(fb)
                            + " && echo OK || echo MISSING").contains("OK"))
                        so = fb;
                    else
                        throw new IllegalStateException("Missing native library " + so);
                }
                String cmd = "cd " + shellQuote(WORK) + " || exit 9; "
                        + "CVE_MANAGER_PKG=" + shellQuote(mgrPkg) + " "
                        + "sh run.sh " + shellQuote(so) + " 2>&1";
                Process p = shellProcess(cmd);
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), "UTF-8"))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        if (line.equals("DONE")) done = true;
                        if (line.equals("PARKED=1")) parked = true;
                        if (line.startsWith("FAIL=")) failed = true;
                        if (line.startsWith("manager="))
                            usedManager = line.substring("manager=".length()).trim();
                        appendRunLine(line);
                    }
                }
                int rc = p.waitFor();
                if (done && rc == 0 && !failed) {
                    log(parked
                            ? t("Root 完成，但啟動器保留了 zombie（PARKED=1）。請勿清理或再次執行。",
                                    "Root done, but a launcher kept a zombie (PARKED=1). Do not clean or run again.")
                            : t("Root 完成 — 已載入 SU 管理器", "Root complete — SU manager loaded"));
                    try {
                        String id = shell("su -c id 2>&1").trim();
                        if (!id.isEmpty()) log("su -c id: " + id);
                    } catch (Throwable ignored) {
                    }
                    String target = (usedManager != null && !usedManager.isEmpty())
                            ? usedManager : mgrPkg;
                    launchManager(target);
                } else if (parked) {
                    log(t("Root 失敗，且啟動器保留了 zombie（PARKED=1）。請勿清理或再次執行。",
                            "Root failed and a launcher kept a zombie (PARKED=1). Do not clean or run again."));
                } else {
                    log(t("Root 失敗", "Root failed")
                            + (failed ? t("（run.sh 回報 FAIL）", " (run.sh reported FAIL)")
                            : " rc=" + rc));
                }
            } catch (Throwable e) {
                log(t("執行失敗：", "Run failed: ") + e);
            } finally {
                exportLogToSdcard();
                endJob(js);
            }
        }, "timeroot-oneclick").start();
    }

    private boolean managerInstalled(String pkg) {
        try {
            return getPackageManager().getLaunchIntentForPackage(pkg) != null;
        } catch (Throwable e) {
            return false;
        }
    }

    private String resolveManagerPkg(String requested) {
        if (requested != null && !requested.isEmpty() && !"auto".equals(requested)) {
            if (managerInstalled(requested))
                return requested;
            // The selected package may be a .pr build or use an old/alias name.
            for (String[] variants : MANAGER_VARIANTS) {
                if (!variants[0].equals(requested))
                    continue;
                for (String p : variants) {
                    if (managerInstalled(p))
                        return p;
                }
                break;
            }
            return requested;
        }
        for (String p : MANAGER_ALIASES) {
            if (managerInstalled(p))
                return p;
        }
        return null;
    }

    private void launchManager(String requestedPkg) {
        final String pkg = resolveManagerPkg(requestedPkg);
        if (pkg == null || pkg.isEmpty()) {
            log(t("找不到可開啟的 SU 管理器", "No SU manager to open"));
            return;
        }
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            Throwable lastErr = null;
            try {
                Intent intent = getPackageManager().getLaunchIntentForPackage(pkg);
                if (intent != null) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
                    startActivity(intent);
                    log(t("已自動開啟 SU 管理器：", "Opened SU manager: ") + pkg);
                    return;
                }
            } catch (Throwable e) {
                lastErr = e;
            }
            // Package visibility or intent resolution can still fail; start it
            // through the Shizuku shell (uid 2000), the same way adb shell does.
            final Throwable firstErr = lastErr;
            new Thread(() -> launchManagerViaShell(pkg, firstErr),
                    "timeroot-launch").start();
        }, 900);
    }

    private void launchManagerViaShell(String pkg, Throwable firstErr) {
        String detail = "";
        try {
            String out = shell("monkey -p " + shellQuote(pkg)
                    + " -c android.intent.category.LAUNCHER 1 2>&1");
            if (out.contains("Events injected")) {
                log(t("已自動開啟 SU 管理器：", "Opened SU manager: ") + pkg);
                return;
            }
            detail = out.trim();
        } catch (Throwable e) {
            detail = String.valueOf(e);
        }
        try {
            String comp = shell("cmd package resolve-activity --brief "
                    + shellQuote(pkg) + " 2>/dev/null | tail -n 1").trim();
            if (comp.contains("/")) {
                String out = shell("am start -a android.intent.action.MAIN"
                        + " -c android.intent.category.LAUNCHER -n "
                        + shellQuote(comp) + " 2>&1");
                if (!out.contains("Error") && !out.contains("Exception")
                        && !out.contains("Permission Denial")) {
                    log(t("已自動開啟 SU 管理器：", "Opened SU manager: ") + pkg);
                    return;
                }
                detail = out.trim();
            }
        } catch (Throwable e) {
            detail = String.valueOf(e);
        }
        log(t("無法自動開啟 SU 管理器：", "Could not open SU manager: ") + pkg
                + (detail.isEmpty() ? "" : " — " + detail)
                + (firstErr != null ? " (" + firstErr + ")" : ""));
    }

    private void deployAll() throws Exception {
        log(t("正在部署資產到 ", "Deploying assets to ") + WORK + " ...");
        String pre = shell("mkdir -p " + shellQuote(WORK) + " && echo OK || echo FAIL");
        if (!pre.contains("OK"))
            throw new IllegalStateException("Cannot create work directory " + WORK);
        for (String name : deployNames())
            stageAsset(name);
        stageNativeSo();
        String krel = shell("uname -r").trim();
        String table = "ko-syms-" + krel + ".txt";
        String have = shell("test -r " + shellQuote(WORK + "/" + table)
                + " && echo OK || echo MISSING");
        if (!have.contains("OK"))
            throw new IllegalStateException("Missing exact symbol table " + table);
        log(t("符號表已就緒：", "Symbol table ready: ") + table);
        log(t("資產部署完成", "Deployment complete"));
    }

    private void startClean() {
        final JobState js = JobState.tryStart(JobState.Kind.CLEAN);
        if (js == null) {
            log(t("已有任務正在執行，請稍後再試", "A job is already running, try again later"));
            return;
        }
        startJobKeepAlive();
        setControlsEnabled(false);
        new Thread(() -> {
            try {
                log(t("正在清理...", "Cleaning up..."));
                String d = shellQuote(WORK);
                String fallback = "rm -rf " + d + "; echo CLEAN_OK";
                String cmd = "if [ -f " + shellQuote(WORK + "/clean.sh")
                        + " ]; then sh " + shellQuote(WORK + "/clean.sh")
                        + "; else " + fallback + "; fi";
                log(shell(cmd));
            } catch (Throwable e) {
                log(t("清理失敗：", "Clean failed: ") + e);
            } finally {
                endJob(js);
            }
        }, "timeroot-clean").start();
    }

    private void startJobKeepAlive() {
        try {
            JobService.start(this);
        } catch (Throwable e) {
            log(t("前景保活失敗：", "Foreground keep-alive failed: ") + e);
        }
    }

    private void endJob(JobState js) {
        try {
            JobService.stop(this);
        } catch (Throwable ignored) {
        }
        if (js != null)
            js.finish();
        runOnUiThread(() -> {
            if (!isDestroyed())
                applyJobState();
        });
    }

    private String[] deployNames() throws Exception {
        ArrayList<String> names = new ArrayList<>();
        for (String n : BASE_ASSETS)
            names.add(n);
        String[] all = getAssets().list("");
        if (all != null) {
            for (String n : all)
                if (n.startsWith("ko-syms-") && n.endsWith(".txt"))
                    names.add(n);
        }
        java.util.Collections.sort(names);
        return names.toArray(new String[0]);
    }

    private void stageAsset(String name) throws Exception {
        boolean script = name.endsWith(".sh");
        boolean text = script || name.endsWith(".txt") || name.endsWith(".md");
        if (!text) {
            try (InputStream in = getAssets().open(name)) {
                stageStream(in, WORK + "/" + name, name, "644", -1);
            }
            return;
        }
        // Always write LF line endings to the device.  A CRLF run.sh makes
        // Android's /system/bin/sh fail on the shebang/options (run.sh[10]:
        // set: - : unknown option).
        byte[] raw;
        try (InputStream in = getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0)
                bos.write(buf, 0, n);
            raw = bos.toByteArray();
        }
        byte[] norm = normalizeLf(raw);
        try (InputStream in = new ByteArrayInputStream(norm)) {
            stageStream(in, WORK + "/" + name, name,
                    script ? "755" : "644", norm.length);
        }
    }

    /** Strip CR from CRLF line endings so scripts run on Android sh. */
    private static byte[] normalizeLf(byte[] in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
        for (int i = 0; i < in.length; i++) {
            byte b = in[i];
            if (b == '\r' && i + 1 < in.length && in[i + 1] == '\n')
                continue;
            out.write(b);
        }
        return out.toByteArray();
    }

    private long stageStream(InputStream in, String dst, String label, String mode,
                             long expectedBytes) throws Exception {
        String tmp = dst + ".tmp." + Long.toHexString(System.nanoTime());
        long total = 0;
        Process p = shellProcess("cat > " + shellQuote(tmp));
        try {
            try (OutputStream out = p.getOutputStream()) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    total += n;
                }
                out.flush();
            }
            int rc = p.waitFor();
            if (rc != 0)
                throw new IllegalStateException(label + " cat rc=" + rc);
        } catch (Throwable e) {
            try {
                p.destroy();
            } catch (Throwable ignored) {
            }
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            throw e;
        }
        if (expectedBytes >= 0 && total != expectedBytes) {
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            throw new IllegalStateException(label + " read incomplete read=" + total
                    + " expected=" + expectedBytes);
        }
        String verify = shell("chmod " + mode + " " + shellQuote(tmp)
                + " 2>&1; rc=$?; sz=$(stat -c %s " + shellQuote(tmp)
                + " 2>&1); echo CHMOD_RC=$rc; echo SIZE=$sz");
        int chmodRc = -1;
        long written = -1;
        for (String line : verify.split("\n")) {
            line = line.trim();
            if (line.startsWith("CHMOD_RC=")) {
                try {
                    chmodRc = Integer.parseInt(line.substring(9).trim());
                } catch (Throwable ignored) {
                }
            } else if (line.startsWith("SIZE=")) {
                try {
                    written = Long.parseLong(line.substring(5).trim());
                } catch (Throwable ignored) {
                }
            }
        }
        if (chmodRc != 0 || written != total) {
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            if (chmodRc != 0)
                throw new IllegalStateException(label + " chmod rc=" + chmodRc);
            throw new IllegalStateException(label + " write incomplete read=" + total
                    + " written=" + written);
        }
        String mv = shell("mv -f " + shellQuote(tmp) + " " + shellQuote(dst)
                + " 2>&1; echo MV_RC=$?");
        if (!mv.contains("MV_RC=0")) {
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            throw new IllegalStateException(label + " rename failed");
        }
        return total;
    }

    private String magicSoPath() {
        try {
            String dir = getApplicationInfo().nativeLibraryDir;
            if (dir != null && !dir.isEmpty()) {
                File f = new File(dir, "libmagicroot.so");
                if (f.isFile())
                    return f.getAbsolutePath();
            }
        } catch (Throwable e) {
            log("nativeLibraryDir: " + e);
        }
        return WORK + "/libmagicroot.so";
    }

    private static String shellQuote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private void stageNativeSo() throws Exception {
        String dir = getApplicationInfo().nativeLibraryDir;
        if (dir == null || dir.isEmpty())
            throw new IllegalStateException("nativeLibraryDir unavailable; cannot deploy libmagicroot.so");
        File src = new File(dir, "libmagicroot.so");
        if (!src.isFile())
            throw new IllegalStateException("Missing " + src + " — reinstall the APK and retry");
        try (InputStream in = new FileInputStream(src)) {
            stageStream(in, WORK + "/libmagicroot.so", "libmagicroot.so",
                    "755", src.length());
        }
    }

    private String shell(String cmd) throws Exception {
        return shellCommand(cmd, true, false);
    }

    private String shellCommand(String cmd, boolean allowPermissionRequest,
                                boolean quiet) throws Exception {
        Process p = shellProcess(cmd, allowPermissionRequest, quiet);
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(p.getInputStream(), "UTF-8"))) {
            String line;
            while ((line = r.readLine()) != null)
                sb.append(line).append('\n');
        }
        p.waitFor();
        return sb.toString();
    }

    private Process shellProcess(String cmd) throws Exception {
        return shellProcess(cmd, true, false);
    }

    private Process shellProcess(String cmd, boolean allowPermissionRequest,
                                 boolean quiet) throws Exception {
        IBinder binder = Shizuku.getBinder();
        if (binder == null || !binder.pingBinder())
            throw new IllegalStateException("Shizuku unavailable");
        IShizukuService service = IShizukuService.Stub.asInterface(new ShizukuBinderWrapper(binder));
        IRemoteProcess remote = service.newProcess(
                new String[]{"sh", "-c", cmd},
                new String[]{"PATH=/system/bin:/system/xbin:/data/adb/ksu/bin",
                        "HOME=/data/local/tmp", "TMPDIR=/data/local/tmp"},
                "/data/local/tmp");
        if (remote == null)
            throw new IllegalStateException("Shizuku refused to start a shell");
        return new RemoteProcess(remote);
    }

    // ---------- Logging ----------

    private static String tsPrefix() {
        return "[" + TS.get().format(new Date()) + "] ";
    }

    private void appendRunLine(String line) {
        logRaw(tsPrefix() + line);
    }

    private void log(String s) {
        logRaw(tsPrefix() + s);
    }

    private void logRaw(String line) {
        if (line == null || line.isEmpty())
            return;
        Log.i(TAG, line);
        synchronized (pendingLogs) {
            pendingLogs.add(line);
            if (logFlushPosted)
                return;
            logFlushPosted = true;
        }
        runOnUiThread(this::flushPendingLogs);
    }

    private void flushPendingLogs() {
        ArrayList<String> batch;
        synchronized (pendingLogs) {
            logFlushPosted = false;
            if (pendingLogs.isEmpty())
                return;
            batch = new ArrayList<>(pendingLogs);
            pendingLogs.clear();
        }
        synchronized (logLines) {
            logLines.addAll(batch);
            trimUiLines();
        }
        logAdapter.notifyDataSetChanged();
        if (!logLines.isEmpty())
            logList.setSelection(logLines.size() - 1);
    }

    private void exportLogToSdcard() {
        runOnUiThread(() -> {
            flushPendingLogs();
            StringBuilder sb = new StringBuilder();
            synchronized (logLines) {
                for (String line : logLines)
                    sb.append(line).append('\n');
            }
            final byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            new Thread(() -> {
                try {
                    Process p = shellProcess("cat > /sdcard/timeroot.log");
                    try (OutputStream out = p.getOutputStream()) {
                        out.write(data);
                        out.flush();
                    }
                    int rc = p.waitFor();
                    if (rc == 0)
                        log(t("日誌已匯出到 /sdcard/timeroot.log",
                                "Log exported to /sdcard/timeroot.log"));
                } catch (Throwable ignored) {
                }
            }, "timeroot-export").start();
        });
    }

    private void copyUiLog() {
        flushPendingLogs();
        if (logLines.isEmpty()) {
            Toast.makeText(this, t("日誌是空的", "Log is empty"), Toast.LENGTH_SHORT).show();
            return;
        }
        StringBuilder sb = new StringBuilder();
        synchronized (logLines) {
            for (String line : logLines)
                sb.append(line).append('\n');
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) {
            Toast.makeText(this, t("剪貼簿無法使用", "Clipboard unavailable"),
                    Toast.LENGTH_SHORT).show();
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText("TimerRoot log", sb.toString()));
        Toast.makeText(this, t("已複製 " + logLines.size() + " 行",
                "Copied " + logLines.size() + " lines"), Toast.LENGTH_SHORT).show();
    }

    private void trimUiLines() {
        int excess = logLines.size() - MAX_UI_LINES;
        if (excess > 0)
            logLines.subList(0, excess).clear();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private final class LogAdapter extends BaseAdapter {
        @Override public int getCount() { return logLines.size(); }

        @Override public Object getItem(int position) { return logLines.get(position); }

        @Override public long getItemId(int position) { return position; }

        @Override public View getView(int position, View convertView, ViewGroup parent) {
            TextView tv;
            if (convertView instanceof TextView) {
                tv = (TextView) convertView;
            } else {
                tv = new TextView(MainActivity.this);
                tv.setTextSize(11.5f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setBackgroundColor(Color.TRANSPARENT);
                tv.setIncludeFontPadding(false);
                tv.setPadding(dp(4), dp(2), dp(4), dp(2));
                tv.setTextIsSelectable(true);
                tv.setLayoutParams(new AbsListView.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
            }
            String line = logLines.get(position);
            tv.setText(line);
            int color = 0xFFB8C7E0;
            String u = line.toUpperCase(Locale.US);
            if (u.contains("FAIL") || u.contains("ERROR") || u.contains("MISMATCH")
                    || u.contains("ABORT") || u.contains("[-]")
                    || line.contains("失敗") || line.contains("錯誤")
                    || line.contains("不符") || line.contains("已中止")
                    || line.contains("無法")) {
                color = 0xFFFF8A8A;
            } else if (u.contains("DONE") || u.contains("COMPLETE")
                    || u.contains("KSU_CHAIN_OK") || u.contains("SU -C ID")
                    || u.contains("GRANTED") || u.contains("READY")
                    || line.contains("完成") || line.contains("已就緒")
                    || line.contains("已授予") || line.contains("已開啟")) {
                color = 0xFF7FE7B8;
            } else if (u.contains("[+]") || u.contains("===")) {
                color = 0xFF9CC1FF;
            }
            tv.setTextColor(color);
            return tv;
        }
    }

    /** Shizuku IRemoteProcess wrapper. */
    private static final class RemoteProcess extends Process {
        private final IRemoteProcess remote;
        private ParcelFileDescriptor.AutoCloseOutputStream stdin;
        private ParcelFileDescriptor.AutoCloseInputStream stdout;
        private final CountDownLatch exitLatch = new CountDownLatch(1);
        private final AtomicBoolean waiterStarted = new AtomicBoolean();
        private volatile int exitCode;
        private volatile Throwable waitError;
        private volatile boolean hasExit;

        RemoteProcess(IRemoteProcess remote) {
            this.remote = remote;
        }

        private void ensureWaiter() {
            if (!waiterStarted.compareAndSet(false, true))
                return;
            Thread t = new Thread(() -> {
                try {
                    exitCode = remote.waitFor();
                    hasExit = true;
                } catch (Throwable e) {
                    waitError = e;
                } finally {
                    exitLatch.countDown();
                }
            }, "remote-process-wait");
            t.setDaemon(true);
            t.start();
        }

        @Override public synchronized OutputStream getOutputStream() {
            if (stdin == null) {
                try {
                    stdin = new ParcelFileDescriptor.AutoCloseOutputStream(remote.getOutputStream());
                } catch (Throwable t) { throw new RuntimeException("stdin", t); }
            }
            return stdin;
        }

        @Override public synchronized InputStream getInputStream() {
            if (stdout == null) {
                try {
                    stdout = new ParcelFileDescriptor.AutoCloseInputStream(remote.getInputStream());
                } catch (Throwable t) { throw new RuntimeException("stdout", t); }
            }
            return stdout;
        }

        @Override public synchronized InputStream getErrorStream() {
            try {
                return new ParcelFileDescriptor.AutoCloseInputStream(remote.getErrorStream());
            } catch (Throwable t) { throw new RuntimeException("stderr", t); }
        }

        @Override public int waitFor() throws InterruptedException {
            ensureWaiter();
            exitLatch.await();
            Throwable err = waitError;
            if (err != null)
                throw new RuntimeException("waitFor", err);
            return exitCode;
        }

        @Override public boolean waitFor(long timeout, TimeUnit unit)
                throws InterruptedException {
            ensureWaiter();
            return exitLatch.await(timeout, unit);
        }

        @Override public int exitValue() {
            if (hasExit)
                return exitCode;
            try {
                int code = remote.exitValue();
                exitCode = code;
                hasExit = true;
                return code;
            } catch (Throwable t) {
                throw new IllegalThreadStateException("process has not exited");
            }
        }

        @Override public void destroy() {
            try { remote.destroy(); } catch (Throwable ignored) { }
        }
    }
}
