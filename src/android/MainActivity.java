// SPDX-License-Identifier: GPL-3.0-or-later
package dw.frag;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.method.ScrollingMovementMethod;
import android.util.Base64;
import android.util.Log;
import android.util.TypedValue;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MainActivity extends Activity {
    private static final int REQ_PICK_PROFILE = 1001;
    private static final String PREFS = "dwfrag";
    private static final String KEY_PROFILE_NAME = "profile_name";
    private static final String KEY_PROFILE_URI = "profile_uri";
    private static final String PROFILE_FILE = "selected_profile.bin";

    private TextView statusView;
    private TextView logView;
    private ScrollView scrollView;
    private Button selectBtn;
    private Button startBtn;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean alive = true;
    private volatile boolean running = false;
    private volatile boolean pushingProfile = false;
    private volatile String profileName = "waiting";
    private String lastStatus = "";
    private String lastLog = "";

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private static File profileFile(Context ctx) {
        File dir = ctx.getExternalFilesDir(null);
        return dir == null ? null : new File(dir, PROFILE_FILE);
    }

    private boolean profileAvailable() {
        return profileName != null && !profileName.isEmpty() && !"waiting".equals(profileName);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(16, 20, 24));
        root.setPadding(dp(10), dp(8), dp(10), dp(8));

        statusView = new TextView(this);
        statusView.setText("profile: waiting\nshell: waiting\nservice: waiting\nkallsyms: waiting\nselinux: waiting\nsig_enforce: waiting");
        statusView.setTextColor(Color.rgb(180, 200, 220));
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setPadding(0, 0, 0, dp(6));
        root.addView(statusView);

        LinearLayout controls = new LinearLayout(this);
        controls.setOrientation(LinearLayout.HORIZONTAL);
        controls.setPadding(0, 0, 0, dp(6));
        selectBtn = new Button(this);
        selectBtn.setText("SELECT PROFILE");
        selectBtn.setOnClickListener(v -> pickProfile());
        startBtn = new Button(this);
        startBtn.setText("START");
        startBtn.setEnabled(false);
        startBtn.setOnClickListener(v -> startExploit());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        controls.addView(selectBtn, lp);
        controls.addView(startBtn, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(controls);

        scrollView = new ScrollView(this);
        scrollView.setFillViewport(true);
        logView = new TextView(this);
        logView.setTextColor(Color.rgb(220, 228, 236));
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        logView.setMovementMethod(new ScrollingMovementMethod());
        scrollView.addView(logView);
        root.addView(scrollView, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        final Context app = getApplicationContext();
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String savedName = prefs.getString(KEY_PROFILE_NAME, "");
        if (savedName != null && !savedName.isEmpty()) {
            profileName = savedName;
            startBtn.setEnabled(true);
        }
        try {
            new FileOutputStream(new File(getFilesDir(), "run.log"), false).close();
        } catch (Throwable ignored) {
        }
        lastStatus = "";
        new Thread(this::monitorLoop, "dwfrag-monitor").start();
    }

    @Override
    protected void onDestroy() {
        alive = false;
        super.onDestroy();
    }

    private void pickProfile() {
        if (running) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQ_PICK_PROFILE);
        } catch (Throwable t) {
            ExploitRunner.rep(getApplicationContext(), "profile picker failed: " + t);
        }
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String s = c.getString(idx);
                    if (s != null && !s.isEmpty()) return s;
                }
            }
        } catch (Throwable ignored) {
        }
        String last = uri.getLastPathSegment();
        return (last == null || last.isEmpty()) ? "profile.bin" : last;
    }

    private static long copyProfileUri(Context ctx, Uri uri) throws IOException {
        File dst = profileFile(ctx);
        if (dst == null) throw new IOException("external files dir unavailable");
        File dir = dst.getParentFile();
        if (dir != null && !dir.exists() && !dir.mkdirs()) {
            throw new IOException("cannot create external files dir");
        }
        File tmp = new File(dir, PROFILE_FILE + ".tmp");
        long total = 0;
        try (InputStream in = ctx.getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IOException("openInputStream returned null");
            try (OutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    total += n;
                }
            }
        } catch (Throwable t) {
            tmp.delete();
            if (t instanceof IOException) throw (IOException) t;
            throw new IOException(t);
        }
        if (total <= 0) {
            tmp.delete();
            throw new IOException("empty profile");
        }
        if (dst.exists() && !dst.delete()) {
            tmp.delete();
            throw new IOException("cannot replace profile");
        }
        if (!tmp.renameTo(dst)) {
            tmp.delete();
            throw new IOException("rename failed");
        }
        return total;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_PICK_PROFILE || resultCode != RESULT_OK || data == null) return;
        final Uri uri = data.getData();
        if (uri == null) return;
        try {
            getContentResolver().takePersistableUriPermission(
                    uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Throwable ignored) {
        }
        final Context app = getApplicationContext();
        final String display = queryDisplayName(uri);
        selectBtn.setEnabled(false);
        startBtn.setEnabled(false);
        new Thread(() -> {
            try {
                long n = copyProfileUri(app, uri);
                SharedPreferences prefs = app.getSharedPreferences(PREFS, MODE_PRIVATE);
                prefs.edit()
                        .putString(KEY_PROFILE_NAME, display)
                        .putString(KEY_PROFILE_URI, uri.toString())
                        .apply();
                profileName = display;
                ExploitRunner.rep(app, "profile selected: " + display + " bytes=" + n);
                ui.post(() -> {
                    if (!alive) return;
                    selectBtn.setEnabled(!running);
                    startBtn.setEnabled(!running);
                    lastStatus = "";
                });
            } catch (Throwable t) {
                ExploitRunner.rep(app, "profile select failed: " + t);
                ui.post(() -> {
                    if (!alive) return;
                    selectBtn.setEnabled(!running);
                    startBtn.setEnabled(!running && profileAvailable());
                    lastStatus = "";
                });
            }
        }, "dwfrag-profile").start();
    }

    private void startExploit() {
        if (running) return;
        final Context app = getApplicationContext();
        final SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        running = true;
        selectBtn.setEnabled(false);
        startBtn.setEnabled(false);
        try {
            new FileOutputStream(new File(getFilesDir(), "run.log"), false).close();
        } catch (Throwable ignored) {
        }
        new Thread(() -> {
            try {
                boolean have = false;
                String uriStr = prefs.getString(KEY_PROFILE_URI, null);
                if (uriStr != null && !uriStr.isEmpty()) {
                    try {
                        long n = copyProfileUri(app, Uri.parse(uriStr));
                        if (n > 0) {
                            have = true;
                            ExploitRunner.rep(app, "profile refreshed bytes=" + n);
                        }
                    } catch (Throwable t) {
                        ExploitRunner.rep(app, "profile refresh failed: " + t);
                    }
                }
                File cached = profileFile(app);
                if (!have && cached != null && cached.isFile() && cached.length() > 0) {
                    have = true;
                    ExploitRunner.rep(app, "profile cached bytes=" + cached.length());
                }
                if (!have) {
                    ExploitRunner.rep(app, "no profile selected");
                    return;
                }
                ExploitRunner.rep(app, "start profile=" + profileName);
                int rc = -1;
                try {
                    rc = ExploitRunner.run(app);
                } catch (Throwable t) {
                    ExploitRunner.rep(app, "EXCEPTION " + Log.getStackTraceString(t));
                }
                ExploitRunner.rep(app, "DONE rc=" + rc);
                if (rc == 0) {
                    pushingProfile = true;
                    boolean pushed = false;
                    try {
                        pushed = uploadProfile(cached);
                    } finally {
                        pushingProfile = false;
                    }
                    ExploitRunner.rep(app, pushed ? "profile uploaded" : "profile upload failed");
                }
            } finally {
                running = false;
                ui.post(() -> {
                    if (!alive) return;
                    selectBtn.setEnabled(true);
                    startBtn.setEnabled(profileAvailable());
                    lastStatus = "";
                });
            }
        }, "dwfrag-exploit").start();
    }

    private static boolean uploadProfile(File f) {
        if (f == null || !f.isFile() || f.length() <= 0 || f.length() > 1048576) return false;
        try {
            byte[] data = java.nio.file.Files.readAllBytes(f.toPath());
            String b64 = Base64.encodeToString(data, Base64.NO_WRAP);
            String cmd = "printf '%s' '" + b64
                    + "' | /system/bin/base64 -d > /data/local/tmp/rw/selected_profile.bin.tmp"
                    + " && mv -f /data/local/tmp/rw/selected_profile.bin.tmp"
                    + " /data/local/tmp/rw/selected_profile.bin && echo __PROFILE_OK__\n";
            long deadline = System.currentTimeMillis() + 15000;
            while (System.currentTimeMillis() < deadline) {
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress("127.0.0.1", 45679), 500);
                    s.setSoTimeout(3000);
                    s.getOutputStream().write(cmd.getBytes(StandardCharsets.UTF_8));
                    s.getOutputStream().flush();
                    ByteArrayOutputStream resp = new ByteArrayOutputStream();
                    byte[] buf = new byte[512];
                    while (System.currentTimeMillis() < deadline) {
                        int n = s.getInputStream().read(buf);
                        if (n <= 0) break;
                        resp.write(buf, 0, n);
                        if (resp.toString("UTF-8").contains("__PROFILE_OK__")) return true;
                    }
                    return false;
                } catch (Throwable t) {
                    try { Thread.sleep(200); } catch (InterruptedException ie) { break; }
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        }
    }

    private static class Probe {
        String shell = "waiting";
        String service = "waiting";
        String kallsyms = "waiting";
        String selinux = "waiting";
        String sig = "waiting";
        String log = "";
    }

    private void monitorLoop() {
        while (alive) {
            Probe p = pushingProfile ? new Probe() : probeDevice();
            String appLog = tail(new File(getFilesDir(), "run.log"), 40);
            StringBuilder sb = new StringBuilder();
            if (appLog != null && !appLog.isEmpty()) sb.append(appLog);
            if (p.log != null && !p.log.isEmpty()) {
                if (sb.length() > 0) sb.append('\n');
                sb.append(p.log);
            }
            final String status = "profile: " + profileName
                    + "\nshell: " + p.shell + "\nservice: " + p.service
                    + "\nkallsyms: " + p.kallsyms + "\nselinux: " + p.selinux
                    + "\nsig_enforce: " + p.sig;
            final String log = sb.toString();

            ui.post(() -> {
                if (!alive) return;
                if (!status.equals(lastStatus)) {
                    lastStatus = status;
                    statusView.setText(status);
                }
                if (!log.equals(lastLog)) {
                    lastLog = log;
                    logView.setText(log);
                    scrollView.post(() -> scrollView.fullScroll(View.FOCUS_DOWN));
                }
            });

            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                break;
            }
        }
    }

    private Probe probeDevice() {
        Probe p = new Probe();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", 45679), 600);
            s.setSoTimeout(1500);
            String cmd = "echo __SHELL__; id; echo __ENFORCE__; getenforce; echo __SIG__; "
                    + "cat /sys/module/module/parameters/sig_enforce 2>/dev/null; echo __TEXT__; "
                    + "cat /data/local/tmp/rw/kt 2>/dev/null; echo __LOGBEGIN__; "
                    + "tail -n 50 /data/local/tmp/rw/boot_w1.log 2>/dev/null; echo __RUNLOG__; "
                    + "tail -n 25 /data/local/tmp/rw/w1_run_*.log 2>/dev/null; echo __LOGEND__\n";
            OutputStream os = s.getOutputStream();
            os.write(cmd.getBytes(StandardCharsets.UTF_8));
            os.flush();
            InputStream in = s.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long deadline = System.currentTimeMillis() + 1800;
            while (System.currentTimeMillis() < deadline) {
                int n;
                try {
                    n = in.read(buf);
                } catch (java.net.SocketTimeoutException te) {
                    break;
                }
                if (n <= 0) break;
                bos.write(buf, 0, n);
                if (bos.toString("UTF-8").contains("__LOGEND__")) break;
                if (bos.size() > 131072) break;
            }
            String out = bos.toString("UTF-8");
            int logEnd = out.indexOf("__LOGEND__");
            if (logEnd < 0) return p;

            String uidSec = section(out, "__SHELL__", "__ENFORCE__");
            String enforceSec = section(out, "__ENFORCE__", "__SIG__");
            String sigSec = section(out, "__SIG__", "__TEXT__");
            String textSec = section(out, "__TEXT__", "__LOGBEGIN__");

            p.service = "127.0.0.1:45679";
            String idOut = "";
            for (String line : stripAnsi(uidSec).replace("\r", "").split("\n")) {
                String t = line.trim();
                if (t.startsWith("uid=")) {
                    idOut = t;
                    break;
                }
            }
            p.shell = !idOut.isEmpty() ? idOut : "unknown";
            String es = stripAnsi(enforceSec);
            if (es.contains("Permissive")) p.selinux = "Permissive";
            else if (es.contains("Enforcing")) p.selinux = "Enforcing";
            else p.selinux = "unknown";

            Matcher sm = Pattern.compile("(?m)^\\s*([YN])\\s*$").matcher(stripAnsi(sigSec));
            p.sig = sm.find() ? sm.group(1) : "unknown";

            Matcher tm = Pattern.compile("[0-9a-fA-F]{16}").matcher(stripAnsi(textSec));
            String text = null;
            while (tm.find()) {
                String cand = tm.group().toLowerCase();
                if (!cand.equals("0000000000000000")) {
                    text = cand;
                    break;
                }
            }
            p.kallsyms = text != null ? text : "unknown";

            int logStart = out.indexOf("__LOGBEGIN__");
            String rawLog = (logStart >= 0 && logStart + 11 < logEnd)
                    ? out.substring(logStart + "__LOGBEGIN__".length(), logEnd) : "";
            p.log = cleanLog(rawLog);
        } catch (Throwable t) {
            // root shell not ready yet
        }
        return p;
    }

    private static String section(String s, String start, String end) {
        int a = s.indexOf(start);
        if (a < 0) return "";
        a += start.length();
        int b = s.indexOf(end, a);
        if (b < 0) b = s.length();
        return s.substring(a, b);
    }

    private static String cleanLog(String log) {
        log = stripAnsi(log).replace("\u0000", "").replace("\r", "");
        StringBuilder clean = new StringBuilder();
        for (String line : log.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.equals("__RUNLOG__") || t.equals("__LOGBEGIN__") || t.equals("__LOGEND__")) continue;
            clean.append(line.replaceAll("\\s+$", "")).append('\n');
        }
        return clean.toString();
    }

    private static String stripAnsi(String s) {
        return s.replaceAll("\u001B\\[[0-9;]*m", "").replaceAll("\\[[0-9;]*m", "");
    }

    private static String tail(File f, int maxLines) {
        if (!f.exists()) return "";
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] data = new byte[(int) Math.min(f.length(), 16384)];
            int off = 0, n;
            while (off < data.length && (n = fis.read(data, off, data.length - off)) > 0) off += n;
            String s = new String(data, 0, off, StandardCharsets.UTF_8);
            String[] lines = s.split("\n");
            int start = Math.max(0, lines.length - maxLines);
            StringBuilder sb = new StringBuilder();
            for (int i = start; i < lines.length; i++) sb.append(lines[i]).append('\n');
            return sb.toString();
        } catch (Throwable t) {
            return "";
        }
    }
}
