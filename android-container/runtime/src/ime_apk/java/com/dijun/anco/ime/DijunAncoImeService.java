// SPDX-License-Identifier: Apache-2.0

package com.dijun.anco.ime;

import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.inputmethodservice.InputMethodService;
import android.media.AudioAttributes;
import android.media.AudioFocusRequest;
import android.media.AudioManager;
import android.media.MediaScannerConnection;
import android.net.ConnectivityManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * DijunAncoImeService - Container Seamless Bridge Daemon:
 *   1. Multiline-preserving SA 3701 <-> Android Clipboard sync (\n escape/unescape);
 *   2. Structured NOTIFY_V2 + NOTIFY_CANCEL + NOTIFY_CLICK PendingIntent session jump;
 *   3. Cross-OS SHARE_IN chooser launch & SHARE_OUT relay;
 *   4. <10ms Ring-0 Cellular Call Audio Preemption (AudioFocusRequest
 *      AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE -> injects AUDIOFOCUS_LOSS_TRANSIENT
 *      into Bilibili/NetEase/YouTube, auto-releasing on hangup);
 *   5. Stock Hald8Color Camera (com.android.camera) screen-off >3s / background Route-B release.
 */
public final class DijunAncoImeService extends InputMethodService {
    private static final String IME_SOCK_PATH = "/data/virt_service/ime.sock";
    private static final String NET_STATE_PATH = "/data/virt_service/net_validated.state";
    private static final String HALD8_COLOR_PKG = "com.android.camera";

    private static volatile DijunAncoImeService sInstance = null;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean running = false;
    private volatile OutputStream outStream = null;
    private volatile String lastClipFromHost = "";
    private volatile String currentFgPkg = "";
    private Thread readerThread = null;
    private ClipboardManager clipboardManager = null;
    private ConnectivityManager connectivityManager = null;
    private AudioManager audioManager = null;
    private AudioFocusRequest callPreemptFocusReq = null;

    private final Runnable screenOffReleaseRouteB = () -> {
        if (HALD8_COLOR_PKG.equals(currentFgPkg)) {
            sendHostLine("ROUTE_B:RELEASE:2\n");
        }
    };

    private static String escapeMultiline(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length() + 16);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\\') {
                sb.append("\\\\");
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String unescapeMultiline(String esc) {
        if (esc == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(esc.length());
        for (int i = 0; i < esc.length(); i++) {
            char c = esc.charAt(i);
            if (c == '\\' && i + 1 < esc.length()) {
                char nx = esc.charAt(i + 1);
                if (nx == 'n') {
                    sb.append('\n');
                    i++;
                    continue;
                } else if (nx == 'r') {
                    sb.append('\r');
                    i++;
                    continue;
                } else if (nx == '\\') {
                    sb.append('\\');
                    i++;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private final ClipboardManager.OnPrimaryClipChangedListener clipListener = () -> {
        if (clipboardManager == null || !clipboardManager.hasPrimaryClip()) {
            return;
        }
        ClipData cd = clipboardManager.getPrimaryClip();
        if (cd == null || cd.getItemCount() == 0) {
            return;
        }
        CharSequence cs = cd.getItemAt(0).coerceToText(this);
        if (cs == null) {
            return;
        }
        String raw = cs.toString();
        if (!raw.isEmpty() && !raw.equals(lastClipFromHost)) {
            sendHostLine("CLIP_ANDROID:" + escapeMultiline(raw) + "\n");
        }
    };

    private final BroadcastReceiver packageSyncReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || intent.getData() == null) {
                return;
            }
            String pkg = intent.getData().getSchemeSpecificPart();
            if (pkg == null || pkg.isEmpty()) {
                return;
            }
            String act = intent.getAction();
            if (Intent.ACTION_PACKAGE_ADDED.equals(act) || Intent.ACTION_PACKAGE_REPLACED.equals(act)) {
                try {
                    ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
                    if (ai != null && ai.sourceDir != null && ai.sourceDir.startsWith("/data/")) {
                        sendHostLine("PKG_ADDED:" + pkg + ":" + ai.sourceDir + "\n");
                    }
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            } else if (Intent.ACTION_PACKAGE_REMOVED.equals(act)) {
                boolean replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false);
                if (!replacing) {
                    sendHostLine("PKG_REMOVED:" + pkg + "\n");
                }
            }
        }
    };

    private final BroadcastReceiver screenStateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null) {
                return;
            }
            String act = intent.getAction();
            if (Intent.ACTION_SCREEN_OFF.equals(act)) {
                mainHandler.removeCallbacks(screenOffReleaseRouteB);
                mainHandler.postDelayed(screenOffReleaseRouteB, 3000L);
            } else if (Intent.ACTION_SCREEN_ON.equals(act)) {
                mainHandler.removeCallbacks(screenOffReleaseRouteB);
            }
        }
    };

    private final ConnectivityManager.NetworkCallback netCallback =
            new ConnectivityManager.NetworkCallback() {
                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    boolean validated = caps != null
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
                    writeValidatedFlag(validated);
                }

                @Override
                public void onLost(Network network) {
                    writeValidatedFlag(false);
                }
            };

    static void forwardNotificationV2ToHost(int slot, String keyHash, String pkg,
                                            String title, String text, String iconRel) {
        DijunAncoImeService inst = sInstance;
        if (inst == null || pkg == null) {
            return;
        }
        inst.sendHostLine("NOTIFY_V2:" + slot + "|" + keyHash + "|" + pkg + "|"
                + title + "|" + text + "|" + (iconRel == null ? "" : iconRel) + "\n");
    }

    static void forwardNotificationCancelToHost(String keyHash) {
        DijunAncoImeService inst = sInstance;
        if (inst == null || keyHash == null || keyHash.isEmpty()) {
            return;
        }
        inst.sendHostLine("NOTIFY_CANCEL:" + keyHash + "\n");
    }

    static void forwardShareOutToHost(String stagedRel, String mime, String text) {
        DijunAncoImeService inst = sInstance;
        if (inst == null) {
            return;
        }
        inst.sendHostLine("SHARE_OUT:" + (stagedRel == null ? "" : stagedRel) + "|"
                + (mime == null ? "text/plain" : mime) + "|" + (text == null ? "" : text) + "\n");
    }

    static void launchFallbackPackage(String pkg) {
        DijunAncoImeService inst = sInstance;
        if (inst != null && pkg != null && !pkg.isEmpty()) {
            inst.launchContainerComponent(pkg);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        sInstance = this;
        running = true;

        clipboardManager = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboardManager != null) {
            clipboardManager.addPrimaryClipChangedListener(clipListener);
        }
        audioManager = (AudioManager) getSystemService(Context.AUDIO_SERVICE);

        IntentFilter pkgFilter = new IntentFilter();
        pkgFilter.addAction(Intent.ACTION_PACKAGE_ADDED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        pkgFilter.addDataScheme("package");
        registerReceiver(packageSyncReceiver, pkgFilter);

        IntentFilter scrFilter = new IntentFilter();
        scrFilter.addAction(Intent.ACTION_SCREEN_OFF);
        scrFilter.addAction(Intent.ACTION_SCREEN_ON);
        registerReceiver(screenStateReceiver, scrFilter);

        connectivityManager = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (connectivityManager != null) {
            try {
                NetworkRequest req = new NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .build();
                connectivityManager.registerNetworkCallback(req, netCallback);
            } catch (Exception ignored) {
            }
        }

        readerThread = new Thread(this::socketLoop, "dijun-anco-ime-bridge");
        readerThread.setDaemon(true);
        readerThread.start();
    }

    @Override
    public View onCreateInputView() {
        return new View(this);
    }

    @Override
    public void onStartInputView(EditorInfo info, boolean restarting) {
        super.onStartInputView(info, restarting);
        int inputType = (info != null) ? info.inputType : 0;
        int imeOptions = (info != null) ? info.imeOptions : 0;
        if (info != null && info.packageName != null && !info.packageName.isEmpty()) {
            String prev = currentFgPkg;
            currentFgPkg = info.packageName;
            if (HALD8_COLOR_PKG.equals(prev) && !HALD8_COLOR_PKG.equals(currentFgPkg)) {
                sendHostLine("ROUTE_B:RELEASE:0\n");
            }
            sendHostLine("ACTIVE_PKG:" + info.packageName + "\n");
        }
        sendHostLine("{\"event\":\"IME_SHOW\",\"inputType\":" + inputType
                + ",\"imeOptions\":" + imeOptions + "}\n");
    }

    @Override
    public void onFinishInputView(boolean finishingInput) {
        sendHostLine("{\"event\":\"IME_HIDE\"}\n");
        super.onFinishInputView(finishingInput);
    }

    @Override
    public void onDestroy() {
        running = false;
        mainHandler.removeCallbacks(screenOffReleaseRouteB);
        if (sInstance == this) {
            sInstance = null;
        }
        try {
            unregisterReceiver(packageSyncReceiver);
        } catch (Exception ignored) {
        }
        try {
            unregisterReceiver(screenStateReceiver);
        } catch (Exception ignored) {
        }
        if (clipboardManager != null) {
            try {
                clipboardManager.removePrimaryClipChangedListener(clipListener);
            } catch (Exception ignored) {
            }
        }
        if (connectivityManager != null) {
            try {
                connectivityManager.unregisterNetworkCallback(netCallback);
            } catch (Exception ignored) {
            }
        }
        applyCallPreemptionAudioFocus(false);
        super.onDestroy();
    }

    private void writeValidatedFlag(boolean validated) {
        try (FileOutputStream fos = new FileOutputStream(NET_STATE_PATH, false)) {
            fos.write((validated ? "1\n" : "0\n").getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }
    }

    private void sendHostLine(final String line) {
        final OutputStream os = outStream;
        if (os == null) {
            return;
        }
        new Thread(() -> {
            try {
                synchronized (os) {
                    os.write(line.getBytes(StandardCharsets.UTF_8));
                    os.flush();
                }
            } catch (Exception ignored) {
            }
        }, "dijun-anco-ime-tx").start();
    }

    private void applyCallPreemptionAudioFocus(boolean preemptOn) {
        if (audioManager == null) {
            return;
        }
        try {
            if (preemptOn) {
                if (callPreemptFocusReq == null) {
                    AudioAttributes attrs = new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                            .build();
                    callPreemptFocusReq = new AudioFocusRequest.Builder(
                            AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE)
                            .setAudioAttributes(attrs)
                            .setOnAudioFocusChangeListener(focusChange -> {})
                            .build();
                }
                audioManager.requestAudioFocus(callPreemptFocusReq);
            } else if (callPreemptFocusReq != null) {
                audioManager.abandonAudioFocusRequest(callPreemptFocusReq);
            }
        } catch (Exception ignored) {
        }
    }

    private void launchContainerShareChooser(String payload) {
        if (payload == null || payload.isEmpty()) {
            return;
        }
        try {
            String[] parts = payload.split("\\|", -1);
            String contFilePath = parts.length > 0 ? parts[0] : "";
            String mime = (parts.length > 1 && !parts[1].isEmpty()) ? parts[1] : "*/*";
            String txt = parts.length > 2 ? parts[2] : "";

            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType(mime);
            if (!contFilePath.isEmpty()) {
                File f = new File(contFilePath);
                MediaScannerConnection.scanFile(this, new String[]{f.getAbsolutePath()}, null, null);
                send.putExtra(Intent.EXTRA_STREAM, Uri.fromFile(f));
                send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            }
            if (!txt.isEmpty()) {
                send.putExtra(Intent.EXTRA_TEXT, txt);
            }
            Intent chooser = Intent.createChooser(send, "分享至安卓应用");
            chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(chooser);
        } catch (Exception ignored) {
        }
    }

    void launchContainerComponent(String target) {
        if (target == null || target.isEmpty()) {
            return;
        }
        try {
            Intent launch = null;
            int slash = target.indexOf('/');
            String pkg;
            if (slash > 0 && slash + 1 < target.length()) {
                pkg = target.substring(0, slash);
                String cls = target.substring(slash + 1);
                if (cls.startsWith(".")) {
                    cls = pkg + cls;
                }
                launch = new Intent(Intent.ACTION_MAIN);
                launch.addCategory(Intent.CATEGORY_LAUNCHER);
                launch.setComponent(new ComponentName(pkg, cls));
            } else {
                pkg = (slash > 0) ? target.substring(0, slash) : target;
                launch = getPackageManager().getLaunchIntentForPackage(pkg);
            }
            currentFgPkg = pkg;
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
                startActivity(launch);
            }
        } catch (Exception ignored) {
        }
    }

    private void triggerMediaScan(String mediaPath) {
        if (mediaPath == null || mediaPath.isEmpty()) {
            return;
        }
        try {
            File f = new File(mediaPath);
            MediaScannerConnection.scanFile(this, new String[]{f.getAbsolutePath()}, null, null);
            Intent scanIntent = new Intent(Intent.ACTION_MEDIA_SCANNER_SCAN_FILE);
            scanIntent.setData(Uri.fromFile(f));
            sendBroadcast(scanIntent);
        } catch (Exception ignored) {
        }
    }

    private void dispatchHostCommand(final String line) {
        if (line == null || line.isEmpty()) {
            return;
        }
        mainHandler.post(() -> {
            if (line.startsWith("CLIP_SET:")) {
                String txt = unescapeMultiline(line.substring(9));
                lastClipFromHost = txt;
                if (clipboardManager != null) {
                    clipboardManager.setPrimaryClip(ClipData.newPlainText("ohos_clip", txt));
                }
                return;
            }
            if (line.startsWith("NOTIFY_CLICK:")) {
                String[] parts = line.substring(13).split("\\|", -1);
                int slot = 0;
                try {
                    slot = Integer.parseInt(parts[0]);
                } catch (Exception ignored) {
                }
                String key = parts.length > 1 ? parts[1] : "";
                String pkg = parts.length > 2 ? parts[2] : "";
                DijunAncoNotificationService.dispatchNotifClickFromHost(slot, key, pkg);
                return;
            }
            if (line.startsWith("SHARE_IN:")) {
                launchContainerShareChooser(line.substring(9));
                return;
            }
            if (line.startsWith("CALL_PREEMPT:")) {
                applyCallPreemptionAudioFocus(line.charAt(13) == '1');
                return;
            }
            if (line.startsWith("MEDIA_SCAN:")) {
                triggerMediaScan(line.substring(11));
                return;
            }
            if (line.startsWith("LAUNCH:")) {
                launchContainerComponent(line.substring(7));
                return;
            }
            if ("KEY:HOME".equals(line)) {
                if (HALD8_COLOR_PKG.equals(currentFgPkg)) {
                    sendHostLine("ROUTE_B:RELEASE:0\n");
                }
                currentFgPkg = "home";
                Intent home = new Intent(Intent.ACTION_MAIN);
                home.addCategory(Intent.CATEGORY_HOME);
                home.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    startActivity(home);
                } catch (Exception ignored) {
                }
                return;
            }
            if ("KEY:BACK".equals(line)) {
                sendDownUpKeyEvents(KeyEvent.KEYCODE_BACK);
                return;
            }

            InputConnection ic = getCurrentInputConnection();
            if (ic == null) {
                return;
            }
            if (line.startsWith("COMMIT:")) {
                String text = line.substring(7);
                ic.commitText(text, 1);
            } else if (line.startsWith("COMPOSE:")) {
                String text = line.substring(8);
                ic.setComposingText(text, 1);
            } else if ("KEY:DEL".equals(line)) {
                ic.deleteSurroundingText(1, 0);
            } else if ("KEY:ENTER".equals(line)) {
                ic.sendKeyEvent(new KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER));
                ic.sendKeyEvent(new KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_ENTER));
            }
        });
    }

    private void socketLoop() {
        while (running) {
            try (LocalSocket sock = new LocalSocket()) {
                sock.connect(new LocalSocketAddress(
                        IME_SOCK_PATH, LocalSocketAddress.Namespace.FILESYSTEM));
                outStream = sock.getOutputStream();
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
                String line;
                while (running && (line = reader.readLine()) != null) {
                    dispatchHostCommand(line);
                }
            } catch (Exception ignored) {
                outStream = null;
                try {
                    Thread.sleep(500L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }
}
