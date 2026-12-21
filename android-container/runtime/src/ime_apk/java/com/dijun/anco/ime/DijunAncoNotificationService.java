// SPDX-License-Identifier: Apache-2.0

package com.dijun.anco.ime;

import android.app.ActivityOptions;
import android.app.Notification;
import android.app.PendingIntent;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Structured Notification Bridge:
 *   1. Caches up to 64 PendingIntents in a ring slot table so HarmonyOS banner clicks
 *      can directly fire PendingIntent.send() into the exact WeChat/QQ/Telegram chat session;
 *   2. Exports notification small/large icon to /data/virt_service/notif_icons/slot_<n>.png;
 *   3. Emits NOTIFY_V2:<slot>|<key>|<pkg>|<title>|<text>|<icon_rel>;
 *   4. Emits NOTIFY_CANCEL:<key> on onNotificationRemoved for bidirectional read-sync.
 */
public final class DijunAncoNotificationService extends NotificationListenerService {
    private static final int MAX_SLOTS = 64;
    private static final String ICON_DIR = "/data/virt_service/notif_icons";

    private static final Object sLock = new Object();
    private static final PendingIntent[] sSlotIntents = new PendingIntent[MAX_SLOTS];
    private static final String[] sSlotKeys = new String[MAX_SLOTS];
    private static final String[] sSlotPkgs = new String[MAX_SLOTS];
    private static int sNextSlot = 0;

    private static String sanitizeField(CharSequence cs, int maxLen) {
        if (cs == null) {
            return "";
        }
        String s = cs.toString()
                .replace('\r', ' ')
                .replace('\n', ' ')
                .replace('|', '/');
        if (s.length() > maxLen) {
            return s.substring(0, maxLen);
        }
        return s.trim();
    }

    private static String shortHashKey(String rawKey) {
        if (rawKey == null || rawKey.isEmpty()) {
            return "k0";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(rawKey.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(24);
            for (int i = 0; i < 12; i++) {
                int v = dig[i] & 0xff;
                if (v < 16) {
                    sb.append('0');
                }
                sb.append(Integer.toHexString(v));
            }
            return sb.toString();
        } catch (Exception ignored) {
            return Integer.toHexString(rawKey.hashCode());
        }
    }

    private String exportIconPng(Notification n, int slot) {
        if (n == null) {
            return "";
        }
        try {
            Icon ic = n.getLargeIcon();
            if (ic == null) {
                ic = n.getSmallIcon();
            }
            if (ic == null) {
                return "";
            }
            Drawable dr = ic.loadDrawable(this);
            if (dr == null) {
                return "";
            }
            Bitmap bmp;
            if (dr instanceof BitmapDrawable && ((BitmapDrawable) dr).getBitmap() != null) {
                bmp = ((BitmapDrawable) dr).getBitmap();
            } else {
                bmp = Bitmap.createBitmap(64, 64, Bitmap.Config.ARGB_8888);
                Canvas canvas = new Canvas(bmp);
                dr.setBounds(0, 0, 64, 64);
                dr.draw(canvas);
            }
            File dir = new File(ICON_DIR);
            if (!dir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
            }
            String rel = "slot_" + slot + ".png";
            File out = new File(dir, rel);
            try (FileOutputStream fos = new FileOutputStream(out)) {
                bmp.compress(Bitmap.CompressFormat.PNG, 90, fos);
            }
            return rel;
        } catch (Exception ignored) {
            return "";
        }
    }

    static void dispatchNotifClickFromHost(int slot, String keyHash, String fallbackPkg) {
        PendingIntent pi = null;
        String pkg = fallbackPkg;
        synchronized (sLock) {
            if (slot >= 0 && slot < MAX_SLOTS && sSlotIntents[slot] != null
                    && (keyHash == null || keyHash.isEmpty() || keyHash.equals(sSlotKeys[slot]))) {
                pi = sSlotIntents[slot];
                if (pkg == null || pkg.isEmpty()) {
                    pkg = sSlotPkgs[slot];
                }
            } else if (keyHash != null && !keyHash.isEmpty()) {
                for (int i = 0; i < MAX_SLOTS; i++) {
                    if (keyHash.equals(sSlotKeys[i]) && sSlotIntents[i] != null) {
                        pi = sSlotIntents[i];
                        if (pkg == null || pkg.isEmpty()) {
                            pkg = sSlotPkgs[i];
                        }
                        break;
                    }
                }
            }
        }
        if (pi != null) {
            try {
                if (Build.VERSION.SDK_INT >= 34) {
                    ActivityOptions opts = ActivityOptions.makeBasic();
                    opts.setPendingIntentBackgroundActivityStartMode(
                            ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED);
                    pi.send(null, 0, null, null, null, null, opts.toBundle());
                } else {
                    pi.send();
                }
                return;
            } catch (Exception ignored) {
            }
        }
        DijunAncoImeService.launchFallbackPackage(pkg);
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        if (sbn == null) {
            return;
        }
        Notification n = sbn.getNotification();
        if (n == null || (n.flags & Notification.FLAG_ONGOING_EVENT) != 0) {
            return;
        }
        String pkg = sbn.getPackageName();
        if (pkg == null || pkg.isEmpty() || "android".equals(pkg)
                || "com.android.systemui".equals(pkg)) {
            return;
        }

        String title = "";
        String text = "";
        if (n.extras != null) {
            Bundle ex = n.extras;
            title = sanitizeField(ex.getCharSequence(Notification.EXTRA_TITLE), 96);
            text = sanitizeField(ex.getCharSequence(Notification.EXTRA_TEXT), 180);
            if (text.isEmpty()) {
                text = sanitizeField(ex.getCharSequence(Notification.EXTRA_BIG_TEXT), 180);
            }
        }
        if (title.isEmpty() && text.isEmpty()) {
            return;
        }

        String keyHash = shortHashKey(sbn.getKey());
        int slot;
        synchronized (sLock) {
            slot = -1;
            for (int i = 0; i < MAX_SLOTS; i++) {
                if (keyHash.equals(sSlotKeys[i])) {
                    slot = i;
                    break;
                }
            }
            if (slot < 0) {
                slot = sNextSlot;
                sNextSlot = (sNextSlot + 1) % MAX_SLOTS;
            }
            sSlotKeys[slot] = keyHash;
            sSlotPkgs[slot] = pkg;
            sSlotIntents[slot] = n.contentIntent;
        }

        String iconRel = exportIconPng(n, slot);
        DijunAncoImeService.forwardNotificationV2ToHost(slot, keyHash, pkg, title, text, iconRel);
    }

    @Override
    public void onNotificationRemoved(StatusBarNotification sbn) {
        if (sbn == null) {
            return;
        }
        String keyHash = shortHashKey(sbn.getKey());
        synchronized (sLock) {
            for (int i = 0; i < MAX_SLOTS; i++) {
                if (keyHash.equals(sSlotKeys[i])) {
                    sSlotIntents[i] = null;
                    sSlotKeys[i] = null;
                }
            }
        }
        DijunAncoImeService.forwardNotificationCancelToHost(keyHash);
    }
}
