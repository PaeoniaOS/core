// SPDX-License-Identifier: Apache-2.0

package com.dijun.anco.ime;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.system.Os;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;

/**
 * DijunAncoShareRelayActivity - Reverse Share Sheet Target inside Android 17 Container.
 * Stages shared file/image/text into /data/media/0/DijunShared/.share_staging/ (trying
 * Os.link zero-copy hardlink first when backed by file:// or /sdcard/, falling back to
 * ContentResolver stream only for private app FileProviders) and emits SHARE_OUT: to
 * host DijunAncoViewport.hap.
 */
public final class DijunAncoShareRelayActivity extends Activity {
    private static final String CONT_SHARE_STAGING = "/sdcard/DijunShared/.share_staging";

    private static String sanitizeName(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "anco_share_" + System.currentTimeMillis() + ".dat";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length() && sb.length() < 120; i++) {
            char c = raw.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        String res = sb.toString();
        if (res.isEmpty() || res.startsWith(".") || res.contains("..")) {
            return "anco_share_" + System.currentTimeMillis() + ".dat";
        }
        return res;
    }

    private String stageSharedUri(Uri uri) {
        if (uri == null) {
            return "";
        }
        File dir = new File(CONT_SHARE_STAGING);
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        String lastSeg = uri.getLastPathSegment();
        if (lastSeg != null) {
            int sl = lastSeg.lastIndexOf('/');
            if (sl >= 0) {
                lastSeg = lastSeg.substring(sl + 1);
            }
        }
        String clean = sanitizeName(lastSeg);
        File dst = new File(dir, clean);
        if (dst.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dst.delete();
        }

        if ("file".equals(uri.getScheme()) && uri.getPath() != null) {
            try {
                Os.link(uri.getPath(), dst.getAbsolutePath());
                return clean;
            } catch (Exception ignored) {
            }
        }

        try (InputStream is = getContentResolver().openInputStream(uri);
             FileOutputStream fos = new FileOutputStream(dst)) {
            if (is == null) {
                return "";
            }
            byte[] buf = new byte[32768];
            int r;
            while ((r = is.read(buf)) > 0) {
                fos.write(buf, 0, r);
            }
            return clean;
        } catch (Exception ignored) {
            return "";
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent intent = getIntent();
        if (intent != null) {
            String action = intent.getAction();
            String mime = intent.getType();
            if (mime == null || mime.isEmpty()) {
                mime = "text/plain";
            }
            mime = mime.replace('|', '/');
            CharSequence extraTxt = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
            String txt = (extraTxt == null) ? "" : extraTxt.toString()
                    .replace('\r', ' ').replace('\n', ' ').replace('|', '/');

            Uri singleUri = null;
            if (Intent.ACTION_SEND.equals(action)) {
                singleUri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            } else if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                ArrayList<Uri> list = intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
                if (list != null && !list.isEmpty()) {
                    singleUri = list.get(0);
                }
            }
            String stagedRel = stageSharedUri(singleUri);
            if (!stagedRel.isEmpty() || !txt.isEmpty()) {
                DijunAncoImeService.forwardShareOutToHost(stagedRel, mime, txt);
            }
        }
        finish();
    }
}
