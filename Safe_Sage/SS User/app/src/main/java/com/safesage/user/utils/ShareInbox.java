package com.safesage.user.utils;

import android.content.Intent;
import android.net.Uri;

/** Holds text / images shared INTO SafeSage from other apps until the scanner picks them up. */
public final class ShareInbox {
    private ShareInbox() {}

    private static String text;
    private static Uri image;

    public static void capture(Intent i) {
        if (i == null) return;
        String action = i.getAction();
        String type = i.getType();
        if (Intent.ACTION_SEND.equals(action) && type != null) {
            if (type.startsWith("text/")) {
                String t = i.getStringExtra(Intent.EXTRA_TEXT);
                if (t != null && !t.trim().isEmpty()) { text = cap(t); image = null; }
            } else if (type.startsWith("image/")) {
                Object o = i.getParcelableExtra(Intent.EXTRA_STREAM);
                if (o instanceof Uri) { image = (Uri) o; text = null; }
            }
        } else if (Intent.ACTION_PROCESS_TEXT.equals(action)) {
            CharSequence t = i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT);
            if (t != null && t.toString().trim().length() > 0) { text = cap(t.toString()); image = null; }
        }
        // consumed once, so a screen rotation does not re-trigger it
        i.setAction(Intent.ACTION_MAIN);
    }

    /** Shared text comes from other apps: never keep more than the engine will analyse anyway. */
    private static String cap(String t) { return t.length() > com.safesage.user.risk.RiskEngine.MAX_TEXT_CHARS ? t.substring(0, com.safesage.user.risk.RiskEngine.MAX_TEXT_CHARS) : t; }

    public static boolean hasPending() { return text != null || image != null; }
    public static boolean hasImage() { return image != null; }

    public static String takeText() { String t = text; text = null; return t; }
    public static Uri takeImage() { Uri u = image; image = null; return u; }
}
