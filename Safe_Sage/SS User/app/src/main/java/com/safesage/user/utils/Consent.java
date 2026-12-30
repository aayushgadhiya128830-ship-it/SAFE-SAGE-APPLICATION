package com.safesage.user.utils;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Informed consent for sending scanned content off the phone. Stored with the disclosure VERSION the user agreed to, so a
 * change to what is shared (raise POLICY_VERSION) automatically asks again.
 */
public final class Consent {
    private Consent() {}

    /** Bump when the disclosure text changes in a way that needs a new "yes". */
    public static final int POLICY_VERSION = 1;

    /** Pure rule, unit-tested: consent counts only if it was given for this or a later disclosure version. */
    public static boolean isGranted(int grantedVersion, int currentVersion) {
        return grantedVersion > 0 && grantedVersion >= currentVersion;
    }

    private static SharedPreferences p(Context c) { return c.getSharedPreferences("consent", Context.MODE_PRIVATE); }

    public static boolean online(Context c) { return isGranted(p(c).getInt("online_v", 0), POLICY_VERSION); }

    public static void setOnline(Context c, boolean granted) {
        p(c).edit().putInt("online_v", granted ? POLICY_VERSION : 0).putLong("online_at", granted ? System.currentTimeMillis() : 0).apply();
    }

    public static void clear(Context c) { p(c).edit().clear().apply(); }
}
