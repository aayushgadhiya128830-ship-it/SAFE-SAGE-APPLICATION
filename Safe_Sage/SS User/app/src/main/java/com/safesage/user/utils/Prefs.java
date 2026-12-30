package com.safesage.user.utils;

import android.content.Context;
import android.content.SharedPreferences;

public final class Prefs {
    private Prefs() {}

    private static SharedPreferences p(Context c) {
        return c.getSharedPreferences("safesage_prefs", Context.MODE_PRIVATE);
    }

    public static void clear(Context c) { p(c).edit().clear().apply(); }

    public static boolean saveHistory(Context c) { return p(c).getBoolean("save_history", true); }
    public static void setSaveHistory(Context c, boolean v) { p(c).edit().putBoolean("save_history", v).apply(); }

    public static boolean shareStats(Context c) { return p(c).getBoolean("share_stats", true); }
    public static void setShareStats(Context c, boolean v) { p(c).edit().putBoolean("share_stats", v).apply(); }

    public static boolean elder(Context c) { return p(c).getBoolean("elder", false); }
    public static void setElder(Context c, boolean v) { p(c).edit().putBoolean("elder", v).apply(); }

    public static boolean blockShots(Context c) { return p(c).getBoolean("block_shots", false); }
    public static void setBlockShots(Context c, boolean v) { p(c).edit().putBoolean("block_shots", v).apply(); }

    public static int checkMask(Context c) { return p(c).getInt("check_mask", 0); }
    public static void setCheckMask(Context c, int v) { p(c).edit().putInt("check_mask", v).apply(); }

    public static boolean dark(Context c) { return p(c).getBoolean("dark", false); }
    public static void setDark(Context c, boolean v) { p(c).edit().putBoolean("dark", v).apply(); }
}
