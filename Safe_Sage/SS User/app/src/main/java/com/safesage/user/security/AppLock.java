package com.safesage.user.security;

import android.content.Context;
import android.content.SharedPreferences;

/** Optional PIN lock for the app. Only a salted hash of the PIN is stored, and it is sealed with a Keystore key (see SecureStore). */
public final class AppLock {
    private AppLock() {}

    private static final long GRACE_MS = 30000;
    private static boolean unlocked = false;
    private static long lastStop = 0;
    private static int fails = 0;
    private static final String K_FAILS = "fails", K_UNTIL = "lock_until";

    /** Wait time after N consecutive wrong PINs: none for 2, then 30 s doubling, capped at 15 minutes. */
    public static long lockoutMillis(int failures) {
        if (failures < 3) return 0;
        long ms = 30000L << Math.min(failures - 3, 5);
        return Math.min(ms, 15L * 60L * 1000L);
    }

    private static SharedPreferences p(Context c) {
        return c.getSharedPreferences("applock", Context.MODE_PRIVATE);
    }

    private static final String FILE = "applock";

    public static boolean isEnabled(Context c) { return SecureStore.contains(c, FILE, "pin_hash"); }

    public static boolean isValidPin(String pin) { return pin != null && pin.matches("\\d{4,6}"); }

    public static boolean setPin(Context c, String pin) {
        if (!isValidPin(pin)) return false;
        String salt = SafeWordCrypto.newSaltHex();
        SecureStore.put(c, FILE, "pin_salt", salt);
        SecureStore.put(c, FILE, "pin_hash", SafeWordCrypto.hash(pin, salt));
        unlocked = true;
        clearFailures(c);
        return true;
    }

    public static boolean check(Context c, String pin) {
        String salt = SecureStore.get(c, FILE, "pin_salt");
        String hash = SecureStore.get(c, FILE, "pin_hash");
        if (salt == null || hash == null || pin == null) return false;
        return SafeWordCrypto.verify(pin, salt, hash);
    }

    public static void disable(Context c) {
        SecureStore.remove(c, FILE, "pin_salt");
        SecureStore.remove(c, FILE, "pin_hash");
        unlocked = true;
    }

    public static void onStop() { lastStop = System.currentTimeMillis(); }

    public static boolean shouldLock(Context c) {
        if (!isEnabled(c)) return false;
        if (!unlocked) return true;
        return System.currentTimeMillis() - lastStop > GRACE_MS;
    }

    public static void markUnlocked(Context c) { unlocked = true; lastStop = System.currentTimeMillis(); clearFailures(c); }

    /** Records a wrong PIN. The counter is stored on disk so killing the app does not reset it. */
    public static int fail(Context c) {
        fails = p(c).getInt(K_FAILS, 0) + 1;
        long wait = lockoutMillis(fails);
        p(c).edit().putInt(K_FAILS, fails).putLong(K_UNTIL, wait == 0 ? 0 : System.currentTimeMillis() + wait).apply();
        return fails;
    }

    /** Milliseconds the user must still wait before another attempt (0 = may try). */
    public static long waitMillis(Context c) {
        long until = p(c).getLong(K_UNTIL, 0);
        return Math.max(0, until - System.currentTimeMillis());
    }

    public static void clearFailures(Context c) {
        fails = 0;
        p(c).edit().putInt(K_FAILS, 0).putLong(K_UNTIL, 0).apply();
    }

    /** Called on logout so the next account starts clean. */
    public static void reset() { unlocked = false; fails = 0; }
}
