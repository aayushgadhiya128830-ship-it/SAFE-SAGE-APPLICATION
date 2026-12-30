package com.safesage.user.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

/**
 * Secrets on this phone (PIN hash, safe-word hashes, trusted contacts) are sealed with a non-exportable AES-256 key
 * held by the Android Keystore (hardware-backed where the phone has it). A copy of the app's files is useless without the phone.
 */
public final class SecureStore {
    private SecureStore() {}

    public enum Protection { HARDWARE, SOFTWARE, UNAVAILABLE }

    private static final String ALIAS = "safesage_store_v1";
    private static volatile SecureStoreCore core;
    private static volatile SecretKey cachedKey;

    private static SecretKey keystoreKey() throws Exception {
        SecretKey k = cachedKey;
        if (k != null) return k;
        synchronized (SecureStore.class) {
            if (cachedKey != null) return cachedKey;
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (!ks.containsAlias(ALIAS)) {
                KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                kg.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setRandomizedEncryptionRequired(true)
                        .build());
                kg.generateKey();
            }
            cachedKey = (SecretKey) ks.getKey(ALIAS, null);
            return cachedKey;
        }
    }

    private static SecureStoreCore core(Context c) {
        SecureStoreCore x = core;
        if (x == null) {
            synchronized (SecureStore.class) {
                if (core == null) {
                    final Context app = c.getApplicationContext();
                    core = new SecureStoreCore(new SecureStoreCore.Backend() {
                        private SharedPreferences p(String f) { return app.getSharedPreferences(f, Context.MODE_PRIVATE); }
                        @Override public String get(String f, String k) { return p(f).getString(k, null); }
                        @Override public void put(String f, String k, String v) { p(f).edit().putString(k, v).apply(); }
                        @Override public void remove(String f, String k) { p(f).edit().remove(k).apply(); }
                        @Override public boolean contains(String f, String k) { return p(f).contains(k); }
                    }, new SecureStoreCore.KeySource() {
                        @Override public SecretKey key() throws Exception { return keystoreKey(); }
                    });
                }
                x = core;
            }
        }
        return x;
    }

    public static String get(Context c, String file, String key) { return core(c).get(file, key); }

    public static void put(Context c, String file, String key, String value) { core(c).put(file, key, value); }

    public static void remove(Context c, String file, String key) { core(c).remove(file, key); }

    public static boolean contains(Context c, String file, String key) { return core(c).contains(file, key); }

    /** A real measurement, not a questionnaire answer: where does the key that protects the secrets live? */
    public static Protection protection(Context c) {
        try {
            SecretKey k = keystoreKey();
            SecretKeyFactory f = SecretKeyFactory.getInstance(k.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) f.getKeySpec(k, KeyInfo.class);
            return info.isInsideSecureHardware() ? Protection.HARDWARE : Protection.SOFTWARE;
        } catch (Exception e) {
            return Protection.UNAVAILABLE;
        }
    }

    /** Erases every sealed value and destroys the Keystore key (account deletion / "wipe this phone"). */
    public static void wipeAll(Context c) {
        Context app = c.getApplicationContext();
        for (String f : new String[]{"applock", "safeword_store", "trusted_contacts"}) app.getSharedPreferences(f, Context.MODE_PRIVATE).edit().clear().apply();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS);
        } catch (Exception ignored) {
            // the sealed values are already gone; a leftover key protects nothing
        }
        synchronized (SecureStore.class) { cachedKey = null; core = null; }
    }

    /** Values that could not be opened since the app started (0 is normal). */
    public static int failures(Context c) { return core(c).failures(); }
}
