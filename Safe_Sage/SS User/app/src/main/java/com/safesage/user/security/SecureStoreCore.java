package com.safesage.user.security;

import javax.crypto.SecretKey;

/**
 * Storage policy for secrets kept on the phone (pure Java, unit-tested; SecureStore binds it to SharedPreferences + Android Keystore).
 *  - values are sealed (AES-GCM) before they reach the backend and bound to their slot (file + key)
 *  - legacy plaintext values are returned once and migrated to sealed form in place
 *  - a sealed value that cannot be opened (tampered, key lost) is reported as ABSENT and counted, never thrown
 *  - if no key can be obtained (broken Keystore) the value is stored as before and the fallback is visible via usingFallback()
 */
public final class SecureStoreCore {
    public interface Backend {
        String get(String file, String key);
        void put(String file, String key, String value);
        void remove(String file, String key);
        boolean contains(String file, String key);
    }

    public interface KeySource { SecretKey key() throws Exception; }

    private final Backend backend;
    private final KeySource keys;
    private volatile int failures;
    private volatile boolean fallback;

    public SecureStoreCore(Backend backend, KeySource keys) { this.backend = backend; this.keys = keys; }

    private static String aad(String file, String key) { return file + "/" + key; }

    private SecretKey keyOrNull() {
        try { return keys.key(); } catch (Exception e) { fallback = true; return null; }
    }

    public String get(String file, String key) {
        String raw = backend.get(file, key);
        if (raw == null) return null;
        SecretKey k = keyOrNull();
        if (SecureBox.isSealed(raw)) {
            if (k == null) { failures++; return null; }
            try { return SecureBox.open(k, raw, aad(file, key)); }
            catch (Exception e) { failures++; return null; }
        }
        if (k != null) put(file, key, raw);                    // migrate a legacy plaintext value
        return raw;
    }

    public void put(String file, String key, String value) {
        SecretKey k = keyOrNull();
        if (k == null) { backend.put(file, key, value); return; }
        try { backend.put(file, key, SecureBox.seal(k, value, aad(file, key))); }
        catch (Exception e) { fallback = true; backend.put(file, key, value); }
    }

    public void remove(String file, String key) { backend.remove(file, key); }

    public boolean contains(String file, String key) { return backend.contains(file, key); }

    /** How many stored values could not be opened (tampering or a lost key). */
    public int failures() { return failures; }

    /** True once any value had to be stored without encryption because no key was available. */
    public boolean usingFallback() { return fallback; }
}
