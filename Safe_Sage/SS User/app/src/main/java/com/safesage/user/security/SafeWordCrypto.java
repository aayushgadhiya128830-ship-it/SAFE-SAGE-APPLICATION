package com.safesage.user.security;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Locale;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** Salted PBKDF2 hashing so a Safe Word is never stored in readable form. Pure Java. */
public final class SafeWordCrypto {
    private SafeWordCrypto() {}

    private static final int ITERATIONS = 60000;

    public static String normalize(String w) { return w == null ? "" : w.trim().toLowerCase(Locale.ROOT); }

    public static String newSaltHex() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return toHex(b);
    }

    public static String hash(String word, String saltHex) {
        try {
            KeySpec spec = new PBEKeySpec(normalize(word).toCharArray(), fromHex(saltHex), ITERATIONS, 256);
            byte[] h = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded();
            return toHex(h);
        } catch (Exception e) {
            throw new IllegalStateException("hash failed", e);
        }
    }

    public static boolean verify(String word, String saltHex, String expectedHex) {
        if (normalize(word).isEmpty()) return false;
        byte[] a = hash(word, saltHex).getBytes();
        byte[] b = expectedHex.getBytes();
        return MessageDigest.isEqual(a, b);
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    static byte[] fromHex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }
}
