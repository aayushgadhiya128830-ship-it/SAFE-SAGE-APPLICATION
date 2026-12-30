package com.safesage.user.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Authenticated encryption (AES-256-GCM) of short strings. Pure Java so it is unit-tested on the JVM.
 * Format: "v1:" + base64url(iv) + "." + base64url(ciphertext + tag). The associated data (AAD) binds a sealed value to
 * the slot it was written to, so a value copied into another slot is rejected.
 */
public final class SecureBox {
    private SecureBox() {}

    public static final String PREFIX = "v1:";
    private static final int TAG_BITS = 128, IV_BYTES = 12;

    public static boolean isSealed(String s) { return s != null && s.startsWith(PREFIX); }

    public static String seal(SecretKey key, String plain, String aad) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);                       // the provider (Android Keystore) picks a fresh random IV
        c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        return PREFIX + b64(c.getIV()) + "." + b64(ct);
    }

    /** @throws GeneralSecurityException for a wrong key, a wrong slot (AAD), tampering or malformed input */
    public static String open(SecretKey key, String sealed, String aad) throws GeneralSecurityException {
        if (!isSealed(sealed)) throw new GeneralSecurityException("not a sealed value");
        int dot = sealed.indexOf('.');
        if (dot < 0) throw new GeneralSecurityException("malformed");
        byte[] iv = unb64(sealed.substring(PREFIX.length(), dot));
        byte[] ct = unb64(sealed.substring(dot + 1));
        if (iv.length != IV_BYTES || ct.length < TAG_BITS / 8) throw new GeneralSecurityException("malformed");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
        c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        return new String(c.doFinal(ct), StandardCharsets.UTF_8);
    }

    // ---- minimal base64url without padding (java.util.Base64 needs API 26; minSdk is 24)
    private static final char[] A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();

    static String b64(byte[] d) {
        StringBuilder sb = new StringBuilder((d.length * 4 + 2) / 3);
        for (int i = 0; i < d.length; i += 3) {
            int b0 = d[i] & 0xff, b1 = i + 1 < d.length ? d[i + 1] & 0xff : 0, b2 = i + 2 < d.length ? d[i + 2] & 0xff : 0;
            sb.append(A[b0 >> 2]).append(A[((b0 & 3) << 4) | (b1 >> 4)]);
            if (i + 1 < d.length) sb.append(A[((b1 & 15) << 2) | (b2 >> 6)]);
            if (i + 2 < d.length) sb.append(A[b2 & 63]);
        }
        return sb.toString();
    }

    static byte[] unb64(String s) throws GeneralSecurityException {
        int n = s.length();
        if (n % 4 == 1) throw new GeneralSecurityException("bad base64 length");
        byte[] out = new byte[n * 3 / 4];
        int o = 0, buf = 0, bits = 0;
        for (int i = 0; i < n; i++) {
            int v = value(s.charAt(i));
            if (v < 0) throw new GeneralSecurityException("bad base64 character");
            buf = (buf << 6) | v;
            bits += 6;
            if (bits >= 8) { bits -= 8; out[o++] = (byte) ((buf >> bits) & 0xff); }
        }
        byte[] r = new byte[o];
        System.arraycopy(out, 0, r, 0, o);
        return r;
    }

    private static int value(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    }
}
