package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.security.SecureBox;

import org.junit.Test;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class SecureBoxTest {
    private static SecretKey newKey() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    private static boolean rejects(SecretKey k, String sealed, String aad) {
        try { SecureBox.open(k, sealed, aad); return false; } catch (Exception e) { return true; }
    }

    @Test
    public void roundTripsAwkwardValues() throws Exception {
        SecretKey k = newKey();
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 10000; i++) big.append((char) ('a' + i % 26));
        String[] values = {"", "1234", "{\"label\":\"Maa\",\"salt\":\"ab\"}", "\u0a97\u0ac1\u0a9c\u0ab0\u0abe\u0aa4\u0ac0 \uD83D\uDE00", "line1\nline2\t\"q\"", big.toString()};
        for (String v : values) assertEquals(v, SecureBox.open(k, SecureBox.seal(k, v, "f/k"), "f/k"));
    }

    @Test
    public void sealedValueHidesThePlaintextAndIsVersioned() throws Exception {
        SecretKey k = newKey();
        String sealed = SecureBox.seal(k, "super-secret-hash-value", "f/k");
        assertTrue(sealed.startsWith("v1:"));
        assertTrue(SecureBox.isSealed(sealed));
        assertFalse(sealed.contains("super-secret"));
        assertFalse(SecureBox.isSealed("plain value"));
        assertFalse(SecureBox.isSealed(null));
    }

    @Test
    public void everySealUsesAFreshIv() throws Exception {
        SecretKey k = newKey();
        assertFalse(SecureBox.seal(k, "same", "f/k").equals(SecureBox.seal(k, "same", "f/k")));
    }

    @Test
    public void tamperingWrongKeyAndWrongSlotAreRejected() throws Exception {
        SecretKey k = newKey();
        String sealed = SecureBox.seal(k, "value", "applock/pin_hash");
        assertFalse(rejects(k, sealed, "applock/pin_hash"));
        assertTrue("wrong key", rejects(newKey(), sealed, "applock/pin_hash"));
        assertTrue("moved to another slot", rejects(k, sealed, "applock/pin_salt"));
        int dot = sealed.indexOf('.');
        char c = sealed.charAt(dot + 3);
        String flipped = sealed.substring(0, dot + 3) + (c == 'A' ? 'B' : 'A') + sealed.substring(dot + 4);
        assertTrue("one flipped character", rejects(k, flipped, "applock/pin_hash"));
        assertTrue("truncated", rejects(k, sealed.substring(0, sealed.length() - 4), "applock/pin_hash"));
    }

    @Test
    public void garbageNeverEscapesAsAnythingButAnException() throws Exception {
        SecretKey k = newKey();
        for (String bad : new String[]{"", "v1:", "v1:abc", "v1:abc.def", "v1:.", "v1:!!!.???", "plain", "v1:AAAAAAAAAAAAAAAA.AAAA", "v1:AAAAAAAAAA.BBBBBBBBBB"})
            assertTrue(bad, rejects(k, bad, "f/k"));
    }
}
