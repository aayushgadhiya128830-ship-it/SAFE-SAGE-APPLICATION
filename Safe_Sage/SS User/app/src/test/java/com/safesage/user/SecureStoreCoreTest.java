package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.security.SecureBox;
import com.safesage.user.security.SecureStoreCore;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class SecureStoreCoreTest {
    private static final class Mem implements SecureStoreCore.Backend {
        final Map<String, String> m = new HashMap<>();
        @Override public String get(String f, String k) { return m.get(f + "/" + k); }
        @Override public void put(String f, String k, String v) { m.put(f + "/" + k, v); }
        @Override public void remove(String f, String k) { m.remove(f + "/" + k); }
        @Override public boolean contains(String f, String k) { return m.containsKey(f + "/" + k); }
    }

    private static SecretKey newKey() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    private static SecureStoreCore store(Mem mem, final SecretKey key) {
        return new SecureStoreCore(mem, new SecureStoreCore.KeySource() { @Override public SecretKey key() { return key; } });
    }

    @Test
    public void secretsAreSealedAtRestAndReadBack() throws Exception {
        Mem mem = new Mem();
        SecureStoreCore s = store(mem, newKey());
        s.put("applock", "pin_hash", "PBKDF2-HASH-OF-1234");
        assertTrue(SecureBox.isSealed(mem.get("applock", "pin_hash")));
        assertFalse(mem.get("applock", "pin_hash").contains("PBKDF2"));
        assertEquals("PBKDF2-HASH-OF-1234", s.get("applock", "pin_hash"));
        assertTrue(s.contains("applock", "pin_hash"));
        s.remove("applock", "pin_hash");
        assertFalse(s.contains("applock", "pin_hash"));
        assertEquals(null, s.get("applock", "pin_hash"));
    }

    @Test
    public void legacyPlaintextIsReturnedAndMigratedInPlace() throws Exception {
        Mem mem = new Mem();
        mem.put("trusted_contacts", "list", "[{\"name\":\"Maa\",\"number\":\"+919800000000\"}]");
        SecureStoreCore s = store(mem, newKey());
        assertTrue(s.get("trusted_contacts", "list").contains("Maa"));
        assertTrue("now sealed", SecureBox.isSealed(mem.get("trusted_contacts", "list")));
        assertFalse(mem.get("trusted_contacts", "list").contains("919800"));
        assertTrue("still readable", s.get("trusted_contacts", "list").contains("Maa"));
    }

    @Test
    public void tamperedOrLostKeyValuesAreAbsentNotCrashes() throws Exception {
        Mem mem = new Mem();
        SecureStoreCore s = store(mem, newKey());
        s.put("applock", "pin_hash", "abc");
        String sealed = mem.get("applock", "pin_hash");
        mem.put("applock", "pin_hash", sealed.substring(0, sealed.length() - 3) + "AAA");
        assertEquals(null, s.get("applock", "pin_hash"));
        assertEquals(1, s.failures());
        // the key is lost (e.g. Keystore reset): a new store cannot open the old value, and says so
        Mem mem2 = new Mem();
        store(mem2, newKey()).put("applock", "pin_hash", "abc");
        SecureStoreCore other = store(mem2, newKey());
        assertEquals(null, other.get("applock", "pin_hash"));
        assertEquals(1, other.failures());
    }

    @Test
    public void aSealedValueCannotBeReplayedInAnotherSlot() throws Exception {
        Mem mem = new Mem();
        SecureStoreCore s = store(mem, newKey());
        s.put("applock", "pin_hash", "ATTACKER-CHOSEN-KNOWN-HASH-SOURCE");
        mem.put("applock", "pin_salt", mem.get("applock", "pin_hash"));
        assertEquals(null, s.get("applock", "pin_salt"));
        assertEquals(1, s.failures());
    }

    @Test
    public void brokenKeystoreFallsBackVisiblyInsteadOfCrashing() {
        Mem mem = new Mem();
        SecureStoreCore s = new SecureStoreCore(mem, new SecureStoreCore.KeySource() {
            @Override public SecretKey key() throws Exception { throw new java.security.KeyStoreException("keystore unavailable"); }
        });
        s.put("applock", "pin_hash", "hash");
        assertEquals("hash", s.get("applock", "pin_hash"));
        assertTrue(s.usingFallback());
        assertFalse(SecureBox.isSealed(mem.get("applock", "pin_hash")));
    }

    @Test
    public void filesAreIndependentNamespaces() throws Exception {
        Mem mem = new Mem();
        SecureStoreCore s = store(mem, newKey());
        s.put("a", "k", "1");
        s.put("b", "k", "2");
        assertEquals("1", s.get("a", "k"));
        assertEquals("2", s.get("b", "k"));
    }
}
